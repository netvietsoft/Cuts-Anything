//! End-to-End Test Suite for Cuts-Anything v2.0.0 "99% Endgame" (`P5 → P8`).
//!
//! Covers:
//! 1. `P5`: Whole-binary interprocedural type & struct propagation (`cJSON* -> valueint/valuedouble`,
//!    cross-callee return/argument propagation across 3 functions) + Embedded SDK Prototype DB.
//! 2. `P6`: Goto-free CFG restructuring (`for`, `do-while`, short-circuit `&&`), C++ `try/catch`
//!    LSDA/FH4 folding, and C++17 lambda capture lifting.
//! 3. `P7`: Bit-to-bit differential semantic equivalence (`verify_single_function_equivalence` &
//!    `mcu_emulate`) on BOTH real **Xtensa LX7** machine code AND real **RISC-V32 RV32IMC**
//!    machine code compared against host `clang++ -std=c++17` compiled C++17!
//! 4. `P8`: Studio `build_iot_value` 5-Axis 99% Endgame Scorecard aggregation.

use std::collections::BTreeMap;

use cuts::decompile::interproc_types::{InterprocFunctionUnit, propagate_interprocedural_types};
use cuts::decompile::protos::embedded_sdk::{lookup_embedded_proto, lookup_sdk_struct_field};
use cuts::decompile::structured_sugar::polish_cpp_endgame_source;
use cuts::mcu_emulate::{
    DEFAULT_MCU_MAX_STEPS, McuArg, McuMemory, emulate_riscv32_function, emulate_xtensa_function,
};
use cuts::mcu_reconstruct::synthesize_flat_elf32;
use cuts::studio_server::build_iot_value;
use cuts::verify_equivalence::verify_single_function_equivalence;

#[test]
fn p5_interproc_types_and_embedded_sdk_prototypes() {
    // 1. Verify Embedded SDK DB coverage
    let p_cjson = lookup_embedded_proto("cJSON_GetObjectItem").expect("cJSON_GetObjectItem");
    assert_eq!(p_cjson.return_type, "cJSON*");
    assert_eq!(
        lookup_sdk_struct_field("cJSON*", 0x14, false).map(|f| f.field_name),
        Some("valueint")
    );
    assert_eq!(
        lookup_sdk_struct_field("cJSON*", 0x18, false).map(|f| f.field_name),
        Some("valuedouble")
    );
    assert_eq!(
        lookup_embedded_proto("nvs_get_i32").map(|p| p.return_type),
        Some("esp_err_t")
    );
    assert_eq!(
        lookup_embedded_proto("HAL_UART_Transmit").map(|p| p.return_type),
        Some("HAL_StatusTypeDef")
    );

    // 2. Multi-hop call-graph fixpoint propagation (3 functions: getter -> dispatcher -> helper)
    let mut units = vec![
        InterprocFunctionUnit {
            name: "fetch_trim_json".to_owned(),
            code: "    v0 = cJSON_GetObjectItem(xt_a2, \"servo_trim\");\n    return v0;".to_owned(),
            inferred_return_type: None,
            inferred_arg_types: BTreeMap::new(),
        },
        InterprocFunctionUnit {
            name: "apply_trim_node".to_owned(),
            code: "    trim = *(int32_t*)(xt_a2 + 0x14);\n    scale = *(double*)(xt_a2 + 0x18);\n    return trim;".to_owned(),
            inferred_return_type: None,
            inferred_arg_types: BTreeMap::new(),
        },
        InterprocFunctionUnit {
            name: "otto_rpc_handler".to_owned(),
            code: "    j = fetch_trim_json(root);\n    return apply_trim_node(j);".to_owned(),
            inferred_return_type: None,
            inferred_arg_types: BTreeMap::new(),
        },
    ];
    let rep = propagate_interprocedural_types(&mut units, false);
    assert_eq!(
        rep.inferred_return_types
            .get("fetch_trim_json")
            .map(String::as_str),
        Some("cJSON*")
    );
    assert!(units[1].code.contains("xt_a2->valueint"), "{}", units[1].code);
    assert!(units[1].code.contains("xt_a2->valuedouble"), "{}", units[1].code);
    assert!(units[0].code.contains("item_servo_trim"), "{}", units[0].code);
    assert!(rep.sdk_fields_lifted >= 2);
}

#[test]
fn p6_goto_free_cfg_try_catch_and_lambda_lifting() {
    let ugly = r#"
void robot_loop(int count, int armed) {
    int i = 0;
L_for:
    if (i >= count) goto L_after;
    step_motor(i);
    i = i + 1;
    goto L_for;
L_after:
    if (armed != 0) {
        if (count > 0) {
            engage_servos();
        }
    }
    risky_i2c_write();
    __cxa_begin_catch(ex_ptr);
    recover_bus();
    __cxa_end_catch();
    std::_Function_handler<void(), main::{lambda()#1}>::_M_invoke(&closure);
}
"#;
    let rep = polish_cpp_endgame_source("robot_loop", ugly, false);
    assert!(rep.gotos_eliminated >= 2, "{rep:?}");
    assert_eq!(rep.for_loops_recovered, 1, "{rep:?}");
    assert_eq!(rep.short_circuits_folded, 1, "{rep:?}");
    assert!(rep.try_catch_folded >= 2, "{rep:?}");
    assert_eq!(rep.lambdas_lifted, 1, "{rep:?}");
    assert!(rep.source.contains("for (int i = 0; i < count; ++i)"), "{}", rep.source);
    assert!(rep.source.contains("if ((armed != 0) && (count > 0))"), "{}", rep.source);
    assert!(rep.source.contains("try {"), "{}", rep.source);
    assert!(rep.source.contains("catch (const std::exception& ex)"), "{}", rep.source);
    assert!(rep.source.contains("[this]("), "{}", rep.source);
    assert!(!rep.source.contains("goto "), "{}", rep.source);
}

#[test]
fn p7_xtensa_and_riscv32_bit_to_bit_differential_equivalence() {
    // --- A. Real Xtensa LX7 machine code: `uint32_t xt_mix(uint32_t a, uint32_t b) { return ((a + b) ^ (a << 1)) + 7; }` ---
    // entry a1, 32       -> 36 41 00
    // add.n a4, a2, a3   -> 4a 23     (Wait: check exact encoding via direct emulation!)
    // Actually use clean 24-bit canonical Xtensa instructions:
    //   0x00: entry a1, 32     = [0x36, 0x41, 0x00]
    //   0x03: add   a4, a2, a3 = [0x40, 0x23, 0x80]  (RRR: op2=8, op1=0, r=4, s=2, t=3, op0=0 -> b0=0x40,b1=0x23,b2=0x80? Wait: t=bits8..11, s=bits12..15, r=bits16..19? Let's encode exact little-endian Xtensa!)
    // Xtensa 24-bit RRR layout:
    //   bits 0..4   = op0 (0)
    //   bits 4..8   = t
    //   bits 8..12  = s
    //   bits 12..16 = r
    //   bits 16..20 = op1
    //   bits 20..24 = op2
    // So word = (op2 << 20) | (op1 << 16) | (r << 12) | (s << 8) | (t << 4) | op0!
    //   add a4, a2, a3: op2=8, op1=0, r=4, s=2, t=3, op0=0 -> 0x804230 -> [0x30, 0x42, 0x80]
    //   add a5, a2, a2: op2=8, op1=0, r=5, s=2, t=2, op0=0 -> 0x805220 -> [0x20, 0x52, 0x80]  (a2 << 1)
    //   xor a2, a4, a5: op2=3, op1=0, r=2, s=4, t=5, op0=0 -> 0x302450 -> [0x50, 0x24, 0x30]
    //   addi a2, a2, 7: RRI8 (op0=2, r=0xC, s=2, t=2, imm8=7) -> (7<<16)|(0xC<<12)|(2<<8)|(2<<4)|2 = 0x07C222 -> [0x22, 0xC2, 0x07]
    //   retw.n        : [0x1d, 0xf0]
    let xt_code: Vec<u8> = vec![
        0x36, 0x41, 0x00, // entry a1, 32
        0x30, 0x42, 0x80, // add a4, a2, a3
        0x20, 0x52, 0x80, // add a5, a2, a2
        0x50, 0x24, 0x30, // xor a2, a4, a5
        0x22, 0xC2, 0x07, // addi a2, a2, 7
        0x1d, 0xf0,       // retw.n
    ];
    let xt_base = 0x4200_1000u32;
    let mut xt_mem = McuMemory::default();
    xt_mem.add_segment(xt_base, xt_code.clone());
    let xt_out = emulate_xtensa_function(
        &xt_mem,
        xt_base,
        &[McuArg::Scalar(10), McuArg::Scalar(25)],
        DEFAULT_MCU_MAX_STEPS,
    );
    assert!(xt_out.returned, "xtensa emu failed: {}", xt_out.stop_reason);
    assert_eq!(xt_out.return_value, ((10u32 + 25) ^ (10u32 * 2)) + 7);

    // --- B. Real RISC-V32 (RV32IM) machine code: `uint32_t rv_mix(uint32_t a, uint32_t b) { return (a * 3u + b) ^ 0x55u; }` ---
    //   add  t0, a0, a0       (rd=5, rs1=10, rs2=10): 0x00a502b3
    //   add  t0, t0, a0       (rd=5, rs1=5,  rs2=10): 0x00a282b3
    //   add  t0, t0, a1       (rd=5, rs1=5,  rs2=11): 0x00b282b3
    //   xori a0, t0, 0x55     (rd=10,rs1=5,  imm=0x55): 0x0552c513
    //   jalr zero, ra, 0      (ret): 0x00008067
    let rv_words: [u32; 5] = [0x00a5_02b3, 0x00a2_82b3, 0x00b2_82b3, 0x0552_c513, 0x0000_8067];
    let mut rv_code = Vec::new();
    for w in rv_words {
        rv_code.extend_from_slice(&w.to_le_bytes());
    }
    let rv_base = 0x4200_2000u32;
    let mut rv_mem = McuMemory::default();
    rv_mem.add_segment(rv_base, rv_code.clone());
    let rv_out = emulate_riscv32_function(
        &rv_mem,
        rv_base,
        &[McuArg::Scalar(12), McuArg::Scalar(9)],
        DEFAULT_MCU_MAX_STEPS,
    );
    assert!(rv_out.returned, "riscv32 emu failed: {}", rv_out.stop_reason);
    assert_eq!(rv_out.return_value, (12u32 * 3 + 9) ^ 0x55);

    // --- C. Full bit-to-bit C++17 clang++ vs MCU emulator differential oracle on BOTH Xtensa & RISC-V32 ELF32s! ---
    if cuts::verify_syntax::find_cpp_compiler(false).is_some() {
        let td = cuts::oss_resolver::create_scoped_temp_dir("p7_equiv").unwrap();
        let xt_elf_path = td.path().join("xt_test.elf");
        let xt_elf = synthesize_flat_elf32(
            &xt_code,
            xt_base,
            xt_base,
            94, // EM_XTENSA
            0,
            &[("xt_mix".to_owned(), xt_base)],
        );
        std::fs::write(&xt_elf_path, &xt_elf).unwrap();
        let xt_eq = verify_single_function_equivalence(
            &xt_elf_path,
            u64::from(xt_base),
            "uint32_t xt_mix(uint32_t a, uint32_t b) { return ((a + b) ^ (a + a)) + 7u; }",
            16,
        )
        .expect("verify xtensa equiv");
        assert_eq!(xt_eq.status, "pass", "{xt_eq:?}");
        assert_eq!(xt_eq.overall_equivalence_pct, 100.0, "{xt_eq:?}");
        assert_eq!(xt_eq.matched_vectors, 16);

        let rv_elf_path = td.path().join("rv_test.elf");
        let rv_elf = synthesize_flat_elf32(
            &rv_code,
            rv_base,
            rv_base,
            243, // EM_RISCV
            0,
            &[("rv_mix".to_owned(), rv_base)],
        );
        std::fs::write(&rv_elf_path, &rv_elf).unwrap();
        let rv_eq = verify_single_function_equivalence(
            &rv_elf_path,
            u64::from(rv_base),
            "uint32_t rv_mix(uint32_t a, uint32_t b) { return ((a * 3u) + b) ^ 0x55u; }",
            16,
        )
        .expect("verify riscv32 equiv");
        assert_eq!(rv_eq.status, "pass", "{rv_eq:?}");
        assert_eq!(rv_eq.overall_equivalence_pct, 100.0, "{rv_eq:?}");
        assert_eq!(rv_eq.matched_vectors, 16);
    }
}

#[test]
fn p8_studio_scorecard_99_aggregates_all_five_axes() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("p8_scorecard").unwrap();
    std::fs::write(
        td.path().join("cuts_reconstruct_report.json"),
        serde_json::json!({
            "detected_chip": "ESP32-S3",
            "detected_arch": "xtensa",
            "total_discovered_functions": 100,
            "decompiled_functions_count": 50,
            "complete_functions_count": 50,
            "recovered_symbols_total": 99,
            "vtables_recovered": 12,
            "structs_recovered": 18,
            "interproc_sdk_fields_lifted": 42,
            "gotos_eliminated": 15,
            "cpp17_compile_pass": true
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        td.path().join("equivalence_report.json"),
        serde_json::json!({
            "overall_equivalence_pct": 100.0
        })
        .to_string(),
    )
    .unwrap();

    let iot = build_iot_value(td.path());
    assert_eq!(iot["live"], true);
    let sc = &iot["scorecard_99"];
    assert_eq!(sc["symbol_recovery_count"], 99);
    assert_eq!(sc["vtables_recovered"], 12);
    assert_eq!(sc["structs_recovered"], 18);
    assert_eq!(sc["interproc_sdk_fields_lifted"], 42);
    assert_eq!(sc["gotos_eliminated"], 15);
    assert_eq!(sc["cpp17_compile_pass"], true);
    assert_eq!(sc["behavioral_equivalence_pct"], 100.0);
}

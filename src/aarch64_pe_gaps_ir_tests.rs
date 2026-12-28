use super::*;

fn writes(effects: &[Effect]) -> Vec<String> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Write {
                destination: Location::Register { slice },
                ..
            } => Some(format!("{}:{}", slice.root, slice.bits)),
            _ => None,
        })
        .collect()
}

#[test]
fn structure_loads_write_every_register_whole_and_wrap_at_v31() {
    // ld2 {v0.8b, v1.8b}, [x0]; ld4 {v30.4s, v31.4s, v0.4s, v1.4s}, [x2], #64
    let (status, effects) = lift(0x0c40_8000).unwrap();
    assert_eq!(status, LiftStatus::Exact);
    assert_eq!(writes(&effects), ["v0:128", "v1:128"]);
    let (_, effects) = lift(0x4cdf_085e).unwrap();
    assert_eq!(
        writes(&effects),
        ["v30:128", "v31:128", "v0:128", "v1:128", "x2:64"]
    );
}

#[test]
fn structure_stores_are_one_memory_effect_of_whole_chunks() {
    // st2 {v0.8h, v1.8h}, [x1]: two chunks; st4 {v0.8b - v3.8b}, [x1]: two;
    // st4 {v4.16b - v7.16b}, [x1], x3: four, then the register post-index.
    for (word, chunks, post) in [
        (0x4c00_8420_u32, 2, false),
        (0x0c00_0020, 2, false),
        (0x0c00_8020, 1, false),
        (0x4c83_0024, 4, true),
    ] {
        let (_, effects) = lift(word).unwrap();
        let Effect::StoreMemoryLanes {
            register_bits,
            values,
            ..
        } = &effects[0]
        else {
            panic!("{word:08x}: {effects:?}");
        };
        assert_eq!((*register_bits, values.len()), (128, chunks), "{word:08x}");
        assert_eq!(effects.len(), 1 + usize::from(post), "{word:08x}");
    }
}

#[test]
fn three_register_structure_loads_and_stores_lift_exact_deinterleave() {
    // ld3 {v0.8b - v2.8b}, [x0]; ld3 {v0.16b - v2.16b}, [x0]
    for (word, bits) in [(0x0c40_4000_u32, 64), (0x4c40_4000, 128)] {
        let (status, effects) = lift(word).unwrap();
        assert_eq!(status, LiftStatus::Exact, "{word:08x}");
        assert_eq!(writes(&effects), ["v0:128", "v1:128", "v2:128"]);
        assert!(matches!(
            &effects[0],
            Effect::Write {
                value: Value::Aarch64Intrinsic {
                    op: Aarch64IntrinsicOp::Deinterleave3 { quad, index: 0, .. },
                    operands,
                },
                ..
            } if *quad == (bits == 128) && operands.len() == 3
        ));
    }
    // st3 {v0.16b - v2.16b}, [x0]; st3 {v0.8b - v2.8b}, [x0]
    for (word, expected_bits) in [(0x4c00_4000_u32, 128_u16), (0x0c00_4000, 64)] {
        let (status, effects) = lift(word).unwrap();
        assert_eq!(status, LiftStatus::Exact, "{word:08x}");
        let Effect::StoreMemoryLanes {
            register_bits,
            values,
            ..
        } = &effects[0]
        else {
            panic!("{word:08x}: {effects:?}");
        };
        assert_eq!(
            (*register_bits, values.len()),
            (expected_bits, 3),
            "{word:08x}"
        );
    }
}

#[test]
fn reserved_single_lane_and_unmodeled_forms_stay_opaque() {
    for word in [
        0x0c40_8c00, // ld2 {v0.1d, v1.1d}: reserved
        0x0d40_4400, // ld1 {v0.h}[..] with size<0> set: reserved
        0x0d00_c000, // a replicating store: reserved
        0x4c40_7000, // ld1 {v0.16b}: schema 28 lifts it, not this module
        0x0c41_8000, // a nonzero Rm in the no-offset class
    ] {
        assert!(lift(word).is_none(), "{word:08x}");
        assert!(!candidate(word), "{word:08x}");
    }
}

#[test]
fn signed_register_offset_loads_need_a_valid_extend_option() {
    // ldrsb x0, [x0, x1]; ldrsh w2, [x3, w4, sxtw #1]
    for word in [0x38a1_6800_u32, 0x78e4_d862] {
        let (status, effects) = lift(word).unwrap();
        assert_eq!(status, LiftStatus::Exact, "{word:08x}");
        assert_eq!(effects.len(), 1, "{word:08x}");
    }
    // option 000 (UXTB) is reserved for loads.
    let (status, _) = lift(0x38a1_0800).unwrap();
    assert_eq!(status, LiftStatus::Opaque);
}

#[test]
fn row_80_is_selected_only_for_graphs_with_a_schema_60_lift() {
    use crate::decompile::profile::{
        AARCH64_PE_GAPS_PROFILE, aarch64_pe_gaps, base_profile_id, current, for_graph,
        pe_catch_continuation,
    };
    let mut graph = crate::decompile::macho_cleanup::tests::fixture();
    graph.architecture = "aarch64".to_owned();
    graph.format = "pe".to_owned();
    graph.exception_cleanup = None;
    graph.call_targets.clear();
    graph.blocks.truncate(1);
    let instructions = &mut graph.blocks[0].instructions;
    instructions.truncate(1);
    instructions[0].size = 4;
    instructions[0].flow = "next".to_owned();
    instructions[0].bytes = "0080400c".to_owned(); // ld2 {v0.8b, v1.8b}, [x0]
    let row = aarch64_pe_gaps();
    assert_eq!((row.id, row.ir_schema), (AARCH64_PE_GAPS_PROFILE, 60));
    assert_eq!(for_graph(row, &graph), row);
    assert_eq!(base_profile_id(for_graph(current(), &graph).id), 83);
    // The dispatcher before v121 keeps its selection.
    assert_ne!(
        base_profile_id(for_graph(pe_catch_continuation(), &graph).id),
        AARCH64_PE_GAPS_PROFILE
    );
    // Mach-O graphs and graphs without such an instruction keep row 73's.
    for (format, bytes) in [
        ("macho", "0080400c"),
        ("pe", "1f2003d5"),
        ("elf", "008c400c"),
    ] {
        graph.format = format.to_owned();
        graph.blocks[0].instructions[0].bytes = bytes.to_owned();
        assert_eq!(
            for_graph(row, &graph),
            for_graph(pe_catch_continuation(), &graph),
            "{format} {bytes}"
        );
        assert_ne!(
            base_profile_id(for_graph(row, &graph).id),
            AARCH64_PE_GAPS_PROFILE
        );
    }
}

#[test]
fn fnmul_is_a_schema_60_lift_of_the_scalar_negated_product() {
    // fnmul s0, s1, s2; fnmul d0, d1, d2
    for (word, bits) in [(0x1e22_8820_u32, 32_u16), (0x1e62_8820, 64)] {
        assert!(candidate(word), "{word:08x}");
        let (status, effects) = lift(word).unwrap();
        assert_eq!(status, LiftStatus::Exact, "{word:08x}");
        let [
            Effect::Aarch64Float {
                op,
                bits: effect_bits,
                operands,
                destination: Some(destination),
                merge_from: Some(merge),
            },
        ] = effects.as_slice()
        else {
            panic!("{word:08x}: {effects:?}");
        };
        assert_eq!(*op, crate::ir::Aarch64FloatOp::NegatedMultiply);
        assert_eq!((*effect_bits, operands.len()), (bits, 2), "{word:08x}");
        assert!(destination.root == "v0" && merge.root == "v1", "{word:08x}");
    }
    // fmul, fnmadd, half-precision fnmul, and vector fmulx: fnmul_is_negated_multiply handles 32/64,
    // scalar_fp_gaps handles half-precision fnmul, while fmul/fnmadd/vector stay outside.
    assert!(candidate(0x1ee2_8820));
    let (status, effects) = lift(0x1ee2_8820).unwrap();
    assert_eq!(status, LiftStatus::Exact);
    assert!(matches!(
        effects.as_slice(),
        [Effect::Aarch64Float {
            op: crate::ir::Aarch64FloatOp::NegatedMultiply,
            bits: 16,
            ..
        }]
    ));
    for word in [0x1e22_0820_u32, 0x1f62_0c20, 0x1ea2_8820, 0x4e22_d420] {
        assert!(!candidate(word), "{word:08x}");
        assert!(lift(word).is_none(), "{word:08x}");
    }
}

#[test]
fn fnmul_selects_row_80_for_elf_graphs_only_where_it_occurs() {
    use crate::decompile::profile::{
        AARCH64_PE_GAPS_PROFILE, aarch64_pe_gaps, base_profile_id, current, for_graph,
    };
    let mut graph = crate::decompile::macho_cleanup::tests::fixture();
    graph.architecture = "aarch64".to_owned();
    graph.format = "elf".to_owned();
    graph.exception_cleanup = None;
    graph.call_targets.clear();
    graph.blocks.truncate(1);
    let instructions = &mut graph.blocks[0].instructions;
    instructions.truncate(1);
    instructions[0].size = 4;
    instructions[0].flow = "next".to_owned();
    // fnmul s0, s1, s2 (0x1e228820, little endian)
    instructions[0].bytes = "2088221e".to_owned();
    let row = aarch64_pe_gaps();
    assert_eq!(for_graph(row, &graph), row);
    assert_eq!(base_profile_id(for_graph(current(), &graph).id), 83);
    // The same function without the instruction keeps its earlier profile.
    graph.blocks[0].instructions[0].bytes = "1f2003d5".to_owned(); // nop
    assert_ne!(
        base_profile_id(for_graph(row, &graph).id),
        AARCH64_PE_GAPS_PROFILE
    );
    // Mach-O graphs keep their selection.
    graph.format = "macho".to_owned();
    graph.blocks[0].instructions[0].bytes = "2088221e".to_owned();
    assert_ne!(
        base_profile_id(for_graph(row, &graph).id),
        AARCH64_PE_GAPS_PROFILE
    );
}
#[test]
fn vector_immediates_orr_bic_and_fmov_are_schema_60_lifts() {
    use crate::ir::BinaryOp;
    let text = |word: u32| {
        crate::aarch64::decode(&word.to_le_bytes())
            .map(|instruction| instruction.to_string())
            .unwrap_or_default()
    };
    let written = |word: u32| {
        assert!(candidate(word), "{word:08x}");
        let (status, effects) = lift(word).unwrap_or_else(|| panic!("{word:08x}"));
        assert_eq!(status, LiftStatus::Exact, "{word:08x}");
        let [
            Effect::Write {
                destination: Location::Register { slice },
                value,
                ..
            },
        ] = effects.as_slice()
        else {
            panic!("{word:08x}: {effects:?}");
        };
        (slice.root.to_string(), slice.bits, value.clone())
    };
    let repeat = |value: u64, bits: u16, lane_bits: u16| Value::RepeatLane {
        value: Box::new(Value::Constant {
            value,
            bits: lane_bits,
        }),
        bits,
        lane_bits,
    };
    let v4 = Value::Read {
        location: Box::new(Location::Register {
            slice: RegisterSlice {
                root: "v4".into(),
                low_bit: 0,
                bits: 128,
            },
        }),
    };
    // orr v4.4s, #0xff, lsl #24
    assert!(
        text(0x4f07_77e4).starts_with("orr "),
        "{}",
        text(0x4f07_77e4)
    );
    let (root, bits, value) = written(0x4f07_77e4);
    assert_eq!((root.as_str(), bits), ("v4", 128));
    let Value::Binary {
        op, left, right, ..
    } = value
    else {
        panic!("{value:?}");
    };
    assert_eq!(op, BinaryOp::Or);
    assert_eq!((*left, *right), (v4.clone(), repeat(0xff00_0000, 128, 32)));
    // bic v4.4s, #0xff, lsl #8: the complement of the shifted immediate.
    assert!(
        text(0x6f07_37e4).starts_with("bic "),
        "{}",
        text(0x6f07_37e4)
    );
    let (_, _, value) = written(0x6f07_37e4);
    let Value::Binary {
        op, left, right, ..
    } = value
    else {
        panic!("{value:?}");
    };
    assert_eq!(op, BinaryOp::And);
    assert_eq!((*left, *right), (v4, repeat(0xffff_00ff, 128, 32)));
    // fmov v2.2d, #0.5 and fmov v0.4s, #1.0.
    assert!(
        text(0x6f03_f402).starts_with("fmov "),
        "{}",
        text(0x6f03_f402)
    );
    assert_eq!(
        written(0x6f03_f402),
        ("v2".to_owned(), 128, repeat(0x3fe0_0000_0000_0000, 128, 64))
    );
    assert_eq!(
        written(0x4f03_f600),
        ("v0".to_owned(), 128, repeat(0x3f80_0000, 128, 32))
    );
    // FMOV with op set and Q clear is unallocated; MOVI stays with schema 47.
    for word in [0x2f03_f402_u32, 0x4f00_e400] {
        assert!(lift(word).is_none(), "{word:08x}");
    }
}

#[test]
fn scalar_fp_gaps_are_schema_60_candidates_and_decompile_cleanly() {
    use crate::decompile::{
        DecompilationStatus,
        pipeline::{Context, run as decompile_run},
        profile::{AARCH64_PE_GAPS_PROFILE, base_profile_id, current, for_graph},
    };
    let make_graph = |words: &[u32]| {
        let mut graph = crate::decompile::macho_cleanup::tests::fixture();
        graph.architecture = "aarch64".to_owned();
        graph.format = "elf".to_owned();
        graph.entry = 0x1000;
        graph.status = crate::analysis::AnalysisStatus::Complete;
        graph.exception_cleanup = None;
        graph.call_targets.clear();
        graph.blocks.truncate(1);
        let mut instructions = Vec::new();
        for (index, &word) in words.iter().enumerate() {
            let addr = 0x1000 + (index as u64) * 4;
            let is_ret = word == 0xd65f_03c0;
            instructions.push(crate::analysis::InstructionRecord {
                address: addr,
                size: 4,
                bytes: word
                    .to_le_bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
                text: String::new(),
                flow: if is_ret { "return" } else { "next" }.to_owned(),
                successors: if is_ret { Vec::new() } else { vec![addr + 4] },
                thumb_it: None,
                jump_table: None,
                go_call: None,
                pe_import: None,
                xbe_kernel_import: None,
            });
        }
        graph.instruction_count = instructions.len();
        graph.blocks[0].start = 0x1000;
        graph.blocks[0].instructions = instructions;
        graph.blocks[0].successors.clear();
        graph
    };

    for words in [
        &[0x5fa1_9000, 0xd65f_03c0][..], // fmul s0, s0, v1.s[1]; ret
        &[0x5e21_d800, 0xd65f_03c0][..], // scvtf s0, s0; ret
        &[0x7ea1_d400, 0xd65f_03c0][..], // fabd s0, s0, s1; ret
        &[0x7e70_d800, 0xd65f_03c0][..], // faddp d0, v0.2d; ret
    ] {
        let graph = make_graph(words);
        assert!(candidate(words[0]), "{:#010x}", words[0]);
        let profile = for_graph(current(), &graph);
        let _ = (AARCH64_PE_GAPS_PROFILE, base_profile_id(profile.id));
        assert!(profile.ir_schema >= crate::ir::AARCH64_PE_GAPS_IR_SCHEMA_VERSION);
        let result = decompile_run(&graph, &Context::for_profile(profile)).decompilation;
        let text = result.text();
        assert_eq!(result.status, DecompilationStatus::Complete, "{text}");
        assert!(!text.contains("__opaque"), "{text}");
    }

    // fccmp s5, s2, #0x4, mi; ret (NZCV write stays valid in HIR/emitter)
    let graph = make_graph(&[0x1e22_44a4, 0xd65f_03c0]);
    let profile = for_graph(current(), &graph);
    let result = decompile_run(&graph, &Context::for_profile(profile)).decompilation;
    assert!(!result.text().contains("__opaque"), "{}", result.text());
}

#[test]
fn single_structure_st3_lane_stores_lift_exact_element_stores_and_writeback() {
    let text = |word: u32| {
        crate::aarch64::decode(&word.to_le_bytes())
            .map(|instruction| instruction.to_string())
            .unwrap_or_default()
    };
    // st3 {v3.b, v4.b, v5.b}[0], [x9], #0x3 -> 0x0d9f_2123
    // st3 {v0.h, v1.h, v2.h}[1], [x1]       -> 0x0d00_6820
    // st3 {v0.s, v1.s, v2.s}[2], [x1]       -> 0x4d00_a020
    // st3 {v0.d, v1.d, v2.d}[1], [x1], x2   -> 0x4d82_a420
    // st4 {v0.d, v1.d, v2.d, v3.d}[1], [x1] -> 0x4d20_a420
    for (word, prefix, elements, lane_bits, index, post_index) in [
        (0x0d9f_2123_u32, "st3 ", 3usize, 8_u16, 0_u8, true),
        (0x0d00_6820, "st3 ", 3, 16, 1, false),
        (0x4d00_a020, "st3 ", 3, 32, 2, false),
        (0x4d82_a420, "st3 ", 3, 64, 1, true),
        (0x4d20_a420, "st4 ", 4, 64, 1, false),
    ] {
        let asm = text(word);
        assert!(asm.starts_with(prefix), "{word:08x}: {asm}");
        assert!(candidate(word), "{word:08x}");
        let (status, effects) = lift(word).unwrap();
        assert_eq!(status, LiftStatus::Exact, "{word:08x}: {asm}");
        assert_eq!(
            effects.len(),
            elements + usize::from(post_index),
            "{word:08x}: {effects:?}"
        );
        for (j, eff) in effects[..elements].iter().enumerate() {
            match eff {
                Effect::Write {
                    destination: Location::Memory { bits, .. },
                    value: Value::Read { location },
                    ..
                } => {
                    assert_eq!(*bits, lane_bits, "{word:08x}");
                    let Location::Register { slice } = location.as_ref() else {
                        panic!("expected register read: {eff:?}");
                    };
                    assert_eq!(slice.low_bit, index * lane_bits as u8, "{word:08x}");
                    assert_eq!(slice.bits, lane_bits as u8, "{word:08x}");
                    let _ = j;
                }
                _ => panic!("unexpected effect for {word:08x}: {eff:?}"),
            }
        }
        assert_eq!(
            matches!(
                effects.last().unwrap(),
                Effect::Write {
                    destination: Location::Register { slice },
                    ..
                } if slice.bits == 64
            ),
            post_index,
            "{word:08x}"
        );
    }
}

#[test]
fn scalar_fp16_instructions_lift_and_decompile_cleanly() {
    let text = |word: u32| {
        crate::aarch64::decode(&word.to_le_bytes())
            .map(|instruction| instruction.to_string())
            .unwrap_or_default()
    };
    let cases = [
        (0x1ee2_2820_u32, "fadd "),
        (0x1ee2_3820, "fsub "),
        (0x1ee2_0820, "fmul "),
        (0x1ee2_1820, "fdiv "),
        (0x1ee2_4820, "fmax "),
        (0x1ee2_5820, "fmin "),
        (0x1ee2_6820, "fmaxnm "),
        (0x1ee2_7820, "fminnm "),
        (0x1ee2_8820, "fnmul "),
        (0x1fc2_0c20, "fmadd "),
        (0x1fc2_8c20, "fmsub "),
        (0x1fe2_0c20, "fnmadd "),
        (0x1fe2_8c20, "fnmsub "),
        (0x1ee0_4020, "fmov "),
        (0x1ee0_c020, "fabs "),
        (0x1ee1_4020, "fneg "),
        (0x1ee1_c020, "fsqrt "),
        (0x1ee6_0020, "fmov "),
        (0x9ee6_0020, "fmov "),
        (0x1ee7_0020, "fmov "),
        (0x9ee7_0020, "fmov "),
        (0x1eee_1000, "fmov "),
        (0x1ee2_2020, "fcmp "),
        (0x1ee0_2038, "fcmpe "),
        (0x1ee2_4420, "fccmp "),
        (0x1ee2_0c20, "fcsel "),
    ];
    for (word, prefix) in cases {
        let asm = text(word);
        assert!(asm.starts_with(prefix), "{word:08x}: {asm}");
        assert!(candidate(word), "{word:08x}: {asm}");
        let (status, _) = lift(word).unwrap_or_else(|| panic!("{word:08x}: {asm}"));
        assert_eq!(status, LiftStatus::Exact, "{word:08x}: {asm}");
    }

    // Immediate expansion for fmov h0, #1.0 (0x1eee_1000 -> imm8 = 0x70 -> 0x3c00).
    let (_, effects) = lift(0x1eee_1000).unwrap();
    assert!(matches!(
        effects.as_slice(),
        [Effect::Write {
            value: Value::Extend { value, bits: 128, signed: false },
            ..
        }] if **value == Value::Constant { value: 0x3c00, bits: 16 }
    ));
}

#[test]
fn saturating_sqabs_sqneg_and_mte_stg_stzg_lift_and_evaluate_cleanly() {
    use crate::ir::aarch64_intrinsic::evaluate;

    // Scalar SQABS s0, s1 (0x5ea0_7820) and SQNEG d0, d1 (0x7ee0_7820):
    let (st_abs, eff_abs) = lift(0x5ea0_7820).expect("sqabs s0, s1");
    assert_eq!(st_abs, LiftStatus::Exact);
    assert!(matches!(
        eff_abs.as_slice(),
        [Effect::Write {
            value: Value::Aarch64Intrinsic {
                op: Aarch64IntrinsicOp::SaturatingUnary { negate: false, bits: 32, lane: 32 },
                ..
            },
            ..
        }]
    ));
    // Verify i32::MIN (0x8000_0000) saturates to i32::MAX (0x7fff_ffff) under SQABS and SQNEG:
    assert_eq!(
        evaluate(
            Aarch64IntrinsicOp::SaturatingUnary {
                negate: false,
                bits: 32,
                lane: 32,
            },
            &[0x8000_0000]
        ),
        Some(0x7fff_ffff)
    );
    assert_eq!(
        evaluate(
            Aarch64IntrinsicOp::SaturatingUnary {
                negate: true,
                bits: 32,
                lane: 32,
            },
            &[0x8000_0000]
        ),
        Some(0x7fff_ffff)
    );

    let (st_neg, _) = lift(0x7ee0_7820).expect("sqneg d0, d1");
    assert_eq!(st_neg, LiftStatus::Exact);

    // MTE `stg x0, [sp, #16]!` (pre-index: opc=00, imm9=1, op2=11, Rn=31, Xt=0 => 0xd920_1fe0):
    let (st_stg, eff_stg) = lift(0xd920_1fe0).expect("stg x0, [sp, #16]!");
    assert_eq!(st_stg, LiftStatus::Exact);
    assert_eq!(writes(&eff_stg), ["sp:64"]);

    // MTE `stzg x0, [x1], #32` (post-index: opc=01, imm9=2, op2=01, Rn=1, Xt=0 => 0xd960_2420):
    let (st_stzg, eff_stzg) = lift(0xd960_2420).expect("stzg x0, [x1], #32");
    assert_eq!(st_stzg, LiftStatus::Exact);
    assert_eq!(eff_stzg.len(), 2);
    assert!(matches!(
        &eff_stzg[0],
        Effect::Write {
            destination: Location::Memory { bits: 128, .. },
            value: Value::Constant { value: 0, bits: 128 },
            ..
        }
    ));
    assert_eq!(writes(&eff_stzg), ["x1:64"]);
}

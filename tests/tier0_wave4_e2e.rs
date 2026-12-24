//! End-to-end integration test for Wave 4 (Tier-0 Pro Engine & True Hand-Written Fidelity):
//! - Wave 4.1: Branch-safe DSE, behavioral CRT locator + `user_main`, OS/container fingerprinting,
//!             `clean-emit --verify-compile` (`gcc -std=c99 -fsyntax-only`), `ra_ap_parser` Rust 2024 gate.
//! - Wave 4.2: FH4/LSDA `try/catch` folding, C++ `this`-adjustor thunks, Rust `Future::poll` -> `async`.
//! - Wave 4.3: Windows `.sys` WDM/KMDF IOCTL/BYOVD auditor & semantic 1-Day patch diffing.
//! - Wave 4.4: Bounded pure-Rust E-graph MBA devirtualizer & backward crash slicer.

use std::fs;

use anyhow::Result;
use cuts::{
    bindiff::semantic_diff::{self, SecurityPatchClass},
    cpp_ast, crash_slice, crt_locator,
    decompile::{async_unlower, clean_code::CleanEmitStyle, container_recovery, eh_structurer},
    deobfuscate_dse, project_emitter, rust_ast, verify_syntax, vm_devirt,
    win_driver_audit::{self, IoctlTransferMethod},
};

#[path = "common/mod.rs"]
mod common;
use common::Scratch;

#[test]
fn wave4_tier0_pro_and_handwritten_fidelity_e2e() -> Result<()> {
    let scratch = Scratch::new("wave4_e2e");

    // 1. Wave 4.1: Branch-safe DSE preserves nested if/else diamond writes.
    let diamond = r#"
uint32_t probe(uint16_t mz, uint32_t pe) {
    uint32_t v1;
    uint32_t junk_1 = mz ^ 0x42;
    if (mz != 0x5a4d) {
        v1 = 0;
    } else if (pe == 0x4550) {
        v1 = 1;
    } else {
        v1 = 0;
    }
    return v1;
}"#;
    let (dse_out, dse_rm) = deobfuscate_dse::eliminate_dead_c_assignments(diamond);
    assert_eq!(dse_rm, 1);
    assert!(dse_out.contains("v1 = 1;") && dse_out.matches("v1 = 0;").count() == 2);

    // CRT locator + OS fingerprinting + C99 compiler verification gate.
    let tmain = "int sub_140001180() { __getmainargs(&a,&b,&c,0,&n); _initterm(s,e); return sub_140001500(a,b,c); }";
    assert_eq!(
        crt_locator::extract_user_main_from_crt("sub_140001180", tmain),
        Some(0x140001500)
    );
    let fp = container_recovery::apply_os_struct_fingerprints(
        "if (m == 0x5a4d && s == 0x4550 && o == 0x20b) {}",
    );
    assert!(
        fp.text.contains("IMAGE_DOS_SIGNATURE")
            && fp.text.contains("IMAGE_NT_OPTIONAL_HDR64_MAGIC")
    );

    let c_in = scratch.file(
        "sample.c",
        br#"int64_t sub_1400018a0(int64_t a1, int64_t a2) {
    int64_t v1 = rsp - 0x48;
    uint32_t v2 = *(uint32_t *)(a1 + 0x18);
    if ((v2 & 0x1) == 0) goto LABEL_9;
    int64_t v3 = sub_140004210(0, *(uint64_t *)(a1 + 0x10), 0x3000, 0x40);
    if (v3 == 0) goto LABEL_9;
    uint32_t v4 = 0;
LABEL_5:
    if (v4 >= *(uint32_t *)(a1 + 0x10)) goto LABEL_8;
    *(uint8_t *)(v3 + v4) = *(uint8_t *)(a2 + v4) ^ 0x5A;
    v4 = v4 + 1;
    goto LABEL_5;
LABEL_8:
    *(uint64_t *)(a1 + 0x08) = v3;
    return 1;
LABEL_9:
    return 0;
}"#,
    );
    let out_dir = scratch.path().join("clean_w4");
    let crep = project_emitter::emit_clean_project(
        &c_in,
        &out_dir,
        &project_emitter::CleanEmitOpts {
            style: CleanEmitStyle::HandWritten,
            with_report: true,
            max_functions: 16,
            store_dir: None,
            include_crt: false,
            verify_compile: true,
        },
    )?;
    let cc = crep.compile_check.expect("verify_compile requested");
    assert!(cc.valid, "C99 syntax check failed: {cc:?}");

    // Rust 2024 `ra_ap_parser` gate.
    let rs_body = rust_ast::lift_c_to_rust_body_with_ret(
        "uint32_t v1;\nif (x == 0) return 0;\nreturn 1;\n",
        false,
    );
    let rs_full = format!("pub fn sample(x: u32) -> u32 {{\n{rs_body}}}\n");
    let rchk = verify_syntax::verify_rust_source(&rs_full);
    assert!(rchk.valid, "Rust 2024 parse failed: {rchk:?}\n{rs_full}");

    // 2. Wave 4.2: EH folding, C++ adjustor thunk, and async un-lowering.
    let eh = eh_structurer::fold_exception_handlers(
        "// exception continuation (__CxxFrameHandler4)\n{\n    recover();\n}\n",
        false,
    );
    assert_eq!(eh.try_blocks_folded, 1);
    let mut thunk_buf = vec![0x90u8; 24];
    thunk_buf[2..6].copy_from_slice(&[0x48, 0x83, 0xE9, 0x18]);
    thunk_buf[6] = 0xE9;
    thunk_buf[7..11].copy_from_slice(&0x40i32.to_le_bytes());
    let thunks = cpp_ast::scan_cpp_adjustor_thunks(&thunk_buf);
    assert_eq!(thunks.len(), 1);
    assert_eq!(thunks[0].this_delta, -0x18);
    let asyn = async_unlower::unlower_async_function(
        "poll",
        "match self.state { 0 => { self.state = 1; return Poll::Pending; } 1 => { return Poll::Ready(self.field_0); } _ => panic!(\"resumed after completion\") }",
    );
    assert!(asyn.unlowered && asyn.source.contains("fut.await;"));

    // 3. Wave 4.3: Windows `.sys` BYOVD auditor + Semantic 1-Day patch diff.
    let mut sys = vec![0u8; 0x800];
    sys[0..2].copy_from_slice(b"MZ");
    sys[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    sys[0x80..0x84].copy_from_slice(b"PE\0\0");
    sys[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    sys[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
    sys[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
    let opt = 0x98usize;
    sys[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    sys[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    sys[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    sys[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    sys[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    sys[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
    sys[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    sys[opt + 68..opt + 70].copy_from_slice(&1u16.to_le_bytes());
    sys[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let s0 = opt + 0xF0;
    sys[s0..s0 + 5].copy_from_slice(b".text");
    sys[s0 + 8..s0 + 12].copy_from_slice(&0x200u32.to_le_bytes());
    sys[s0 + 12..s0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    sys[s0 + 16..s0 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    sys[s0 + 20..s0 + 24].copy_from_slice(&0x400u32.to_le_bytes());
    sys[s0 + 36..s0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    sys[0x400] = 0x3D;
    sys[0x401..0x405].copy_from_slice(&0x0022_2007u32.to_le_bytes());
    sys[0x406..0x408].copy_from_slice(&[0x0F, 0x30]);
    let s1 = s0 + 40;
    sys[s1..s1 + 6].copy_from_slice(b".rdata");
    sys[s1 + 8..s1 + 12].copy_from_slice(&0x200u32.to_le_bytes());
    sys[s1 + 12..s1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    sys[s1 + 16..s1 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    sys[s1 + 20..s1 + 24].copy_from_slice(&0x600u32.to_le_bytes());
    let mk = b"\\Device\\DemoSafeDrv\0IoCreateDevice\0MmMapIoSpace\0";
    sys[0x600..0x600 + mk.len()].copy_from_slice(mk);
    let drep = win_driver_audit::audit_win_driver_bytes("demo_driver.sys", &sys)?;
    assert!(
        drep.ctl_codes
            .iter()
            .any(|c| c.method == IoctlTransferMethod::Neither)
    );
    assert!(
        drep.findings
            .iter()
            .any(|f| f.cve_pattern_class == "phys_mem_rw")
    );

    let old_c = scratch.file(
        "old.c",
        b"void handler(void *d, void *s, uint32_t n) { strcpy(d, s); }",
    );
    let new_c = scratch.file("new.c", b"void handler(void *d, void *s, uint32_t n) { ProbeForRead(s, n, 1); if (n > 64) return; strncpy(d, s, n); }");
    let prep = semantic_diff::audit_patch_paths(
        &old_c,
        &new_c,
        semantic_diff::PatchFocus::Security,
        16,
        None,
    )?;
    assert_eq!(prep.security_fixes_found, 1);
    assert!(
        prep.diffs[0]
            .classes
            .contains(&SecurityPatchClass::AddedProbeForReadWrite)
    );

    // 4. Wave 4.4: Bounded E-graph MBA collapse + backward crash slicing.
    let erep = vm_devirt::simplify_mba_egraph(
        "(((x ^ y) + 2 * (x & y)) ^ z) + 2 * (((x ^ y) + 2 * (x & y)) & z)",
    );
    assert_eq!(erep.status, "complete");
    assert!(erep.cost_after <= 7, "{erep:?}");

    let slice = crash_slice::slice_c_function_at_hint(
        0x140002010,
        "handle_msg",
        "void handle_msg(uint64_t user_buf, uint32_t len) {\n    uint64_t p = user_buf;\n    uint32_t x = p[len];\n}",
        Some("p[len]"),
    );
    assert!(slice.tainted_registers.iter().any(|r| r == "user_buf"));
    let _ = fs::remove_dir_all(&out_dir);
    Ok(())
}

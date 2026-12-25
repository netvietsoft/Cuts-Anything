//! End-to-End Verification Suite for Wave 12 (`Wave 12.1 -> 12.6`, `v1.1.0`):
//! Native Stripped C / C++ / Rust / Go / `.NET 9 NativeAOT` / Delphi `XE3-12` Fidelity.
//!
//! 100% synthetic & in-repo fixture inputs only.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[test]
fn wave12_1_2_c_stripped_granlund_ascii_and_plt_hygiene() {
    // 1. Generalized Granlund-Montgomery solver & ASCII sign-bias reversal.
    assert_eq!(
        cuts::native_fidelity::solve_granlund_montgomery(32, 0x9249_2493, 2, false),
        Some(7)
    );
    assert_eq!(
        cuts::native_fidelity::solve_granlund_montgomery(32, 0xcccc_cccd, 3, false),
        Some(10)
    );
    assert_eq!(
        cuts::native_fidelity::solve_granlund_montgomery(64, 0xaaaa_aaaa_aaaa_aaab, 3, false),
        Some(12)
    );
    assert!(
        cuts::native_fidelity::fold_all_magic_divisions("q = (n * 0x92492493) >> 34;")
            .contains("n / 7")
    );
    assert!(
        cuts::native_fidelity::fold_ascii_and_bit_idioms("d = (ch ^ 128) + 0xffffff50;")
            .contains("(ch - '0')")
    );
    assert!(
        cuts::native_fidelity::fold_ascii_and_bit_idioms(
            "if ((int8_t)ch <= 0x60 || (int8_t)ch > 0x66) return 0;"
        )
        .contains("ch < 'a' || ch > 'f'")
    );

    // 2. CRT / PLT / Rust Windows allocator behavioral classifier.
    assert!(cuts::crt_locator::classify_crt_function("strlen@plt", "").is_some());
    assert!(
        cuts::crt_locator::classify_crt_function(
            "sub_1020",
            "uint64_t sub_1020(void) { uint64_t local_10 = g_3fb0; return import_3fb8(); /* tail call */ }"
        )
        .is_some()
    );
    assert!(
        cuts::crt_locator::classify_crt_function(
            "sub_140001030",
            "LPVOID v1 = HeapReAlloc(GetProcessHeap(), 0, rcx - 8, 0x11);"
        )
        .is_some()
    );

    // 3. Real `parse_hex` lifted shape from `locals_gcc_O0_nodebug.elf`.
    let raw_parse_hex = r#"bool parse_hex(uint64_t rdi, uint32_t rsi, uint64_t rdx) {
    uint8_t local_15;
    uint32_t local_24, local_14, local_10, local_c;
    local_24 = rsi;
    local_14 = local_10 = 0;
    while ((int32_t)local_10 < (int32_t)local_24) {
        local_15 = *(uint8_t*)(rdi + (uint64_t)(int32_t)local_10);
        if ((int8_t)local_15 <= 0x2f || (int8_t)local_15 > 0x39) {
            if ((int8_t)local_15 <= 0x60 || (int8_t)local_15 > 0x66) return 0;
            local_c = (local_15 ^ 128) + 0xffffff29;
        } else {
            local_c = (local_15 ^ 128) + 0xffffff50;
        }
        local_14 = local_c + (local_14 << 4);
        local_10 = local_10 + 1;
    }
    *(uint32_t*)(rdx) = local_14;
    return 1;
}"#;
    let rep = cuts::decompile::clean_code::clean_c_function(
        0x1189,
        "parse_hex",
        raw_parse_hex,
        &BTreeMap::new(),
        cuts::decompile::clean_code::CleanEmitStyle::HandWritten,
    );
    let src = &rep.clean_source;
    assert!(src.contains("const char *str"), "{src}");
    assert!(src.contains("int32_t len"), "{src}");
    assert!(src.contains("uint32_t *out_val"), "{src}");
    assert!(src.contains("for (int32_t "), "{src}");
    assert!(src.contains("'0'") && src.contains("'9'"), "{src}");
    assert!(src.contains("'a'") && src.contains("'f'"), "{src}");
    assert!(src.contains("return false;"), "{src}");
    assert!(src.contains("*out_val = "), "{src}");
    assert!(src.contains("return true;"), "{src}");

    // 4. Verify `clean-emit` on `tests/fixtures/types/dwarf/locals_gcc_O0_nodebug.elf`.
    let elf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/types/dwarf/locals_gcc_O0_nodebug.elf");
    let td = cuts::oss_resolver::create_scoped_temp_dir("wave12_ce").unwrap();
    let ce_rep = cuts::project_emitter::emit_clean_project(
        &elf,
        td.path(),
        &cuts::project_emitter::CleanEmitOpts {
            style: cuts::decompile::clean_code::CleanEmitStyle::HandWritten,
            with_report: true,
            max_functions: 16,
            store_dir: Some(td.path().join("st")),
            include_crt: false,
            verify_compile: false,
        },
    )
    .expect("clean-emit elf");
    let hdr = std::fs::read_to_string(td.path().join("include/recovered_types.h")).unwrap();
    assert!(!hdr.contains("@plt"), "leaked @plt in header:\n{hdr}");
    assert!(!hdr.contains("extern uint64_t rbp;"), "{hdr}");
    assert!(!hdr.contains("extern uint64_t rsp;"), "{hdr}");
    assert!(ce_rep.fidelity_score.is_some());
}

#[test]
fn wave12_4_rust_msvc_win32_ternary_negidx_parses_in_ra_ap_parser() {
    let msvc_c = r#"
    LPVOID v1;
    if (r8 < 0x11) {
        v1 = rcx;
    } else {
        v1 = *(u64*)(rcx - 8);
    }
    sub_1404b6bb0(v2, rcx, (r9 < rdx ? r9 : rdx));
    LPVOID v3 = rcx[-1];
    return v1;
"#;
    let rs = cuts::rust_ast::lift_c_to_rust_body_with_ret(msvc_c, false);
    let wrapped = format!(
        "pub fn sample(rcx: *mut u64, rdx: u64, r8: u64, r9: u64, v2: u64) -> *mut u8 {{\n{rs}}}\n"
    );
    let chk = cuts::verify_syntax::verify_rust_source(&wrapped);
    assert!(chk.valid, "syntax errors: {:?}\n{wrapped}", chk.errors);
    assert!(!rs.contains("LPVOID"), "{rs}");
    assert!(!rs.contains(" ? "), "{rs}");
    assert!(!rs.contains("[-1]"), "{rs}");
}

#[test]
fn wave12_5_go_value_receiver_convt_fmt_sprintf_and_tampered_pclntab() {
    let sym = cuts::go_ast::parse_go_symbol("github.com/acme/svc/types.APIError.Error");
    assert_eq!(sym.package_path, "github.com/acme/svc/types");
    assert_eq!(sym.package_name, "types");
    assert_eq!(sym.receiver_type.as_deref(), Some("APIError"));
    assert!(!sym.receiver_ptr);
    assert_eq!(sym.func_name, "Error");

    let c_body = r#"
	uint128_t v3 = xmm15;
	for rsp <= *(uint64*)(r14 + 0x10) {
		v3 = unknown_xmm15_1401415f4;
	}
	uint64 v5 = runtime_convT64(v4, v1, rsp - 0x28);
	uint64 v6 = runtime_convTstring(local_30, local_38, (uint64)&g_14046b780);
	return fmt_Sprintf(&g_14050ca7d, 0x12, rsp - 0x28, 2, 2);
"#;
    let (go_body, _) = cuts::go_ast::lift_c_to_go_body(c_body, Some("APIError"));
    assert!(go_body.contains("return fmt.Sprintf("), "{go_body}");
    assert!(!go_body.contains("xmm15"), "{go_body}");
    assert!(!go_body.contains("r14 + 0x10"), "{go_body}");
    let full = format!("package types\n\nfunc (r APIError) Error() string {{\n\t{go_body}}}\n");
    let chk = cuts::verify_syntax::verify_go_source(&full);
    assert!(chk.valid, "{chk:?}\n{full}");

    // Tampered 4-byte pclntab magic must still parse structurally.
    let mut tab = vec![0u8; 256];
    tab[0..4].copy_from_slice(&0xdead_beefu32.to_le_bytes()); // tampered magic
    tab[6] = 1; // quantum
    tab[7] = 8; // ptr size
    let hdr_sz = 8u64 + 64;
    tab[8..16].copy_from_slice(&1u64.to_le_bytes()); // nfunc = 1
    tab[16..24].copy_from_slice(&0u64.to_le_bytes()); // nfiles = 0
    tab[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // textStart
    tab[32..40].copy_from_slice(&hdr_sz.to_le_bytes()); // names @ 72
    tab[40..48].copy_from_slice(&88u64.to_le_bytes()); // cu
    tab[48..56].copy_from_slice(&88u64.to_le_bytes()); // files
    tab[56..64].copy_from_slice(&88u64.to_le_bytes()); // pctab
    tab[64..72].copy_from_slice(&96u64.to_le_bytes()); // pclntable
    tab[72..82].copy_from_slice(b"main.main\0");
    // ftab row 0: entryoff=0, funcoff=16 (aligned to pointer_size=8); terminal PC=0x20
    tab[96..100].copy_from_slice(&0u32.to_le_bytes());
    tab[100..104].copy_from_slice(&16u32.to_le_bytes());
    tab[104..108].copy_from_slice(&0x20u32.to_le_bytes());
    // `_func` at 96 + 16 = 112 (44 bytes for Go120), nameOff = 0
    let parsed = cuts::go_pclntab::parse_entries_summary(&tab, 0x1000..0x2000, 16)
        .expect("magic-agnostic pclntab parse");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].1.as_deref(), Some("main.main"));
}

#[test]
fn wave12_6_dotnet9_rtr_v9_has_end_ptr_and_rehydrate_v9() {
    // Build a synthetic RTR v9.1 blob with a `!HasEndPointer` row (flags=0, end=0),
    // section 207 (DehydratedData) copying 16 zero-padded bytes to `dest_base`,
    // and section 206 (`FrozenObjectRegion`) containing a UTF-16LE string.
    let mut blob = vec![0u8; 256];
    let num_secs = 3u16;
    blob[0..4].copy_from_slice(&cuts::dotnet_aot::RTR_MAGIC.to_le_bytes());
    blob[4..6].copy_from_slice(&9u16.to_le_bytes());
    blob[6..8].copy_from_slice(&1u16.to_le_bytes());
    blob[12..14].copy_from_slice(&num_secs.to_le_bytes());
    blob[14] = 24;

    // Row 0: id=204, flags=0 (no end pointer), start=0x1000, end=0 (must NOT reject header!)
    let r0 = 16;
    blob[r0..r0 + 4].copy_from_slice(&204u32.to_le_bytes());
    blob[r0 + 8..r0 + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    blob[r0 + 16..r0 + 24].copy_from_slice(&0u64.to_le_bytes());

    // Dehydrated stream at file offset 128 (`rel0 = -128 -> dest_base = 0`).
    let s207_off = 128usize;
    let mut stream = Vec::new();
    stream.extend_from_slice(&(-128i32).to_le_bytes());
    // cmd=0 (Copy), pay=4 -> 0x20, then 4 bytes `0x11, 0x22, 0x33, 0x44`
    stream.push(4 << 3);
    stream.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    // cmd=1 (ZeroFill), pay=4 -> 0x21
    stream.push((4 << 3) | 1);
    let s207_end = s207_off + stream.len();
    blob[s207_off..s207_end].copy_from_slice(&stream);

    let r1 = 16 + 24;
    blob[r1..r1 + 4].copy_from_slice(&cuts::dotnet_aot::SEC_DEHYDRATED_DATA_V8.to_le_bytes());
    blob[r1 + 4..r1 + 8].copy_from_slice(&1u32.to_le_bytes());
    blob[r1 + 8..r1 + 16].copy_from_slice(&(s207_off as u64).to_le_bytes());
    blob[r1 + 16..r1 + 24].copy_from_slice(&(s207_end as u64).to_le_bytes());

    let r2 = 16 + 48;
    blob[r2..r2 + 4].copy_from_slice(&cuts::dotnet_aot::SEC_FROZEN_OBJECTS_V8.to_le_bytes());
    blob[r2 + 4..r2 + 8].copy_from_slice(&1u32.to_le_bytes());
    blob[r2 + 8..r2 + 16].copy_from_slice(&0u64.to_le_bytes());
    blob[r2 + 16..r2 + 24].copy_from_slice(&8u64.to_le_bytes());

    let hdr = cuts::dotnet_aot::parse_rtr_header(&blob).expect("parse v9.1 header");
    assert_eq!(hdr.major_version, 9);
    assert_eq!(hdr.sections.len(), 3);
    let (dest, hyd) =
        cuts::dotnet_aot::hydrate_dehydrated_data_v9(&blob, &hdr.sections[1]).expect("rehydrate");
    assert_eq!(dest, 0);
    assert_eq!(hyd, vec![0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0]);
    let _ = BTreeSet::<u64>::new();
}

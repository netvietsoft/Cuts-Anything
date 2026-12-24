//! End-to-end integration test for Delta-1..Delta-3:
//! - Safe-Rust PE Builder (`pe_add_section`, `pe_add_import`, `pe_rebuild_iat`)
//! - Pure Safe-Rust Authenticode (`authenticode_sign`, `inspect`, `verify`, tamper check)
//! - ELF64 `DT_NEEDED` & Mach-O 64 `LC_LOAD_DYLIB` + ad-hoc signature refresh
//! - 7-Pass Clean Hand-Written Code Emitter & Multi-File Project (`clean-emit`)

use std::collections::BTreeMap;
use std::fs;

use anyhow::Result;
use cuts::decompile::clean_code::CleanEmitStyle;
use cuts::{authenticode, elf_macho_builder, pe_builder, project_emitter};
use object::Object;

#[path = "common/mod.rs"]
mod common;
use common::Scratch;

fn make_pe64(tight_headers: bool, overlay: &[u8]) -> Vec<u8> {
    let hdr_size = if tight_headers {
        0x1B8usize
    } else {
        0x400usize
    };
    let sec_raw_off = if tight_headers {
        0x200usize
    } else {
        0x400usize
    };
    let mut pe = vec![0u8; sec_raw_off + 0x200 + overlay.len()];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
    pe[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
    let opt = 0x98usize;
    pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[opt + 60..opt + 64].copy_from_slice(&(hdr_size as u32).to_le_bytes());
    pe[opt + 70..opt + 72].copy_from_slice(&0x0040u16.to_le_bytes());
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    // Seed fake Bound Import entry
    let dd = opt + 112;
    pe[dd + 11 * 8..dd + 11 * 8 + 4].copy_from_slice(&0x300u32.to_le_bytes());
    pe[dd + 11 * 8 + 4..dd + 11 * 8 + 8].copy_from_slice(&0x20u32.to_le_bytes());
    let sec = opt + 0xF0;
    pe[sec..sec + 5].copy_from_slice(b".text");
    pe[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec + 20..sec + 24].copy_from_slice(&(sec_raw_off as u32).to_le_bytes());
    pe[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    pe[sec_raw_off] = 0xC3;
    pe[sec_raw_off + 0x200..].copy_from_slice(overlay);
    pe
}

#[test]
fn pe_builder_authenticode_elf_macho_and_clean_emit_work_end_to_end() -> Result<()> {
    let scratch = Scratch::new("delta_e2e");

    // 1. pe-add-section (--shift-headers + overlay preserved)
    let pe = make_pe64(true, b"CUTS_OVERLAY_E2E");
    let (pe_sec, srep) = pe_builder::pe_add_section(
        &pe,
        &pe_builder::AddSectionOpts {
            name: ".cuts".to_owned(),
            data: b"DATA_PAYLOAD".to_vec(),
            perms: pe_builder::SectionPerms::Rx,
            shift_headers: true,
        },
    )?;
    assert!(srep.headers_shifted);
    assert!(pe_sec.ends_with(b"CUTS_OVERLAY_E2E"));

    // 2. pe-add-import (named + ordinal, clears BOUND_IMPORT)
    let (pe_imp, irep) = pe_builder::pe_add_import(
        &pe_sec,
        &pe_builder::AddImportOpts {
            dll_name: "hook_demo.dll".to_owned(),
            functions: vec!["InitHook".to_owned(), "#7".to_owned()],
            section_name: ".cuts_im".to_owned(),
        },
    )?;
    assert!(irep.bound_import_cleared);
    assert!(
        object::File::parse(&pe_imp[..])?
            .imports()?
            .flatten()
            .any(|i| i.library() == b"hook_demo.dll")
    );

    // 3. pe-rebuild-iat (unmapped dump fix + OEP + disable ASLR)
    let mut iat_map = BTreeMap::new();
    iat_map.insert(0x1_4000_1040u64, "sys_demo.dll!Ping".to_owned());
    let (_pe_rebuilt, rrep) = pe_builder::pe_rebuild_iat(
        &pe,
        &pe_builder::RebuildIatOpts {
            iat_map,
            oep: Some(0x1_4000_1020),
            fix_unmapped_dump: true,
            disable_aslr: true,
        },
    )?;
    assert_eq!(rrep.resolved_slots, 1);
    assert_eq!(rrep.oep_address, 0x1_4000_1020);
    assert!(rrep.aslr_disabled);

    // 4. authenticode sign -> inspect -> verify -> 1-byte code & overlay tamper detection
    let (cert_pem, key_pem) = authenticode::generate_ephemeral_dev_p256_cert_pem("Cuts E2E Dev")?;
    let (signed, _srep) =
        authenticode::authenticode_sign(&pe_imp, cert_pem.as_bytes(), key_pem.as_bytes())?;
    let insp = authenticode::authenticode_inspect(&signed)?;
    assert!(insp.present && insp.certificates[0].has_code_signing_eku);
    let ok = authenticode::authenticode_verify(&signed, Some(cert_pem.as_bytes()))?;
    assert!(ok.overall_valid && ok.trust_root == "custom_pem_verified");
    let mut tampered = signed.clone();
    tampered[0x400] ^= 0xFF;
    assert!(!authenticode::authenticode_verify(&tampered, None)?.overall_valid);

    // 5. ELF64 DT_NEEDED & Mach-O 64 LC_LOAD_DYLIB + ad-hoc codesign
    let mut elf = vec![0u8; 0x300];
    elf[0..4].copy_from_slice(b"\x7FELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1; // EI_VERSION = EV_CURRENT
    elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version = EV_CURRENT
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&2u16.to_le_bytes());
    elf[64..68].copy_from_slice(&1u32.to_le_bytes());
    elf[68..72].copy_from_slice(&5u32.to_le_bytes());
    elf[96..104].copy_from_slice(&0x300u64.to_le_bytes());
    elf[104..112].copy_from_slice(&0x300u64.to_le_bytes());
    elf[120..124].copy_from_slice(&2u32.to_le_bytes());
    elf[128..136].copy_from_slice(&0x200u64.to_le_bytes());
    elf[136..144].copy_from_slice(&0x200u64.to_le_bytes());
    elf[152..160].copy_from_slice(&0x30u64.to_le_bytes());
    elf[160..168].copy_from_slice(&0x30u64.to_le_bytes());
    elf[0x200..0x208].copy_from_slice(&5u64.to_le_bytes());
    elf[0x208..0x210].copy_from_slice(&0x280u64.to_le_bytes());
    elf[0x210..0x218].copy_from_slice(&10u64.to_le_bytes());
    elf[0x218..0x220].copy_from_slice(&4u64.to_le_bytes());
    elf[0x280..0x284].copy_from_slice(b"\0ab\0");
    let (elf_out, erep) = elf_macho_builder::elf_add_needed(&elf, "libe2e.so")?;
    assert_eq!(erep.phnum, 3);
    assert!(object::File::parse(&elf_out[..]).is_ok());

    let mut macho = vec![0u8; 0x300];
    macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    macho[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
    macho[12..16].copy_from_slice(&2u32.to_le_bytes());
    macho[16..20].copy_from_slice(&1u32.to_le_bytes());
    macho[20..24].copy_from_slice(&152u32.to_le_bytes());
    macho[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    macho[36..40].copy_from_slice(&152u32.to_le_bytes());
    macho[96..100].copy_from_slice(&1u32.to_le_bytes());
    macho[104 + 48..104 + 52].copy_from_slice(&0x200u32.to_le_bytes());
    let (m_out, mrep) = elf_macho_builder::macho_add_dylib(&macho, "@rpath/libe2e.dylib", true)?;
    assert_eq!(mrep.ncmds, 3);
    assert!(m_out.windows(4).any(|w| w == 0xFADE_0CC0u32.to_be_bytes()));

    // 6. clean-emit multi-file C99 project + readability_report.json KPIs
    let messy = r#"int64_t sub_1400018a0(int64_t a1, int64_t a2) {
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
}"#;
    let messy_p = scratch.file("messy.c", messy.as_bytes());
    let out_dir = scratch.path().join("clean_proj");
    let crep = project_emitter::emit_clean_project(
        &messy_p,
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
    assert_eq!(crep.functions_emitted, 1);
    assert!(out_dir.join("include/recovered_types.h").is_file());
    assert!(out_dir.join("src/core_runtime.c").is_file());
    assert!(out_dir.join("CMakeLists.txt").is_file());
    let report_json = fs::read_to_string(out_dir.join("readability_report.json"))?;
    assert!(report_json.contains("goto_ratio"));
    let m = &crep.aggregate_metrics;
    assert!(m.goto_ratio < 0.02, "{m:?}");
    assert!(m.raw_offset_ratio < 0.05, "{m:?}");
    assert!(m.unnamed_temp_reduction >= 0.70, "{m:?}");
    assert!(m.magic_flag_symbolized >= 0.85, "{m:?}");
    assert_eq!(m.emulate_equivalence, 1.0);
    Ok(())
}

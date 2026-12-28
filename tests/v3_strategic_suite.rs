//! Synthetic end-to-end integration tests for `cuts 3.0.0` (`V3-01 .. V3-08`).
//! Zero real malware, zero proprietary fixtures, zero network calls.

use std::io::Write;
use std::path::PathBuf;

use cuts::ai_model_inspect::inspect_model_or_sbom_bytes;
use cuts::ai_query::run_ai_query;
use cuts::apple_car_nib::{inspect_nib_archive_bytes, inspect_or_unpack_assets_car};
use cuts::bv_solver::{simplify_mba_expression, solve_bv_constraints};
use cuts::electron_kit::unpack_electron_target;
use cuts::ffi_stitcher::stitch_ffi_path;
use cuts::go_resym::inspect_go_resym_bytes;
use cuts::pdb_dwarf_bridge::{decompress_dwarf_section_bytes, export_debug_types_path};
use flate2::Compression;
use flate2::write::ZlibEncoder;

fn build_synthetic_asar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut map = serde_json::Map::new();
    let mut payload = Vec::new();
    for (name, data) in files {
        let mut entry = serde_json::Map::new();
        entry.insert("size".to_owned(), serde_json::json!(data.len()));
        entry.insert(
            "offset".to_owned(),
            serde_json::json!(payload.len().to_string()),
        );
        map.insert((*name).to_owned(), serde_json::Value::Object(entry));
        payload.extend_from_slice(data);
    }
    let json = serde_json::to_vec(&serde_json::json!({ "files": map })).unwrap();
    let json_len = json.len() as u32;
    let aligned_json = (json.len() + 3) & !3;
    let inner_payload_len = (4 + aligned_json) as u32;
    let header_size = (4 + inner_payload_len) as u32;

    let mut out = Vec::new();
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&inner_payload_len.to_le_bytes());
    out.extend_from_slice(&json_len.to_le_bytes());
    out.extend_from_slice(&json);
    out.resize(out.len() + (aligned_json - json.len()), 0);
    out.extend_from_slice(&payload);
    out
}

#[test]
fn v3_01_electron_asar_webcrack_pipeline() {
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("v3_01_electron");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let pkg = br#"{"name":"demo-electron","version":"1.2.3","main":"main.js","dependencies":{"ws":"8.0.0"}}"#;
    let js =
        br#"const _0x1 = ['\x68ello', '\x77orld']; const ok = !0; const msg = _0x1[0] + _0x1[1];"#;
    let asar_bytes = build_synthetic_asar(&[("package.json", pkg), ("main.js", js)]);
    let asar_path = tmp.join("app.asar");
    std::fs::write(&asar_path, asar_bytes).unwrap();

    let out_dir = tmp.join("out");
    let rep = unpack_electron_target(&asar_path, &out_dir, 4).unwrap();
    assert_eq!(rep.status, "complete");
    assert_eq!(rep.app_name.as_deref(), Some("demo-electron"));
    assert_eq!(rep.app_version.as_deref(), Some("1.2.3"));
    assert_eq!(rep.dependencies_count, 1);
    assert_eq!(rep.asar_files_extracted, 2);
    assert!(!rep.deobfuscated_js.is_empty());
    assert!(rep.deobfuscated_js[0].string_escapes_folded >= 2);
    assert!(rep.deobfuscated_js[0].boolean_idioms_folded >= 1);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn v3_03_rustc_panic_registry_sbom_and_go_resym_non_go_guard() {
    let blob =
        b"panic at /cargo/registry/src/index.crates.io-1949cf8c6b5b557f/serde-1.0.230/src/lib.rs\0\
                 /rustc/20ddd01716a87c0fcf06ae4752d85a4abc15bcdf/library/core/src/panicking.rs\0\
                 go:itab.*fake,io.Reader\0type:*fake\0";
    let rep = inspect_model_or_sbom_bytes(blob).unwrap();
    assert_eq!(rep.status, "complete");
    assert_eq!(rep.artifact_kind, "rustc_panic_sbom");
    assert_eq!(
        rep.metadata.get("rustc_commit").map(String::as_str),
        Some("20ddd01716a87c0fcf06ae4752d85a4abc15bcdf")
    );
    let sbom = rep.sbom.unwrap();
    assert!(
        sbom.packages
            .iter()
            .any(|p| p.name == "serde" && p.version == "1.0.230")
    );

    let go = inspect_go_resym_bytes(blob, 32).unwrap();
    assert_eq!(go.status, "not_go_binary");
    assert!(
        go.types.is_empty(),
        "non-Go binary must not emit fake types[]"
    );
}

#[test]
fn v3_04_cross_layer_ffi_stitcher_handles_napi_marker() {
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("v3_04_ffi");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let addon = tmp.join("addon.dll");
    std::fs::write(&addon, b"MZ\x90\x00napi_register_module_v1\0").unwrap();
    let out_dir = tmp.join("out");
    let rep = stitch_ffi_path(&addon, Some(&out_dir), 32).unwrap();
    assert_eq!(rep.status, "complete");
    assert!(rep.ecosystems.contains(&"node_napi".to_owned()));
    assert!(out_dir.join("ffi_bridge.h").is_file());
    assert!(out_dir.join("FFI_STITCH_REPORT.md").is_file());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn v3_05_apple_assets_car_bomstore_and_nibarchive_decoder() {
    // Minimal BOMStore with 2 blocks: block 0 = CARHEADER (RATC), block 1 = CSIHeader (MTSC) + PNG.
    let mut car_hdr = vec![0u8; 64];
    car_hdr[0..4].copy_from_slice(b"RATC");
    car_hdr[4..8].copy_from_slice(&17u32.to_le_bytes()); // coreui_version
    car_hdr[8..12].copy_from_slice(&5u32.to_le_bytes()); // storage_version
    car_hdr[16..20].copy_from_slice(&1u32.to_le_bytes()); // rendition_count
    car_hdr[20..26].copy_from_slice(b"1.0.0\0");

    let mut csi = vec![0u8; 168];
    csi[0..4].copy_from_slice(b"MTSC");
    csi[12..16].copy_from_slice(&1u32.to_le_bytes()); // width=1
    csi[16..20].copy_from_slice(&1u32.to_le_bytes()); // height=1
    csi[20..24].copy_from_slice(&200u32.to_le_bytes()); // 2x
    csi[24..28].copy_from_slice(b"ARGB");
    csi[36..44].copy_from_slice(b"AppIcon\0");
    csi.extend_from_slice(
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x00IEND\xae\x42\x60\x82",
    );

    let mut bom = vec![0u8; 32];
    let b0_off = bom.len() as u32;
    bom.extend_from_slice(&car_hdr);
    let b1_off = bom.len() as u32;
    bom.extend_from_slice(&csi);

    let idx_off = bom.len() as u32;
    bom.extend_from_slice(&2u32.to_be_bytes());
    bom.extend_from_slice(&b0_off.to_be_bytes());
    bom.extend_from_slice(&(car_hdr.len() as u32).to_be_bytes());
    bom.extend_from_slice(&b1_off.to_be_bytes());
    bom.extend_from_slice(&(csi.len() as u32).to_be_bytes());
    let idx_len = (bom.len() as u32) - idx_off;

    let vars_off = bom.len() as u32;
    bom.extend_from_slice(&1u32.to_be_bytes());
    bom.extend_from_slice(&0u32.to_be_bytes()); // block 0
    bom.push(9);
    bom.extend_from_slice(b"CARHEADER");
    let vars_len = (bom.len() as u32) - vars_off;

    bom[0..8].copy_from_slice(b"BOMStore");
    bom[8..12].copy_from_slice(&1u32.to_be_bytes());
    bom[12..16].copy_from_slice(&2u32.to_be_bytes());
    bom[16..20].copy_from_slice(&idx_off.to_be_bytes());
    bom[20..24].copy_from_slice(&idx_len.to_be_bytes());
    bom[24..28].copy_from_slice(&vars_off.to_be_bytes());
    bom[28..32].copy_from_slice(&vars_len.to_be_bytes());

    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("v3_05_car");
    let _ = std::fs::remove_dir_all(&tmp);
    let rep = inspect_or_unpack_assets_car(&bom, Some(&tmp)).unwrap();
    assert_eq!(rep.status, "complete");
    assert_eq!(rep.header.unwrap().main_version, "1.0.0");
    assert_eq!(rep.renditions_found, 1);
    assert_eq!(rep.exported_count, 1);
    assert!(tmp.join("AppIcon_2x.png").is_file());

    // Minimal NIBArchive header + 1 key + 1 class
    let mut nib = vec![0u8; 50];
    nib[0..10].copy_from_slice(b"NIBArchive");
    nib[10..14].copy_from_slice(&1u32.to_le_bytes());
    nib[14..18].copy_from_slice(&9u32.to_le_bytes());
    nib[26..30].copy_from_slice(&1u32.to_le_bytes()); // key_count=1
    let key_off = nib.len() as u32;
    nib[30..34].copy_from_slice(&key_off.to_le_bytes());
    let key = b"UIDelegate";
    nib.push(0x80 | key.len() as u8);
    nib.extend_from_slice(key);
    nib[42..46].copy_from_slice(&1u32.to_le_bytes()); // class_count=1
    let cls_off = nib.len() as u32;
    nib[46..50].copy_from_slice(&cls_off.to_le_bytes());
    let cls = b"UIViewController";
    nib.push(0x80 | cls.len() as u8);
    nib.push(0x80); // 0 extra u32s
    nib.extend_from_slice(cls);

    let nrep = inspect_nib_archive_bytes(&nib).unwrap();
    assert_eq!(nrep.keys, vec!["UIDelegate"]);
    assert_eq!(nrep.classes, vec!["UIViewController"]);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn v3_06_compressed_dwarf_zdebug_decompression_and_header_bridge() {
    let payload = b"SYNTHETIC_DWARF_SECTION_DATA";
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(payload).unwrap();
    let z = enc.finish().unwrap();
    let mut zdebug = Vec::new();
    zdebug.extend_from_slice(b"ZLIB");
    zdebug.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    zdebug.extend_from_slice(&z);
    let dec = decompress_dwarf_section_bytes(".zdebug_info", &zdebug, 0).unwrap();
    assert_eq!(dec.as_slice(), payload);

    // Ensure non-debug PE without sidecar PDB reports clean error rather than panicking.
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("v3_06_pdb");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let pe = tmp.join("nodbg.exe");
    std::fs::write(&pe, b"MZ\x90\x00dummy").unwrap();
    assert!(export_debug_types_path(&pe, None, 64).is_err());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn v3_07_mba_4var_polynomial_and_bitvector_constraint_solver() {
    let r1 = simplify_mba_expression("(x ^ y) + 2 * (x & y)", 64).unwrap();
    assert!(r1.verified_64bit);
    assert_eq!(r1.simplified, "x + y");

    let r2 = simplify_mba_expression("(x | y) + (x & y) + (z ^ w) + 2 * (z & w)", 64).unwrap();
    assert!(r2.verified_64bit);
    assert_eq!(r2.simplified, "w + x + y + z");

    let r3 = simplify_mba_expression("(x & y) * (x | y) + (x & ~y) * (~x & y)", 64).unwrap();
    assert!(r3.verified_64bit);
    assert_eq!(r3.simplified, "x * y");

    let sat = solve_bv_constraints(
        "(x ^ 0xdeadbeef) == 0x12345678 && (y + x) == 0xffffffff00000000",
        64,
    )
    .unwrap();
    assert_eq!(sat.status, "sat");
    let x = u64::from_str_radix(sat.model["x"].trim_start_matches("0x"), 16).unwrap();
    let y = u64::from_str_radix(sat.model["y"].trim_start_matches("0x"), 16).unwrap();
    assert_eq!(x ^ 0xdead_beef, 0x1234_5678);
    assert_eq!(y.wrapping_add(x), 0xffff_ffff_0000_0000);

    let unsat_mba = solve_bv_constraints("((x ^ y) + 2 * (x & y)) != (x + y)", 64).unwrap();
    assert_eq!(unsat_mba.status, "unsat");

    let unsat_mask = solve_bv_constraints("(x & 0xff) == 0x200", 64).unwrap();
    assert_eq!(unsat_mask.status, "unsat");
}

#[test]
fn v3_08_ai_query_solve_and_mba_envelope() {
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("v3_08_aiq");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let bin = tmp.join("dummy.bin");
    std::fs::write(&bin, b"AAAA").unwrap();

    let env_solve = run_ai_query(&bin, "solve (x ^ 0xaa) == 0x55", None).unwrap();
    assert_eq!(env_solve.address_or_id, "sat");
    assert!(env_solve.summary_lines.iter().any(|l| l.contains("0xff")));

    let env_mba = run_ai_query(&bin, "mba (x ^ y) + 2 * (x & y)", None).unwrap();
    assert!(env_mba.summary_lines.iter().any(|l| l.contains("x + y")));
    let _ = std::fs::remove_dir_all(&tmp);
}

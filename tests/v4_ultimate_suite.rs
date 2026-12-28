//! Synthetic end-to-end tests for Cuts Anything v4.0 Ultimate Suite (`V4-02 .. V4-09`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use cuts::apple_car_nib::inspect_or_unpack_assets_car;
use cuts::decompile::clean_code::{CleanEmitStyle, clean_c_function};
use cuts::ffi_stitcher::{FfiStitchOptions, stitch_ffi_path_with_opts};
use cuts::harness_gen::generate_harness;
use cuts::js_deobf_unpack::deobfuscate_and_unpack_js;
use cuts::semantic_diff::diff_artifacts_semantic;
use cuts::struct_synth::synthesize_structs_path;
use cuts::wxapkg::unpack_wxapkg_bytes;

fn unique_tmp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "cuts_v4_test_{label}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_synthetic_bom_car_with_celm(
    width: u32,
    height: u32,
    pf: &[u8; 4],
    celm_body: &[u8],
) -> Vec<u8> {
    let mut csi = Vec::new();
    csi.extend_from_slice(b"MTSC");
    csi.extend_from_slice(&1u32.to_le_bytes()); // version
    csi.extend_from_slice(&0u32.to_le_bytes()); // flags
    csi.extend_from_slice(&width.to_le_bytes());
    csi.extend_from_slice(&height.to_le_bytes());
    csi.extend_from_slice(&200u32.to_le_bytes()); // 2x
    csi.extend_from_slice(pf);
    csi.extend_from_slice(&0u32.to_le_bytes()); // colorspace
    csi.extend_from_slice(&12u16.to_le_bytes()); // layout
    csi.extend_from_slice(&0u16.to_le_bytes());
    let mut name = b"hero_icon".to_vec();
    name.resize(128, 0);
    csi.extend_from_slice(&name);
    csi.extend_from_slice(b"MLEC");
    csi.extend_from_slice(&1u32.to_le_bytes()); // version
    csi.extend_from_slice(&4u32.to_le_bytes()); // comp hint (lzfse)
    csi.extend_from_slice(&(celm_body.len() as u32).to_le_bytes());
    csi.extend_from_slice(celm_body);

    let mut carhdr = Vec::new();
    carhdr.extend_from_slice(b"RATC");
    carhdr.extend_from_slice(&17u32.to_le_bytes());
    carhdr.extend_from_slice(&17u32.to_le_bytes());
    carhdr.extend_from_slice(&0u32.to_le_bytes());
    carhdr.extend_from_slice(&1u32.to_le_bytes());
    carhdr.extend_from_slice(b"CoreUI-Synthetic\0");

    let mut buf = vec![0u8; 512];
    buf[0..8].copy_from_slice(b"BOMStore");
    buf[8..12].copy_from_slice(&1u32.to_be_bytes());
    buf[12..16].copy_from_slice(&2u32.to_be_bytes());

    let hdr_off = buf.len() as u32;
    buf.extend_from_slice(&carhdr);
    let csi_off = buf.len() as u32;
    buf.extend_from_slice(&csi);

    let idx_off = buf.len() as u32;
    buf.extend_from_slice(&2u32.to_be_bytes());
    buf.extend_from_slice(&hdr_off.to_be_bytes());
    buf.extend_from_slice(&(carhdr.len() as u32).to_be_bytes());
    buf.extend_from_slice(&csi_off.to_be_bytes());
    buf.extend_from_slice(&(csi.len() as u32).to_be_bytes());
    let idx_len = (buf.len() as u32) - idx_off;

    let vars_off = buf.len() as u32;
    buf.extend_from_slice(&1u32.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes());
    buf.push(9);
    buf.extend_from_slice(b"CARHEADER");
    let vars_len = (buf.len() as u32) - vars_off;

    buf[16..20].copy_from_slice(&idx_off.to_be_bytes());
    buf[20..24].copy_from_slice(&idx_len.to_be_bytes());
    buf[24..28].copy_from_slice(&vars_off.to_be_bytes());
    buf[28..32].copy_from_slice(&vars_len.to_be_bytes());
    buf
}

fn build_synthetic_wxapkg(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut index = Vec::new();
    index.extend_from_slice(&(files.len() as u32).to_be_bytes());
    let idx_entries_size: usize = files.iter().map(|(n, _)| 4 + n.len() + 8).sum();
    let base_offset = 14 + 4 + idx_entries_size;
    let mut body = Vec::new();
    for (name, data) in files {
        index.extend_from_slice(&(name.len() as u32).to_be_bytes());
        index.extend_from_slice(name.as_bytes());
        index.extend_from_slice(&((base_offset + body.len()) as u32).to_be_bytes());
        index.extend_from_slice(&(data.len() as u32).to_be_bytes());
        body.extend_from_slice(data);
    }
    let mut out = Vec::new();
    out.push(0xBE);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&(index.len() as u32).to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.push(0xED);
    out.extend_from_slice(&index);
    out.extend_from_slice(&body);
    out
}

#[test]
fn v4_02_ffi_stitch_options_handle_empty_and_ad_filter() {
    let dir = unique_tmp_dir("ffi");
    let dummy_so = dir.join("libdummy.so");
    fs::write(&dummy_so, b"\x7fELFnot_a_real_elf_body").unwrap();
    let opts = FfiStitchOptions {
        limit: 16,
        app_only: true,
        decompile_bodies: true,
    };
    let rep = stitch_ffi_path_with_opts(&dummy_so, Some(&dir.join("out")), &opts).unwrap();
    assert_eq!(rep.status, "no_ffi_bindings_found");
    assert_eq!(rep.total_bindings, 0);
    assert!(dir.join("out/ffi_bridge.h").is_file());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v4_03_clean_code_prunes_unsat_opaque_branch_and_simplifies_mba() {
    let raw = "\
uint64_t check_opaque(uint64_t x, uint64_t y) {
    if (x == 1 && x == 2) {
        return 0xdead;
    } else {
        uint64_t z = (x ^ y) + 2 * (x & y);
        return z;
    }
}
";
    let rep = clean_c_function(
        0x401000,
        "check_opaque",
        raw,
        &BTreeMap::new(),
        CleanEmitStyle::HandWritten,
    );
    assert!(
        rep.metrics.opaque_branches_pruned >= 1,
        "expected unsat opaque branch to be pruned: {:?}",
        rep.metrics
    );
    assert!(
        !rep.clean_source.contains("0xdead"),
        "dead branch leaked into clean_source:\n{}",
        rep.clean_source
    );
}

#[test]
fn v4_04_apple_car_celm_lzfse_roundtrip_to_png() {
    // 2x2 BGRA image (16 bytes -> compress with lzfse_rust; larger buffer ensures bvx2/bvxn framing).
    let w = 16u32;
    let h = 16u32;
    let mut bgra = Vec::with_capacity((w * h * 4) as usize);
    for i in 0..(w * h) {
        bgra.extend_from_slice(&[(i & 0xff) as u8, 0x80, 0x40, 0xff]);
    }
    let mut compressed = Vec::new();
    lzfse_rust::encode_bytes(&bgra, &mut compressed).unwrap();
    let car = build_synthetic_bom_car_with_celm(w, h, b"BGRA", &compressed);
    let out_dir = unique_tmp_dir("car_lzfse");
    let rep = inspect_or_unpack_assets_car(&car, Some(&out_dir)).unwrap();
    assert_eq!(rep.renditions_found, 1);
    assert_eq!(rep.exported_count, 1);
    let kind = rep.renditions[0].payload_kind;
    assert!(
        kind == "celm_lzfse_to_png" || kind == "celm_lzvn_to_png",
        "unexpected payload_kind: {kind}"
    );
    let exported = rep.renditions[0].exported_file.as_ref().unwrap();
    let png_bytes = fs::read(exported).unwrap();
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn v4_05_js_inline_sourcemap_and_webpack_chunk_push() {
    let sm = r#"{"version":3,"sources":["webpack:///../src/secret_mod.ts"],"sourcesContent":["export const answer = 42;\n"]}"#;
    let b64 = base64::engine::general_purpose::STANDARD.encode(sm.as_bytes());
    let bundle = format!(
        "(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{{101:(e,t,r)=>{{const d=__webpack_require__(202);return d;}},202:(e)=>{{return 9;}}}}]);\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,{b64}\n"
    );
    let out_dir = unique_tmp_dir("js_sm");
    let rep = deobfuscate_and_unpack_js(&bundle, Some(&out_dir)).unwrap();
    assert_eq!(rep.bundle_kind, "webpack");
    assert_eq!(rep.sourcemap_files_recovered, 1);
    assert!(out_dir.join("sourcemap_src/src/secret_mod.ts").is_file());
    let mod_101 = fs::read_to_string(out_dir.join("module_101.js")).unwrap();
    assert!(
        mod_101.contains("// Imported modules: 202"),
        "missing import comment in module_101.js: {mod_101}"
    );
    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn v4_06_struct_synth_cross_call_merge_and_padding() {
    let dir = unique_tmp_dir("struct_synth");
    let src = dir.join("sample.c");
    fs::write(
        &src,
        "void helper(void *obj) {\n\
             *(uint64_t *)(obj + 0x10) = 1;\n\
         }\n\
         void caller(void *ctx) {\n\
             *(uint32_t *)(ctx + 0x0) = 7;\n\
             helper(ctx);\n\
         }\n",
    )
    .unwrap();
    let rep = synthesize_structs_path(&src, Some(&dir.join("out")), 16).unwrap();
    assert!(rep.cross_call_merges >= 1);
    assert!(rep.structs_synthesized >= 1);
    let header = fs::read_to_string(dir.join("out/synthesized_structs.h")).unwrap();
    assert!(header.contains("_pad_0x4"));
    assert!(header.contains("field_0x10"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v4_07_semantic_diff_flags_security_tags() {
    let dir = unique_tmp_dir("sem_diff");
    let old_f = dir.join("old.c");
    let new_f = dir.join("new.c");
    fs::write(
        &old_f,
        "int verify_token(const char *t) {\n    return 1;\n}\n",
    )
    .unwrap();
    fs::write(
        &new_f,
        "int verify_token(const char *t) {\n    if (!t || strlen(t) > 64) return 0;\n    return check_hmac(t);\n}\n",
    )
    .unwrap();
    let rep = diff_artifacts_semantic(&old_f, &new_f, Some(&dir.join("out"))).unwrap();
    assert_eq!(rep.modified_count, 1);
    assert!(rep.security_flagged_count >= 1);
    assert!(dir.join("out/changes.diff").is_file());
    assert!(dir.join("out/SEMANTIC_PATCH_DIFF.md").is_file());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v4_08_wxapkg_plain_unpack_and_v1mmwx_encrypted_honest() {
    let dir = unique_tmp_dir("wxapkg");
    let cfg = br#"{"entryPagePath":"pages/home.html","pages":["pages/home.html","pages/about.html"],"subPackages":[{"root":"sub"}]}"#;
    let js = br#"var _0x1 = ['hello']; function f(){ return !0; }"#;
    let pkg = build_synthetic_wxapkg(&[("/app-config.json", cfg), ("/app.js", js)]);
    let rep = unpack_wxapkg_bytes(&pkg, Some(&dir.join("unpacked"))).unwrap();
    assert_eq!(rep.status, "complete");
    assert!(!rep.encrypted);
    assert_eq!(rep.file_count, 2);
    assert_eq!(rep.entry_page.as_deref(), Some("pages/home.html"));
    assert_eq!(rep.subpackages_count, 1);
    assert_eq!(rep.js_deobfuscated_count, 1);

    let enc = b"V1MMWX0123456789abcdef";
    let erep = unpack_wxapkg_bytes(enc, None).unwrap();
    assert_eq!(erep.status, "encrypted");
    assert!(erep.encrypted);
    assert_eq!(erep.file_count, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v4_09_harness_gen_c_and_rust() {
    let dir = unique_tmp_dir("harness");
    let src = dir.join("calc.c");
    fs::write(
        &src,
        "uint64_t mix_val(uint64_t a, uint64_t b) { return a ^ b; }\n",
    )
    .unwrap();
    let rep_c = generate_harness(&src, &dir.join("out_c"), "c", None).unwrap();
    assert_eq!(rep_c.language, "c");
    assert_eq!(rep_c.vector_count, 16);
    assert!(dir.join("out_c/CMakeLists.txt").is_file());
    assert!(dir.join("out_c/target_fn.c").is_file());
    assert!(dir.join("out_c/verify_runner.c").is_file());

    let rep_rs = generate_harness(&src, &dir.join("out_rs"), "rust", None).unwrap();
    assert_eq!(rep_rs.language, "rust");
    assert_eq!(rep_rs.vector_count, 16);
    assert!(dir.join("out_rs/Cargo.toml").is_file());
    assert!(dir.join("out_rs/src/lib.rs").is_file());
    assert!(dir.join("out_rs/tests/vectors.rs").is_file());
    let _ = fs::remove_dir_all(&dir);
}

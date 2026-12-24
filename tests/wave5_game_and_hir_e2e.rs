//! End-to-end integration test for Wave 5 (`Wave 5.1 -> Wave 5.4`):
//! - Wave 5.1: Split `.xapk` virtual merger (`axml-dump` + `il2cpp_recover` with decoy
//!             `global-metadata.dat` skipped & `word_add_k_mod256` v30 de-obfuscation).
//! - Wave 5.2: Multi-ISA ARM32 stack-frame cleanup (`arm_r13`) + `clean-emit --verify-compile`.
//! - Wave 5.3: Schema-less Google FlatBuffers `.bytes` -> `.fbs` + `.json` recovery &
//!             Unity Addressables `catalog.json` key/bucket/entry decoding.
//! - Wave 5.4: Direct `rust-ast` lifting for complex stack/128-bit/continuation bodies
//!             (`ra_ap_parser` 0 errors, native body) + global `SharedLayout_<N>` struct dedup.

use std::collections::BTreeSet;
use std::io::{Cursor, Write};

use anyhow::Result;
use cuts::{
    decompile::{clean_code::CleanEmitStyle, whole_program_types},
    flatbuffers_recover, il2cpp, project_emitter, rust_ast, split_apk, unity_addressables,
    verify_syntax,
};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

#[path = "common/mod.rs"]
mod common;
use common::Scratch;

fn make_zip(items: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        let opt = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for (n, data) in items {
            zw.start_file(*n, opt).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    buf.into_inner()
}

fn build_obfuscated_v30_metadata() -> Vec<u8> {
    let strings = b"\0DemoGame.dll\0DemoNS\0PlayerCtrl\0Move\0p0\0\0\0";
    // offsets: DemoGame.dll=1, DemoNS=14, PlayerCtrl=21, Move=32, p0=37
    let hdr_sz = 0x100usize;
    let sl_off = hdr_sz;
    let sld_off = sl_off + 8;
    let sld = b"hi\0\0";
    let str_off = sld_off + sld.len();
    let methods_off = str_off + strings.len();
    // stride 32 method record (v30): nameIdx(0)=32, declType(4)=0, retType(8)=0, paramStart(12)=0, generic(16)=0, token(20)=0x06000001, flags(24)=0, iflags(26)=0, slot(28)=0, paramCnt(30)=1
    let mut meth = [0u8; 32];
    meth[0..4].copy_from_slice(&32u32.to_le_bytes());
    meth[20..24].copy_from_slice(&0x0600_0001u32.to_le_bytes());
    meth[30..32].copy_from_slice(&1u16.to_le_bytes());
    let params_off = methods_off + meth.len();
    let mut param = [0u8; 12];
    param[0..4].copy_from_slice(&37u32.to_le_bytes());
    let types_off = params_off + param.len();
    // stride 88 type record: nameIdx(0)=21, nsIdx(4)=14, methodStart(0x24)=0, methodCnt(88-24=64)=1
    let mut ty = [0u8; 88];
    ty[0..4].copy_from_slice(&21u32.to_le_bytes());
    ty[4..8].copy_from_slice(&14u32.to_le_bytes());
    ty[0x24..0x28].copy_from_slice(&0u32.to_le_bytes());
    ty[64..66].copy_from_slice(&1u16.to_le_bytes());
    let images_off = types_off + ty.len();
    // stride 40 image record: nameIdx(0)=1, typeStart(8)=0, typeCnt(12)=1
    let mut img = [0u8; 40];
    img[0..4].copy_from_slice(&1u32.to_le_bytes());
    img[8..12].copy_from_slice(&0u32.to_le_bytes());
    img[12..16].copy_from_slice(&1u32.to_le_bytes());
    let total = (images_off + img.len() + 3) & !3;

    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(&il2cpp::METADATA_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&30u32.to_le_bytes());
    let put = |b: &mut [u8], o: usize, val: usize, sz: usize| {
        b[o..o + 4].copy_from_slice(&(val as u32).to_le_bytes());
        b[o + 4..o + 8].copy_from_slice(&(sz as u32).to_le_bytes());
    };
    put(&mut out, 0x08, sl_off, 8);
    put(&mut out, 0x10, sld_off, sld.len());
    put(&mut out, 0x18, str_off, strings.len());
    put(&mut out, 0x30, methods_off, meth.len());
    put(&mut out, 0x58, params_off, param.len());
    put(&mut out, 0xa0, types_off, ty.len());
    put(&mut out, 0xa8, images_off, img.len());
    out[sl_off..sl_off + 4].copy_from_slice(&2u32.to_le_bytes());
    out[sld_off..sld_off + sld.len()].copy_from_slice(sld);
    out[str_off..str_off + strings.len()].copy_from_slice(strings);
    out[methods_off..methods_off + meth.len()].copy_from_slice(&meth);
    out[params_off..params_off + param.len()].copy_from_slice(&param);
    out[types_off..types_off + ty.len()].copy_from_slice(&ty);
    out[images_off..images_off + img.len()].copy_from_slice(&img);

    // Apply commercial `u[k] = u[k].wrapping_sub((k & 0xFF) as u32)` for k >= 2.
    for k in 2..(out.len() / 4) {
        let off = k * 4;
        let v = u32::from_le_bytes([out[off], out[off + 1], out[off + 2], out[off + 3]]);
        let enc = v.wrapping_sub((k & 0xFF) as u32);
        out[off..off + 4].copy_from_slice(&enc.to_le_bytes());
    }
    out
}

#[test]
fn wave5_split_apk_il2cpp_v30_arm_clean_flatbuffers_and_hir_rust_e2e() -> Result<()> {
    let scratch = Scratch::new("wave5_e2e");

    // 1. Wave 5.1: Split `.xapk` with headerless decoy + disguised shifted v30 metadata.
    let real_meta = build_obfuscated_v30_metadata();
    let base_apk = make_zip(&[
        ("AndroidManifest.xml", b"AXML_PLACEHOLDER"),
        ("classes.dex", b"dex\n035\0"),
        (
            "assets/bin/Data/Managed/Metadata/global-metadata.dat",
            &[0x0c, 0xba, 0xa8, 0x00],
        ),
        (
            "assets/bin/Data/Managed/Resources/System.Memory.dll-resources.dat",
            &real_meta,
        ),
    ]);
    let arm_apk = make_zip(&[("lib/armeabi-v7a/libil2cpp.so", b"\x7fELF")]);
    let xapk_bytes = make_zip(&[
        (
            "manifest.json",
            br#"{"package_name":"com.demo.wave5","version_name":"2.0.0"}"#,
        ),
        ("base.apk", &base_apk),
        ("config.armeabi_v7a.apk", &arm_apk),
    ]);
    let xapk_p = scratch.file("sample_game.xapk", &xapk_bytes);
    let srep = split_apk::inspect_split_apk(&xapk_p)?;
    assert_eq!(srep.package_name.as_deref(), Some("com.demo.wave5"));
    assert_eq!(srep.abis, vec!["armeabi-v7a"]);
    let irep = il2cpp::recover_il2cpp_from_path(&xapk_p, None, None)?;
    assert_eq!(irep.transform_applied, "word_add_k_mod256");
    assert_eq!(irep.metadata_version, 30);
    assert_eq!(irep.type_count, 1);
    assert_eq!(irep.method_count, 1);

    // 2. Wave 5.2: Multi-ISA ARM32 stack-frame cleanup & GCC C99 gate.
    let arm_c = scratch.file(
        "arm_jni.c",
        br#"uint32_t Java_demo_Check(uint32_t arm_r0, uint32_t arm_r1, uint32_t arm_r2) {
    *(uint32_t*)(arm_r13 - 8) = arm_r7;
    if (arm_r2 == 0x3f3) return arm_r0;
    return arm_r1;
}"#,
    );
    let out_dir = scratch.path().join("clean_arm");
    let crep = project_emitter::emit_clean_project(
        &arm_c,
        &out_dir,
        &project_emitter::CleanEmitOpts {
            style: CleanEmitStyle::HandWritten,
            with_report: false,
            max_functions: 8,
            store_dir: None,
            include_crt: false,
            verify_compile: true,
        },
    )?;
    let cc = crep.compile_check.expect("verify_compile enabled");
    assert!(cc.valid, "ARM32 C99 check failed: {cc:?}");
    let _ = std::fs::remove_dir_all(&out_dir);

    // 3. Wave 5.3: FlatBuffers `.bytes` recovery + Addressables decoding.
    let mut fb = vec![0u8; 0x28];
    fb[0..4].copy_from_slice(&0x10u32.to_le_bytes());
    fb[4..6].copy_from_slice(&10u16.to_le_bytes());
    fb[6..8].copy_from_slice(&12u16.to_le_bytes());
    fb[8..10].copy_from_slice(&4u16.to_le_bytes());
    fb[10..12].copy_from_slice(&8u16.to_le_bytes());
    fb[0x10..0x14].copy_from_slice(&12i32.to_le_bytes());
    fb[0x14..0x18].copy_from_slice(&99i32.to_le_bytes());
    fb[0x18..0x1C].copy_from_slice(&4u32.to_le_bytes());
    fb[0x1C..0x20].copy_from_slice(&3u32.to_le_bytes());
    fb[0x20..0x24].copy_from_slice(b"ok!\0");
    let fb_p = scratch.file("id_99.bytes", &fb);
    let frep = flatbuffers_recover::recover_flatbuffers_path(&fb_p, None, 8)?;
    assert_eq!(frep.files_decoded, 1);
    assert_eq!(frep.items[0].root_json["field_1"], "ok!");

    let cat_json = serde_json::json!({
        "m_LocatorId": "Wave5",
        "m_InternalIds": ["assets/aa/a.bundle"],
        "m_ProviderIds": ["AssetBundleProvider"],
        "m_resourceTypes": [{"m_ClassName": "UnityEngine.TextAsset"}],
        "m_KeyDataString": "",
        "m_BucketDataString": "",
        "m_EntryDataString": ""
    });
    let arep =
        unity_addressables::parse_addressables_catalog_bytes(&serde_json::to_vec(&cat_json)?, 10)?;
    assert_eq!(arep.internal_ids_count, 1);

    // 4. Wave 5.4: Global `struct s_*` dedup & Rust 128-bit/array/comma-decl lifting.
    let f1 = whole_program_types::extract_raw_c_function(
        0x1000,
        "sub_1000",
        "struct s_1000_1 {\n    uint64_t field_0;\n    uint64_t field_8;\n};\nvoid sub_1000(void) { return; }",
    );
    let f2 = whole_program_types::extract_raw_c_function(
        0x2000,
        "sub_2000",
        "struct s_2000_1 {\n    uint64_t field_0;\n    uint64_t field_8;\n};\nvoid sub_2000(void) { return; }",
    );
    let mut fs_vec = vec![f1, f2];
    let (dedup, _, _, wrep) =
        whole_program_types::solve_whole_program_types(&mut fs_vec, &BTreeSet::new());
    assert_eq!(wrep.structs_unified, 1);
    assert_eq!(wrep.structs_deduplicated, 1);
    assert!(dedup.values().any(|v| v.contains("struct SharedLayout_1")));

    let lifted = rust_ast::lift_c_to_rust_body_with_ret(
        "uint64_t a, b;\nuint8_t buf[0x20]; /* stack */\nuint128_t *p = rdx;\n*(uint128_t*)(rsp - 0x20) = 0;\nreturn a;",
        false,
    );
    let full_rs = format!("pub fn demo(rdx: u64) -> u64 {{\nlet rsp: u64 = 0;\n{lifted}}}\n");
    let rchk = verify_syntax::verify_rust_source(&full_rs);
    assert!(rchk.valid, "Rust 2024 parse failed: {rchk:?}\n{full_rs}");
    Ok(())
}

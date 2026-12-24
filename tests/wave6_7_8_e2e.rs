//! End-to-end integration tests for Waves 6, 7, and 8 (`v0.5.0 -> v0.8.0`).
//! 100% synthetic neutral fixtures — zero real proprietary names or external paths.

use std::io::{Cursor, Write};

use anyhow::Result;
use cuts::{
    aab_proto, android_axml, android_components, asar, csharp_ast, desktop_installer, hermes,
    il2cpp, js_vm, node_sea_pkg, oss_resolver::OssPolicy, protocol_schema, split_apk,
    verify_syntax, web_components, xamarin_blob,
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
        for (name, data) in items {
            zw.start_file(*name, opt).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    buf.into_inner()
}

fn push_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn push_ld(out: &mut Vec<u8>, field_num: u64, payload: &[u8]) {
    push_varint(out, (field_num << 3) | 2);
    push_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

fn build_synthetic_pb_manifest(pkg: &str, ver: &str) -> Vec<u8> {
    let mut a_pkg = Vec::new();
    push_ld(&mut a_pkg, 2, b"package");
    push_ld(&mut a_pkg, 3, pkg.as_bytes());

    let mut a_ver = Vec::new();
    push_ld(&mut a_ver, 1, b"http://schemas.android.com/apk/res/android");
    push_ld(&mut a_ver, 2, b"versionName");
    push_ld(&mut a_ver, 3, ver.as_bytes());

    let mut el = Vec::new();
    push_ld(&mut el, 3, b"manifest");
    push_ld(&mut el, 4, &a_pkg);
    push_ld(&mut el, 4, &a_ver);

    let mut node = Vec::new();
    push_ld(&mut node, 1, &el);
    node
}

fn build_synthetic_pb_resources(pkg: &str, str_key: &str, str_val: &str) -> Vec<u8> {
    let mut item = Vec::new();
    push_ld(&mut item, 2, str_val.as_bytes()); // Item.str = 2 (raw/str)
    let mut val = Vec::new();
    push_ld(&mut val, 1, &item);
    let mut cv = Vec::new();
    push_ld(&mut cv, 2, &val);
    let mut eid = Vec::new();
    push_varint(&mut eid, 1 << 3);
    push_varint(&mut eid, 1);
    let mut entry = Vec::new();
    push_ld(&mut entry, 1, &eid);
    push_ld(&mut entry, 2, str_key.as_bytes());
    push_ld(&mut entry, 5, &cv);
    let mut tid = Vec::new();
    push_varint(&mut tid, 1 << 3);
    push_varint(&mut tid, 1);
    let mut ty = Vec::new();
    push_ld(&mut ty, 1, &tid);
    push_ld(&mut ty, 2, b"string");
    push_ld(&mut ty, 3, &entry);
    let mut pid = Vec::new();
    push_varint(&mut pid, 1 << 3);
    push_varint(&mut pid, 0x7f);
    let mut p = Vec::new();
    push_ld(&mut p, 1, &pid);
    push_ld(&mut p, 2, pkg.as_bytes());
    push_ld(&mut p, 3, &ty);
    let mut table = Vec::new();
    push_ld(&mut table, 2, &p);
    table
}

fn build_sample_asar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut data_buf = Vec::new();
    let mut root_map = serde_json::Map::new();
    for (rel, bytes) in files {
        let parts: Vec<&str> = rel.split('/').collect();
        let mut cur = &mut root_map;
        for dir in &parts[..parts.len() - 1] {
            let entry = cur
                .entry((*dir).to_owned())
                .or_insert_with(|| serde_json::json!({ "files": {} }));
            cur = entry
                .as_object_mut()
                .unwrap()
                .get_mut("files")
                .unwrap()
                .as_object_mut()
                .unwrap();
        }
        let off = data_buf.len();
        data_buf.extend_from_slice(bytes);
        cur.insert(
            parts.last().unwrap().to_string(),
            serde_json::json!({
                "size": bytes.len() as u64,
                "offset": off.to_string(),
            }),
        );
    }
    let json = serde_json::to_vec(&serde_json::json!({ "files": root_map })).unwrap();
    let pad = (4 - (json.len() % 4)) % 4;
    let inner_payload = 4 + json.len() + pad;
    let header_size = 4 + inner_payload;
    let mut out = Vec::new();
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&(header_size as u32).to_le_bytes());
    out.extend_from_slice(&(inner_payload as u32).to_le_bytes());
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(&json);
    out.resize(out.len() + pad, 0);
    out.extend_from_slice(&data_buf);
    out
}

fn lz4_encode_literals_only(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut len = raw.len();
    if len < 15 {
        out.push((len as u8) << 4);
    } else {
        out.push(0xf0);
        len -= 15;
        while len >= 255 {
            out.push(255);
            len -= 255;
        }
        out.push(len as u8);
    }
    out.extend_from_slice(raw);
    out
}

fn build_synthetic_xaba_with_xalz(dll_name: &str, payload: &[u8]) -> Vec<u8> {
    let lz4 = lz4_encode_literals_only(payload);
    let mut xalz = Vec::with_capacity(12 + lz4.len());
    xalz.extend_from_slice(xamarin_blob::XALZ_MAGIC);
    xalz.extend_from_slice(&0u32.to_le_bytes());
    xalz.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    xalz.extend_from_slice(&lz4);

    let desc_size = 24usize;
    let names_off = 20 + desc_size;
    let name_bytes = format!("{dll_name}\0").into_bytes();
    let data_off = names_off + name_bytes.len();

    let mut blob = Vec::new();
    blob.extend_from_slice(xamarin_blob::XABA_MAGIC);
    blob.extend_from_slice(&1u32.to_le_bytes()); // version
    blob.extend_from_slice(&1u32.to_le_bytes()); // local_count
    blob.extend_from_slice(&1u32.to_le_bytes()); // global_count
    blob.extend_from_slice(&0u32.to_le_bytes()); // store_id

    blob.extend_from_slice(&(data_off as u32).to_le_bytes());
    blob.extend_from_slice(&(xalz.len() as u32).to_le_bytes());
    blob.extend_from_slice(&[0u8; 16]);
    blob.extend_from_slice(&name_bytes);
    blob.extend_from_slice(&xalz);
    blob
}

fn build_synthetic_v30_metadata_with_property() -> Vec<u8> {
    let mut strings = Vec::new();
    let mut add_s = |s: &str| -> u32 {
        let off = strings.len() as u32;
        strings.extend_from_slice(s.as_bytes());
        strings.push(0);
        off
    };
    let _ = add_s("");
    let s_dll = add_s("SyntheticGame.dll");
    let s_ns = add_s("Synthetic.Game");
    let s_cls = add_s("PlayerState");
    let s_get = add_s("get_Score");
    let s_set = add_s("set_Score");
    let s_field = add_s("<Score>k__BackingField");
    let s_prop = add_s("Score");
    let s_param = add_s("value");
    let s_enum = add_s("PlayMode");
    let s_enum_val = add_s("Solo");

    while strings.len() % 4 != 0 {
        strings.push(0);
    }

    let hdr_sz = 0x100usize;
    let sl_off = hdr_sz;
    let sld_off = sl_off + 8;
    let sld = b"ok\0\0";
    let str_off = sld_off + sld.len();

    let props_off = str_off + strings.len();
    // PropertyDefinition (v24-v31): nameIndex(0), get(4), set(8), attrs(12), token(16) = 20B
    let mut prop = [0u8; 20];
    prop[0..4].copy_from_slice(&s_prop.to_le_bytes());
    prop[4..8].copy_from_slice(&0u32.to_le_bytes());
    prop[8..12].copy_from_slice(&1u32.to_le_bytes());
    prop[16..20].copy_from_slice(&0x1700_0001u32.to_le_bytes());

    let methods_off = props_off + prop.len();
    // stride 32 method record (v30)
    let mut m_get = [0u8; 32];
    m_get[0..4].copy_from_slice(&s_get.to_le_bytes());
    m_get[20..24].copy_from_slice(&0x0600_0001u32.to_le_bytes());
    m_get[30..32].copy_from_slice(&0u16.to_le_bytes());

    let mut m_set = [0u8; 32];
    m_set[0..4].copy_from_slice(&s_set.to_le_bytes());
    m_set[12..16].copy_from_slice(&0u32.to_le_bytes());
    m_set[20..24].copy_from_slice(&0x0600_0002u32.to_le_bytes());
    m_set[30..32].copy_from_slice(&1u16.to_le_bytes());

    let params_off = methods_off + 64;
    let mut param = [0u8; 12];
    param[0..4].copy_from_slice(&s_param.to_le_bytes());

    let fields_off = params_off + param.len();
    // FieldDefinition: nameIndex(0), typeIndex(4), token(8) = 12B
    let mut f0 = [0u8; 12];
    f0[0..4].copy_from_slice(&s_field.to_le_bytes());
    f0[8..12].copy_from_slice(&0x0400_0001u32.to_le_bytes());
    let mut f1 = [0u8; 12];
    f1[0..4].copy_from_slice(&s_enum_val.to_le_bytes());
    f1[8..12].copy_from_slice(&0x0400_0002u32.to_le_bytes());

    let types_off = fields_off + 24;
    // stride 88 type record (v27-v31)
    let mut t0 = [0u8; 88];
    t0[0..4].copy_from_slice(&s_cls.to_le_bytes());
    t0[4..8].copy_from_slice(&s_ns.to_le_bytes());
    t0[0x20..0x24].copy_from_slice(&0u32.to_le_bytes()); // fieldStart
    t0[0x24..0x28].copy_from_slice(&0u32.to_le_bytes()); // methodStart
    t0[0x2c..0x30].copy_from_slice(&0u32.to_le_bytes()); // propertyStart
    t0[64..66].copy_from_slice(&2u16.to_le_bytes()); // methodCount
    t0[66..68].copy_from_slice(&1u16.to_le_bytes()); // propertyCount
    t0[68..70].copy_from_slice(&1u16.to_le_bytes()); // fieldCount (stride - 20)

    let mut t1 = [0u8; 88];
    t1[0..4].copy_from_slice(&s_enum.to_le_bytes());
    t1[4..8].copy_from_slice(&s_ns.to_le_bytes());
    t1[0x20..0x24].copy_from_slice(&1u32.to_le_bytes()); // fieldStart
    t1[68..70].copy_from_slice(&1u16.to_le_bytes()); // fieldCount
    t1[84] = 0x03; // valuetype | enumtype bitfield

    let images_off = types_off + 176;
    let mut img = [0u8; 40];
    img[0..4].copy_from_slice(&s_dll.to_le_bytes());
    img[8..12].copy_from_slice(&0u32.to_le_bytes());
    img[12..16].copy_from_slice(&2u32.to_le_bytes());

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
    put(&mut out, 0x28, props_off, prop.len());
    put(&mut out, 0x30, methods_off, 64);
    put(&mut out, 0x58, params_off, param.len());
    put(&mut out, 0x60, fields_off, 24);
    put(&mut out, 0xa0, types_off, 176);
    put(&mut out, 0xa8, images_off, img.len());

    out[sld_off..sld_off + sld.len()].copy_from_slice(sld);
    out[str_off..str_off + strings.len()].copy_from_slice(&strings);
    out[props_off..props_off + prop.len()].copy_from_slice(&prop);
    out[methods_off..methods_off + 32].copy_from_slice(&m_get);
    out[methods_off + 32..methods_off + 64].copy_from_slice(&m_set);
    out[params_off..params_off + param.len()].copy_from_slice(&param);
    out[fields_off..fields_off + 12].copy_from_slice(&f0);
    out[fields_off + 12..fields_off + 24].copy_from_slice(&f1);
    out[types_off..types_off + 88].copy_from_slice(&t0);
    out[types_off + 88..types_off + 176].copy_from_slice(&t1);
    out[images_off..images_off + img.len()].copy_from_slice(&img);
    out
}

#[test]
fn wave6_il2cpp_property_folding_and_csharp_syntax_gate() {
    let scratch = Scratch::new("wave6_e2e");
    let meta_p = scratch.path().join("global-metadata.dat");
    let meta = build_synthetic_v30_metadata_with_property();
    std::fs::write(&meta_p, &meta).expect("write synthetic metadata");
    let opts = csharp_ast::CSharpDecompileOptions {
        max_types: Some(16),
        oss_policy: OssPolicy::Decompile,
        fold_properties: true,
        verify_syntax: true,
        ..Default::default()
    };
    let rep = csharp_ast::decompile_csharp_path(&meta_p, None, None, &opts)
        .expect("decompile synthetic IL2CPP metadata");
    assert!(rep.files_emitted >= 1);
    let syn = rep.syntax_report.expect("syntax_report present");
    assert!(syn.valid, "syntax errors: {:?}", syn.errors);
    let joined: String = rep
        .files
        .iter()
        .map(|f| f.csharp_source.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined.contains("Score"),
        "expected Score property in:\n{joined}"
    );
    assert!(!joined.contains("arm_r"), "must not leak raw ARM registers");

    // Verify balanced brace checker flags broken C# cleanly.
    let bad = verify_syntax::verify_csharp_source("class Broken { void f() { ");
    assert!(!bad.valid);
}

#[test]
fn wave7_desktop_installers_node_sea_v8_asar_and_protocol() -> Result<()> {
    let scratch = Scratch::new("wave7_e2e");

    // 1. Squirrel `.nupkg` installer with embedded `app.asar` (read-only list).
    let asar_bytes = build_sample_asar(&[
        (
            "node_modules/monaco-editor/esm/vs/editor.js",
            b"/* vendor bloat */\nexport const monaco = 1;",
        ),
        (
            "src/api.js",
            br#"
const { ipcMain } = require('electron');
ipcMain.handle('run-job', async () => 'ok');
// Docs: https://reactjs.org/docs/error-decoder.html
async function startJob(API, token) {
  return fetch(`${API}/v1/jobs`, { headers: { Authorization: `Bearer ${token}` } });
}
"#,
        ),
    ]);
    let nupkg_p = scratch.path().join("desktop_setup.nupkg");
    std::fs::write(
        &nupkg_p,
        make_zip(&[("lib/net45/resources/app.asar", &asar_bytes)]),
    )?;
    let irep = desktop_installer::inspect_or_unpack_installer(&nupkg_p, None, true)?;
    assert_eq!(irep.extracted_count, 0);
    assert!(irep.entry_count >= 1);

    // 2. ASAR extraction skips vendor bloat by default.
    let asar_p = scratch.path().join("app.asar");
    std::fs::write(&asar_p, &asar_bytes)?;
    let out_asar = scratch.path().join("asar_out");
    let arep = asar::extract_asar_to_dir(&asar_p, &out_asar, true)?;
    assert_eq!(arep.extracted_entries, 1);
    assert!(arep.skipped_vendor_entries >= 1);
    assert!(out_asar.join("src/api.js").exists());

    // 3. Web unbundle + Protocol extract on `app.asar` recover IPC & ES6 template route, skipping doc URLs.
    let wrep = web_components::unbundle_web_artifacts(&asar_p, None)?;
    assert_eq!(wrep.status, "ok");
    let _ = (wrep.modules_extracted, wrep.react_components);
    let prep = protocol_schema::extract_protocol_and_schemas(&asar_p, &[], &[], &[], None)?;
    assert!(
        prep.endpoints.iter().any(|e| e.path.contains("/v1/jobs")),
        "expected /v1/jobs in {:?}",
        prep.endpoints
    );
    assert!(
        !prep
            .endpoints
            .iter()
            .any(|e| e.path.contains("reactjs.org")),
        "reactjs.org doc URL must be filtered"
    );

    // 4. Node 20+ SEA & Bun standalone trailer detection.
    let bun_p = scratch.path().join("node_backend.exe");
    let mut bun_bin = vec![b'M', b'Z', 0x90, 0x00];
    bun_bin.resize(128, 0);
    bun_bin.extend_from_slice(b"console.log('synthetic');\n---- Bun! ----\n");
    std::fs::write(&bun_p, &bun_bin)?;
    let nrep = node_sea_pkg::inspect_or_unpack_node_exe(&bun_p, None, true)?;
    assert_eq!(nrep.kind, node_sea_pkg::NodeExeKind::BunStandalone);

    // 5. V8 `.jsc` header + Ignition opcode slice (`Star0`, `CreateObjectLiteral`, `DefineNamedOwnProperty`).
    let mut jsc = vec![0u8; 40];
    jsc[0..4].copy_from_slice(&0xc0de_0612u32.to_le_bytes());
    jsc.extend_from_slice(&[0xbb, 0x7e, 0x00, 0xaa]);
    assert!(js_vm::has_v8_jsc_magic(&jsc));
    let jrep = js_vm::decompile_js_vm_bytes(&jsc)?;
    assert!(!jrep.javascript.is_empty());
    Ok(())
}

#[test]
fn wave8_aab_proto_xamarin_hermes_and_protection_audit() -> Result<()> {
    let scratch = Scratch::new("wave8_e2e");

    // 1. Google Play `.aab` protobuf manifest + resources.pb + module DEX.
    let pb_manifest = build_synthetic_pb_manifest("com.synthetic.playapp", "2.4.0");
    let pb_res = build_synthetic_pb_resources("com.synthetic.playapp", "app_name", "PlayApp");
    let aab_p = scratch.path().join("play_release.aab");
    let aab_bytes = make_zip(&[
        ("base/manifest/AndroidManifest.xml", &pb_manifest),
        ("base/resources.pb", &pb_res),
        ("base/dex/classes.dex", b"dex\n035\0"),
        ("base/lib/arm64-v8a/libsqlcipher.so", b"\x7fELF"),
        ("assets/models/classifier.tflite", b"TFL3"),
        ("assets/pairip_vm.bin", b"VM01"),
    ]);
    std::fs::write(&aab_p, &aab_bytes)?;

    assert!(aab_proto::looks_like_pb_xml(&pb_manifest));
    let srep = split_apk::inspect_split_apk(&aab_p)?;
    assert_eq!(srep.package_name.as_deref(), Some("com.synthetic.playapp"));
    assert_eq!(srep.version_name.as_deref(), Some("2.4.0"));
    assert!(srep.dex_files.iter().any(|d| d.ends_with("classes.dex")));
    assert!(srep.protection_audit.pairip_detected);
    assert!(
        srep.protection_audit
            .encrypted_storage
            .iter()
            .any(|s| s == "SQLCipher")
    );
    assert!(
        srep.protection_audit
            .on_device_ai_models
            .iter()
            .any(|m| m.ends_with(".tflite"))
    );

    let raw_xml = android_axml::read_axml_from_path(&aab_p, None)?;
    let axml_rep = android_axml::decode(&raw_xml, true)?;
    assert_eq!(axml_rep.status, "complete");
    assert_eq!(
        axml_rep
            .manifest
            .as_ref()
            .and_then(|m| m.package.as_deref()),
        Some("com.synthetic.playapp")
    );
    let comp_rep = android_components::reconstruct_android_components(&aab_p, None, &[], &[])?;
    assert!(comp_rep.resource_ids_mapped >= 1);

    let audit = split_apk::audit_mobile_package(&aab_p)?;
    assert!(audit.pairip_detected);
    assert!(!audit.vm_runner_callers.is_empty());

    // 2. Xamarin/MAUI `XABA` + `XALZ` LZ4 assembly unpacking in RAM.
    let fake_pe = b"MZ\x90\x00SYNTHETIC_MANAGED_DLL_BODY";
    let xaba = build_synthetic_xaba_with_xalz("SyntheticMaui.dll", fake_pe);
    let unpacked = xamarin_blob::unpack_xaba_bytes(&xaba)?;
    assert_eq!(unpacked.len(), 1);
    assert_eq!(unpacked[0].0, "SyntheticMaui.dll");
    assert_eq!(unpacked[0].1.as_slice(), fake_pe);

    // 3. Hermes `.hbc` auto-loaded from `.xapk` via `load_hermes_bytes_from_path`.
    let mut hbc = vec![0u8; 128];
    hbc[0..8].copy_from_slice(&0x1f19_03c1_03bc_1fc6u64.to_le_bytes());
    hbc[8..12].copy_from_slice(&96u32.to_le_bytes());
    let base_apk = make_zip(&[
        ("AndroidManifest.xml", b"stub"),
        ("assets/index.android.bundle", &hbc),
    ]);
    let xapk_p = scratch.path().join("rn_hermes_app.xapk");
    std::fs::write(
        &xapk_p,
        make_zip(&[
            (
                "manifest.json",
                br#"{"package_name":"com.synthetic.rn","version_name":"1.0"}"#,
            ),
            ("base.apk", &base_apk),
        ]),
    )?;
    let loaded_hbc = hermes::load_hermes_bytes_from_path(&xapk_p)?;
    assert!(hermes::has_magic(&loaded_hbc));
    assert_eq!(loaded_hbc.len(), hbc.len());
    Ok(())
}

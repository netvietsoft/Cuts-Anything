//! Batch 19 End-to-End Verification Suite:
//! Complete 7-Tier System Architecture Reconstructor (SAR):
//! - Unity Scene/Prefab (`SerializedFile` v22 + `.split0..1`) <-> `MonoBehaviour` <-> `.cs.meta` GUIDs & `UnityFS` LZ4 repack
//! - Android UI `res/layout/*.xml`, Dagger/Hilt DI containers, SQLite/DDL `schema.sql`, OpenAPI 3.1, JNI signing pipeline, C4 model, Docker & 4-byte aligned APK repack
//! - Web/Electron `.asar` Webpack JSX/Redux debundler + Protobuf `.proto` wire decoder + Kotlin/C# async state-machine unfolding + live `axum` Mock Backend HTTP check

use cuts::android_axml;
use cuts::behavioral_twin::{self, MockServerSpec};
use cuts::oss_resolver::create_scoped_temp_dir;
use cuts::reconstruct::{self, ReconstructOptions};
use cuts::state_flow;
use cuts::unity_fs;
use cuts::unity_scene;
use cuts::web_components::{self, WebComponentKind};
use serde_json::json;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

fn push_unity_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as i32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn build_unity_v22_asset(
    types: &[(i32, i16)],
    objs: &[(i64, i32, Vec<u8>)],
    externals: &[&str],
) -> Vec<u8> {
    let mut meta = Vec::new();
    meta.extend_from_slice(b"6000.0.78f1\0");
    meta.extend_from_slice(&13i32.to_le_bytes());
    meta.push(0);
    meta.extend_from_slice(&(types.len() as i32).to_le_bytes());
    for &(cid, sidx) in types {
        meta.extend_from_slice(&cid.to_le_bytes());
        meta.push(0);
        meta.extend_from_slice(&sidx.to_le_bytes());
        if cid == 114 || sidx >= 0 {
            meta.extend_from_slice(&[0x11u8; 16]);
        }
        meta.extend_from_slice(&[0x22u8; 16]);
    }
    meta.extend_from_slice(&(objs.len() as i32).to_le_bytes());
    while !meta.len().is_multiple_of(4) {
        meta.push(0);
    }
    let mut data = Vec::new();
    for (pid, tid, payload) in objs {
        while !data.len().is_multiple_of(8) {
            data.push(0);
        }
        let bstart = data.len() as u64;
        data.extend_from_slice(payload);
        while !meta.len().is_multiple_of(4) {
            meta.push(0);
        }
        meta.extend_from_slice(&pid.to_le_bytes());
        meta.extend_from_slice(&bstart.to_le_bytes());
        meta.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        meta.extend_from_slice(&tid.to_le_bytes());
    }
    meta.extend_from_slice(&0i32.to_le_bytes());
    meta.extend_from_slice(&(externals.len() as i32).to_le_bytes());
    for ext in externals {
        meta.push(0);
        meta.extend_from_slice(&[0u8; 20]);
        meta.extend_from_slice(ext.as_bytes());
        meta.push(0);
    }
    let header_len = 48usize;
    let data_off = (header_len + meta.len() + 15) & !15;
    let total = data_off + data.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&22u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    out.extend_from_slice(&(total as u64).to_be_bytes());
    out.extend_from_slice(&(data_off as u64).to_be_bytes());
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(&meta);
    out.resize(data_off, 0);
    out.extend_from_slice(&data);
    out
}

#[test]
fn unity_serialized_scene_monobehaviour_guid_and_unityfs_repack_e2e() {
    let dir = create_scoped_temp_dir("b19_unity_e2e").unwrap();
    let data_dir = dir.path().join("assets/bin/Data");
    fs::create_dir_all(&data_dir).unwrap();

    // MonoScript lives in chunked `globalgamemanagers.assets.split0` + `.split1`
    let mut ms = Vec::new();
    push_unity_str(&mut ms, "BossAiController");
    ms.extend_from_slice(&0i32.to_le_bytes());
    ms.extend_from_slice(&[0u8; 16]);
    push_unity_str(&mut ms, "BossAiController");
    push_unity_str(&mut ms, "Game.Boss");
    push_unity_str(&mut ms, "Assembly-CSharp.dll");
    let ggm_assets = build_unity_v22_asset(&[(115, -1)], &[(3008, 0, ms)], &[]);
    let half = ggm_assets.len() / 2;
    fs::write(
        data_dir.join("globalgamemanagers.assets.split0"),
        &ggm_assets[..half],
    )
    .unwrap();
    fs::write(
        data_dir.join("globalgamemanagers.assets.split1"),
        &ggm_assets[half..],
    )
    .unwrap();

    // Scene `level0` references MonoScript pathID=3008 inside external[0] ("globalgamemanagers.assets")
    let mut go1 = Vec::new();
    go1.extend_from_slice(&2i32.to_le_bytes());
    go1.extend_from_slice(&0i32.to_le_bytes());
    go1.extend_from_slice(&10i64.to_le_bytes());
    go1.extend_from_slice(&0i32.to_le_bytes());
    go1.extend_from_slice(&20i64.to_le_bytes());
    go1.extend_from_slice(&0u32.to_le_bytes());
    push_unity_str(&mut go1, "BossCarrier");
    go1.extend_from_slice(&0u16.to_le_bytes());
    go1.push(1);

    let mut tr1 = Vec::new();
    tr1.extend_from_slice(&0i32.to_le_bytes());
    tr1.extend_from_slice(&1i64.to_le_bytes());
    for f in [0.0f32, 0.0, 0.0, 1.0, 0.0, 5.0, 0.0, 1.0, 1.0, 1.0] {
        tr1.extend_from_slice(&f.to_le_bytes());
    }
    tr1.extend_from_slice(&0i32.to_le_bytes());
    tr1.extend_from_slice(&0i32.to_le_bytes());
    tr1.extend_from_slice(&0i64.to_le_bytes());

    let mut mb = Vec::new();
    mb.extend_from_slice(&0i32.to_le_bytes());
    mb.extend_from_slice(&1i64.to_le_bytes());
    mb.extend_from_slice(&[1, 0, 0, 0]);
    mb.extend_from_slice(&1i32.to_le_bytes()); // fileID=1 -> globalgamemanagers.assets
    mb.extend_from_slice(&3008i64.to_le_bytes());
    push_unity_str(&mut mb, "");
    push_unity_str(&mut mb, "Phase2LaserConfig");

    let lvl0 = build_unity_v22_asset(
        &[(1, -1), (4, -1), (114, 0)],
        &[(1, 0, go1), (10, 1, tr1), (20, 2, mb)],
        &["globalgamemanagers.assets"],
    );
    fs::write(data_dir.join("level0"), &lvl0).unwrap();

    let out_dir = dir.path().join("out");
    let rep = unity_scene::reconstruct_unity_project(dir.path(), None, Some(&out_dir), 16)
        .expect("reconstruct cross-file split unity project");
    assert_eq!(rep.scenes_emitted, 1);
    assert_eq!(rep.monobehaviours_linked, 1);
    assert_eq!(rep.meta_guids_emitted, 1);

    let expected_guid =
        unity_scene::deterministic_script_guid("Assembly-CSharp.dll", "Game.Boss.BossAiController");
    let scene_yaml = fs::read_to_string(out_dir.join("unity/Assets/Scenes/level0.unity")).unwrap();
    assert!(scene_yaml.contains("m_Name: BossCarrier"));
    assert!(scene_yaml.contains(&expected_guid));
    let meta_txt =
        fs::read_to_string(out_dir.join("unity/Assets/Scripts/Game/Boss/BossAiController.cs.meta"))
            .unwrap();
    assert!(meta_txt.contains(&expected_guid));

    let repacked_bundle = unity_scene::repack_unityfs_lz4(
        &[("CAB-boss/level0".into(), lvl0.clone())],
        "5.x.x",
        "6000.0.78f1",
    );
    let len = repacked_bundle.len() as u64;
    let mut cur = Cursor::new(repacked_bundle);
    let urep = unity_fs::inspect_reader(&mut cur, len, 0, 16);
    assert_eq!(urep.status, "complete");
    let mut out_lvl = Vec::new();
    unity_fs::extract_node_to_writer(&mut cur, len, "0", 1_000_000, &mut out_lvl).unwrap();
    assert_eq!(out_lvl, lvl0);
}

fn minimal_elf64_aarch64_jni_and_sha256() -> Vec<u8> {
    // 4096-byte minimal ELF64 AArch64 shared lib with a SHA-256 constant + simple `add x0, x0, x1; ret` at 0x200
    let mut elf = vec![0u8; 4096];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // LE
    elf[6] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x200u64.to_le_bytes()); // entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // 1 PT_LOAD
    // PT_LOAD covering [0..4096]
    let p = 64usize;
    elf[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
    elf[p + 16..p + 24].copy_from_slice(&0u64.to_le_bytes());
    elf[p + 24..p + 32].copy_from_slice(&0u64.to_le_bytes());
    elf[p + 32..p + 40].copy_from_slice(&4096u64.to_le_bytes());
    elf[p + 40..p + 48].copy_from_slice(&4096u64.to_le_bytes());
    elf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    // AArch64: add x0, x0, x1; ret @ 0x200
    elf[0x200..0x204].copy_from_slice(&0x8b01_0000u32.to_le_bytes());
    elf[0x204..0x208].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
    // Embed SHA-256 H0 constant (0x6a09e667) + marker URL
    elf[0x400..0x404].copy_from_slice(&0x6a09_e667u32.to_le_bytes());
    let marker = b"https://api.demo-sar.test/api/v1/login\0CREATE TABLE sessions (id INTEGER PRIMARY KEY, token TEXT)\0";
    elf[0x420..0x420 + marker.len()].copy_from_slice(marker);
    elf
}

#[test]
fn android_layout_di_axml_encode_and_apk_repack_e2e() {
    let dir = create_scoped_temp_dir("b19_sar_android_e2e").unwrap();
    let apk_in = dir.path().join("demo_app.apk");
    let out_dir = dir.path().join("sar_out");
    let store_dir = dir.path().join("store");

    let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.sar.demo">
  <application android:name=".DemoApp">
    <activity android:name=".LoginActivity"/>
  </application>
</manifest>"#;
    let layout_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<ConstraintLayout xmlns:android="http://schemas.android.com/apk/res/android" android:layout_width="match_parent" android:layout_height="match_parent">
  <Button android:id="@0x7f080010" android:layout_width="wrap_content" android:layout_height="wrap_content" android:text="SignIn"/>
</ConstraintLayout>"#;

    let manifest_axml = android_axml::encode_xml_to_axml(manifest_xml).unwrap();
    let layout_axml = android_axml::encode_xml_to_axml(layout_xml).unwrap();
    let elf_bytes = minimal_elf64_aarch64_jni_and_sha256();

    {
        let mut zw = ZipWriter::new(File::create(&apk_in).unwrap());
        let stored = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored)
            .with_alignment(4);
        let defl = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("AndroidManifest.xml", defl).unwrap();
        zw.write_all(&manifest_axml).unwrap();
        zw.start_file("res/layout/activity_login.xml", defl)
            .unwrap();
        zw.write_all(&layout_axml).unwrap();
        zw.start_file("lib/arm64-v8a/libcrypto_sar.so", stored)
            .unwrap();
        zw.write_all(&elf_bytes).unwrap();
        zw.finish().unwrap();
    }

    let mut opts = ReconstructOptions::new(apk_in.clone(), out_dir.clone(), store_dir);
    opts.max_functions = 8;
    opts.emit_docker = true;
    let rep = reconstruct::run_full_pipeline(&opts).expect("run 7-tier SAR pipeline");
    assert_eq!(rep.status, "complete");
    assert_eq!(rep.stage5_reconstruct.stub_functions, 0);
    assert!(rep.stage5_reconstruct.android_layouts_decoded >= 2);
    assert!(rep.stage5_reconstruct.sql_tables_recovered >= 1);
    assert!(rep.stage5_reconstruct.api_endpoints_recovered >= 1);
    assert!(rep.stage5_reconstruct.c4_subsystems_count >= 1);
    assert!(rep.stage5_reconstruct.equivalence_vectors_count >= 1);

    assert!(
        out_dir
            .join("android/res/layout/activity_login.xml")
            .is_file()
    );
    assert!(out_dir.join("android/ui-containers.json").is_file());
    assert!(out_dir.join("schemas/schema.sql").is_file());
    assert!(out_dir.join("api/openapi.yaml").is_file());
    assert!(
        out_dir
            .join("architecture/SYSTEM_ARCHITECTURE.md")
            .is_file()
    );
    assert!(out_dir.join("architecture/component-graph.json").is_file());
    assert!(out_dir.join("Dockerfile").is_file());
    assert!(out_dir.join("docker-compose.yml").is_file());
    assert!(out_dir.join("mock_server/server.py").is_file());
    assert!(
        out_dir
            .join("verification/equivalence-vectors.json")
            .is_file()
    );

    // Modify decoded layout XML on disk and run 2-way `rebuild` -> aligned APK repack
    fs::write(
        out_dir.join("android/res/layout/activity_login.xml"),
        r#"<?xml version="1.0" encoding="utf-8"?>
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android" android:layout_width="match_parent" android:layout_height="match_parent" android:orientation="vertical">
  <Button android:id="@0x7f080010" android:text="RebuiltPlay"/>
</LinearLayout>"#,
    )
    .unwrap();
    let reb = reconstruct::rebuild_project(&out_dir, None).expect("rebuild aligned apk");
    let rebuilt_apk = reb.zip_repacked.expect("zip_repacked path");
    let mut rz = ZipArchive::new(File::open(&rebuilt_apk).unwrap()).unwrap();
    let mut updated_layout = Vec::new();
    rz.by_name("res/layout/activity_login.xml")
        .unwrap()
        .read_to_end(&mut updated_layout)
        .unwrap();
    assert!(android_axml::has_magic(&updated_layout));
    let dec_xml = android_axml::decode(&updated_layout, true)
        .unwrap()
        .xml
        .unwrap();
    assert!(dec_xml.contains("<LinearLayout"));
    let so_entry = rz.by_name("lib/arm64-v8a/libcrypto_sar.so").unwrap();
    assert_eq!(so_entry.data_start().expect("stored data_start") % 4, 0);
}

#[test]
fn web_asar_debundler_state_flow_proto_and_live_axum_mock_e2e() {
    let dir = create_scoped_temp_dir("b19_web_state_mock_e2e").unwrap();
    let bundle_js = r#"
var __webpack_modules__ = {
  10: function(module, exports) {
    const [hp, setHp] = React.useState(100);
    return React.createElement("div", { className: "combat" }, React.createElement(HealthBar, { hp: hp }), "Ready");
  },
  11: function(module, exports) {
    const store = configureStore({ reducer: {} });
    ipcRenderer.invoke("electron:saveProfile");
  }
};
"#;
    let asar_data = bundle_js.as_bytes().to_vec();
    // Append synthetic wire FileDescriptorProto inside binary tail
    let mut fdp = Vec::new();
    fdp.extend_from_slice(&[0x0a, 12]);
    fdp.extend_from_slice(b"events.proto");
    fdp.extend_from_slice(&[0x12, 7]);
    fdp.extend_from_slice(b"web.api");
    fdp.extend_from_slice(&[
        0x22, 13, 0x0a, 4, b'P', b'i', b'n', b'g', 0x12, 5, 0x0a, 2, b'i', b'd', 0x18, 1,
    ]);
    // Put protobuf field type (5 = INT32) into FieldDescriptorProto safely
    let fdp_clean: Vec<u8> = {
        let mut fld = vec![0x0a, 2, b'i', b'd', 0x18, 1, 0x28, 5];
        let mut msg = vec![0x0a, 4, b'P', b'i', b'n', b'g', 0x12, fld.len() as u8];
        msg.append(&mut fld);
        let mut out = vec![0x0a, 12];
        out.extend_from_slice(b"events.proto");
        out.extend_from_slice(&[0x22, msg.len() as u8]);
        out.extend_from_slice(&msg);
        out
    };
    let _ = fdp;

    // Build Electron ASAR archive containing `app/renderer.js`
    let header_json = serde_json::to_vec(&json!({
        "files": {
            "app": {
                "files": {
                    "renderer.js": { "size": asar_data.len(), "offset": "0" }
                }
            }
        }
    }))
    .unwrap();
    let pad = (4 - (header_json.len() % 4)) % 4;
    let inner = 4 + header_json.len() + pad;
    let total_hdr = 4 + inner;
    let asar_path = dir.path().join("app.asar");
    {
        let mut f = File::create(&asar_path).unwrap();
        f.write_all(&4u32.to_le_bytes()).unwrap();
        f.write_all(&(total_hdr as u32).to_le_bytes()).unwrap();
        f.write_all(&(inner as u32).to_le_bytes()).unwrap();
        f.write_all(&(header_json.len() as u32).to_le_bytes())
            .unwrap();
        f.write_all(&header_json).unwrap();
        f.write_all(&vec![0u8; pad]).unwrap();
        f.write_all(&asar_data).unwrap();
    }

    let wrep =
        web_components::unbundle_web_artifacts(&asar_path, Some(&dir.path().join("web_out")))
            .expect("unbundle web asar");
    assert_eq!(wrep.react_components, 1);
    assert_eq!(wrep.state_containers, 1);
    assert!(
        wrep.components
            .iter()
            .any(|c| c.kind == WebComponentKind::ReactComponent && c.source.contains("<HealthBar"))
    );

    let bin_proto = dir.path().join("proto_blob.bin");
    fs::write(&bin_proto, &fdp_clean).unwrap();
    let prep = cuts::protocol_schema::extract_protocol_and_schemas(
        &bin_proto,
        &[("WebClient".into(), "fetch(\"/api/v2/ping\");".into())],
        &[],
        &[],
        Some(&dir.path().join("proto_out")),
    )
    .unwrap();
    assert_eq!(prep.proto_files_emitted, 1);
    assert!(prep.proto_files[0].proto_source.contains("message Ping"));

    let (kt_clean, kt_cnt) = state_flow::unfold_kotlin_coroutines(
        "class K { override fun invokeSuspend(p: Any?): Any? { when (this.label) { case 0: ResultKt.throwOnFailure(p)\n this.label = 1\n return IntrinsicsKt.getCOROUTINE_SUSPENDED() } } }",
    );
    assert!(kt_cnt >= 1);
    assert!(kt_clean.contains("suspend fun executeAsync"));

    let mut cs_files = vec![(
        "Demo.Api".into(),
        "Api".into(),
        "public class Api { public Task<int> FetchAsync() { return Task.FromResult(1); } }".into(),
    ), (
        "Demo.Api+<FetchAsync>d__1".into(),
        "<FetchAsync>d__1".into(),
        "public class <FetchAsync>d__1 : IAsyncStateMachine { public int <>1__state; void MoveNext() { client.PingAsync().GetAwaiter().GetResult(); } }".into(),
    )];
    assert!(state_flow::fold_csharp_state_machine_classes(&mut cs_files) >= 1);
    assert!(cs_files[0].2.contains("await client.PingAsync()"));

    let twin = behavioral_twin::generate_behavioral_twin(
        "WebApp",
        Some(&prep),
        &[],
        Some(&dir.path().join("mock_out")),
    )
    .unwrap();
    assert!(twin.mock_routes_count >= 1);
    let spec: MockServerSpec = serde_json::from_str(
        &fs::read_to_string(dir.path().join("mock_out/mock_server/routes.json")).unwrap(),
    )
    .unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let router = behavioral_twin::build_mock_axum_router(&spec);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        sock.write_all(
            b"GET /__cuts_routes HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).await.unwrap();
        let txt = String::from_utf8_lossy(&resp);
        assert!(txt.contains("200 OK"), "{txt}");
        assert!(txt.contains("/api/v2/ping"), "{txt}");
    });
}

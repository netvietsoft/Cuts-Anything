//! Synthetic end-to-end integration tests for `cuts 2.0.0` Big Update
//! (Wave 16 empirical fixes `W16-01..W16-14` + OSS distillation `BU-01..BU-12`).
//! Zero real malware, zero proprietary fixtures, zero network calls.

use std::io::Write;
use std::path::PathBuf;

use cuts::ai_model_inspect::{
    inspect_gguf_bytes, inspect_model_or_sbom_bytes, inspect_safetensors_bytes,
    scan_pickle_bytes_static,
};
use cuts::ai_query::run_ai_query;
use cuts::android_vuln_taint::audit_dex_and_manifest;
use cuts::authenticode::{AuthDigestAlgo, compute_authenticode_digest_with_algo};
use cuts::chromium_pak::unpack_chromium_pak_bytes;
use cuts::decompile::bool_simplify::simplify_condition;
use cuts::desktop_installer::decrypt_7z_aes_cbc;
use cuts::dotnet_bundle::{BUNDLE_MARKER, extract_assemblies, parse_manifest};
use cuts::game_tape::{GameTapeCase, GameTapeRunOutput, verify_tape_outputs};
use cuts::ifps_ast::parse_ifps_bytes;
use cuts::il2cpp::parse_metadata;
use cuts::malware_triage::detect_compiler_fingerprint;
use cuts::mobile_game_assets::parse_cocos_plist_frames;
use cuts::rar_inspect::decrypt_rar5_aes_cbc;
use cuts::semantic_patch::{apply_recipe_bytes, export_recipe};
use cuts::verify_equivalence::{
    EquivalenceReport, FunctionEquivalenceResult, RebuildGrade, grade_equivalence_report,
};
use cuts::xex2::parse_xex2_bytes;
use cuts::xna_xnb::unpack_xnb_bytes;

#[test]
fn w16_03_authenticode_md5_digest_works() {
    let mut pe = vec![0u8; 0x200];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x80 + 20..0x80 + 22].copy_from_slice(&0xF0u16.to_le_bytes());
    pe[0x80 + 24..0x80 + 26].copy_from_slice(&0x20Bu16.to_le_bytes());
    let md5 = compute_authenticode_digest_with_algo(&pe, AuthDigestAlgo::Md5).unwrap();
    let sha1 = compute_authenticode_digest_with_algo(&pe, AuthDigestAlgo::Sha1).unwrap();
    let sha256 = compute_authenticode_digest_with_algo(&pe, AuthDigestAlgo::Sha256).unwrap();
    assert_eq!(md5.len(), 16);
    assert_eq!(sha1.len(), 20);
    assert_eq!(sha256.len(), 32);
}

#[test]
fn w16_05_dotnet_single_file_bundle_roundtrip() {
    let fake_mz = b"MZ\x90\x00SYNTHETIC_DLL_PAYLOAD";
    let mut blob = Vec::new();
    blob.extend_from_slice(fake_mz);
    let hdr_off = blob.len() as u64;
    blob.extend_from_slice(&6u32.to_le_bytes()); // major=6
    blob.extend_from_slice(&0u32.to_le_bytes()); // minor=0
    blob.extend_from_slice(&1i32.to_le_bytes()); // 1 file
    blob.push(3);
    blob.extend_from_slice(b"bid");
    blob.extend_from_slice(&[0u8; 40]); // deps + runtimeconfig + flags
    blob.extend_from_slice(&0i64.to_le_bytes()); // offset=0
    blob.extend_from_slice(&(fake_mz.len() as i64).to_le_bytes()); // size
    blob.extend_from_slice(&0i64.to_le_bytes()); // uncompressed
    blob.push(1); // Assembly
    let name = b"DemoApp.dll";
    blob.push(name.len() as u8);
    blob.extend_from_slice(name);
    blob.extend_from_slice(&(hdr_off as i64).to_le_bytes());
    blob.extend_from_slice(&BUNDLE_MARKER);

    let m = parse_manifest(&blob).unwrap();
    assert_eq!(m.major_version, 6);
    assert_eq!(m.files.len(), 1);
    let (_, dlls) = extract_assemblies(&blob).unwrap();
    assert_eq!(dlls.len(), 1);
    assert_eq!(dlls[0].0, "DemoApp.dll");
}

#[test]
fn w16_09_ifps_parser_recovers_dll_imports() {
    let mut ifps = Vec::new();
    ifps.extend_from_slice(b"IFPS");
    ifps.extend_from_slice(&23u32.to_le_bytes()); // version
    ifps.extend_from_slice(&0u32.to_le_bytes()); // types
    ifps.extend_from_slice(&1u32.to_le_bytes()); // procs
    ifps.extend_from_slice(&0u32.to_le_bytes()); // vars
    ifps.extend_from_slice(&0u32.to_le_bytes()); // entry
    ifps.extend_from_slice(&0u32.to_le_bytes()); // import_size
    ifps.push(0x01); // external
    let nm = b"MsgBox";
    ifps.push_u32_le_helper(nm.len() as u32);
    ifps.extend_from_slice(nm);
    let decl = b"dll:custom.dll\0MsgBox";
    ifps.push_u32_le_helper(decl.len() as u32);
    ifps.extend_from_slice(decl);

    let rep = parse_ifps_bytes(&ifps).unwrap();
    assert_eq!(rep.status, "complete");
    assert_eq!(rep.imported_dlls, vec!["custom.dll".to_owned()]);
    assert!(rep.pascal_source.contains("procedure MsgBox; external"));
}

trait PushLe {
    fn push_u32_le_helper(&mut self, v: u32);
}
impl PushLe for Vec<u8> {
    fn push_u32_le_helper(&mut self, v: u32) {
        self.extend_from_slice(&v.to_le_bytes());
    }
}

#[test]
fn w16_10_aes_kdf_helpers_execute_bounded() {
    let ct = [0u8; 32];
    let iv = [0u8; 16];
    let p7 = decrypt_7z_aes_cbc("testpass", b"salt", &iv, 4, &ct).unwrap();
    assert_eq!(p7.len(), 32);
    let pr = decrypt_rar5_aes_cbc("testpass", b"salt", &iv, 4, &ct).unwrap();
    assert_eq!(pr.len(), 32);
    assert!(decrypt_7z_aes_cbc("testpass", b"salt", &iv, 30, &ct).is_err());
    assert!(decrypt_rar5_aes_cbc("testpass", b"salt", &iv, 30, &ct).is_err());
}

#[test]
fn w16_11_il2cpp_encrypted_metadata_diagnostic_is_transparent() {
    let fake: Vec<u8> = (0..512u32).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
    let err = parse_metadata(&fake).unwrap_err().to_string();
    assert!(
        err.contains("encrypted_or_custom") && err.contains("shannon_entropy="),
        "unexpected error: {err}"
    );
}

#[test]
fn w16_12_chromium_pak_v4_v5_and_cocos_plist() {
    // v5 pak with 1 HTML resource + 1 alias
    let html = b"<!doctype html><html><body>hi</body></html>";
    let mut pak = Vec::new();
    pak.extend_from_slice(&5u32.to_le_bytes());
    pak.push(1); // utf8
    pak.extend_from_slice(&[0, 0, 0]);
    pak.extend_from_slice(&1u16.to_le_bytes()); // count=1
    pak.extend_from_slice(&1u16.to_le_bytes()); // alias=1
    let data_off = (12 + 2 * 6 + 4) as u32;
    pak.extend_from_slice(&100u16.to_le_bytes());
    pak.extend_from_slice(&data_off.to_le_bytes());
    pak.extend_from_slice(&0u16.to_le_bytes());
    pak.extend_from_slice(&(data_off + html.len() as u32).to_le_bytes());
    pak.extend_from_slice(&200u16.to_le_bytes()); // alias_id
    pak.extend_from_slice(&0u16.to_le_bytes()); // entry_idx
    pak.extend_from_slice(html);

    let rep = unpack_chromium_pak_bytes(&pak, None, 0).unwrap();
    assert_eq!(rep.version, 5);
    assert_eq!(rep.entries[0].kind, "html");
    assert!(rep.entries[1].is_alias);

    let plist = r#"
    <plist><dict><key>frames</key><dict>
      <key>coin.png</key><dict>
        <key>frame</key><string>{{10,20},{32,32}}</string>
        <key>rotated</key><true/>
      </dict>
    </dict></dict></plist>"#;
    let frames = parse_cocos_plist_frames(plist);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0, "coin.png");
    assert_eq!(frames[0].1, [10, 20, 32, 32]);
    assert!(frames[0].2);
}

#[test]
fn bu_09_gguf_safetensors_and_static_pickle_rce_audit() {
    // GGUF v3 minimal
    let mut g = Vec::new();
    g.extend_from_slice(b"GGUF");
    g.extend_from_slice(&3u32.to_le_bytes());
    g.extend_from_slice(&0u64.to_le_bytes()); // tensors
    g.extend_from_slice(&1u64.to_le_bytes()); // kv=1
    let key = b"general.architecture";
    g.extend_from_slice(&(key.len() as u64).to_le_bytes());
    g.extend_from_slice(key);
    g.extend_from_slice(&8u32.to_le_bytes()); // string
    let val = b"llama";
    g.extend_from_slice(&(val.len() as u64).to_le_bytes());
    g.extend_from_slice(val);
    let gr = inspect_gguf_bytes(&g).unwrap();
    assert_eq!(gr.architecture.as_deref(), Some("llama"));

    // safetensors minimal
    let hdr = br#"{"w":{"dtype":"F16","shape":[4,8],"data_offsets":[0,64]}}"#;
    let mut st = Vec::new();
    st.extend_from_slice(&(hdr.len() as u64).to_le_bytes());
    st.extend_from_slice(hdr);
    st.extend_from_slice(&vec![0u8; 64]);
    let sr = inspect_safetensors_bytes(&st).unwrap();
    assert_eq!(sr.tensor_count, 1);
    assert_eq!(sr.total_parameters, 32);

    // static Pickle RCE scan (never executes)
    let pkl = b"\x80\x04cos\nsystem\n.";
    let risks = scan_pickle_bytes_static(pkl);
    assert_eq!(risks.len(), 1);
    assert_eq!(risks[0].target, "os.system");
    let pr = inspect_model_or_sbom_bytes(pkl).unwrap();
    assert_eq!(pr.status, "suspicious");
}

#[test]
fn bu_01_03_07_08_09b_10_11_comprehensive_suite() {
    // BU-01 DREAM++ boolean minimizer
    assert_eq!(simplify_condition("(a && b) || (a && !b)"), "a");
    assert_eq!(simplify_condition("!(flag == 0)"), "flag != 0");

    // BU-03 Android Audit
    let xml = r#"<manifest><application><activity android:name=".Main" android:exported="true"></activity></application></manifest>"#;
    let dex_fake =
        b"dex\n035\0 addJavascriptInterface setJavaScriptEnabled getImei HttpURLConnection"
            .to_vec();
    let audit = audit_dex_and_manifest(&[("classes.dex".to_owned(), dex_fake)], Some(xml), None);
    assert!(audit.findings.iter().any(|f| f.rule_id == "AND-COMP-01"));
    assert!(audit.findings.iter().any(|f| f.rule_id == "AND-WV-01"));
    assert!(audit.findings.iter().any(|f| f.rule_id == "AND-PRIV-01"));

    // BU-07c SemanticPatchRecipe offset drift
    let mut orig = vec![0x90u8; 100];
    orig[20..24].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    orig[24..28].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    orig[28..32].copy_from_slice(&[0x05, 0x06, 0x07, 0x08]);
    let rec = export_recipe(&orig, 24, 4, &[0xCA, 0xFE, 0xBA, 0xBE], 4, "demo").unwrap();
    let mut shifted = vec![0xAAu8; 64];
    shifted.extend_from_slice(&orig);
    let rep = apply_recipe_bytes(&mut shifted, &rec).unwrap();
    assert_eq!(rep.drifted_bytes, 64);
    assert_eq!(&shifted[88..92], &[0xCA, 0xFE, 0xBA, 0xBE]);

    // BU-08 6-tier RebuildGrade & GameTape
    let eq = EquivalenceReport {
        status: "partial",
        compiler_used: "clang++".to_owned(),
        functions_tested: 2,
        scalar_functions_tested: 2,
        memory_functions_tested: 0,
        total_vectors: 16,
        matched_vectors: 10,
        overall_equivalence_pct: 62.5,
        results: vec![
            FunctionEquivalenceResult {
                va: "0x1000".to_owned(),
                c_name: "f_ok".to_owned(),
                kind: "scalar".to_owned(),
                vectors_tested: 8,
                memory_buffers_matched: 8,
                vectors_matched: 8,
                equivalence_pct: 100.0,
                first_mismatch: None,
            },
            FunctionEquivalenceResult {
                va: "0x2000".to_owned(),
                c_name: "f_bad".to_owned(),
                kind: "scalar".to_owned(),
                vectors_tested: 8,
                memory_buffers_matched: 2,
                vectors_matched: 2,
                equivalence_pct: 25.0,
                first_mismatch: Some("float mismatch".to_owned()),
            },
        ],
    };
    let graded = grade_equivalence_report(&eq);
    assert_eq!(graded.functions[0].grade, RebuildGrade::Verified);
    assert_eq!(graded.functions[1].grade, RebuildGrade::Unverified);
    assert_eq!(graded.why_grouped.get("float_precision"), Some(&1));

    let case = GameTapeCase {
        name: "demo".to_owned(),
        seed: 42,
        rng_tape: vec![0.5],
        inputs: vec![serde_json::json!({"move": "left"})],
        expected_states: vec![serde_json::json!({"score": 10})],
    };
    let div = verify_tape_outputs(
        &case,
        &GameTapeRunOutput {
            states: vec![serde_json::json!({"score": 12})],
            tape_used: 1,
        },
    );
    assert!(!div.identical);
    assert_eq!(div.first_divergence.unwrap().field_path, "score");

    // BU-09b CompilerFingerprint
    assert_eq!(
        detect_compiler_fingerprint(b"abc .dep-v0").family,
        "rustc (Rust/LLVM)"
    );
    assert_eq!(detect_compiler_fingerprint(b"go.buildid").family, "Go (gc)");

    // BU-10 XEX2 encrypted flag
    let mut xex = vec![0u8; 64];
    xex[0..4].copy_from_slice(b"XEX2");
    xex[20..24].copy_from_slice(&1u32.to_be_bytes());
    xex[24..28].copy_from_slice(&0x0000_03FFu32.to_be_bytes());
    xex[28..32].copy_from_slice(&40u32.to_be_bytes());
    xex[44..46].copy_from_slice(&1u16.to_be_bytes()); // encrypted
    assert_eq!(parse_xex2_bytes(&xex, None).unwrap().status, "encrypted");

    // BU-10 XNB uncompressed Texture2D -> PNG
    let mut xnb = Vec::new();
    xnb.extend_from_slice(b"XNBw\x05\x00");
    xnb.extend_from_slice(&0u32.to_le_bytes()); // file size placeholder
    xnb.push(1); // 1 reader
    let rname = b"Microsoft.Xna.Framework.Content.Texture2DReader";
    xnb.push(rname.len() as u8);
    xnb.extend_from_slice(rname);
    xnb.extend_from_slice(&0u32.to_le_bytes());
    xnb.push(0); // shared
    xnb.push(1); // primary reader
    xnb.extend_from_slice(&0u32.to_le_bytes()); // RGBA8
    xnb.extend_from_slice(&1u32.to_le_bytes()); // w=1
    xnb.extend_from_slice(&1u32.to_le_bytes()); // h=1
    xnb.extend_from_slice(&1u32.to_le_bytes()); // mips=1
    xnb.extend_from_slice(&4u32.to_le_bytes()); // 4 bytes
    xnb.extend_from_slice(&[255, 0, 0, 255]);
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("bu10_xnb");
    let _ = std::fs::create_dir_all(&tmp);
    let xnb_rep = unpack_xnb_bytes(&xnb, Some(&tmp), "pixel").unwrap();
    assert_eq!(xnb_rep.asset_kind, "texture2d");
    assert!(tmp.join("pixel.png").is_file());

    // BU-11 AI query + EvidenceEnvelope
    let bin_path = tmp.join("dummy.bin");
    std::fs::write(&bin_path, vec![0x41u8; 64]).unwrap();
    let cache_path = tmp.join("cache.json");
    let ev = run_ai_query(&bin_path, "explain caller:0x2040,1", Some(&cache_path)).unwrap();
    assert_eq!(ev.address_or_id, "0x2040");
    assert_eq!(ev.handle.as_deref(), Some("@1"));
    let ev2 = run_ai_query(&bin_path, "@1", Some(&cache_path)).unwrap();
    assert_eq!(ev2.address_or_id, "0x2040");
    let _ = std::fs::remove_dir_all(&tmp);

    // Silence unused import warning if zip helper unused
    let mut dummy = Vec::new();
    let _ = dummy.write_all(b"ok");
}

#[test]
fn bu_13_js_webcrack_unescapes_folds_and_splits_webpack() {
    let src = r#"
var _0xabc = ['\x68\x65\x6c\x6c\x6f', '\u0077orld'];
function _0xstr(i) { return _0xabc[i]; }
var __webpack_modules__ = {
  10: function(m, e, r) { const msg = _0xstr(0x0) + ' ' + _0xabc[1]; const ok = !0; const no = !1; },
  "auth": function(m, e, r) { e.active = !0; }
};
"#;
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("bu13_webcrack");
    let _ = std::fs::remove_dir_all(&tmp);
    let rep = cuts::js_deobf_unpack::deobfuscate_and_unpack_js(src, Some(&tmp)).unwrap();
    assert_eq!(rep.bundle_kind, "webpack");
    assert!(rep.string_escapes_folded >= 2);
    assert!(rep.boolean_idioms_folded >= 3);
    assert!(rep.string_array_lookups_folded >= 2);
    assert_eq!(rep.modules_extracted, 2);
    assert!(rep.cleaned_source.contains("'hello'"));
    assert!(rep.cleaned_source.contains("'world'"));
    assert!(rep.cleaned_source.contains("true"));
    assert!(rep.cleaned_source.contains("false"));
    assert!(tmp.join("module_10.js").is_file());
    assert!(tmp.join("module_auth.js").is_file());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn bu_14_go_resym_recovers_buildinfo_and_pclntab() {
    let mut bin = Vec::new();
    bin.extend_from_slice(&[0u8; 16]);
    // Inline Go buildinf header (ptr_size=8, flags=0x02 inline)
    bin.extend_from_slice(b"\xff Go buildinf:\x08\x02");
    bin.extend_from_slice(&[0u8; 16]);
    let ver = b"go1.23.1";
    bin.push(ver.len() as u8);
    bin.extend_from_slice(ver);
    let modinfo =
        b"path\texample.com/demo\nmod\texample.com/demo\tv1.0.0\ndep\tgolang.org/x/sys\tv0.20.0\n";
    bin.push(modinfo.len() as u8);
    bin.extend_from_slice(modinfo);
    while !bin.len().is_multiple_of(8) {
        bin.push(0);
    }
    // Synthetic Go 1.2 pclntab (0xfffffffb, pad=0,0, quantum=1, ptr=8, nfunc=2)
    let mut pcln = Vec::new();
    pcln.extend_from_slice(&0xffff_fffbu32.to_le_bytes());
    pcln.extend_from_slice(&[0, 0, 1, 8]);
    pcln.extend_from_slice(&2u64.to_le_bytes()); // nfunc
    // functab rows (offset 16): (entry_pc, func_off)
    pcln.extend_from_slice(&0x1000u64.to_le_bytes());
    pcln.extend_from_slice(&64u64.to_le_bytes());
    pcln.extend_from_slice(&0x1100u64.to_le_bytes());
    pcln.extend_from_slice(&80u64.to_le_bytes());
    pcln.extend_from_slice(&0x1200u64.to_le_bytes()); // sentinel end
    pcln.resize(64, 0);
    // _func[0] at 64: entry(8), nameoff(4)
    pcln.extend_from_slice(&0x1000u64.to_le_bytes());
    pcln.extend_from_slice(&120u32.to_le_bytes());
    pcln.resize(80, 0);
    // _func[1] at 80
    pcln.extend_from_slice(&0x1100u64.to_le_bytes());
    pcln.extend_from_slice(&140u32.to_le_bytes());
    pcln.resize(120, 0);
    pcln.extend_from_slice(b"main.RunApp\0");
    pcln.resize(140, 0);
    pcln.extend_from_slice(b"runtime.main\0");
    bin.extend_from_slice(&pcln);
    bin.extend_from_slice(b"\0go:itab.*main.Cfg,io.Reader\0");

    let rep = cuts::go_resym::inspect_go_resym_bytes(&bin, 64).unwrap();
    assert_eq!(rep.status, "complete");
    let bi = rep.build_info.unwrap();
    assert_eq!(bi.go_version, "go1.23.1");
    assert_eq!(bi.main_path.as_deref(), Some("example.com/demo"));
    assert_eq!(rep.total_functions, 2);
    assert_eq!(rep.user_function_count, 1);
    assert_eq!(rep.runtime_function_count, 1);
    assert_eq!(rep.user_functions[0].name, "main.RunApp");
    assert!(rep.types.iter().any(|t| t.kind == "itab"));
}

#[test]
fn bu_15_flutter_audit_recovers_engine_dart_and_boringssl_markers() {
    let mut blob = Vec::new();
    blob.extend_from_slice(b"Flutter 3.24.5 (stable) ");
    blob.extend_from_slice(b"a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\0");
    blob.extend_from_slice(&[0xf5, 0xf5, 0xdc, 0xdc]);
    blob.extend_from_slice(b"\0third_party/boringssl/src/ssl/x509.cc\0");
    blob.extend_from_slice(b"package:demo_app/main.dart\0");
    blob.extend_from_slice(b"flutter/platform\0");
    blob.extend_from_slice(b"https://api.example.invalid/v1\0");

    let rep = cuts::flutter_audit::audit_flutter_bytes("libflutter.so", &blob).unwrap();
    assert_eq!(rep.status, "complete");
    assert!(rep.snapshot_magic_found);
    assert_eq!(
        rep.engine_commit.as_deref(),
        Some("a1b2c3d4e5f60718293a4b5c6d7e8f9012345678")
    );
    assert_eq!(rep.dart_version.as_deref(), Some("3.24.5 (stable)"));
    assert!(
        rep.boringssl_markers
            .iter()
            .any(|m| m.source_file == "x509.cc")
    );
    assert!(
        rep.dart_packages
            .iter()
            .any(|p| p == "package:demo_app/main.dart")
    );
    assert!(rep.method_channels.iter().any(|c| c == "flutter/platform"));
}

#[test]
fn bu_16_ue_sdk_gen_recovers_fnamepool_and_emits_headers() {
    let mut bin = Vec::new();
    bin.extend_from_slice(b"++UE5+Release-5.4\0/Script/MyGame\0");
    // 2-byte aligned FNamePool entries: hdr = len << 6
    let push_fname = |buf: &mut Vec<u8>, s: &str| {
        if !buf.len().is_multiple_of(2) {
            buf.push(0);
        }
        let hdr = (s.len() as u16) << 6;
        buf.extend_from_slice(&hdr.to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
        if !buf.len().is_multiple_of(2) {
            buf.push(0);
        }
    };
    push_fname(&mut bin, "None");
    push_fname(&mut bin, "ByteProperty");
    push_fname(&mut bin, "UMyGameInstance");
    push_fname(&mut bin, "FPlayerSaveData");

    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("bu16_ue_sdk");
    let _ = std::fs::remove_dir_all(&tmp);
    let rep = cuts::ue_sdk_gen::dump_ue_sdk_bytes(&bin, Some(&tmp), 64).unwrap();
    assert_eq!(rep.status, "complete");
    assert_eq!(rep.engine_version.as_deref(), Some("++UE5+Release-5.4"));
    assert!(rep.fname_pool_blocks_detected >= 1);
    assert!(rep.script_packages.contains(&"/Script/MyGame".to_owned()));
    assert!(rep.classes.iter().any(|c| c.cpp_name == "UMyGameInstance"));
    assert!(tmp.join("SDK").join("ue_schema.json").is_file());
    assert!(tmp.join("SDK").join("UnrealSDK.hpp").is_file());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn bu_17_il2cpp_dumper_bundle_writes_script_json_and_header() {
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("bu17_il2cpp_dump");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let meta = build_synthetic_il2cpp_v29_metadata();
    let meta_path = tmp.join("global-metadata.dat");
    let bin_path = tmp.join("dummy.so");
    std::fs::write(&meta_path, &meta).unwrap();
    std::fs::write(&bin_path, b"\x7fELF\x02\x01\x01\x00").unwrap();

    let out_dir = tmp.join("out");
    let rep = cuts::il2cpp::export_il2cpp_dumper_bundle(
        &bin_path,
        Some(&meta_path),
        Some(0x10000),
        &out_dir,
    )
    .unwrap();
    assert_eq!(rep.status, "complete");
    assert_eq!(rep.metadata_version, 29);
    assert_eq!(rep.image_base_override, 0x10000);
    assert!(out_dir.join("script.json").is_file());
    assert!(out_dir.join("il2cpp.h").is_file());
    assert!(out_dir.join("dump.cs").is_file());
    let _ = std::fs::remove_dir_all(&tmp);
}

fn build_synthetic_il2cpp_v29_metadata() -> Vec<u8> {
    // Minimal valid IL2CPP v29 header with 1 image, 1 type, 1 field, 1 method, 1 string.
    let mut b = vec![0u8; 0x200];
    b[0..4].copy_from_slice(&0xFAB1_1BAFu32.to_le_bytes());
    b[4..8].copy_from_slice(&29u32.to_le_bytes());
    // stringLiteralOffset = 0x100 (count 0), stringOffset = 0x120
    let put_u32 = |buf: &mut [u8], off: usize, v: u32| {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    put_u32(&mut b, 0x08, 0x100); // stringLiteralOffset
    put_u32(&mut b, 0x0C, 0);
    put_u32(&mut b, 0x10, 0x100); // stringLiteralDataOffset
    put_u32(&mut b, 0x14, 0);
    put_u32(&mut b, 0x18, 0x110); // stringOffset
    put_u32(&mut b, 0x1C, 0x40);
    b[0x110..0x119].copy_from_slice(b"DemoGame\0");
    b[0x119..0x120].copy_from_slice(b"Player\0");
    b[0x120..0x127].copy_from_slice(b"health\0");
    b[0x127..0x12C].copy_from_slice(b"Heal\0");
    // Ensure all other header offsets point safely to 0x180 with 0 size.
    for slot in (0x20..0x100).step_by(8) {
        put_u32(&mut b, slot, 0x180);
        put_u32(&mut b, slot + 4, 0);
    }
    b
}

#[test]
fn bu_18_binsync_roundtrip_and_hex_struct_eval() {
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("bu18_binsync_hex");
    let _ = std::fs::remove_dir_all(&tmp);
    let state = cuts::binsync_io::BinSyncState {
        user: "alice".to_owned(),
        functions: vec![cuts::binsync_io::BinSyncFunction {
            addr: 0x401000,
            name: "parse_hdr".to_owned(),
            ret_type: Some("int".to_owned()),
            header: Some("int parse_hdr(const void* buf)".to_owned()),
            last_change: None,
        }],
        comments: vec![cuts::binsync_io::BinSyncComment {
            addr: 0x401004,
            comment: "magic check".to_owned(),
            decompiled: true,
        }],
        structs: vec![cuts::binsync_io::BinSyncStruct {
            name: "Packet".to_owned(),
            size: 8,
            fields: vec![cuts::binsync_io::BinSyncStructField {
                offset: 0,
                name: "magic".to_owned(),
                ty: "u32".to_owned(),
                size: 4,
            }],
        }],
    };
    let written = cuts::binsync_io::export_binsync_dir(&state, &tmp).unwrap();
    assert_eq!(written.len(), 3);
    let loaded = cuts::binsync_io::import_binsync_dir(&tmp, Some("alice")).unwrap();
    assert_eq!(loaded.functions, state.functions);
    assert_eq!(loaded.comments, state.comments);
    assert_eq!(loaded.structs, state.structs);

    let schema = cuts::hex_pattern::HexStructSchema {
        name: "MiniHdr".to_owned(),
        endian: Some("le".to_owned()),
        fields: vec![
            cuts::hex_pattern::HexFieldSpec {
                name: "magic".to_owned(),
                ty: "bytes[4]".to_owned(),
                count: None,
                expected_hex: Some("43555453".to_owned()),
            },
            cuts::hex_pattern::HexFieldSpec {
                name: "count".to_owned(),
                ty: "u16".to_owned(),
                count: None,
                expected_hex: None,
            },
            cuts::hex_pattern::HexFieldSpec {
                name: "items".to_owned(),
                ty: "u8".to_owned(),
                count: Some(serde_json::json!("count")),
                expected_hex: None,
            },
            cuts::hex_pattern::HexFieldSpec {
                name: "tag".to_owned(),
                ty: "cstr".to_owned(),
                count: None,
                expected_hex: None,
            },
        ],
    };
    let mut raw = Vec::new();
    raw.extend_from_slice(b"CUTS");
    raw.extend_from_slice(&3u16.to_le_bytes());
    raw.extend_from_slice(&[10, 20, 30]);
    raw.extend_from_slice(b"ok\0");
    let eval = cuts::hex_pattern::eval_hex_struct_bytes(&raw, &schema, 0).unwrap();
    assert!(eval.all_magic_ok);
    assert_eq!(eval.fields[2].value, serde_json::json!([10, 20, 30]));
    assert_eq!(eval.fields[3].value, serde_json::json!("ok"));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn bu_19_dex_obfuscation_audit_folds_char_arrays_and_detects_markers() {
    let mut fake_dex = Vec::new();
    fake_dex.extend_from_slice(b"dex\n035\0allatori_marker_here");
    while !fake_dex.len().is_multiple_of(2) {
        fake_dex.push(0);
    }
    // fill-array-data payload (0x0300, width=1, count=6, "SECRET")
    fake_dex.extend_from_slice(&[0x00, 0x03, 0x01, 0x00]);
    fake_dex.extend_from_slice(&6u32.to_le_bytes());
    fake_dex.extend_from_slice(b"SECRET");
    let rep = cuts::dalvik_java::audit_dex_obfuscation_bytes(&[fake_dex.as_slice()]);
    assert!(
        rep.detected_obfuscators
            .iter()
            .any(|h| h.name == "Allatori")
    );
    assert!(rep.folded_char_arrays.contains(&"SECRET".to_owned()));
}

#[test]
fn bu_20_trace_gen_emits_readonly_diagnostic_scripts() {
    let frida = cuts::trace_gen::generate_trace_script_from_bytes(
        "libdemo.so",
        b"not_an_elf",
        cuts::trace_gen::TraceScriptFormat::FridaLog,
        None,
        16,
    )
    .unwrap();
    assert!(frida.script.contains("Read-only diagnostic logger"));
    assert!(!frida.script.contains("retval.replace"));
    assert!(!frida.script.contains("Memory.patchCode"));

    let gdb = cuts::trace_gen::TraceScriptFormat::parse("gdb-py").unwrap();
    assert_eq!(gdb.as_str(), "gdb-py");
    let lldb = cuts::trace_gen::TraceScriptFormat::parse("lldb-py").unwrap();
    assert_eq!(lldb.as_str(), "lldb-py");
    let x64 = cuts::trace_gen::TraceScriptFormat::parse("x64dbg-txt").unwrap();
    assert_eq!(x64.as_str(), "x64dbg-txt");
}

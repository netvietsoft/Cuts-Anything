//! Comprehensive E2E test suite verifying all Group 1 (VM / bytecode / container / shader)
//! and Group 2 (Go / Rust / Delphi / VB6 / Zig / Nim / Dlang / OCaml / Haskell / Fortran)
//! native-language AST reconstructors and human-readable output generation.

mod common;

use anyhow::Result;
use common::{Scratch, corpus};
use cuts::{
    artifact::{self, ArtifactKind},
    backend_vm, delphi_vb6_ast, game_vm_extra, go_ast, js_vm, rust_ast, shader_ast, symbols,
    systems_func_ast::{self, NativeLangKind},
    ue5_zen, verify_build, web3_vm, win_script,
};
use serde_json::json;
use std::fs;
use std::io::Write as _;

#[test]
fn group1_all_vms_shaders_and_scripts_lift_to_native_source() -> Result<()> {
    let scratch = Scratch::new("group1_all_vms_e2e");

    // 1. V8 .jsc & QuickJS -> JavaScript
    let mut jsc = Vec::new();
    jsc.extend_from_slice(&0xC0DE_0542u32.to_le_bytes());
    jsc.extend_from_slice(&0x2233_4455u32.to_le_bytes());
    jsc.extend_from_slice(&0x20u32.to_le_bytes());
    jsc.extend_from_slice(&[0u8; 20]);
    jsc.extend_from_slice(b"checkLicense\0V8BC\x01\x01\x04\x00\x00\x00\x0c\x07\x28\x00\xa9");
    let jsc_path = scratch.file("app.jsc", &jsc);
    assert_eq!(artifact::kind(&jsc_path)?, ArtifactKind::V8Bytecode);
    let jrep = js_vm::decompile_js_vm_path(&jsc_path)?;
    assert!(
        jrep.javascript.contains("function checkLicense("),
        "{}",
        jrep.javascript
    );

    // 2. UE5 Zen IOStore (.utoc + .ucas) + Zen summary
    let payload = b"UE5 Zen Asset Payload".to_vec();
    let mut zenc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    zenc.write_all(&payload)?;
    let zdata = zenc.finish()?;
    let mut utoc = vec![0u8; 144];
    utoc[..16].copy_from_slice(&ue5_zen::UTOC_MAGIC);
    utoc[16] = 3;
    utoc[20..24].copy_from_slice(&144u32.to_le_bytes());
    utoc[24..28].copy_from_slice(&1u32.to_le_bytes());
    utoc[28..32].copy_from_slice(&1u32.to_le_bytes());
    utoc[32..36].copy_from_slice(&12u32.to_le_bytes());
    utoc[36..40].copy_from_slice(&1u32.to_le_bytes());
    utoc[40..44].copy_from_slice(&32u32.to_le_bytes());
    utoc[44..48].copy_from_slice(&65536u32.to_le_bytes());
    utoc[52..56].copy_from_slice(&1u32.to_le_bytes());
    utoc[80] = 0x01;
    utoc.extend_from_slice(&[9, 8, 7, 6, 5, 4, 3, 2, 0, 0, 0, 1]);
    utoc.extend_from_slice(&[0, 0, 0, 0, 0]);
    utoc.extend_from_slice(&(payload.len() as u64).to_be_bytes()[3..8]);
    utoc.extend_from_slice(&[0, 0, 0, 0, 0]);
    utoc.extend_from_slice(&(zdata.len() as u32).to_le_bytes()[0..3]);
    utoc.extend_from_slice(&(payload.len() as u32).to_le_bytes()[0..3]);
    utoc.push(1);
    let mut method = [0u8; 32];
    method[..4].copy_from_slice(b"Zlib");
    utoc.extend_from_slice(&method);
    let utoc_path = scratch.file("chunk0.utoc", &utoc);
    let ucas_path = scratch.file("chunk0.ucas", &zdata);
    assert_eq!(artifact::kind(&utoc_path)?, ArtifactKind::Ue5IoStoreToc);
    let ext_dir = scratch.path().join("ue5_out");
    let urep = ue5_zen::extract_iostore(&utoc_path, Some(&ucas_path), &ext_dir, None, 10)?;
    assert_eq!(urep.files_extracted, 1);

    // 3. Ruby YARV & Flash AVM1 ActionScript 1/2
    let mut yarb = b"YARB".to_vec();
    yarb.extend_from_slice(&3u32.to_le_bytes());
    yarb.extend_from_slice(&3u32.to_le_bytes());
    yarb.extend_from_slice(&[0u8; 12]);
    yarb.extend_from_slice(b"calc\0YBC\0\x01\x05\x00\x03\x05\x00\x00\x00\x07\x0e");
    let ypath = scratch.file("script.yarb", &yarb);
    assert_eq!(artifact::kind(&ypath)?, ArtifactKind::RubyYarv);
    let rrep = game_vm_extra::decompile_rgss_or_ruby_path(&ypath)?;
    assert!(
        rrep.ruby_source.contains("return (arg0 + 5)"),
        "{}",
        rrep.ruby_source
    );

    // 4. Squirrel .cnut
    let mut cnut = vec![0xFA, 0xFA];
    cnut.extend_from_slice(b"RIQS");
    cnut.extend_from_slice(&1u32.to_le_bytes());
    cnut.extend_from_slice(b"SQOP\x02\x00\x00\x00");
    cnut.extend_from_slice(&42i32.to_le_bytes());
    cnut.extend_from_slice(&[0x02, 0, 0, 0]); // _OP_LOADINT s0 = 42
    cnut.extend_from_slice(&0i32.to_le_bytes());
    cnut.extend_from_slice(&[0x17, 0, 0, 0]); // _OP_RETURN s0
    let cpath = scratch.file("mod.cnut", &cnut);
    assert_eq!(artifact::kind(&cpath)?, ArtifactKind::SquirrelBytecode);
    let srep = game_vm_extra::decompile_squirrel_cnut(&cnut)?;
    assert!(
        srep.squirrel_source.contains("local s0 = 42;"),
        "{}",
        srep.squirrel_source
    );

    // 5. DirectX DXIL (raw LLVM BC) -> HLSL & Apple metallib -> Metal
    let dxil = b"BC\xc0\xde\x00\x00\x00\x00dx.op.loadInput\0dx.op.sample\0dx.op.storeOutput\0";
    let hrep = shader_ast::decompile_directx_to_hlsl(dxil)?;
    assert!(hrep.hlsl.contains("Sample("), "{}", hrep.hlsl);

    let mut mtlb = vec![0u8; 88];
    mtlb[..4].copy_from_slice(shader_ast::MTLB_MAGIC);
    mtlb[6..8].copy_from_slice(&2u16.to_le_bytes());
    mtlb[24..32].copy_from_slice(&88u64.to_le_bytes());
    let mut ent = b"NAME\x0b\x00computeFn\0\x00TYPE\x01\x00\x02ENDT".to_vec();
    let rec = (ent.len() + 4) as u32;
    let mut fl = 1u32.to_le_bytes().to_vec();
    fl.extend_from_slice(&rec.to_le_bytes());
    fl.append(&mut ent);
    mtlb[32..40].copy_from_slice(&(fl.len() as u64).to_le_bytes());
    mtlb.extend_from_slice(&fl);
    let mpath = scratch.file("lib.metallib", &mtlb);
    assert_eq!(artifact::kind(&mpath)?, ArtifactKind::AppleMetallib);
    let mrep = shader_ast::decompile_metallib_path(&mpath)?;
    assert!(
        mrep.metal_source.contains("kernel void computeFn("),
        "{}",
        mrep.metal_source
    );

    // 6. AutoIt v3 .a3x & Batch wrapper
    let mut a3x = win_script::AU3_MAGIC.to_vec();
    a3x.extend_from_slice(b"AU3!EA06");
    a3x.extend_from_slice(&1u32.to_le_bytes());
    a3x.extend_from_slice(&[0x00, 34, 0, 0, 0, 0x05, 0, 0, 0, 0, 0x7F]); // Return 0
    let apath = scratch.file("demo.a3x", &a3x);
    assert_eq!(artifact::kind(&apath)?, ArtifactKind::AutoItA3x);
    let wrep = win_script::decompile_winscript_path(&apath)?;
    assert!(
        wrep.script_source.contains("Return 0"),
        "{}",
        wrep.script_source
    );

    // 7. BEAM Erlang, Perl PLBC, Tcl .tbc
    let mut atu8 = vec![0, 0, 0, 1, 6, b'w', b'o', b'r', b'k', b'e', b'r'];
    let mut beam = b"FOR1".to_vec();
    beam.extend_from_slice(&((12 + atu8.len() + 2) as u32).to_be_bytes());
    beam.extend_from_slice(b"BEAMAtU8");
    beam.extend_from_slice(&(atu8.len() as u32).to_be_bytes());
    beam.append(&mut atu8);
    beam.extend_from_slice(&[0, 0]);
    let bpath = scratch.file("worker.beam", &beam);
    assert_eq!(artifact::kind(&bpath)?, ArtifactKind::BeamModule);
    let brep = backend_vm::decompile_beam_path(&bpath)?;
    assert!(brep.source.contains("-module(worker)."), "{}", brep.source);

    let perl_rep = backend_vm::decompile_perl_or_tcl(b"PLBC\x01\x00\x00\x00hello_perl")?;
    assert_eq!(perl_rep.language, "perl");
    let tcl_rep =
        backend_vm::decompile_perl_or_tcl(b"# TclPro::Compiler::ByteCode 1.7\nputs ok\n")?;
    assert_eq!(tcl_rep.language, "tcl");

    // 8. Move VM & Starknet Cairo
    let mut mv = web3_vm::MOVE_MAGIC.to_vec();
    mv.extend_from_slice(&6u32.to_le_bytes());
    mv.push(1);
    mv.extend_from_slice(&[0x07, 0, 6, 5, b't', b'o', b'k', b'e', b'n']);
    let mvpath = scratch.file("token.mv", &mv);
    assert_eq!(artifact::kind(&mvpath)?, ArtifactKind::MoveBytecode);
    assert_eq!(web3_vm::decompile_move_path(&mvpath)?.status, "complete");

    let sierra = json!({
        "contract_name": "Vault",
        "entry_points_by_type": { "CONSTRUCTOR": [{ "name": "ctor", "function_idx": 0 }] }
    });
    let crep = web3_vm::decompile_starknet_sierra(sierra.to_string().as_bytes())?;
    assert!(
        crep.cairo_source.contains("mod Vault {"),
        "{}",
        crep.cairo_source
    );
    Ok(())
}

#[test]
fn group2_all_native_languages_and_verify_build_integration() -> Result<()> {
    let scratch = Scratch::new("group2_native_langs_e2e");

    // Verify Rust v0 demangling is active through `cuts::symbols::demangle`!
    assert_eq!(
        symbols::demangle("_RNvNtCs1234_6my_app4core4init"),
        Some(("my_app::core::init".to_owned(), "rust_v0"))
    );

    // Go ELF symbol detection + AST rewrite
    let code = [0x90u8, 0x90, 0xC3, 0x00, 0x00, 0x00, 0x00, 0x00];
    let rust_elf = corpus::elf64(
        62,
        &code,
        &[("_RNvCs1234_7demoapp4main".to_owned(), 0, 3)],
        Vec::new(),
        false,
    );
    assert!(rust_ast::is_rust_binary_bytes(&rust_elf.bytes));

    let go_sym = go_ast::parse_go_symbol("example.com/game.(*Player).Move");
    assert_eq!(go_sym.receiver_type.as_deref(), Some("Player"));
    let (go_body, _) = go_ast::lift_c_to_go_body("runtime.newproc(tick);", Some("Player"));
    assert!(go_body.contains("go tick"), "{go_body}");

    // Delphi TPF0 & VB6 VB5!
    assert!(delphi_vb6_ast::is_delphi_pe_bytes(b"MZ...TPF0..."));
    assert!(delphi_vb6_ast::is_vb6_pe_bytes(b"MZ...VB5!..."));

    // All 6 systems/functional languages detected & lifted cleanly
    let ws = scratch.path().join("polyglot_ws");
    fs::create_dir_all(&ws)?;
    for (lang, syms, fname, body) in [
        (
            NativeLangKind::Zig,
            vec!["__zig_probe_stack".to_owned()],
            "app.zig",
            "pub fn main() void {}\n",
        ),
        (
            NativeLangKind::Nim,
            vec!["NimMain".to_owned()],
            "app.nim",
            "proc main*() =\n  echo 1\n",
        ),
        (
            NativeLangKind::Dlang,
            vec!["_Dmain".to_owned()],
            "app.d",
            "module app;\nvoid main() {}\n",
        ),
        (
            NativeLangKind::Ocaml,
            vec!["caml_startup".to_owned()],
            "app.ml",
            "let main x = x\n",
        ),
        (
            NativeLangKind::Haskell,
            vec!["hs_init".to_owned()],
            "App.hs",
            "module App where\nmain = 1\n",
        ),
        (
            NativeLangKind::Fortran,
            vec!["_gfortran_st_write".to_owned()],
            "main.f90",
            "module m\nend module m\n",
        ),
    ] {
        assert_eq!(
            systems_func_ast::detect_systems_or_func_language(&syms),
            Some(lang)
        );
        fs::write(ws.join(fname), body)?;
    }
    let vrep = verify_build::verify_workspace_build(&ws)?;
    assert_eq!(vrep.status, "ok", "{vrep:?}");

    // Wave 1: .NET NativeAOT synthetic MethodTable container
    let mut nmt = b"NMT1".to_vec();
    nmt.extend_from_slice(&1u32.to_le_bytes());
    nmt.extend_from_slice(b"SampleApp.Worker\0");
    let aot = cuts::dotnet_aot::decompile_nativeaot_bytes(
        &nmt,
        "sample.exe",
        cuts::oss_resolver::OssPolicy::Auto,
    )?;
    assert!(aot.status == "complete" || aot.status == "partial");

    // Wave 2: LLVM bitcode wrapper accepted cleanly by parser
    let mut bc = vec![0u8; 24];
    bc[0..4].copy_from_slice(&0x0B17_C0DEu32.to_le_bytes());
    bc[8..12].copy_from_slice(&20u32.to_le_bytes());
    bc[12..16].copy_from_slice(&4u32.to_le_bytes());
    bc[20..24].copy_from_slice(&[b'B', b'C', 0xC0, 0xDE]);
    let mod_parsed = cuts::llvm_bitcode::parse_module(&bc)?;
    assert!(mod_parsed.wrapped);

    // Wave 3: UE5 Zen Package summary header + embedded Kismet bytecode stub
    let mut znp = b"ZNP1".to_vec();
    znp.extend_from_slice(&1u32.to_le_bytes());
    let nm = b"ExecuteZen\0";
    znp.extend_from_slice(&(nm.len() as u32).to_le_bytes());
    znp.extend_from_slice(nm);
    znp.extend_from_slice(&1u32.to_le_bytes());
    znp.extend_from_slice(&(nm.len() as u32).to_le_bytes());
    znp.extend_from_slice(nm);
    if znp.len() < 64 {
        znp.resize(64, 0);
    }
    let zrep = ue5_zen::parse_zen_package_summary(&znp)?;
    assert!(zrep.hpp_summary.contains("class ExecuteZen"));
    Ok(())
}

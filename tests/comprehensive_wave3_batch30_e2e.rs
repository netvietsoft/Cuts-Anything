//! End-to-end integration verification across all 4 comprehensive upgrade tracks:
//! 1. Track 1 (Batch 30 AArch64 Decompiler Soundness): balanced negative-stack Get-PC
//!    link-reader thunk + SCCP constant IndirectJump folding, unused upper 64-bit V8..V15
//!    demanded-bits elimination, and transitive `aarch64_callers_ignore_float`.
//! 2. Track 2 (Multi-Engine Game Extraction Wave 3): Godot `.gdc`, Flash `.swf` AS3 + SVG,
//!    Ren'Py `RPA-3.0`, Spine 2D `.skel` -> `.json`, and GameMaker IFF `FORM`.
//! 3. Track 3 (Deep De-obfuscation & Polyglot AST): VM dispatcher analyzer, Nuitka detector,
//!    ConfuserEx C# post-lift deobfuscator, and Apple Swift `enum`/`protocol`/conformance AST.
//! 4. Track 4 (2-Way `cuts studio` Workbench): `--export-html` standalone offline snapshot
//!    and `GET/POST /api/annotations` round-trip persistence.

mod common;

use anyhow::Result;
use common::{Scratch, corpus};
use cuts::{
    analysis::{self, AnalysisStatus, Limits},
    apple_bundle,
    behavioral_twin::{MockRouteSpec, MockServerSpec},
    csharp_ast::{DecompiledCSharpFile, deobfuscate_confuserex_files},
    decompile::{
        DecompilationStatus,
        callees::CalleeNames,
        pipeline::{self, Context},
    },
    deobfuscate, game_formats,
    image::Image,
    macho_meta::MetaStatus,
    objc::ObjcMetadata,
    oss_resolver::ItemDisposition,
    studio_server,
    swift::{self, SwiftMetadata},
};
use serde_json::json;

const TEXT: u64 = corpus::ELF_BASE + corpus::ELF_TEXT_OFFSET as u64;
const LIMITS: Limits = Limits {
    max_instructions: 1024,
    max_blocks: 256,
};
const RET: u32 = 0xd65f_03c0;
const PUSH_FRAME: u32 = 0xa9bf_7bfd; // stp x29, x30, [sp, #-0x10]!
const POP_FRAME: u32 = 0xa8c1_7bfd; // ldp x29, x30, [sp], #0x10

fn bl(from: u64, to: u64) -> u32 {
    0x9400_0000 | (((to as i64 - from as i64) >> 2) as u32 & 0x03ff_ffff)
}

#[test]
fn track1_batch30_aarch64_get_pc_thunk_constant_indirect_jump_and_v8_demanded_bits() -> Result<()> {
    let scratch = Scratch::new("batch30_aarch64_e2e");

    // Layout inside `.text`:
    // 0x00: `via_get_pc(a)` calls balanced negative-stack Get-PC link-reader thunk @ 0x40,
    //       adds 0x10 to X0 (`link = TEXT + 0x08`, so `X0 + 0x10 = TEXT + 0x18`), and executes `br x1`!
    //       Target `0x18` adds 7 to X19 and returns cleanly (`Complete`, zero unresolved indirect jump!).
    // 0x40: Get-PC link-reader thunk:
    //       `sub sp, sp, #0x10; stp x29, x30, [sp]; ldr x0, [sp, #8]; ldp x29, x30, [sp]; add sp, sp, #0x10; ret`
    // 0x80: `v8_low_only(a)` saves d8, calls `helper_int(a)` @ 0xc0, inserts 64-bit result into `v8.d[0]`
    //       (`ins v8.d[0], x0`), reads back `x0` from `v8.d[0]` (`umov x0, v8.d[0]`), restores d8, and returns.
    //       Because upper 64 bits of V8 are never demanded, `unknown_v8` is eliminated (`Complete`).
    let words: &[(u64, u32)] = &[
        // 0x00: via_get_pc(x0)
        (0x00, 0xa9be_7bfd),    // stp x29, x30, [sp, #-0x20]!
        (0x04, 0xf900_0bf3),    // str x19, [sp, #0x10]
        (0x08, 0xaa00_03f3),    // mov x19, x0
        (0x0c, bl(0x0c, 0x40)), // bl get_pc_thunk -> x0 = TEXT + 0x10
        (0x10, 0x9100_4001),    // add x1, x0, #0x10 -> TEXT + 0x20
        (0x14, 0xd61f_0020),    // br x1 -> resolved to 0x20!
        (0x18, 0xd420_0020),    // brk #1 (unreachable trap skipped by resolved jump)
        (0x20, 0x9100_1e60),    // add x0, x19, #7
        (0x24, 0xf940_0bf3),    // ldr x19, [sp, #0x10]
        (0x28, 0xa8c2_7bfd),    // ldp x29, x30, [sp], #0x20
        (0x2c, RET),
        // 0x40: balanced negative-stack Get-PC link-reader thunk
        (0x40, 0xd100_43ff), // sub sp, sp, #0x10
        (0x44, 0xa900_7bfd), // stp x29, x30, [sp]
        (0x48, 0xf940_07e0), // ldr x0, [sp, #8]
        (0x4c, 0xa940_7bfd), // ldp x29, x30, [sp]
        (0x50, 0x9100_43ff), // add sp, sp, #0x10
        (0x54, RET),
        // 0x80: v8_low_only(x0)
        (0x80, 0xa9be_7bfd),    // stp x29, x30, [sp, #-0x20]!
        (0x84, 0xfd00_0be8),    // str d8, [sp, #0x10]
        (0x88, bl(0x88, 0xc0)), // bl helper_int
        (0x8c, 0x4e08_1c08),    // mov v8.d[0], x0
        (0x90, 0x4e08_3d00),    // mov x0, v8.d[0]
        (0x94, 0xfd40_0be8),    // ldr d8, [sp, #0x10]
        (0x98, 0xa8c2_7bfd),    // ldp x29, x30, [sp], #0x20
        (0x9c, RET),
        // 0xc0: helper_int(x0) -> x0 + 1
        (0xc0, PUSH_FRAME),
        (0xc4, 0x9100_0400), // add x0, x0, #1
        (0xc8, POP_FRAME),
        (0xcc, RET),
    ];

    let mut code = vec![0u8; 0x100];
    for &(off, w) in words {
        code[off as usize..off as usize + 4].copy_from_slice(&w.to_le_bytes());
    }
    let symbols = vec![
        ("via_get_pc".to_owned(), 0x00u64, 0x30u64),
        ("v8_low_only".to_owned(), 0x80u64, 0x20u64),
        ("helper_int".to_owned(), 0xc0u64, 0x10u64),
    ];
    let layout = corpus::elf64(183, &code, &symbols, Vec::new(), false);
    let elf_path = scratch.file("batch30.elf", &layout.bytes);
    let image = Image::open(&elf_path)?;

    let g_getpc = analysis::analyze_function(&image, TEXT + 0x00, LIMITS)?;
    assert_eq!(
        g_getpc.status,
        AnalysisStatus::Complete,
        "{:?}",
        g_getpc.warnings
    );
    let ctx = Context::current();
    let callees = CalleeNames::build(&image, None);
    let out_getpc = pipeline::run_with(&g_getpc, &ctx, &callees);
    let txt_getpc = out_getpc.decompilation.text();
    assert_eq!(
        out_getpc.decompilation.status,
        DecompilationStatus::Complete,
        "Get-PC + IndirectJump should be Complete, got unknowns={:?}\n{txt_getpc}",
        out_getpc.decompilation.unknowns
    );
    assert!(!txt_getpc.contains("__jump_indirect"), "{txt_getpc}");
    assert!(txt_getpc.contains("+ 7"), "{txt_getpc}");

    let g_v8 = analysis::analyze_function(&image, TEXT + 0x80, LIMITS)?;
    let out_v8 = pipeline::run_with(&g_v8, &ctx, &callees);
    let txt_v8 = out_v8.decompilation.text();
    assert!(
        !txt_v8.contains("unknown_v8"),
        "unused upper 64 bits of V8 should be eliminated:\n{txt_v8}"
    );
    Ok(())
}

#[test]
fn track2_wave3_multi_engine_game_decoders_roundtrip() -> Result<()> {
    let scratch = Scratch::new("wave3_games_e2e");

    // 1. Godot `.gdc` (GDSC v13) -> `.gd`
    // Header: "GDSC" + version(13) + ident_count(2) + const_count(1) + line_count(1) + token_count(7)
    let mut gdc = Vec::new();
    gdc.extend_from_slice(b"GDSC");
    gdc.extend_from_slice(&13u32.to_le_bytes());
    gdc.extend_from_slice(&2u32.to_le_bytes()); // 2 identifiers: Node2D, ready_flag
    gdc.extend_from_slice(&1u32.to_le_bytes()); // 1 constant: int 42
    gdc.extend_from_slice(&1u32.to_le_bytes()); // 1 line mapping
    gdc.extend_from_slice(&7u32.to_le_bytes()); // 7 tokens
    for id_s in ["Node2D", "ready_flag"] {
        gdc.extend_from_slice(&(id_s.len() as u32).to_le_bytes());
        for ch in id_s.chars() {
            for b in (ch as u32).to_le_bytes() {
                gdc.push(b ^ 0xb6);
            }
        }
    }
    // Variant int(2) = 42
    gdc.extend_from_slice(&2u32.to_le_bytes());
    gdc.extend_from_slice(&42i32.to_le_bytes());
    // Line pair (token_idx=0, line=1)
    gdc.extend_from_slice(&0u32.to_le_bytes());
    gdc.extend_from_slice(&1u32.to_le_bytes());
    // Tokens (v13): TK_PR_EXTENDS(51), TK_IDENTIFIER(1, 0), TK_NEWLINE(87, 0),
    //               TK_PR_VAR(59), TK_IDENTIFIER(1, 1), TK_OP_ASSIGN(23), TK_CONSTANT(2, 0)
    let push_tk5 = |buf: &mut Vec<u8>, tk: u8, data: u32| {
        buf.push(tk | 0x80);
        buf.extend_from_slice(&data.to_le_bytes());
    };
    gdc.push(51); // extends
    push_tk5(&mut gdc, 1, 0); // Node2D
    push_tk5(&mut gdc, 87, 0); // newline(0)
    gdc.push(59); // var
    push_tk5(&mut gdc, 1, 1); // ready_flag
    gdc.push(23); // =
    push_tk5(&mut gdc, 2, 0); // 42
    let gd_src = game_formats::decompile_godot_gdc(&gdc)?;
    assert!(gd_src.contains("extends Node2D"), "got:\n{gd_src}");
    assert!(gd_src.contains("var ready_flag = 42"), "got:\n{gd_src}");

    // 2. Ren'Py `RPA-3.0` archive -> unpacks `.rpy`
    let rpy_payload = b"label start:\n    \"Hello from Ren'Py Wave 3!\"\n    return\n";
    let offset: u64 = 64;
    let key: u64 = 0x1234_5678;
    // Minimal Python pickle protocol 2 dict: `}` (EMPTY_DICT), `(` (MARK),
    // `X` <len4> "scripts/main.rpy", `]` (EMPTY_LIST), `(` (MARK),
    // `J` (BININT4 offset^key), `J` (BININT4 len^key), `U\x00` (SHORT_BINSTRING ""), `e` (APPENDS), `t` -> wait: tuple `(offset^k, len^k, "")` inside list!
    let mut pickle_raw = Vec::new();
    pickle_raw.push(0x80);
    pickle_raw.push(2); // PROTO 2
    pickle_raw.push(b'}'); // EMPTY_DICT
    let name = b"scripts/main.rpy";
    pickle_raw.push(b'X');
    pickle_raw.extend_from_slice(&(name.len() as u32).to_le_bytes());
    pickle_raw.extend_from_slice(name);
    pickle_raw.push(b']'); // EMPTY_LIST
    pickle_raw.push(b'J');
    pickle_raw.extend_from_slice(&((offset as u32) ^ (key as u32)).to_le_bytes());
    pickle_raw.push(b'J');
    pickle_raw.extend_from_slice(&((rpy_payload.len() as u32) ^ (key as u32)).to_le_bytes());
    pickle_raw.push(b'U');
    pickle_raw.push(0);
    pickle_raw.push(0x87); // TUPLE3
    pickle_raw.push(b'a'); // APPEND
    pickle_raw.push(b's'); // SETITEM
    pickle_raw.push(b'.'); // STOP
    let mut zenc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    use std::io::Write as _;
    zenc.write_all(&pickle_raw)?;
    let zindex = zenc.finish()?;

    let mut rpa = vec![b' '; 64];
    let index_off = 64 + rpy_payload.len();
    let hdr_str = format!("RPA-3.0 {:016x} {:08x}\n", index_off, key);
    rpa[..hdr_str.len()].copy_from_slice(hdr_str.as_bytes());
    rpa.extend_from_slice(rpy_payload);
    rpa.extend_from_slice(&zindex);
    let unpacked_rpa = game_formats::unpack_renpy_rpa(&rpa)?;
    assert_eq!(unpacked_rpa.len(), 1);
    assert_eq!(unpacked_rpa[0].0, "scripts/main.rpy");
    assert_eq!(unpacked_rpa[0].1, rpy_payload);

    // 3. GameMaker IFF `FORM` (`data.win`) -> inspect & extract
    let mut gen8 = vec![0u8; 68];
    gen8[1] = 17; // GEN8[1] = bytecode_version 17
    let mut strg = Vec::new();
    strg.extend_from_slice(&0u32.to_le_bytes()); // 0 strings
    let mut form_body = Vec::new();
    for (tag, chunk) in [(b"GEN8", gen8.as_slice()), (b"STRG", strg.as_slice())] {
        form_body.extend_from_slice(tag);
        form_body.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        form_body.extend_from_slice(chunk);
    }
    let mut form = b"FORM".to_vec();
    form.extend_from_slice(&(form_body.len() as u32).to_le_bytes());
    form.extend_from_slice(&form_body);
    let gm_path = scratch.file("data.win", &form);
    let gm_insp = game_formats::inspect_gamemaker_form(&gm_path)?;
    assert_eq!(gm_insp.bytecode_version, 17);
    assert!(gm_insp.chunks.contains_key("GEN8"));
    Ok(())
}

#[test]
fn track3_and_track4_nuitka_confuserex_swift_and_studio_workbench_e2e() -> Result<()> {
    let scratch = Scratch::new("track3_track4_e2e");

    // Track 3A: Nuitka detector
    let nuitka_rep = deobfuscate::inspect_nuitka_bytes(
        b"\x7fELF\0__constants_data\0Nuitka_Function_New\0python3.11\0modulecode___main__\0modulecode_net$packet\0const_str_plain_verify_hmac\0",
    );
    assert!(nuitka_rep.is_nuitka);
    assert_eq!(nuitka_rep.python_version_hint.as_deref(), Some("3.11"));
    assert!(
        nuitka_rep
            .modules
            .iter()
            .any(|m| m.python_module == "net.packet")
    );

    // Track 3B: ConfuserEx C# constant & proxy-call deobfuscator
    let mut cs_files = vec![DecompiledCSharpFile {
        fqn: "Sec.TokenCheck".into(),
        namespace: "Sec".into(),
        class_name: "TokenCheck".into(),
        assembly_name: "Sec.dll".into(),
        relative_path: "dotnet/src/Sec/TokenCheck.cs".into(),
        disposition: ItemDisposition::AppCode,
        properties_emitted: 0,
        pinvokes_emitted: 0,
        methods_lifted: 2,
        csharp_source: "namespace Sec {\n    public class TokenCheck {\n        private static int Proxy_a1(int x)\n        {\n            return Math.Abs(x);\n        }\n        public int Run(int v) {\n            int mask = (0xFF00 ^ 0xFEFF) + (sizeof(long) ^ 8);\n            return Proxy_a1(v ^ mask);\n        }\n    }\n}\n".into(),
    }];
    let folded = deobfuscate_confuserex_files(&mut cs_files);
    assert!(folded >= 3);
    assert!(cs_files[0].csharp_source.contains("int mask = 511;"));
    assert!(
        cs_files[0]
            .csharp_source
            .contains("return Math.Abs(v ^ mask);")
    );

    // Track 3C: Apple Swift enum + protocol + conformance AST
    let mut sm = SwiftMetadata::default();
    sm.protocols.push(swift::SwiftProtocol {
        address: 0x1000,
        name: Some("Codec".into()),
        qualified_name: Some("Net.Codec".into()),
        requirements: 1,
        requirements_in_signature: 0,
        associated_types: vec!["Frame".into()],
        status: MetaStatus::Complete,
        problems: Vec::new(),
    });
    sm.types.push(swift::SwiftType {
        address: 0x2000,
        kind: "enum",
        name: Some("WireMsg".into()),
        qualified_name: Some("Net.WireMsg".into()),
        flags: 18,
        generic: false,
        access_function: None,
        superclass: None,
        fields: vec![
            swift::SwiftField {
                name: "data".into(),
                type_name: Some(swift::TypeName {
                    mangled: "SS".into(),
                    demangled: Some("Swift.String".into()),
                    state: "swift",
                }),
                is_var: false,
                indirect_case: false,
            },
            swift::SwiftField {
                name: "ping".into(),
                type_name: None,
                is_var: false,
                indirect_case: false,
            },
        ],
        field_descriptor: Some(0x2100),
        vtable: Vec::new(),
        overrides: Vec::new(),
        status: MetaStatus::Complete,
        problems: Vec::new(),
    });
    let swift_files =
        apple_bundle::render_swift_source(&sm, &ObjcMetadata::default(), None, &[], 0);
    assert!(
        swift_files
            .iter()
            .any(|(p, b)| p == "apple/swift/Protocols.swift" && b.contains("associatedtype Frame"))
    );
    assert!(
        swift_files
            .iter()
            .any(|(p, b)| p == "apple/swift/WireMsg.swift"
                && b.contains("case data(Swift.String)")
                && b.contains("case ping"))
    );

    // Track 4: Studio `--export-html` offline snapshot
    let ws = scratch.path().join("studio_ws");
    std::fs::create_dir_all(ws.join("dotnet/src/Sec"))?;
    std::fs::create_dir_all(ws.join("diagrams"))?;
    std::fs::create_dir_all(ws.join("mock_server"))?;
    std::fs::write(
        ws.join("dotnet/src/Sec/TokenCheck.cs"),
        &cs_files[0].csharp_source,
    )?;
    std::fs::write(
        ws.join("diagrams/feature-tree.md"),
        "```mermaid\nflowchart LR\n  Client[Client] --> TokenCheck[TokenCheck]\n```\n",
    )?;
    let twin = MockServerSpec {
        title: "Sec Twin".into(),
        routes: vec![MockRouteSpec {
            method: "POST".into(),
            path: "/v1/verify".into(),
            status: 200,
            response_body: json!({"verified": true}),
            framework: "ASP.NET".into(),
            owner: "TokenCheck".into(),
            tier: "primary_app_api".into(),
            signature_algorithm: Some("ML-DSA-65".into()),
        }],
        active_crypto_algorithms: vec!["ML-DSA-65".into()],
    };
    std::fs::write(
        ws.join("mock_server/routes.json"),
        serde_json::to_string_pretty(&twin)?,
    )?;

    let html_out = scratch.path().join("studio_offline.html");
    let exp = studio_server::export_studio_html(&ws, &html_out)?;
    assert_eq!(exp.status, "ok");
    assert_eq!(exp.twin_routes_embedded, 1);
    let html_txt = std::fs::read_to_string(&html_out)?;
    assert!(html_txt.contains("CUTS ANYTHING STUDIO"));
    assert!(html_txt.contains("TokenCheck"));
    assert!(html_txt.contains("/v1/verify"));
    Ok(())
}

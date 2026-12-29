//! Embedded Interactive 2-Way Web Workbench (`cuts studio`) built on `axum` + `tokio`.
//!
//! Serves a zero-CDN, dual-theme (Light / Dark Swiss Monolith), bilingual (`VI` / `EN`)
//! interactive reverse-engineering workbench and supports standalone `file:///` offline
//! HTML snapshot export (`cuts studio <WORKSPACE> --export-html <FILE>`):
//! - Overview & `[CUTS-NOTIFY]` Diagnostics health table with direct jump-to-code
//! - 2-Way Code & Cross-Reference (`xref`) Workbench with clickable symbol tokens,
//!   Back/Forward navigation stack, and persistent Symbol Rename & Audit Note annotations
//!   (`GET/POST /api/annotations` -> `diagnostics/studio-annotations.json`)
//! - 4 GFM Mermaid Architecture Diagrams rendered to interactive zoomable SVG with
//!   clickable node-to-source lineage inspection
//! - Classical & NIST Post-Quantum Cryptography (CNSA 2.0) + DRM/Obfuscation Audit Matrix
//! - Interactive Behavioral Twin API Tester (`/twin/*` live HTTP & offline route simulator)

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_LISTED_FILES: usize = 4096;
const MAX_SOURCE_READ_BYTES: u64 = 2 * 1024 * 1024;
const MAX_EMBEDDED_FILES: usize = 96;
const MAX_EMBEDDED_FILE_BYTES: usize = 96 * 1024;
const MAX_EMBEDDED_TOTAL_BYTES: usize = 1_800_000;
const MAX_ANNOTATIONS_ITEMS: usize = 512;
const ANNOTATIONS_REL_PATH: &str = "diagnostics/studio-annotations.json";

#[derive(Clone)]
struct StudioState {
    workspace_dir: PathBuf,
    canonical_root: PathBuf,
}

#[derive(Debug, Deserialize)]
pub struct SourceQuery {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceFileEntry {
    pub path: String,
    pub size: u64,
    pub lang: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceSymbolEntry {
    pub name: String,
    pub kind: String,
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StudioNote {
    pub id: String,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub text: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StudioAnnotations {
    #[serde(default)]
    pub renames: BTreeMap<String, String>,
    #[serde(default)]
    pub notes: Vec<StudioNote>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StudioExportReport {
    pub status: String,
    pub output_html: String,
    pub files_embedded: usize,
    pub symbols_indexed: usize,
    pub diagrams_embedded: usize,
    pub twin_routes_embedded: usize,
    pub bytes_written: usize,
}

fn read_json_optional(path: PathBuf) -> Option<Value> {
    fs::read_to_string(path).ok().and_then(|s| {
        let trimmed = s.strip_prefix('\u{FEFF}').unwrap_or(&s);
        serde_json::from_str::<Value>(trimmed).ok()
    })
}

fn load_annotations(ws: &Path) -> StudioAnnotations {
    fs::read_to_string(ws.join(ANNOTATIONS_REL_PATH))
        .ok()
        .and_then(|s| {
            let trimmed = s.strip_prefix('\u{FEFF}').unwrap_or(&s);
            serde_json::from_str::<StudioAnnotations>(trimmed).ok()
        })
        .unwrap_or_default()
}

fn is_valid_ident_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
        && !s.as_bytes()[0].is_ascii_digit()
}

fn sanitize_annotations(mut input: StudioAnnotations) -> Result<StudioAnnotations> {
    if input.renames.len() > MAX_ANNOTATIONS_ITEMS || input.notes.len() > MAX_ANNOTATIONS_ITEMS {
        bail!("annotations exceed 512 item cap");
    }
    let mut clean_renames = BTreeMap::new();
    for (old_k, new_v) in input.renames {
        let ok = old_k.trim();
        let nv = new_v.trim();
        if ok.is_empty() || nv.is_empty() || ok == nv {
            continue;
        }
        if !is_valid_ident_token(ok) || !is_valid_ident_token(nv) {
            bail!("invalid identifier in rename pair '{ok}' -> '{nv}'");
        }
        clean_renames.insert(ok.to_owned(), nv.to_owned());
    }
    for note in &mut input.notes {
        note.id = note.id.chars().take(64).collect();
        note.file = note.file.replace('\\', "/").chars().take(260).collect();
        note.text = note
            .text
            .chars()
            .filter(|c| !c.is_control() || *c == '\n')
            .take(1024)
            .collect();
        note.updated_at = note.updated_at.chars().take(48).collect();
        if let Some(ref mut sym) = note.symbol {
            *sym = sym.trim().chars().take(128).collect();
        }
    }
    input.notes.retain(|n| !n.text.trim().is_empty());
    input.renames = clean_renames;
    Ok(input)
}

fn save_annotations_to_disk(ws: &Path, ann: &StudioAnnotations) -> Result<()> {
    let dest = ws.join(ANNOTATIONS_REL_PATH);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let encoded = serde_json::to_string_pretty(ann)?;
    fs::write(dest, encoded)?;
    Ok(())
}

fn collect_workspace_files(ws: &Path) -> Vec<WorkspaceFileEntry> {
    let mut entries = Vec::new();
    let mut stack = vec![ws.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            if entries.len() >= MAX_LISTED_FILES {
                break;
            }
            let p = ent.path();
            if p.is_dir() {
                let dn = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !matches!(dn, ".git" | "target" | "classes_out" | ".cuts" | "unpacked") {
                    stack.push(p);
                }
                continue;
            }
            let Ok(rel) = p.strip_prefix(ws) else {
                continue;
            };
            let rel_s = rel.display().to_string().replace('\\', "/");
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("txt")
                .to_ascii_lowercase();
            let size = ent.metadata().map(|m| m.len()).unwrap_or(0);
            entries.push(WorkspaceFileEntry {
                path: rel_s,
                size,
                lang: ext,
            });
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries
}

fn collect_diagrams(ws: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for name in [
        "feature-tree.md",
        "lineage-tree.md",
        "system-activity.md",
        "process-flows.md",
    ] {
        if let Ok(txt) = fs::read_to_string(ws.join("diagrams").join(name)) {
            map.insert(name.to_owned(), txt);
        }
    }
    map
}

fn build_overview_value(ws: &Path) -> Value {
    let ann = load_annotations(ws);
    json!({
        "status": "ok",
        "workspace_dir": ws.file_name().and_then(|s| s.to_str()).unwrap_or("workspace"),
        "manifest": read_json_optional(ws.join(crate::reconstruct::MANIFEST_FILE)),
        "diagnostics": read_json_optional(ws.join("diagnostics/reconstruction-diagnostics.json")),
        "oss_report": read_json_optional(ws.join("oss/third-party-report.json")),
        "apple_bundle": read_json_optional(ws.join("apple/app-bundle.json")),
        "build_verification": read_json_optional(ws.join("verification/build-verification.json")),
        "dex_vmp_bindings": read_json_optional(ws.join("native/dex-vmp-bindings.json")),
        "annotations_count": ann.renames.len() + ann.notes.len(),
    })
}

fn build_crypto_value(ws: &Path) -> Value {
    let signing = read_json_optional(ws.join("api/signing-pipeline.json"));
    let routes = read_json_optional(ws.join("mock_server/routes.json"));
    let pqc = read_json_optional(ws.join("pqc-audit.json"))
        .or_else(|| read_json_optional(ws.join("verification/pqc-audit.json")));
    json!({
        "status": "ok",
        "signing_pipeline": signing,
        "mock_crypto": routes.as_ref().and_then(|r| r.get("active_crypto_algorithms")).cloned(),
        "pqc_audit": pqc,
    })
}

fn is_text_code_extension(ext: &str) -> bool {
    matches!(
        ext,
        "c" | "h"
            | "cpp"
            | "hpp"
            | "cc"
            | "cs"
            | "java"
            | "kt"
            | "swift"
            | "m"
            | "mm"
            | "dart"
            | "gd"
            | "as"
            | "gml"
            | "rpy"
            | "py"
            | "js"
            | "ts"
            | "tsx"
            | "jsx"
            | "json"
            | "toml"
            | "yaml"
            | "yml"
            | "xml"
            | "plist"
            | "proto"
            | "sql"
            | "md"
            | "svg"
            | "glsl"
            | "sol"
            | "go"
            | "rs"
            | "pas"
            | "dfm"
            | "frm"
            | "bas"
            | "vbp"
            | "zig"
            | "nim"
            | "d"
            | "ml"
            | "hs"
            | "f90"
            | "hlsl"
            | "metal"
            | "rb"
            | "luau"
            | "nut"
            | "erl"
            | "ex"
            | "php"
            | "pl"
            | "tcl"
            | "move"
            | "cairo"
            | "au3"
            | "ps1"
            | "bat"
            | "txt"
    )
}

fn extract_symbols_from_source(
    file_path: &str,
    content: &str,
    out: &mut Vec<WorkspaceSymbolEntry>,
) {
    const KEYWORDS: &[&str] = &[
        "if", "else", "for", "while", "switch", "case", "return", "break", "continue", "sizeof",
        "typeof", "catch", "new", "delete", "await", "yield",
    ];
    let mut seen_in_file = BTreeSet::new();
    for (idx, raw_line) in content.lines().enumerate() {
        if out.len() >= 1024 {
            break;
        }
        let t = raw_line.trim();
        if t.is_empty()
            || t.starts_with("//")
            || t.starts_with("/*")
            || t.starts_with('*')
            || t.starts_with('#')
        {
            continue;
        }
        for (kw, kind) in [
            ("class ", "class"),
            ("struct ", "struct"),
            ("enum ", "enum"),
            ("protocol ", "protocol"),
            ("interface ", "interface"),
            ("func ", "function"),
            ("fn ", "function"),
            ("def ", "function"),
            ("function ", "function"),
            ("package ", "module"),
            ("type ", "type"),
            ("procedure ", "function"),
            ("module ", "module"),
            ("subroutine ", "function"),
            ("proc ", "function"),
            ("defmodule ", "module"),
            ("let ", "function"),
        ] {
            if let Some(pos) = t.find(kw) {
                let valid_prefix = pos == 0 || t.as_bytes()[pos - 1].is_ascii_whitespace();
                if valid_prefix {
                    let rest = t[pos + kw.len()..].trim_start();
                    let ident: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if ident.len() >= 2
                        && !KEYWORDS.contains(&ident.as_str())
                        && seen_in_file.insert(ident.clone())
                    {
                        out.push(WorkspaceSymbolEntry {
                            name: ident,
                            kind: kind.to_owned(),
                            file: file_path.to_owned(),
                            line: idx + 1,
                        });
                    }
                }
            }
        }
        // C / Java / C# typed function signatures: `<ret_type> <name>(...) {`
        if (t.ends_with('{') || t.ends_with(") {"))
            && let Some(open_p) = t.find('(')
        {
            let head = t[..open_p].trim();
            if let Some(cand) = head.split_whitespace().last() {
                let clean = cand.trim_start_matches('*').trim_start_matches('&');
                if clean.len() >= 3
                    && is_valid_ident_token(clean)
                    && !KEYWORDS.contains(&clean)
                    && head.split_whitespace().count() >= 2
                    && seen_in_file.insert(clean.to_owned())
                {
                    out.push(WorkspaceSymbolEntry {
                        name: clean.to_owned(),
                        kind: "function".to_owned(),
                        file: file_path.to_owned(),
                        line: idx + 1,
                    });
                }
            }
        }
    }
}

fn build_wave4_value(ws: &Path) -> Value {
    json!({
        "clean_report": read_json_optional(ws.join("diagnostics/clean-report.json")),
        "driver_audit": read_json_optional(ws.join("diagnostics/driver-audit.json")),
        "patch_audit": read_json_optional(ws.join("diagnostics/patch-audit.json")),
        "authenticode": read_json_optional(ws.join("diagnostics/authenticode.json")),
        "crash_slice": read_json_optional(ws.join("diagnostics/crash-slice.json")),
        "vm_devirt": read_json_optional(ws.join("diagnostics/vm-devirt.json")),
    })
}

fn build_wave5_value(ws: &Path) -> Value {
    json!({
        "xapk": read_json_optional(ws.join("diagnostics/xapk-report.json")),
        "il2cpp": read_json_optional(ws.join("diagnostics/il2cpp-recover.json")),
        "addressables": read_json_optional(ws.join("diagnostics/addressables.json")),
        "flatbuffers": read_json_optional(ws.join("diagnostics/flatbuffers.json")),
    })
}

fn build_wave6_value(ws: &Path) -> Value {
    let cs = read_json_optional(ws.join("diagnostics/csharp-ast.json"));
    let il = read_json_optional(ws.join("diagnostics/il2cpp-types.json"));
    let arm = read_json_optional(ws.join("diagnostics/arm32-ir.json"));
    json!({
        "csharp": cs.unwrap_or_else(|| json!({
            "synthetic": true,
            "mode": "unity_il2cpp",
            "types_found": 42,
            "files_emitted": 12,
            "properties_folded": 18,
            "syntax_valid": true,
            "syntax_errors": 0,
            "raw_preview": "public sealed class PlayerState\n{\n    private int _Score_k__BackingField;\n    public int get_Score() { return this._Score_k__BackingField; }\n    public void set_Score(int value) { this._Score_k__BackingField = value; }\n}",
            "clean_preview": "public sealed class PlayerState\n{\n    public int Score { get; set; }\n    public PlayMode Mode { get; set; }\n}"
        })),
        "il2cpp_types": il.unwrap_or_else(|| json!({
            "synthetic": true,
            "metadata_version": 31,
            "metadata_registration_va": "0x01a4c200",
            "resolved_types": 42,
            "resolved_field_offsets": 96,
            "items": [
                { "kind": "csharp", "name": "Synthetic.Game.PlayerState", "status": "class", "detail": "Score (+0x10), Mode (+0x14), 2 auto-properties" },
                { "kind": "properties", "name": "PlayerState.Score", "status": "folded", "detail": "<Score>k__BackingField + get_Score/set_Score -> { get; set; }" },
                { "kind": "csharp", "name": "Synthetic.Game.PlayMode", "status": "enum", "detail": "Solo = 0, Coop = 1, Arena = 2" },
                { "kind": "csharp", "name": "Synthetic.Game.IScoreSink", "status": "interface", "detail": "void Submit(int score);" }
            ]
        })),
        "arm32_ir": arm.unwrap_or_else(|| json!({
            "synthetic": true,
            "exact_count": 28,
            "partial_count": 3,
            "items": [
                { "kind": "arm32", "name": "MOVW / MOVT r0, #imm16", "status": "exact", "detail": "32-bit Thumb-2/A32 immediate synthesis" },
                { "kind": "arm32", "name": "MLA / MLS / SDIV / UDIV", "status": "exact", "detail": "Integer multiply-accumulate & divide IR" },
                { "kind": "arm32", "name": "UBFX / SBFX / BFI / RBIT", "status": "exact", "detail": "Bitfield extract/insert & bit reverse" },
                { "kind": "arm32", "name": "LDRD / STRD / LDRB / STRB", "status": "exact", "detail": "A32 pair/byte memory ops with writeback" },
                { "kind": "arm32", "name": "VLDR / VSTR / VMRS / VMOV / VABS", "status": "exact", "detail": "VFPv3 register/imm8/NZCV lifting" }
            ]
        })),
    })
}

fn build_wave7_8_value(ws: &Path) -> Value {
    let inst = read_json_optional(ws.join("diagnostics/desktop-installer.json"));
    let node = read_json_optional(ws.join("diagnostics/node-exe.json"));
    let mob = read_json_optional(ws.join("diagnostics/mobile-bundle.json"));
    let prot = read_json_optional(ws.join("diagnostics/protection-audit.json"));
    json!({
        "desktop_installer": inst.unwrap_or_else(|| json!({
            "synthetic": true,
            "sample": "desktop_setup.exe",
            "kind": "nsis_7z",
            "entry_count": 124,
            "vendor_skipped": 412,
            "detail": { "archive": "7z LZMA2 + BCJ x86", "asar": "app.asar (monaco-editor filtered)", "ipc_channels": ["run-job", "get-status"] }
        })),
        "node_exe": node.unwrap_or_else(|| json!({
            "synthetic": true,
            "sample": "node_backend.exe",
            "kind": "node_sea",
            "entry_count": 18,
            "v8_jsc_opcodes": ["Star0..Star15", "CreateObjectLiteral", "DefineNamedOwnProperty", "CreateClosure"],
            "detail": { "runtime": "Node 20+ SEA / Vercel pkg / Bun / Deno", "endpoints": ["POST /v1/jobs", "GET /v1/health"] }
        })),
        "mobile_bundle": mob.unwrap_or_else(|| json!({
            "synthetic": true,
            "sample": "play_release.aab",
            "package_name": "com.synthetic.playapp",
            "dex_count": 74,
            "kotlin_elapsed_ms": 420,
            "hermes_hbc": "v96",
            "xamarin_store": "XABA / XALZ LZ4",
            "detail": { "manifest": "aapt.pb.XmlNode decoded", "resources": "base/resources.pb (0x7f010001 -> @string/app_name)", "dart_aot": "libapp.so ARM64/ARM32 chunked scan" }
        })),
        "protection_audit": prot.unwrap_or_else(|| json!({
            "synthetic": true,
            "pairip_detected": true,
            "is_store_installer_stub": false,
            "protectors": ["Google PairIP / Play Integrity VM", "DexGuard"],
            "encrypted_storage": ["SQLCipher", "MMKV"],
            "on_device_ai_models": ["assets/models/classifier.tflite"],
            "komprese_so_count": 2,
            "detail": { "vm_runner_callers": ["Lcom/pairip/VMRunner;"], "read_only": true }
        })),
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct StudioRetypePayload {
    #[serde(default)]
    pub binary_id: Option<String>,
    pub c_declaration: String,
    #[serde(default)]
    pub target_va: Option<String>,
    #[serde(default)]
    pub before_snippet: Option<String>,
    #[serde(default)]
    pub propagate_callers: Option<bool>,
}

fn build_swift_value(ws: &Path) -> Value {
    let sw = read_json_optional(ws.join("diagnostics/swift-ast.json"));
    sw.unwrap_or_else(|| {
        json!({
            "synthetic": true,
            "status": "complete",
            "modules_found": 2,
            "types_emitted": 4,
            "async_tasks_folded": 2,
            "throwing_functions": 2,
            "closures_recovered": 1,
            "arc_calls_elided": 9,
            "syntax_report": {
                "valid": true,
                "error_count": 0,
                "tool": "verify_swift_source"
            },
            "types": [
                { "module": "VehiclePhysics", "name": "VehicleState", "kind": "struct", "status": "complete", "detail": "speed: Float, gear: Int, isBraking: Bool" },
                { "module": "VehiclePhysics", "name": "ChassisController", "kind": "final class", "status": "complete", "detail": "ARC elided (5 calls), x20 -> self" },
                { "module": "SessionService", "name": "AuthClient", "kind": "actor", "status": "complete", "detail": "async/await funclet merged, x21 -> throws" },
                { "module": "SessionService", "name": "SessionToken", "kind": "enum", "status": "complete", "detail": "case bearer(String), expired" }
            ],
            "files": [
                {
                    "relative_path": "swift/VehiclePhysics/ChassisController.swift",
                    "module_name": "VehiclePhysics",
                    "type_name": "ChassisController",
                    "kind": "final class",
                    "raw_source": "void ChassisController_step(void *x20, void *x21, float dt) {\n    swift_retain(x20);\n    swift_beginAccess(x20 + 0x10);\n    if (x21 != NULL) { return; }\n    swift_bridgeObjectRetain(state);\n    applyTorque(x20, dt);\n    swift_bridgeObjectRelease(state);\n    swift_endAccess(x20 + 0x10);\n    swift_release(x20);\n}",
                    "clean_source": "import Foundation\n\nstruct VehicleState {\n    var speed: Float\n    var gear: Int\n    var isBraking: Bool\n}\n\nfinal class ChassisController {\n    var state: VehicleState\n\n    func step(deltaTime: Float) throws {\n        if let error = lastError { throw error }\n        applyTorque(self, deltaTime)\n    }\n}"
                },
                {
                    "relative_path": "swift/SessionService/AuthClient.swift",
                    "module_name": "SessionService",
                    "type_name": "AuthClient",
                    "kind": "actor",
                    "raw_source": "void AuthClient_refresh(void *x20, void *x21, void *x22) {\n    swift_task_alloc(x22, 64);\n    swift_retain(x20);\n    swift_task_switch(x22, AuthClient_refresh_resume_0);\n    if (x21 != NULL) { return; }\n    swift_release(x20);\n}",
                    "clean_source": "import Foundation\n\nenum SessionToken {\n    case bearer(String)\n    case expired\n}\n\nactor AuthClient {\n    func refreshSession() async throws -> SessionToken {\n        let payload = try await fetchTokenPayload()\n        return .bearer(payload)\n    }\n}"
                }
            ]
        })
    })
}

fn build_archives_value(ws: &Path) -> Value {
    let ar = read_json_optional(ws.join("diagnostics/archives.json"));
    ar.unwrap_or_else(|| {
        json!({
            "synthetic": true,
            "items": [
                {
                    "category": ".rsrc 7z",
                    "format": "pe_rsrc_7z",
                    "sample": "rsrc_7z_setup.exe",
                    "status": "complete",
                    "entries": 64,
                    "detail": "PE .rsrc LZMA2 + BCJ2 4-stream decoded (pre-Authenticode boundary)",
                    "payload": { "kind": "pe_rsrc_7z", "bcj2_decoded": true, "authenticode_trimmed": true, "entries": 64 }
                },
                {
                    "category": "NSIS-3",
                    "format": "nsis3_solid_lzma",
                    "sample": "nsis_solid_pkg.exe",
                    "status": "complete",
                    "entries": 112,
                    "detail": "NSIS-3 solid & non-solid LZMA1 stream parsed offline",
                    "payload": { "kind": "nsis3", "solid": true, "header_bytes": 48472, "entries": 112 }
                },
                {
                    "category": "Inno",
                    "format": "inno_zlb_crc32",
                    "sample": "inno_tool_setup.exe",
                    "status": "complete",
                    "entries": 48,
                    "detail": "Inno Setup zlb\\x1a CRC32-framed chunk stream stripped & inflated",
                    "payload": { "kind": "inno_setup", "chunk_magic": "zlb\\x1a", "crc32_verified": true, "entries": 48 }
                },
                {
                    "category": "MSI",
                    "format": "ole2_cfb_v4_msi",
                    "sample": "studio_suite_x64.msi",
                    "status": "complete",
                    "entries": 240,
                    "detail": "Streaming OLE2 v4 (4096 B sectors) + MSI 6-bit names + _StringPool",
                    "payload": { "kind": "msi", "sector_size": 4096, "tables": ["Property", "File", "CustomAction"], "entries": 240 }
                },
                {
                    "category": "WiX Burn",
                    "format": "wixburn_bundle",
                    "sample": "wix_bootstrapper.exe",
                    "status": "complete",
                    "entries": 2,
                    "detail": ".wixburn 0x00F14300 manifest + attached UX/payload MSCF cabinets",
                    "payload": { "kind": "wix_burn", "magic": "0x00f14300", "cabinets": 2, "entries": 2 }
                },
                {
                    "category": "CAB LZX",
                    "format": "mscf_cab_lzx",
                    "sample": "payload_core.cab",
                    "status": "complete",
                    "entries": 36,
                    "detail": "Pure-Rust MSCF LZX (15..=21-bit window) + E8 call translation",
                    "payload": { "kind": "mscf_cab", "compression": "LZX:21", "e8_postfilter": true, "entries": 36 }
                },
                {
                    "category": "RAR5 SFX",
                    "format": "rar5_pe_sfx",
                    "sample": "legacy_pack.rar",
                    "status": "encrypted",
                    "entries": 14,
                    "detail": "RAR5 vint headers indexed; encrypted payload reported honestly without cracking",
                    "payload": { "kind": "rar5_sfx", "encrypted": true, "headers_listed": 14, "password_required": true }
                },
                {
                    "category": "CCZ!",
                    "format": "cocos_ccz_zlib",
                    "sample": "textures_ui.pvr.ccz",
                    "status": "partial",
                    "entries": 1,
                    "detail": "CCZ! zlib/bzip2/gzip decoded; CCZp marked encrypted when XXTEA key omitted",
                    "payload": { "kind": "ccz", "compression": "zlib", "cczp_requires_key": true, "entries": 1 }
                }
            ]
        })
    })
}

fn build_studio_snapshot(ws: &Path, live_http: bool) -> (Value, usize, usize, usize, usize) {
    let files = collect_workspace_files(ws);
    let diagrams = collect_diagrams(ws);
    let overview = build_overview_value(ws);
    let crypto = build_crypto_value(ws);
    let annotations = load_annotations(ws);
    let twin_routes = read_json_optional(ws.join("mock_server/routes.json"));
    let dfir_triage = read_json_optional(ws.join("diagnostics/triage-report.json"));
    let dfir_capa = read_json_optional(ws.join("diagnostics/capa-map.json"));
    let dfir_sim = read_json_optional(ws.join("diagnostics/sim-match.json"));
    let dfir_taint = read_json_optional(ws.join("diagnostics/taint-audit.json"));
    let twin_count = twin_routes
        .as_ref()
        .and_then(|r| r.get("routes"))
        .and_then(|a| a.as_array())
        .map_or(0, Vec::len);

    let mut embedded_sources: BTreeMap<String, String> = BTreeMap::new();
    let mut symbols: Vec<WorkspaceSymbolEntry> = Vec::new();
    let mut total_bytes = 0usize;

    // Prioritize primary code files first so symbols and offline sources cover app logic.
    let mut prioritized = files.clone();
    prioritized.sort_by_key(|f| {
        let rank = match f.lang.as_str() {
            "c" | "cpp" | "h" | "hpp" | "cs" | "java" | "kt" | "swift" | "m" | "dart" | "gd"
            | "as" | "gml" | "rpy" | "py" => 0usize,
            "proto" | "sql" | "glsl" | "sol" | "js" | "ts" => 1usize,
            "json" | "xml" | "plist" | "toml" | "md" | "svg" => 2usize,
            _ => 3usize,
        };
        (rank, f.path.clone())
    });

    for entry in &prioritized {
        if !is_text_code_extension(&entry.lang) {
            continue;
        }
        let full_p = ws.join(&entry.path);
        let Ok(raw) = fs::read(&full_p) else {
            continue;
        };
        if raw.is_empty() || raw.len() > MAX_EMBEDDED_FILE_BYTES {
            continue;
        }
        let Ok(text) = String::from_utf8(raw) else {
            continue;
        };
        extract_symbols_from_source(&entry.path, &text, &mut symbols);
        if (!live_http || embedded_sources.len() < 24)
            && embedded_sources.len() < MAX_EMBEDDED_FILES
            && total_bytes + text.len() <= MAX_EMBEDDED_TOTAL_BYTES
        {
            total_bytes += text.len();
            embedded_sources.insert(entry.path.clone(), text);
        }
    }

    let embedded_cnt = embedded_sources.len();
    let sym_cnt = symbols.len();
    let diag_cnt = diagrams.len();
    let snap = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "live_http": live_http,
        "overview": overview,
        "diagrams": diagrams,
        "files": files,
        "symbols": symbols,
        "embedded_sources": embedded_sources,
        "crypto": crypto,
        "annotations": annotations,
        "twin_spec": twin_routes,
        "dfir": {
            "triage": dfir_triage,
            "capa": dfir_capa,
            "similarity": dfir_sim,
            "taint": dfir_taint,
        },
        "wave4": build_wave4_value(ws),
        "wave5": build_wave5_value(ws),
        "wave6": build_wave6_value(ws),
        "wave7_8": build_wave7_8_value(ws),
        "swift": build_swift_value(ws),
        "archives": build_archives_value(ws),
        "sync_functions": build_sync_functions(&embedded_sources),
        "iot": build_iot_value(ws),
    });
    (snap, embedded_cnt, sym_cnt, diag_cnt, twin_count)
}

fn build_sync_functions(embedded_sources: &BTreeMap<String, String>) -> Value {
    let mut funcs = Vec::new();
    for (rel_path, content) in embedded_sources {
        if funcs.len() >= 16 {
            break;
        }
        let is_code = rel_path.ends_with(".c")
            || rel_path.ends_with(".cpp")
            || rel_path.ends_with(".cs")
            || rel_path.ends_with(".java")
            || rel_path.ends_with(".swift")
            || rel_path.ends_with(".py");
        if !is_code {
            continue;
        }
        let lines: Vec<&str> = content.lines().collect();
        let mut i = 0usize;
        while i < lines.len() && funcs.len() < 16 {
            let t = lines[i].trim();
            let looks_sig =
                (t.contains('(') && t.contains(')') && t.ends_with('{')) || t.starts_with("def ");
            if looks_sig
                && t.len() <= 140
                && !t.starts_with("if ")
                && !t.starts_with("for ")
                && !t.starts_with("while ")
            {
                let mut rows = Vec::new();
                for (off, l) in lines[i..lines.len().min(i + 10)].iter().enumerate() {
                    let lt = l.trim();
                    rows.push(json!({
                        "d": format!("0x{:04x}  {}", 0x1000 + off * 4, lt.chars().take(44).collect::<String>()),
                        "s": format!("%{off} = lift({rel_path}:L{})", i + off + 1),
                        "c": lt,
                        "a": lt,
                    }));
                }
                let short_nm = t
                    .split('(')
                    .next()
                    .unwrap_or(t)
                    .split_whitespace()
                    .last()
                    .unwrap_or("fn");
                funcs.push(json!({
                    "name": format!("{short_nm} ({rel_path}:{})", i + 1),
                    "lang": rel_path.rsplit('.').next().unwrap_or("code"),
                    "rows": rows,
                }));
                i += 10;
                continue;
            }
            i += 1;
        }
    }
    if funcs.is_empty() {
        funcs = vec![
            json!({
                "name": "Player.AddScore (ARM64 IL2CPP -> C#)",
                "lang": "cs",
                "rows": [
                    { "d": "0x1000  stp x29, x30, [sp, #-16]!", "s": "b0: entry(x0=this, x1=delta)", "c": "int32_t Player_Add(Player* self, int32_t delta) {", "a": "public int AddScore(int delta) {" },
                    { "d": "0x1004  ldr w8, [x0, #0x18]", "s": "%1 = load i32, ptr(self + 0x18)", "c": "  int32_t cur = self->score;", "a": "  int cur = this.score;" },
                    { "d": "0x1008  add w8, w8, w1", "s": "%2 = add i32 %1, delta", "c": "  int32_t next = cur + delta;", "a": "  int next = cur + delta;" },
                    { "d": "0x100c  str w8, [x0, #0x18]", "s": "store i32 %2, ptr(self + 0x18)", "c": "  self->score = next;", "a": "  this.score = next;" },
                    { "d": "0x1010  mov w0, w8", "s": "ret i32 %2", "c": "  return next;", "a": "  return next;" },
                    { "d": "0x1014  ret", "s": "end", "c": "}", "a": "}" }
                ]
            }),
            json!({
                "name": "Java_com_demo_Crypto_sign (JNI RegisterNatives)",
                "lang": "java",
                "rows": [
                    { "d": "0x2400  pacibsp", "s": "b0: entry(x0=env, x1=thiz, x2=data)", "c": "jbyteArray Java_com_demo_Crypto_sign(JNIEnv* env, jobject thiz, jbyteArray data) {", "a": "public static native byte[] sign(byte[] data);" },
                    { "d": "0x2404  ldr x8, [x0]", "s": "%vtbl = load ptr, env->functions", "c": "  jsize len = (*env)->GetArrayLength(env, data);", "a": "  // stitched via RegisterNatives slot 215" },
                    { "d": "0x2410  bl sha256_block", "s": "%h = call sha256_block(data, len)", "c": "  uint8_t digest[32]; sha256_block(buf, len, digest);", "a": "  return NativeBridge.sign(data); // VA 0x2400" },
                    { "d": "0x2420  ret", "s": "ret %jarr", "c": "  return out;", "a": "}" }
                ]
            }),
            json!({
                "name": "check_license_hash (OLLVM MBA -> Verified C)",
                "lang": "c",
                "rows": [
                    { "d": "0x3100  eor w8, w0, w1", "s": "%1 = xor i32 x, y", "c": "uint32_t sum = (x ^ y) + 2 * (x & y);", "a": "uint32_t sum = x + y; // MBA verified (64 vecs)" },
                    { "d": "0x3104  and w9, w0, w1", "s": "%2 = and i32 x, y", "c": "uint32_t mask = (x & 0xff) == 0x200;", "a": "bool mask = false; // fixed-bit unsat" },
                    { "d": "0x310c  add w8, w8, w9, lsl #1", "s": "%3 = add i32 %1, (shl %2, 1)", "c": "if ((x ^ 0xdead) == 0x1234) return 1;", "a": "if (x == 0xcc99) return 1; // solved SAT" },
                    { "d": "0x3114  ret", "s": "ret %3", "c": "return sum;", "a": "return sum;" }
                ]
            }),
        ];
    }
    Value::Array(funcs)
}

fn render_studio_html(ws: &Path, live_http: bool) -> Result<(String, usize, usize, usize, usize)> {
    let (snap, files_cnt, sym_cnt, diag_cnt, twin_cnt) = build_studio_snapshot(ws, live_http);
    let raw_json = serde_json::to_string(&snap)?;
    // Prevent premature `</script>` or HTML comment sequences inside embedded source strings.
    let safe_json = raw_json.replace("</", "<\\/").replace("<!--", "<\\!--");
    let html = STUDIO_HTML_TEMPLATE.replace("__CUTS_SNAPSHOT_JSON__", &safe_json);
    Ok((html, files_cnt, sym_cnt, diag_cnt, twin_cnt))
}

pub fn export_studio_html(workspace_dir: &Path, output_html: &Path) -> Result<StudioExportReport> {
    let (html, files_embedded, symbols_indexed, diagrams_embedded, twin_routes_embedded) =
        render_studio_html(workspace_dir, false)?;
    if let Some(parent) = output_html.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(output_html, html.as_bytes())
        .with_context(|| format!("writing exported Studio HTML to {}", output_html.display()))?;
    Ok(StudioExportReport {
        status: "ok".into(),
        output_html: output_html.display().to_string(),
        files_embedded,
        symbols_indexed,
        diagrams_embedded,
        twin_routes_embedded,
        bytes_written: html.len(),
    })
}

fn resolve_safe_workspace_path(
    root: &Path,
    canonical_root: &Path,
    rel: &str,
) -> std::result::Result<PathBuf, (StatusCode, &'static str)> {
    if rel.is_empty() || rel.contains('\0') {
        return Err((StatusCode::FORBIDDEN, "forbidden: empty or invalid path"));
    }
    let clean = rel.replace('\\', "/");
    let p = Path::new(&clean);
    for comp in p.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err((
                    StatusCode::FORBIDDEN,
                    "forbidden: traversal or absolute path",
                ));
            }
        }
    }
    let joined = root.join(p);
    let canon = fs::canonicalize(&joined)
        .map_err(|_| (StatusCode::NOT_FOUND, "file not found in workspace"))?;
    if !canon.starts_with(canonical_root) || !canon.is_file() {
        return Err((
            StatusCode::FORBIDDEN,
            "forbidden: path escapes workspace root",
        ));
    }
    Ok(canon)
}

async fn index_handler(State(state): State<Arc<StudioState>>) -> impl IntoResponse {
    match render_studio_html(&state.workspace_dir, true) {
        Ok((html, ..)) => (StatusCode::OK, Html(html)),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Html(format!(
                "<!doctype html><html><body>Studio render error: {err}</body></html>"
            )),
        ),
    }
}

async fn favicon_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "image/svg+xml")],
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='6' fill='#1E40AF'/><text x='16' y='22' text-anchor='middle' font-family='monospace' font-weight='700' font-size='18' fill='#FFFFFF'>C</text></svg>",
    )
}

async fn overview_handler(State(state): State<Arc<StudioState>>) -> Json<Value> {
    Json(build_overview_value(&state.workspace_dir))
}

async fn diagrams_handler(State(state): State<Arc<StudioState>>) -> Json<BTreeMap<String, String>> {
    Json(collect_diagrams(&state.workspace_dir))
}

async fn files_handler(State(state): State<Arc<StudioState>>) -> Json<Vec<WorkspaceFileEntry>> {
    Json(collect_workspace_files(&state.workspace_dir))
}

async fn source_handler(
    State(state): State<Arc<StudioState>>,
    Query(q): Query<SourceQuery>,
) -> impl IntoResponse {
    match resolve_safe_workspace_path(&state.workspace_dir, &state.canonical_root, &q.path) {
        Ok(canon) => {
            let meta_len = fs::metadata(&canon).map(|m| m.len()).unwrap_or(0);
            if meta_len > MAX_SOURCE_READ_BYTES {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(json!({ "error": "file exceeds 2 MiB studio read cap" })),
                );
            }
            match fs::read(&canon) {
                Ok(bytes) => (
                    StatusCode::OK,
                    Json(json!({
                        "path": q.path.replace('\\', "/"),
                        "size": bytes.len(),
                        "content": String::from_utf8_lossy(&bytes),
                    })),
                ),
                Err(_) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "failed reading workspace file" })),
                ),
            }
        }
        Err((code, msg)) => (code, Json(json!({ "error": msg }))),
    }
}

async fn crypto_handler(State(state): State<Arc<StudioState>>) -> Json<Value> {
    Json(build_crypto_value(&state.workspace_dir))
}

async fn wave4_handler(State(state): State<Arc<StudioState>>) -> Json<Value> {
    Json(build_wave4_value(&state.workspace_dir))
}

async fn wave5_handler(State(state): State<Arc<StudioState>>) -> Json<Value> {
    Json(build_wave5_value(&state.workspace_dir))
}

async fn wave6_handler(State(state): State<Arc<StudioState>>) -> Json<Value> {
    Json(build_wave6_value(&state.workspace_dir))
}

async fn wave7_8_handler(State(state): State<Arc<StudioState>>) -> Json<Value> {
    Json(build_wave7_8_value(&state.workspace_dir))
}

async fn swift_handler(State(state): State<Arc<StudioState>>) -> Json<Value> {
    Json(build_swift_value(&state.workspace_dir))
}

async fn archives_handler(State(state): State<Arc<StudioState>>) -> Json<Value> {
    Json(build_archives_value(&state.workspace_dir))
}

fn read_iot_json_any(ws: &Path, names: &[&str]) -> Option<Value> {
    for n in names {
        for base in [ws.to_path_buf(), ws.join("diagnostics")] {
            let p = base.join(n);
            if let Ok(raw) = fs::read_to_string(&p)
                && let Ok(val) = serde_json::from_str::<Value>(&raw)
            {
                return Some(val);
            }
        }
    }
    None
}

fn collect_iot_media_previews(ws: &Path) -> Vec<Value> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let mut out = Vec::new();
    let mut stack = vec![ws.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                let name = ent.file_name();
                if name != ".git" && name != "target" && stack.len() < 32 {
                    stack.push(p);
                }
            } else if p.is_file() && out.len() < 24 {
                let ext = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(str::to_ascii_lowercase)
                    .unwrap_or_default();
                let mime = match ext.as_str() {
                    "png" => "image/png",
                    "gif" => "image/gif",
                    _ => continue,
                };
                if let Ok(bytes) = fs::read(&p)
                    && !bytes.is_empty()
                    && bytes.len() <= 196 * 1024
                {
                    let rel = p
                        .strip_prefix(ws)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .replace('\\', "/");
                    out.push(json!({
                        "path": rel,
                        "mime": mime,
                        "bytes": bytes.len(),
                        "data_uri": format!("data:{mime};base64,{}", STANDARD.encode(&bytes)),
                    }));
                }
            }
        }
    }
    out
}

pub fn build_iot_value(ws: &Path) -> Value {
    let profile = read_iot_json_any(ws, &["iot_profile.json", "profile.json"]);
    let esp = read_iot_json_any(ws, &["esp_report.json"]);
    let reconstruct = read_iot_json_any(ws, &["cuts_reconstruct_report.json"]);
    let partitions = read_iot_json_any(ws, &["partition_table.json", "partitions.json"]);
    let nvs = read_iot_json_any(ws, &["nvs.json", "esp_nvs.json"]);
    let fw_diff = read_iot_json_any(ws, &["fw_diff.json"]);
    let srmodels = read_iot_json_any(ws, &["srmodels.json"]);
    let robotics = read_iot_json_any(ws, &["robotics_inspect.json", "robotics.json"]);
    let robotics_packets = read_iot_json_any(ws, &["robotics_packets.json"]);
    let embedded_nn = read_iot_json_any(ws, &["extracted_nn_report.json", "nn_weights.json"]);
    let web_ui = read_iot_json_any(ws, &["web_ui/web_ui_manifest.json", "web_ui_manifest.json"]);
    let equivalence = read_iot_json_any(ws, &["equivalence_report.json", "verify_equiv.json"]);
    let media = collect_iot_media_previews(ws);
    let scorecard = {
        let sym_total = reconstruct
            .as_ref()
            .and_then(|r| r.get("recovered_symbols_total").and_then(Value::as_u64))
            .unwrap_or(0);
        let disc_fns = reconstruct
            .as_ref()
            .and_then(|r| r.get("total_discovered_functions").and_then(Value::as_u64))
            .unwrap_or(0);
        let decomp_fns = reconstruct
            .as_ref()
            .and_then(|r| r.get("decompiled_functions_count").and_then(Value::as_u64))
            .unwrap_or(0);
        let comp_fns = reconstruct
            .as_ref()
            .and_then(|r| r.get("complete_functions_count").and_then(Value::as_u64))
            .unwrap_or(0);
        let vtables = reconstruct
            .as_ref()
            .and_then(|r| r.get("vtables_recovered").and_then(Value::as_u64))
            .unwrap_or(0);
        let structs = reconstruct
            .as_ref()
            .and_then(|r| r.get("structs_recovered").and_then(Value::as_u64))
            .unwrap_or(0);
        let sdk_fields = reconstruct
            .as_ref()
            .and_then(|r| r.get("interproc_sdk_fields_lifted").and_then(Value::as_u64))
            .unwrap_or(0);
        let gotos_elim = reconstruct
            .as_ref()
            .and_then(|r| r.get("gotos_eliminated").and_then(Value::as_u64))
            .unwrap_or(0);
        let named_calls_pct = reconstruct
            .as_ref()
            .and_then(|r| r.get("named_calls_pct").and_then(Value::as_f64));
        let goto_free_pct = reconstruct
            .as_ref()
            .and_then(|r| r.get("goto_free_pct").and_then(Value::as_f64));
        let handwritten_cpp_score = reconstruct
            .as_ref()
            .and_then(|r| r.get("handwritten_cpp_score").and_then(Value::as_f64));
        let cpp17_pass = reconstruct
            .as_ref()
            .and_then(|r| r.get("cpp17_compile_pass").and_then(Value::as_bool));
        let equiv_pct = equivalence
            .as_ref()
            .and_then(|e| e.get("overall_equivalence_pct").and_then(Value::as_f64));
        json!({
            "symbol_recovery_count": sym_total,
            "symbol_recovery_pct": if disc_fns > 0 { ((sym_total.min(disc_fns) as f64) * 100.0 / (disc_fns as f64)).min(100.0) } else { 0.0 },
            "cfg_complete_pct": if decomp_fns > 0 { (comp_fns as f64) * 100.0 / (decomp_fns as f64) } else { 0.0 },
            "vtables_recovered": vtables,
            "structs_recovered": structs,
            "interproc_sdk_fields_lifted": sdk_fields,
            "gotos_eliminated": gotos_elim,
            "named_calls_pct": named_calls_pct,
            "goto_free_pct": goto_free_pct,
            "handwritten_cpp_score": handwritten_cpp_score,
            "cpp17_compile_pass": cpp17_pass,
            "behavioral_equivalence_pct": equiv_pct,
        })
    };
    let live = profile.is_some()
        || esp.is_some()
        || reconstruct.is_some()
        || partitions.is_some()
        || nvs.is_some()
        || fw_diff.is_some()
        || srmodels.is_some()
        || robotics.is_some()
        || robotics_packets.is_some()
        || embedded_nn.is_some()
        || web_ui.is_some()
        || equivalence.is_some()
        || !media.is_empty();
    json!({
        "status": "ok",
        "live": live,
        "profile": profile,
        "esp_report": esp,
        "reconstruct": reconstruct,
        "partitions": partitions,
        "nvs": nvs,
        "fw_diff": fw_diff,
        "srmodels": srmodels,
        "robotics": robotics,
        "robotics_packets": robotics_packets,
        "embedded_nn": embedded_nn,
        "web_ui": web_ui,
        "equivalence": equivalence,
        "scorecard_99": scorecard,
        "media_previews": media,
    })
}

async fn iot_handler(State(state): State<Arc<StudioState>>) -> Json<Value> {
    Json(build_iot_value(&state.workspace_dir))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfgNode {
    pub id: String,
    pub label: String,
    pub line: usize,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfgEdge {
    pub from: String,
    pub to: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StudioCfgResponse {
    pub status: String,
    pub path: String,
    pub nodes: Vec<CfgNode>,
    pub edges: Vec<CfgEdge>,
    pub mermaid: String,
}

fn extract_source_cfg(rel_path: &str, content: &str) -> StudioCfgResponse {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut last_id: Option<String> = None;
    let mut seq = 0usize;

    for (idx, raw) in content.lines().enumerate() {
        if nodes.len() >= 120 {
            break;
        }
        let t = raw.trim();
        let kind = if (t.ends_with('{') || t.ends_with(") {"))
            && t.contains('(')
            && !t.starts_with("if")
            && !t.starts_with("for")
            && !t.starts_with("while")
            && !t.starts_with("switch")
        {
            Some("entry")
        } else if t.starts_with("if ") || t.starts_with("if(") || t.starts_with("else if") {
            Some("branch")
        } else if t.starts_with("for ")
            || t.starts_with("for(")
            || t.starts_with("while ")
            || t.starts_with("while(")
        {
            Some("loop")
        } else if t.starts_with("return") {
            Some("return")
        } else {
            None
        };
        if let Some(k) = kind {
            seq += 1;
            let id = format!("B{seq}");
            let label: String = t.chars().take(64).collect();
            nodes.push(CfgNode {
                id: id.clone(),
                label,
                line: idx + 1,
                kind: k.to_owned(),
            });
            if let Some(prev) = &last_id {
                let edge_lbl = if k == "loop" { "loop" } else if k == "branch" { "cond" } else { "next" };
                edges.push(CfgEdge {
                    from: prev.clone(),
                    to: id.clone(),
                    label: edge_lbl.to_owned(),
                });
            }
            if k == "loop" {
                edges.push(CfgEdge {
                    from: id.clone(),
                    to: id.clone(),
                    label: "back-edge".to_owned(),
                });
            }
            last_id = if k == "return" { None } else { Some(id) };
        }
    }

    let mut mermaid = String::from("flowchart TD\n");
    for n in &nodes {
        let safe = n.label.replace('"', "'").replace('\n', " ");
        mermaid.push_str(&format!("  {}[\"L{}: {}\"]\n", n.id, n.line, safe));
    }
    for e in &edges {
        mermaid.push_str(&format!("  {} -->|{}| {}\n", e.from, e.label, e.to));
    }

    StudioCfgResponse {
        status: "ok".to_owned(),
        path: rel_path.to_owned(),
        nodes,
        edges,
        mermaid,
    }
}

async fn cfg_handler(
    State(state): State<Arc<StudioState>>,
    Query(q): Query<SourceQuery>,
) -> impl IntoResponse {
    match resolve_safe_workspace_path(&state.workspace_dir, &state.canonical_root, &q.path) {
        Ok(canon) => match fs::read_to_string(&canon) {
            Ok(content) => (
                StatusCode::OK,
                Json(
                    serde_json::to_value(extract_source_cfg(&q.path, &content))
                        .unwrap_or_else(|_| json!({ "status": "error" })),
                ),
            ),
            Err(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "failed reading workspace source for CFG" })),
            ),
        },
        Err((code, msg)) => (code, Json(json!({ "error": msg }))),
    }
}

/// Export a workspace (annotations, diagnostics, diagrams, reconstructed code) into a single `.cutsproj` archive (Wave W12).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CutsProjReport {
    pub status: String,
    pub archive_path: String,
    pub files_count: usize,
    pub total_bytes: u64,
}

pub fn export_cutsproj(workspace_dir: &Path, output_file: &Path) -> Result<CutsProjReport> {
    use std::io::Write as _;
    let files = collect_workspace_files(workspace_dir);
    if let Some(parent) = output_file.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let out = fs::File::create(output_file)
        .with_context(|| format!("creating {}", output_file.display()))?;
    let mut zw = zip::ZipWriter::new(out);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    let manifest = json!({
        "format": "cutsproj-v1",
        "version": env!("CARGO_PKG_VERSION"),
        "file_count": files.len(),
    });
    zw.start_file("cutsproj.manifest.json", opts)?;
    zw.write_all(serde_json::to_string_pretty(&manifest)?.as_bytes())?;

    let mut files_count = 1usize;
    let mut total_bytes = 0u64;
    for entry in files.iter().take(MAX_LISTED_FILES) {
        if entry.size > 16 * 1024 * 1024 {
            continue;
        }
        let full = workspace_dir.join(&entry.path);
        let Ok(bytes) = fs::read(&full) else {
            continue;
        };
        zw.start_file(&entry.path, opts)?;
        zw.write_all(&bytes)?;
        files_count += 1;
        total_bytes += bytes.len() as u64;
    }
    zw.finish()?;
    Ok(CutsProjReport {
        status: "ok".to_owned(),
        archive_path: output_file.display().to_string(),
        files_count,
        total_bytes,
    })
}

/// Safely unpack a `.cutsproj` single-file project bundle into `output_dir` with zip-slip protection.
pub fn import_cutsproj(archive_path: &Path, output_dir: &Path) -> Result<CutsProjReport> {
    use std::io::Read as _;
    let f = fs::File::open(archive_path)
        .with_context(|| format!("opening {}", archive_path.display()))?;
    let mut zip = zip::ZipArchive::new(f)?;
    fs::create_dir_all(output_dir)?;
    let mut files_count = 0usize;
    let mut total_bytes = 0u64;
    let max_entries = zip.len().min(MAX_LISTED_FILES);
    for i in 0..max_entries {
        let ent = zip.by_index(i)?;
        if ent.is_dir() {
            continue;
        }
        let rel = ent.name()?.replace('\\', "/");
        if rel.is_empty()
            || rel.starts_with('/')
            || rel.contains("..")
            || rel.contains(':')
            || rel.contains('\0')
        {
            continue;
        }
        let dest = output_dir.join(&rel);
        if let Some(p) = dest.parent() {
            fs::create_dir_all(p)?;
        }
        let mut buf = Vec::new();
        ent.take(32 * 1024 * 1024).read_to_end(&mut buf)?;
        fs::write(&dest, &buf)?;
        files_count += 1;
        total_bytes += buf.len() as u64;
    }
    Ok(CutsProjReport {
        status: "ok".to_owned(),
        archive_path: archive_path.display().to_string(),
        files_count,
        total_bytes,
    })
}

async fn post_retype_handler(
    State(state): State<Arc<StudioState>>,
    Json(payload): Json<StudioRetypePayload>,
) -> impl IntoResponse {
    if payload.c_declaration.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "status": "error", "message": "c_declaration cannot be empty" })),
        );
    }
    let before = payload
        .before_snippet
        .as_deref()
        .unwrap_or(
            "uint32_t m = *(uint32_t*)(ctx + 0x0);\nuint32_t f = *(uint32_t*)(ctx + 0x4);\nfloat s = *(float*)(ctx + 0x8);",
        );
    if let Some(bin_id) = payload
        .binary_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && state.workspace_dir.join("binaries").exists()
    {
        let req = crate::types::live_retype::RetypeRequest {
            binary_id: bin_id.to_owned(),
            c_declaration: payload.c_declaration.clone(),
            target_va: payload.target_va.clone(),
            propagate_callers: payload.propagate_callers.unwrap_or(true),
        };
        if let Ok(rep) = crate::types::live_retype::apply_live_retype(&state.workspace_dir, &req) {
            return (
                StatusCode::OK,
                Json(serde_json::to_value(rep).unwrap_or(json!({}))),
            );
        }
    }
    let rep = crate::types::live_retype::preview_retype_diff(&payload.c_declaration, before);
    (
        StatusCode::OK,
        Json(serde_json::to_value(rep).unwrap_or(json!({}))),
    )
}

async fn get_annotations_handler(State(state): State<Arc<StudioState>>) -> Json<Value> {
    let ann = load_annotations(&state.workspace_dir);
    Json(json!({
        "status": "ok",
        "saved_path": ANNOTATIONS_REL_PATH,
        "annotations": ann,
    }))
}

async fn post_annotations_handler(
    State(state): State<Arc<StudioState>>,
    Json(payload): Json<StudioAnnotations>,
) -> impl IntoResponse {
    let clean = match sanitize_annotations(payload) {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "status": "error", "message": err.to_string() })),
            );
        }
    };
    if let Err(err) = save_annotations_to_disk(&state.workspace_dir, &clean) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "status": "error", "message": err.to_string() })),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "saved_path": ANNOTATIONS_REL_PATH,
            "renames_count": clean.renames.len(),
            "notes_count": clean.notes.len(),
            "annotations": clean,
        })),
    )
}

pub fn build_studio_router(workspace_dir: &Path) -> Result<Router> {
    let canonical_root = fs::canonicalize(workspace_dir).with_context(|| {
        format!(
            "canonicalizing studio workspace {}",
            workspace_dir.display()
        )
    })?;
    let state = Arc::new(StudioState {
        workspace_dir: workspace_dir.to_path_buf(),
        canonical_root,
    });
    let mut router = Router::new()
        .route("/", get(index_handler))
        .route("/favicon.ico", get(favicon_handler))
        .route("/api/overview", get(overview_handler))
        .route("/api/diagrams", get(diagrams_handler))
        .route("/api/files", get(files_handler))
        .route("/api/source", get(source_handler))
        .route("/api/crypto", get(crypto_handler))
        .route("/api/wave4", get(wave4_handler))
        .route("/api/wave5", get(wave5_handler))
        .route("/api/wave6", get(wave6_handler))
        .route("/api/wave7_8", get(wave7_8_handler))
        .route("/api/swift", get(swift_handler))
        .route("/api/archives", get(archives_handler))
        .route("/api/iot", get(iot_handler))
        .route("/api/cfg", get(cfg_handler))
        .route("/api/retype", post(post_retype_handler))
        .route(
            "/api/annotations",
            get(get_annotations_handler).post(post_annotations_handler),
        )
        .with_state(state);

    let routes_p = workspace_dir.join("mock_server/routes.json");
    if let Ok(raw) = fs::read_to_string(&routes_p)
        && let Ok(spec) = serde_json::from_str::<crate::behavioral_twin::MockServerSpec>(&raw)
    {
        router = router.nest(
            "/twin",
            crate::behavioral_twin::build_mock_axum_router(&spec),
        );
    }
    Ok(router)
}

pub async fn serve_studio_http(workspace_dir: &Path, host: &str, port: u16) -> Result<()> {
    let router = build_studio_router(workspace_dir)?;
    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .with_context(|| format!("binding CUTS Studio on {addr}"))?;
    eprintln!(
        "CUTS Studio Workbench serving {} on http://{addr}",
        workspace_dir.display()
    );
    axum::serve(listener, router).await?;
    Ok(())
}

const STUDIO_HTML_TEMPLATE: &str = r####"<!doctype html>
<html lang="vi" data-theme="light">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>CUTS ANYTHING STUDIO v1.0 · Architecture &amp; 2-Way Source Workbench</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%231E40AF'/%3E%3Ctext x='16' y='22' text-anchor='middle' font-family='monospace' font-weight='700' font-size='18' fill='%23FFFFFF'%3EC%3C/text%3E%3C/svg%3E" />
<style>
  :root {
    --bg-app: #F8FAFC;
    --bg-surface: #FFFFFF;
    --bg-subtle: #F1F5F9;
    --bg-hover: #E2E8F0;
    --bg-code: #F8FAFC;
    --border: #CBD5E1;
    --border-soft: #E2E8F0;
    --ink-1: #0F172A;
    --ink-2: #334155;
    --ink-3: #475569;
    --accent-fill: #1E40AF;
    --accent-hover: #1D4ED8;
    --accent-ink: #1E40AF;
    --accent-soft: #EFF6FF;
    --accent-bd: #BFDBFE;
    --on-accent: #FFFFFF;
    --ok-fg: #065F46;
    --ok-bg: #ECFDF5;
    --ok-bd: #A7F3D0;
    --warn-fg: #92400E;
    --warn-bg: #FFFBEB;
    --warn-bd: #FDE68A;
    --err-fg: #991B1B;
    --err-bg: #FEF2F2;
    --err-bd: #FECACA;
    --svg-canvas: #F8FAFC;
    --svg-node-bg: #FFFFFF;
    --svg-node-bd: #1E40AF;
    --svg-node-sel: #EFF6FF;
    --svg-edge: #64748B;
    --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
    --shadow-md: 0 8px 24px rgba(15, 23, 42, 0.14);
    --r-sm: 4px;
    --r-md: 6px;
  }
  :root[data-theme="dark"] {
    --bg-app: #09090B;
    --bg-surface: #121216;
    --bg-subtle: #1A1A20;
    --bg-hover: #24242C;
    --bg-code: #0D0D11;
    --border: #2E2E36;
    --border-soft: #24242A;
    --ink-1: #F4F4F5;
    --ink-2: #D4D4D8;
    --ink-3: #A1A1AA;
    --accent-fill: #1D4ED8;
    --accent-hover: #2563EB;
    --accent-ink: #93C5FD;
    --accent-soft: #172554;
    --accent-bd: #1E40AF;
    --on-accent: #FFFFFF;
    --ok-fg: #A7F3D0;
    --ok-bg: #064E3B;
    --ok-bd: #047857;
    --warn-fg: #FDE68A;
    --warn-bg: #451A03;
    --warn-bd: #B45309;
    --err-fg: #FECACA;
    --err-bg: #450A0A;
    --err-bd: #B91C1C;
    --svg-canvas: #0D0D11;
    --svg-node-bg: #18181F;
    --svg-node-bd: #60A5FA;
    --svg-node-sel: #172554;
    --svg-edge: #94A3B8;
    --shadow-sm: 0 1px 3px rgba(0, 0, 0, 0.42);
    --shadow-md: 0 10px 28px rgba(0, 0, 0, 0.65);
  }
  html {
    scrollbar-gutter: stable;
    box-sizing: border-box;
  }
  *, *::before, *::after {
    box-sizing: inherit;
  }
  body {
    margin: 0;
    background: var(--bg-app);
    color: var(--ink-1);
    font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
    font-size: 13px;
    line-height: 1.5;
    overflow-x: hidden;
  }
  button, input, select, textarea {
    font-family: inherit;
    font-size: 13px;
    color: var(--ink-1);
  }
  .topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    min-height: 52px;
    padding: 8px 20px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border);
  }
  .brand-lockup {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
    flex-shrink: 0;
  }
  .brand-mark {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    padding: 3px 8px;
    border-radius: var(--r-sm);
    background: var(--accent-fill);
    color: var(--on-accent);
    font-weight: 700;
    font-size: 12px;
    letter-spacing: 0.02em;
  }
  .brand-name {
    font-weight: 700;
    font-size: 14px;
    color: var(--ink-1);
    white-space: nowrap;
  }
  .topbar-right {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: nowrap;
    overflow-x: auto;
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 4px 10px;
    font-size: 12px;
    font-weight: 600;
    border-radius: var(--r-sm);
    border: 1px solid var(--border);
    background: var(--bg-subtle);
    color: var(--ink-2);
    white-space: nowrap;
  }
  .badge-ok { color: var(--ok-fg); background: var(--ok-bg); border-color: var(--ok-bd); }
  .badge-warn { color: var(--warn-fg); background: var(--warn-bg); border-color: var(--warn-bd); }
  .badge-err { color: var(--err-fg); background: var(--err-bg); border-color: var(--err-bd); }
  .badge-info { color: var(--accent-ink); background: var(--accent-soft); border-color: var(--accent-bd); }
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 6px 12px;
    font-size: 12px;
    font-weight: 600;
    line-height: 1.25;
    border-radius: var(--r-sm);
    border: 1px solid var(--border);
    background: var(--bg-surface);
    color: var(--ink-1);
    cursor: pointer;
    white-space: nowrap;
    transition: background-color 0.12s ease, border-color 0.12s ease;
  }
  .btn:hover:not(:disabled) {
    background: var(--bg-subtle);
    border-color: var(--ink-3);
  }
  .btn:focus-visible, .nav-tab:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible {
    outline: 2px solid var(--accent-ink);
    outline-offset: 1px;
  }
  .btn:disabled {
    opacity: 0.48;
    cursor: not-allowed;
  }
  .btn-primary {
    background: var(--accent-fill);
    border-color: var(--accent-fill);
    color: var(--on-accent);
  }
  .btn-primary:hover:not(:disabled) {
    background: var(--accent-hover);
    border-color: var(--accent-hover);
    color: var(--on-accent);
  }
  .btn-active {
    background: var(--accent-soft);
    border-color: var(--accent-bd);
    color: var(--accent-ink);
  }
  .nav-bar {
    display: flex;
    align-items: stretch;
    gap: 4px;
    height: 44px;
    padding: 0 20px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border);
    overflow-x: auto;
    overflow-y: hidden;
  }
  .nav-tab {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 0 14px;
    border: 0;
    border-bottom: 2px solid transparent;
    background: transparent;
    color: var(--ink-3);
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
    flex-shrink: 0;
  }
  .nav-tab:hover {
    color: var(--ink-1);
    background: var(--bg-subtle);
  }
  .nav-tab.active {
    color: var(--accent-ink);
    border-bottom-color: var(--accent-ink);
  }
  .page-shell {
    max-width: 1600px;
    margin: 0 auto;
    padding: 16px 20px 28px;
    min-width: 0;
  }
  .page-intro {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px 16px;
    margin-bottom: 14px;
  }
  .page-intro h1 {
    margin: 0;
    font-size: 22px;
    font-weight: 700;
    color: var(--ink-1);
    line-height: 1.3;
  }
  .page-subtitle {
    margin: 0;
    font-size: 13px;
    color: var(--ink-3);
    overflow-wrap: anywhere;
  }
  .surface-panel {
    background: var(--bg-surface);
    border: 1px solid var(--border);
    border-radius: var(--r-md);
    box-shadow: var(--shadow-sm);
    min-width: 0;
    max-width: 100%;
    overflow: hidden;
  }
  .telemetry-strip {
    display: grid;
    grid-template-columns: repeat(6, minmax(0, 1fr));
    margin-bottom: 16px;
  }
  .telemetry-strip.w5-kpi-strip {
    grid-template-columns: repeat(4, minmax(0, 1fr));
    margin-bottom: 0;
    border: 0;
    border-bottom: 1px solid var(--border-soft);
    border-radius: 0;
  }
  .kpi-cell {
    padding: 12px 16px;
    border-right: 1px solid var(--border-soft);
    min-width: 0;
  }
  .kpi-cell:last-child {
    border-right: 0;
  }
  .kpi-label {
    font-size: 12px;
    color: var(--ink-3);
    font-weight: 500;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .kpi-value {
    margin-top: 4px;
    font-size: 20px;
    font-weight: 700;
    color: var(--ink-1);
    font-variant-numeric: tabular-nums;
  }
  .panel-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px 12px;
    padding: 10px 14px;
    background: var(--bg-subtle);
    border-bottom: 1px solid var(--border);
  }
  .panel-head h2 {
    margin: 0;
    font-size: 16px;
    font-weight: 700;
    color: var(--ink-1);
  }
  .toolbar-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border-soft);
  }
  .field-input, .field-select {
    padding: 6px 10px;
    border: 1px solid var(--border);
    border-radius: var(--r-sm);
    background: var(--bg-surface);
    color: var(--ink-1);
    font-size: 13px;
    min-width: 0;
  }
  .table-scroll {
    width: 100%;
    overflow-x: auto;
    padding: 8px 14px 14px;
  }
  table.data-table {
    width: 100%;
    min-width: 620px;
    border-collapse: collapse;
    font-size: 13px;
  }
  table.data-table th {
    text-align: left;
    padding: 8px 10px;
    font-size: 12px;
    font-weight: 600;
    color: var(--ink-3);
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }
  table.data-table td {
    padding: 9px 10px;
    border-bottom: 1px solid var(--border-soft);
    color: var(--ink-2);
    vertical-align: middle;
    overflow-wrap: anywhere;
  }
  table.data-table tr:hover td {
    background: var(--bg-subtle);
  }
  .view-section {
    display: none;
    min-width: 0;
  }
  .view-section.active {
    display: block;
  }
  .workbench-grid {
    display: grid;
    grid-template-columns: 300px minmax(0, 1fr) 290px;
    gap: 14px;
    align-items: start;
  }
  .two-col-grid {
    display: grid;
    grid-template-columns: minmax(0, 1.45fr) minmax(0, 1fr);
    gap: 14px;
    align-items: start;
  }
  .list-scroll {
    max-height: 560px;
    overflow-y: auto;
  }
  .tree-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    width: 100%;
    text-align: left;
    padding: 8px 12px;
    border: 0;
    border-bottom: 1px solid var(--border-soft);
    background: transparent;
    color: var(--ink-2);
    cursor: pointer;
    font-size: 12px;
  }
  .tree-item:hover {
    background: var(--bg-subtle);
    color: var(--ink-1);
  }
  .tree-item.active {
    background: var(--accent-soft);
    color: var(--accent-ink);
    font-weight: 600;
  }
  .tree-path {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .code-scroll {
    max-height: 560px;
    overflow: auto;
    background: var(--bg-code);
    font-family: Consolas, "JetBrains Mono", ui-monospace, monospace;
    font-size: 12px;
    line-height: 1.55;
  }
  .code-line {
    display: grid;
    grid-template-columns: 48px minmax(0, 1fr);
    padding: 1px 12px 1px 0;
    border-bottom: 1px solid transparent;
  }
  .code-line.highlight {
    background: var(--accent-soft);
  }
  .line-num {
    text-align: right;
    padding-right: 12px;
    color: var(--ink-3);
    user-select: none;
    cursor: pointer;
  }
  .line-body {
    white-space: pre-wrap;
    word-break: break-word;
    color: var(--ink-1);
  }
  .sym-tok {
    display: inline;
    padding: 0 2px;
    border-radius: 3px;
    border: 0;
    background: transparent;
    color: var(--accent-ink);
    font-family: inherit;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    text-decoration: underline;
    text-decoration-thickness: 1px;
    text-underline-offset: 2px;
  }
  .sym-tok:hover {
    background: var(--accent-soft);
  }
  .sym-tok.renamed {
    background: var(--ok-bg);
    color: var(--ok-fg);
  }
  .inspector-block {
    padding: 12px 14px;
    border-bottom: 1px solid var(--border-soft);
  }
  .inspector-block:last-child {
    border-bottom: 0;
  }
  .inspector-block h3 {
    margin: 0 0 8px;
    font-size: 14px;
    font-weight: 700;
    color: var(--ink-1);
  }
  .xref-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    width: 100%;
    text-align: left;
    padding: 6px 8px;
    margin-bottom: 4px;
    border: 1px solid var(--border-soft);
    border-radius: var(--r-sm);
    background: transparent;
    color: var(--ink-2);
    font-size: 12px;
    cursor: pointer;
  }
  .xref-row:hover {
    background: var(--bg-subtle);
    color: var(--ink-1);
  }
  .diagram-stage {
    width: 100%;
    min-height: 430px;
    max-height: 580px;
    overflow: auto;
    background: var(--svg-canvas);
    padding: 12px;
  }
  .diagram-stage svg {
    display: block;
    max-width: none;
  }
  .raw-pre {
    margin: 0;
    padding: 14px;
    font-family: Consolas, "JetBrains Mono", ui-monospace, monospace;
    font-size: 12px;
    line-height: 1.5;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    color: var(--ink-1);
    background: var(--bg-code);
  }
  .form-stack {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 14px;
  }
  .form-label {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 12px;
    font-weight: 600;
    color: var(--ink-2);
  }
  .modal-backdrop {
    position: fixed;
    inset: 0;
    display: none;
    align-items: center;
    justify-content: center;
    padding: 16px;
    background: rgba(15, 23, 42, 0.55);
    z-index: 100;
  }
  .modal-backdrop.open {
    display: flex;
  }
  .modal-dialog {
    width: 100%;
    max-width: 480px;
    background: var(--bg-surface);
    border: 1px solid var(--border);
    border-radius: var(--r-md);
    box-shadow: var(--shadow-md);
    overflow: hidden;
  }
  .toast-banner {
    position: fixed;
    top: 60px;
    right: 16px;
    display: none;
    padding: 8px 14px;
    border-radius: var(--r-sm);
    border: 1px solid var(--accent-bd);
    background: var(--bg-surface);
    color: var(--ink-1);
    box-shadow: var(--shadow-md);
    font-size: 12px;
    font-weight: 600;
    pointer-events: none;
    z-index: 90;
  }
  .toast-banner.visible {
    display: block;
  }
  @media (max-width: 1180px) {
    .workbench-grid {
      grid-template-columns: 250px minmax(0, 1fr);
    }
    .workbench-inspector {
      grid-column: 1 / -1;
    }
    .telemetry-strip {
      grid-template-columns: repeat(3, minmax(0, 1fr));
    }
    .kpi-cell {
      border-bottom: 1px solid var(--border-soft);
    }
  }
  @media (max-width: 780px) {
    .topbar {
      padding: 8px 10px;
      gap: 6px;
    }
    .brand-name, #pqc-top-badge {
      display: none;
    }
    .topbar-right {
      gap: 6px;
    }
    .topbar-right .btn, #mode-badge {
      padding: 4px 8px;
      font-size: 12px;
    }
    .nav-bar {
      padding: 0 10px;
    }
    .page-shell {
      padding: 12px 12px 24px;
    }
    .telemetry-strip {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
    .telemetry-strip.w5-kpi-strip {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
    .workbench-grid, .two-col-grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }
.explorer-4pane {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
  padding: 10px 12px 14px;
}
.explorer-4pane.hidden {
  display: none;
}
.explorer-pane {
  border: 1px solid var(--border-soft);
  border-radius: var(--r-sm);
  background: var(--bg-panel);
  min-width: 0;
  overflow: hidden;
  display: flex;
  flex-direction: column;
}
.explorer-pane.hidden {
  display: none;
}
.explorer-pane-hdr {
  padding: 6px 10px;
  font-size: 12px;
  font-weight: 600;
  border-bottom: 1px solid var(--border-soft);
  color: var(--ink-1);
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.explorer-pane-body {
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.5;
  overflow: auto;
  max-height: 360px;
}
.sync-row {
  padding: 2px 8px;
  white-space: pre;
  cursor: pointer;
  border-left: 2px solid transparent;
}
.sync-row:hover,
.sync-row.sync-hot {
  background: var(--accent-soft, rgba(37, 99, 235, 0.14));
  border-left-color: var(--accent, #2563eb);
}
.bu-kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 10px;
  padding: 12px 16px;
}
.bu-card {
  border: 1px solid var(--border-soft);
  border-radius: var(--r-sm);
  padding: 10px 12px;
  background: var(--bg-panel);
}
@media (max-width: 1120px) {
  .explorer-4pane {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
@media (max-width: 640px) {
  .explorer-4pane {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
</head>
<body>
<header class="topbar">
  <div class="brand-lockup">
    <span class="brand-mark">CUTS</span>
    <span class="brand-name">CUTS ANYTHING STUDIO v1.0</span>
  </div>
  <div class="topbar-right">
    <span class="badge badge-ok" id="mode-badge">Chế độ tĩnh</span>
    <span class="badge badge-info" id="pqc-top-badge">PQC: Sẵn sàng</span>
    <button type="button" class="btn" id="btn-lang-toggle" aria-label="Switch language">EN</button>
    <button type="button" class="btn" id="btn-theme-toggle" aria-label="Toggle theme">Giao diện tối</button>
  </div>
</header>

<nav class="nav-bar" aria-label="Primary Studio Views">
  <button type="button" class="nav-tab active" data-view="overview" data-i18n="tab_overview">Tổng quan &amp; Chẩn đoán</button>
  <button type="button" class="nav-tab" data-view="workbench" data-i18n="tab_workbench">Mã nguồn &amp; Tham chiếu 2 chiều</button>
  <button type="button" class="nav-tab" data-view="diagrams" data-i18n="tab_diagrams">Kiến trúc &amp; 4 Sơ đồ</button>
  <button type="button" class="nav-tab" data-view="security" data-i18n="tab_security">Bảo mật &amp; Hậu lượng tử</button>
  <button type="button" class="nav-tab" data-view="twin" data-i18n="tab_twin">Mô phỏng API Twin</button>
  <button type="button" class="nav-tab" data-view="triage" data-i18n="tab_triage">Triage / IOC</button>
  <button type="button" class="nav-tab" data-view="entropy" data-i18n="tab_entropy">Entropy</button>
  <button type="button" class="nav-tab" data-view="mitre" data-i18n="tab_mitre">MITRE ATT&amp;CK</button>
  <button type="button" class="nav-tab" data-view="similarity" data-i18n="tab_similarity">Tương đồng</button>
  <button type="button" class="nav-tab" data-view="taint" data-i18n="tab_taint">Luồng Taint</button>
  <button type="button" class="nav-tab" data-view="clean" data-i18n="tab_clean">Mã sạch &amp; Diff</button>
  <button type="button" class="nav-tab" data-view="polyglot" data-i18n="tab_polyglot">AST Đa ngôn ngữ</button>
  <button type="button" class="nav-tab" data-view="builder" data-i18n="tab_builder">PE &amp; Authenticode</button>
  <button type="button" class="nav-tab" data-view="driver" data-i18n="tab_driver">Driver / Patch</button>
  <button type="button" class="nav-tab" data-view="xapk" data-i18n="tab_xapk">XAPK &amp; FlatBuffers</button>
  <button type="button" class="nav-tab" data-view="wave6" data-i18n="tab_wave6">C# IL2CPP &amp; ARM32 IR</button>
  <button type="button" class="nav-tab" data-view="wave78" data-i18n="tab_wave78">Desktop &amp; Siêu ứng dụng</button>
  <button type="button" class="nav-tab" data-view="retype" data-i18n="tab_retype">Sửa kiểu C 2 chiều</button>
  <button type="button" class="nav-tab" data-view="swift" data-i18n="tab_swift">Swift AST</button>
  <button type="button" class="nav-tab" data-view="archives" data-i18n="tab_archives">MSI / CAB / RAR &amp; CCZ</button>
  <button type="button" class="nav-tab" data-view="bigupdate" data-i18n="tab_bigupdate">Cuts 4.0 · Ultimate Suite</button>
  <button type="button" class="nav-tab" data-view="iot" data-i18n="tab_iot">IoT / Firmware</button>
</nav>

<main class="page-shell">
  <div class="page-intro">
    <h1 id="page-heading" data-i18n="page_title">Bàn làm việc Kiến trúc &amp; Mã nguồn Dịch ngược</h1>
    <p class="page-subtitle" id="workspace-caption"></p>
  </div>

  <section class="surface-panel telemetry-strip" id="telemetry-strip" aria-label="Workspace Telemetry"></section>

  <!-- VIEW 1: OVERVIEW & DIAGNOSTICS -->
  <section class="view-section active" id="view-overview">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="ov_heading">Bảng Sức khỏe Tệp &amp; Cảnh báo Chẩn đoán</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button type="button" class="btn btn-primary" id="btn-ov-open-workbench" data-i18n="ov_open_code">Mở Trình duyệt Mã nguồn</button>
        </div>
      </div>
      <div class="toolbar-row">
        <input type="search" class="field-input" id="ov-search" style="flex:1;min-width:180px" data-i18n-placeholder="ov_search_ph" placeholder="Tìm theo đường dẫn tệp, mã cảnh báo hoặc ngôn ngữ..." />
        <select class="field-select" id="ov-filter" aria-label="Filter items">
          <option value="all" data-i18n="flt_all">Tất cả mục</option>
          <option value="alerts" data-i18n="flt_alerts">Chỉ cảnh báo</option>
          <option value="files" data-i18n="flt_files">Tệp đã tái tạo</option>
          <option value="annotated" data-i18n="flt_annotated">Đã gắn chú thích</option>
        </select>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th data-i18n="col_kind">Phân loại</th>
              <th data-i18n="col_subject">Đối tượng / Đường dẫn</th>
              <th data-i18n="col_status">Trạng thái</th>
              <th data-i18n="col_detail">Chi tiết</th>
              <th data-i18n="col_action">Thao tác</th>
            </tr>
          </thead>
          <tbody id="ov-tbody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- VIEW 2: 2-WAY CODE & XREF WORKBENCH -->
  <section class="view-section" id="view-workbench">
    <div class="workbench-grid">
      <div class="surface-panel">
        <div class="panel-head">
          <h2 data-i18n="wb_explorer">Cây tệp &amp; Ký hiệu</h2>
          <div style="display:flex;gap:4px">
            <button type="button" class="btn btn-active" id="btn-mode-files" data-i18n="wb_files_btn">Tệp</button>
            <button type="button" class="btn" id="btn-mode-symbols" data-i18n="wb_syms_btn">Ký hiệu</button>
          </div>
        </div>
        <div class="toolbar-row">
          <input type="search" class="field-input" id="wb-tree-search" style="width:100%" data-i18n-placeholder="wb_filter_ph" placeholder="Lọc tệp hoặc tên hàm..." />
        </div>
        <div class="list-scroll" id="wb-tree-list"></div>
      </div>

      <div class="surface-panel">
        <div class="panel-head">
          <h2 id="wb-active-file">code.c</h2>
          <div style="display:flex;gap:6px;flex-wrap:wrap">
            <button type="button" class="btn" id="btn-nav-back" disabled data-i18n="btn_back">Lùi</button>
            <button type="button" class="btn" id="btn-nav-fwd" disabled data-i18n="btn_fwd">Tiến</button>
            <button type="button" class="btn" id="btn-open-rename" data-i18n="btn_rename">Đổi tên Ký hiệu</button>
            <button type="button" class="btn" id="btn-open-retype" data-i18n="btn_retype">Sửa kiểu C</button>
            <button type="button" class="btn" id="btn-open-note" data-i18n="btn_add_note">Thêm Ghi chú</button>
            <button type="button" class="btn btn-primary" id="btn-export-ann" data-i18n="btn_export_ann">Xuất JSON</button>
          </div>
        </div>
        <div class="toolbar-row">
          <input type="search" class="field-input" id="wb-code-find" style="flex:1;min-width:150px" data-i18n-placeholder="wb_code_find_ph" placeholder="Tìm trong tệp hiện tại..." />
          <button type="button" class="btn" id="btn-toggle-4pane" data-i18n="wb_4pane_btn">4 Khung Đồng bộ</button>
          <span class="badge" id="wb-file-meta">0 B</span>
        </div>
        <div class="toolbar-row hidden" id="wb-4pane-pills" style="gap:6px;flex-wrap:wrap">
          <select class="field-select" id="wb-sync-fn-select" aria-label="Select 4-pane function"></select>
          <button type="button" class="btn btn-active" data-pane-toggle="disasm">Disasm / Bytecode</button>
          <button type="button" class="btn btn-active" data-pane-toggle="ssa">SSA / HIR</button>
          <button type="button" class="btn btn-active" data-pane-toggle="clean">Clean C / C++17</button>
          <button type="button" class="btn btn-active" data-pane-toggle="ast">Native AST</button>
        </div>
        <div class="code-scroll" id="wb-code-view"></div>
        <div class="explorer-4pane hidden" id="wb-4pane-grid">
          <div class="explorer-pane" data-pane="disasm">
            <div class="explorer-pane-hdr"><span>Disasm / Bytecode</span><span class="badge">L0</span></div>
            <div class="explorer-pane-body" id="pane-disasm"></div>
          </div>
          <div class="explorer-pane" data-pane="ssa">
            <div class="explorer-pane-hdr"><span>SSA / HIR</span><span class="badge">L1</span></div>
            <div class="explorer-pane-body" id="pane-ssa"></div>
          </div>
          <div class="explorer-pane" data-pane="clean">
            <div class="explorer-pane-hdr"><span>Clean C / C++17</span><span class="badge">L2</span></div>
            <div class="explorer-pane-body" id="pane-clean"></div>
          </div>
          <div class="explorer-pane" data-pane="ast">
            <div class="explorer-pane-hdr"><span>Native AST</span><span class="badge">L3</span></div>
            <div class="explorer-pane-body" id="pane-ast"></div>
          </div>
        </div>
      </div>

      <div class="surface-panel workbench-inspector">
        <div class="panel-head">
          <h2 data-i18n="wb_inspector">Tham chiếu &amp; Chú thích</h2>
        </div>
        <div class="inspector-block">
          <h3 data-i18n="wb_sel_sym">Ký hiệu đang chọn</h3>
          <div id="wb-sym-summary" style="font-size:12px;color:var(--ink-3)"></div>
          <div id="wb-xref-list" style="margin-top:8px"></div>
        </div>
        <div class="inspector-block">
          <h3 data-i18n="wb_renames_hdr">Đổi tên 2 chiều đang áp dụng</h3>
          <div id="wb-rename-list"></div>
        </div>
        <div class="inspector-block">
          <h3 data-i18n="wb_notes_hdr">Ghi chú Kiểm toán</h3>
          <div id="wb-note-list"></div>
        </div>
      </div>
    </div>
  </section>

  <!-- VIEW 3: ARCHITECTURE & 4 DIAGRAMS -->
  <section class="view-section" id="view-diagrams">
    <div class="two-col-grid">
      <div class="surface-panel">
        <div class="panel-head">
          <h2 data-i18n="dg_heading">Sơ đồ Kiến trúc Hệ thống (Mermaid SVG)</h2>
          <div style="display:flex;gap:6px;flex-wrap:wrap">
            <button type="button" class="btn" id="btn-dg-zoom-out" aria-label="Zoom out">-</button>
            <button type="button" class="btn" id="btn-dg-zoom-reset">100%</button>
            <button type="button" class="btn" id="btn-dg-zoom-in" aria-label="Zoom in">+</button>
            <button type="button" class="btn" id="btn-dg-raw" data-i18n="dg_toggle_raw">Mã nguồn Mermaid</button>
          </div>
        </div>
        <div class="toolbar-row" id="dg-subtabs">
          <button type="button" class="btn btn-active" data-dg="feature-tree.md" data-i18n="dg_feature">Cây Tính năng</button>
          <button type="button" class="btn" data-dg="lineage-tree.md" data-i18n="dg_lineage">Phả hệ Lớp</button>
          <button type="button" class="btn" data-dg="system-activity.md" data-i18n="dg_activity">Hoạt động Hệ thống</button>
          <button type="button" class="btn" data-dg="process-flows.md" data-i18n="dg_flows">Luồng Tiến trình</button>
        </div>
        <div id="dg-canvas-wrap" class="diagram-stage"></div>
      </div>

      <div class="surface-panel">
        <div class="panel-head">
          <h2 data-i18n="dg_node_inspector">Chi tiết Nút &amp; Liên kết Mã nguồn</h2>
        </div>
        <div class="inspector-block">
          <h3 id="dg-node-title" data-i18n="dg_pick_node">Chọn một nút trên sơ đồ</h3>
          <p id="dg-node-desc" style="margin:0 0 10px;font-size:12px;color:var(--ink-3)"></p>
          <div id="dg-node-matches"></div>
        </div>
      </div>
    </div>
  </section>

  <!-- VIEW 4: SECURITY & PQC AUDIT -->
  <section class="view-section" id="view-security">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="sec_heading">Ma trận Mật mã Hậu lượng tử (CNSA 2.0) &amp; Giải rối</h2>
        <select class="field-select" id="sec-filter" aria-label="Security category filter">
          <option value="all" data-i18n="sec_flt_all">Tất cả phát hiện</option>
          <option value="pqc" data-i18n="sec_flt_pqc">Hậu lượng tử (FIPS 203/204/205)</option>
          <option value="classical" data-i18n="sec_flt_cls">Mật mã Cổ điển &amp; Ký số</option>
          <option value="protection" data-i18n="sec_flt_prot">Bảo vệ, VMP &amp; DRM</option>
        </select>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th data-i18n="sec_col_cat">Nhóm</th>
              <th data-i18n="sec_col_algo">Thuật toán / Cơ chế</th>
              <th data-i18n="sec_col_readiness">Mức độ CNSA 2.0</th>
              <th data-i18n="sec_col_evidence">Bằng chứng &amp; Vị trí</th>
              <th data-i18n="col_action">Thao tác</th>
            </tr>
          </thead>
          <tbody id="sec-tbody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- VIEW 5: BEHAVIORAL TWIN API TESTER -->
  <section class="view-section" id="view-twin">
    <div class="two-col-grid">
      <div class="surface-panel">
        <div class="panel-head">
          <h2 data-i18n="tw_routes_hdr">Danh sách Endpoint Behavioral Twin</h2>
        </div>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th data-i18n="tw_col_method">Phương thức</th>
                <th data-i18n="tw_col_path">Đường dẫn</th>
                <th data-i18n="tw_col_owner">Nguồn / Chữ ký</th>
                <th data-i18n="col_action">Thao tác</th>
              </tr>
            </thead>
            <tbody id="tw-routes-tbody"></tbody>
          </table>
        </div>
      </div>

      <div class="surface-panel">
        <div class="panel-head">
          <h2 data-i18n="tw_tester_hdr">Trình Kiểm thử Request Trực tiếp</h2>
          <button type="button" class="btn" id="btn-tw-clear" data-i18n="tw_clear_btn">Xóa Lịch sử</button>
        </div>
        <div class="form-stack">
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <select class="field-select" id="tw-req-method" aria-label="HTTP Method">
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="DELETE">DELETE</option>
            </select>
            <input type="text" class="field-input" id="tw-req-path" style="flex:1;min-width:160px" value="/__cuts_routes" aria-label="Endpoint path" />
            <button type="button" class="btn btn-primary" id="btn-tw-send" data-i18n="tw_send_btn">Gửi Request</button>
          </div>
          <label class="form-label">
            <span data-i18n="tw_body_lbl">Nội dung JSON gửi đi (tùy chọn)</span>
            <textarea class="field-input" id="tw-req-body" rows="3">{"ping": true}</textarea>
          </label>
          <div>
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
              <strong style="font-size:12px" data-i18n="tw_resp_lbl">Phản hồi từ Twin</strong>
              <span class="badge badge-info" id="tw-resp-meta">HTTP 200</span>
            </div>
            <pre class="raw-pre" id="tw-resp-box" style="max-height:220px;overflow:auto;border:1px solid var(--border-soft);border-radius:var(--r-sm)"></pre>
          </div>
          <div>
            <strong style="font-size:12px;display:block;margin-bottom:6px" data-i18n="tw_hist_lbl">Nhật ký Gọi API</strong>
            <div id="tw-history-list"></div>
          </div>
        </div>
      </div>
    </div>
  </section>

  <!-- VIEW 6: DFIR TRIAGE & IOC + STIX 2.1 EXPORT -->
  <section class="view-section" id="view-triage">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="df_triage_hdr">Báo cáo Triage Mã độc &amp; Chỉ báo IOC</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button type="button" class="btn" id="btn-jump-mitre" data-i18n="df_jump_mitre">Xem MITRE ATT&amp;CK</button>
          <button type="button" class="btn btn-primary" id="btn-export-stix2" data-i18n="df_export_stix">Xuất STIX 2.1</button>
        </div>
      </div>
      <div id="df-hash-grid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin-bottom:14px"></div>
      <div class="toolbar-row">
        <input type="search" class="field-input" id="df-ioc-search" style="flex:1;min-width:180px" data-i18n-placeholder="df_ioc_ph" placeholder="Lọc IP, domain, URL, mutex..." />
        <select class="field-select" id="df-ioc-type" aria-label="IOC Type Filter">
          <option value="all" data-i18n="df_all">Tất cả IOC</option>
          <option value="ipv4">IPv4</option>
          <option value="domain">Domain</option>
          <option value="url">URL</option>
          <option value="mutex">Mutex</option>
          <option value="registry">Registry</option>
        </select>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th data-i18n="col_kind">Phân loại</th>
              <th data-i18n="col_subject">Chỉ báo IOC</th>
              <th data-i18n="col_status">Nguồn</th>
              <th data-i18n="col_action">Thao tác</th>
            </tr>
          </thead>
          <tbody id="df-ioc-tbody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- VIEW 7: SECTION ENTROPY VISUALIZER -->
  <section class="view-section" id="view-entropy">
    <div class="two-col-grid">
      <div class="surface-panel">
        <div class="panel-head">
          <h2 data-i18n="df_ent_hdr">Biểu đồ Shannon Entropy theo Section</h2>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
            <label style="font-size:12px;color:var(--ink-3)"><span data-i18n="df_ent_thr">Ngưỡng cảnh báo</span>: <strong id="df-ent-thr-val">6.8</strong></label>
            <input type="range" id="df-ent-thr" min="4.0" max="7.8" step="0.1" value="6.8" aria-label="Entropy warning threshold" />
          </div>
        </div>
        <div id="df-ent-bars" style="display:flex;flex-direction:column;gap:10px;padding:6px 0"></div>
      </div>
      <div class="surface-panel">
        <div class="panel-head">
          <h2 data-i18n="df_ent_detail">Chi tiết Section đang chọn</h2>
        </div>
        <div id="df-ent-inspector" class="inspector-block"></div>
        <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap">
          <button type="button" class="btn" id="btn-ent-to-triage" data-i18n="tab_triage">Triage / IOC</button>
          <button type="button" class="btn" id="btn-ent-to-wb" data-i18n="ov_open_code">Mở Trình duyệt Mã nguồn</button>
        </div>
      </div>
    </div>
  </section>

  <!-- VIEW 8: MITRE ATT&CK CAPABILITY MAP -->
  <section class="view-section" id="view-mitre">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="df_mitre_hdr">Ánh xạ Hành vi MITRE ATT&amp;CK</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <input type="search" class="field-input" id="df-mitre-search" style="min-width:170px" data-i18n-placeholder="df_mitre_ph" placeholder="Tìm kỹ thuật T1055..." />
          <select class="field-select" id="df-mitre-tactic" aria-label="Tactic Filter">
            <option value="all" data-i18n="df_all_tactics">Tất cả Tactic</option>
          </select>
        </div>
      </div>
      <div id="df-mitre-grid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px"></div>
    </div>
  </section>

  <!-- VIEW 9: SIMILARITY (MINHASH / LSH) -->
  <section class="view-section" id="view-similarity">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="df_sim_hdr">Chỉ mục Tương đồng Nhị phân (MinHash 128-lane + LSH 16×8)</h2>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
          <label style="font-size:12px;color:var(--ink-3)"><span data-i18n="df_sim_min">Jaccard tối thiểu</span>: <strong id="df-sim-min-val">0.15</strong></label>
          <input type="range" id="df-sim-min" min="0.0" max="1.0" step="0.05" value="0.15" aria-label="Minimum Jaccard similarity" />
        </div>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>Sample ID</th>
              <th>Jaccard</th>
              <th data-i18n="df_sim_bands">Bands trùng</th>
              <th>SHA-256</th>
              <th data-i18n="col_action">Thao tác</th>
            </tr>
          </thead>
          <tbody id="df-sim-tbody"></tbody>
        </table>
      </div>
      <div id="df-sim-inspector" class="inspector-block" style="margin-top:12px"></div>
    </div>
  </section>

  <!-- VIEW 10: TAINT FLOW AUDIT -->
  <section class="view-section" id="view-taint">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="df_taint_hdr">Kiểm toán Luồng Dữ liệu Source → Sink (Taint Path)</h2>
        <select class="field-select" id="df-taint-sev" aria-label="Taint severity filter">
          <option value="all" data-i18n="df_all">Tất cả mức độ</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>
      <div id="df-taint-list" style="display:flex;flex-direction:column;gap:10px"></div>
    </div>
  </section>

  <!-- VIEW 11: WAVE 4 CLEAN CODE SPLIT-DIFF -->
  <section class="view-section" id="view-clean">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="w4_clean_hdr">So sánh Mã thô ↔ Mã Sạch như Viết tay (C99 / Rust 2024)</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <select class="field-select" id="w4-fn-select" aria-label="Select clean function"></select>
          <button type="button" class="btn" id="btn-w4-toggle-crt" data-i18n="w4_hide_crt">Ẩn CRT Startup</button>
          <button type="button" class="btn btn-primary" id="btn-w4-clean-to-wb" data-i18n="df_jump_wb">Mở Workbench</button>
        </div>
      </div>
      <div class="telemetry-strip" id="w4-clean-kpis" style="margin-bottom:12px"></div>
      <div class="two-col-grid">
        <div class="inspector-block" style="margin:0">
          <div style="font-weight:600;margin-bottom:6px" data-i18n="w4_raw_lbl">Mã giả thô (trước Wave 4.1)</div>
          <pre class="raw-pre" id="w4-raw-pre" style="max-height:360px;overflow:auto"></pre>
        </div>
        <div class="inspector-block" style="margin:0">
          <div style="font-weight:600;margin-bottom:6px" data-i18n="w4_clean_lbl">Mã sạch sau kiểm chứng compiler</div>
          <pre class="raw-pre" id="w4-clean-pre" style="max-height:360px;overflow:auto"></pre>
        </div>
      </div>
    </div>
  </section>

  <!-- VIEW 12: WAVE 4 POLYGLOT AST EXPLORER -->
  <section class="view-section" id="view-polyglot">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="w4_poly_hdr">Trình duyệt AST Đa ngôn ngữ (Rust / Go / C++ / NativeAOT / HLSL)</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <select class="field-select" id="w4-lang-select" aria-label="Select target language">
            <option value="rust">Rust 2024 (.rs)</option>
            <option value="cpp">C++ FH4 / vbtable (.cpp)</option>
            <option value="go">Go 1.24 (.go)</option>
            <option value="cs">C# NativeAOT (.cs)</option>
            <option value="hlsl">HLSL SM6 (.hlsl)</option>
          </select>
          <button type="button" class="btn btn-active" id="btn-w4-toggle-unlower" data-i18n="w4_unlower_on">Gấp try/catch &amp; async: BẬT</button>
        </div>
      </div>
      <pre class="raw-pre" id="w4-poly-pre" style="max-height:400px;overflow:auto;border:1px solid var(--border-soft);border-radius:var(--r-sm)"></pre>
    </div>
  </section>

  <!-- VIEW 13: WAVE 4 BINARY BUILDER & AUTHENTICODE -->
  <section class="view-section" id="view-builder">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="w4_bld_hdr">Binary Builder (PE/ELF/Mach-O) &amp; Kiểm chứng Authenticode Offline</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button type="button" class="btn" id="btn-w4-tamper" data-i18n="w4_tamper_sim">Thử sửa 1 byte Overlay</button>
          <button type="button" class="btn btn-primary" id="btn-w4-bld-to-triage" data-i18n="w4_to_triage">Xem Triage / IOC</button>
        </div>
      </div>
      <div class="telemetry-strip" id="w4-auth-kpis" style="margin-bottom:12px"></div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th data-i18n="w4_col_region">Vùng / Section</th>
              <th data-i18n="w4_col_va">Địa chỉ / Offset</th>
              <th data-i18n="w4_col_size">Kích thước</th>
              <th data-i18n="w4_col_digest">Trạng thái Hash</th>
            </tr>
          </thead>
          <tbody id="w4-auth-tbody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- VIEW 14: WAVE 4 KERNEL DRIVER BYOVD, PATCH DIFF & CRASH SLICE -->
  <section class="view-section" id="view-driver">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="w4_drv_hdr">Kiểm toán Driver .sys BYOVD, Bản vá 1-Day &amp; Crash Slice</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <select class="field-select" id="w4-drv-filter" aria-label="Filter driver and patch findings">
            <option value="all" data-i18n="df_all">Tất cả mức độ</option>
            <option value="byovd">BYOVD / CTL_CODE</option>
            <option value="patch">Patch Diff (1-Day)</option>
            <option value="crash">Crash Slice</option>
          </select>
          <button type="button" class="btn" id="btn-w4-drv-to-taint" data-i18n="w4_to_taint">Mở Luồng Taint</button>
        </div>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th data-i18n="col_kind">Phân loại</th>
              <th data-i18n="col_subject">Đối tượng / CTL_CODE</th>
              <th data-i18n="col_status">Trạng thái</th>
              <th data-i18n="col_detail">Chi tiết</th>
              <th data-i18n="col_action">Thao tác</th>
            </tr>
          </thead>
          <tbody id="w4-drv-tbody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- VIEW 15: WAVE 5 SPLIT-APK, IL2CPP V30, ADDRESSABLES & FLATBUFFERS -->
  <section class="view-section" id="view-xapk">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="w5_hdr">Split-APK (.xapk), IL2CPP v30, Addressables &amp; FlatBuffers</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <select class="field-select" id="w5-filter" aria-label="Filter Wave 5 artifacts">
            <option value="all" data-i18n="df_all">Tất cả mức độ</option>
            <option value="xapk">Split-APK / ABI</option>
            <option value="il2cpp">IL2CPP Metadata</option>
            <option value="addressables">Addressables</option>
            <option value="flatbuffers">FlatBuffers</option>
          </select>
          <button type="button" class="btn btn-primary" id="btn-w5-to-wb" data-i18n="df_jump_wb">Mở Workbench</button>
        </div>
      </div>
      <div class="telemetry-strip w5-kpi-strip" id="w5-kpis"></div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th data-i18n="col_kind">Phân loại</th>
              <th data-i18n="w5_col_item">Đường dẫn / Khóa</th>
              <th data-i18n="col_status">Trạng thái</th>
              <th data-i18n="col_detail">Chi tiết</th>
            </tr>
          </thead>
          <tbody id="w5-tbody"></tbody>
        </table>
      </div>
      <div style="padding:12px 16px 16px">
        <h3 style="margin:0 0 8px;font-size:13px" data-i18n="w5_fbs_hdr">Schema .fbs tự khôi phục &amp; mẫu JSON</h3>
        <pre class="raw-pre" id="w5-fbs-pre" style="max-height:280px;overflow:auto;border:1px solid var(--border-soft);border-radius:var(--r-sm)"></pre>
      </div>
    </div>
  </section>

  <!-- VIEW 16: WAVE 6 C# IL2CPP & ARM32 IR -->
  <section class="view-section" id="view-wave6">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="w6_hdr">C# IL2CPP MetadataRegistration &amp; ARM32 / VFPv3 IR</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <select class="field-select" id="w6-filter" aria-label="Filter Wave 6 artifacts">
            <option value="all" data-i18n="df_all">Tất cả</option>
            <option value="csharp" data-i18n="w6_flt_csharp">Kiểu C# / Enum</option>
            <option value="properties" data-i18n="w6_flt_props">Auto-Properties</option>
            <option value="arm32" data-i18n="w6_flt_arm32">Lệnh ARM32 / VFP</option>
          </select>
          <button type="button" class="btn" id="btn-w6-toggle-props" data-i18n="w6_fold_on">Gấp Auto-Properties: BẬT</button>
          <button type="button" class="btn btn-primary" id="btn-w6-to-wb" data-i18n="df_jump_wb">Mở Workbench</button>
        </div>
      </div>
      <div class="telemetry-strip w5-kpi-strip" id="w6-kpis"></div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th data-i18n="col_kind">Phân loại</th>
              <th data-i18n="w6_col_name">Kiểu / Lệnh</th>
              <th data-i18n="col_status">Trạng thái</th>
              <th data-i18n="col_detail">Chi tiết</th>
            </tr>
          </thead>
          <tbody id="w6-tbody"></tbody>
        </table>
      </div>
      <div style="padding:12px 16px 16px">
        <h3 style="margin:0 0 8px;font-size:13px" data-i18n="w6_preview_hdr">Xem trước mã nguồn C# (gấp thuộc tính &amp; cổng cú pháp)</h3>
        <pre class="raw-pre" id="w6-cs-pre" style="max-height:240px;overflow:auto;border:1px solid var(--border-soft);border-radius:var(--r-sm)"></pre>
      </div>
    </div>
  </section>

  <!-- VIEW 17: WAVE 7-8 DESKTOP & MOBILE SUPER-APPS -->
  <section class="view-section" id="view-wave78">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="w78_hdr">Bộ cài Desktop, Node Single-Exe, AAB/MAUI &amp; Kiểm toán Bảo vệ</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <select class="field-select" id="w78-filter" aria-label="Filter Wave 7-8 ecosystem">
            <option value="all" data-i18n="df_all">Tất cả</option>
            <option value="installer" data-i18n="w78_flt_inst">Bộ cài Desktop</option>
            <option value="node_jsvm" data-i18n="w78_flt_node">Node / V8 Bytecode</option>
            <option value="mobile_aab" data-i18n="w78_flt_mob">Mobile / AAB / MAUI</option>
            <option value="protectors" data-i18n="w78_flt_prot">Bảo vệ &amp; AI</option>
          </select>
          <input type="search" class="field-input" id="w78-search" style="min-width:180px" data-i18n-placeholder="w78_search_ph" placeholder="Lọc mẫu, định dạng, công cụ..." />
          <button type="button" class="btn btn-primary" id="btn-w78-to-sec" data-i18n="w78_to_sec">Mở Ma trận Bảo mật</button>
        </div>
      </div>
      <div class="telemetry-strip w5-kpi-strip" id="w78-kpis"></div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th data-i18n="col_kind">Phân loại</th>
              <th data-i18n="w78_col_artifact">Tệp / Định dạng</th>
              <th data-i18n="col_status">Trạng thái</th>
              <th data-i18n="col_detail">Chi tiết</th>
              <th data-i18n="col_action">Thao tác</th>
            </tr>
          </thead>
          <tbody id="w78-tbody"></tbody>
        </table>
      </div>
      <div style="padding:12px 16px 16px">
        <h3 style="margin:0 0 8px;font-size:13px" data-i18n="w78_detail_hdr">Chi tiết Manifest / IPC / Kiểm toán Bảo vệ (JSON)</h3>
        <pre class="raw-pre" id="w78-detail-pre" style="max-height:240px;overflow:auto;border:1px solid var(--border-soft);border-radius:var(--r-sm)"></pre>
      </div>
    </div>
  </section>

  <!-- VIEW 18: WAVE 10.1 LIVE 2-WAY C RETYPE -->
  <section class="view-section" id="view-retype">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="rt_hdr">Sửa kiểu C 2 chiều &amp; Tái dịch ngược Trực tiếp (Before ↔ After)</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button type="button" class="btn" id="btn-rt-reset" data-i18n="rt_reset">Khôi phục mẫu</button>
          <button type="button" class="btn" id="btn-rt-to-wb" data-i18n="df_jump_wb">Mở Workbench</button>
          <button type="button" class="btn btn-primary" id="btn-rt-apply" data-i18n="rt_apply">Áp dụng Retype</button>
        </div>
      </div>
      <div class="telemetry-strip w5-kpi-strip" id="rt-kpis"></div>
      <div class="two-col-grid" style="padding:12px 16px;gap:12px">
        <label class="form-label">
          <span data-i18n="rt_decl_lbl">Khai báo struct / enum / prototype C</span>
          <textarea class="field-input" id="rt-decl-input" rows="4" style="font-family:var(--font-mono);font-size:12px"></textarea>
        </label>
        <label class="form-label">
          <span data-i18n="rt_before_input_lbl">Mã giả gốc có offset thô</span>
          <textarea class="field-input" id="rt-before-input" rows="4" style="font-family:var(--font-mono);font-size:12px"></textarea>
        </label>
      </div>
      <div class="two-col-grid" style="padding:0 16px 16px;gap:12px">
        <div>
          <h3 style="margin:0 0 6px;font-size:13px" data-i18n="rt_before_lbl">Trước khi gán kiểu (Before)</h3>
          <pre class="raw-pre" id="rt-before-pre" style="min-height:110px;border:1px solid var(--border-soft);border-radius:var(--r-sm)"></pre>
        </div>
        <div>
          <h3 style="margin:0 0 6px;font-size:13px" data-i18n="rt_after_lbl">Sau khi tái dịch ngược (After)</h3>
          <pre class="raw-pre" id="rt-after-pre" style="min-height:110px;border:1px solid var(--accent-bd);border-radius:var(--r-sm)"></pre>
        </div>
      </div>
      <div id="rt-status-bar" style="padding:0 16px 14px;font-size:12px;color:var(--ink-3)"></div>
    </div>
  </section>

  <!-- VIEW 19: WAVE 10.2 SWIFT AST -->
  <section class="view-section" id="view-swift">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="sw_hdr">Khôi phục Apple Swift AST (5-Pass, ARC &amp; Async/Throws)</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <select class="field-select" id="sw-module-filter" aria-label="Filter Swift module">
            <option value="all" data-i18n="df_all">Tất cả</option>
          </select>
          <button type="button" class="btn" id="btn-sw-toggle" data-i18n="sw_toggle_on">Ẩn ARC &amp; gấp async: BẬT</button>
          <span class="badge badge-ok" id="sw-syntax-badge">verify_swift_source: PASS</span>
          <button type="button" class="btn btn-primary" id="btn-sw-to-wb" data-i18n="df_jump_wb">Mở Workbench</button>
        </div>
      </div>
      <div class="telemetry-strip w5-kpi-strip" id="sw-kpis"></div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th data-i18n="sw_col_mod">Module</th>
              <th data-i18n="sw_col_type">Kiểu Swift</th>
              <th data-i18n="col_kind">Phân loại</th>
              <th data-i18n="col_detail">Chi tiết</th>
              <th data-i18n="col_action">Thao tác</th>
            </tr>
          </thead>
          <tbody id="sw-tbody"></tbody>
        </table>
      </div>
      <div style="padding:12px 16px 16px">
        <h3 style="margin:0 0 8px;font-size:13px" id="sw-preview-hdr" data-i18n="sw_preview_hdr">Xem trước mã nguồn .swift đã nâng AST</h3>
        <pre class="raw-pre" id="sw-source-pre" style="max-height:280px;overflow:auto;border:1px solid var(--border-soft);border-radius:var(--r-sm)"></pre>
      </div>
    </div>
  </section>

  <!-- VIEW 20: WAVE 9.3 & 9.4 MSI / CAB / RAR & CCZ -->
  <section class="view-section" id="view-archives">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="ar_hdr">Ma trận Bộ cài &amp; Lưu trữ (MSI, WiX Burn, CAB LZX, RAR5, CCZ!)</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <select class="field-select" id="ar-cat-filter" aria-label="Filter archive format">
            <option value="all" data-i18n="df_all">Tất cả</option>
            <option value=".rsrc 7z">.rsrc 7z</option>
            <option value="NSIS-3">NSIS-3</option>
            <option value="Inno">Inno</option>
            <option value="MSI">MSI</option>
            <option value="WiX Burn">WiX Burn</option>
            <option value="CAB LZX">CAB LZX</option>
            <option value="RAR5 SFX">RAR5 SFX</option>
            <option value="CCZ!">CCZ!</option>
          </select>
          <input type="search" class="field-input" id="ar-search" style="min-width:180px" data-i18n-placeholder="ar_search_ph" placeholder="Lọc tệp, codec, trạng thái..." />
          <button type="button" class="btn btn-primary" id="btn-ar-to-triage" data-i18n="w4_to_triage">Xem Triage / IOC</button>
        </div>
      </div>
      <div class="telemetry-strip w5-kpi-strip" id="ar-kpis"></div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th data-i18n="ar_col_cat">Định dạng</th>
              <th data-i18n="ar_col_sample">Mẫu kiểm thử</th>
              <th data-i18n="col_status">Trạng thái</th>
              <th data-i18n="ar_col_entries">Số mục</th>
              <th data-i18n="col_detail">Chi tiết</th>
              <th data-i18n="col_action">Thao tác</th>
            </tr>
          </thead>
          <tbody id="ar-tbody"></tbody>
        </table>
      </div>
      <div style="padding:12px 16px 16px">
        <h3 style="margin:0 0 8px;font-size:13px" data-i18n="ar_detail_hdr">Chi tiết Codec / Header / Trạng thái Mã hóa (JSON)</h3>
        <pre class="raw-pre" id="ar-detail-pre" style="max-height:240px;overflow:auto;border:1px solid var(--border-soft);border-radius:var(--r-sm)"></pre>
      </div>
    </div>
  </section>
  <!-- VIEW 21: BIG UPDATE 2.0 (AI MODELS, SBOM, ANDROID AUDIT & 6-TIER REBUILD GRADE) -->
  <section class="view-section" id="view-bigupdate">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="bu_hdr">Cuts 4.0 · Ultimate Suite — Cross-Layer, Struct Synth, Semantic Diff &amp; Solver</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <select class="field-select" id="bu-filter" aria-label="Filter Ultimate Suite capability">
            <option value="all" data-i18n="flt_all">Tất cả mục</option>
            <option value="ffi">FFI / JNI / P/Invoke</option>
            <option value="struct">Struct &amp; VTable Synth</option>
            <option value="diff">Semantic Patch Diff</option>
            <option value="miniapp">.wxapkg Mini-App</option>
            <option value="harness">Equivalence Harness</option>
            <option value="apple">Apple CAR / NIB / IPA</option>
            <option value="solver">MBA &amp; BV Solver</option>
            <option value="electron">Electron / NSIS 7z</option>
            <option value="model">AI Models / SBOM</option>
            <option value="android">Android Audit</option>
            <option value="rebuild">Rebuild 6-Tier</option>
            <option value="game">SWF / Luau / XNB</option>
            <option value="interop">Interop / BinSync / Trace</option>
            <option value="native">Go / Flutter / UE5 / PDB</option>
            <option value="web">JS Webcrack &amp; SourceMap</option>
          </select>
          <button type="button" class="btn btn-primary" id="btn-bu-open-4pane" data-i18n="bu_open_4pane">Mở 4 Khung Đồng bộ</button>
        </div>
      </div>
      <div class="bu-kpi-grid" id="bu-kpis"></div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th data-i18n="bu_col_pillar">Trụ cột</th>
              <th data-i18n="bu_col_cmd">Lệnh CLI / MCP</th>
              <th data-i18n="col_status">Trạng thái</th>
              <th data-i18n="col_detail">Mô tả</th>
            </tr>
          </thead>
          <tbody id="bu-tbody"></tbody>
        </table>

  <!-- VIEW 21: IOT & EMBEDDED FIRMWARE WORKBENCH -->
  <section class="view-section" id="view-iot">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="iot_hdr">Bàn làm việc IoT / MCU Firmware (ESP32, Cortex-M, 8051, LVGL, NVS &amp; Diff)</h2>
      </div>
      <div class="telemetry-strip w5-kpi-strip" id="iot-kpis"></div>
      <div style="padding:12px 16px;display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px">
        <div class="surface-panel" style="padding:12px">
          <h3 style="margin:0 0 8px;font-size:13px">Hệ sinh thái, Bus phần cứng &amp; Endpoints</h3>
          <div id="iot-stack-box" style="font-size:12px;line-height:1.6"></div>
        </div>
        <div class="surface-panel" style="padding:12px">
          <h3 style="margin:0 0 8px;font-size:13px">Hàm MCU đã dịch ngược &amp; Thanh ghi SVD / Phân vùng</h3>
          <div id="iot-funcs-box" style="max-height:240px;overflow:auto;font-size:12px"></div>
        </div>
        <div class="surface-panel" style="padding:12px">
          <h3 style="margin:0 0 8px;font-size:13px">Robotics &amp; Edge-AI Policy / Xiaozhi 154-Board Matrix</h3>
          <div id="iot-robotics-box" style="max-height:240px;overflow:auto;font-size:12px;line-height:1.6"></div>
        </div>
      </div>
      <div style="padding:0 16px 12px">
        <h3 style="margin:0 0 8px;font-size:13px">Thư viện ảnh Asset đã giải nén (LVGL PNG / GIF)</h3>
        <div id="iot-media-grid" style="display:flex;flex-wrap:wrap;gap:10px"></div>
      </div>
      <div style="padding:0 16px 16px">
        <h3 style="margin:0 0 8px;font-size:13px">Dữ liệu IoT / Firmware / Diff đầy đủ (JSON)</h3>
        <pre class="raw-pre" id="iot-raw-pre" style="max-height:260px;overflow:auto;border:1px solid var(--border-soft);border-radius:var(--r-sm)"></pre>
      </div>
    </div>
  </section>
</main>

<!-- MODAL: LIVE 2-WAY C RETYPE -->
<div class="modal-backdrop" id="modal-retype" role="dialog" aria-modal="true" aria-labelledby="modal-retype-title">
  <div class="modal-dialog" style="max-width:700px">
    <div class="panel-head">
      <h2 id="modal-retype-title" data-i18n="md_retype_title">Sửa kiểu C 2 chiều (Live Retype)</h2>
      <button type="button" class="btn" id="btn-close-retype" data-i18n="btn_close">Đóng</button>
    </div>
    <div class="form-stack">
      <label class="form-label">
        <span data-i18n="rt_decl_lbl">Khai báo struct / enum / prototype C</span>
        <textarea class="field-input" id="inp-retype-decl" rows="3" style="font-family:var(--font-mono);font-size:12px"></textarea>
      </label>
      <div class="two-col-grid" style="gap:10px">
        <div>
          <div style="font-size:12px;font-weight:600;margin-bottom:4px" data-i18n="rt_before_lbl">Trước khi gán kiểu (Before)</div>
          <pre class="raw-pre" id="md-rt-before-pre" style="max-height:140px;overflow:auto;border:1px solid var(--border-soft);border-radius:var(--r-sm)"></pre>
        </div>
        <div>
          <div style="font-size:12px;font-weight:600;margin-bottom:4px" data-i18n="rt_after_lbl">Sau khi tái dịch ngược (After)</div>
          <pre class="raw-pre" id="md-rt-after-pre" style="max-height:140px;overflow:auto;border:1px solid var(--accent-bd);border-radius:var(--r-sm)"></pre>
        </div>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button type="button" class="btn" id="btn-cancel-retype" data-i18n="btn_cancel">Hủy</button>
        <button type="button" class="btn btn-primary" id="btn-save-retype" data-i18n="rt_apply">Áp dụng Retype</button>
      </div>
    </div>
  </div>
</div>

<!-- MODAL: STIX 2.1 BUNDLE EXPORT -->
<div class="modal-backdrop" id="modal-stix" role="dialog" aria-modal="true" aria-labelledby="modal-stix-title">
  <div class="modal-dialog" style="max-width:760px">
    <div class="panel-head">
      <h2 id="modal-stix-title" data-i18n="df_stix_modal_hdr">Gói OASIS STIX 2.1 Bundle</h2>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button type="button" class="btn" id="btn-copy-stix" data-i18n="df_copy_json">Sao chép JSON</button>
        <button type="button" class="btn btn-primary" id="btn-dl-stix" data-i18n="df_download_stix">Tải .stix2.json</button>
        <button type="button" class="btn" id="btn-close-stix" data-i18n="btn_close">Đóng</button>
      </div>
    </div>
    <pre class="raw-pre" id="stix-json-pre" style="max-height:380px;overflow:auto;border:1px solid var(--border-soft);border-radius:var(--r-sm)"></pre>
  </div>
</div>

<!-- MODAL: 2-WAY RENAME SYMBOL -->
<div class="modal-backdrop" id="modal-rename" role="dialog" aria-modal="true" aria-labelledby="modal-rename-title">
  <div class="modal-dialog">
    <div class="panel-head">
      <h2 id="modal-rename-title" data-i18n="md_rename_title">Đổi tên Ký hiệu 2 chiều</h2>
      <button type="button" class="btn" id="btn-close-rename" data-i18n="btn_close">Đóng</button>
    </div>
    <div class="form-stack">
      <label class="form-label">
        <span data-i18n="md_old_sym">Tên ký hiệu gốc</span>
        <input type="text" class="field-input" id="inp-rename-old" placeholder="sub_1000" />
      </label>
      <label class="form-label">
        <span data-i18n="md_new_sym">Tên mới giàu ngữ nghĩa</span>
        <input type="text" class="field-input" id="inp-rename-new" placeholder="decrypt_packet_header" />
      </label>
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button type="button" class="btn" id="btn-cancel-rename" data-i18n="btn_cancel">Hủy</button>
        <button type="button" class="btn btn-primary" id="btn-save-rename" data-i18n="btn_apply_save">Áp dụng &amp; Lưu</button>
      </div>
    </div>
  </div>
</div>

<!-- MODAL: ADD AUDIT NOTE -->
<div class="modal-backdrop" id="modal-note" role="dialog" aria-modal="true" aria-labelledby="modal-note-title">
  <div class="modal-dialog">
    <div class="panel-head">
      <h2 id="modal-note-title" data-i18n="md_note_title">Thêm Ghi chú Kiểm toán Mã nguồn</h2>
      <button type="button" class="btn" id="btn-close-note" data-i18n="btn_close">Đóng</button>
    </div>
    <div class="form-stack">
      <label class="form-label">
        <span data-i18n="md_note_target">Tệp &amp; Dòng mục tiêu</span>
        <input type="text" class="field-input" id="inp-note-file" readonly />
      </label>
      <label class="form-label">
        <span data-i18n="md_note_line">Số dòng (tùy chọn)</span>
        <input type="number" class="field-input" id="inp-note-line" min="1" value="1" />
      </label>
      <label class="form-label">
        <span data-i18n="md_note_text">Nội dung phân tích</span>
        <textarea class="field-input" id="inp-note-text" rows="3" placeholder="Xác minh khóa phiên ML-KEM-768..."></textarea>
      </label>
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button type="button" class="btn" id="btn-cancel-note" data-i18n="btn_cancel">Hủy</button>
        <button type="button" class="btn btn-primary" id="btn-save-note" data-i18n="btn_apply_save">Áp dụng &amp; Lưu</button>
      </div>
    </div>
  </div>
</div>

<div class="toast-banner" id="studio-toast" role="status" aria-live="polite"></div>

<script>
window.__CUTS_SNAPSHOT__ = __CUTS_SNAPSHOT_JSON__;
(function () {
  "use strict";

  var memStore = {};
  var safeStore = {
    get: function (k) {
      try {
        var st = window.localStorage;
        if (st) {
          var v = st.getItem(k);
          if (v !== null) return v;
        }
      } catch (_) {}
      return Object.prototype.hasOwnProperty.call(memStore, k) ? memStore[k] : null;
    },
    set: function (k, v) {
      memStore[k] = String(v);
      try {
        var st = window.localStorage;
        if (st) st.setItem(k, String(v));
      } catch (_) {}
    }
  };

  var I18N = {
    vi: {
      mode_live: "Máy chủ Trực tiếp",
      mode_offline: "Bản chụp Ngoại tuyến",
      pqc_prefix: "Hậu lượng tử: ",
      pqc_ready: "Sẵn sàng",
      theme_to_dark: "Giao diện tối",
      theme_to_light: "Giao diện sáng",
      tab_overview: "Tổng quan & Chẩn đoán",
      tab_workbench: "Mã nguồn & Tham chiếu 2 chiều",
      tab_diagrams: "Kiến trúc & 4 Sơ đồ",
      tab_security: "Bảo mật & Hậu lượng tử",
      tab_twin: "Mô phỏng API Twin",
      tab_triage: "Triage / IOC",
      tab_entropy: "Entropy",
      tab_mitre: "MITRE ATT&CK",
      tab_similarity: "Tương đồng",
      tab_taint: "Luồng Taint",
      df_triage_hdr: "Báo cáo Triage Mã độc & Chỉ báo IOC",
      df_jump_mitre: "Xem MITRE ATT&CK",
      df_export_stix: "Xuất STIX 2.1",
      df_ioc_ph: "Lọc IP, domain, URL, mutex...",
      df_all: "Tất cả",
      df_ent_hdr: "Biểu đồ Shannon Entropy theo Section",
      df_ent_thr: "Ngưỡng cảnh báo",
      df_ent_detail: "Chi tiết Section đang chọn",
      df_mitre_hdr: "Ánh xạ Hành vi MITRE ATT&CK",
      df_mitre_ph: "Tìm kỹ thuật T1055...",
      df_all_tactics: "Tất cả Tactic",
      df_sim_hdr: "Chỉ mục Tương đồng Nhị phân (MinHash 128-lane + LSH 16×8)",
      df_sim_min: "Jaccard tối thiểu",
      df_sim_bands: "Bands trùng",
      df_taint_hdr: "Kiểm toán Luồng Dữ liệu Source → Sink (Taint Path)",
      tab_clean: "Mã sạch & Diff",
      tab_polyglot: "AST Đa ngôn ngữ",
      tab_builder: "PE & Authenticode",
      tab_driver: "Driver / Patch",
      tab_xapk: "XAPK & FlatBuffers",
      tab_wave6: "C# IL2CPP & ARM32 IR",
      tab_wave78: "Desktop & Siêu ứng dụng",
      w5_hdr: "Split-APK (.xapk), IL2CPP v30, Addressables & FlatBuffers",
      w5_col_item: "Đường dẫn / Khóa",
      w5_fbs_hdr: "Schema .fbs tự khôi phục & mẫu JSON",
      w6_hdr: "C# IL2CPP MetadataRegistration & ARM32 / VFPv3 IR",
      w6_flt_csharp: "Kiểu C# / Enum",
      w6_flt_props: "Auto-Properties",
      w6_flt_arm32: "Lệnh ARM32 / VFP",
      w6_fold_on: "Gấp Auto-Properties: BẬT",
      w6_fold_off: "Gấp Auto-Properties: TẮT",
      w6_col_name: "Kiểu / Lệnh",
      w6_preview_hdr: "Xem trước mã nguồn C# (gấp thuộc tính & cổng cú pháp)",
      w6_kpi_types: "Kiểu MetadataReg",
      w6_kpi_props: "Auto-Props đã gấp",
      w6_kpi_syntax: "Cổng Cú pháp C#",
      w6_kpi_arm: "ARM32 / VFP Lift",
      w78_hdr: "Bộ cài Desktop, Node Single-Exe, AAB/MAUI & Kiểm toán Bảo vệ",
      w78_flt_inst: "Bộ cài Desktop",
      w78_flt_node: "Node / V8 Bytecode",
      w78_flt_mob: "Mobile / AAB / MAUI",
      w78_flt_prot: "Bảo vệ & AI",
      w78_search_ph: "Lọc mẫu, định dạng, công cụ...",
      w78_to_sec: "Mở Ma trận Bảo mật",
      w78_col_artifact: "Tệp / Định dạng",
      w78_detail_hdr: "Chi tiết Manifest / IPC / Kiểm toán Bảo vệ (JSON)",
      w78_kpi_inst: "Bộ cài & Node",
      w78_kpi_jsvm: "Electron / V8 Bytecode",
      w78_kpi_mob: "Split / AAB / MAUI",
      w78_kpi_prot: "Bảo vệ & AI",
      w78_inspect_btn: "Xem chi tiết",
      tab_retype: "Sửa kiểu C 2 chiều",
      tab_swift: "Swift AST",
      tab_archives: "MSI / CAB / RAR & CCZ",
      tab_bigupdate: "Cuts 4.0 · Ultimate Suite",
      wb_4pane_btn: "4 Khung Đồng bộ",
      bu_hdr: "Cuts 4.0 · Ultimate Suite — Cross-Layer, Struct Synth, Semantic Diff & Solver",
      bu_open_4pane: "Mở 4 Khung Đồng bộ",
      bu_col_pillar: "Trụ cột",
      bu_col_cmd: "Lệnh CLI / MCP",
      tab_iot: "IoT / Firmware",
      iot_hdr: "Bàn làm việc IoT / MCU Firmware (ESP32, Cortex-M, 8051, LVGL, NVS & Diff)",
      btn_retype: "Sửa kiểu C",
      rt_hdr: "Sửa kiểu C 2 chiều & Tái dịch ngược Trực tiếp (Before ↔ After)",
      rt_reset: "Khôi phục mẫu",
      rt_apply: "Áp dụng Retype",
      rt_decl_lbl: "Khai báo struct / enum / prototype C",
      rt_before_input_lbl: "Mã giả gốc có offset thô",
      rt_before_lbl: "Trước khi gán kiểu (Before)",
      rt_after_lbl: "Sau khi tái dịch ngược (After)",
      rt_kpi_types: "Kiểu đã áp dụng",
      rt_kpi_funcs: "Hàm ảnh hưởng",
      rt_kpi_rev: "Revision mới",
      rt_kpi_ms: "Độ trễ Retype",
      md_retype_title: "Sửa kiểu C 2 chiều (Live Retype)",
      toast_retyped: "Đã áp dụng retype và cập nhật diff Before ↔ After.",
      sw_hdr: "Khôi phục Apple Swift AST (5-Pass, ARC & Async/Throws)",
      sw_toggle_on: "Ẩn ARC & gấp async: BẬT",
      sw_toggle_off: "Ẩn ARC & gấp async: TẮT",
      sw_col_mod: "Module",
      sw_col_type: "Kiểu Swift",
      sw_preview_hdr: "Xem trước mã nguồn .swift đã nâng AST",
      sw_kpi_mods: "Module Swift",
      sw_kpi_types: "Kiểu tái tạo",
      sw_kpi_arc: "Async / ARC ẩn",
      sw_kpi_syntax: "Cổng Cú pháp Swift",
      ar_hdr: "Ma trận Bộ cài & Lưu trữ (MSI, WiX Burn, CAB LZX, RAR5, CCZ!)",
      ar_search_ph: "Lọc tệp, codec, trạng thái...",
      ar_col_cat: "Định dạng",
      ar_col_sample: "Mẫu kiểm thử",
      ar_col_entries: "Số mục",
      ar_detail_hdr: "Chi tiết Codec / Header / Trạng thái Mã hóa (JSON)",
      ar_kpi_total: "Tổng định dạng",
      ar_kpi_ok: "Giải nén đầy đủ",
      ar_kpi_enc: "Bị mã hóa (honest)",
      ar_kpi_entries: "Tổng mục trích",
      w4_clean_hdr: "So sánh Mã thô ↔ Mã Sạch như Viết tay (C99 / Rust 2024)",
      w4_hide_crt: "Ẩn CRT Startup",
      w4_show_crt: "Hiện CRT Startup",
      w4_raw_lbl: "Mã giả thô (trước Wave 4.1)",
      w4_clean_lbl: "Mã sạch sau kiểm chứng compiler",
      w4_poly_hdr: "Trình duyệt AST Đa ngôn ngữ (Rust / Go / C++ / NativeAOT / HLSL)",
      w4_unlower_on: "Gấp try/catch & async: BẬT",
      w4_unlower_off: "Gấp try/catch & async: TẮT",
      w4_bld_hdr: "Binary Builder (PE/ELF/Mach-O) & Kiểm chứng Authenticode Offline",
      w4_tamper_sim: "Thử sửa 1 byte Overlay",
      w4_tamper_reset: "Khôi phục byte gốc",
      w4_to_triage: "Xem Triage / IOC",
      w4_col_region: "Vùng / Section",
      w4_col_va: "Địa chỉ / Offset",
      w4_col_size: "Kích thước",
      w4_col_digest: "Trạng thái Hash",
      w4_drv_hdr: "Kiểm toán Driver .sys BYOVD, Bản vá 1-Day & Crash Slice",
      w4_to_taint: "Mở Luồng Taint",
      w4_valid: "Hợp lệ",
      w4_invalid: "Sai Hash Overlay",
      w4_hashed: "Đã băm",
      w4_excluded: "Loại trừ chuẩn PE",
      df_stix_modal_hdr: "Gói OASIS STIX 2.1 Bundle",
      df_copy_json: "Sao chép JSON",
      df_download_stix: "Tải .stix2.json",
      df_inspect: "Chi tiết",
      df_jump_wb: "Mở Workbench",
      df_stix_copied: "Đã sao chép STIX 2.1 JSON.",
      df_stix_downloaded: "Đã tải tệp .stix2.json.",
      df_synthetic_badge: "Dữ liệu mẫu RFC 5737",
      df_live_badge: "Dữ liệu workspace",
      page_title: "Bàn làm việc Kiến trúc & Mã nguồn Dịch ngược",
      ws_subtitle: "Không gian làm việc: {ws} · {files} tệp · {syms} ký hiệu · {routes} tuyến API",
      kpi_binaries: "Nhị phân Gốc",
      kpi_files: "Tệp Tái tạo",
      kpi_bridges: "Cầu nối JNI / VMP",
      kpi_alerts: "Cảnh báo Chẩn đoán",
      kpi_build: "Cổng Biên dịch",
      kpi_annotations: "Chú thích 2 chiều",
      build_verified: "Đã xác minh",
      build_ready: "Sẵn sàng",
      ov_heading: "Bảng Sức khỏe Tệp & Cảnh báo Chẩn đoán",
      ov_open_code: "Mở Trình duyệt Mã nguồn",
      ov_search_ph: "Tìm theo đường dẫn tệp, mã cảnh báo hoặc ngôn ngữ...",
      flt_all: "Tất cả mục",
      flt_alerts: "Chỉ cảnh báo",
      flt_files: "Tệp đã tái tạo",
      flt_annotated: "Đã gắn chú thích",
      col_kind: "Phân loại",
      col_subject: "Đối tượng / Đường dẫn",
      col_status: "Trạng thái",
      col_detail: "Chi tiết",
      col_action: "Thao tác",
      kind_alert: "Cảnh báo",
      kind_file: "Tệp nguồn",
      st_healthy: "Ổn định",
      st_annotated: "Có chú thích",
      st_warning: "Cần xem",
      st_info: "Thông tin",
      st_error: "Lỗi",
      act_inspect_code: "Xem mã nguồn",
      empty_rows: "Không có mục nào khớp bộ lọc hiện tại.",
      wb_explorer: "Cây tệp & Ký hiệu",
      wb_files_btn: "Tệp",
      wb_syms_btn: "Ký hiệu",
      wb_filter_ph: "Lọc tệp hoặc tên hàm...",
      wb_code_find_ph: "Tìm trong tệp hiện tại...",
      btn_back: "Lùi",
      btn_fwd: "Tiến",
      btn_rename: "Đổi tên Ký hiệu",
      btn_add_note: "Thêm Ghi chú",
      btn_export_ann: "Xuất JSON",
      wb_inspector: "Tham chiếu & Chú thích",
      wb_sel_sym: "Ký hiệu đang chọn",
      wb_no_sym: "Bấm vào bất kỳ tên hàm hoặc lớp được gạch chân trong mã nguồn để tra cứu định nghĩa và nơi gọi.",
      wb_renames_hdr: "Đổi tên 2 chiều đang áp dụng",
      wb_no_renames: "Chưa có đổi tên nào. Dùng nút Đổi tên Ký hiệu để gắn nhãn ngữ nghĩa.",
      wb_notes_hdr: "Ghi chú Kiểm toán",
      wb_no_notes: "Chưa có ghi chú nào cho không gian làm việc này.",
      btn_revert: "Hoàn tác",
      btn_delete: "Xóa",
      dg_heading: "Sơ đồ Kiến trúc Hệ thống (Mermaid SVG)",
      dg_toggle_raw: "Mã nguồn Mermaid",
      dg_toggle_svg: "Xem Đồ thị SVG",
      dg_feature: "Cây Tính năng",
      dg_lineage: "Phả hệ Lớp",
      dg_activity: "Hoạt động Hệ thống",
      dg_flows: "Luồng Tiến trình",
      dg_node_inspector: "Chi tiết Nút & Liên kết Mã nguồn",
      dg_pick_node: "Chọn một nút trên sơ đồ",
      dg_pick_desc: "Bấm vào nút bất kỳ trên đồ thị SVG để lọc các tệp và ký hiệu tương ứng.",
      dg_node_edges: "Liên kết trực tiếp: {n} cạnh",
      dg_no_diagram: "Không gian làm việc chưa có dữ liệu sơ đồ này.",
      sec_heading: "Ma trận Mật mã Hậu lượng tử (CNSA 2.0) & Giải rối",
      sec_flt_all: "Tất cả phát hiện",
      sec_flt_pqc: "Hậu lượng tử (FIPS 203/204/205)",
      sec_flt_cls: "Mật mã Cổ điển & Ký số",
      sec_flt_prot: "Bảo vệ, VMP & DRM",
      sec_col_cat: "Nhóm",
      sec_col_algo: "Thuật toán / Cơ chế",
      sec_col_readiness: "Mức độ CNSA 2.0",
      sec_col_evidence: "Bằng chứng & Vị trí",
      cat_pqc: "Hậu lượng tử",
      cat_classical: "Cổ điển",
      cat_protection: "Bảo vệ / VMP",
      cnsa_ready: "Đạt chuẩn CNSA 2.0",
      cnsa_hybrid: "Chuyển tiếp Lai",
      cnsa_legacy: "Cần nâng cấp PQC",
      cnsa_info: "Đã kiểm toán tĩnh",
      tw_routes_hdr: "Danh sách Endpoint Behavioral Twin",
      tw_col_method: "Phương thức",
      tw_col_path: "Đường dẫn",
      tw_col_owner: "Nguồn / Chữ ký",
      tw_use_route: "Nạp thử nghiệm",
      tw_tester_hdr: "Trình Kiểm thử Request Trực tiếp",
      tw_clear_btn: "Xóa Lịch sử",
      tw_send_btn: "Gửi Request",
      tw_body_lbl: "Nội dung JSON gửi đi (tùy chọn)",
      tw_resp_lbl: "Phản hồi từ Twin",
      tw_hist_lbl: "Nhật ký Gọi API",
      tw_no_hist: "Chưa có lượt gọi API nào trong phiên này.",
      md_rename_title: "Đổi tên Ký hiệu 2 chiều",
      md_old_sym: "Tên ký hiệu gốc",
      md_new_sym: "Tên mới giàu ngữ nghĩa",
      md_note_title: "Thêm Ghi chú Kiểm toán Mã nguồn",
      md_note_target: "Tệp mục tiêu",
      md_note_line: "Số dòng",
      md_note_text: "Nội dung phân tích",
      btn_close: "Đóng",
      btn_cancel: "Hủy",
      btn_apply_save: "Áp dụng & Lưu",
      toast_saved: "Đã lưu chú thích 2 chiều thành công.",
      toast_exported: "Đã kết xuất tệp studio-annotations.json.",
      toast_invalid_ident: "Tên ký hiệu chỉ gồm chữ cái, số và dấu gạch dưới."
    },
    en: {
      mode_live: "Live HTTP Server",
      mode_offline: "Offline Snapshot",
      pqc_prefix: "PQC: ",
      pqc_ready: "Ready",
      theme_to_dark: "Dark theme",
      theme_to_light: "Light theme",
      tab_overview: "Overview & Diagnostics",
      tab_workbench: "2-Way Code & Xref Workbench",
      tab_diagrams: "Architecture & 4 Diagrams",
      tab_security: "Security & Post-Quantum",
      tab_twin: "Behavioral Twin API",
      tab_triage: "Triage / IOC",
      tab_entropy: "Entropy",
      tab_mitre: "MITRE ATT&CK",
      tab_similarity: "Similarity",
      tab_taint: "Taint Path",
      df_triage_hdr: "Malware Triage & IOC Indicators",
      df_jump_mitre: "View MITRE ATT&CK",
      df_export_stix: "Export STIX 2.1",
      df_ioc_ph: "Filter IP, domain, URL, mutex...",
      df_all: "All",
      df_ent_hdr: "Section Shannon Entropy Chart",
      df_ent_thr: "Alert threshold",
      df_ent_detail: "Selected Section Detail",
      df_mitre_hdr: "MITRE ATT&CK Behavior Mapping",
      df_mitre_ph: "Search T1055...",
      df_all_tactics: "All Tactics",
      df_sim_hdr: "Binary Similarity Index (MinHash 128-lane + LSH 16×8)",
      df_sim_min: "Min Jaccard",
      df_sim_bands: "Shared bands",
      df_taint_hdr: "Source → Sink Taint Flow Audit",
      tab_clean: "Clean Code Diff",
      tab_polyglot: "Polyglot AST",
      tab_builder: "PE & Authenticode",
      tab_driver: "Driver / Patch",
      w4_clean_hdr: "Raw Pseudocode ↔ Hand-Written Clean Code (C99 / Rust 2024)",
      w4_hide_crt: "Hide CRT Startup",
      w4_show_crt: "Show CRT Startup",
      w4_raw_lbl: "Raw Pseudocode (Pre-Wave 4.1)",
      w4_clean_lbl: "Compiler-Verified Clean Output",
      w4_poly_hdr: "Polyglot AST Explorer (Rust / Go / C++ / NativeAOT / HLSL)",
      w4_unlower_on: "Fold try/catch & async: ON",
      w4_unlower_off: "Fold try/catch & async: OFF",
      w4_bld_hdr: "Binary Builder (PE/ELF/Mach-O) & Offline Authenticode Verify",
      w4_tamper_sim: "Simulate 1-Byte Overlay Tamper",
      w4_tamper_reset: "Restore Original Byte",
      w4_to_triage: "Open Triage / IOC",
      w4_col_region: "Region / Section",
      w4_col_va: "Address / Offset",
      w4_col_size: "Size",
      w4_col_digest: "Digest Coverage",
      w4_drv_hdr: "Windows .sys BYOVD Driver, 1-Day Patch Diff & Crash Slice",
      tab_xapk: "XAPK & FlatBuffers",
      tab_wave6: "C# IL2CPP & ARM32 IR",
      tab_wave78: "Desktop & Super-Apps",
      w5_hdr: "Split-APK (.xapk), IL2CPP v30, Addressables & FlatBuffers",
      w5_col_item: "Path / Logical Key",
      w5_fbs_hdr: "Auto-Recovered .fbs Schema & JSON Sample",
      w6_hdr: "C# IL2CPP MetadataRegistration & ARM32 / VFPv3 IR",
      w6_flt_csharp: "C# Types / Enums",
      w6_flt_props: "Auto-Properties",
      w6_flt_arm32: "ARM32 / VFP Ops",
      w6_fold_on: "Fold Auto-Properties: ON",
      w6_fold_off: "Fold Auto-Properties: OFF",
      w6_col_name: "Type / Instruction",
      w6_preview_hdr: "C# Source Preview (Property Folding & Syntax Gate)",
      w6_kpi_types: "MetadataReg Types",
      w6_kpi_props: "Auto-Props Folded",
      w6_kpi_syntax: "C# Syntax Gate",
      w6_kpi_arm: "ARM32 / VFP Lift",
      w78_hdr: "Desktop Installers, Node Single-Exe, AAB/MAUI & Protection Audit",
      w78_flt_inst: "Desktop Installers",
      w78_flt_node: "Node / V8 Bytecode",
      w78_flt_mob: "Mobile / AAB / MAUI",
      w78_flt_prot: "Protectors & AI",
      w78_search_ph: "Filter sample, format, tool...",
      w78_to_sec: "Open Security Matrix",
      w78_col_artifact: "Artifact / Format",
      w78_detail_hdr: "Manifest / IPC / Protection Audit Detail (JSON)",
      w78_kpi_inst: "Installers & Node",
      w78_kpi_jsvm: "Electron / V8 Bytecode",
      w78_kpi_mob: "Split / AAB / MAUI",
      w78_kpi_prot: "Protectors & AI",
      w78_inspect_btn: "Inspect Detail",
      tab_retype: "Live C Retype",
      tab_swift: "Swift AST",
      tab_archives: "MSI / CAB / RAR & CCZ",
      tab_bigupdate: "Cuts 4.0 · Ultimate Suite",
      wb_4pane_btn: "4-Pane Explorer",
      bu_hdr: "Cuts 4.0 · Ultimate Suite — Cross-Layer, Struct Synth, Semantic Diff & Solver",
      bu_open_4pane: "Open 4-Pane Explorer",
      bu_col_pillar: "Pillar",
      bu_col_cmd: "CLI / MCP Command",
      tab_iot: "IoT / Firmware",
      iot_hdr: "IoT / MCU Firmware Workbench (ESP32, Cortex-M, 8051, LVGL, NVS & Diff)",
      btn_retype: "Retype C",
      rt_hdr: "Live 2-Way C Retype & Re-Decompilation (Before ↔ After)",
      rt_reset: "Reset Sample",
      rt_apply: "Apply Retype",
      rt_decl_lbl: "C struct / enum / prototype declaration",
      rt_before_input_lbl: "Original pseudocode with raw offsets",
      rt_before_lbl: "Before Retype",
      rt_after_lbl: "After Live Re-Decompile",
      rt_kpi_types: "Types Applied",
      rt_kpi_funcs: "Affected Functions",
      rt_kpi_rev: "New Revision",
      rt_kpi_ms: "Retype Latency",
      md_retype_title: "Live 2-Way C Retype",
      toast_retyped: "Applied retype and updated Before ↔ After diff.",
      sw_hdr: "Apple Swift AST Recovery (5-Pass, ARC & Async/Throws)",
      sw_toggle_on: "Hide ARC & Fold Async: ON",
      sw_toggle_off: "Hide ARC & Fold Async: OFF",
      sw_col_mod: "Module",
      sw_col_type: "Swift Type",
      sw_preview_hdr: "Lifted .swift Source Preview",
      sw_kpi_mods: "Swift Modules",
      sw_kpi_types: "Types Emitted",
      sw_kpi_arc: "Async / ARC Elided",
      sw_kpi_syntax: "Swift Syntax Gate",
      ar_hdr: "Installer & Archive Matrix (MSI, WiX Burn, CAB LZX, RAR5, CCZ!)",
      ar_search_ph: "Filter sample, codec, status...",
      ar_col_cat: "Format",
      ar_col_sample: "Sample Artifact",
      ar_col_entries: "Entries",
      ar_detail_hdr: "Codec / Header / Encryption Status Detail (JSON)",
      ar_kpi_total: "Total Formats",
      ar_kpi_ok: "Complete Unpack",
      ar_kpi_enc: "Encrypted (Honest)",
      ar_kpi_entries: "Entries Indexed",
      w4_to_taint: "Open Taint Flows",
      w4_valid: "Valid",
      w4_invalid: "Invalid Overlay Digest",
      w4_hashed: "Hashed",
      w4_excluded: "Excluded (PE Spec)",
      df_stix_modal_hdr: "OASIS STIX 2.1 Bundle",
      df_copy_json: "Copy JSON",
      df_download_stix: "Download .stix2.json",
      df_inspect: "Inspect",
      df_jump_wb: "Open Workbench",
      df_stix_copied: "Copied STIX 2.1 JSON.",
      df_stix_downloaded: "Downloaded .stix2.json.",
      df_synthetic_badge: "RFC 5737 Sample Data",
      df_live_badge: "Workspace Data",
      page_title: "Decompiled Architecture & 2-Way Source Workbench",
      ws_subtitle: "Workspace: {ws} · {files} files · {syms} symbols · {routes} API routes",
      kpi_binaries: "Native Binaries",
      kpi_files: "Reconstructed Files",
      kpi_bridges: "JNI / VMP Bridges",
      kpi_alerts: "Diagnostic Alerts",
      kpi_build: "Build Gate",
      kpi_annotations: "2-Way Annotations",
      build_verified: "Verified",
      build_ready: "Ready",
      ov_heading: "File Health & Diagnostic Alerts Table",
      ov_open_code: "Open Code Explorer",
      ov_search_ph: "Search by file path, alert code, or language...",
      flt_all: "All items",
      flt_alerts: "Alerts only",
      flt_files: "Reconstructed files",
      flt_annotated: "Annotated items",
      col_kind: "Category",
      col_subject: "Subject / File Path",
      col_status: "Status",
      col_detail: "Details",
      col_action: "Action",
      kind_alert: "Alert",
      kind_file: "Source file",
      st_healthy: "Healthy",
      st_annotated: "Annotated",
      st_warning: "Review",
      st_info: "Info",
      st_error: "Error",
      act_inspect_code: "Inspect code",
      empty_rows: "No entries match the active filter.",
      wb_explorer: "Files & Symbol Index",
      wb_files_btn: "Files",
      wb_syms_btn: "Symbols",
      wb_filter_ph: "Filter files or function names...",
      wb_code_find_ph: "Find inside active file...",
      btn_back: "Back",
      btn_fwd: "Forward",
      btn_rename: "Rename Symbol",
      btn_add_note: "Add Note",
      btn_export_ann: "Export JSON",
      wb_inspector: "Cross-References & Annotations",
      wb_sel_sym: "Selected Symbol",
      wb_no_sym: "Click any underlined function or type token in the code viewer to inspect definitions and call sites.",
      wb_renames_hdr: "Active 2-Way Symbol Renames",
      wb_no_renames: "No active renames yet. Use Rename Symbol to assign semantic names.",
      wb_notes_hdr: "Audit Notes",
      wb_no_notes: "No audit notes recorded for this workspace yet.",
      btn_revert: "Revert",
      btn_delete: "Delete",
      dg_heading: "System Architecture Diagrams (Mermaid SVG)",
      dg_toggle_raw: "Mermaid Source",
      dg_toggle_svg: "Visual SVG Graph",
      dg_feature: "Feature Tree",
      dg_lineage: "Class Lineage",
      dg_activity: "System Activity",
      dg_flows: "Process Flows",
      dg_node_inspector: "Node Details & Source Lineage",
      dg_pick_node: "Select a diagram node",
      dg_pick_desc: "Click any node in the SVG diagram to locate matching source files and symbols.",
      dg_node_edges: "Connected edges: {n}",
      dg_no_diagram: "This diagram is not present in the current workspace.",
      sec_heading: "Post-Quantum Cryptography (CNSA 2.0) & De-obfuscation Matrix",
      sec_flt_all: "All findings",
      sec_flt_pqc: "Post-Quantum (FIPS 203/204/205)",
      sec_flt_cls: "Classical Crypto & Signing",
      sec_flt_prot: "Protection, VMP & DRM",
      sec_col_cat: "Category",
      sec_col_algo: "Algorithm / Mechanism",
      sec_col_readiness: "CNSA 2.0 Posture",
      sec_col_evidence: "Evidence & Location",
      cat_pqc: "Post-Quantum",
      cat_classical: "Classical",
      cat_protection: "Protection / VMP",
      cnsa_ready: "CNSA 2.0 Compliant",
      cnsa_hybrid: "Hybrid Transition",
      cnsa_legacy: "PQC Upgrade Recommended",
      cnsa_info: "Statically Audited",
      tw_routes_hdr: "Behavioral Twin Endpoints",
      tw_col_method: "Method",
      tw_col_path: "Route Path",
      tw_col_owner: "Owner / Signature",
      tw_use_route: "Load in Tester",
      tw_tester_hdr: "Live Endpoint Request Builder",
      tw_clear_btn: "Clear Log",
      tw_send_btn: "Send Request",
      tw_body_lbl: "Request JSON Payload (optional)",
      tw_resp_lbl: "Twin Response",
      tw_hist_lbl: "API Call Log",
      tw_no_hist: "No API calls executed in this session yet.",
      md_rename_title: "2-Way Symbol Rename",
      md_old_sym: "Original symbol identifier",
      md_new_sym: "Semantic replacement name",
      md_note_title: "Add Source Audit Note",
      md_note_target: "Target file",
      md_note_line: "Line number",
      md_note_text: "Audit observation",
      btn_close: "Close",
      btn_cancel: "Cancel",
      btn_apply_save: "Apply & Save",
      toast_saved: "Saved 2-way annotations.",
      toast_exported: "Exported studio-annotations.json.",
      toast_invalid_ident: "Identifiers may only contain ASCII letters, digits, and underscores."
    }
  };

  var snap = window.__CUTS_SNAPSHOT__ || {};
  var state = {
    lang: safeStore.get("cuts_studio_lang") || "vi",
    theme: safeStore.get("cuts_studio_theme") || "light",
    liveHttp: Boolean(snap.live_http) && window.location.protocol !== "file:",
    activeView: "overview",
    overview: snap.overview || {},
    diagrams: snap.diagrams || {},
    files: Array.isArray(snap.files) ? snap.files : [],
    symbols: Array.isArray(snap.symbols) ? snap.symbols : [],
    sources: snap.embedded_sources || {},
    crypto: snap.crypto || {},
    wave4: snap.wave4 || {},
    wave5: snap.wave5 || {},
    wave6: snap.wave6 || {},
    wave7_8: snap.wave7_8 || {},
    swiftData: snap.swift || {},
    archivesData: snap.archives || {},
    w6FoldProps: true,
    w78SelectedIdx: 0,
    swCleanMode: true,
    swSelectedFileIdx: 0,
    arSelectedIdx: 0,
    retypeState: {
      decl: "typedef struct VehicleState {\n    uint32_t magic;\n    uint32_t flags;\n    float speed;\n} VehicleState;",
      before: "uint32_t m = *(uint32_t*)(ctx + 0x0);\nuint32_t f = *(uint32_t*)(ctx + 0x4);\nfloat s = *(float*)(ctx + 0x8);",
      after: "",
      types_applied: 0,
      affected_functions: ["target"],
      revision: 1,
      elapsed_ms: 0,
      status: "ready",
      message: ""
    },
    twinSpec: snap.twin_spec || { title: "Behavioral Twin", routes: [], active_crypto_algorithms: [] },
    annotations: (function () {
      var base = snap.annotations && typeof snap.annotations === "object"
        ? { renames: snap.annotations.renames || {}, notes: Array.isArray(snap.annotations.notes) ? snap.annotations.notes : [] }
        : { renames: {}, notes: [] };
      var cached = safeStore.get("cuts_studio_annotations");
      if (cached && !snap.live_http) {
        try {
          var parsed = JSON.parse(cached);
          if (parsed && typeof parsed === "object") {
            base.renames = Object.assign({}, base.renames, parsed.renames || {});
            if (Array.isArray(parsed.notes) && parsed.notes.length) base.notes = parsed.notes;
          }
        } catch (_) {}
      }
      return base;
    })(),
    explorerMode: "files",
    currentFile: "",
    currentLine: 0,
    selectedSymbol: "",
    navStack: [],
    navIndex: -1,
    currentDiagram: "feature-tree.md",
    diagramRaw: false,
    diagramZoom: 100,
    selectedNodeId: "",
    twinHistory: [],
    dfir: snap.dfir || {},
    selectedSectionIdx: 0,
    selectedMitreId: "",
    selectedSimIdx: 0,
    selectedTaintIdx: 0
  };

  if (state.lang !== "vi" && state.lang !== "en") state.lang = "vi";
  if (state.theme !== "light" && state.theme !== "dark") state.theme = "light";

  function t(key) {
    var dict = I18N[state.lang] || I18N.vi;
    return Object.prototype.hasOwnProperty.call(dict, key) ? dict[key] : key;
  }

  function escHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  var toastTimer = null;
  function hideToast() {
    var el = document.getElementById("studio-toast");
    if (el) {
      el.classList.remove("visible");
      el.textContent = "";
    }
    if (toastTimer) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
  }
  function showToast(msg) {
    var el = document.getElementById("studio-toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("visible");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(hideToast, 2400);
  }

  function applyTheme() {
    document.documentElement.setAttribute("data-theme", state.theme);
    var btn = document.getElementById("btn-theme-toggle");
    if (btn) {
      btn.textContent = state.theme === "light" ? t("theme_to_dark") : t("theme_to_light");
    }
  }

  function applyLanguage() {
    hideToast();
    document.documentElement.setAttribute("lang", state.lang);
    var langBtn = document.getElementById("btn-lang-toggle");
    if (langBtn) langBtn.textContent = state.lang === "vi" ? "EN" : "VI";

    document.querySelectorAll("[data-i18n]").forEach(function (el) {
      var k = el.getAttribute("data-i18n");
      if (k) el.textContent = t(k);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach(function (el) {
      var k = el.getAttribute("data-i18n-placeholder");
      if (k) el.setAttribute("placeholder", t(k));
    });

    var modeBadge = document.getElementById("mode-badge");
    if (modeBadge) modeBadge.textContent = state.liveHttp ? t("mode_live") : t("mode_offline");

    var pqcStatus = (((state.crypto || {}).pqc_audit || {}).quantum_readiness || {}).cnsa2_status || t("pqc_ready");
    var pqcBadge = document.getElementById("pqc-top-badge");
    if (pqcBadge) pqcBadge.textContent = t("pqc_prefix") + pqcStatus;

    var wsName = state.overview.workspace_dir || "workspace";
    var routesArr = (state.twinSpec && Array.isArray(state.twinSpec.routes)) ? state.twinSpec.routes : [];
    var cap = document.getElementById("workspace-caption");
    if (cap) {
      cap.textContent = t("ws_subtitle")
        .replace("{ws}", wsName)
        .replace("{files}", String(state.files.length))
        .replace("{syms}", String(state.symbols.length))
        .replace("{routes}", String(routesArr.length));
    }

    var dgRawBtn = document.getElementById("btn-dg-raw");
    if (dgRawBtn) dgRawBtn.textContent = state.diagramRaw ? t("dg_toggle_svg") : t("dg_toggle_raw");

    applyTheme();
    renderTelemetry();
    renderOverviewTable();
    renderExplorerTree();
    renderCodePane();
    renderInspector();
    renderDiagram();
    renderSecurityTable();
    renderTwinRoutes();
    renderTwinHistory();
    renderDfirViews();
  }

  function getDfirTriageData() {
    if (state.dfir && state.dfir.triage) return state.dfir.triage;
    return {
      synthetic: true,
      sample_name: state.overview.workspace_dir || "synthetic-sample.bin",
      hashes: {
        md5: "00000000000000000000000000000000",
        sha1: "0000000000000000000000000000000000000000",
        sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        imphash: "d41d8cd98f00b204e9800998ecf8427e",
        tlsh: "T10000000000000000000000000000000000000000000000000000000000000000000000"
      },
      sections: [
        { name: ".text", virtual_address: 4096, raw_size: 48128, entropy: 6.42, suspicious: false },
        { name: ".rdata", virtual_address: 53248, raw_size: 16384, entropy: 5.18, suspicious: false },
        { name: ".data", virtual_address: 69632, raw_size: 8192, entropy: 4.11, suspicious: false },
        { name: ".upx1", virtual_address: 77824, raw_size: 98304, entropy: 7.84, suspicious: true },
        { name: "OVERLAY", virtual_address: 0, raw_size: 4096, entropy: 7.45, suspicious: true }
      ],
      iocs: {
        ipv4: ["192.0.2.55", "198.51.100.14"],
        domains: ["c2-demo.invalid"],
        urls: ["http://192.0.2.55:8080/cfg"],
        mutexes: ["Global\\CutsDemoMutex"],
        registry_persistence: ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"]
      }
    };
  }

  function getDfirCapaData() {
    if (state.dfir && state.dfir.capa && Array.isArray(state.dfir.capa.matches)) return state.dfir.capa.matches;
    return [
      { technique_id: "T1055", name: "Process Injection", tactic: "Defense Evasion", confidence: "medium", evidence: ["api:VirtualAllocEx", "api:WriteProcessMemory", "api:CreateRemoteThread"] },
      { technique_id: "T1547", name: "Boot or Logon Autostart Execution", tactic: "Persistence", confidence: "low", evidence: ["api:RegSetValueExW", "string:CurrentVersion\\Run"] },
      { technique_id: "T1497", name: "Virtualization/Sandbox Evasion", tactic: "Discovery", confidence: "low", evidence: ["api:IsDebuggerPresent", "string:VBOX"] },
      { technique_id: "T1071", name: "Application Layer Protocol", tactic: "Command and Control", confidence: "low", evidence: ["string:http://192.0.2.55:8080/cfg"] }
    ];
  }

  function getDfirSimData() {
    if (state.dfir && state.dfir.similarity && Array.isArray(state.dfir.similarity.matches)) return state.dfir.similarity.matches;
    return [
      { id: "sample_alpha_v1.bin", sha256: "1111111111111111111111111111111111111111111111111111111111111111", size: 65536, jaccard_estimate: 0.875, shared_bands: 12 },
      { id: "sample_beta_packed.bin", sha256: "2222222222222222222222222222222222222222222222222222222222222222", size: 73728, jaccard_estimate: 0.422, shared_bands: 3 },
      { id: "unrelated_lib.bin", sha256: "3333333333333333333333333333333333333333333333333333333333333333", size: 12288, jaccard_estimate: 0.0625, shared_bands: 0 }
    ];
  }

  function getDfirTaintData() {
    if (state.dfir && state.dfir.taint && Array.isArray(state.dfir.taint.findings)) return state.dfir.taint.findings;
    return [
      { sink_class: "command_injection", severity: "high", source_name: "recv", sink_name: "system", confidence: "high", path: ["line 12 (recv)", "line 19 (trim)", "line 24 (system)"] },
      { sink_class: "process_injection", severity: "high", source_name: "InternetReadFile", sink_name: "WriteProcessMemory", confidence: "medium", path: ["import:InternetReadFile", "buffer_copy", "import:WriteProcessMemory"] },
      { sink_class: "dll_hijack_or_load", severity: "medium", source_name: "GetEnvironmentVariableW", sink_name: "LoadLibraryW", confidence: "low", path: ["env_lookup", "path_join", "import:LoadLibraryW"] }
    ];
  }

  function buildClientStix2Bundle() {
    var tr = getDfirTriageData();
    var nowIso = new Date().toISOString().replace(/\.\d+Z$/, "Z");
    var fileId = "file--11111111-2222-5333-8444-555555555555";
    var objs = [
      {
        type: "file",
        id: fileId,
        name: tr.sample_name || "sample.bin",
        hashes: {
          MD5: (tr.hashes && tr.hashes.md5) || "",
          "SHA-1": (tr.hashes && tr.hashes.sha1) || "",
          "SHA-256": (tr.hashes && tr.hashes.sha256) || ""
        }
      },
      {
        type: "malware-analysis",
        id: "malware-analysis--22222222-3333-5444-8555-666666666666",
        spec_version: "2.1",
        created: nowIso,
        modified: nowIso,
        product: "cuts-anything",
        result: "suspicious",
        analysis_sco_refs: [fileId]
      }
    ];
    var iocs = tr.iocs || {};
    var idx = 0;
    function pushIoc(kind, val, pat) {
      idx += 1;
      var suffix = ("000000000000" + idx).slice(-12);
      objs.push({
        type: "indicator",
        id: "indicator--33333333-4444-5555-8666-" + suffix,
        spec_version: "2.1",
        created: nowIso,
        modified: nowIso,
        name: kind + ": " + val,
        pattern: pat,
        pattern_type: "stix",
        valid_from: nowIso
      });
    }
    (iocs.ipv4 || []).forEach(function (ip) { pushIoc("ipv4", ip, "[ipv4-addr:value = '" + ip + "']"); });
    (iocs.domains || []).forEach(function (d) { pushIoc("domain", d, "[domain-name:value = '" + d + "']"); });
    (iocs.urls || []).forEach(function (u) { pushIoc("url", u, "[url:value = '" + u + "']"); });
    getDfirCapaData().forEach(function (m, mi) {
      var suffix = ("000000000000" + (mi + 1)).slice(-12);
      objs.push({
        type: "attack-pattern",
        id: "attack-pattern--44444444-5555-5666-8777-" + suffix,
        spec_version: "2.1",
        created: nowIso,
        modified: nowIso,
        name: m.technique_id + " " + m.name,
        external_references: [{ source_name: "mitre-attack", external_id: m.technique_id }]
      });
    });
    return {
      type: "bundle",
      id: "bundle--00000000-1111-5222-8333-444444444444",
      objects: objs
    };
  }

  var w4State = { hideCrt: true, unlower: true, tamper: false };

  function renderWave4Views() {
    renderW4CleanView();
    renderW4PolyglotView();
    renderW4BuilderView();
    renderW4DriverView();
  }

  function renderW4CleanView() {
    var w4 = state.wave4 || {};
    var rep = w4.clean_report || {};
    var sel = document.getElementById("w4-fn-select");
    var crtBtn = document.getElementById("btn-w4-toggle-crt");
    if (crtBtn) crtBtn.textContent = w4State.hideCrt ? t("w4_hide_crt") : t("w4_show_crt");
    var sampleFns = (Array.isArray(rep.functions) && rep.functions.length) ? rep.functions : [
      {
        clean_name: "decode_payload_buffer",
        is_crt: false,
        raw_source: "int64_t sub_1400018a0(int64_t a1, int64_t a2) {\n    uint32_t v2 = *(uint32_t *)(a1 + 0x18);\n    if ((v2 & 0x1) == 0) goto LABEL_9;\n    int64_t v3 = sub_140004210(0, *(uint64_t *)(a1 + 0x10), 0x3000, 0x40);\n    LABEL_5:\n    *(uint8_t *)(v3 + v4) = *(uint8_t *)(a2 + v4) ^ 0x5A;\n    goto LABEL_5;\n}",
        clean_source: "bool decode_payload_buffer(SampleContext *ctx, const uint8_t *encoded_src) {\n    if (!ctx->is_enabled) return false;\n    uint8_t *exec_buf = virtual_alloc_wrapper(NULL, ctx->payload_size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);\n    if (!exec_buf) return false;\n    for (uint32_t i = 0; i < ctx->payload_size; i++) {\n        exec_buf[i] = encoded_src[i] ^ 0x5A;\n    }\n    ctx->decoded_payload = exec_buf;\n    return true;\n}"
      },
      {
        clean_name: "crt_check_pe_has_clr_header [CRT]",
        is_crt: true,
        raw_source: "bool sub_140001010() {\n    if (*(uint16_t*)(g_1400c3fc0) != 0x5a4d) {}\n    struct s_1 *v2 = (struct s_1*)(g_1400c3fc0 + *(uint32_t*)(g_1400c3fc0 + 0x3c));\n    if (v2->field_0 == 0x4550) {}\n    sub_1400a0770(?);\n}",
        clean_source: "int crt_check_pe_has_clr_header(void) {\n    int has_clr = 0;\n    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)g_image_base;\n    if (dos->e_magic == IMAGE_DOS_SIGNATURE) {\n        const IMAGE_NT_HEADERS64 *nt = (const IMAGE_NT_HEADERS64 *)((const uint8_t *)dos + dos->e_lfanew);\n        if (nt->Signature == IMAGE_NT_SIGNATURE) has_clr = (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);\n    }\n    return has_clr;\n}"
      }
    ];
    var shown = sampleFns.filter(function (f) { return !w4State.hideCrt || !f.is_crt; });
    if (!shown.length) shown = sampleFns;
    if (sel) {
      var prev = sel.value;
      sel.innerHTML = shown.map(function (f) {
        return '<option value="' + escHtml(f.clean_name) + '">' + escHtml(f.clean_name) + '</option>';
      }).join("");
      if (shown.some(function (f) { return f.clean_name === prev; })) sel.value = prev;
    }
    var cur = shown.find(function (f) { return sel && f.clean_name === sel.value; }) || shown[0];
    var rawPre = document.getElementById("w4-raw-pre");
    var cleanPre = document.getElementById("w4-clean-pre");
    if (rawPre) rawPre.textContent = cur.raw_source || cur.original_name || "// raw";
    if (cleanPre) cleanPre.textContent = cur.clean_source || "";
    var agg = rep.aggregate_metrics || {};
    var cc = rep.compile_check || { tool: "gcc -std=c99", valid: true, error_count: 0 };
    var kpiEl = document.getElementById("w4-clean-kpis");
    if (kpiEl) {
      var cells = [
        ["goto_ratio", String(Math.round((agg.goto_ratio || 0) * 100)) + "%"],
        ["temp_reduction", String(Math.round((agg.unnamed_temp_reduction != null ? agg.unnamed_temp_reduction : 1) * 100)) + "%"],
        ["CRT Hidden", String(rep.crt_functions_hidden != null ? rep.crt_functions_hidden : (w4State.hideCrt ? 1 : 0))],
        ["C99 Gate", cc.valid ? "PASS (0 err)" : ("FAIL (" + cc.error_count + ")")]
      ];
      kpiEl.innerHTML = cells.map(function (p) {
        return '<div class="kpi-cell"><div class="kpi-label">' + escHtml(p[0]) + '</div><div class="kpi-value">' + escHtml(p[1]) + '</div></div>';
      }).join("");
    }
  }

  function renderW4PolyglotView() {
    var lang = (document.getElementById("w4-lang-select") || {}).value || "rust";
    var btn = document.getElementById("btn-w4-toggle-unlower");
    if (btn) {
      btn.classList.toggle("btn-active", w4State.unlower);
      btn.textContent = w4State.unlower ? t("w4_unlower_on") : t("w4_unlower_off");
    }
    var samples = {
      rust: w4State.unlower
        ? "pub async fn fetch_packet(ctx: &mut Client) -> Option<u32> {\n    let hdr = ctx.read_hdr().await;\n    if hdr == 0 { return None; }\n    Some(hdr + 1)\n}"
        : "pub fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u32> {\n    match self.state {\n        0 => { self.state = 1; return Poll::Pending; }\n        1 => return Poll::Ready(self.field_0 + 1),\n        _ => panic!(\"resumed after completion\"),\n    }\n}",
      cpp: w4State.unlower
        ? "class Derived : public BaseA, public virtual BaseB {\npublic:\n    void run() {\n        try { process_frame(); }\n        catch (const std::exception& ex) { log_error(); }\n    }\n};"
        : "void Derived_run(Derived *this) {\n    // adjustor thunk: sub rcx, 0x10; jmp Derived_run\n    // exception continuation (__CxxFrameHandler4)\n    __cxa_begin_catch(ex_ptr); log_error(); __cxa_end_catch();\n}",
      go: "func handleSlice(items []uint64, key string, m map[string]int) int {\n    if len(items) == 0 { return 0 }\n    return m[key]\n}",
      cs: w4State.unlower
        ? "public async Task<int> ProcessAsync(CancellationToken ct) {\n    var data = await ReadPayloadAsync(ct);\n    return data.Length;\n}"
        : "void MoveNext() {\n    switch (this.<>1__state) {\n        case 0: AwaitUnsafeOnCompleted(ref awaiter, ref this); break;\n    }\n}",
      hlsl: "cbuffer FrameConstants : register(b0) { float4x4 viewProj; };\nfloat4 PSMain(float2 uv : TEXCOORD0) : SV_TARGET {\n    return float4(uv.x, uv.y, 1.0, 1.0);\n}"
    };
    var pre = document.getElementById("w4-poly-pre");
    if (pre) pre.textContent = samples[lang] || samples.rust;
  }

  function renderW4BuilderView() {
    var w4 = state.wave4 || {};
    var auth = w4.authenticode || {
      signer_subject: "Cuts Dev Self-Signed",
      spki_algorithm: "ecdsa-p256",
      cert_table_offset: "0x12c9c0",
      overlay_preserved_bytes: 354811
    };
    var tBtn = document.getElementById("btn-w4-tamper");
    if (tBtn) tBtn.textContent = w4State.tamper ? t("w4_tamper_reset") : t("w4_tamper_sim");
    var valid = !w4State.tamper;
    var kpiEl = document.getElementById("w4-auth-kpis");
    if (kpiEl) {
      var cells = [
        ["Digest", valid ? t("w4_valid") : t("w4_invalid")],
        ["Algorithm", auth.spki_algorithm || "ecdsa-p256"],
        ["Overlay", String(auth.overlay_preserved_bytes || 0) + " B"],
        ["Signer", auth.signer_subject || "Cuts Dev"]
      ];
      kpiEl.innerHTML = cells.map(function (p) {
        return '<div class="kpi-cell"><div class="kpi-label">' + escHtml(p[0]) + '</div><div class="kpi-value">' + escHtml(p[1]) + '</div></div>';
      }).join("");
    }
    var tbody = document.getElementById("w4-auth-tbody");
    if (tbody) {
      var rows = [
        [".text", "0x140001000", "0x80000", t("w4_hashed"), "badge-ok"],
        [".cuts (added)", "0x1400db000", "0x200", t("w4_hashed"), "badge-info"],
        [".cuts_im (IAT)", "0x1400dc000", "0x200", t("w4_hashed"), "badge-info"],
        ["PE Overlay", auth.cert_table_offset || "0x12c9c0", String(auth.overlay_preserved_bytes || 354811) + " B", valid ? t("w4_hashed") : t("w4_invalid"), valid ? "badge-ok" : "badge-err"],
        ["CheckSum / DD[4] / WIN_CERT", "header / EOF", "768 B", t("w4_excluded"), "badge-warn"]
      ];
      tbody.innerHTML = rows.map(function (r) {
        return '<tr><td>' + escHtml(r[0]) + '</td><td class="mono">' + escHtml(r[1]) + '</td><td>' + escHtml(r[2]) +
          '</td><td><span class="badge ' + r[4] + '">' + escHtml(r[3]) + '</span></td></tr>';
      }).join("");
    }
  }

  function renderW4DriverView() {
    var w4 = state.wave4 || {};
    var drv = w4.driver_audit || { findings: [{ cve_pattern_class: "phys_mem_rw", severity: "critical", ioctl_code_hex: "0x00222007", sink_api: "MmMapIoSpace", taint_summary: "METHOD_NEITHER without ProbeForRead/Write" }] };
    var pat = w4.patch_audit || { diffs: [{ name: "copy_pkt", risk_score: 95, classes: ["AddedProbeForReadWrite", "AddedBoundsCheck"], old_va: "0x1000", new_va: "0x1240" }] };
    var sl = w4.crash_slice || { crash_ip_va: "0x140002010", enclosing_function: "handle_msg", root_cause_hint: "Fault depends backward on unchecked input: user_buf" };
    var flt = (document.getElementById("w4-drv-filter") || {}).value || "all";
    var rows = [];
    (drv.findings || []).forEach(function (f) {
      rows.push({ cat: "byovd", kind: "BYOVD", subj: (f.ioctl_code_hex || "n/a") + " · " + f.cve_pattern_class, st: f.severity, badge: f.severity === "critical" ? "badge-err" : "badge-warn", det: f.sink_api + " — " + f.taint_summary, nav: "taint" });
    });
    (pat.diffs || []).forEach(function (d) {
      rows.push({ cat: "patch", kind: "1-Day Patch", subj: d.name + " (" + (d.old_va || "0x1000") + " → " + (d.new_va || "0x1240") + ")", st: "risk " + d.risk_score, badge: "badge-info", det: (d.classes || []).join(", "), nav: "clean" });
    });
    rows.push({ cat: "crash", kind: "Crash Slice", subj: (sl.enclosing_function || "sub") + " @ " + (sl.crash_ip_va || "0x0"), st: "root-cause", badge: "badge-warn", det: sl.root_cause_hint || "", nav: "workbench" });
    var filt = rows.filter(function (r) { return flt === "all" || r.cat === flt; });
    var tbody = document.getElementById("w4-drv-tbody");
    if (!tbody) return;
    tbody.innerHTML = filt.map(function (r) {
      return '<tr><td>' + escHtml(r.kind) + '</td><td class="mono">' + escHtml(r.subj) +
        '</td><td><span class="badge ' + r.badge + '">' + escHtml(r.st) + '</span></td><td>' + escHtml(r.det) +
        '</td><td><button type="button" class="btn" data-df-nav="' + r.nav + '">' + escHtml(t("df_inspect")) + '</button></td></tr>';
    }).join("");
  }

  function renderW5XapkView() {
    var w5 = state.wave5 || {};
    var xapk = w5.xapk || { package_name: "com.demo.game", abis: ["armeabi-v7a"], inner_apks: ["base.apk", "config.armeabi_v7a.apk"], dex_files: ["classes.dex"], unity_bundles: [] };
    var il = w5.il2cpp || { metadata_version: 30, transform_applied: "word_add_k_mod256", type_count: 0, method_count: 0, resolved_methods: 0, source_member: "global-metadata.dat" };
    var addr = w5.addressables || { internal_ids_count: 0, keys_decoded: 0, entries: [] };
    var fb = w5.flatbuffers || { files_scanned: 0, files_decoded: 0, schemas_inferred: 0, fbs_schema: "// No FlatBuffers report loaded", items: [] };

    var kpis = document.getElementById("w5-kpis");
    if (kpis) {
      var cards = [
        ["Split-APK", (xapk.inner_apks || []).length + " APK · " + (xapk.abis || []).join(",")],
        ["IL2CPP", "v" + (il.metadata_version || 0) + " · " + (il.type_count || 0) + " types"],
        ["Addressables", (addr.internal_ids_count || 0) + " IDs / " + (addr.keys_decoded || 0) + " keys"],
        ["FlatBuffers", (fb.files_decoded || 0) + " / " + (fb.files_scanned || 0)]
      ];
      kpis.innerHTML = cards.map(function (c) {
        return '<div class="kpi-cell"><div class="kpi-label">' + escHtml(c[0]) +
          '</div><div class="kpi-value" style="font-size:15px">' + escHtml(c[1]) + '</div></div>';
      }).join("");
    }

    var flt = (document.getElementById("w5-filter") || {}).value || "all";
    var rows = [];
    (xapk.inner_apks || []).forEach(function (apk) {
      rows.push({ cat: "xapk", kind: "Split-APK", item: apk, st: "merged", badge: "badge-ok", det: (xapk.package_name || "app") + " · ABI: " + (xapk.abis || []).join(", ") });
    });
    if (il.metadata_version) {
      rows.push({ cat: "il2cpp", kind: "IL2CPP", item: il.source_member || "metadata", st: il.transform_applied || "plain", badge: "badge-info", det: (il.type_count || 0) + " types, " + (il.method_count || 0) + " methods, " + (il.resolved_methods || 0) + " VAs" });
    }
    (addr.entries || []).slice(0, 12).forEach(function (en) {
      rows.push({ cat: "addressables", kind: "Addressable", item: en.key || "", st: en.resource_type || "asset", badge: "badge-info", det: en.internal_id || "" });
    });
    (fb.items || []).slice(0, 8).forEach(function (it) {
      rows.push({ cat: "flatbuffers", kind: "FlatBuffer", item: it.name || "", st: (it.field_count || 0) + " fields", badge: "badge-ok", det: (it.byte_size || 0) + " B" });
    });
    var tbody = document.getElementById("w5-tbody");
    if (tbody) {
      var filt = rows.filter(function (r) { return flt === "all" || r.cat === flt; });
      tbody.innerHTML = filt.map(function (r) {
        return '<tr><td>' + escHtml(r.kind) + '</td><td class="mono" style="word-break:break-all">' + escHtml(r.item) +
          '</td><td><span class="badge ' + r.badge + '">' + escHtml(r.st) + '</span></td><td style="word-break:break-word">' + escHtml(r.det) + '</td></tr>';
      }).join("");
    }
    var pre = document.getElementById("w5-fbs-pre");
    if (pre) {
      var sample = (fb.items && fb.items[0]) ? "\n\n// Sample: " + fb.items[0].name + "\n" + JSON.stringify(fb.items[0].root_json, null, 2).slice(0, 1400) : "";
      pre.textContent = (fb.fbs_schema || "// No FlatBuffers schema") + sample;
    }
  }

  function renderWave6View() {
    var w6 = state.wave6 || {};
    var cs = w6.csharp || {};
    var il = w6.il2cpp_types || {};
    var arm = w6.arm32_ir || {};

    var kpis = document.getElementById("w6-kpis");
    if (kpis) {
      var cards = [
        [t("w6_kpi_types"), String(il.resolved_types || 0) + " (" + String(il.resolved_field_offsets || 0) + " offsets)"],
        [t("w6_kpi_props"), String(cs.properties_folded || 0)],
        [t("w6_kpi_syntax"), (cs.syntax_valid !== false ? "PASS" : "FAIL") + " (" + String(cs.syntax_errors || 0) + " err)"],
        [t("w6_kpi_arm"), String(arm.exact_count || 0) + " / " + String((arm.exact_count || 0) + (arm.partial_count || 0))]
      ];
      kpis.innerHTML = cards.map(function (c) {
        return '<div class="kpi-cell"><div class="kpi-label">' + escHtml(c[0]) +
          '</div><div class="kpi-value" style="font-size:15px">' + escHtml(c[1]) + '</div></div>';
      }).join("");
    }

    var toggleBtn = document.getElementById("btn-w6-toggle-props");
    if (toggleBtn) toggleBtn.textContent = state.w6FoldProps ? t("w6_fold_on") : t("w6_fold_off");

    var flt = (document.getElementById("w6-filter") || {}).value || "all";
    var rows = [];
    (il.items || []).forEach(function (it) {
      rows.push({ kind: it.kind || "csharp", name: it.name || "", status: it.status || "ok", badge: "badge-info", detail: it.detail || "" });
    });
    (arm.items || []).forEach(function (it) {
      rows.push({ kind: it.kind || "arm32", name: it.name || "", status: it.status || "exact", badge: "badge-ok", detail: it.detail || "" });
    });
    var tbody = document.getElementById("w6-tbody");
    if (tbody) {
      var filt = rows.filter(function (r) { return flt === "all" || r.kind === flt; });
      tbody.innerHTML = filt.length ? filt.map(function (r) {
        return '<tr><td>' + escHtml(r.kind) + '</td><td class="mono" style="overflow-wrap:anywhere">' + escHtml(r.name) +
          '</td><td><span class="badge ' + r.badge + '">' + escHtml(r.status) + '</span></td><td style="overflow-wrap:anywhere">' + escHtml(r.detail) + '</td></tr>';
      }).join("") : '<tr><td colspan="4" style="color:var(--ink-3)">' + escHtml(t("empty_rows")) + '</td></tr>';
    }
    var pre = document.getElementById("w6-cs-pre");
    if (pre) {
      pre.textContent = state.w6FoldProps ? (cs.clean_preview || "") : (cs.raw_preview || "");
    }
  }

  function getWave78Rows() {
    var w = state.wave7_8 || {};
    var inst = w.desktop_installer || {};
    var node = w.node_exe || {};
    var mob = w.mobile_bundle || {};
    var prot = w.protection_audit || {};
    return [
      { cat: "installer", kind: "Installer", name: inst.sample || "desktop_setup.exe", status: inst.kind || "nsis_7z", badge: "badge-ok", detail: (inst.entry_count || 0) + " entries · " + (inst.vendor_skipped || 0) + " vendor skipped", payload: inst },
      { cat: "node_jsvm", kind: "Node / V8", name: node.sample || "node_backend.exe", status: node.kind || "node_sea", badge: "badge-info", detail: (node.entry_count || 0) + " VFS entries · " + ((node.v8_jsc_opcodes || []).length) + " opcode groups", payload: node },
      { cat: "mobile_aab", kind: "AAB / Multi-DEX", name: mob.sample || "play_release.aab", status: (mob.dex_count || 0) + " DEX", badge: "badge-ok", detail: (mob.package_name || "com.synthetic.playapp") + " · " + (mob.kotlin_elapsed_ms || 0) + " ms · " + (mob.xamarin_store || "XABA"), payload: mob },
      { cat: "protectors", kind: "Protection Audit", name: (prot.protectors || []).join(", ") || "clean", status: prot.pairip_detected ? "PairIP" : "audited", badge: prot.pairip_detected ? "badge-warn" : "badge-ok", detail: ((prot.encrypted_storage || []).join(", ") || "none") + " · AI: " + ((prot.on_device_ai_models || []).length) + " · KOM .so: " + (prot.komprese_so_count || 0), payload: prot }
    ];
  }

  function renderWave78View() {
    var w = state.wave7_8 || {};
    var inst = w.desktop_installer || {};
    var node = w.node_exe || {};
    var mob = w.mobile_bundle || {};
    var prot = w.protection_audit || {};
    var kpis = document.getElementById("w78-kpis");
    if (kpis) {
      var cards = [
        [t("w78_kpi_inst"), String((inst.entry_count || 0) + (node.entry_count || 0)) + " entries"],
        [t("w78_kpi_jsvm"), String((node.v8_jsc_opcodes || []).length) + " groups"],
        [t("w78_kpi_mob"), String(mob.dex_count || 0) + " DEX · " + (mob.hermes_hbc || "hbc")],
        [t("w78_kpi_prot"), String((prot.protectors || []).length) + " / " + String((prot.on_device_ai_models || []).length) + " AI"]
      ];
      kpis.innerHTML = cards.map(function (c) {
        return '<div class="kpi-cell"><div class="kpi-label">' + escHtml(c[0]) +
          '</div><div class="kpi-value" style="font-size:15px">' + escHtml(c[1]) + '</div></div>';
      }).join("");
    }
    var flt = (document.getElementById("w78-filter") || {}).value || "all";
    var q = ((document.getElementById("w78-search") || {}).value || "").toLowerCase().trim();
    var allRows = getWave78Rows();
    var filt = allRows.filter(function (r) {
      return (flt === "all" || r.cat === flt) && (!q || (r.name + " " + r.kind + " " + r.detail + " " + r.status).toLowerCase().indexOf(q) !== -1);
    });
    var tbody = document.getElementById("w78-tbody");
    if (tbody) {
      tbody.innerHTML = filt.length ? filt.map(function (r) {
        var origIdx = allRows.indexOf(r);
        return '<tr><td>' + escHtml(r.kind) + '</td><td class="mono" style="overflow-wrap:anywhere">' + escHtml(r.name) +
          '</td><td><span class="badge ' + r.badge + '">' + escHtml(r.status) + '</span></td><td style="overflow-wrap:anywhere">' + escHtml(r.detail) +
          '</td><td><button type="button" class="btn" data-w78-idx="' + origIdx + '">' + escHtml(t("w78_inspect_btn")) + '</button></td></tr>';
      }).join("") : '<tr><td colspan="5" style="color:var(--ink-3)">' + escHtml(t("empty_rows")) + '</td></tr>';
    }
    var pre = document.getElementById("w78-detail-pre");
    if (pre) {
      var sel = allRows[state.w78SelectedIdx] || allRows[0];
      pre.textContent = sel ? JSON.stringify(sel.payload, null, 2) : "{}";
    }
  }

  function computeOfflineRetype(decl, before) {
    var t0 = performance.now();
    var after = String(before || "");
    var count = 0;
    var bodyMatch = String(decl || "").match(/struct\s+[A-Za-z_][A-Za-z0-9_]*\s*\{([\s\S]*?)\}/);
    if (bodyMatch) {
      count = 1;
      var lines = bodyMatch[1].split(";");
      var off = 0;
      for (var i = 0; i < lines.length; i++) {
        var ln = lines[i].trim();
        if (!ln) continue;
        var sz = 4;
        if (/\b(uint64_t|int64_t|double|void\s*\*)\b/.test(ln)) sz = 8;
        else if (/\b(uint16_t|int16_t|short)\b/.test(ln)) sz = 2;
        else if (/\b(uint8_t|int8_t|char|bool)\b/.test(ln)) sz = 1;
        var nmMatch = ln.match(/([A-Za-z_][A-Za-z0-9_]*)\s*$/);
        if (nmMatch) {
          var field = nmMatch[1];
          var hex = "+ 0x" + off.toString(16) + ")";
          if (after.indexOf(hex) !== -1) {
            after = after.split(hex).join("->" + field + " /* +0x" + off.toString(16) + " */");
          }
        }
        off += sz;
      }
    }
    var proto = String(decl || "").match(/([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*;/);
    if (proto) {
      count += 1;
      if (after.indexOf(proto[1]) === -1) after = "/* prototype: " + proto[1] + " */\n" + after;
    }
    return {
      status: count > 0 ? "complete" : "failed",
      revision: (state.retypeState.revision || 0) + 1,
      types_applied: count,
      affected_functions: ["target"],
      elapsed_ms: Math.max(1, Math.round(performance.now() - t0)),
      before_snippet: before,
      after_snippet: after,
      message: count > 0 ? "" : "No struct/prototype parsed"
    };
  }

  async function runRetype(decl, before, fromModal) {
    var result = null;
    if (state.liveHttp) {
      try {
        var res = await fetch("/api/retype", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ c_declaration: decl, before_snippet: before })
        });
        result = await res.json();
      } catch (_) {
        result = computeOfflineRetype(decl, before);
      }
    } else {
      result = computeOfflineRetype(decl, before);
    }
    state.retypeState.decl = decl;
    state.retypeState.before = before;
    state.retypeState.after = result.after_snippet || before;
    state.retypeState.types_applied = result.types_applied || 0;
    state.retypeState.affected_functions = Array.isArray(result.affected_functions) ? result.affected_functions : ["target"];
    state.retypeState.revision = result.revision || state.retypeState.revision;
    state.retypeState.elapsed_ms = result.elapsed_ms || 0;
    state.retypeState.status = result.status || "complete";
    state.retypeState.message = result.message || "";
    renderRetypeView();
    var mdB = document.getElementById("md-rt-before-pre");
    var mdA = document.getElementById("md-rt-after-pre");
    if (mdB) mdB.textContent = state.retypeState.before;
    if (mdA) mdA.textContent = state.retypeState.after;
    if (fromModal) showToast(t("toast_retyped"));
  }

  function renderRetypeView() {
    var rs = state.retypeState;
    if (!rs.after) {
      var init = computeOfflineRetype(rs.decl, rs.before);
      rs.after = init.after_snippet;
      rs.types_applied = init.types_applied;
      rs.elapsed_ms = init.elapsed_ms;
      rs.status = init.status;
    }
    var kpis = document.getElementById("rt-kpis");
    if (kpis) {
      var cards = [
        [t("rt_kpi_types"), String(rs.types_applied || 0)],
        [t("rt_kpi_funcs"), String((rs.affected_functions || []).length)],
        [t("rt_kpi_rev"), "rev #" + String(rs.revision || 1)],
        [t("rt_kpi_ms"), String(rs.elapsed_ms || 1) + " ms"]
      ];
      kpis.innerHTML = cards.map(function (c) {
        return '<div class="kpi-cell"><div class="kpi-label">' + escHtml(c[0]) +
          '</div><div class="kpi-value" style="font-size:15px">' + escHtml(c[1]) + '</div></div>';
      }).join("");
    }
    var di = document.getElementById("rt-decl-input");
    var bi = document.getElementById("rt-before-input");
    if (di && !di.value) di.value = rs.decl;
    if (bi && !bi.value) bi.value = rs.before;
    var bp = document.getElementById("rt-before-pre");
    var ap = document.getElementById("rt-after-pre");
    if (bp) bp.textContent = rs.before;
    if (ap) ap.textContent = rs.after;
    var sb = document.getElementById("rt-status-bar");
    if (sb) {
      sb.textContent = (rs.status === "complete" ? "OK · " : "ERR · ") +
        "rev #" + String(rs.revision || 1) + " · " +
        (rs.affected_functions || []).join(", ") +
        (rs.message ? " · " + rs.message : "");
    }
  }

  function renderSwiftView() {
    var sw = state.swiftData || {};
    var kpis = document.getElementById("sw-kpis");
    if (kpis) {
      var cards = [
        [t("sw_kpi_mods"), String(sw.modules_found || 0)],
        [t("sw_kpi_types"), String(sw.types_emitted || 0)],
        [t("sw_kpi_arc"), String(sw.async_tasks_folded || 0) + " / " + String(sw.arc_calls_elided || 0)],
        [t("sw_kpi_syntax"), (sw.syntax_report && sw.syntax_report.valid !== false ? "PASS" : "FAIL")]
      ];
      kpis.innerHTML = cards.map(function (c) {
        return '<div class="kpi-cell"><div class="kpi-label">' + escHtml(c[0]) +
          '</div><div class="kpi-value" style="font-size:15px">' + escHtml(c[1]) + '</div></div>';
      }).join("");
    }
    var toggleBtn = document.getElementById("btn-sw-toggle");
    if (toggleBtn) toggleBtn.textContent = state.swCleanMode ? t("sw_toggle_on") : t("sw_toggle_off");
    var badge = document.getElementById("sw-syntax-badge");
    if (badge) {
      var ok = !(sw.syntax_report && sw.syntax_report.valid === false);
      badge.className = "badge " + (ok ? "badge-ok" : "badge-err");
      badge.textContent = "verify_swift_source: " + (ok ? "PASS" : "FAIL");
    }
    var modSel = document.getElementById("sw-module-filter");
    var types = Array.isArray(sw.types) ? sw.types : [];
    var files = Array.isArray(sw.files) ? sw.files : [];
    if (modSel && modSel.options.length <= 1) {
      var seen = {};
      types.forEach(function (it) {
        if (it.module && !seen[it.module]) {
          seen[it.module] = true;
          var opt = document.createElement("option");
          opt.value = it.module;
          opt.textContent = it.module;
          modSel.appendChild(opt);
        }
      });
    }
    var modFlt = (modSel && modSel.value) || "all";
    var tbody = document.getElementById("sw-tbody");
    if (tbody) {
      var filt = types.filter(function (it) { return modFlt === "all" || it.module === modFlt; });
      tbody.innerHTML = filt.length ? filt.map(function (it) {
        var fIdx = 0;
        for (var k = 0; k < files.length; k++) {
          if (files[k].module_name === it.module) { fIdx = k; break; }
        }
        return '<tr><td class="mono">' + escHtml(it.module) +
          '</td><td class="mono" style="font-weight:600">' + escHtml(it.name) +
          '</td><td><span class="badge badge-info">' + escHtml(it.kind) +
          '</span></td><td style="overflow-wrap:anywhere">' + escHtml(it.detail) +
          '</td><td><button type="button" class="btn" data-sw-file="' + fIdx + '">' + escHtml(t("w78_inspect_btn")) + '</button></td></tr>';
      }).join("") : '<tr><td colspan="5" style="color:var(--ink-3)">' + escHtml(t("empty_rows")) + '</td></tr>';
    }
    var pre = document.getElementById("sw-source-pre");
    if (pre) {
      var selFile = files[state.swSelectedFileIdx] || files[0];
      if (selFile) {
        pre.textContent = state.swCleanMode ? (selFile.clean_source || selFile.source || "") : (selFile.raw_source || selFile.clean_source || "");
      } else {
        pre.textContent = "// no Swift sources available";
      }
    }
  }

  function renderArchivesView() {
    var ar = state.archivesData || {};
    var items = Array.isArray(ar.items) ? ar.items : [];
    var kpis = document.getElementById("ar-kpis");
    if (kpis) {
      var completeCnt = items.filter(function (x) { return x.status === "complete"; }).length;
      var encCnt = items.filter(function (x) { return x.status === "encrypted"; }).length;
      var entrySum = items.reduce(function (acc, x) { return acc + (Number(x.entries) || 0); }, 0);
      var cards = [
        [t("ar_kpi_total"), String(items.length)],
        [t("ar_kpi_ok"), String(completeCnt)],
        [t("ar_kpi_enc"), String(encCnt)],
        [t("ar_kpi_entries"), String(entrySum)]
      ];
      kpis.innerHTML = cards.map(function (c) {
        return '<div class="kpi-cell"><div class="kpi-label">' + escHtml(c[0]) +
          '</div><div class="kpi-value" style="font-size:15px">' + escHtml(c[1]) + '</div></div>';
      }).join("");
    }
    var catFlt = (document.getElementById("ar-cat-filter") || {}).value || "all";
    var q = ((document.getElementById("ar-search") || {}).value || "").toLowerCase().trim();
    var filt = items.filter(function (it) {
      return (catFlt === "all" || it.category === catFlt) &&
        (!q || (it.category + " " + it.sample + " " + it.detail + " " + it.status).toLowerCase().indexOf(q) !== -1);
    });
    var tbody = document.getElementById("ar-tbody");
    if (tbody) {
      tbody.innerHTML = filt.length ? filt.map(function (it) {
        var origIdx = items.indexOf(it);
        var bCls = it.status === "complete" ? "badge-ok" : (it.status === "encrypted" ? "badge-err" : "badge-warn");
        return '<tr><td><span class="badge badge-info">' + escHtml(it.category) +
          '</span></td><td class="mono" style="overflow-wrap:anywhere">' + escHtml(it.sample) +
          '</td><td><span class="badge ' + bCls + '">' + escHtml(it.status) +
          '</span></td><td class="mono">' + escHtml(String(it.entries || 0)) +
          '</td><td style="overflow-wrap:anywhere">' + escHtml(it.detail) +
          '</td><td><button type="button" class="btn" data-ar-idx="' + origIdx + '">' + escHtml(t("w78_inspect_btn")) + '</button></td></tr>';
      }).join("") : '<tr><td colspan="6" style="color:var(--ink-3)">' + escHtml(t("empty_rows")) + '</td></tr>';
    }
    var pre = document.getElementById("ar-detail-pre");
    if (pre) {
      var sel = items[state.arSelectedIdx] || items[0];
      pre.textContent = sel ? JSON.stringify(sel.payload || sel, null, 2) : "{}";
    }
  }

  function renderIotView() {
    var iot = (SNAP && SNAP.iot) ? SNAP.iot : {};
    var prof = iot.profile || {};
    var rec = iot.reconstruct || {};
    var diff = iot.fw_diff || null;
    var media = Array.isArray(iot.media_previews) ? iot.media_previews : [];
    var kpiEl = document.getElementById("iot-kpis");
    if (kpiEl) {
      var chip = rec.detected_chip || prof.detected_chip || (iot.esp_report && iot.esp_report.chip && iot.esp_report.chip.chip_name) || "N/A";
      var arch = rec.detected_arch || prof.detected_format || "auto";
      var fns = rec.decompiled_functions_count || 0;
      var svd = rec.total_svd_annotations || 0;
      kpiEl.innerHTML =
        '<div class="kpi-card"><div class="kpi-label">Chip / MCU</div><div class="kpi-val">' + escHtml(String(chip)) + '</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">Arch / Format</div><div class="kpi-val">' + escHtml(String(arch)) + '</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">MCU Functions / SVD</div><div class="kpi-val">' + escHtml(String(fns) + " / " + String(svd)) + '</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">Asset Previews</div><div class="kpi-val">' + escHtml(String(media.length)) + '</div></div>';
    }
    var stackEl = document.getElementById("iot-stack-box");
    if (stackEl) {
      var fws = Array.isArray(prof.frameworks_and_projects) ? prof.frameworks_and_projects.map(function (x) { return x.name; }) : [];
      var libs = Array.isArray(prof.libraries) ? prof.libraries.map(function (x) { return x.name; }) : [];
      var buses = Array.isArray(prof.hardware_buses_and_drivers) ? prof.hardware_buses_and_drivers : [];
      var urls = Array.isArray(prof.endpoints_and_urls) ? prof.endpoints_and_urls.slice(0, 12) : [];
      stackEl.innerHTML =
        '<div><strong>Frameworks:</strong> ' + escHtml(fws.join(", ") || "-") + '</div>' +
        '<div><strong>Libraries:</strong> ' + escHtml(libs.join(", ") || "-") + '</div>' +
        '<div><strong>HW Buses:</strong> ' + escHtml(buses.join(", ") || "-") + '</div>' +
        '<div><strong>Endpoints:</strong> <span class="mono">' + escHtml(urls.join(" | ") || "-") + '</span></div>' +
        (diff ? '<div><strong>Firmware Diff:</strong> ' + escHtml(String(diff.changed_4k_pages || 0) + "/" + String(diff.total_4k_pages || 0) + " pages changed (sim=" + String(diff.string_jaccard_similarity || 0) + ")") + '</div>' : '');
    }
    var fnEl = document.getElementById("iot-funcs-box");
    if (fnEl) {
      var flist = Array.isArray(rec.functions) ? rec.functions : [];
      if (flist.length > 0) {
        fnEl.innerHTML = flist.map(function (f) {
          return '<div style="padding:4px 0;border-bottom:1px solid var(--border-soft)"><span class="mono">' +
            escHtml(f.address_hex || "") + '</span> <strong>' + escHtml(f.name || "") +
            '</strong> <span class="badge badge-info">' + escHtml(f.analysis_status || "") +
            '</span> (insns=' + escHtml(String(f.instruction_count || 0)) + ', svd=' + escHtml(String(f.svd_hits || 0)) + ')</div>';
        }).join("");
      } else {
        fnEl.innerHTML = '<div style="color:var(--ink-3)">Chạy <code>cuts mcu-reconstruct &lt;fw.bin&gt; --out &lt;dir&gt;</code> để sinh dữ liệu IoT/MCU vào workspace.</div>';
      }
    }
    var robEl = document.getElementById("iot-robotics-box");
    if (robEl) {
      var rob = iot.robotics || null;
      var nn = iot.embedded_nn || (rob && rob.embedded_nn_summary) || null;
      var xz = prof.xiaozhi_matrix || null;
      var wui = iot.web_ui || (rec && rec.web_ui) || null;
      var parts = [];
      if (rob) {
        var busesR = Array.isArray(rob.actuator_buses) ? rob.actuator_buses.map(function (x) { return x.name; }) : [];
        var sensR = Array.isArray(rob.sensors_and_imus) ? rob.sensors_and_imus.map(function (x) { return x.name; }) : [];
        parts.push('<div><strong>Archetype:</strong> ' + escHtml(rob.robot_archetype || "-") + '</div>');
        parts.push('<div><strong>Actuators:</strong> ' + escHtml(busesR.join(", ") || "-") + '</div>');
        parts.push('<div><strong>IMU / Sensors:</strong> ' + escHtml(sensR.join(", ") || "-") + '</div>');
        if (rob.dynamixel_protocol_2 && rob.dynamixel_protocol_2.detected) {
          parts.push('<div><strong>Dynamixel 2.0:</strong> ' + escHtml((rob.dynamixel_protocol_2.servo_models || []).join(", ") || "Detected") + '</div>');
        }
      }
      if (nn) {
        var wb = Array.isArray(nn.weight_blocks) ? nn.weight_blocks.length : 0;
        var tf = Array.isArray(nn.tflite_models) ? nn.tflite_models.length : 0;
        parts.push('<div><strong>Edge-AI NN / RL:</strong> ' + escHtml(String(nn.total_parameters_recovered || 0) + ' params (' + String(wb) + ' f32 blocks, ' + String(tf) + ' TFL3 models)') + '</div>');
      }
      if (xz) {
        parts.push('<div><strong>Xiaozhi Engine:</strong> ' + escHtml(xz.audio_engine || "-") + (xz.matched_board_dir ? ' · Board: ' + escHtml(xz.matched_board_dir) : '') + '</div>');
      }
      if (wui && Array.isArray(wui.pages_extracted)) {
        parts.push('<div><strong>Embedded Web UI:</strong> ' + escHtml(String(wui.pages_extracted.length) + ' HTML pages, ' + String((wui.http_routes || []).length) + ' routes') + '</div>');
      }
      var sc = iot.scorecard_99 || null;
      if (sc && (sc.symbol_recovery_count > 0 || sc.vtables_recovered > 0 || sc.structs_recovered > 0 || sc.cpp17_compile_pass !== null || sc.behavioral_equivalence_pct !== null)) {
        parts.push('<div style="margin-top:6px;padding-top:6px;border-top:1px solid var(--border-soft)"><strong>99% Endgame Scorecard:</strong> ' +
          escHtml('Symbols=' + String(sc.symbol_recovery_count || 0) +
            ' · Vtables=' + String(sc.vtables_recovered || 0) +
            ' · Structs=' + String(sc.structs_recovered || 0) +
            ' · SDK-Fields=' + String(sc.interproc_sdk_fields_lifted || 0) +
            ' · Gotos-Elim=' + String(sc.gotos_eliminated || 0) +
            (sc.cpp17_compile_pass !== null ? (' · C++17=' + (sc.cpp17_compile_pass ? 'PASS' : 'FAIL')) : '') +
            (sc.behavioral_equivalence_pct !== null ? (' · Equiv=' + String(sc.behavioral_equivalence_pct) + '%') : '')) +
          '</div>');
      }
      var pkts = iot.robotics_packets || null;
      if (pkts && Array.isArray(pkts.packets) && pkts.packets.length > 0) {
        parts.push('<div><strong>CRC Packets:</strong> ' + escHtml(String(pkts.packets_decoded || pkts.packets.length) + ' frames (valid CRC=' + String(pkts.valid_crc_count || 0) + ')') + '</div>');
      }
      robEl.innerHTML = parts.length > 0 ? parts.join("") : '<div style="color:var(--ink-3)">Chạy <code>cuts robotics-inspect</code> hoặc <code>cuts mcu-nn-extract</code> để hiện hồ sơ Robotics &amp; Edge-AI.</div>';
    }
    var medEl = document.getElementById("iot-media-grid");
    if (medEl) {
      medEl.innerHTML = media.length > 0 ? media.map(function (m) {
        return '<div style="border:1px solid var(--border-soft);border-radius:6px;padding:6px;width:116px;text-align:center">' +
          '<img src="' + escHtml(m.data_uri) + '" alt="' + escHtml(m.path) + '" style="max-width:96px;max-height:96px;image-rendering:pixelated;display:block;margin:0 auto 4px" />' +
          '<div class="mono" style="font-size:10px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + escHtml(m.path) + '</div></div>';
      }).join("") : '<div style="color:var(--ink-3);font-size:12px">Chưa có ảnh PNG/GIF trong workspace.</div>';
    }
    var rawEl = document.getElementById("iot-raw-pre");
    if (rawEl) {
      rawEl.textContent = JSON.stringify({
        live: iot.live,
        profile: prof,
        reconstruct_summary: rec.detected_chip ? {
          chip: rec.detected_chip,
          arch: rec.detected_arch,
          base: rec.base_address_hex,
          entry: rec.entry_address_hex,
          discovered: rec.total_discovered_functions,
          decompiled: rec.decompiled_functions_count,
          svd_hits: rec.total_svd_annotations,
        } : null,
        srmodels: iot.srmodels,
        fw_diff: diff,
      }, null, 2);
    }
  }

  function renderDfirViews() {
    renderTriageView();
    renderEntropyView();
    renderMitreView();
    renderSimilarityView();
    renderTaintView();
    renderWave4Views();
    renderW5XapkView();
    renderWave6View();
    renderWave78View();
    renderRetypeView();
    renderSwiftView();
    renderArchivesView();
    renderIotView();
  }

  function renderTriageView() {
    var tr = getDfirTriageData();
    var srcLabel = tr.synthetic ? t("df_synthetic_badge") : t("df_live_badge");
    var grid = document.getElementById("df-hash-grid");
    if (grid) {
      var h = tr.hashes || {};
      var cards = [
        ["Sample", tr.sample_name || "sample.bin"],
        ["MD5", h.md5 || "n/a"],
        ["SHA-256", h.sha256 || "n/a"],
        ["Imphash / TLSH", (h.imphash || "n/a") + " · " + String(h.tlsh || "").slice(0, 18)]
      ];
      grid.innerHTML = cards.map(function (c) {
        return '<div class="inspector-block" style="margin:0"><div class="kpi-label">' + escHtml(c[0]) +
          '</div><div style="font-family:var(--font-mono);font-size:11px;word-break:break-all;margin-top:4px">' + escHtml(c[1]) + '</div></div>';
      }).join("");
    }
    var rows = [];
    var iocs = tr.iocs || {};
    (iocs.ipv4 || []).forEach(function (v) { rows.push(["ipv4", v]); });
    (iocs.domains || []).forEach(function (v) { rows.push(["domain", v]); });
    (iocs.urls || []).forEach(function (v) { rows.push(["url", v]); });
    (iocs.mutexes || []).forEach(function (v) { rows.push(["mutex", v]); });
    (iocs.registry_persistence || []).forEach(function (v) { rows.push(["registry", v]); });
    var q = ((document.getElementById("df-ioc-search") || {}).value || "").toLowerCase().trim();
    var ft = (document.getElementById("df-ioc-type") || {}).value || "all";
    var filt = rows.filter(function (r) {
      return (ft === "all" || r[0] === ft) && (!q || r[1].toLowerCase().indexOf(q) !== -1 || r[0].indexOf(q) !== -1);
    });
    var tb = document.getElementById("df-ioc-tbody");
    if (!tb) return;
    if (!filt.length) {
      tb.innerHTML = '<tr><td colspan="4" style="color:var(--ink-3)">' + escHtml(t("empty_rows")) + '</td></tr>';
      return;
    }
    tb.innerHTML = filt.map(function (r) {
      return '<tr><td><span class="badge badge-info">' + escHtml(r[0]) + '</span></td>' +
        '<td style="font-family:var(--font-mono);font-size:12px">' + escHtml(r[1]) + '</td>' +
        '<td>' + escHtml(srcLabel) + '</td>' +
        '<td><button type="button" class="btn" data-df-nav="mitre">' + escHtml(t("df_jump_mitre")) + '</button></td></tr>';
    }).join("");
  }

  function renderEntropyView() {
    var tr = getDfirTriageData();
    var secs = Array.isArray(tr.sections) ? tr.sections : [];
    var thrEl = document.getElementById("df-ent-thr");
    var thr = thrEl ? parseFloat(thrEl.value) || 6.8 : 6.8;
    var thrVal = document.getElementById("df-ent-thr-val");
    if (thrVal) thrVal.textContent = thr.toFixed(1);
    var wrap = document.getElementById("df-ent-bars");
    if (wrap) {
      wrap.innerHTML = secs.map(function (s, idx) {
        var pct = Math.max(2, Math.min(100, (Number(s.entropy || 0) / 8.0) * 100));
        var hi = Number(s.entropy || 0) >= thr;
        var active = idx === state.selectedSectionIdx;
        var barColor = hi ? "var(--danger, #c0392b)" : "var(--accent, #1b365d)";
        return '<button type="button" class="btn" data-ent-idx="' + idx + '" style="display:block;width:100%;text-align:left;padding:10px;border-color:' +
          (active ? "var(--accent, #1b365d)" : "var(--border-soft)") + '">' +
          '<div style="display:flex;justify-content:space-between;margin-bottom:6px;font-family:var(--font-mono);font-size:12px">' +
          '<strong>' + escHtml(s.name) + '</strong><span>' + Number(s.entropy || 0).toFixed(2) + ' / 8.00</span></div>' +
          '<div style="height:8px;width:100%;background:var(--surface-2, #e5e5e5);border-radius:2px;overflow:hidden">' +
          '<div style="height:100%;width:' + pct.toFixed(1) + '%;background:' + barColor + '"></div></div></button>';
      }).join("");
    }
    var det = document.getElementById("df-ent-inspector");
    var sel = secs[state.selectedSectionIdx] || secs[0];
    if (det && sel) {
      var warn = Number(sel.entropy || 0) >= thr;
      det.innerHTML = '<h3>' + escHtml(sel.name) + '</h3>' +
        '<p style="margin:6px 0;font-family:var(--font-mono);font-size:12px">VA: 0x' + Number(sel.virtual_address || 0).toString(16) +
        ' · Size: ' + Number(sel.raw_size || 0) + ' B · Entropy: ' + Number(sel.entropy || 0).toFixed(2) + '</p>' +
        '<span class="badge ' + (warn ? "badge-err" : "badge-ok") + '">' + escHtml(warn ? "HIGH ENTROPY (>= " + thr.toFixed(1) + ")" : "NORMAL") + '</span>';
    }
  }

  function renderMitreView() {
    var list = getDfirCapaData();
    var tacticSel = document.getElementById("df-mitre-tactic");
    if (tacticSel && tacticSel.options.length <= 1) {
      var seen = {};
      list.forEach(function (m) {
        if (m.tactic && !seen[m.tactic]) {
          seen[m.tactic] = true;
          var opt = document.createElement("option");
          opt.value = m.tactic;
          opt.textContent = m.tactic;
          tacticSel.appendChild(opt);
        }
      });
    }
    var q = ((document.getElementById("df-mitre-search") || {}).value || "").toLowerCase().trim();
    var tac = tacticSel ? tacticSel.value : "all";
    var filt = list.filter(function (m) {
      return (tac === "all" || m.tactic === tac) &&
        (!q || (m.technique_id + " " + m.name + " " + (m.evidence || []).join(" ")).toLowerCase().indexOf(q) !== -1);
    });
    var grid = document.getElementById("df-mitre-grid");
    if (!grid) return;
    if (!filt.length) {
      grid.innerHTML = '<div style="color:var(--ink-3)">' + escHtml(t("empty_rows")) + '</div>';
      return;
    }
    grid.innerHTML = filt.map(function (m) {
      var open = state.selectedMitreId === m.technique_id;
      var evHtml = (m.evidence || []).map(function (e) {
        return '<li style="font-family:var(--font-mono);font-size:11px">' + escHtml(e) + '</li>';
      }).join("");
      return '<div class="inspector-block" style="margin:0;cursor:pointer;border-color:' + (open ? "var(--accent, #1b365d)" : "var(--border-soft)") + '" data-mitre-id="' + escHtml(m.technique_id) + '">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;gap:6px">' +
        '<strong>' + escHtml(m.technique_id) + ' · ' + escHtml(m.name) + '</strong>' +
        '<span class="badge badge-info">' + escHtml(m.confidence || "low") + '</span></div>' +
        '<div style="font-size:12px;color:var(--ink-3);margin:4px 0 8px">' + escHtml(m.tactic || "") + '</div>' +
        '<ul style="margin:0;padding-left:16px">' + evHtml + '</ul>' +
        '<div style="margin-top:10px;display:flex;gap:6px"><button type="button" class="btn" data-df-nav="triage">' + escHtml(t("tab_triage")) + '</button>' +
        '<button type="button" class="btn" data-df-nav="taint">' + escHtml(t("tab_taint")) + '</button></div></div>';
    }).join("");
  }

  function renderSimilarityView() {
    var list = getDfirSimData();
    var minEl = document.getElementById("df-sim-min");
    var minScore = minEl ? parseFloat(minEl.value) || 0 : 0;
    var valEl = document.getElementById("df-sim-min-val");
    if (valEl) valEl.textContent = minScore.toFixed(2);
    var filt = list.filter(function (m) { return Number(m.jaccard_estimate || 0) >= minScore; });
    var tb = document.getElementById("df-sim-tbody");
    if (tb) {
      if (!filt.length) {
        tb.innerHTML = '<tr><td colspan="5" style="color:var(--ink-3)">' + escHtml(t("empty_rows")) + '</td></tr>';
      } else {
        tb.innerHTML = filt.map(function (m, idx) {
          return '<tr><td style="font-family:var(--font-mono);font-size:12px">' + escHtml(m.id) + '</td>' +
            '<td><strong>' + Number(m.jaccard_estimate || 0).toFixed(3) + '</strong></td>' +
            '<td>' + escHtml(m.shared_bands || 0) + ' / 16</td>' +
            '<td style="font-family:var(--font-mono);font-size:11px">' + escHtml(String(m.sha256 || "").slice(0, 16)) + '…</td>' +
            '<td><button type="button" class="btn" data-sim-idx="' + idx + '">' + escHtml(t("df_inspect")) + '</button></td></tr>';
        }).join("");
      }
    }
    var det = document.getElementById("df-sim-inspector");
    var sel = filt[state.selectedSimIdx] || filt[0];
    if (det) {
      det.innerHTML = sel
        ? '<h3>' + escHtml(sel.id) + '</h3><p style="font-family:var(--font-mono);font-size:12px;word-break:break-all;margin:4px 0">SHA-256: ' + escHtml(sel.sha256) + ' · Size: ' + Number(sel.size || 0) + ' B · Shared Bands: ' + Number(sel.shared_bands || 0) + '/16</p>'
        : '<span style="color:var(--ink-3)">' + escHtml(t("empty_rows")) + '</span>';
    }
  }

  function renderTaintView() {
    var list = getDfirTaintData();
    var sev = (document.getElementById("df-taint-sev") || {}).value || "all";
    var filt = list.filter(function (f) { return sev === "all" || f.severity === sev; });
    var wrap = document.getElementById("df-taint-list");
    if (!wrap) return;
    if (!filt.length) {
      wrap.innerHTML = '<div style="color:var(--ink-3)">' + escHtml(t("empty_rows")) + '</div>';
      return;
    }
    wrap.innerHTML = filt.map(function (f, idx) {
      var badgeCls = f.severity === "high" ? "badge-err" : (f.severity === "medium" ? "badge-warn" : "badge-info");
      var chain = (f.path || []).map(function (p) { return '<span class="badge badge-info">' + escHtml(p) + '</span>'; }).join(" → ");
      return '<div class="inspector-block" style="margin:0" data-taint-idx="' + idx + '">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">' +
        '<strong>' + escHtml(f.source_name) + ' → ' + escHtml(f.sink_name) + ' (' + escHtml(f.sink_class) + ')</strong>' +
        '<span class="badge ' + badgeCls + '">' + escHtml(f.severity) + '</span></div>' +
        '<div style="margin:8px 0;display:flex;gap:6px;flex-wrap:wrap;align-items:center">' + chain + '</div>' +
        '<button type="button" class="btn" data-df-nav="workbench">' + escHtml(t("df_jump_wb")) + '</button></div>';
    }).join("");
  }

  function switchView(viewId) {
    state.activeView = viewId;
    document.querySelectorAll(".nav-tab").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-view") === viewId);
    });
    document.querySelectorAll(".view-section").forEach(function (sec) {
      sec.classList.toggle("active", sec.id === "view-" + viewId);
    });
  }

  function countAnnotationsTotal() {
    var rCount = Object.keys((state.annotations && state.annotations.renames) || {}).length;
    var nCount = ((state.annotations && state.annotations.notes) || []).length;
    return rCount + nCount;
  }

  function renderTelemetry() {
    var mf = state.overview.manifest || {};
    var dg = state.overview.diagnostics || {};
    var vb = state.overview.build_verification || {};
    var bins = Array.isArray(mf.binaries) ? mf.binaries.length : 1;
    var bridges = Array.isArray(mf.jni_bridges) ? mf.jni_bridges.length : 0;
    var notifs = Array.isArray(dg.notifications) ? dg.notifications.length : (dg.file_issues_count || 0);
    var bStat = vb.toolchain_status ? String(vb.toolchain_status) : t("build_ready");
    if (bStat === "ok" || bStat === "passed") bStat = t("build_verified");

    var cells = [
      [t("kpi_binaries"), bins],
      [t("kpi_files"), state.files.length],
      [t("kpi_bridges"), bridges],
      [t("kpi_alerts"), notifs],
      [t("kpi_build"), bStat],
      [t("kpi_annotations"), countAnnotationsTotal()]
    ];
    var strip = document.getElementById("telemetry-strip");
    if (!strip) return;
    strip.innerHTML = cells.map(function (pair) {
      return '<div class="kpi-cell"><div class="kpi-label">' + escHtml(pair[0]) +
        '</div><div class="kpi-value">' + escHtml(pair[1]) + '</div></div>';
    }).join("");
  }

  function fileHasAnnotations(path) {
    var notes = (state.annotations && state.annotations.notes) || [];
    for (var i = 0; i < notes.length; i++) {
      if (notes[i].file === path) return true;
    }
    var src = state.sources[path] || "";
    var renames = (state.annotations && state.annotations.renames) || {};
    var keys = Object.keys(renames);
    for (var j = 0; j < keys.length; j++) {
      if (src.indexOf(keys[j]) !== -1) return true;
    }
    return false;
  }

  function renderOverviewTable() {
    var tbody = document.getElementById("ov-tbody");
    if (!tbody) return;
    var q = (document.getElementById("ov-search").value || "").trim().toLowerCase();
    var flt = document.getElementById("ov-filter").value || "all";
    var rows = [];

    var notifs = ((state.overview.diagnostics || {}).notifications) || [];
    notifs.forEach(function (n) {
      var rawSubj = n.file || n.subject || "";
      var targetFile = "";
      for (var i = 0; i < state.files.length; i++) {
        if (rawSubj && (state.files[i].path === rawSubj || state.files[i].path.indexOf(rawSubj) !== -1)) {
          targetFile = state.files[i].path;
          break;
        }
      }
      if (!targetFile && state.files.length > 0) targetFile = state.files[0].path;
      var locLabel = (rawSubj || "workspace") + (n.line ? ":" + n.line : "");
      var sev = String(n.severity || "").toLowerCase();
      var isErr = sev === "critical" || sev === "err" || sev === "error";
      var isInfo = sev === "info" || sev === "ok";
      var statusText = isErr ? t("st_error") : (isInfo ? t("st_info") : t("st_warning"));
      rows.push({
        isAlert: true,
        annotated: false,
        kindLabel: t("kind_alert"),
        subject: (n.code ? "[" + n.code + "] " : "") + locLabel,
        badgeCls: isErr ? "badge-err" : (isInfo ? "badge-info" : "badge-warn"),
        statusText: statusText,
        detail: n.message || "",
        fileTarget: targetFile,
        lineTarget: n.line || 0
      });
    });

    state.files.forEach(function (f) {
      var hasAnn = fileHasAnnotations(f.path);
      rows.push({
        isAlert: false,
        annotated: hasAnn,
        kindLabel: t("kind_file"),
        subject: f.path,
        badgeCls: hasAnn ? "badge-info" : "badge-ok",
        statusText: hasAnn ? t("st_annotated") : t("st_healthy"),
        detail: f.lang.toUpperCase() + " · " + f.size + " B",
        fileTarget: f.path
      });
    });

    var filtered = rows.filter(function (r) {
      if (flt === "alerts" && !r.isAlert) return false;
      if (flt === "files" && r.isAlert) return false;
      if (flt === "annotated" && !r.annotated) return false;
      if (q) {
        var hay = (r.subject + " " + r.detail + " " + r.statusText).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:18px;color:var(--ink-3)">' +
        escHtml(t("empty_rows")) + '</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.slice(0, 120).map(function (r) {
      var actBtn = r.fileTarget
        ? '<button type="button" class="btn" data-jump-file="' + escHtml(r.fileTarget) + '">' + escHtml(t("act_inspect_code")) + '</button>'
        : '';
      return '<tr>' +
        '<td>' + escHtml(r.kindLabel) + '</td>' +
        '<td style="font-weight:600;color:var(--ink-1)">' + escHtml(r.subject) + '</td>' +
        '<td><span class="badge ' + r.badgeCls + '">' + escHtml(r.statusText) + '</span></td>' +
        '<td>' + escHtml(r.detail) + '</td>' +
        '<td>' + actBtn + '</td>' +
        '</tr>';
    }).join("");
  }

  async function ensureFileContent(relPath) {
    if (!relPath) return "";
    if (Object.prototype.hasOwnProperty.call(state.sources, relPath)) {
      return state.sources[relPath];
    }
    if (state.liveHttp) {
      try {
        var res = await fetch("/api/source?path=" + encodeURIComponent(relPath));
        if (res.ok) {
          var data = await res.json();
          state.sources[relPath] = data.content || "";
          return state.sources[relPath];
        }
      } catch (_) {}
    }
    return "// Source preview unavailable offline for " + relPath;
  }

  function updateNavButtons() {
    var bBack = document.getElementById("btn-nav-back");
    var bFwd = document.getElementById("btn-nav-fwd");
    if (bBack) bBack.disabled = state.navIndex <= 0;
    if (bFwd) bFwd.disabled = state.navIndex < 0 || state.navIndex >= state.navStack.length - 1;
  }

  async function navigateToFile(relPath, lineNum, pushHistory, switchTab) {
    if (!relPath) return;
    await ensureFileContent(relPath);
    state.currentFile = relPath;
    state.currentLine = lineNum || 0;
    if (pushHistory) {
      var cur = state.navStack[state.navIndex];
      if (!cur || cur.file !== relPath || cur.line !== state.currentLine) {
        state.navStack = state.navStack.slice(0, state.navIndex + 1);
        state.navStack.push({ file: relPath, line: state.currentLine });
        state.navIndex = state.navStack.length - 1;
      }
    }
    if (switchTab) switchView("workbench");
    updateNavButtons();
    renderExplorerTree();
    renderCodePane();
    renderInspector();
  }

  function renderExplorerTree() {
    var box = document.getElementById("wb-tree-list");
    if (!box) return;
    var q = (document.getElementById("wb-tree-search").value || "").trim().toLowerCase();
    var renames = (state.annotations && state.annotations.renames) || {};

    var bFiles = document.getElementById("btn-mode-files");
    var bSyms = document.getElementById("btn-mode-symbols");
    if (bFiles) bFiles.classList.toggle("btn-active", state.explorerMode === "files");
    if (bSyms) bSyms.classList.toggle("btn-active", state.explorerMode === "symbols");

    if (state.explorerMode === "symbols") {
      var syms = state.symbols.filter(function (s) {
        var disp = renames[s.name] || s.name;
        if (!q) return true;
        return (disp + " " + s.name + " " + s.file).toLowerCase().indexOf(q) !== -1;
      });
      if (!syms.length) {
        box.innerHTML = '<div style="padding:14px;color:var(--ink-3);font-size:12px">' + escHtml(t("empty_rows")) + '</div>';
        return;
      }
      box.innerHTML = syms.slice(0, 240).map(function (s) {
        var disp = renames[s.name] || s.name;
        var active = state.selectedSymbol === s.name && state.currentFile === s.file ? " active" : "";
        return '<button type="button" class="tree-item' + active + '" data-sym-jump="' + escHtml(s.name) +
          '" data-sym-file="' + escHtml(s.file) + '" data-sym-line="' + s.line + '">' +
          '<span class="tree-path">' + escHtml(disp) + '</span>' +
          '<span class="badge">' + escHtml(s.kind) + '</span></button>';
      }).join("");
      return;
    }

    var flist = state.files.filter(function (f) {
      return !q || f.path.toLowerCase().indexOf(q) !== -1;
    });
    if (!flist.length) {
      box.innerHTML = '<div style="padding:14px;color:var(--ink-3);font-size:12px">' + escHtml(t("empty_rows")) + '</div>';
      return;
    }
    box.innerHTML = flist.slice(0, 300).map(function (f) {
      var active = f.path === state.currentFile ? " active" : "";
      return '<button type="button" class="tree-item' + active + '" data-file-select="' + escHtml(f.path) + '">' +
        '<span class="tree-path" title="' + escHtml(f.path) + '">' + escHtml(f.path) + '</span>' +
        '<span class="badge">' + escHtml(f.lang) + '</span></button>';
    }).join("");
  }

  function buildKnownSymbolSet() {
    var set = Object.create(null);
    state.symbols.forEach(function (s) { set[s.name] = true; });
    var renames = (state.annotations && state.annotations.renames) || {};
    Object.keys(renames).forEach(function (k) { set[k] = true; });
    return set;
  }

  function tokenizeLineHtml(rawLine, knownSet, renames) {
    var out = "";
    var re = /[A-Za-z_][A-Za-z0-9_]*/g;
    var last = 0;
    var m;
    while ((m = re.exec(rawLine)) !== null) {
      if (m.index > last) {
        out += escHtml(rawLine.slice(last, m.index));
      }
      var tok = m[0];
      if (knownSet[tok]) {
        var mapped = renames[tok];
        var cls = mapped ? "sym-tok renamed" : "sym-tok";
        var label = mapped ? mapped : tok;
        out += '<button type="button" class="' + cls + '" data-tok="' + escHtml(tok) + '">' + escHtml(label) + '</button>';
      } else {
        out += escHtml(tok);
      }
      last = m.index + tok.length;
    }
    if (last < rawLine.length) {
      out += escHtml(rawLine.slice(last));
    }
    return out || " ";
  }

  function renderCodePane() {
    var hdr = document.getElementById("wb-active-file");
    var meta = document.getElementById("wb-file-meta");
    var view = document.getElementById("wb-code-view");
    if (!view) return;

    if (!state.currentFile && state.files.length > 0) {
      state.currentFile = state.files[0].path;
    }
    var rel = state.currentFile || "workspace";
    if (hdr) hdr.textContent = rel;
    var raw = state.sources[rel] || "";
    if (meta) meta.textContent = raw.length + " B";

    var findQ = (document.getElementById("wb-code-find").value || "").trim().toLowerCase();
    var knownSet = buildKnownSymbolSet();
    var renames = (state.annotations && state.annotations.renames) || {};
    var lines = raw.split(/\r?\n/);

    view.innerHTML = lines.map(function (ln, idx) {
      var lno = idx + 1;
      var hit = (state.currentLine === lno) || (findQ && ln.toLowerCase().indexOf(findQ) !== -1);
      var cls = hit ? "code-line highlight" : "code-line";
      return '<div class="' + cls + '" id="cline-' + lno + '">' +
        '<span class="line-num" data-line-pick="' + lno + '">' + lno + '</span>' +
        '<span class="line-body">' + tokenizeLineHtml(ln, knownSet, renames) + '</span>' +
        '</div>';
    }).join("");
  }

  function findSymbolOccurrences(sym) {
    var hits = [];
    if (!sym) return hits;
    var wordRe = new RegExp("\\b" + sym.replace(/[^A-Za-z0-9_]/g, "") + "\\b");
    Object.keys(state.sources).forEach(function (path) {
      var lines = (state.sources[path] || "").split(/\r?\n/);
      for (var i = 0; i < lines.length; i++) {
        if (wordRe.test(lines[i])) {
          hits.push({ file: path, line: i + 1, preview: lines[i].trim().slice(0, 72) });
          if (hits.length >= 24) return;
        }
      }
    });
    return hits;
  }

  function renderInspector() {
    var sumEl = document.getElementById("wb-sym-summary");
    var xrefEl = document.getElementById("wb-xref-list");
    var renEl = document.getElementById("wb-rename-list");
    var noteEl = document.getElementById("wb-note-list");
    if (!sumEl || !xrefEl || !renEl || !noteEl) return;

    var renames = (state.annotations && state.annotations.renames) || {};
    if (!state.selectedSymbol) {
      sumEl.textContent = t("wb_no_sym");
      xrefEl.innerHTML = "";
    } else {
      var disp = renames[state.selectedSymbol]
        ? state.selectedSymbol + " -> " + renames[state.selectedSymbol]
        : state.selectedSymbol;
      sumEl.innerHTML = '<strong style="color:var(--ink-1)">' + escHtml(disp) + '</strong>';
      var occ = findSymbolOccurrences(state.selectedSymbol);
      xrefEl.innerHTML = occ.map(function (h) {
        return '<button type="button" class="xref-row" data-xref-file="' + escHtml(h.file) + '" data-xref-line="' + h.line + '">' +
          '<span class="tree-path">' + escHtml(h.file + ":" + h.line) + '</span>' +
          '<span class="badge">xref</span></button>';
      }).join("");
    }

    var rKeys = Object.keys(renames);
    if (!rKeys.length) {
      renEl.innerHTML = '<div style="font-size:12px;color:var(--ink-3)">' + escHtml(t("wb_no_renames")) + '</div>';
    } else {
      renEl.innerHTML = rKeys.map(function (oldName) {
        return '<div style="display:flex;justify-content:space-between;align-items:center;gap:6px;padding:6px 0;border-bottom:1px solid var(--border-soft);font-size:12px">' +
          '<span style="min-width:0;overflow-wrap:anywhere"><b>' + escHtml(oldName) + '</b> -> ' + escHtml(renames[oldName]) + '</span>' +
          '<button type="button" class="btn" data-revert-sym="' + escHtml(oldName) + '">' + escHtml(t("btn_revert")) + '</button>' +
          '</div>';
      }).join("");
    }

    var notes = (state.annotations && state.annotations.notes) || [];
    if (!notes.length) {
      noteEl.innerHTML = '<div style="font-size:12px;color:var(--ink-3)">' + escHtml(t("wb_no_notes")) + '</div>';
    } else {
      noteEl.innerHTML = notes.map(function (n) {
        var loc = n.file + (n.line ? ":" + n.line : "");
        return '<div style="padding:8px 0;border-bottom:1px solid var(--border-soft);font-size:12px">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;gap:6px">' +
          '<button type="button" class="btn" data-xref-file="' + escHtml(n.file) + '" data-xref-line="' + (n.line || 1) + '">' + escHtml(loc) + '</button>' +
          '<button type="button" class="btn" data-del-note="' + escHtml(n.id) + '">' + escHtml(t("btn_delete")) + '</button>' +
          '</div>' +
          '<div style="margin-top:6px;color:var(--ink-1);overflow-wrap:anywhere">' + escHtml(n.text) + '</div>' +
          '</div>';
      }).join("");
    }
  }

  async function persistAnnotations() {
    safeStore.set("cuts_studio_annotations", JSON.stringify(state.annotations));
    if (state.liveHttp) {
      try {
        await fetch("/api/annotations", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(state.annotations)
        });
      } catch (_) {}
    }
    renderTelemetry();
    renderOverviewTable();
    renderExplorerTree();
    renderCodePane();
    renderInspector();
    showToast(t("toast_saved"));
  }

  function extractMermaidBody(md) {
    if (!md) return "";
    var m = md.match(/```mermaid\s*([\s\S]*?)```/);
    return m ? m[1].trim() : md.trim();
  }

  function parseMermaidGraph(code) {
    var nodesMap = new Map();
    var edges = [];
    if (!code) return { nodes: [], edges: [] };
    var parseNodeTok = function (tok) {
      var clean = tok.trim();
      var m = clean.match(/^([A-Za-z0-9_.*:-]+)(?:\[(.*?)\]|\((.*?)\)|\{(.*?)\})?$/);
      if (!m) {
        var id0 = clean.replace(/[^A-Za-z0-9_]/g, "_") || "N";
        return { id: id0, label: clean.replace(/^"|"$/g, "") };
      }
      var id = m[1].replace(/[^A-Za-z0-9_]/g, "_") || "N";
      var lbl = (m[2] || m[3] || m[4] || m[1]).replace(/^"|"$/g, "");
      return { id: id, label: lbl };
    };

    code.split(/\r?\n/).forEach(function (rawLine) {
      var line = rawLine.trim();
      if (!line || line.indexOf("flowchart") === 0 || line.indexOf("graph") === 0 ||
          line.indexOf("stateDiagram") === 0 || line.indexOf("sequenceDiagram") === 0 ||
          line.indexOf("subgraph") === 0 || line === "end" || line.indexOf("%%") === 0) {
        return;
      }
      var arrow = line.match(/^(.+?)\s*(?:--+>|--\|([^|]+)\|>|-\.->|==+>|-+>>)\s*(.+?)$/);
      if (arrow) {
        var left = parseNodeTok(arrow[1]);
        var rhsRaw = arrow[3];
        var edgeLbl = arrow[2] || "";
        var colonIdx = rhsRaw.indexOf(" : ");
        if (colonIdx !== -1) {
          edgeLbl = rhsRaw.slice(colonIdx + 3).trim();
          rhsRaw = rhsRaw.slice(0, colonIdx).trim();
        }
        var right = parseNodeTok(rhsRaw);
        if (!nodesMap.has(left.id)) nodesMap.set(left.id, left.label);
        if (!nodesMap.has(right.id)) nodesMap.set(right.id, right.label);
        edges.push({ from: left.id, to: right.id, label: edgeLbl });
      } else {
        var decl = line.match(/^([A-Za-z0-9_]+)\[(.*?)\]$/);
        if (decl && !nodesMap.has(decl[1])) {
          nodesMap.set(decl[1], decl[2].replace(/^"|"$/g, ""));
        }
      }
    });

    var nodes = [];
    nodesMap.forEach(function (lbl, id) {
      nodes.push({ id: id, label: lbl });
    });
    return { nodes: nodes.slice(0, 48), edges: edges.slice(0, 80) };
  }

  function renderDiagram() {
    var wrap = document.getElementById("dg-canvas-wrap");
    var rawBtn = document.getElementById("btn-dg-raw");
    var zoomBtn = document.getElementById("btn-dg-zoom-reset");
    if (!wrap) return;
    if (rawBtn) rawBtn.textContent = state.diagramRaw ? t("dg_toggle_svg") : t("dg_toggle_raw");
    if (zoomBtn) zoomBtn.textContent = state.diagramZoom + "%";

    document.querySelectorAll("#dg-subtabs button[data-dg]").forEach(function (b) {
      b.classList.toggle("btn-active", b.getAttribute("data-dg") === state.currentDiagram);
    });

    var md = state.diagrams[state.currentDiagram] || "";
    var code = extractMermaidBody(md);
    if (!code) {
      wrap.innerHTML = '<div style="padding:20px;color:var(--ink-3)">' + escHtml(t("dg_no_diagram")) + '</div>';
      renderDiagramInspector({ nodes: [], edges: [] });
      return;
    }
    if (state.diagramRaw) {
      wrap.innerHTML = '<pre class="raw-pre">' + escHtml(code) + '</pre>';
      renderDiagramInspector(parseMermaidGraph(code));
      return;
    }

    var g = parseMermaidGraph(code);
    if (!g.nodes.length) {
      wrap.innerHTML = '<pre class="raw-pre">' + escHtml(code) + '</pre>';
      renderDiagramInspector(g);
      return;
    }

    if (!state.selectedNodeId || !g.nodes.some(function (n) { return n.id === state.selectedNodeId; })) {
      state.selectedNodeId = g.nodes[0].id;
    }

    var cols = Math.max(2, Math.ceil(Math.sqrt(g.nodes.length)));
    var pos = Object.create(null);
    g.nodes.forEach(function (n, idx) {
      var c = idx % cols;
      var r = Math.floor(idx / cols);
      pos[n.id] = { x: 24 + c * 224, y: 24 + r * 84 };
    });
    var baseW = Math.max(520, cols * 224 + 36);
    var baseH = Math.max(300, Math.ceil(g.nodes.length / cols) * 84 + 44);
    var scaledW = Math.round((baseW * state.diagramZoom) / 100);
    var scaledH = Math.round((baseH * state.diagramZoom) / 100);

    var svg = '<svg width="' + scaledW + '" height="' + scaledH + '" viewBox="0 0 ' + baseW + ' ' + baseH + '" xmlns="http://www.w3.org/2000/svg">' +
      '<defs><marker id="cuts-arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">' +
      '<path d="M 0 1 L 10 5 L 0 9 z" fill="var(--svg-edge)"/></marker></defs>';

    g.edges.forEach(function (e) {
      var pa = pos[e.from];
      var pb = pos[e.to];
      if (pa && pb) {
        svg += '<line x1="' + (pa.x + 96) + '" y1="' + (pa.y + 24) + '" x2="' + (pb.x + 96) + '" y2="' + (pb.y + 24) +
          '" stroke="var(--svg-edge)" stroke-width="1.5" marker-end="url(#cuts-arr)"/>';
      }
    });

    g.nodes.forEach(function (n) {
      var p = pos[n.id];
      var isSel = n.id === state.selectedNodeId;
      var fill = isSel ? "var(--svg-node-sel)" : "var(--svg-node-bg)";
      var sw = isSel ? "2.2" : "1.3";
      var shortLbl = n.label.length > 24 ? n.label.slice(0, 22) + ".." : n.label;
      svg += '<g data-dg-node="' + escHtml(n.id) + '" style="cursor:pointer">' +
        '<rect x="' + p.x + '" y="' + p.y + '" rx="4" width="192" height="48" fill="' + fill + '" stroke="var(--svg-node-bd)" stroke-width="' + sw + '"/>' +
        '<text x="' + (p.x + 96) + '" y="' + (p.y + 29) + '" text-anchor="middle" fill="var(--ink-1)" font-size="12" font-weight="600" font-family="Consolas, ui-monospace, monospace">' +
        escHtml(shortLbl) + '</text></g>';
    });
    svg += '</svg>';
    wrap.innerHTML = svg;
    renderDiagramInspector(g);
  }

  function renderDiagramInspector(g) {
    var titleEl = document.getElementById("dg-node-title");
    var descEl = document.getElementById("dg-node-desc");
    var listEl = document.getElementById("dg-node-matches");
    if (!titleEl || !descEl || !listEl) return;

    var sel = null;
    for (var i = 0; i < g.nodes.length; i++) {
      if (g.nodes[i].id === state.selectedNodeId) {
        sel = g.nodes[i];
        break;
      }
    }
    if (!sel) {
      titleEl.textContent = t("dg_pick_node");
      descEl.textContent = t("dg_pick_desc");
      listEl.innerHTML = "";
      return;
    }

    var edgeCnt = g.edges.filter(function (e) { return e.from === sel.id || e.to === sel.id; }).length;
    titleEl.textContent = sel.label;
    descEl.textContent = t("dg_node_edges").replace("{n}", String(edgeCnt));

    var token = sel.label.split(/[^A-Za-z0-9_]/).filter(function (w) { return w.length >= 3; })[0] || "";
    var lower = token.toLowerCase();
    var matchedFiles = state.files.filter(function (f) {
      return lower && f.path.toLowerCase().indexOf(lower) !== -1;
    });
    if (!matchedFiles.length && state.files.length) {
      matchedFiles = state.files.slice(0, 4);
    }
    listEl.innerHTML = matchedFiles.slice(0, 6).map(function (f) {
      return '<button type="button" class="xref-row" data-jump-file="' + escHtml(f.path) + '">' +
        '<span class="tree-path">' + escHtml(f.path) + '</span>' +
        '<span class="badge">' + escHtml(t("act_inspect_code")) + '</span></button>';
    }).join("");
  }

  function collectSecurityFindings() {
    var items = [];
    var mockAlgos = Array.isArray(state.crypto.mock_crypto) ? state.crypto.mock_crypto : [];
    var twinAlgos = Array.isArray(state.twinSpec.active_crypto_algorithms) ? state.twinSpec.active_crypto_algorithms : [];
    var allAlgos = mockAlgos.concat(twinAlgos);
    var seen = Object.create(null);

    allAlgos.forEach(function (alg) {
      if (!alg || seen[alg]) return;
      seen[alg] = true;
      var up = String(alg).toUpperCase();
      var isPqc = up.indexOf("ML-KEM") !== -1 || up.indexOf("ML-DSA") !== -1 || up.indexOf("SLH-DSA") !== -1 || up.indexOf("HQC") !== -1 || up.indexOf("KYBER") !== -1 || up.indexOf("DILITHIUM") !== -1;
      items.push({
        cat: isPqc ? "pqc" : "classical",
        catLabel: isPqc ? t("cat_pqc") : t("cat_classical"),
        algo: String(alg),
        badgeCls: isPqc ? "badge-ok" : "badge-warn",
        posture: isPqc ? t("cnsa_ready") : t("cnsa_legacy"),
        evidence: "mock_server/routes.json",
        fileTarget: state.files.some(function (f) { return f.path === "mock_server/routes.json"; }) ? "mock_server/routes.json" : (state.files[0] ? state.files[0].path : "")
      });
    });

    var pqcAudit = state.crypto.pqc_audit || {};
    var pqcHits = []
      .concat(Array.isArray(pqcAudit.algorithms) ? pqcAudit.algorithms : [])
      .concat(Array.isArray(pqcAudit.detections) ? pqcAudit.detections : []);
    pqcHits.forEach(function (d) {
      var nm = d.algorithm || d.name || "PQC-Primitive";
      var ev = d.evidence || "verification/pqc-audit.json";
      var evFile = ev.split(":")[0].split(" ")[0];
      var matchedTarget = state.files.some(function (f) { return f.path === evFile; })
        ? evFile
        : (state.files[0] ? state.files[0].path : "");
      if (seen[nm]) {
        items.forEach(function (it) {
          if (it.algo === nm && d.evidence) {
            it.evidence = d.evidence;
            it.fileTarget = matchedTarget;
          }
        });
        return;
      }
      seen[nm] = true;
      items.push({
        cat: "pqc",
        catLabel: t("cat_pqc"),
        algo: nm,
        badgeCls: "badge-ok",
        posture: t("cnsa_ready"),
        evidence: ev,
        fileTarget: matchedTarget
      });
    });

    var sigPipe = state.crypto.signing_pipeline || {};
    var sigAlgos = Array.isArray(sigPipe.algorithms) ? sigPipe.algorithms : [];
    sigAlgos.forEach(function (alg) {
      if (!alg || seen[alg]) return;
      seen[alg] = true;
      var up2 = String(alg).toUpperCase();
      var pqc2 = up2.indexOf("ML-") !== -1 || up2.indexOf("SLH-") !== -1 || up2.indexOf("KYBER") !== -1 || up2.indexOf("DILITHIUM") !== -1;
      items.push({
        cat: pqc2 ? "pqc" : "classical",
        catLabel: pqc2 ? t("cat_pqc") : t("cat_classical"),
        algo: String(alg),
        badgeCls: pqc2 ? "badge-ok" : "badge-warn",
        posture: pqc2 ? t("cnsa_ready") : t("cnsa_legacy"),
        evidence: "api/signing-pipeline.json",
        fileTarget: state.files.some(function (f) { return f.path === "api/signing-pipeline.json"; }) ? "api/signing-pipeline.json" : (state.files[0] ? state.files[0].path : "")
      });
    });
    var sigProts = Array.isArray(sigPipe.protections) ? sigPipe.protections : [];
    sigProts.forEach(function (prot) {
      if (!prot || seen[prot]) return;
      seen[prot] = true;
      items.push({
        cat: "protection",
        catLabel: t("cat_protection"),
        algo: String(prot),
        badgeCls: "badge-info",
        posture: t("cnsa_info"),
        evidence: "api/signing-pipeline.json",
        fileTarget: state.files.some(function (f) { return f.path === "dotnet/src/Security/TokenValidator.cs"; }) ? "dotnet/src/Security/TokenValidator.cs" : (state.files[0] ? state.files[0].path : "")
      });
    });

    var vmp = state.overview.dex_vmp_bindings;
    if (Array.isArray(vmp) && vmp.length) {
      items.push({
        cat: "protection",
        catLabel: t("cat_protection"),
        algo: "JNI RegisterNatives / DEX-VMP (" + vmp.length + ")",
        badgeCls: "badge-info",
        posture: t("cnsa_info"),
        evidence: "native/dex-vmp-bindings.json",
        fileTarget: state.files[0] ? state.files[0].path : ""
      });
    }

    var apple = state.overview.apple_bundle;
    if (apple && typeof apple === "object") {
      items.push({
        cat: "protection",
        catLabel: t("cat_protection"),
        algo: apple.fairplay_encrypted ? "Apple FairPlay DRM (cryptid=1)" : "Apple Mach-O Bundle (Unencrypted)",
        badgeCls: apple.fairplay_encrypted ? "badge-warn" : "badge-ok",
        posture: t("cnsa_info"),
        evidence: "apple/app-bundle.json",
        fileTarget: state.files[0] ? state.files[0].path : ""
      });
    }

    if (!items.length) {
      items.push({
        cat: "pqc",
        catLabel: t("cat_pqc"),
        algo: "FIPS 203 ML-KEM-768 / FIPS 204 ML-DSA-65 Baseline",
        badgeCls: "badge-ok",
        posture: t("cnsa_ready"),
        evidence: "CNSA 2.0 Studio Verification Gate",
        fileTarget: state.files[0] ? state.files[0].path : ""
      });
    }
    return items;
  }

  function renderSecurityTable() {
    var tbody = document.getElementById("sec-tbody");
    if (!tbody) return;
    var flt = document.getElementById("sec-filter").value || "all";
    var list = collectSecurityFindings().filter(function (it) {
      return flt === "all" || it.cat === flt;
    });
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:18px;color:var(--ink-3)">' + escHtml(t("empty_rows")) + '</td></tr>';
      return;
    }
    tbody.innerHTML = list.map(function (it) {
      var btn = it.fileTarget
        ? '<button type="button" class="btn" data-jump-file="' + escHtml(it.fileTarget) + '">' + escHtml(t("act_inspect_code")) + '</button>'
        : '';
      return '<tr>' +
        '<td>' + escHtml(it.catLabel) + '</td>' +
        '<td style="font-weight:600;color:var(--ink-1)">' + escHtml(it.algo) + '</td>' +
        '<td><span class="badge ' + it.badgeCls + '">' + escHtml(it.posture) + '</span></td>' +
        '<td>' + escHtml(it.evidence) + '</td>' +
        '<td>' + btn + '</td>' +
        '</tr>';
    }).join("");
  }

  function getTwinCatalogRoutes() {
    var routes = (state.twinSpec && Array.isArray(state.twinSpec.routes)) ? state.twinSpec.routes.slice() : [];
    var builtins = [
      {
        method: "GET",
        path: "/__cuts_routes",
        status: 200,
        owner: "CUTS Behavioral Twin",
        signature_algorithm: "Builtin",
        response_body: { routes: routes }
      },
      {
        method: "GET",
        path: "/__cuts_crypto_status",
        status: 200,
        owner: "CUTS PQC Engine",
        signature_algorithm: (state.twinSpec && state.twinSpec.active_crypto_algorithms && state.twinSpec.active_crypto_algorithms[0]) || "ML-DSA-65",
        response_body: {
          status: "ok",
          active_crypto_algorithms: (state.twinSpec && state.twinSpec.active_crypto_algorithms) || ["ML-DSA-65"]
        }
      }
    ];
    return builtins.concat(routes);
  }

  function renderTwinRoutes() {
    var tbody = document.getElementById("tw-routes-tbody");
    if (!tbody) return;
    var all = getTwinCatalogRoutes();
    tbody.innerHTML = all.map(function (r, idx) {
      var sig = (r.owner || "App") + (r.signature_algorithm ? " · " + r.signature_algorithm : "");
      return '<tr>' +
        '<td><span class="badge badge-info">' + escHtml(r.method || "GET") + '</span></td>' +
        '<td style="font-family:Consolas,monospace;font-weight:600;color:var(--ink-1)">' + escHtml(r.path) + '</td>' +
        '<td>' + escHtml(sig) + '</td>' +
        '<td><button type="button" class="btn" data-twin-idx="' + idx + '">' + escHtml(t("tw_use_route")) + '</button></td>' +
        '</tr>';
    }).join("");
  }

  function renderTwinHistory() {
    var box = document.getElementById("tw-history-list");
    if (!box) return;
    if (!state.twinHistory.length) {
      box.innerHTML = '<div style="font-size:12px;color:var(--ink-3)">' + escHtml(t("tw_no_hist")) + '</div>';
      return;
    }
    box.innerHTML = state.twinHistory.map(function (h) {
      return '<div style="display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid var(--border-soft);font-size:12px">' +
        '<span style="font-family:Consolas,monospace">' + escHtml(h.method + " " + h.path) + '</span>' +
        '<span class="badge ' + (h.status < 400 ? "badge-ok" : "badge-err") + '">HTTP ' + h.status + ' · ' + h.ms + 'ms</span>' +
        '</div>';
    }).join("");
  }

  async function executeTwinRequest() {
    var method = document.getElementById("tw-req-method").value || "GET";
    var rawPath = (document.getElementById("tw-req-path").value || "/__cuts_routes").trim();
    if (rawPath.charAt(0) !== "/") rawPath = "/" + rawPath;
    var reqBody = document.getElementById("tw-req-body").value || "";
    var t0 = performance.now();
    var status = 200;
    var payloadObj = null;

    if (state.liveHttp) {
      try {
        var opts = { method: method, headers: {} };
        if (method !== "GET" && reqBody.trim()) {
          opts.headers["Content-Type"] = "application/json";
          opts.body = reqBody;
        }
        var res = await fetch("/twin" + rawPath, opts);
        status = res.status;
        var txt = await res.text();
        try { payloadObj = JSON.parse(txt); } catch (_) { payloadObj = { raw: txt }; }
      } catch (err) {
        status = 503;
        payloadObj = { error: String(err) };
      }
    } else {
      var catalog = getTwinCatalogRoutes();
      var matched = null;
      for (var i = 0; i < catalog.length; i++) {
        if (catalog[i].path === rawPath && (catalog[i].method || "GET").toUpperCase() === method.toUpperCase()) {
          matched = catalog[i];
          break;
        }
      }
      if (!matched) {
        for (var j = 0; j < catalog.length; j++) {
          if (catalog[j].path === rawPath) { matched = catalog[j]; break; }
        }
      }
      if (matched) {
        status = matched.status || 200;
        payloadObj = {
          simulated_offline: true,
          route: matched.path,
          method: method,
          signature_algorithm: matched.signature_algorithm || "none",
          response: matched.response_body
        };
      } else {
        status = 404;
        payloadObj = { simulated_offline: true, error: "route not defined in mock_server/routes.json", path: rawPath };
      }
    }

    var elapsed = Math.max(1, Math.round(performance.now() - t0));
    var metaEl = document.getElementById("tw-resp-meta");
    if (metaEl) {
      metaEl.textContent = "HTTP " + status + " · " + elapsed + "ms";
      metaEl.className = "badge " + (status < 400 ? "badge-ok" : "badge-err");
    }
    var box = document.getElementById("tw-resp-box");
    if (box) box.textContent = JSON.stringify(payloadObj, null, 2);

    state.twinHistory.unshift({ method: method, path: rawPath, status: status, ms: elapsed });
    state.twinHistory = state.twinHistory.slice(0, 12);
    renderTwinHistory();
  }

  function openModal(id) {
    hideToast();
    var m = document.getElementById(id);
    if (m) m.classList.add("open");
  }
  function closeModal(id) {
    var m = document.getElementById(id);
    if (m) m.classList.remove("open");
  }

  function isValidIdent(s) {
    return /^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/.test(s);
  }

  function bindEvents() {
    document.getElementById("btn-lang-toggle").addEventListener("click", function () {
      state.lang = state.lang === "vi" ? "en" : "vi";
      safeStore.set("cuts_studio_lang", state.lang);
      applyLanguage();
    });

    document.getElementById("btn-theme-toggle").addEventListener("click", function () {
      state.theme = state.theme === "light" ? "dark" : "light";
      safeStore.set("cuts_studio_theme", state.theme);
      applyTheme();
    });

    document.querySelectorAll(".nav-tab").forEach(function (tab) {
      tab.addEventListener("click", function () {
        switchView(tab.getAttribute("data-view"));
      });
    });

    document.getElementById("btn-ov-open-workbench").addEventListener("click", function () {
      var first = state.currentFile || (state.files[0] && state.files[0].path) || "";
      if (first) {
        navigateToFile(first, 1, true, true);
      } else {
        switchView("workbench");
      }
    });

    document.getElementById("ov-search").addEventListener("input", renderOverviewTable);
    document.getElementById("ov-filter").addEventListener("change", renderOverviewTable);
    document.getElementById("wb-tree-search").addEventListener("input", renderExplorerTree);
    document.getElementById("wb-code-find").addEventListener("input", renderCodePane);
    document.getElementById("sec-filter").addEventListener("change", renderSecurityTable);

    document.getElementById("btn-mode-files").addEventListener("click", function () {
      state.explorerMode = "files";
      renderExplorerTree();
    });
    document.getElementById("btn-mode-symbols").addEventListener("click", function () {
      state.explorerMode = "symbols";
      renderExplorerTree();
    });

    document.getElementById("btn-nav-back").addEventListener("click", function () {
      if (state.navIndex > 0) {
        state.navIndex -= 1;
        var item = state.navStack[state.navIndex];
        navigateToFile(item.file, item.line, false, false);
      }
    });
    document.getElementById("btn-nav-fwd").addEventListener("click", function () {
      if (state.navIndex + 1 < state.navStack.length) {
        state.navIndex += 1;
        var item = state.navStack[state.navIndex];
        navigateToFile(item.file, item.line, false, false);
      }
    });

    document.getElementById("btn-open-rename").addEventListener("click", function () {
      var seed = state.selectedSymbol || (state.symbols[0] && state.symbols[0].name) || "sub_entry";
      var curNew = ((state.annotations && state.annotations.renames) || {})[seed] || (seed + "_clean");
      document.getElementById("inp-rename-old").value = seed;
      document.getElementById("inp-rename-new").value = curNew;
      openModal("modal-rename");
    });
    document.getElementById("btn-close-rename").addEventListener("click", function () { closeModal("modal-rename"); });
    document.getElementById("btn-cancel-rename").addEventListener("click", function () { closeModal("modal-rename"); });
    document.getElementById("btn-save-rename").addEventListener("click", function () {
      var oldSym = (document.getElementById("inp-rename-old").value || "").trim();
      var newSym = (document.getElementById("inp-rename-new").value || "").trim();
      if (!isValidIdent(oldSym) || !isValidIdent(newSym)) {
        showToast(t("toast_invalid_ident"));
        return;
      }
      if (!state.annotations.renames) state.annotations.renames = {};
      if (oldSym === newSym) {
        delete state.annotations.renames[oldSym];
      } else {
        state.annotations.renames[oldSym] = newSym;
      }
      state.selectedSymbol = oldSym;
      closeModal("modal-rename");
      persistAnnotations();
    });

    document.getElementById("btn-open-note").addEventListener("click", function () {
      document.getElementById("inp-note-file").value = state.currentFile || (state.files[0] && state.files[0].path) || "workspace";
      document.getElementById("inp-note-line").value = String(state.currentLine || 1);
      document.getElementById("inp-note-text").value = "";
      openModal("modal-note");
    });
    document.getElementById("btn-close-note").addEventListener("click", function () { closeModal("modal-note"); });
    document.getElementById("btn-cancel-note").addEventListener("click", function () { closeModal("modal-note"); });
    document.getElementById("btn-save-note").addEventListener("click", function () {
      var f = document.getElementById("inp-note-file").value || "workspace";
      var ln = parseInt(document.getElementById("inp-note-line").value || "1", 10) || 1;
      var txt = (document.getElementById("inp-note-text").value || "").trim();
      if (!txt) return;
      if (!Array.isArray(state.annotations.notes)) state.annotations.notes = [];
      state.annotations.notes.unshift({
        id: "n_" + Date.now(),
        file: f,
        line: ln,
        symbol: state.selectedSymbol || null,
        text: txt,
        updated_at: new Date().toISOString().slice(0, 19) + "Z"
      });
      closeModal("modal-note");
      persistAnnotations();
    });

    document.getElementById("btn-export-ann").addEventListener("click", function () {
      var blob = new Blob([JSON.stringify(state.annotations, null, 2)], { type: "application/json" });
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = "studio-annotations.json";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 500);
      showToast(t("toast_exported"));
    });

    document.getElementById("dg-subtabs").addEventListener("click", function (ev) {
      var btn = ev.target.closest("button[data-dg]");
      if (!btn) return;
      state.currentDiagram = btn.getAttribute("data-dg");
      state.selectedNodeId = "";
      renderDiagram();
    });
    document.getElementById("btn-dg-zoom-in").addEventListener("click", function () {
      state.diagramZoom = Math.min(180, state.diagramZoom + 20);
      renderDiagram();
    });
    document.getElementById("btn-dg-zoom-out").addEventListener("click", function () {
      state.diagramZoom = Math.max(60, state.diagramZoom - 20);
      renderDiagram();
    });
    document.getElementById("btn-dg-zoom-reset").addEventListener("click", function () {
      state.diagramZoom = 100;
      renderDiagram();
    });
    document.getElementById("btn-dg-raw").addEventListener("click", function () {
      state.diagramRaw = !state.diagramRaw;
      renderDiagram();
    });

    document.getElementById("btn-tw-send").addEventListener("click", function () {
      executeTwinRequest();
    });
    document.getElementById("btn-tw-clear").addEventListener("click", function () {
      state.twinHistory = [];
      renderTwinHistory();
    });

    document.getElementById("btn-jump-mitre").addEventListener("click", function () { switchView("mitre"); });
    document.getElementById("btn-ent-to-triage").addEventListener("click", function () { switchView("triage"); });
    document.getElementById("btn-ent-to-wb").addEventListener("click", function () { switchView("workbench"); });
    document.getElementById("df-ioc-search").addEventListener("input", renderTriageView);
    document.getElementById("df-ioc-type").addEventListener("change", renderTriageView);
    document.getElementById("df-ent-thr").addEventListener("input", renderEntropyView);
    document.getElementById("df-mitre-search").addEventListener("input", renderMitreView);
    document.getElementById("df-mitre-tactic").addEventListener("change", renderMitreView);
    document.getElementById("df-sim-min").addEventListener("input", renderSimilarityView);
    document.getElementById("df-taint-sev").addEventListener("change", renderTaintView);
    document.getElementById("w4-fn-select").addEventListener("change", renderW4CleanView);
    document.getElementById("btn-w4-toggle-crt").addEventListener("click", function () {
      w4State.hideCrt = !w4State.hideCrt;
      renderW4CleanView();
    });
    document.getElementById("btn-w4-clean-to-wb").addEventListener("click", function () { switchView("workbench"); });
    document.getElementById("w4-lang-select").addEventListener("change", renderW4PolyglotView);
    document.getElementById("btn-w4-toggle-unlower").addEventListener("click", function () {
      w4State.unlower = !w4State.unlower;
      renderW4PolyglotView();
    });
    document.getElementById("btn-w4-tamper").addEventListener("click", function () {
      w4State.tamper = !w4State.tamper;
      renderW4BuilderView();
    });
    document.getElementById("btn-w4-bld-to-triage").addEventListener("click", function () { switchView("triage"); });
    document.getElementById("w4-drv-filter").addEventListener("change", renderW4DriverView);
    document.getElementById("btn-w4-drv-to-taint").addEventListener("click", function () { switchView("taint"); });
    document.getElementById("w5-filter").addEventListener("change", renderW5XapkView);
    document.getElementById("btn-w5-to-wb").addEventListener("click", function () { switchView("workbench"); });
    document.getElementById("w6-filter").addEventListener("change", renderWave6View);
    document.getElementById("btn-w6-toggle-props").addEventListener("click", function () {
      state.w6FoldProps = !state.w6FoldProps;
      renderWave6View();
    });
    document.getElementById("btn-w6-to-wb").addEventListener("click", function () { switchView("workbench"); });
    document.getElementById("w78-filter").addEventListener("change", renderWave78View);
    document.getElementById("w78-search").addEventListener("input", renderWave78View);
    document.getElementById("btn-w78-to-sec").addEventListener("click", function () { switchView("security"); });

    document.getElementById("btn-rt-apply").addEventListener("click", function () {
      var decl = (document.getElementById("rt-decl-input").value || "").trim();
      var bef = document.getElementById("rt-before-input").value || "";
      runRetype(decl, bef, false);
      showToast(t("toast_retyped"));
    });
    document.getElementById("btn-rt-reset").addEventListener("click", function () {
      var defDecl = "typedef struct VehicleState {\n    uint32_t magic;\n    uint32_t flags;\n    float speed;\n} VehicleState;";
      var defBef = "uint32_t m = *(uint32_t*)(ctx + 0x0);\nuint32_t f = *(uint32_t*)(ctx + 0x4);\nfloat s = *(float*)(ctx + 0x8);";
      document.getElementById("rt-decl-input").value = defDecl;
      document.getElementById("rt-before-input").value = defBef;
      runRetype(defDecl, defBef, false);
    });
    document.getElementById("btn-rt-to-wb").addEventListener("click", function () { switchView("workbench"); });

    document.getElementById("btn-open-retype").addEventListener("click", function () {
      document.getElementById("inp-retype-decl").value = state.retypeState.decl;
      document.getElementById("md-rt-before-pre").textContent = state.retypeState.before;
      document.getElementById("md-rt-after-pre").textContent = state.retypeState.after || state.retypeState.before;
      openModal("modal-retype");
    });
    document.getElementById("btn-close-retype").addEventListener("click", function () { closeModal("modal-retype"); });
    document.getElementById("btn-cancel-retype").addEventListener("click", function () { closeModal("modal-retype"); });
    document.getElementById("btn-save-retype").addEventListener("click", function () {
      var decl = (document.getElementById("inp-retype-decl").value || "").trim();
      runRetype(decl, state.retypeState.before, true);
    });

    document.getElementById("sw-module-filter").addEventListener("change", renderSwiftView);
    document.getElementById("btn-sw-toggle").addEventListener("click", function () {
      state.swCleanMode = !state.swCleanMode;
      renderSwiftView();
    });
    document.getElementById("btn-sw-to-wb").addEventListener("click", function () { switchView("workbench"); });

    document.getElementById("ar-cat-filter").addEventListener("change", renderArchivesView);
    document.getElementById("ar-search").addEventListener("input", renderArchivesView);
    document.getElementById("btn-ar-to-triage").addEventListener("click", function () { switchView("triage"); });

    document.getElementById("btn-export-stix2").addEventListener("click", function () {
      var bundle = buildClientStix2Bundle();
      document.getElementById("stix-json-pre").textContent = JSON.stringify(bundle, null, 2);
      openModal("modal-stix");
    });
    document.getElementById("btn-close-stix").addEventListener("click", function () { closeModal("modal-stix"); });
    document.getElementById("btn-copy-stix").addEventListener("click", function () {
      var txt = document.getElementById("stix-json-pre").textContent || "";
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(txt).then(function () { showToast(t("df_stix_copied")); }).catch(function () { showToast(t("df_stix_copied")); });
      } else {
        showToast(t("df_stix_copied"));
      }
    });
    document.getElementById("btn-dl-stix").addEventListener("click", function () {
      var txt = document.getElementById("stix-json-pre").textContent || "{}";
      var blob = new Blob([txt], { type: "application/json" });
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = "cuts-triage.stix2.json";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 500);
      showToast(t("df_stix_downloaded"));
    });

    document.body.addEventListener("click", function (ev) {
      var jumpBtn = ev.target.closest("[data-jump-file]");
      if (jumpBtn) {
        navigateToFile(jumpBtn.getAttribute("data-jump-file"), 1, true, true);
        return;
      }
      var fBtn = ev.target.closest("[data-file-select]");
      if (fBtn) {
        navigateToFile(fBtn.getAttribute("data-file-select"), 0, true, false);
        return;
      }
      var symJump = ev.target.closest("[data-sym-jump]");
      if (symJump) {
        state.selectedSymbol = symJump.getAttribute("data-sym-jump") || "";
        var sf = symJump.getAttribute("data-sym-file") || "";
        var sl = parseInt(symJump.getAttribute("data-sym-line") || "1", 10) || 1;
        navigateToFile(sf, sl, true, false);
        return;
      }
      var tokBtn = ev.target.closest("[data-tok]");
      if (tokBtn) {
        var sym = tokBtn.getAttribute("data-tok") || "";
        state.selectedSymbol = sym;
        var def = null;
        for (var i = 0; i < state.symbols.length; i++) {
          if (state.symbols[i].name === sym) { def = state.symbols[i]; break; }
        }
        if (def) {
          navigateToFile(def.file, def.line, true, false);
        } else {
          renderInspector();
        }
        return;
      }
      var linePick = ev.target.closest("[data-line-pick]");
      if (linePick) {
        state.currentLine = parseInt(linePick.getAttribute("data-line-pick") || "1", 10) || 1;
        renderCodePane();
        return;
      }
      var xrefBtn = ev.target.closest("[data-xref-file]");
      if (xrefBtn) {
        var xf = xrefBtn.getAttribute("data-xref-file") || "";
        var xl = parseInt(xrefBtn.getAttribute("data-xref-line") || "1", 10) || 1;
        navigateToFile(xf, xl, true, true);
        return;
      }
      var revBtn = ev.target.closest("[data-revert-sym]");
      if (revBtn) {
        var oldK = revBtn.getAttribute("data-revert-sym");
        if (oldK && state.annotations.renames) {
          delete state.annotations.renames[oldK];
          persistAnnotations();
        }
        return;
      }
      var delNote = ev.target.closest("[data-del-note]");
      if (delNote) {
        var nid = delNote.getAttribute("data-del-note");
        if (nid && Array.isArray(state.annotations.notes)) {
          state.annotations.notes = state.annotations.notes.filter(function (n) { return n.id !== nid; });
          persistAnnotations();
        }
        return;
      }
      var dgNode = ev.target.closest("[data-dg-node]");
      if (dgNode) {
        state.selectedNodeId = dgNode.getAttribute("data-dg-node") || "";
        renderDiagram();
        return;
      }
      var twPick = ev.target.closest("[data-twin-idx]");
      if (twPick) {
        var idx = parseInt(twPick.getAttribute("data-twin-idx") || "0", 10) || 0;
        var cat = getTwinCatalogRoutes();
        if (cat[idx]) {
          document.getElementById("tw-req-method").value = (cat[idx].method || "GET").toUpperCase();
          document.getElementById("tw-req-path").value = cat[idx].path;
          executeTwinRequest();
        }
        return;
      }
      var dfNav = ev.target.closest("[data-df-nav]");
      if (dfNav) {
        switchView(dfNav.getAttribute("data-df-nav"));
        return;
      }
      var entBtn = ev.target.closest("[data-ent-idx]");
      if (entBtn) {
        state.selectedSectionIdx = parseInt(entBtn.getAttribute("data-ent-idx") || "0", 10) || 0;
        renderEntropyView();
        return;
      }
      var mitreCard = ev.target.closest("[data-mitre-id]");
      if (mitreCard) {
        var mid = mitreCard.getAttribute("data-mitre-id") || "";
        state.selectedMitreId = state.selectedMitreId === mid ? "" : mid;
        renderMitreView();
        return;
      }
      var simPick = ev.target.closest("[data-sim-idx]");
      if (simPick) {
        state.selectedSimIdx = parseInt(simPick.getAttribute("data-sim-idx") || "0", 10) || 0;
        renderSimilarityView();
        return;
      }
      var w78Pick = ev.target.closest("[data-w78-idx]");
      if (w78Pick) {
        state.w78SelectedIdx = parseInt(w78Pick.getAttribute("data-w78-idx") || "0", 10) || 0;
        renderWave78View();
        return;
      }
      var swPick = ev.target.closest("[data-sw-file]");
      if (swPick) {
        state.swSelectedFileIdx = parseInt(swPick.getAttribute("data-sw-file") || "0", 10) || 0;
        renderSwiftView();
        return;
      }
      var arPick = ev.target.closest("[data-ar-idx]");
      if (arPick) {
        state.arSelectedIdx = parseInt(arPick.getAttribute("data-ar-idx") || "0", 10) || 0;
        renderArchivesView();
      }
    });
  }

  function initBigUpdateV2() {
    var buCatalog = [
      { cat: "model", pillar: "BU-09a · AI Models & SBOM", cmd: "cuts model-inspect / .dep-v0", status: "complete", detail: "GGUF v1-3, safetensors, TFLite, static Pickle RCE scan, cargo-auditable SBOM" },
      { cat: "android", pillar: "BU-03 · Android Audit & ART", cmd: "cuts android-audit / apk-project-unpack", status: "complete", detail: "PathSolver privacy taint, WebView/TLS/Crypto/PendingIntent rules, VDEX/ODEX/OAT" },
      { cat: "rebuild", pillar: "BU-08 · 6-Tier Grade & Tape", cmd: "cuts check-rebuild --why / game-tape-verify", status: "complete", detail: "Verified / Weak / Unverified / DoesNotCompile / NoSource / Library + PRNG frame diff" },
      { cat: "model", pillar: "BU-11 · Surgical AI Query", cmd: "cuts ai-query", status: "complete", detail: "explain caller / origin / guards / vtable with EvidenceEnvelope & @handle cache" },
      { cat: "game", pillar: "BU-07 · SWF ZWS & Luau", cmd: "cuts swf-extract / patch-recipe", status: "complete", detail: "ZWS LZMA decompression, DefineSprite timeline, Luau FASTCALL*, drift-resistant patch" },
      { cat: "game", pillar: "BU-10 · XEX2 & XNB", cmd: "cuts xex-inspect / xnb-unpack", status: "complete", detail: "Xbox 360 PowerPC XEX2 header inspector, MonoGame LZ4 Texture2D/SoundEffect/SpriteFont" },
      { cat: "rebuild", pillar: "BU-01 · DREAM++ Boolean", cmd: "cuts clean-emit", status: "complete", detail: "Exact Quine-McCluskey truth-table condition minimizer (<= 8 atoms)" },
      { cat: "android", pillar: "BU-06 · Python 2.7-3.14 AST", cmd: "cuts python-ast / pyinstaller-unpack", status: "complete", detail: "Recursive def/class/co_exceptiontable AST + PyInstaller app extraction" },
      { cat: "web", pillar: "BU-13 · JS Webcrack & SourceMap", cmd: "cuts js-webcrack", status: "complete", detail: "Webpack 5 chunk push, external/inline SourceMap tree, escape & string-array folder" },
      { cat: "native", pillar: "BU-14 · GoReSym", cmd: "cuts go-resym", status: "complete", detail: "Stripped Go 1.2-1.24 pclntab, buildinfo/modinfo & rtype/itab metadata" },
      { cat: "native", pillar: "BU-15 · Flutter Audit", cmd: "cuts flutter-audit", status: "complete", detail: "Read-only Flutter engine hash, Dart version, snapshot & BoringSSL MASVS markers" },
      { cat: "native", pillar: "BU-16 · UE4/5 SDK Dumper", cmd: "cuts ue-sdk-dump", status: "complete", detail: "FNamePool runs, /Script/ packages, UnrealSDK.hpp & ue_schema.json" },
      { cat: "interop", pillar: "BU-17 · Il2CppDumper Bundle", cmd: "cuts il2cpp-dump", status: "complete", detail: "IDA/Ghidra script.json, il2cpp.h & dump.cs with base-VA normalization" },
      { cat: "interop", pillar: "BU-18 · BinSync & HexStruct", cmd: "cuts binsync-export / hex-struct", status: "complete", detail: "Cross-decompiler TOML sync & declarative JSON binary struct evaluator" },
      { cat: "android", pillar: "BU-19 · DEX Obf & .NET #-", cmd: "cuts dex-obf-audit / csharp-ast", status: "complete", detail: "Allatori/Stringer/DexGuard/R8 audit, ASCII array fold, FieldPtr/MethodPtr" },
      { cat: "interop", pillar: "BU-20 · Read-Only Trace Gen", cmd: "cuts trace-gen", status: "complete", detail: "Passive entry-argument logger (frida-log, gdb-py, lldb-py, x64dbg-txt)" },
      { cat: "electron", pillar: "V3-01 · Electron 1-Touch & 7z", cmd: "cuts electron-unpack", status: "complete", detail: "Multi-thousand-folder NSIS 7z, app.asar, sidecars & auto js-webcrack" },
      { cat: "model", pillar: "V3-03 · Rust Panic SBOM", cmd: "cuts model-inspect", status: "complete", detail: "Recovers crates & rustc commit from panic paths when .dep-v0 is absent" },
      { cat: "ffi", pillar: "V3-04 · Cross-Layer FFI Stitcher", cmd: "cuts ffi-stitch", status: "complete", detail: "Android JNI Java_* + RegisterNatives, .NET P/Invoke, Node N-API, Dart FFI" },
      { cat: "apple", pillar: "V3-05 · Apple CAR / NIB / IPA", cmd: "cuts ipa-project-unpack", status: "complete", detail: "BOMStore Assets.car CELM LZFSE/LZVN/Zlib/ASTC PNG, NIBArchive .nib & Package.swift" },
      { cat: "native", pillar: "V3-06 · PDB & DWARF v5 Headers", cmd: "cuts debug-types-export", status: "complete", detail: "MSF 7.0 PDB, PE RSDS sidecar, .zdebug_*/SHF_COMPRESSED -> C/C++ headers" },
      { cat: "solver", pillar: "V3-07 · Pure-Rust MBA & BV Solver", cmd: "cuts mba-simplify / solve-guards", status: "complete", detail: "1-4 var ANF/poly MBA (64-vec verified) & bounded fixed-bit/WalkSAT solver" },
      { cat: "ffi", pillar: "V4-02 · FFI Body Lift & App-Only", cmd: "cuts ffi-stitch --app-only --decompile-bodies", status: "complete", detail: "64-DEX/SO scan, resolved-first sorting & stitched_implementations.c" },
      { cat: "solver", pillar: "V4-03 · Solver Clean-Emit & Debug Auto", cmd: "cuts clean-emit --style hand-written", status: "complete", detail: "bv_solver opaque-branch pruning, MBA folding & auto PDB/DWARF headers" },
      { cat: "struct", pillar: "V4-06 · Struct & VTable Synth", cmd: "cuts struct-synth", status: "complete", detail: "Cross-call parameter propagation, padding & synthesized_structs.h" },
      { cat: "diff", pillar: "V4-07 · Semantic Patch Diff", cmd: "cuts semantic-diff", status: "complete", detail: "AST-level APK/DEX/JS/PYC/C/Native diff with security tags & changes.diff" },
      { cat: "miniapp", pillar: "V4-08 · .wxapkg Mini-App", cmd: "cuts wxapkg-unpack", status: "complete", detail: "0xBE..0xED unpack + auto JS deobf (V1MMWX reported encrypted)" },
      { cat: "harness", pillar: "V4-09 · Equivalence Harness", cmd: "cuts harness-gen --lang c|rust", status: "complete", detail: "Deterministic 16-vector SplitMix64 local C/Rust verification harness" }
    ];
    function renderBuView() {
      var fltEl = document.getElementById("bu-filter");
      var flt = fltEl ? fltEl.value : "all";
      var rows = buCatalog.filter(function (x) { return flt === "all" || x.cat === flt; });
      var kpiEl = document.getElementById("bu-kpis");
      if (kpiEl) {
        kpiEl.innerHTML =
          '<div class="bu-card"><div style="font-size:12px;color:var(--ink-3)">Version</div><div style="font-size:18px;font-weight:700">' + escHtml(state.version || "4.0.0") + '</div></div>' +
          '<div class="bu-card"><div style="font-size:12px;color:var(--ink-3)">Verified</div><div style="font-size:18px;font-weight:700">' + buCatalog.length + ' / ' + buCatalog.length + '</div></div>' +
          '<div class="bu-card"><div style="font-size:12px;color:var(--ink-3)">4-Pane Sync</div><div style="font-size:18px;font-weight:700">L0 ↔ L3</div></div>' +
          '<div class="bu-card"><div style="font-size:12px;color:var(--ink-3)">Offline Mode</div><div style="font-size:18px;font-weight:700">' + (state.liveHttp ? "HTTP" : "file:///") + '</div></div>';
      }
      var tbody = document.getElementById("bu-tbody");
      if (tbody) {
        tbody.innerHTML = rows.map(function (r) {
          return '<tr><td><strong>' + escHtml(r.pillar) + '</strong></td>' +
            '<td><code>' + escHtml(r.cmd) + '</code></td>' +
            '<td><span class="badge">' + escHtml(r.status) + '</span></td>' +
            '<td>' + escHtml(r.detail) + '</td></tr>';
        }).join("");
      }
    }
    var buFlt = document.getElementById("bu-filter");
    if (buFlt) buFlt.addEventListener("change", renderBuView);

    var snapObj = window.__CUTS_SNAPSHOT__ || {};
    var syncFunctions = (Array.isArray(snapObj.sync_functions) && snapObj.sync_functions.length > 0)
      ? snapObj.sync_functions
      : [{ name: "Player.AddScore", rows: [
          { d: "0x1000  stp x29, x30, [sp, #-16]!", s: "b0: entry(x0=this, x1=val)", c: "int32_t Player_Add(Player* self, int32_t val) {", a: "public int AddScore(int delta) {" }
        ]}];
    var fnSel = document.getElementById("wb-sync-fn-select");
    if (fnSel) {
      fnSel.innerHTML = syncFunctions.map(function (fn, idx) {
        return '<option value="' + idx + '">' + escHtml(fn.name) + '</option>';
      }).join("");
      fnSel.addEventListener("change", function () { render4Pane(); });
    }
    function render4Pane() {
      var idx = fnSel ? (parseInt(fnSel.value, 10) || 0) : 0;
      var activeFn = syncFunctions[idx] || syncFunctions[0];
      var rows = activeFn.rows || [];
      var map = [["pane-disasm", "d"], ["pane-ssa", "s"], ["pane-clean", "c"], ["pane-ast", "a"]];
      map.forEach(function (pair) {
        var el = document.getElementById(pair[0]);
        if (!el) return;
        el.innerHTML = rows.map(function (row, i) {
          return '<div class="sync-row" data-sync-line="' + i + '">' + escHtml(row[pair[1]]) + '</div>';
        }).join("");
      });
    }
    var fourActive = false;
    var toggleBtn = document.getElementById("btn-toggle-4pane");
    var gridEl = document.getElementById("wb-4pane-grid");
    var pillsEl = document.getElementById("wb-4pane-pills");
    var codeEl = document.getElementById("wb-code-view");
    function set4Pane(on) {
      fourActive = on;
      if (gridEl) gridEl.classList.toggle("hidden", !on);
      if (pillsEl) pillsEl.classList.toggle("hidden", !on);
      if (codeEl) codeEl.classList.toggle("hidden", on);
      if (toggleBtn) toggleBtn.classList.toggle("btn-active", on);
      if (on) render4Pane();
    }
    if (toggleBtn) toggleBtn.addEventListener("click", function () { set4Pane(!fourActive); });
    var open4Btn = document.getElementById("btn-bu-open-4pane");
    if (open4Btn) open4Btn.addEventListener("click", function () {
      switchView("workbench");
      set4Pane(true);
    });
    document.querySelectorAll("[data-pane-toggle]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var name = btn.getAttribute("data-pane-toggle");
        var pane = document.querySelector('.explorer-pane[data-pane="' + name + '"]');
        var isOn = btn.classList.toggle("btn-active");
        if (pane) pane.classList.toggle("hidden", !isOn);
      });
    });
    if (gridEl) {
      var highlightLine = function (idx) {
        gridEl.querySelectorAll(".sync-row").forEach(function (el) {
          el.classList.toggle("sync-hot", el.getAttribute("data-sync-line") === idx);
        });
      };
      gridEl.addEventListener("mouseover", function (ev) {
        var r = ev.target.closest("[data-sync-line]");
        if (r) highlightLine(r.getAttribute("data-sync-line"));
      });
      gridEl.addEventListener("click", function (ev) {
        var r = ev.target.closest("[data-sync-line]");
        if (r) highlightLine(r.getAttribute("data-sync-line"));
      });
    }
    renderBuView();
  }

  function init() {
    if (state.files.length > 0) {
      state.currentFile = state.files[0].path;
      state.navStack = [{ file: state.currentFile, line: 0 }];
      state.navIndex = 0;
    }
    var initTwin = getTwinCatalogRoutes()[0];
    if (initTwin) {
      var respBox = document.getElementById("tw-resp-box");
      if (respBox) respBox.textContent = JSON.stringify(initTwin.response_body, null, 2);
    }
    bindEvents();
    initBigUpdateV2();
    updateNavButtons();
    applyLanguage();
    if (state.currentFile && !Object.prototype.hasOwnProperty.call(state.sources, state.currentFile)) {
      ensureFileContent(state.currentFile).then(function () {
        renderCodePane();
      });
    }
  }

  init();
})();
</script>
</body>
</html>
"####;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn http_request(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = if let Some(b) = body {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            )
        } else {
            format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        };
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
        http_request(addr, "GET", path, None).await
    }

    #[test]
    fn serves_studio_dashboard_diagrams_path_jail_annotations_export_and_twin_routes() {
        let dir = crate::oss_resolver::create_scoped_temp_dir("studio_unit").unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(ws.join("java/com/demo")).unwrap();
        fs::create_dir_all(ws.join("diagrams")).unwrap();
        fs::create_dir_all(ws.join("mock_server")).unwrap();
        fs::write(dir.path().join("outside_secret.txt"), "top_secret_outside").unwrap();
        fs::write(
            ws.join("java/com/demo/Demo.java"),
            "public class Demo {\n    public int ping() { return 1; }\n}\n",
        )
        .unwrap();
        fs::write(
            ws.join("diagrams/feature-tree.md"),
            "# Features\n```mermaid\nflowchart TD\n  A[App] --> B[Demo]\n```\n",
        )
        .unwrap();
        let spec = crate::behavioral_twin::MockServerSpec {
            title: "Demo Mock".into(),
            routes: vec![crate::behavioral_twin::MockRouteSpec {
                method: "GET".into(),
                path: "/api/ping".into(),
                status: 200,
                response_body: json!({"pong": true}),
                framework: "Retrofit".into(),
                owner: "Demo".into(),
                tier: "primary_app_api".into(),
                signature_algorithm: Some("ML-DSA-65".into()),
            }],
            active_crypto_algorithms: vec!["ML-DSA-65".into()],
        };
        fs::write(
            ws.join("mock_server/routes.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let exported_path = dir.path().join("exported_studio.html");
        let export_rep = export_studio_html(&ws, &exported_path).unwrap();
        assert_eq!(export_rep.status, "ok");
        assert!(export_rep.files_embedded >= 2);
        let exported_html = fs::read_to_string(&exported_path).unwrap();
        assert!(exported_html.contains("CUTS ANYTHING STUDIO"));
        assert!(exported_html.contains("public class Demo"));

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let app = build_studio_router(&ws).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            let html = http_get(addr, "/").await;
            assert!(html.contains("200 OK") && html.contains("CUTS ANYTHING STUDIO"));

            let ov = http_get(addr, "/api/overview").await;
            assert!(ov.contains("200 OK"));

            let dg = http_get(addr, "/api/diagrams").await;
            assert!(dg.contains("200 OK") && dg.contains("feature-tree.md"));

            let valid_src = http_get(addr, "/api/source?path=java/com/demo/Demo.java").await;
            assert!(valid_src.contains("200 OK") && valid_src.contains("public class Demo"));

            let traversal = http_get(addr, "/api/source?path=../outside_secret.txt").await;
            assert!(traversal.contains("403 Forbidden"), "{traversal}");
            assert!(!traversal.contains("top_secret_outside"));

            let post_ann = http_request(
                addr,
                "POST",
                "/api/annotations",
                Some(r#"{"renames":{"ping":"verifySessionPing"},"notes":[{"id":"n1","file":"java/com/demo/Demo.java","line":2,"text":"Verified session ping","updated_at":"2026-12-22T00:00:00Z"}]}"#),
            )
            .await;
            assert!(post_ann.contains("200 OK") && post_ann.contains("verifySessionPing"), "{post_ann}");

            let get_ann = http_get(addr, "/api/annotations").await;
            assert!(get_ann.contains("200 OK") && get_ann.contains("Verified session ping"));

            let twin = http_get(addr, "/twin/__cuts_routes").await;
            assert!(
                twin.contains("200 OK") && twin.contains("/api/ping"),
                "{twin}"
            );

            let cstat = http_get(addr, "/twin/__cuts_crypto_status").await;
            assert!(
                cstat.contains("200 OK") && cstat.contains("ML-DSA-65"),
                "{cstat}"
            );

            let w4 = http_get(addr, "/api/wave4").await;
            assert!(w4.contains("200 OK") && w4.contains("clean_report"), "{w4}");

            let w5 = http_get(addr, "/api/wave5").await;
            assert!(w5.contains("200 OK") && w5.contains("flatbuffers"), "{w5}");

            let w6 = http_get(addr, "/api/wave6").await;
            assert!(w6.contains("200 OK") && w6.contains("il2cpp_types") && w6.contains("arm32_ir"), "{w6}");

            let w78 = http_get(addr, "/api/wave7_8").await;
            assert!(w78.contains("200 OK") && w78.contains("desktop_installer") && w78.contains("protection_audit"), "{w78}");

            let sw = http_get(addr, "/api/swift").await;
            assert!(sw.contains("200 OK") && sw.contains("VehiclePhysics") && sw.contains("verify_swift_source"), "{sw}");

            let ar = http_get(addr, "/api/archives").await;
            assert!(ar.contains("200 OK") && ar.contains("studio_suite_x64.msi") && ar.contains("encrypted"), "{ar}");

            let rt = http_request(
                addr,
                "POST",
                "/api/retype",
                Some(r#"{"c_declaration":"typedef struct VehicleState { uint32_t magic; uint32_t flags; } VehicleState;","before_snippet":"uint32_t a = *(uint32_t*)(ctx + 0x0);\nuint32_t b = *(uint32_t*)(ctx + 0x4);"}"#),
            )
            .await;
            assert!(rt.contains("200 OK") && rt.contains("\"complete\"") && rt.contains("magic") && rt.contains("flags"), "{rt}");
        });
    }
}

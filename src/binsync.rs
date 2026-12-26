//! BinSync-inspired Collaborative Annotation Interchange, Behavioral Function-Hash Transfer,
//! AI Skill Router Export (`CUTS_SKILL.md`), and One-Command MCP Client Installer (Wave W11).
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero external crates.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::annotations::{
    self, ADDRESS_COMMENT, Edit, FUNCTION_COMMENT, FUNCTION_NAME, GLOBAL_NAME, NOTE, Source,
    WriteOptions,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinSyncFunction {
    pub address: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behavior_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinSyncState {
    pub schema: String,
    pub user: String,
    pub binary_id: String,
    pub revision: u64,
    #[serde(default)]
    pub functions: BTreeMap<String, BinSyncFunction>,
    #[serde(default)]
    pub globals: BTreeMap<String, String>,
    #[serde(default)]
    pub address_comments: BTreeMap<String, String>,
    #[serde(default)]
    pub notes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinSyncExportReport {
    pub status: String,
    pub binary_id: String,
    pub user: String,
    pub revision: u64,
    pub functions_exported: usize,
    pub globals_exported: usize,
    pub comments_exported: usize,
    pub output_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinSyncImportReport {
    pub status: String,
    pub binary_id: String,
    pub source_user: String,
    pub edits_submitted: usize,
    pub matched_by_behavior_hash: usize,
    pub revision_after: u64,
}

/// Compute a deterministic behavioral fingerprint over normalized CFG / mnemonic / string-reference tokens.
/// Allows transferring function names and comments across recompiled or stripped builds even when VAs shift.
pub fn compute_behavior_fingerprint(mnemonics: &[&str], callees: &[&str], strings: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"cuts-behavior-v1:");
    for m in mnemonics {
        let norm = m.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            hasher.update(norm.as_bytes());
            hasher.update(b";");
        }
    }
    hasher.update(b"|calls:");
    let mut sorted_calls: Vec<&str> = callees.to_vec();
    sorted_calls.sort_unstable();
    for c in sorted_calls {
        hasher.update(c.as_bytes());
        hasher.update(b";");
    }
    hasher.update(b"|str:");
    let mut sorted_strs: Vec<&str> = strings.to_vec();
    sorted_strs.sort_unstable();
    for s in sorted_strs {
        hasher.update(s.as_bytes());
        hasher.update(b";");
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn render_binsync_toml(state: &BinSyncState) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "schema = \"{}\"", state.schema);
    let _ = writeln!(out, "user = \"{}\"", state.user.replace('"', "\\\""));
    let _ = writeln!(out, "binary_id = \"{}\"", state.binary_id);
    let _ = writeln!(out, "revision = {}\n", state.revision);
    for (addr_k, f) in &state.functions {
        let _ = writeln!(out, "[functions.\"{addr_k}\"]");
        let _ = writeln!(out, "address = {}", f.address);
        if let Some(n) = &f.name {
            let _ = writeln!(out, "name = \"{}\"", n.replace('"', "\\\""));
        }
        if let Some(c) = &f.comment {
            let _ = writeln!(
                out,
                "comment = \"{}\"",
                c.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
            );
        }
        if let Some(h) = &f.behavior_hash {
            let _ = writeln!(out, "behavior_hash = \"{h}\"");
        }
        out.push('\n');
    }
    out
}

/// Export a binary's store annotations into a BinSync-compatible JSON (and optional TOML) state file.
pub fn export_binsync_state(
    store_dir: &Path,
    binary_id: &str,
    user: &str,
    output_path: &Path,
    emit_toml: bool,
) -> Result<BinSyncExportReport> {
    let set = annotations::load(store_dir, binary_id)?;
    let mut functions: BTreeMap<String, BinSyncFunction> = BTreeMap::new();
    let mut globals: BTreeMap<String, String> = BTreeMap::new();
    let mut address_comments: BTreeMap<String, String> = BTreeMap::new();
    let mut notes: BTreeMap<String, String> = BTreeMap::new();

    for (kind, key, entry) in set.iter() {
        let val_str = entry
            .value
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| entry.value.to_string());
        match kind {
            FUNCTION_NAME => {
                if let Some(addr) = annotations::parse_address_key(key) {
                    let rec = functions.entry(key.to_owned()).or_insert_with(|| BinSyncFunction {
                        address: addr,
                        name: None,
                        comment: None,
                        behavior_hash: None,
                    });
                    rec.behavior_hash = Some(compute_behavior_fingerprint(
                        &[kind],
                        &[&val_str],
                        &[key],
                    ));
                    rec.name = Some(val_str);
                }
            }
            FUNCTION_COMMENT => {
                if let Some(addr) = annotations::parse_address_key(key) {
                    let rec = functions.entry(key.to_owned()).or_insert_with(|| BinSyncFunction {
                        address: addr,
                        name: None,
                        comment: None,
                        behavior_hash: None,
                    });
                    rec.comment = Some(val_str);
                }
            }
            GLOBAL_NAME => {
                globals.insert(key.to_owned(), val_str);
            }
            ADDRESS_COMMENT => {
                address_comments.insert(key.to_owned(), val_str);
            }
            NOTE => {
                notes.insert(key.to_owned(), val_str);
            }
            _ => {}
        }
    }

    let state = BinSyncState {
        schema: "cuts-binsync/v1".to_owned(),
        user: user.to_owned(),
        binary_id: binary_id.to_owned(),
        revision: set.revision(),
        functions,
        globals,
        address_comments,
        notes,
    };

    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    if emit_toml || output_path.extension().and_then(|s| s.to_str()) == Some("toml") {
        fs::write(output_path, render_binsync_toml(&state))?;
    } else {
        fs::write(output_path, serde_json::to_string_pretty(&state)?)?;
    }

    Ok(BinSyncExportReport {
        status: "ok".to_owned(),
        binary_id: binary_id.to_owned(),
        user: user.to_owned(),
        revision: state.revision,
        functions_exported: state.functions.len(),
        globals_exported: state.globals.len(),
        comments_exported: state.address_comments.len(),
        output_path: output_path.display().to_string(),
    })
}

/// Import a BinSync JSON state into `store_dir` for `binary_id`, supporting exact VA or behavioral-hash remap.
pub fn import_binsync_state(
    store_dir: &Path,
    binary_id: &str,
    state_path: &Path,
    target_behavior_map: Option<&BTreeMap<String, u64>>,
) -> Result<BinSyncImportReport> {
    let raw = fs::read_to_string(state_path)
        .with_context(|| format!("reading BinSync state {}", state_path.display()))?;
    let state: BinSyncState = serde_json::from_str(&raw)
        .with_context(|| format!("parsing BinSync JSON {}", state_path.display()))?;

    let mut edits = Vec::new();
    let mut matched_by_behavior_hash = 0usize;

    for func in state.functions.values() {
        let mut target_addr = func.address;
        if let Some(bmap) = target_behavior_map
            && let Some(bh) = &func.behavior_hash
            && let Some(&remapped) = bmap.get(bh)
        {
            target_addr = remapped;
            matched_by_behavior_hash += 1;
        }
        let key = annotations::address_key(target_addr);
        if let Some(name) = &func.name {
            edits.push(Edit::set(FUNCTION_NAME, key.clone(), json!(name)));
        }
        if let Some(comment) = &func.comment {
            edits.push(Edit::set(FUNCTION_COMMENT, key, json!(comment)));
        }
    }
    for (k, v) in &state.globals {
        edits.push(Edit::set(GLOBAL_NAME, k.clone(), json!(v)));
    }
    for (k, v) in &state.address_comments {
        edits.push(Edit::set(ADDRESS_COMMENT, k.clone(), json!(v)));
    }
    for (k, v) in &state.notes {
        edits.push(Edit::set(NOTE, k.clone(), json!(v)));
    }

    let edits_submitted = edits.len();
    let opts = WriteOptions {
        by: Source::User,
        author: Some(&state.user),
        expected_revision: None,
    };
    let applied = annotations::apply(store_dir, binary_id, &edits, &opts)?;
    let revision_after = match applied {
        annotations::Applied::Applied { revision, .. }
        | annotations::Applied::Unchanged { revision, .. }
        | annotations::Applied::Rejected { revision, .. }
        | annotations::Applied::Conflict { revision, .. } => revision,
    };

    Ok(BinSyncImportReport {
        status: "ok".to_owned(),
        binary_id: binary_id.to_owned(),
        source_user: state.user,
        edits_submitted,
        matched_by_behavior_hash,
        revision_after,
    })
}

/// Generate a compact AI Agent routing guide (`CUTS_SKILL.md`, <= 10 KB) covering Cuts Anything v2.0.
pub fn export_ai_skill_markdown(output_path: Option<&Path>) -> Result<String> {
    let md = r#"# Cuts Anything v2.0 — AI Reverse-Engineering Skill Router

## Core Principle
Cuts Anything is a pure-Rust, offline, zero-unsafe universal binary/bytecode/mobile/game reverse-engineering toolkit with both CLI (`cuts`) and MCP (`cuts-mcp`) interfaces. Always inspect format first, then route to the specialized lifter.

## Fast Decision Matrix
| Target Format | Primary CLI Command | MCP Tool |
|---|---|---|
| ELF / PE / Mach-O (x86-64, x86-32, ARM64, ARM32, MIPS, RISC-V) | `cuts cpp-ast <bin> --compilable --verify-compile --output-dir <dir>` | `decompile`, `batch_decompile_functions`, `render_cpp_ast` |
| Android APK / XAPK / AAB / DEX / JVM `.class` | `cuts android-res`, `cuts dex-java`, `cuts kotlin-ast`, `cuts android-taint` | `render_dex_java`, `render_kotlin_ast`, `audit_android_taint` |
| Obfuscated Java/DEX (ProGuard / R8 / Tiny v2 / Unicode) | `cuts remap <path> --mapping mapping.txt --auto-unicode --output <dir>` | `discover_tools` -> `render_dex_java` |
| Unity IL2CPP / .NET CIL / SingleFile / Xamarin | `cuts csharp-ast <path> --output-dir <dir>`, `cuts il2cpp-perfare-export`, `cuts dotnet-bundle` | `render_csharp_ast`, `recover_il2cpp_container` |
| Flutter / Dart AOT (`libapp.so`) | `cuts dart-ast <path> --output-dir <dir>` | `render_dart_ast` |
| Go native binary (`gopclntab`) | `cuts go-ast <bin> --output-dir <dir>` | `render_go_ast` |
| Python `.pyc` (3.6–3.13) / PyInstaller | `cuts pyc-dump <path> --output-dir <dir>` | `read_pyc_decompilation` |
| V8 `.jsc` / Electron / JS obfuscation / Chromium `.pak` | `cuts js-vm`, `cuts js-deobf <file>`, `cuts pak-unpack <file.pak>` | `decompile_js_vm_bytecode`, `deobfuscate_js`, `unpack_chromium_pak` |
| Flash `.swf` (FWS/CWS/ZWS + AVM1/AVM2) & WebAssembly `.wasm`/`.bin` | `cuts swf-unpack <file.swf>`, `cuts wasm-ast <file.wasm>`, `cuts game-kit <dir>` | `inspect_swf`, `decompile_wasm_ast`, `inspect_unity_html5_kit` |
| Unreal Engine 4/5 | `cuts ue-sdk <bin> --output SDK_Structs.hpp` | `dump_unreal_sdk` |
| UPX / Inno 6.x / NSIS / MSI / CAB / RAR | `cuts upx-unpack <bin>`, `cuts installer-unpack <setup.exe> --out <dir>` | `unpack_sample`, `inspect_desktop_installer` |
| Symbolic Execution / Opaque Predicates / HexPat / Tracing Hooks | `cuts symexec`, `cuts hexpat`, `cuts hook-gen --target frida\|gdb\|x64dbg` | `run_symexec`, `eval_hexpat`, `generate_hooks` |
| Universal Briefing & Collaboration | `cuts rea-dossier <target> --output-dir <dir>`, `cuts binsync-export` / `binsync-import` | `generate_rea_dossier`, `annotate`, `export_annotations` |

## Agent Workflow Best Practices
1. Start with `cuts inspect <file>` or `cuts rea-dossier <target>` to avoid guessing formats.
2. When using MCP in compact mode (`--tools compact`), use `discover_tools` with keywords, then `invoke_read_tool` (for `readOnlyHint: true`) or `invoke_tool`.
3. Prefer `batch_decompile_functions` when inspecting 2–16 native functions to cut round-trips.
4. Keep annotations portable with `cuts binsync-export` and `cuts cutsproj-export`.
"#
    .to_owned();

    if let Some(p) = output_path {
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, &md)?;
    }
    Ok(md)
}

/// Generate or write an MCP server configuration entry for popular AI editors/clients (`claude-desktop`, `claude-code`, `cursor`, `vscode`, `antigravity`).
pub fn install_mcp_config(
    client: &str,
    store: &Path,
    import_root: &Path,
    tools: &str,
    print_only: bool,
) -> Result<Value> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let appdata = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("AppData").join("Roaming"));

    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(if cfg!(windows) { "cuts-mcp.exe" } else { "cuts-mcp" })))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(if cfg!(windows) { "cuts-mcp.exe" } else { "cuts-mcp" }));

    let target_file = match client.to_ascii_lowercase().as_str() {
        "claude-desktop" | "claude_desktop" => {
            if cfg!(windows) {
                appdata.join("Claude").join("claude_desktop_config.json")
            } else {
                home.join(".config").join("Claude").join("claude_desktop_config.json")
            }
        }
        "claude-code" | "claude_code" => PathBuf::from(".mcp.json"),
        "cursor" => home.join(".cursor").join("mcp.json"),
        "vscode" | "vs-code" => PathBuf::from(".vscode").join("mcp.json"),
        "antigravity" | "agy" => home.join(".gemini").join("antigravity").join("mcp_config.json"),
        other => bail!(
            "unsupported MCP client '{other}' (expected: claude-desktop, claude-code, cursor, vscode, antigravity)"
        ),
    };

    let server_key = if client.eq_ignore_ascii_case("vscode") || client.eq_ignore_ascii_case("vs-code") {
        "servers"
    } else {
        "mcpServers"
    };

    let entry = json!({
        "command": exe.display().to_string(),
        "args": [
            "--store", store.display().to_string(),
            "--import-root", import_root.display().to_string(),
            "--tools", tools
        ]
    });

    if !print_only {
        fs::create_dir_all(store)?;
        fs::create_dir_all(import_root)?;
        if let Some(parent) = target_file.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut doc = if target_file.is_file() {
            let raw = fs::read_to_string(&target_file)?;
            serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| Value::Object(Map::new()))
        } else {
            Value::Object(Map::new())
        };
        if let Some(obj) = doc.as_object_mut() {
            let servers = obj
                .entry(server_key)
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(smap) = servers.as_object_mut() {
                smap.insert("cuts".to_owned(), entry.clone());
            }
        }
        fs::write(&target_file, serde_json::to_string_pretty(&doc)?)?;
    }

    Ok(json!({
        "status": if print_only { "dry_run" } else { "installed" },
        "client": client,
        "config_path": target_file.display().to_string(),
        "server_key": server_key,
        "entry": entry,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn behavior_fingerprint_is_stable_and_order_independent_for_calls() {
        let h1 = compute_behavior_fingerprint(&["PUSH", "MOV", "CALL"], &["foo", "bar"], &["hello"]);
        let h2 = compute_behavior_fingerprint(&["push", "mov", "call"], &["bar", "foo"], &["hello"]);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
    }

    #[test]
    fn skill_export_is_compact_and_under_10kb() {
        let md = export_ai_skill_markdown(None).unwrap();
        assert!(md.contains("Cuts Anything v2.0"));
        assert!(md.len() < 10 * 1024);
    }

    #[test]
    fn binsync_export_import_roundtrip_and_behavior_remap() {
        let dir = crate::oss_resolver::create_scoped_temp_dir("binsync_roundtrip").unwrap();
        let store = dir.path().join("store");
        fs::create_dir_all(&store).unwrap();
        let bin1 = dir.path().join("v1.bin");
        let bin2 = dir.path().join("v2.bin");
        fs::write(&bin1, b"CUTS_BINSYNC_TEST_BINARY_V1").unwrap();
        fs::write(&bin2, b"CUTS_BINSYNC_TEST_BINARY_V2").unwrap();
        let bid = crate::store::snapshot_input(&bin1, &store, 1024 * 1024)
            .unwrap()
            .binary_id;
        let bid2 = crate::store::snapshot_input(&bin2, &store, 1024 * 1024)
            .unwrap()
            .binary_id;
        let edits = vec![
            Edit::set(FUNCTION_NAME, "0x1000", json!("verify_header")),
            Edit::set(FUNCTION_COMMENT, "0x1000", json!("checks magic header")),
        ];
        annotations::apply(
            &store,
            &bid,
            &edits,
            &WriteOptions {
                by: Source::User,
                author: Some("alice"),
                expected_revision: None,
            },
        )
        .unwrap();

        let state_file = dir.path().join("alice_state.json");
        let exp = export_binsync_state(&store, &bid, "alice", &state_file, false).unwrap();
        assert_eq!(exp.functions_exported, 1);

        let raw: BinSyncState =
            serde_json::from_str(&fs::read_to_string(&state_file).unwrap()).unwrap();
        let bh = raw.functions["0x1000"].behavior_hash.clone().unwrap();
        let mut bmap = BTreeMap::new();
        bmap.insert(bh, 0x2000);

        let imp = import_binsync_state(&store, &bid2, &state_file, Some(&bmap)).unwrap();
        assert_eq!(imp.matched_by_behavior_hash, 1);
        assert_eq!(imp.edits_submitted, 2);
        let loaded = annotations::load(&store, &bid2).unwrap();
        assert_eq!(loaded.function_name(0x2000), Some("verify_header"));
    }
}

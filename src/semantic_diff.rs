//! AST-Level Semantic Patch Differ (`cuts semantic-diff`).
//!
//! Compares two versions of an artifact across Android (`.apk`/`.xapk`/`.dex`),
//! JavaScript (`.js`/`.asar`), Python (`.pyc`), source (`.c`/`.rs`/`.cs`/`.java`/`.kt`),
//! or native PE/ELF/Mach-O binaries. Normalizes function/method bodies, detects added,
//! removed, and modified symbols, flags security-sensitive changes (`bounds_check`,
//! `crypto`, `auth`, `exec`, `jni_ffi`, `memory_alloc`, `network`, `permission`), and
//! writes `SEMANTIC_PATCH_DIFF.md` + unified `changes.diff`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls. Zero untrusted execution.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::path::Path;

use anyhow::{Context, Result};
use object::{Object, ObjectSymbol};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::dex;
use crate::split_apk;

const MAX_UNITS_PER_SIDE: usize = 2048;
const MAX_HUNK_LINES: usize = 80;
const MAX_DEX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticUnitDiff {
    pub symbol: String,
    pub change_kind: &'static str,
    pub security_tags: Vec<&'static str>,
    pub unified_diff: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticDiffReport {
    pub status: &'static str,
    pub ecosystem: &'static str,
    pub old_units: usize,
    pub new_units: usize,
    pub added_count: usize,
    pub removed_count: usize,
    pub modified_count: usize,
    pub unchanged_count: usize,
    pub security_flagged_count: usize,
    pub changes: Vec<SemanticUnitDiff>,
    pub written_files: Vec<String>,
}

fn classify_security_tags(diff_text: &str) -> Vec<&'static str> {
    let low = diff_text.to_ascii_lowercase();
    let mut tags = Vec::new();
    let rules: &[(&'static str, &[&str])] = &[
        (
            "bounds_check",
            &[
                "len", "length", "size", "bounds", "overflow", "clamp", "max(", "min(", "<=", ">=",
            ],
        ),
        (
            "crypto",
            &[
                "aes", "sha256", "sha1", "hmac", "cipher", "decrypt", "encrypt", "rsa", "ecdsa",
                "nonce", "iv",
            ],
        ),
        (
            "auth",
            &[
                "auth",
                "token",
                "verify",
                "signature",
                "cert",
                "jwt",
                "session",
                "password",
                "permission",
            ],
        ),
        (
            "exec",
            &[
                "exec",
                "system(",
                "popen",
                "spawn",
                "processbuilder",
                "runtime.getruntime",
                "dlopen",
                "shell",
            ],
        ),
        (
            "jni_ffi",
            &["native", "jni", "registernatives", "dllimport", "extern"],
        ),
        (
            "memory_alloc",
            &[
                "malloc",
                "calloc",
                "realloc",
                "free(",
                "memcpy",
                "memmove",
                "virtualalloc",
            ],
        ),
        (
            "network",
            &[
                "http",
                "https",
                "socket",
                "connect",
                "url",
                "tls",
                "ssl",
                "trustmanager",
            ],
        ),
        (
            "permission",
            &[
                "android.permission",
                "checkpermission",
                "uses-permission",
                "entitlement",
            ],
        ),
    ];
    for (tag, kws) in rules {
        if kws.iter().any(|k| low.contains(k)) {
            tags.push(*tag);
        }
    }
    tags
}

fn normalize_unit_body(body: &str) -> String {
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("/*"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn unified_diff_simple(symbol: &str, old_s: &str, new_s: &str) -> String {
    let old_lines: Vec<&str> = old_s.lines().collect();
    let new_lines: Vec<&str> = new_s.lines().collect();
    let mut out = String::new();
    let _ = writeln!(out, "--- old/{symbol}");
    let _ = writeln!(out, "+++ new/{symbol}");
    let max_len = old_lines.len().max(new_lines.len());
    let mut emitted = 0usize;
    for i in 0..max_len {
        if emitted >= MAX_HUNK_LINES {
            let _ = writeln!(out, "... (truncated)");
            break;
        }
        match (old_lines.get(i), new_lines.get(i)) {
            (Some(o), Some(n)) if o == n => {
                let _ = writeln!(out, " {o}");
            }
            (Some(o), Some(n)) => {
                let _ = writeln!(out, "-{o}");
                let _ = writeln!(out, "+{n}");
                emitted += 2;
            }
            (Some(o), None) => {
                let _ = writeln!(out, "-{o}");
                emitted += 1;
            }
            (None, Some(n)) => {
                let _ = writeln!(out, "+{n}");
                emitted += 1;
            }
            (None, None) => break,
        }
    }
    out
}

fn extract_source_units(text: &str) -> BTreeMap<String, String> {
    let mut units = BTreeMap::new();
    let mut buf = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut depth = 0i32;

    for line in text.lines() {
        let t = line.trim();
        if cur_name.is_none() {
            let is_fn_hdr = (t.starts_with("fn ")
                || t.starts_with("pub fn ")
                || t.starts_with("function ")
                || t.starts_with("async function ")
                || (t.contains('(') && t.contains(')') && t.ends_with('{')))
                && !t.starts_with("if ")
                && !t.starts_with("for ")
                && !t.starts_with("while ")
                && !t.starts_with("switch ")
                && !t.starts_with("struct ")
                && !t.starts_with("enum ");
            if is_fn_hdr && t.ends_with('{') {
                let open = t.find('(').unwrap_or(t.len());
                let name = t[..open]
                    .split_whitespace()
                    .last()
                    .unwrap_or("fn_anon")
                    .trim_start_matches('*')
                    .to_owned();
                cur_name = Some(name);
                depth = 1;
                buf.push(line.to_owned());
            }
            continue;
        }
        buf.push(line.to_owned());
        for ch in t.chars() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
            }
        }
        if depth <= 0 {
            if let Some(nm) = cur_name.take()
                && units.len() < MAX_UNITS_PER_SIDE
            {
                units.insert(nm, normalize_unit_body(&buf.join("\n")));
            }
            buf.clear();
            depth = 0;
        }
    }
    if units.is_empty() && !text.trim().is_empty() {
        units.insert("module_body".to_owned(), normalize_unit_body(text));
    }
    units
}

fn extract_dex_units(dex_bytes: &[u8], out: &mut BTreeMap<String, String>) {
    let insp = dex::inspect(dex_bytes, 0, 64, 0, 0);
    let Some(hdr) = insp.header.as_ref() else {
        return;
    };
    let cls_cap = hdr.class_defs.count.min(1024);
    for ci in 0..cls_cap {
        if out.len() >= MAX_UNITS_PER_SIDE {
            break;
        }
        let cm = dex::class_methods(dex_bytes, ci, 0, 64);
        let Some(cls) = cm.class else { continue };
        let Some(page) = cm.methods else { continue };
        let owner = cls
            .descriptor
            .value
            .trim_start_matches('L')
            .trim_end_matches(';')
            .replace('/', ".");
        for m in page.items {
            if out.len() >= MAX_UNITS_PER_SIDE {
                break;
            }
            let key = format!("{owner}.{}", m.method.name.value);
            let val = format!(
                "flags=0x{:x} shorty={} has_code={}",
                m.access_flags,
                m.method.shorty.value,
                m.code_item_offset.is_some()
            );
            out.insert(key, val);
        }
    }
}

fn extract_units_from_path(path: &Path) -> Result<(&'static str, BTreeMap<String, String>)> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if matches!(ext.as_str(), "apk" | "xapk" | "apks") {
        let mut units = BTreeMap::new();
        if split_apk::is_split_container_path(path) {
            let vc = split_apk::VirtualSplitContainer::open(path)?;
            let dex_vps: Vec<String> = vc
                .entries
                .iter()
                .filter(|e| e.virtual_path.ends_with(".dex"))
                .take(16)
                .map(|e| e.virtual_path.clone())
                .collect();
            for vp in dex_vps {
                if let Ok(b) = vc.read_entry(&vp)
                    && b.len() <= MAX_DEX_BYTES
                {
                    extract_dex_units(&b, &mut units);
                }
            }
        } else {
            let f = File::open(path).with_context(|| format!("open {}", path.display()))?;
            let mut archive = ZipArchive::new(f)?;
            for i in 0..archive.len() {
                let nm = archive
                    .by_index_raw(i)
                    .ok()
                    .and_then(|e| e.name().ok().map(|s| s.into_owned()))
                    .unwrap_or_default();
                if nm.ends_with(".dex")
                    && let Ok((b, _)) =
                        split_apk::read_zip_entry_lenient(&mut archive, i, MAX_DEX_BYTES)
                {
                    extract_dex_units(&b, &mut units);
                }
            }
        }
        return Ok(("android_apk", units));
    }

    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    if ext == "dex" {
        let mut units = BTreeMap::new();
        extract_dex_units(&bytes, &mut units);
        return Ok(("android_dex", units));
    }
    if ext == "js" || ext == "cjs" || ext == "mjs" {
        let text = String::from_utf8_lossy(&bytes);
        let cleaned = crate::js_deobf_unpack::deobfuscate_and_unpack_js(&text, None)
            .map(|r| r.cleaned_source)
            .unwrap_or_else(|_| text.into_owned());
        return Ok(("javascript", extract_source_units(&cleaned)));
    }
    if ext == "pyc" {
        let mut units = BTreeMap::new();
        let mut cur = Vec::new();
        for &b in bytes.iter().take(256 * 1024) {
            if b.is_ascii_graphic() || b == b' ' {
                cur.push(b);
            } else if cur.len() >= 4 {
                let s = String::from_utf8_lossy(&cur).into_owned();
                if units.len() < MAX_UNITS_PER_SIDE {
                    units.insert(
                        format!("const_{}", s.chars().take(32).collect::<String>()),
                        s,
                    );
                }
                cur.clear();
            } else {
                cur.clear();
            }
        }
        return Ok(("python_pyc", units));
    }
    if matches!(
        ext.as_str(),
        "c" | "h" | "cc" | "cpp" | "rs" | "cs" | "java" | "kt" | "go" | "py" | "txt"
    ) {
        let text = String::from_utf8_lossy(&bytes);
        return Ok(("source_code", extract_source_units(&text)));
    }
    if let Ok(obj) = object::File::parse(bytes.as_slice()) {
        let mut units = BTreeMap::new();
        for sym in obj.exports().into_iter().flatten().flatten() {
            if let object::NameOrOrdinal::Name(raw_nm) = sym.name() {
                let nm = String::from_utf8_lossy(raw_nm).into_owned();
                let addr = match sym.target() {
                    object::ExportTarget::Address { address } => address,
                    _ => 0,
                };
                if units.len() < MAX_UNITS_PER_SIDE {
                    units.insert(nm, format!("export addr=0x{addr:x}"));
                }
            }
        }
        for sym in obj.dynamic_symbols().chain(obj.symbols()) {
            if units.len() >= MAX_UNITS_PER_SIDE {
                break;
            }
            if let Ok(nm) = sym.name()
                && !nm.is_empty()
                && sym.size() > 0
            {
                units
                    .entry(nm.to_owned())
                    .or_insert_with(|| format!("symbol size={} kind={:?}", sym.size(), sym.kind()));
            }
        }
        return Ok(("native_binary", units));
    }
    let text = String::from_utf8_lossy(&bytes);
    Ok(("generic_text", extract_source_units(&text)))
}

fn render_diff_markdown(rep: &SemanticDiffReport) -> String {
    let mut out = format!(
        "# Semantic Patch Diff Report\n\n- Ecosystem: `{}`\n- Old units: `{}` · New units: `{}`\n- Added: `{}` · Removed: `{}` · Modified: `{}` · Unchanged: `{}`\n- Security-flagged changes: `{}`\n\n",
        rep.ecosystem,
        rep.old_units,
        rep.new_units,
        rep.added_count,
        rep.removed_count,
        rep.modified_count,
        rep.unchanged_count,
        rep.security_flagged_count
    );
    for c in &rep.changes {
        let tags = if c.security_tags.is_empty() {
            "-".to_owned()
        } else {
            c.security_tags.join(", ")
        };
        let _ = writeln!(
            out,
            "## `{}` (`{}`) — tags: `{tags}`\n\n```diff\n{}```\n",
            c.symbol, c.change_kind, c.unified_diff
        );
    }
    out
}

/// Perform AST-level semantic patch diff between two artifacts.
pub fn diff_artifacts_semantic(
    old_path: &Path,
    new_path: &Path,
    out_dir: Option<&Path>,
) -> Result<SemanticDiffReport> {
    let (eco_old, old_units) = extract_units_from_path(old_path)?;
    let (eco_new, new_units) = extract_units_from_path(new_path)?;
    let ecosystem = if eco_old == eco_new { eco_old } else { eco_new };

    let all_keys: BTreeSet<&String> = old_units.keys().chain(new_units.keys()).collect();
    let mut added_count = 0usize;
    let mut removed_count = 0usize;
    let mut modified_count = 0usize;
    let mut unchanged_count = 0usize;
    let mut security_flagged_count = 0usize;
    let mut changes = Vec::new();
    let mut full_patch = String::new();

    for key in all_keys {
        match (old_units.get(key), new_units.get(key)) {
            (None, Some(nb)) => {
                added_count += 1;
                let diff = unified_diff_simple(key, "", nb);
                let tags = classify_security_tags(&format!("{key}\n{diff}"));
                if !tags.is_empty() {
                    security_flagged_count += 1;
                }
                full_patch.push_str(&diff);
                if changes.len() < 256 {
                    changes.push(SemanticUnitDiff {
                        symbol: key.clone(),
                        change_kind: "added",
                        security_tags: tags,
                        unified_diff: diff,
                    });
                }
            }
            (Some(ob), None) => {
                removed_count += 1;
                let diff = unified_diff_simple(key, ob, "");
                let tags = classify_security_tags(&format!("{key}\n{diff}"));
                if !tags.is_empty() {
                    security_flagged_count += 1;
                }
                full_patch.push_str(&diff);
                if changes.len() < 256 {
                    changes.push(SemanticUnitDiff {
                        symbol: key.clone(),
                        change_kind: "removed",
                        security_tags: tags,
                        unified_diff: diff,
                    });
                }
            }
            (Some(ob), Some(nb)) if ob != nb => {
                modified_count += 1;
                let diff = unified_diff_simple(key, ob, nb);
                let tags = classify_security_tags(&format!("{key}\n{diff}"));
                if !tags.is_empty() {
                    security_flagged_count += 1;
                }
                full_patch.push_str(&diff);
                if changes.len() < 256 {
                    changes.push(SemanticUnitDiff {
                        symbol: key.clone(),
                        change_kind: "modified",
                        security_tags: tags,
                        unified_diff: diff,
                    });
                }
            }
            _ => {
                unchanged_count += 1;
            }
        }
    }

    let mut rep = SemanticDiffReport {
        status: "complete",
        ecosystem,
        old_units: old_units.len(),
        new_units: new_units.len(),
        added_count,
        removed_count,
        modified_count,
        unchanged_count,
        security_flagged_count,
        changes,
        written_files: Vec::new(),
    };

    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)?;
        let md_path = dir.join("SEMANTIC_PATCH_DIFF.md");
        let diff_path = dir.join("changes.diff");
        fs::write(&md_path, render_diff_markdown(&rep))?;
        fs::write(&diff_path, full_patch)?;
        rep.written_files.push(md_path.display().to_string());
        rep.written_files.push(diff_path.display().to_string());
    }
    Ok(rep)
}

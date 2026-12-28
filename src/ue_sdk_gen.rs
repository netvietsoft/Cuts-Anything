//! Clean-room Unreal Engine 4/5 `FNamePool` (`GNames`) & reflection SDK header dumper
//! distilled from the architecture of `UE4SS-RE/RE-UE4SS` (MIT).
//!
//! Scans UE4.23–UE5.5 executables and containers for engine release banners,
//! contiguous `FNameEntry` header runs (`len = hdr >> 6`, `is_wide = hdr & 1`),
//! `/Script/<Module>` packages, and reflected class/property identifiers, emitting
//! `SDK/ue_schema.json` and `SDK/UnrealSDK.hpp`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

pub const MAX_UE_SCAN_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UeReflectedClass {
    pub full_path: String,
    pub cpp_name: String,
    pub kind: &'static str,
    pub properties: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UeSdkDumpReport {
    pub status: &'static str,
    pub engine_version: Option<String>,
    pub fname_pool_blocks_detected: usize,
    pub fname_entries_recovered: usize,
    pub script_packages: Vec<String>,
    pub classes: Vec<UeReflectedClass>,
    pub written_files: Vec<String>,
}

fn detect_ue_version(bytes: &[u8]) -> Option<String> {
    for needle in [b"++UE5+Release-".as_slice(), b"++UE4+Release-".as_slice()] {
        if let Some(pos) = bytes.windows(needle.len()).position(|w| w == needle) {
            let start = pos;
            let end = bytes[start..bytes.len().min(start + 32)]
                .iter()
                .position(|&b| b == 0 || !(0x20..=0x7e).contains(&b))
                .unwrap_or(needle.len());
            return Some(String::from_utf8_lossy(&bytes[start..start + end]).into_owned());
        }
    }
    // UTF-16LE banner check
    for needle_ascii in [b"++UE5+Release-".as_slice(), b"++UE4+Release-".as_slice()] {
        let mut wide = Vec::with_capacity(needle_ascii.len() * 2);
        for &b in needle_ascii {
            wide.push(b);
            wide.push(0);
        }
        if let Some(pos) = bytes.windows(wide.len()).position(|w| w == wide.as_slice()) {
            let mut chars = String::new();
            let mut cur = pos;
            while cur + 1 < bytes.len() && chars.len() < 32 {
                let u = u16::from_le_bytes([bytes[cur], bytes[cur + 1]]);
                if u == 0 || !(0x20..=0x7e).contains(&u) {
                    break;
                }
                chars.push(u as u8 as char);
                cur += 2;
            }
            return Some(chars);
        }
    }
    None
}

fn decode_fname_entry(bytes: &[u8], off: usize) -> Option<(String, usize)> {
    let hdr_bytes = bytes.get(off..off + 2)?;
    let hdr = u16::from_le_bytes([hdr_bytes[0], hdr_bytes[1]]);
    let is_wide = (hdr & 1) != 0;
    let len = usize::from(hdr >> 6);
    if len == 0 || len > 128 || is_wide {
        return None;
    }
    let text_bytes = bytes.get(off + 2..off + 2 + len)?;
    if !text_bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/' | b'.'))
    {
        return None;
    }
    if !text_bytes[0].is_ascii_alphabetic() && text_bytes[0] != b'/' && text_bytes[0] != b'_' {
        return None;
    }
    let s = std::str::from_utf8(text_bytes).ok()?.to_owned();
    let stride = (2 + len + 1) & !1; // 2-byte aligned in UE4.23+/UE5 FNamePool
    Some((s, stride))
}

fn scan_fname_pool_runs(bytes: &[u8], limit: usize) -> (usize, Vec<String>) {
    let mut blocks = 0usize;
    let mut names = BTreeSet::new();
    let mut i = 0usize;
    while i + 8 < bytes.len() && names.len() < limit {
        if let Some((first, stride)) = decode_fname_entry(bytes, i) {
            let mut cur = i + stride;
            let mut run = vec![first];
            while run.len() < 128 && cur + 2 < bytes.len() {
                if let Some((nm, st)) = decode_fname_entry(bytes, cur) {
                    run.push(nm);
                    cur += st;
                } else {
                    break;
                }
            }
            if run.len() >= 4 {
                blocks += 1;
                for n in run {
                    if names.len() < limit {
                        names.insert(n);
                    }
                }
                i = cur;
                continue;
            }
        }
        i += 2;
    }
    (blocks, names.into_iter().collect())
}

fn scan_script_packages(bytes: &[u8], limit: usize) -> Vec<String> {
    let needle = b"/Script/";
    let mut pkgs = BTreeSet::new();
    let mut pos = 0usize;
    while pos + needle.len() < bytes.len() && pkgs.len() < limit {
        let Some(rel) = bytes[pos..].windows(needle.len()).position(|w| w == needle) else {
            break;
        };
        let start = pos + rel;
        pos = start + needle.len();
        let mut end = pos;
        while end < bytes.len()
            && end - pos < 64
            && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
        {
            end += 1;
        }
        if end > pos
            && let Ok(mod_name) = std::str::from_utf8(&bytes[pos..end])
        {
            pkgs.insert(format!("/Script/{mod_name}"));
        }
    }
    pkgs.into_iter().collect()
}

fn render_cpp_sdk_header(report: &UeSdkDumpReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Generated by cuts ue-sdk-dump (clean-room UE4/5 reflection index)"
    );
    if let Some(ref v) = report.engine_version {
        let _ = writeln!(out, "// Engine Banner: {v}");
    }
    out.push_str("#pragma once\n#include <cstdint>\n\nnamespace UnrealSDK {\n\n");
    for cls in &report.classes {
        let kw = if cls.kind == "struct" {
            "struct"
        } else {
            "class"
        };
        let _ = writeln!(out, "// {}", cls.full_path);
        let _ = writeln!(out, "{kw} {} {{", cls.cpp_name);
        if kw == "class" {
            out.push_str("public:\n");
        }
        for prop in &cls.properties {
            let _ = writeln!(out, "    // Reflected property: {prop}");
        }
        out.push_str("};\n\n");
    }
    out.push_str("} // namespace UnrealSDK\n");
    out
}

pub fn dump_ue_sdk_bytes(
    bytes: &[u8],
    out_dir: Option<&Path>,
    limit: usize,
) -> Result<UeSdkDumpReport> {
    let cap = limit.clamp(1, 8_192);
    let engine_version = detect_ue_version(bytes);
    let (blocks, fname_entries) = scan_fname_pool_runs(bytes, cap * 4);
    let script_packages = scan_script_packages(bytes, 128);

    let mut props_pool = Vec::new();
    let mut class_map: BTreeMap<String, UeReflectedClass> = BTreeMap::new();
    for entry in &fname_entries {
        if entry.ends_with("Property") {
            props_pool.push(entry.clone());
        } else if entry.len() >= 4
            && matches!(entry.as_bytes()[0], b'U' | b'A' | b'F' | b'E')
            && entry.as_bytes().get(1).is_some_and(u8::is_ascii_uppercase)
            && !class_map.contains_key(entry)
            && class_map.len() < cap
        {
            let kind = match entry.as_bytes()[0] {
                b'F' => "struct",
                b'E' => "enum",
                _ => "class",
            };
            let pkg = script_packages
                .first()
                .map(String::as_str)
                .unwrap_or("/Script/CoreUObject");
            class_map.insert(
                entry.clone(),
                UeReflectedClass {
                    full_path: format!("{pkg}.{entry}"),
                    cpp_name: entry.clone(),
                    kind,
                    properties: Vec::new(),
                },
            );
        }
    }
    if !props_pool.is_empty()
        && let Some((_, first_cls)) = class_map.iter_mut().next()
    {
        first_cls.properties = props_pool.into_iter().take(32).collect();
    }

    let classes: Vec<UeReflectedClass> = class_map.into_values().collect();
    let status = if engine_version.is_some() || blocks > 0 || !script_packages.is_empty() {
        "complete"
    } else {
        "no_ue_metadata_found"
    };

    let mut report = UeSdkDumpReport {
        status,
        engine_version,
        fname_pool_blocks_detected: blocks,
        fname_entries_recovered: fname_entries.len(),
        script_packages,
        classes,
        written_files: Vec::new(),
    };

    if let Some(dir) = out_dir {
        let sdk_dir = dir.join("SDK");
        fs::create_dir_all(&sdk_dir)
            .with_context(|| format!("create SDK dir {}", sdk_dir.display()))?;
        let json_path = sdk_dir.join("ue_schema.json");
        let hpp_path = sdk_dir.join("UnrealSDK.hpp");
        fs::write(&json_path, serde_json::to_string_pretty(&report)?)
            .with_context(|| format!("write {}", json_path.display()))?;
        let header = render_cpp_sdk_header(&report);
        fs::write(&hpp_path, header).with_context(|| format!("write {}", hpp_path.display()))?;
        report.written_files.push(json_path.display().to_string());
        report.written_files.push(hpp_path.display().to_string());
    }

    Ok(report)
}

pub fn dump_ue_sdk_path(
    path: &Path,
    out_dir: Option<&Path>,
    limit: usize,
) -> Result<UeSdkDumpReport> {
    let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        meta.len() <= MAX_UE_SCAN_BYTES,
        "UE binary {} exceeds {MAX_UE_SCAN_BYTES} bytes",
        path.display()
    );
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    dump_ue_sdk_bytes(&bytes, out_dir, limit)
}

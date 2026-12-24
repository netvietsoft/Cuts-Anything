//! Electron ASAR archive parser and bounded entry extractor.
//!
//! Layout:
//! - Bytes `0..4`: Chromium Pickle outer size (`4` LE)
//! - Bytes `4..8`: aligned header pickle size (`header_size` LE)
//! - Bytes `8..12`: header pickle payload size
//! - Bytes `12..16`: JSON string length (`json_len` LE)
//! - Bytes `16..16+json_len`: UTF-8 JSON `{"files": { ... }}`
//! - Data region begins at `8 + header_size`.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_ASAR_HEADER_BYTES: usize = 64 * 1024 * 1024;
const MAX_ASAR_ENTRIES: usize = 250_000;
const MAX_ASAR_DEPTH: usize = 64;

#[derive(Debug, Clone, Serialize)]
pub struct AsarEntry {
    pub index: usize,
    pub path: String,
    pub size: u64,
    pub offset: Option<u64>,
    pub file_offset: Option<u64>,
    pub executable: bool,
    pub unpacked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AsarReport {
    pub status: &'static str,
    pub header_size: u64,
    pub data_base_offset: u64,
    pub total_entries: usize,
    pub unpacked_entries: usize,
    pub offset: usize,
    pub entries: Vec<AsarEntry>,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IntegrityBlock {
    #[serde(default)]
    hash: Option<String>,
}

/// Fast header probe without reading the entire JSON directory.
pub fn has_magic(head: &[u8]) -> bool {
    if head.len() < 18 {
        return false;
    }
    let outer_size = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let header_size = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
    let inner_payload = u32::from_le_bytes([head[8], head[9], head[10], head[11]]);
    let json_len = u32::from_le_bytes([head[12], head[13], head[14], head[15]]);
    if outer_size != 4
        || header_size < 16
        || (header_size as usize) > MAX_ASAR_HEADER_BYTES
        || inner_payload < 4
        || json_len < 10
        || json_len > inner_payload
        || inner_payload > header_size
    {
        return false;
    }
    let prefix = std::str::from_utf8(&head[16..head.len().min(36)]).unwrap_or("");
    let trimmed = prefix.trim_start();
    trimmed.starts_with("{\"files\"")
}

struct ParsedAsar {
    header_size: u64,
    data_base_offset: u64,
    entries: Vec<AsarEntry>,
    unpacked_entries: usize,
}

fn parse_asar_directory(file: &mut File, file_len: u64) -> Result<ParsedAsar> {
    file.seek(SeekFrom::Start(0))?;
    let mut prefix = [0_u8; 16];
    file.read_exact(&mut prefix)
        .context("reading Electron ASAR pickle header")?;
    let outer_size = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
    let header_size = u64::from(u32::from_le_bytes([
        prefix[4], prefix[5], prefix[6], prefix[7],
    ]));
    let inner_payload = u64::from(u32::from_le_bytes([
        prefix[8], prefix[9], prefix[10], prefix[11],
    ]));
    let json_len = u64::from(u32::from_le_bytes([
        prefix[12], prefix[13], prefix[14], prefix[15],
    ]));
    ensure!(outer_size == 4, "invalid ASAR outer pickle size");
    ensure!(
        header_size >= 16
            && header_size <= MAX_ASAR_HEADER_BYTES as u64
            && inner_payload <= header_size
            && json_len >= 10
            && json_len <= inner_payload,
        "invalid ASAR header dimensions"
    );
    let data_base_offset = 8_u64
        .checked_add(header_size)
        .filter(|&o| o <= file_len)
        .context("ASAR header extends beyond end of file")?;
    ensure!(
        16_u64 + json_len <= file_len,
        "ASAR JSON directory extends beyond file"
    );

    let mut json_buf = vec![0_u8; json_len as usize];
    file.read_exact(&mut json_buf)
        .context("reading ASAR JSON directory")?;
    let root: Value = serde_json::from_slice(&json_buf).context("parsing ASAR JSON tree")?;
    let files_obj = root
        .get("files")
        .and_then(|v| v.as_object())
        .context("ASAR root JSON missing 'files' object")?;

    let mut entries = Vec::new();
    let mut unpacked_entries = 0usize;
    let mut stack: Vec<(String, &serde_json::Map<String, Value>, usize)> =
        vec![(String::new(), files_obj, 0)];

    while let Some((dir_prefix, map, depth)) = stack.pop() {
        ensure!(
            depth <= MAX_ASAR_DEPTH,
            "ASAR directory nesting exceeds limit"
        );
        let ordered: BTreeMap<&String, &Value> = map.iter().collect();
        // Push children in reverse when popping to preserve lexicographical tree order.
        let mut child_dirs = Vec::new();
        for (name, node) in ordered {
            ensure!(
                !name.is_empty() && !name.contains('/') && !name.contains('\\') && name != "..",
                "invalid ASAR entry component '{name}'"
            );
            let rel_path = if dir_prefix.is_empty() {
                name.clone()
            } else {
                format!("{dir_prefix}/{name}")
            };
            if let Some(sub) = node.get("files").and_then(|v| v.as_object()) {
                child_dirs.push((rel_path, sub, depth + 1));
                continue;
            }
            ensure!(
                entries.len() < MAX_ASAR_ENTRIES,
                "ASAR entry count exceeds limit"
            );
            let size = node
                .get("size")
                .and_then(|v| v.as_u64())
                .with_context(|| format!("ASAR entry '{rel_path}' missing size"))?;
            let unpacked = node
                .get("unpacked")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let executable = node
                .get("executable")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let sha256 = node
                .get("integrity")
                .and_then(|v| serde_json::from_value::<IntegrityBlock>(v.clone()).ok())
                .and_then(|b| b.hash);

            let (offset, file_offset) = if unpacked {
                unpacked_entries += 1;
                (None, None)
            } else {
                let off = match node.get("offset") {
                    Some(Value::String(s)) => s
                        .parse::<u64>()
                        .with_context(|| format!("invalid ASAR string offset on '{rel_path}'"))?,
                    Some(Value::Number(n)) => n
                        .as_u64()
                        .with_context(|| format!("invalid ASAR numeric offset on '{rel_path}'"))?,
                    _ => bail!("ASAR packed entry '{rel_path}' missing offset"),
                };
                let abs = data_base_offset
                    .checked_add(off)
                    .context("ASAR file offset overflow")?;
                let end = abs
                    .checked_add(size)
                    .context("ASAR entry end offset overflow")?;
                ensure!(
                    end <= file_len,
                    "ASAR entry '{rel_path}' extends past end of file ({end} > {file_len})"
                );
                (Some(off), Some(abs))
            };

            let index = entries.len();
            entries.push(AsarEntry {
                index,
                path: rel_path,
                size,
                offset,
                file_offset,
                executable,
                unpacked,
                sha256,
            });
        }
        for d in child_dirs.into_iter().rev() {
            stack.push(d);
        }
    }

    Ok(ParsedAsar {
        header_size,
        data_base_offset,
        entries,
        unpacked_entries,
    })
}

pub fn inspect_file(file: &mut File, file_len: u64, offset: usize, limit: usize) -> AsarReport {
    match parse_asar_directory(file, file_len) {
        Ok(parsed) => {
            let total = parsed.entries.len();
            let capped_limit = limit.max(1).min(1000);
            let end = offset.saturating_add(capped_limit).min(total);
            let entries = if offset < end {
                parsed.entries[offset..end].to_vec()
            } else {
                Vec::new()
            };
            AsarReport {
                status: "complete",
                header_size: parsed.header_size,
                data_base_offset: parsed.data_base_offset,
                total_entries: total,
                unpacked_entries: parsed.unpacked_entries,
                offset,
                entries,
                has_more: end < total,
                next_offset: (end < total).then_some(end),
                message: None,
            }
        }
        Err(error) => AsarReport {
            status: "failed",
            header_size: 0,
            data_base_offset: 0,
            total_entries: 0,
            unpacked_entries: 0,
            offset,
            entries: Vec::new(),
            has_more: false,
            next_offset: None,
            message: Some(format!("{error:#}")),
        },
    }
}

pub fn extract_entry(
    file: &mut File,
    file_len: u64,
    selector: &str,
    max_bytes: u64,
    out: &mut dyn Write,
) -> Result<AsarEntry> {
    let parsed = parse_asar_directory(file, file_len)?;
    let entry = if let Ok(idx) = selector.parse::<usize>() {
        parsed
            .entries
            .get(idx)
            .cloned()
            .with_context(|| format!("ASAR entry index {idx} out of range"))?
    } else {
        let norm = selector.trim_start_matches('/');
        parsed
            .entries
            .into_iter()
            .find(|e| e.path == norm)
            .with_context(|| format!("ASAR entry '{selector}' not found"))?
    };

    let Some(abs_offset) = entry.file_offset else {
        bail!(
            "ASAR entry '{}' is marked 'unpacked' and resides outside the archive in app.asar.unpacked",
            entry.path
        );
    };
    ensure!(
        entry.size <= max_bytes,
        "ASAR entry '{}' ({} bytes) exceeds materialization limit ({max_bytes} bytes)",
        entry.path,
        entry.size
    );

    file.seek(SeekFrom::Start(abs_offset))?;
    let mut remaining = entry.size;
    let mut buf = [0_u8; 32 * 1024];
    while remaining > 0 {
        let chunk = (remaining as usize).min(buf.len());
        file.read_exact(&mut buf[..chunk])?;
        out.write_all(&buf[..chunk])?;
        remaining -= chunk as u64;
    }
    Ok(entry)
}

#[derive(Debug, Clone, Serialize)]
pub struct AsarExtractReport {
    pub status: &'static str,
    pub total_entries: usize,
    pub extracted_entries: usize,
    pub skipped_vendor_entries: usize,
    pub unpacked_copied: usize,
    pub bytes_written: u64,
    #[serde(default)]
    pub written_files: Vec<String>,
}

pub const MAX_ASAR_TOTAL_EXTRACT_BYTES: u64 = 512 * 1024 * 1024;

pub fn is_vendor_bloat_path(rel_path: &str, size: u64) -> bool {
    let low = rel_path.to_ascii_lowercase().replace('\\', "/");
    low.contains("node_modules/")
        || low.contains("monaco-editor/")
        || low.contains("monaco.")
        || low.contains("/monaco/")
        || (low.ends_with(".min.js") && size > 2 * 1024 * 1024)
        || (low.ends_with(".map") && size > 4 * 1024 * 1024)
}

fn safe_asar_rel_path(raw: &str) -> Option<std::path::PathBuf> {
    let norm = raw.replace('\\', "/");
    let mut out = std::path::PathBuf::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains(':') {
            return None;
        }
        let p = std::path::Path::new(seg);
        if !p
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            return None;
        }
        out.push(seg);
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

/// Extract an Electron `app.asar` (optionally from inside a Windows installer `.exe`/`.7z`)
/// to `out_dir`, merging sibling `app.asar.unpacked/` when present and enforcing safe paths.
pub fn extract_asar_to_dir(
    input: &std::path::Path,
    out_dir: &std::path::Path,
    app_only: bool,
) -> Result<AsarExtractReport> {
    let _td;
    let asar_path = if !is_asar_file(input)
        && let Ok(vc) = crate::desktop_installer::VirtualDesktopContainer::open(input)
        && let Some(hit) = vc
            .entries
            .iter()
            .find(|e| e.virtual_path.to_ascii_lowercase().ends_with("app.asar"))
        && let Ok(bytes) = vc.read_entry(&hit.virtual_path)
    {
        let td = crate::oss_resolver::create_scoped_temp_dir("asar_from_installer")?;
        let p = td.path().join("app.asar");
        std::fs::write(&p, bytes)?;
        _td = Some(td);
        p
    } else {
        _td = None;
        input.to_path_buf()
    };

    let mut file =
        File::open(&asar_path).with_context(|| format!("open {}", asar_path.display()))?;
    let file_len = file.metadata()?.len();
    let parsed = parse_asar_directory(&mut file, file_len)?;
    std::fs::create_dir_all(out_dir)?;

    let unpacked_dir = asar_path.with_extension("asar.unpacked");
    let mut extracted_entries = 0usize;
    let mut skipped_vendor_entries = 0usize;
    let mut unpacked_copied = 0usize;
    let mut bytes_written = 0u64;
    let mut written_files = Vec::new();

    for entry in &parsed.entries {
        if app_only && is_vendor_bloat_path(&entry.path, entry.size) {
            skipped_vendor_entries += 1;
            continue;
        }
        let Some(rel) = safe_asar_rel_path(&entry.path) else {
            continue;
        };
        if bytes_written.saturating_add(entry.size) > MAX_ASAR_TOTAL_EXTRACT_BYTES {
            break;
        }
        let dst = out_dir.join(&rel);
        if entry.unpacked {
            let src_unpacked = unpacked_dir.join(&rel);
            if src_unpacked.is_file() {
                if let Some(p) = dst.parent() {
                    std::fs::create_dir_all(p)?;
                }
                let copied = std::fs::copy(&src_unpacked, &dst)?;
                bytes_written = bytes_written.saturating_add(copied);
                unpacked_copied += 1;
                extracted_entries += 1;
                written_files.push(rel.to_string_lossy().replace('\\', "/"));
            }
            continue;
        }
        let Some(abs_offset) = entry.file_offset else {
            continue;
        };
        if let Some(p) = dst.parent() {
            std::fs::create_dir_all(p)?;
        }
        file.seek(SeekFrom::Start(abs_offset))?;
        let mut out_f = File::create(&dst)?;
        let mut remaining = entry.size;
        let mut buf = [0_u8; 32 * 1024];
        while remaining > 0 {
            let chunk = (remaining as usize).min(buf.len());
            file.read_exact(&mut buf[..chunk])?;
            out_f.write_all(&buf[..chunk])?;
            remaining -= chunk as u64;
        }
        bytes_written = bytes_written.saturating_add(entry.size);
        extracted_entries += 1;
        written_files.push(rel.to_string_lossy().replace('\\', "/"));
    }

    Ok(AsarExtractReport {
        status: "complete",
        total_entries: parsed.entries.len(),
        extracted_entries,
        skipped_vendor_entries,
        unpacked_copied,
        bytes_written,
        written_files,
    })
}

pub fn is_asar_file(path: &std::path::Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut h = [0u8; 32];
    let Ok(n) = f.read(&mut h) else {
        return false;
    };
    has_magic(&h[..n])
}

/// Read JS/TS/JSON/HTML source entries from an ASAR archive in RAM, prioritizing author code
/// ahead of vendor bloat so large `monaco-editor` packages never starve scanning budgets.
pub fn read_asar_text_files(
    path: &std::path::Path,
    app_only: bool,
    max_total_bytes: usize,
    max_files: usize,
) -> Result<Vec<(String, String)>> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let parsed = parse_asar_directory(&mut f, len)?;
    let mut cands: Vec<&AsarEntry> = parsed
        .entries
        .iter()
        .filter(|e| {
            if e.unpacked {
                return false;
            }
            let low = e.path.to_ascii_lowercase();
            let is_text = low.ends_with(".js")
                || low.ends_with(".mjs")
                || low.ends_with(".cjs")
                || low.ends_with(".jsx")
                || low.ends_with(".ts")
                || low.ends_with(".tsx")
                || low.ends_with(".vue");
            is_text && (!app_only || !is_vendor_bloat_path(&e.path, e.size))
        })
        .collect();
    // Prioritize author source trees (`src/`, `app/`, `electron/`, `preload`, `main`, `renderer`)
    cands.sort_by_key(|e| {
        let low = e.path.to_ascii_lowercase();
        let prio = if low.starts_with("src/")
            || low.starts_with("electron/")
            || low.starts_with("app/")
            || low.contains("main.")
            || low.contains("preload.")
        {
            0u8
        } else if low.contains("renderer") || low.contains("assets/") {
            1
        } else if is_vendor_bloat_path(&e.path, e.size) {
            3
        } else {
            2
        };
        (prio, e.size)
    });

    let mut out = Vec::new();
    let mut total = 0usize;
    for entry in cands {
        if out.len() >= max_files {
            break;
        }
        if entry.size as usize > max_total_bytes.saturating_sub(total) {
            continue;
        }
        let Some(abs_off) = entry.file_offset else {
            continue;
        };
        f.seek(SeekFrom::Start(abs_off))?;
        let mut buf = vec![0u8; entry.size as usize];
        if f.read_exact(&mut buf).is_ok() {
            total += buf.len();
            out.push((
                entry.path.clone(),
                String::from_utf8_lossy(&buf).into_owned(),
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) fn build_sample_asar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut data_buf = Vec::new();
    let mut root_map = serde_json::Map::new();
    for (name, bytes) in files {
        let off = data_buf.len();
        data_buf.extend_from_slice(bytes);
        let mut node = serde_json::Map::new();
        node.insert("size".to_owned(), Value::from(bytes.len() as u64));
        node.insert("offset".to_owned(), Value::String(off.to_string()));
        root_map.insert((*name).to_owned(), Value::Object(node));
    }
    let mut top = serde_json::Map::new();
    top.insert("files".to_owned(), Value::Object(root_map));
    let json = serde_json::to_vec(&Value::Object(top)).unwrap();
    let pad = (4 - (json.len() % 4)) % 4;
    let inner_payload = 4 + json.len() + pad;
    let header_size = 4 + inner_payload;
    let mut archive = Vec::new();
    archive.extend_from_slice(&4u32.to_le_bytes());
    archive.extend_from_slice(&(header_size as u32).to_le_bytes());
    archive.extend_from_slice(&(inner_payload as u32).to_le_bytes());
    archive.extend_from_slice(&(json.len() as u32).to_le_bytes());
    archive.extend_from_slice(&json);
    archive.resize(archive.len() + pad, 0);
    archive.extend_from_slice(&data_buf);
    archive
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn asar_roundtrip_inspect_and_extract() {
        let main_js = b"console.log('cuts anything electron');\n";
        let pkg = br#"{"name":"demo","main":"main.js"}"#;
        let bytes = build_sample_asar(&[("main.js", main_js), ("package.json", pkg)]);
        assert!(has_magic(&bytes));

        let tmp_dir = std::env::temp_dir().join("cuts_asar_unit");
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path = tmp_dir.join("app.asar");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&bytes).unwrap();
        drop(f);

        let mut rf = File::open(&path).unwrap();
        let len = rf.metadata().unwrap().len();
        let rep = inspect_file(&mut rf, len, 0, 10);
        assert_eq!(rep.status, "complete");
        assert_eq!(rep.total_entries, 2);
        assert_eq!(rep.entries[0].path, "main.js");
        assert_eq!(rep.entries[1].path, "package.json");

        let mut extracted = Vec::new();
        extract_entry(&mut rf, len, "package.json", 1024, &mut extracted).unwrap();
        assert_eq!(extracted.as_slice(), pkg);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}

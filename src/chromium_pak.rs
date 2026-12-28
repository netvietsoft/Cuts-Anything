//! Chromium / Electron `DataPack` (`resources.pak`, `chrome_*.pak`) v4 & v5 parser & unpacker.
//!
//! Format specification:
//! - v4: `version: u32 (4)`, `resource_count: u32`, `encoding: u8`,
//!       followed by `resource_count + 1` entries of `(id: u16, file_offset: u32)`.
//! - v5: `version: u32 (5)`, `encoding: u8`, `padding: [u8; 3]`,
//!       `resource_count: u16`, `alias_count: u16`,
//!       followed by `resource_count + 1` entries of `(id: u16, file_offset: u32)`
//!       and `alias_count` entries of `(resource_id: u16, entry_index: u16)`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls. Bounded allocations.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

const MAX_PAK_BYTES: usize = 256 * 1024 * 1024;
const MAX_PAK_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChromiumPakEntry {
    pub resource_id: u16,
    pub offset: u32,
    pub size: usize,
    pub guessed_ext: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias_of: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChromiumPakReport {
    pub status: &'static str,
    pub version: u32,
    pub encoding: u8,
    pub resource_count: usize,
    pub alias_count: usize,
    pub exported_count: usize,
    pub entries: Vec<ChromiumPakEntry>,
}

pub fn has_pak_header(bytes: &[u8]) -> bool {
    if bytes.len() < 16 {
        return false;
    }
    let ver = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    match ver {
        4 => {
            let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
            let enc = bytes[8];
            count > 0 && count <= MAX_PAK_ENTRIES && enc <= 3 && 9 + (count + 1) * 6 <= bytes.len()
        }
        5 => {
            let enc = bytes[4];
            let count = u16::from_le_bytes([bytes[8], bytes[9]]) as usize;
            let aliases = u16::from_le_bytes([bytes[10], bytes[11]]) as usize;
            count > 0 && enc <= 3 && 12 + (count + 1) * 6 + aliases * 4 <= bytes.len()
        }
        _ => false,
    }
}

fn guess_extension(data: &[u8]) -> &'static str {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        "webp"
    } else if data.starts_with(b"\xff\xd8\xff") {
        "jpg"
    } else if data.starts_with(b"GIF8") {
        "gif"
    } else if data.starts_with(b"wOF2") {
        "woff2"
    } else if data.starts_with(b"wOFF") {
        "woff"
    } else if data.starts_with(b"\x1f\x8b") {
        "gz"
    } else {
        let trim = data
            .iter()
            .copied()
            .skip_while(|b| b.is_ascii_whitespace())
            .take(64)
            .collect::<Vec<_>>();
        let s = String::from_utf8_lossy(&trim).to_ascii_lowercase();
        if s.starts_with("<!doctype html") || s.starts_with("<html") {
            "html"
        } else if s.starts_with("<svg") {
            "svg"
        } else if s.starts_with("<?xml") {
            "xml"
        } else if s.starts_with('{') || s.starts_with('[') {
            "json"
        } else if s.contains("function(") || s.contains("const ") || s.contains("\"use strict\"") {
            "js"
        } else if s.contains(":root") || s.contains("@media") || s.contains("display:") {
            "css"
        } else {
            "bin"
        }
    }
}

pub fn parse_pak_bytes(
    bytes: &[u8],
    output_dir: Option<&Path>,
    limit: usize,
) -> Result<ChromiumPakReport> {
    ensure!(
        bytes.len() <= MAX_PAK_BYTES,
        "Chromium pak exceeds 256 MiB limit"
    );
    ensure!(bytes.len() >= 12, "truncated Chromium DataPack header");
    let version = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let (encoding, count, alias_count, table_off) = match version {
        4 => {
            let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
            let enc = bytes[8];
            (enc, count, 0usize, 9usize)
        }
        5 => {
            let enc = bytes[4];
            let count = u16::from_le_bytes([bytes[8], bytes[9]]) as usize;
            let aliases = u16::from_le_bytes([bytes[10], bytes[11]]) as usize;
            (enc, count, aliases, 12usize)
        }
        other => bail!("unsupported Chromium DataPack version {other} (expected 4 or 5)"),
    };
    ensure!(
        count <= MAX_PAK_ENTRIES,
        "DataPack resource_count out of bounds"
    );
    let index_bytes = (count + 1)
        .checked_mul(6)
        .context("DataPack index overflow")?;
    let alias_bytes = alias_count
        .checked_mul(4)
        .context("DataPack alias overflow")?;
    let data_start = table_off
        .checked_add(index_bytes)
        .and_then(|v| v.checked_add(alias_bytes))
        .context("DataPack table overflow")?;
    ensure!(
        data_start <= bytes.len(),
        "truncated Chromium DataPack index table"
    );

    let mut raw_entries = Vec::with_capacity(count + 1);
    for i in 0..=count {
        let p = table_off + i * 6;
        let id = u16::from_le_bytes([bytes[p], bytes[p + 1]]);
        let off = u32::from_le_bytes([bytes[p + 2], bytes[p + 3], bytes[p + 4], bytes[p + 5]]);
        raw_entries.push((id, off));
    }

    if let Some(dir) = output_dir {
        fs::create_dir_all(dir)?;
    }
    let cap = if limit == 0 { count } else { limit.min(count) };
    let mut entries = Vec::with_capacity(cap);
    let mut exported_count = 0usize;

    for i in 0..cap {
        let (id, off) = raw_entries[i];
        let next_off = raw_entries[i + 1].1;
        let start = off as usize;
        let end = next_off as usize;
        if end < start || end > bytes.len() {
            continue;
        }
        let payload = &bytes[start..end];
        let ext = guess_extension(payload);
        let output_path = if let Some(dir) = output_dir {
            let dest = dir.join(format!("res_{id:05}.{ext}"));
            fs::write(&dest, payload)?;
            exported_count += 1;
            Some(dest.display().to_string())
        } else {
            None
        };
        entries.push(ChromiumPakEntry {
            resource_id: id,
            offset: off,
            size: payload.len(),
            guessed_ext: ext,
            alias_of: None,
            output_path,
        });
    }

    let alias_base = table_off + index_bytes;
    for a in 0..alias_count.min(limit.max(alias_count)) {
        if entries.len() >= cap + alias_count.min(256) {
            break;
        }
        let p = alias_base + a * 4;
        if p + 4 > bytes.len() {
            break;
        }
        let alias_id = u16::from_le_bytes([bytes[p], bytes[p + 1]]);
        let entry_idx = u16::from_le_bytes([bytes[p + 2], bytes[p + 3]]) as usize;
        let target_id = raw_entries.get(entry_idx).map(|(tid, _)| *tid);
        entries.push(ChromiumPakEntry {
            resource_id: alias_id,
            offset: raw_entries.get(entry_idx).map(|(_, o)| *o).unwrap_or(0),
            size: 0,
            guessed_ext: "alias",
            alias_of: target_id,
            output_path: None,
        });
    }

    Ok(ChromiumPakReport {
        status: "complete",
        version,
        encoding,
        resource_count: count,
        alias_count,
        exported_count,
        entries,
    })
}

pub fn unpack_pak_path(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
) -> Result<ChromiumPakReport> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    parse_pak_bytes(&bytes, output_dir, limit)
}

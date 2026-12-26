//! Chromium / Electron DataPack (`.pak` v4 & v5) Inspector & Unpacker (`src/chromium_pak.rs`, Wave W4).
//!
//! Parses official Chromium `ui/base/resource/data_pack.cc` v4 and v5 binary containers,
//! detects embedded MIME/file types (`html`, `js`, `css`, `png`, `webp`, `svg`, `json`, `woff2`),
//! transparently decompresses gzip/brotli resources, and unpacks clean assets to disk.
//! 100% pure safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

pub const MAX_PAK_BYTES: usize = 256 * 1024 * 1024;
const MAX_PAK_RESOURCES: usize = 131_072;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChromiumPakEntry {
    pub resource_id: u16,
    pub offset: u32,
    pub size: u32,
    pub kind: String,
    pub compressed: Option<String>,
    pub is_alias: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChromiumPakReport {
    pub status: &'static str,
    pub version: u32,
    pub encoding: u8,
    pub resource_count: usize,
    pub alias_count: usize,
    pub extracted_count: usize,
    pub by_kind: BTreeMap<String, usize>,
    pub entries: Vec<ChromiumPakEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
}

/// Fast header-only probe for `cuts inspect` (works on prefix buffer + total `file_len`).
pub fn has_chromium_pak_header(bytes: &[u8], file_len: u64) -> bool {
    if bytes.len() < 18 || file_len < 18 {
        return false;
    }
    let total = file_len as usize;
    let version = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    match version {
        4 => {
            let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
            let encoding = bytes[8];
            let table_end = 9usize.saturating_add((count + 1).saturating_mul(6));
            let first_off =
                u32::from_le_bytes([bytes[11], bytes[12], bytes[13], bytes[14]]) as usize;
            encoding <= 3
                && count > 0
                && count <= MAX_PAK_RESOURCES
                && table_end <= total
                && first_off >= table_end
                && first_off <= total
        }
        5 => {
            let encoding = bytes[4];
            let pad_ok = bytes[5] == 0 && bytes[6] == 0 && bytes[7] == 0;
            let res_count = u16::from_le_bytes([bytes[8], bytes[9]]) as usize;
            let alias_count = u16::from_le_bytes([bytes[10], bytes[11]]) as usize;
            let table_end = 12usize
                .saturating_add((res_count + 1).saturating_mul(6))
                .saturating_add(alias_count.saturating_mul(4));
            let first_off =
                u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]) as usize;
            encoding <= 3
                && pad_ok
                && res_count > 0
                && res_count <= MAX_PAK_RESOURCES
                && table_end <= total
                && first_off >= table_end
                && first_off <= total
        }
        _ => false,
    }
}

/// Fast magic check for Chromium DataPack v4 / v5 files.
pub fn has_chromium_pak_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 18 {
        return false;
    }
    let version = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    match version {
        4 => {
            let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
            let encoding = bytes[8];
            let table_end = 9usize.saturating_add((count + 1).saturating_mul(6));
            encoding <= 3 && count > 0 && count <= MAX_PAK_RESOURCES && table_end <= bytes.len()
                && {
                    let first_off =
                        u32::from_le_bytes([bytes[11], bytes[12], bytes[13], bytes[14]]) as usize;
                    let last_off_pos = 9 + count * 6 + 2;
                    let last_off = u32::from_le_bytes([
                        bytes[last_off_pos],
                        bytes[last_off_pos + 1],
                        bytes[last_off_pos + 2],
                        bytes[last_off_pos + 3],
                    ]) as usize;
                    first_off >= table_end && last_off <= bytes.len() && last_off >= first_off
                }
        }
        5 => {
            let encoding = bytes[4];
            let res_count = u16::from_le_bytes([bytes[8], bytes[9]]) as usize;
            let alias_count = u16::from_le_bytes([bytes[10], bytes[11]]) as usize;
            let table_end = 12usize
                .saturating_add((res_count + 1).saturating_mul(6))
                .saturating_add(alias_count.saturating_mul(4));
            encoding <= 3
                && res_count > 0
                && res_count <= MAX_PAK_RESOURCES
                && table_end <= bytes.len()
                && {
                    let first_off =
                        u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]) as usize;
                    let sentinel_pos = 12 + res_count * 6 + 2;
                    let last_off = u32::from_le_bytes([
                        bytes[sentinel_pos],
                        bytes[sentinel_pos + 1],
                        bytes[sentinel_pos + 2],
                        bytes[sentinel_pos + 3],
                    ]) as usize;
                    first_off >= table_end && last_off <= bytes.len() && last_off >= first_off
                }
        }
        _ => false,
    }
}

fn sniff_pak_payload_kind(raw: &[u8]) -> (&'static str, Option<&'static str>, Option<Vec<u8>>) {
    if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
        let mut dec = Vec::new();
        let gz = flate2::read::GzDecoder::new(raw);
        if gz.take(8 * 1024 * 1024).read_to_end(&mut dec).is_ok() && !dec.is_empty() {
            let (inner_kind, _, _) = sniff_pak_payload_kind(&dec);
            return (inner_kind, Some("gzip"), Some(dec));
        }
    }
    // Chromium brotli-compressed pak resources use magic `0x1e, 0x9b` + 6-byte uncompressed size.
    if raw.len() >= 8 && raw[0] == 0x1e && raw[1] == 0x9b {
        let mut dec = Vec::new();
        let br = brotli_decompressor::Decompressor::new(&raw[8..], 4096);
        if br.take(8 * 1024 * 1024).read_to_end(&mut dec).is_ok() && !dec.is_empty() {
            let (inner_kind, _, _) = sniff_pak_payload_kind(&dec);
            return (inner_kind, Some("brotli"), Some(dec));
        }
    }
    if raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        return ("png", None, None);
    }
    if raw.len() >= 12 && &raw[0..4] == b"RIFF" && &raw[8..12] == b"WEBP" {
        return ("webp", None, None);
    }
    if raw.starts_with(b"\xFF\xD8\xFF") {
        return ("jpg", None, None);
    }
    if raw.starts_with(b"wOF2") {
        return ("woff2", None, None);
    }
    if raw.starts_with(b"GIF8") {
        return ("gif", None, None);
    }
    if raw.starts_with(b"\x00asm") {
        return ("wasm", None, None);
    }
    if let Ok(txt) = std::str::from_utf8(&raw[..raw.len().min(2048)]) {
        let t = txt.trim_start();
        let low = t.to_ascii_lowercase();
        if low.starts_with("<!doctype html") || low.starts_with("<html") {
            return ("html", None, None);
        }
        if low.starts_with("<svg") || (low.starts_with("<?xml") && low.contains("<svg")) {
            return ("svg", None, None);
        }
        if low.starts_with("<?xml") {
            return ("xml", None, None);
        }
        if (t.starts_with('{') || t.starts_with('[')) && t.contains(':') && t.contains('"') {
            return ("json", None, None);
        }
        if t.contains("function ")
            || t.contains("import ")
            || t.contains("export ")
            || t.contains("const ")
            || t.contains("class ")
            || t.contains("=>")
        {
            return ("js", None, None);
        }
        if t.contains('{')
            && t.contains('}')
            && (t.contains("color:")
                || t.contains("display:")
                || t.contains("margin")
                || t.contains("padding")
                || t.contains("@media")
                || t.contains(":root"))
        {
            return ("css", None, None);
        }
        if raw
            .iter()
            .take(512)
            .all(|&b| b >= 0x20 || matches!(b, b'\n' | b'\r' | b'\t'))
        {
            return ("txt", None, None);
        }
    }
    ("bin", None, None)
}

pub fn unpack_chromium_pak_bytes(
    bytes: &[u8],
    output_dir: Option<&Path>,
    max_extract: usize,
) -> Result<ChromiumPakReport> {
    ensure!(
        bytes.len() <= MAX_PAK_BYTES,
        "Chromium .pak exceeds {} byte limit",
        MAX_PAK_BYTES
    );
    ensure!(
        has_chromium_pak_magic(bytes),
        "input is not a valid Chromium DataPack v4/v5 .pak archive"
    );

    let version = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let (encoding, res_count, alias_count, table_start) = match version {
        4 => {
            let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
            (bytes[8], count, 0usize, 9usize)
        }
        5 => {
            let encoding = bytes[4];
            let rc = u16::from_le_bytes([bytes[8], bytes[9]]) as usize;
            let ac = u16::from_le_bytes([bytes[10], bytes[11]]) as usize;
            (encoding, rc, ac, 12usize)
        }
        _ => bail!("unsupported Chromium .pak version {version}"),
    };

    let mut raw_entries: Vec<(u16, u32)> = Vec::with_capacity(res_count + 1);
    for i in 0..=res_count {
        let p = table_start + i * 6;
        let id = u16::from_le_bytes([bytes[p], bytes[p + 1]]);
        let off = u32::from_le_bytes([bytes[p + 2], bytes[p + 3], bytes[p + 4], bytes[p + 5]]);
        raw_entries.push((id, off));
    }

    let alias_start = table_start + (res_count + 1) * 6;
    let mut aliases: Vec<(u16, u16)> = Vec::with_capacity(alias_count);
    for i in 0..alias_count {
        let p = alias_start + i * 4;
        if p + 4 > bytes.len() {
            break;
        }
        let alias_id = u16::from_le_bytes([bytes[p], bytes[p + 1]]);
        let entry_idx = u16::from_le_bytes([bytes[p + 2], bytes[p + 3]]);
        aliases.push((alias_id, entry_idx));
    }

    if let Some(dir) = output_dir {
        fs::create_dir_all(dir)?;
    }

    let mut entries = Vec::with_capacity(res_count.min(4096));
    let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut extracted_count = 0usize;

    for i in 0..res_count {
        let (id, start_off) = raw_entries[i];
        let end_off = raw_entries[i + 1].1;
        let start = start_off as usize;
        let end = (end_off as usize).min(bytes.len());
        if end < start || start > bytes.len() {
            continue;
        }
        let slice = &bytes[start..end];
        let (kind, comp, decoded_opt) = sniff_pak_payload_kind(slice);
        *by_kind.entry(kind.to_owned()).or_insert(0) += 1;
        let payload = decoded_opt.as_deref().unwrap_or(slice);

        if let Some(dir) = output_dir
            && extracted_count < max_extract
        {
            let sub = dir.join(kind);
            fs::create_dir_all(&sub)?;
            fs::write(sub.join(format!("res_{id:05}.{kind}")), payload)?;
            extracted_count += 1;
        }
        if entries.len() < 4096 {
            entries.push(ChromiumPakEntry {
                resource_id: id,
                offset: start_off,
                size: (end - start) as u32,
                kind: kind.to_owned(),
                compressed: comp.map(str::to_owned),
                is_alias: false,
            });
        }
    }

    for (alias_id, entry_idx) in aliases {
        let idx = usize::from(entry_idx);
        if idx < res_count && entries.len() < 4096 {
            let start_off = raw_entries[idx].1;
            let end_off = raw_entries[idx + 1].1;
            entries.push(ChromiumPakEntry {
                resource_id: alias_id,
                offset: start_off,
                size: end_off.saturating_sub(start_off),
                kind: "alias".into(),
                compressed: None,
                is_alias: true,
            });
        }
    }

    Ok(ChromiumPakReport {
        status: "ok",
        version,
        encoding,
        resource_count: res_count,
        alias_count,
        extracted_count,
        by_kind,
        entries,
        output_dir: output_dir.map(|p| p.display().to_string()),
    })
}

pub fn unpack_chromium_pak_path(
    path: &Path,
    output_dir: Option<&Path>,
    max_extract: usize,
) -> Result<ChromiumPakReport> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    unpack_chromium_pak_bytes(&bytes, output_dir, max_extract)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_unpacks_synthetic_v5_pak() {
        let html = b"<!doctype html><html><body>hi</body></html>";
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let mut buf = Vec::new();
        // v5 header: version=5, encoding=1, pad=3B, resource_count=2, alias_count=0
        buf.extend_from_slice(&5u32.to_le_bytes());
        buf.push(1);
        buf.extend_from_slice(&[0, 0, 0]);
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        let data_start = 12 + 3 * 6; // 30
        let off0 = data_start as u32;
        let off1 = off0 + html.len() as u32;
        let off2 = off1 + png.len() as u32;
        buf.extend_from_slice(&100u16.to_le_bytes());
        buf.extend_from_slice(&off0.to_le_bytes());
        buf.extend_from_slice(&101u16.to_le_bytes());
        buf.extend_from_slice(&off1.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&off2.to_le_bytes());
        buf.extend_from_slice(html);
        buf.extend_from_slice(png);

        assert!(has_chromium_pak_magic(&buf));
        let td = crate::oss_resolver::create_scoped_temp_dir("pak_test").unwrap();
        let rep = unpack_chromium_pak_bytes(&buf, Some(td.path()), 100).unwrap();
        assert_eq!(rep.version, 5);
        assert_eq!(rep.resource_count, 2);
        assert_eq!(rep.extracted_count, 2);
        assert_eq!(rep.by_kind.get("html").copied(), Some(1));
        assert_eq!(rep.by_kind.get("png").copied(), Some(1));
    }
}

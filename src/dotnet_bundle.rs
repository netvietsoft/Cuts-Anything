//! `.NET 6–9 Single-File AppHost Bundle` (`PublishSingleFile=true`) parser & extractor.
//!
//! Locates the 32-byte Microsoft .NET Core bundle marker, reads the `BundleManifest`
//! (`major` v1–v6), and extracts embedded managed `.dll` assemblies (decompressing
//! raw Deflate entries when `compressed_size > 0`).
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls. Bounded allocations.

use std::io::{Cursor, Read};

use anyhow::{Context, Result, bail, ensure};
use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};

/// Canonical 32-byte SHA-256 signature embedded in `.NET` Single-File AppHosts.
pub const BUNDLE_MARKER: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

const MAX_BUNDLE_FILES: usize = 16_384;
const MAX_SINGLE_ENTRY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_STRING_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleFileKind {
    Unknown,
    Assembly,
    NativeBinary,
    DepsJson,
    RuntimeConfigJson,
    Symbols,
}

impl BundleFileKind {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Assembly,
            2 => Self::NativeBinary,
            3 => Self::DepsJson,
            4 => Self::RuntimeConfigJson,
            6 => Self::Symbols,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleFileEntry {
    pub relative_path: String,
    pub file_type: BundleFileKind,
    pub offset: u64,
    pub size: u64,
    pub compressed_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DotNetBundleManifest {
    pub major_version: u32,
    pub minor_version: u32,
    pub header_offset: u64,
    pub bundle_id: String,
    pub flags: u64,
    pub files: Vec<BundleFileEntry>,
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Option<u8> {
    let b = *buf.get(*pos)?;
    *pos += 1;
    Some(b)
}

fn read_u32_le(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let s = buf.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_i32_le(buf: &[u8], pos: &mut usize) -> Option<i32> {
    read_u32_le(buf, pos).map(|v| v as i32)
}

fn read_u64_le(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let s = buf.get(*pos..end)?;
    *pos = end;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

fn read_i64_le(buf: &[u8], pos: &mut usize) -> Option<i64> {
    read_u64_le(buf, pos).map(|v| v as i64)
}

fn read_7bit_string(buf: &[u8], pos: &mut usize) -> Option<String> {
    let mut len: usize = 0;
    let mut shift = 0u32;
    for _ in 0..5 {
        let b = read_u8(buf, pos)?;
        len |= usize::from(b & 0x7F).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            if len > MAX_STRING_BYTES {
                return None;
            }
            let end = pos.checked_add(len)?;
            let s = buf.get(*pos..end)?;
            *pos = end;
            return Some(String::from_utf8_lossy(s).into_owned());
        }
        shift += 7;
    }
    None
}

/// Locate the `.NET` Single-File bundle header offset from the 32-byte AppHost marker.
pub fn find_bundle_header_offset(bytes: &[u8]) -> Option<u64> {
    // Search from the end backwards first (most AppHosts embed marker near EOF or in `.data`).
    let min_len = 8 + BUNDLE_MARKER.len();
    if bytes.len() < min_len {
        return None;
    }
    // Check last 64 MiB backwards, then prefix if not found.
    let mut pos = bytes.len() - BUNDLE_MARKER.len();
    let stop = bytes.len().saturating_sub(64 * 1024 * 1024);
    while pos >= 8 && pos >= stop {
        if bytes[pos] == BUNDLE_MARKER[0] && bytes[pos..pos + 32] == BUNDLE_MARKER {
            let hdr_off = i64::from_le_bytes(bytes[pos - 8..pos].try_into().ok()?);
            if hdr_off > 0 && (hdr_off as u64) < (bytes.len() as u64) {
                return Some(hdr_off as u64);
            }
        }
        if pos == 0 {
            break;
        }
        pos -= 1;
    }
    // Scan full slice when file is small (<= 64 MiB already covered) or marker lives earlier.
    if stop > 0 {
        for i in 8..stop.saturating_add(32).min(bytes.len().saturating_sub(32)) {
            if bytes[i] == BUNDLE_MARKER[0] && bytes[i..i + 32] == BUNDLE_MARKER {
                let hdr_off = i64::from_le_bytes(bytes[i - 8..i].try_into().ok()?);
                if hdr_off > 0 && (hdr_off as u64) < (bytes.len() as u64) {
                    return Some(hdr_off as u64);
                }
            }
        }
    }
    None
}

/// Fast check for a `.NET 6–9 Single-File AppHost Bundle`.
pub fn is_dotnet_bundle(bytes: &[u8]) -> bool {
    parse_manifest(bytes).is_ok()
}

/// Parse the `.NET` Single-File bundle manifest if present.
pub fn parse_manifest(bytes: &[u8]) -> Result<DotNetBundleManifest> {
    let header_offset = find_bundle_header_offset(bytes)
        .context("not a .NET Single-File AppHost bundle (marker missing)")?;
    let mut pos = usize::try_from(header_offset).context("bundle header offset overflow")?;
    let major_version = read_u32_le(bytes, &mut pos).context("truncated major_version")?;
    let minor_version = read_u32_le(bytes, &mut pos).context("truncated minor_version")?;
    ensure!(
        (1..=10).contains(&major_version),
        "unsupported .NET bundle major version {major_version}"
    );
    let num_files_raw = read_i32_le(bytes, &mut pos).context("truncated file count")?;
    ensure!(
        num_files_raw >= 0 && (num_files_raw as usize) <= MAX_BUNDLE_FILES,
        "invalid .NET bundle file count {num_files_raw}"
    );
    let bundle_id = read_7bit_string(bytes, &mut pos).context("truncated bundle_id")?;

    let mut flags = 0u64;
    if major_version >= 2 {
        // deps.json location (offset, size), runtimeconfig.json location (offset, size), flags (u64)
        let _deps_off = read_i64_le(bytes, &mut pos).context("truncated deps offset")?;
        let _deps_sz = read_i64_le(bytes, &mut pos).context("truncated deps size")?;
        let _rc_off = read_i64_le(bytes, &mut pos).context("truncated runtimeconfig offset")?;
        let _rc_sz = read_i64_le(bytes, &mut pos).context("truncated runtimeconfig size")?;
        flags = read_u64_le(bytes, &mut pos).context("truncated bundle flags")?;
    }

    let mut files = Vec::with_capacity(num_files_raw as usize);
    for _ in 0..num_files_raw {
        let offset_i = read_i64_le(bytes, &mut pos).context("truncated entry offset")?;
        let size_i = read_i64_le(bytes, &mut pos).context("truncated entry size")?;
        let comp_i = if major_version >= 6 {
            read_i64_le(bytes, &mut pos).context("truncated entry compressed_size")?
        } else {
            0
        };
        let ftype = read_u8(bytes, &mut pos).context("truncated entry file_type")?;
        let relative_path =
            read_7bit_string(bytes, &mut pos).context("truncated entry relative_path")?;
        ensure!(
            offset_i >= 0 && size_i >= 0 && comp_i >= 0,
            "negative entry bounds in .NET bundle for {relative_path}"
        );
        files.push(BundleFileEntry {
            relative_path,
            file_type: BundleFileKind::from_u8(ftype),
            offset: offset_i as u64,
            size: size_i as u64,
            compressed_size: comp_i as u64,
        });
    }

    Ok(DotNetBundleManifest {
        major_version,
        minor_version,
        header_offset,
        bundle_id,
        flags,
        files,
    })
}

/// Extract one entry from a `.NET` Single-File bundle, decompressing raw Deflate if needed.
pub fn extract_entry_bytes(bytes: &[u8], entry: &BundleFileEntry) -> Result<Vec<u8>> {
    ensure!(
        entry.size <= MAX_SINGLE_ENTRY_BYTES,
        "bundle entry {} exceeds size limit ({} B)",
        entry.relative_path,
        entry.size
    );
    let start = usize::try_from(entry.offset).context("entry offset overflow")?;
    if entry.compressed_size > 0 {
        let csz =
            usize::try_from(entry.compressed_size).context("entry compressed_size overflow")?;
        let end = start.checked_add(csz).context("entry range overflow")?;
        ensure!(end <= bytes.len(), "compressed bundle entry out of bounds");
        let mut dec = DeflateDecoder::new(Cursor::new(&bytes[start..end]));
        let mut out = Vec::with_capacity((entry.size as usize).min(16 * 1024 * 1024));
        dec.by_ref()
            .take(MAX_SINGLE_ENTRY_BYTES + 1)
            .read_to_end(&mut out)
            .with_context(|| format!("deflating bundle entry {}", entry.relative_path))?;
        ensure!(
            out.len() as u64 <= MAX_SINGLE_ENTRY_BYTES,
            "decompressed bundle entry exceeded limit"
        );
        Ok(out)
    } else {
        let sz = usize::try_from(entry.size).context("entry size overflow")?;
        let end = start.checked_add(sz).context("entry range overflow")?;
        ensure!(
            end <= bytes.len(),
            "uncompressed bundle entry out of bounds"
        );
        Ok(bytes[start..end].to_vec())
    }
}

/// Extract all managed `.dll` assembly entries `(relative_path, pe_bytes)` from a bundle.
pub fn extract_assemblies(bytes: &[u8]) -> Result<(DotNetBundleManifest, Vec<(String, Vec<u8>)>)> {
    let manifest = parse_manifest(bytes)?;
    let mut out = Vec::new();
    for e in &manifest.files {
        if matches!(e.file_type, BundleFileKind::Assembly)
            || e.relative_path.to_ascii_lowercase().ends_with(".dll")
        {
            if let Ok(data) = extract_entry_bytes(bytes, e) {
                if data.starts_with(b"MZ") {
                    out.push((e.relative_path.clone(), data));
                }
            }
        }
    }
    if out.is_empty() && !manifest.files.is_empty() {
        bail!("no valid MZ assemblies found in .NET bundle");
    }
    Ok((manifest, out))
}

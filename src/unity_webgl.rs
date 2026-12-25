//! Unity WebGL transport decompression (Brotli / Gzip / `.unityweb`) and
//! `UnityWebData1.0` container parser/unpacker.
//!
//! Pure safe Rust (`unsafe_code = "deny"`). Supports raw, Gzip, and Brotli
//! wrapped Unity WebGL payloads (`.wasm.br`, `.wasm.gz`, `.wasm.code.unityweb`,
//! `.data`, `.data.br`, `.data.gz`, `.data.unityweb`, compressed `UnityFS`, and
//! compressed `global-metadata.dat`).

use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

pub const UNITY_WEB_DATA_MAGIC: &[u8; 16] = b"UnityWebData1.0\0";
pub const MAX_WEBGL_DECOMPRESSED_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_WEBGL_WASM_BYTES: usize = 256 * 1024 * 1024;
const MAX_WEBGL_ENTRIES: usize = 65_536;
const MAX_ENTRY_NAME_BYTES: usize = 4096;
const PROBE_INPUT_LIMIT: u64 = 256 * 1024;
const PROBE_OUTPUT_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebglEncoding {
    None,
    Gzip,
    Brotli,
}

impl WebglEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
            Self::Brotli => "brotli",
        }
    }

    pub fn compression_label(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Gzip => Some("gzip"),
            Self::Brotli => Some("brotli"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebglInnerKind {
    UnityWebData,
    Wasm,
    UnityFs,
    Il2CppMetadata,
}

#[derive(Debug, Clone)]
pub struct WebglDecompressed {
    pub encoding: WebglEncoding,
    pub inner_kind: Option<WebglInnerKind>,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnityWebDataEntry {
    pub index: usize,
    pub name: String,
    pub offset: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct ParsedUnityWebData {
    pub compression: WebglEncoding,
    pub compressed_size: u64,
    pub data_offset: u32,
    pub data: Vec<u8>,
    pub entries: Vec<UnityWebDataEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnityWebDataReport {
    pub status: &'static str,
    pub compression: &'static str,
    pub compressed_size: u64,
    pub decompressed_size: u64,
    pub data_offset: u32,
    pub total_entries: usize,
    pub entries: Vec<UnityWebDataEntry>,
    pub offset: usize,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    pub has_unityfs: bool,
    pub has_il2cpp_metadata: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnpackedFileInfo {
    pub index: usize,
    pub name: String,
    pub size: u32,
    pub output_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnityWebDataUnpackReport {
    pub status: &'static str,
    pub compression: &'static str,
    pub compressed_size: u64,
    pub decompressed_size: u64,
    pub extracted_count: usize,
    pub output_dir: String,
    pub files: Vec<UnpackedFileInfo>,
}

pub fn has_unity_web_data_magic(bytes: &[u8]) -> bool {
    bytes.len() >= UNITY_WEB_DATA_MAGIC.len() && &bytes[..16] == UNITY_WEB_DATA_MAGIC
}

pub fn has_gzip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

pub fn classify_inner_magic(bytes: &[u8]) -> Option<WebglInnerKind> {
    if has_unity_web_data_magic(bytes) {
        return Some(WebglInnerKind::UnityWebData);
    }
    if bytes.len() >= 8 && &bytes[..8] == b"\0asm\x01\0\0\0" {
        return Some(WebglInnerKind::Wasm);
    }
    if crate::unity_fs::has_magic(bytes) {
        return Some(WebglInnerKind::UnityFs);
    }
    if bytes.len() >= 8 && crate::il2cpp::has_metadata_magic(bytes) {
        let ver = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if (20..=40).contains(&ver) || (100..=115).contains(&ver) {
            return Some(WebglInnerKind::Il2CppMetadata);
        }
    }
    None
}

fn read_prefix_exact_or_eof<R: Read>(reader: &mut R, limit: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(limit);
    let mut buf = [0u8; 64];
    while out.len() < limit {
        let want = (limit - out.len()).min(buf.len());
        match reader.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    out
}

/// Fast bounded probe over raw bytes to detect whether the buffer is a raw,
/// Gzip, or Brotli-wrapped Unity WebGL payload (`UnityWebData1.0`, `.wasm`,
/// `UnityFS`, or `global-metadata.dat`).
pub fn probe_bytes(bytes: &[u8]) -> Option<(WebglEncoding, WebglInnerKind)> {
    if let Some(kind) = classify_inner_magic(bytes) {
        return Some((WebglEncoding::None, kind));
    }
    if bytes.len() < 4 {
        return None;
    }
    let slice = &bytes[..bytes.len().min(PROBE_INPUT_LIMIT as usize)];
    if has_gzip_magic(slice) {
        let mut dec = GzDecoder::new(Cursor::new(slice));
        let head = read_prefix_exact_or_eof(&mut dec, PROBE_OUTPUT_BYTES);
        if let Some(kind) = classify_inner_magic(&head) {
            return Some((WebglEncoding::Gzip, kind));
        }
        return None;
    }
    let mut dec = brotli_decompressor::Decompressor::new(Cursor::new(slice), 4096);
    let head = read_prefix_exact_or_eof(&mut dec, PROBE_OUTPUT_BYTES);
    if let Some(kind) = classify_inner_magic(&head) {
        return Some((WebglEncoding::Brotli, kind));
    }
    None
}

/// Fast bounded probe on a seekable file handle (reads at most `PROBE_INPUT_LIMIT`
/// compressed bytes and decodes at most `PROBE_OUTPUT_BYTES` output bytes).
pub fn probe_reader<R: Read + Seek>(
    reader: &mut R,
) -> Result<Option<(WebglEncoding, WebglInnerKind)>> {
    reader.seek(SeekFrom::Start(0))?;
    let mut buf = Vec::new();
    reader.take(PROBE_INPUT_LIMIT).read_to_end(&mut buf)?;
    reader.seek(SeekFrom::Start(0))?;
    Ok(probe_bytes(&buf))
}

/// Fast bounded probe on a file path.
pub fn probe_file(path: &Path) -> Result<Option<(WebglEncoding, WebglInnerKind)>> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    probe_reader(&mut file)
}

fn read_all_bounded<R: Read>(mut reader: R, max_bytes: usize, label: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    reader
        .by_ref()
        .take(cap)
        .read_to_end(&mut out)
        .with_context(|| format!("decompressing {label} stream"))?;
    ensure!(
        out.len() <= max_bytes,
        "decompressed {label} payload exceeds {max_bytes} byte limit"
    );
    Ok(out)
}

fn read_all_capped<R: Read>(mut reader: R, cap_bytes: usize, label: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    reader
        .by_ref()
        .take(cap_bytes as u64)
        .read_to_end(&mut out)
        .with_context(|| format!("decompressing {label} stream"))?;
    Ok(out)
}

/// Decompress raw, Gzip, or Brotli bytes if the buffer holds a recognized
/// Unity WebGL inner format (`UnityWebData1.0`, `.wasm`, `UnityFS`, or
/// `global-metadata.dat`), or raw Gzip. Unrecognized payloads are returned
/// unchanged with `WebglEncoding::None`.
pub fn decompress_auto_bytes(bytes: &[u8], max_bytes: usize) -> Result<WebglDecompressed> {
    if let Some(kind) = classify_inner_magic(bytes) {
        ensure!(
            bytes.len() <= max_bytes,
            "payload exceeds {max_bytes} byte limit"
        );
        return Ok(WebglDecompressed {
            encoding: WebglEncoding::None,
            inner_kind: Some(kind),
            bytes: bytes.to_vec(),
        });
    }
    if let Some((enc, kind)) = probe_bytes(bytes) {
        let out = match enc {
            WebglEncoding::None => bytes.to_vec(),
            WebglEncoding::Gzip => {
                let dec = GzDecoder::new(Cursor::new(bytes));
                read_all_bounded(dec, max_bytes, "gzip")?
            }
            WebglEncoding::Brotli => {
                let dec = brotli_decompressor::Decompressor::new(Cursor::new(bytes), 32 * 1024);
                read_all_bounded(dec, max_bytes, "brotli")?
            }
        };
        return Ok(WebglDecompressed {
            encoding: enc,
            inner_kind: Some(kind),
            bytes: out,
        });
    }
    ensure!(
        bytes.len() <= max_bytes,
        "payload exceeds {max_bytes} byte limit"
    );
    Ok(WebglDecompressed {
        encoding: WebglEncoding::None,
        inner_kind: None,
        bytes: bytes.to_vec(),
    })
}

/// Decompress a file containing raw, Gzip, or Brotli Unity WebGL payload up to `max_bytes`.
pub fn decompress_auto_file(path: &Path, max_bytes: usize) -> Result<WebglDecompressed> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let detected = probe_reader(&mut file)?;
    file.seek(SeekFrom::Start(0))?;
    match detected {
        Some((WebglEncoding::Gzip, kind)) => {
            let dec = GzDecoder::new(file);
            let bytes = read_all_bounded(dec, max_bytes, "gzip")?;
            Ok(WebglDecompressed {
                encoding: WebglEncoding::Gzip,
                inner_kind: Some(kind),
                bytes,
            })
        }
        Some((WebglEncoding::Brotli, kind)) => {
            let dec = brotli_decompressor::Decompressor::new(file, 32 * 1024);
            let bytes = read_all_bounded(dec, max_bytes, "brotli")?;
            Ok(WebglDecompressed {
                encoding: WebglEncoding::Brotli,
                inner_kind: Some(kind),
                bytes,
            })
        }
        Some((WebglEncoding::None, kind)) => {
            let bytes = read_all_bounded(file, max_bytes, "raw")?;
            Ok(WebglDecompressed {
                encoding: WebglEncoding::None,
                inner_kind: Some(kind),
                bytes,
            })
        }
        None => {
            let bytes = read_all_bounded(file, max_bytes, "raw")?;
            Ok(WebglDecompressed {
                encoding: WebglEncoding::None,
                inner_kind: None,
                bytes,
            })
        }
    }
}

/// Load a `.wasm`, `.wasm.gz`, `.wasm.br`, or `.wasm.code.unityweb` file up to
/// `cap_bytes` (typically `MAX_MODULE_BYTES + 1` so callers can distinguish
/// oversized modules cleanly without failing on hard error).
pub fn load_wasm_file_capped(
    path: &Path,
    cap_bytes: usize,
) -> Result<(Vec<u8>, Option<&'static str>)> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let detected = probe_reader(&mut file)?;
    file.seek(SeekFrom::Start(0))?;
    match detected {
        Some((WebglEncoding::Gzip, WebglInnerKind::Wasm)) => {
            let dec = GzDecoder::new(file);
            let bytes = read_all_capped(dec, cap_bytes, "gzip wasm")?;
            Ok((bytes, Some("gzip")))
        }
        Some((WebglEncoding::Brotli, WebglInnerKind::Wasm)) => {
            let dec = brotli_decompressor::Decompressor::new(file, 32 * 1024);
            let bytes = read_all_capped(dec, cap_bytes, "brotli wasm")?;
            Ok((bytes, Some("brotli")))
        }
        _ => {
            let mut bytes = Vec::new();
            file.take(cap_bytes as u64).read_to_end(&mut bytes)?;
            Ok((bytes, None))
        }
    }
}

/// Transparently decompress in-memory bytes if they hold a Gzip or Brotli
/// WebAssembly module. Returns `(bytes, compression_label)`.
pub fn decompress_wasm_bytes_capped(
    raw: &[u8],
    cap_bytes: usize,
) -> Result<(Vec<u8>, Option<&'static str>)> {
    if raw.starts_with(b"\0asm") {
        let len = raw.len().min(cap_bytes);
        return Ok((raw[..len].to_vec(), None));
    }
    match probe_bytes(raw) {
        Some((WebglEncoding::Gzip, WebglInnerKind::Wasm)) => {
            let dec = GzDecoder::new(Cursor::new(raw));
            let bytes = read_all_capped(dec, cap_bytes, "gzip wasm")?;
            Ok((bytes, Some("gzip")))
        }
        Some((WebglEncoding::Brotli, WebglInnerKind::Wasm)) => {
            let dec = brotli_decompressor::Decompressor::new(Cursor::new(raw), 32 * 1024);
            let bytes = read_all_capped(dec, cap_bytes, "brotli wasm")?;
            Ok((bytes, Some("brotli")))
        }
        _ => {
            let len = raw.len().min(cap_bytes);
            Ok((raw[..len].to_vec(), None))
        }
    }
}

/// Parse an already-decompressed `UnityWebData1.0` buffer into its directory table.
pub fn parse_unity_web_data_entries(bytes: &[u8]) -> Result<(u32, Vec<UnityWebDataEntry>)> {
    ensure!(
        bytes.len() >= 20 && has_unity_web_data_magic(bytes),
        "missing UnityWebData1.0 magic"
    );
    let data_offset = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let header_end = data_offset as usize;
    ensure!(
        header_end >= 20 && header_end <= bytes.len(),
        "invalid UnityWebData1.0 data_offset {data_offset} (size {})",
        bytes.len()
    );

    let mut pos = 20usize;
    let mut entries = Vec::new();
    while pos < header_end {
        ensure!(
            entries.len() < MAX_WEBGL_ENTRIES,
            "UnityWebData1.0 entry count exceeds limit"
        );
        ensure!(
            pos + 12 <= header_end,
            "truncated UnityWebData1.0 entry header at 0x{pos:x}"
        );
        let offset =
            u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        let size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]);
        let name_len = u32::from_le_bytes([
            bytes[pos + 8],
            bytes[pos + 9],
            bytes[pos + 10],
            bytes[pos + 11],
        ]) as usize;
        pos += 12;

        ensure!(
            name_len <= MAX_ENTRY_NAME_BYTES
                && pos.checked_add(name_len).is_some_and(|e| e <= header_end),
            "invalid UnityWebData1.0 entry name length {name_len} at 0x{pos:x}"
        );
        let name = String::from_utf8_lossy(&bytes[pos..pos + name_len]).into_owned();
        pos += name_len;

        let end = (offset as usize)
            .checked_add(size as usize)
            .context("UnityWebData1.0 entry range overflow")?;
        ensure!(
            offset >= data_offset && end <= bytes.len(),
            "UnityWebData1.0 entry '{name}' range 0x{offset:x}..0x{end:x} exceeds container bounds ({})",
            bytes.len()
        );
        entries.push(UnityWebDataEntry {
            index: entries.len(),
            name,
            offset,
            size,
        });
    }
    Ok((data_offset, entries))
}

/// Decompress (if Gzip/Brotli) and parse a `UnityWebData1.0` container from raw bytes.
pub fn parse_unity_web_data_bytes(raw: &[u8]) -> Result<ParsedUnityWebData> {
    let compressed_size = raw.len() as u64;
    let decomp = decompress_auto_bytes(raw, MAX_WEBGL_DECOMPRESSED_BYTES)?;
    ensure!(
        has_unity_web_data_magic(&decomp.bytes),
        "input is not a UnityWebData1.0 container"
    );
    let (data_offset, entries) = parse_unity_web_data_entries(&decomp.bytes)?;
    Ok(ParsedUnityWebData {
        compression: decomp.encoding,
        compressed_size,
        data_offset,
        data: decomp.bytes,
        entries,
    })
}

/// Decompress (if Gzip/Brotli) and parse a `UnityWebData1.0` container from a file path.
pub fn parse_unity_web_data_file(path: &Path) -> Result<ParsedUnityWebData> {
    let compressed_size = fs::metadata(path)
        .with_context(|| format!("reading metadata for {}", path.display()))?
        .len();
    let decomp = decompress_auto_file(path, MAX_WEBGL_DECOMPRESSED_BYTES)?;
    ensure!(
        has_unity_web_data_magic(&decomp.bytes),
        "{} is not a UnityWebData1.0 container",
        path.display()
    );
    let (data_offset, entries) = parse_unity_web_data_entries(&decomp.bytes)?;
    Ok(ParsedUnityWebData {
        compression: decomp.encoding,
        compressed_size,
        data_offset,
        data: decomp.bytes,
        entries,
    })
}

impl ParsedUnityWebData {
    pub fn entry_bytes(&self, entry: &UnityWebDataEntry) -> &[u8] {
        let start = entry.offset as usize;
        let end = start + entry.size as usize;
        &self.data[start..end]
    }

    pub fn find_entry_by_suffix(&self, suffix_lower: &str) -> Option<&UnityWebDataEntry> {
        self.entries
            .iter()
            .find(|e| e.name.to_ascii_lowercase().ends_with(suffix_lower))
    }

    pub fn report(&self, offset: usize, limit: usize) -> UnityWebDataReport {
        let total = self.entries.len();
        let clamped_limit = limit.max(1);
        let start = offset.min(total);
        let end = start.saturating_add(clamped_limit).min(total);
        let has_more = end < total;
        let has_unityfs = self.entries.iter().any(|e| {
            let slice = self.entry_bytes(e);
            crate::unity_fs::has_magic(slice)
        });
        let has_il2cpp_metadata = self
            .entries
            .iter()
            .any(|e| e.name.to_ascii_lowercase().ends_with("global-metadata.dat"));
        UnityWebDataReport {
            status: "complete",
            compression: self.compression.as_str(),
            compressed_size: self.compressed_size,
            decompressed_size: self.data.len() as u64,
            data_offset: self.data_offset,
            total_entries: total,
            entries: self.entries[start..end].to_vec(),
            offset: start,
            has_more,
            next_offset: has_more.then_some(end),
            has_unityfs,
            has_il2cpp_metadata,
            message: None,
        }
    }
}

pub fn inspect_path(path: &Path, offset: usize, limit: usize) -> UnityWebDataReport {
    let file_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    match parse_unity_web_data_file(path) {
        Ok(parsed) => parsed.report(offset, limit),
        Err(error) => UnityWebDataReport {
            status: "failed",
            compression: "unknown",
            compressed_size: file_len,
            decompressed_size: 0,
            data_offset: 0,
            total_entries: 0,
            entries: Vec::new(),
            offset,
            has_more: false,
            next_offset: None,
            has_unityfs: false,
            has_il2cpp_metadata: false,
            message: Some(format!("{error:#}")),
        },
    }
}

pub fn extract_entry_to_writer<W: Write>(
    path: &Path,
    selector: &str,
    max_bytes: u64,
    out: &mut W,
) -> Result<UnityWebDataEntry> {
    let parsed = parse_unity_web_data_file(path)?;
    let entry = if let Ok(idx) = selector.parse::<usize>() {
        parsed
            .entries
            .get(idx)
            .cloned()
            .with_context(|| format!("UnityWebData1.0 entry index {idx} out of range"))?
    } else {
        parsed
            .entries
            .iter()
            .find(|e| e.name == selector || e.name.eq_ignore_ascii_case(selector))
            .cloned()
            .with_context(|| format!("UnityWebData1.0 entry '{selector}' not found"))?
    };
    ensure!(
        u64::from(entry.size) <= max_bytes,
        "UnityWebData1.0 entry '{}' ({} bytes) exceeds limit ({max_bytes})",
        entry.name,
        entry.size
    );
    out.write_all(parsed.entry_bytes(&entry))?;
    Ok(entry)
}

/// Sanitize a container-relative path into a safe relative `PathBuf` with no
/// parent-directory (`..`), drive-letter, or Windows-illegal filename characters.
pub fn sanitize_relative_path(raw: &str) -> Result<PathBuf> {
    let mut rel = PathBuf::new();
    for segment in raw.split(['/', '\\']) {
        let trimmed = segment.trim();
        if trimmed.is_empty() || trimmed == "." {
            continue;
        }
        ensure!(
            trimmed != "..",
            "refusing path traversal component '..' in '{raw}'"
        );
        let cleaned: String = trimmed
            .chars()
            .map(|c| {
                if c.is_control()
                    || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
                {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        let cleaned = cleaned.trim_end_matches(['.', ' ']);
        if !cleaned.is_empty() {
            rel.push(cleaned);
        }
    }
    ensure!(
        !rel.as_os_str().is_empty(),
        "empty sanitized path for '{raw}'"
    );
    Ok(rel)
}

/// Unpack all entries from a raw, Gzip, or Brotli `UnityWebData1.0` file (or
/// decompress a standalone `.wasm.br`/`.wasm.gz`/`.unityweb` file) into `output_dir`.
pub fn unpack_path_to_dir(path: &Path, output_dir: &Path) -> Result<UnityWebDataUnpackReport> {
    let compressed_size = fs::metadata(path)
        .with_context(|| format!("reading metadata for {}", path.display()))?
        .len();
    let decomp = decompress_auto_file(path, MAX_WEBGL_DECOMPRESSED_BYTES)?;
    fs::create_dir_all(output_dir).with_context(|| format!("creating {}", output_dir.display()))?;

    if has_unity_web_data_magic(&decomp.bytes) {
        let (data_offset, entries) = parse_unity_web_data_entries(&decomp.bytes)?;
        let _ = data_offset;
        let mut files = Vec::with_capacity(entries.len());
        for entry in entries {
            let rel = sanitize_relative_path(&entry.name)?;
            let dest = output_dir.join(&rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let start = entry.offset as usize;
            let end = start + entry.size as usize;
            fs::write(&dest, &decomp.bytes[start..end])
                .with_context(|| format!("writing {}", dest.display()))?;
            files.push(UnpackedFileInfo {
                index: entry.index,
                name: entry.name,
                size: entry.size,
                output_path: dest.display().to_string(),
            });
        }
        return Ok(UnityWebDataUnpackReport {
            status: "complete",
            compression: decomp.encoding.as_str(),
            compressed_size,
            decompressed_size: decomp.bytes.len() as u64,
            extracted_count: files.len(),
            output_dir: output_dir.display().to_string(),
            files,
        });
    }

    if decomp.encoding != WebglEncoding::None {
        let stem = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("payload");
        let base_name = stem
            .strip_suffix(".br")
            .or_else(|| stem.strip_suffix(".gz"))
            .or_else(|| stem.strip_suffix(".unityweb"))
            .unwrap_or(stem);
        let default_name = match decomp.inner_kind {
            Some(WebglInnerKind::Wasm) if !base_name.ends_with(".wasm") => {
                format!("{base_name}.wasm")
            }
            Some(WebglInnerKind::UnityFs) if !base_name.ends_with(".unity3d") => {
                format!("{base_name}.unity3d")
            }
            _ => base_name.to_owned(),
        };
        let rel = sanitize_relative_path(&default_name)?;
        let dest = output_dir.join(&rel);
        fs::write(&dest, &decomp.bytes).with_context(|| format!("writing {}", dest.display()))?;
        let size = u32::try_from(decomp.bytes.len()).unwrap_or(u32::MAX);
        return Ok(UnityWebDataUnpackReport {
            status: "complete",
            compression: decomp.encoding.as_str(),
            compressed_size,
            decompressed_size: decomp.bytes.len() as u64,
            extracted_count: 1,
            output_dir: output_dir.display().to_string(),
            files: vec![UnpackedFileInfo {
                index: 0,
                name: default_name,
                size,
                output_path: dest.display().to_string(),
            }],
        });
    }

    bail!(
        "{} is neither a UnityWebData1.0 container nor a Gzip/Brotli Unity WebGL payload",
        path.display()
    )
}

/// Extract raw `global-metadata.dat` bytes from a buffer that may be:
/// - raw `global-metadata.dat` (`0xFAB11BAF`),
/// - Gzip/Brotli-compressed `global-metadata.dat`,
/// - raw/Gzip/Brotli `UnityWebData1.0` (`.data`, `.data.br`, `.data.gz`, `.data.unityweb`), or
/// - a `.zip`/`.apk` archive containing `global-metadata.dat`.
pub fn extract_il2cpp_metadata_from_bytes(raw: &[u8]) -> Result<Vec<u8>> {
    if crate::il2cpp::has_metadata_magic(raw) {
        return Ok(raw.to_vec());
    }
    if raw.len() >= 4 && &raw[..4] == b"PK\x03\x04" {
        let mut zip = ZipArchive::new(Cursor::new(raw))
            .context("reading ZIP/APK archive for global-metadata.dat")?;
        for i in 0..zip.len() {
            let mut entry = zip.by_index(i)?;
            let Ok(entry_name) = entry.name() else {
                continue;
            };
            if entry_name
                .to_ascii_lowercase()
                .ends_with("global-metadata.dat")
            {
                let mut out = Vec::new();
                entry
                    .by_ref()
                    .take(crate::il2cpp::MAX_METADATA_BYTES as u64 + 1)
                    .read_to_end(&mut out)?;
                ensure!(
                    out.len() <= crate::il2cpp::MAX_METADATA_BYTES,
                    "global-metadata.dat in archive exceeds 256 MiB limit"
                );
                return Ok(out);
            }
        }
        bail!("archive does not contain global-metadata.dat");
    }

    let decomp = decompress_auto_bytes(raw, MAX_WEBGL_DECOMPRESSED_BYTES)?;
    if crate::il2cpp::has_metadata_magic(&decomp.bytes) {
        return Ok(decomp.bytes);
    }
    if has_unity_web_data_magic(&decomp.bytes) {
        let (_, entries) = parse_unity_web_data_entries(&decomp.bytes)?;
        let entry = entries
            .iter()
            .find(|e| e.name.to_ascii_lowercase().ends_with("global-metadata.dat"))
            .context("UnityWebData1.0 container does not contain global-metadata.dat")?;
        let start = entry.offset as usize;
        let end = start + entry.size as usize;
        return Ok(decomp.bytes[start..end].to_vec());
    }
    Ok(raw.to_vec())
}

/// Extract raw `global-metadata.dat` bytes from a file path (raw, compressed,
/// `UnityWebData1.0`, split `.xapk`/`.apks`/`.aab`, directory, or `.apk`/`.zip`,
/// including disguised headerless metadata inside `Managed/Resources/*.dat`).
pub fn load_il2cpp_metadata_from_path(path: &Path) -> Result<Vec<u8>> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let is_container = path.is_dir()
        || crate::split_apk::is_split_container_path(path)
        || matches!(ext.as_str(), "apk" | "xapk" | "apks" | "aab" | "zip");
    if is_container {
        if let Ok((_src, dec_bytes, _parsed)) =
            crate::il2cpp::discover_and_parse_metadata_from_container(path)
        {
            return Ok(dec_bytes);
        }
        if path.is_dir() || crate::split_apk::is_split_container_path(path) {
            return crate::il2cpp::discover_and_parse_metadata_from_container(path)
                .map(|(_src, dec_bytes, _parsed)| dec_bytes);
        }
    }
    let raw = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    extract_il2cpp_metadata_from_bytes(&raw)
}

#[cfg(test)]
pub(crate) fn build_sample_unity_web_data(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut header_size = 20usize;
    for (name, _) in entries {
        header_size += 12 + name.len();
    }
    let mut out = Vec::new();
    out.extend_from_slice(UNITY_WEB_DATA_MAGIC);
    out.extend_from_slice(&(header_size as u32).to_le_bytes());

    let mut data_cursor = header_size as u32;
    for (name, payload) in entries {
        out.extend_from_slice(&data_cursor.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        data_cursor += payload.len() as u32;
    }
    for (_, payload) in entries {
        out.extend_from_slice(payload);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};

    #[test]
    fn parses_raw_and_gzip_unity_web_data() {
        let meta = crate::il2cpp::build_sample_metadata(&[("Game", "Hero", "Jump", &[])]);
        let container = build_sample_unity_web_data(&[
            ("data.unity3d", b"UnityFS\0dummy"),
            ("Il2CppData/Metadata/global-metadata.dat", &meta),
        ]);
        assert!(has_unity_web_data_magic(&container));
        assert_eq!(
            probe_bytes(&container),
            Some((WebglEncoding::None, WebglInnerKind::UnityWebData))
        );

        let parsed = parse_unity_web_data_bytes(&container).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].name, "data.unity3d");
        assert_eq!(
            parsed.entries[1].name,
            "Il2CppData/Metadata/global-metadata.dat"
        );
        let rep = parsed.report(0, 10);
        assert_eq!(rep.status, "complete");
        assert!(rep.has_unityfs);
        assert!(rep.has_il2cpp_metadata);

        // Wrap in Gzip and verify transparent detection + metadata extraction
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&container).unwrap();
        let gz_bytes = gz.finish().unwrap();
        assert_eq!(
            probe_bytes(&gz_bytes),
            Some((WebglEncoding::Gzip, WebglInnerKind::UnityWebData))
        );
        let extracted_meta = extract_il2cpp_metadata_from_bytes(&gz_bytes).unwrap();
        assert_eq!(extracted_meta, meta);
    }

    #[test]
    fn detects_gzip_and_brotli_wasm_modules() {
        // Minimal valid WASM module: magic + version 1
        let wasm = b"\0asm\x01\0\0\0";

        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(wasm).unwrap();
        let gz_wasm = gz.finish().unwrap();
        assert_eq!(
            probe_bytes(&gz_wasm),
            Some((WebglEncoding::Gzip, WebglInnerKind::Wasm))
        );
        let (out, comp) = decompress_wasm_bytes_capped(&gz_wasm, 1024).unwrap();
        assert_eq!(out, wasm);
        assert_eq!(comp, Some("gzip"));

        // Valid RFC 7932 Brotli uncompressed meta-block encoding "\0asm\x01\0\0\0":
        // ISLAST=1 (1), ISLASTEMPTY=0 (0), MNIBBLES=00 (4 nibbles -> MLEN=8 => 7=0x07),
        // ISUNCOMPRESSED=1 -> byte aligned -> 8 raw bytes!
        // Bits LSB-first:
        // b0: bit0=1 (ISLAST), bit1=0 (ISLASTEMPTY), bits2..3=00 (MNIBBLES=4), bits4..7=0111 (MLEN low 4 = 7) => 0x71
        // b1: bits0..7=0000_0000 (MLEN bits 4..11 = 0) => 0x00
        // b2: bits0..3=0000 (MLEN bits 12..15 = 0), bit4=1 (ISUNCOMPRESSED), bits5..7=000 (pad to byte) => 0x10
        // Note: ISUNCOMPRESSED is ONLY present when ISLAST==0!
        // With ISLAST=0:
        // b0: bit0=0 (ISLAST), bits1..2=00 (MNIBBLES=4), bits3..7=00111 (MLEN low 5 = 7) => 0x38
        // b1: bits0..7=0000_0000 => 0x00
        // b2: bits0..2=000 (MLEN high 3 = 0), bit3=1 (ISUNCOMPRESSED), bits4..7=0000 (pad) => 0x08
        // Followed by 8 raw bytes + final empty last block byte 0x03 (ISLAST=1, ISLASTEMPTY=1).
        let mut br_wasm = vec![0x0b, 0x03, 0x80]; // let's build exact uncompressed block:
        br_wasm.clear();
        // Window bits WBITS=16 -> 0 (1 bit):
        // bit0 = 0 (WBITS=16)
        // bit1 = 0 (ISLAST=0)
        // bits2..3 = 00 (MNIBBLES=4)
        // bits4..7 = 0111 (MLEN bits 0..3 = 7) => b0 = 0x70
        // b1 = 0x00 (MLEN bits 4..11)
        // bits0..3 = 0000 (MLEN bits 12..15), bit4 = 1 (ISUNCOMPRESSED), bits5..7 = 000 (pad) => b2 = 0x10
        // Then 8 literal bytes, then 0x03 (ISLAST=1, ISLASTEMPTY=1)
        br_wasm.extend_from_slice(&[0x70, 0x00, 0x10]);
        br_wasm.extend_from_slice(wasm);
        br_wasm.push(0x03);
        assert_eq!(
            probe_bytes(&br_wasm),
            Some((WebglEncoding::Brotli, WebglInnerKind::Wasm))
        );
        let (out_br, comp_br) = decompress_wasm_bytes_capped(&br_wasm, 1024).unwrap();
        assert_eq!(out_br, wasm);
        assert_eq!(comp_br, Some("brotli"));
    }

    #[test]
    fn sanitize_relative_path_rejects_traversal_and_cleans_windows_chars() {
        assert!(sanitize_relative_path("../evil.txt").is_err());
        assert!(sanitize_relative_path("a/../../b").is_err());
        let cleaned = sanitize_relative_path("Assets/<Bad>:Name?/file.png").unwrap();
        assert_eq!(cleaned, PathBuf::from("Assets/_Bad__Name_/file.png"));
    }
}

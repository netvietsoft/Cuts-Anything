//! Pure-Rust Defold HTML5 archive (`archive_files.json`, `game.arci` v4/v5, split
//! `game*.arcd`/`.arcd0..N`, `game.dmanifest`) inspector and extractor.
//!
//! Includes a 100% safe pure-Rust LZ4 block decompressor, SHA-1 entry matching
//! against `game.dmanifest` paths, `.texturec` / JPEG / PNG / WebP / OGG / WAV
//! recovery, and Lua bytecode inspection via [`crate::lua_bc`].
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

const MAX_DEFOLD_ENTRIES: usize = 500_000;
const MAX_DEFOLD_ARCD_BYTES: usize = 512 * 1024 * 1024;
const MAX_LZ4_OUT_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefoldArchiveEntry {
    pub index: usize,
    pub resource_offset: u32,
    pub size: u32,
    pub compressed_size: u32,
    pub is_compressed: bool,
    pub flags: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha1_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detected_kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefoldInspectReport {
    pub status: &'static str,
    pub archive_dir: String,
    pub arci_version: u32,
    pub hash_length: u32,
    pub arcd_pieces: usize,
    pub arcd_total_bytes: usize,
    pub total_entries: usize,
    pub compressed_entries: usize,
    pub manifest_paths_found: usize,
    pub sample_manifest_paths: Vec<String>,
    pub offset: usize,
    pub entries: Vec<DefoldArchiveEntry>,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefoldExtractedAsset {
    pub index: usize,
    pub kind: String,
    pub output_path: String,
    pub bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lua_functions: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefoldExtractReport {
    pub status: &'static str,
    pub archive_dir: String,
    pub arci_version: u32,
    pub total_entries: usize,
    pub extracted_count: usize,
    pub images_exported: usize,
    pub audio_exported: usize,
    pub lua_scripts_exported: usize,
    pub data_exported: usize,
    pub other_exported: usize,
    pub kind_counts: BTreeMap<String, usize>,
    pub manifest_paths_found: usize,
    pub output_dir: String,
    pub manifest_path: String,
    pub assets: Vec<DefoldExtractedAsset>,
}

/// Pure-Rust LZ4 raw block decompressor (used by Defold `game.arcd` chunks).
pub fn decompress_lz4_block(src: &[u8], expected_size: usize) -> Result<Vec<u8>> {
    ensure!(
        expected_size <= MAX_LZ4_OUT_BYTES,
        "LZ4 output size {expected_size} exceeds safety cap"
    );
    let mut out = Vec::with_capacity(expected_size);
    let mut ip = 0usize;
    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                ensure!(ip < src.len(), "truncated LZ4 literal length");
                let b = src[ip];
                ip += 1;
                lit_len = lit_len.saturating_add(usize::from(b));
                if b != 255 {
                    break;
                }
            }
        }
        ensure!(
            ip.checked_add(lit_len).is_some_and(|e| e <= src.len()),
            "truncated LZ4 literals"
        );
        out.extend_from_slice(&src[ip..ip + lit_len]);
        ip += lit_len;

        if ip >= src.len() {
            break;
        }
        ensure!(ip + 2 <= src.len(), "truncated LZ4 match offset");
        let offset = usize::from(u16::from_le_bytes([src[ip], src[ip + 1]]));
        ip += 2;
        ensure!(
            offset > 0 && offset <= out.len(),
            "invalid LZ4 match offset {offset} at out_len {}",
            out.len()
        );

        let mut match_len = usize::from(token & 0x0f) + 4;
        if (token & 0x0f) == 15 {
            loop {
                ensure!(ip < src.len(), "truncated LZ4 match length");
                let b = src[ip];
                ip += 1;
                match_len = match_len.saturating_add(usize::from(b));
                if b != 255 {
                    break;
                }
            }
        }
        ensure!(
            out.len().saturating_add(match_len) <= MAX_LZ4_OUT_BYTES,
            "LZ4 expansion exceeded safety cap"
        );
        for _ in 0..match_len {
            let b = out[out.len() - offset];
            out.push(b);
        }
    }
    Ok(out)
}

pub fn has_arci_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 28 {
        return false;
    }
    let ver = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let entry_cnt = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let entry_off = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let hash_off = u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
    (4..=6).contains(&ver)
        && entry_cnt > 0
        && entry_cnt <= MAX_DEFOLD_ENTRIES as u32
        && entry_off >= 28
        && (entry_off as usize) < bytes.len()
        && (hash_off as usize) <= bytes.len()
}

struct DiscoveredDefoldArchive {
    archive_dir: PathBuf,
    arci_path: PathBuf,
    arcd_paths: Vec<PathBuf>,
    dmanifest_path: Option<PathBuf>,
}

fn find_archive_dir(input: &Path) -> Option<PathBuf> {
    if input.is_file() {
        let name = input
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if name.ends_with(".arci") || name == "archive_files.json" {
            return input.parent().map(Path::to_path_buf);
        }
        return None;
    }
    if !input.is_dir() {
        return None;
    }
    for cand in [input.to_path_buf(), input.join("archive")] {
        if cand.join("archive_files.json").is_file()
            || cand.join("game.arci").is_file()
            || cand.join("game.arci0").is_file()
        {
            return Some(cand);
        }
    }
    None
}

fn arcd_piece_sort_key(path: &Path) -> (usize, String) {
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if let Some((_, suffix)) = fname.rsplit_once(".arcd")
        && let Ok(num) = suffix.parse::<usize>()
    {
        return (num, fname);
    }
    (0, fname)
}

fn discover_defold_archive(input: &Path) -> Result<DiscoveredDefoldArchive> {
    let archive_dir = find_archive_dir(input)
        .with_context(|| format!("no Defold archive directory found at {}", input.display()))?;

    let mut arci_pieces = Vec::new();
    let mut arcd_pieces = Vec::new();
    let mut dmanifest_path = None;

    // 1. Prefer `archive_files.json` ordering when present
    let af_json = archive_dir.join("archive_files.json");
    if af_json.is_file()
        && let Ok(txt) = fs::read_to_string(&af_json)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt)
        && let Some(content) = val["content"].as_array()
    {
        for item in content {
            let name = item["name"].as_str().unwrap_or("");
            let pieces: Vec<String> = item["pieces"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|p| p["name"].as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            if name.ends_with(".arci") {
                for p in pieces {
                    let full = archive_dir.join(&p);
                    if full.is_file() {
                        arci_pieces.push(full);
                    }
                }
            } else if name.ends_with(".arcd") {
                for p in pieces {
                    let full = archive_dir.join(&p);
                    if full.is_file() {
                        arcd_pieces.push(full);
                    }
                }
            } else if name.ends_with(".dmanifest") {
                for p in pieces {
                    let full = archive_dir.join(&p);
                    if full.is_file() {
                        dmanifest_path = Some(full);
                    }
                }
            }
        }
    }

    // 2. Fallback directory scan for `.arci*`, `.arcd*`, `.dmanifest*`
    if arci_pieces.is_empty() || arcd_pieces.is_empty() {
        let mut dir_entries: Vec<PathBuf> = fs::read_dir(&archive_dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        dir_entries.sort();
        for p in dir_entries {
            let lower = p
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if arci_pieces.is_empty() && (lower.ends_with(".arci") || lower.contains(".arci")) {
                arci_pieces.push(p);
            } else if lower.ends_with(".arcd") || lower.contains(".arcd") {
                if !arcd_pieces.contains(&p) {
                    arcd_pieces.push(p);
                }
            } else if dmanifest_path.is_none() && lower.contains(".dmanifest") {
                dmanifest_path = Some(p);
            }
        }
        arcd_pieces.sort_by_key(|p| arcd_piece_sort_key(p));
    }

    let arci_path = arci_pieces
        .into_iter()
        .next()
        .context("Defold archive missing game.arci")?;

    Ok(DiscoveredDefoldArchive {
        archive_dir,
        arci_path,
        arcd_paths: arcd_pieces,
        dmanifest_path,
    })
}

pub fn is_defold_dir(dir: &Path) -> bool {
    discover_defold_archive(dir).is_ok()
}

fn parse_arci(bytes: &[u8]) -> Result<(u32, u32, Vec<DefoldArchiveEntry>)> {
    ensure!(bytes.len() >= 32, "Defold .arci header too small");
    let version = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    let entry_count = u32::from_be_bytes(bytes[16..20].try_into().unwrap()) as usize;
    let entry_offset = u32::from_be_bytes(bytes[20..24].try_into().unwrap()) as usize;
    let hash_offset = u32::from_be_bytes(bytes[24..28].try_into().unwrap()) as usize;
    let hash_length = u32::from_be_bytes(bytes[28..32].try_into().unwrap());
    ensure!(
        (4..=6).contains(&version),
        "unsupported Defold .arci version {version}"
    );
    ensure!(
        entry_count <= MAX_DEFOLD_ENTRIES,
        "Defold .arci entry count {entry_count} exceeds limit"
    );
    let table_end = entry_offset
        .checked_add(
            entry_count
                .checked_mul(16)
                .context("entry table overflow")?,
        )
        .context("entry offset overflow")?;
    ensure!(
        table_end <= bytes.len(),
        "Defold .arci entry table exceeds file bounds"
    );

    // Defold v5 pads each hash slot to 64 bytes (`MAX_HASH_SIZE`); v4 uses hash_length (20).
    let hash_stride = if version >= 5 {
        64usize
    } else {
        (hash_length as usize).max(20)
    };
    let hlen = (hash_length as usize).clamp(1, hash_stride);

    let mut entries = Vec::with_capacity(entry_count);
    for i in 0..entry_count {
        let base = entry_offset + i * 16;
        let resource_offset = u32::from_be_bytes(bytes[base..base + 4].try_into().unwrap());
        let size = u32::from_be_bytes(bytes[base + 4..base + 8].try_into().unwrap());
        let compressed_size = u32::from_be_bytes(bytes[base + 8..base + 12].try_into().unwrap());
        let flags = u32::from_be_bytes(bytes[base + 12..base + 16].try_into().unwrap());
        let is_compressed = compressed_size != u32::MAX && compressed_size > 0;
        let sha1_hex = hash_offset
            .checked_add(i.saturating_mul(hash_stride))
            .and_then(|ho| bytes.get(ho..ho + hlen))
            .map(|h| {
                let mut s = String::with_capacity(h.len() * 2);
                for &b in h {
                    use std::fmt::Write as _;
                    let _ = write!(s, "{b:02x}");
                }
                s
            });
        entries.push(DefoldArchiveEntry {
            index: i,
            resource_offset,
            size,
            compressed_size,
            is_compressed,
            flags,
            sha1_hex,
            detected_kind: None,
        });
    }
    Ok((version, hash_length, entries))
}

fn extract_dmanifest_paths(dmanifest: &[u8]) -> Vec<String> {
    let mut paths = Vec::new();
    let mut i = 0usize;
    while i < dmanifest.len() {
        if dmanifest[i] == b'/' {
            let start = i;
            let mut j = i + 1;
            while j < dmanifest.len() {
                let b = dmanifest[j];
                if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.') {
                    j += 1;
                } else {
                    break;
                }
            }
            if j - start >= 5 {
                let s = String::from_utf8_lossy(&dmanifest[start..j]).into_owned();
                if s.contains('.') && !s.ends_with('.') && !s.contains("..") {
                    paths.push(s);
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn classify_defold_payload(data: &[u8]) -> (&'static str, &'static str, Vec<u8>) {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return ("image", "png", data.to_vec());
    }
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return ("image", "webp", data.to_vec());
    }
    if data.len() >= 4
        && data[0] == 0xff
        && data[1] == 0xd8
        && data[2] == 0xff
        && matches!(data[3], 0xe0 | 0xe1 | 0xdb | 0xfe)
    {
        return ("image", "jpg", data.to_vec());
    }
    if data.starts_with(b"OggS") {
        return ("audio", "ogg", data.to_vec());
    }
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WAVE" {
        return ("audio", "wav", data.to_vec());
    }
    if data.starts_with(b"ID3") {
        return ("audio", "mp3", data.to_vec());
    }
    if crate::lua_bc::has_luajit_magic(data) || crate::lua_bc::has_lua_magic(data) {
        return ("lua", "luac", data.to_vec());
    }
    // Defold `.luac` protobuf wrapper (`dmLuaDDF::LuaModule`) embeds `\x1bLJ` or `\x1bLua` inside first 64 bytes
    let head = &data[..data.len().min(64)];
    if let Some(pos) = find_subslice(head, b"\x1bLJ").or_else(|| find_subslice(head, b"\x1bLua")) {
        return ("lua", "luac", data[pos..].to_vec());
    }
    // Defold `.texturec` protobuf wrapper often embeds raw WebP/PNG/JPEG payloads
    let scan = &data[..data.len().min(512)];
    for i in 0..scan.len().saturating_sub(12) {
        if &data[i..i + 4] == b"RIFF" && &data[i + 8..i + 12] == b"WEBP" {
            let sz = u32::from_le_bytes(data[i + 4..i + 8].try_into().unwrap()) as usize + 8;
            return (
                "image",
                "webp",
                data[i..i.saturating_add(sz).min(data.len())].to_vec(),
            );
        }
    }
    if let Some(pos) = find_subslice(scan, b"\x89PNG\r\n\x1a\n") {
        return ("image", "png", data[pos..].to_vec());
    }
    for i in 0..scan.len().saturating_sub(4) {
        if data[i] == 0xff
            && data[i + 1] == 0xd8
            && data[i + 2] == 0xff
            && matches!(data[i + 3], 0xe0 | 0xe1 | 0xdb)
        {
            return ("image", "jpg", data[i..].to_vec());
        }
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let trimmed = text.trim();
        if ((trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']')))
            && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
        {
            return ("data", "json", data.to_vec());
        }
    }
    ("other", "bin", data.to_vec())
}

fn concat_arcd(paths: &[PathBuf]) -> Result<Vec<u8>> {
    let mut combined = Vec::new();
    for p in paths {
        let part = fs::read(p).with_context(|| format!("reading {}", p.display()))?;
        ensure!(
            combined.len().saturating_add(part.len()) <= MAX_DEFOLD_ARCD_BYTES,
            "Defold .arcd total size exceeds 512 MiB limit"
        );
        combined.extend_from_slice(&part);
    }
    Ok(combined)
}

pub fn inspect_path(input: &Path, offset: usize, limit: usize) -> DefoldInspectReport {
    let disc = match discover_defold_archive(input) {
        Ok(d) => d,
        Err(err) => {
            return DefoldInspectReport {
                status: "failed",
                archive_dir: input.display().to_string(),
                arci_version: 0,
                hash_length: 0,
                arcd_pieces: 0,
                arcd_total_bytes: 0,
                total_entries: 0,
                compressed_entries: 0,
                manifest_paths_found: 0,
                sample_manifest_paths: Vec::new(),
                offset,
                entries: Vec::new(),
                has_more: false,
                next_offset: None,
                message: Some(err.to_string()),
            };
        }
    };
    let arci_bytes = match fs::read(&disc.arci_path) {
        Ok(b) => b,
        Err(err) => {
            return DefoldInspectReport {
                status: "failed",
                archive_dir: disc.archive_dir.display().to_string(),
                arci_version: 0,
                hash_length: 0,
                arcd_pieces: disc.arcd_paths.len(),
                arcd_total_bytes: 0,
                total_entries: 0,
                compressed_entries: 0,
                manifest_paths_found: 0,
                sample_manifest_paths: Vec::new(),
                offset,
                entries: Vec::new(),
                has_more: false,
                next_offset: None,
                message: Some(err.to_string()),
            };
        }
    };
    let (ver, hlen, entries) = match parse_arci(&arci_bytes) {
        Ok(r) => r,
        Err(err) => {
            return DefoldInspectReport {
                status: "failed",
                archive_dir: disc.archive_dir.display().to_string(),
                arci_version: 0,
                hash_length: 0,
                arcd_pieces: disc.arcd_paths.len(),
                arcd_total_bytes: 0,
                total_entries: 0,
                compressed_entries: 0,
                manifest_paths_found: 0,
                sample_manifest_paths: Vec::new(),
                offset,
                entries: Vec::new(),
                has_more: false,
                next_offset: None,
                message: Some(err.to_string()),
            };
        }
    };
    let arcd_total_bytes: usize = disc
        .arcd_paths
        .iter()
        .filter_map(|p| fs::metadata(p).ok().map(|m| m.len() as usize))
        .sum();
    let manifest_paths = disc
        .dmanifest_path
        .as_ref()
        .and_then(|p| fs::read(p).ok())
        .map(|b| extract_dmanifest_paths(&b))
        .unwrap_or_default();

    let total = entries.len();
    let compressed_entries = entries.iter().filter(|e| e.is_compressed).count();
    let clamped = limit.max(1);
    let start = offset.min(total);
    let end = start.saturating_add(clamped).min(total);
    let has_more = end < total;

    DefoldInspectReport {
        status: "complete",
        archive_dir: disc.archive_dir.display().to_string(),
        arci_version: ver,
        hash_length: hlen,
        arcd_pieces: disc.arcd_paths.len(),
        arcd_total_bytes,
        total_entries: total,
        compressed_entries,
        manifest_paths_found: manifest_paths.len(),
        sample_manifest_paths: manifest_paths.into_iter().take(40).collect(),
        offset: start,
        entries: entries[start..end].to_vec(),
        has_more,
        next_offset: has_more.then_some(end),
        message: None,
    }
}

/// Unpack a Defold HTML5 archive into browser-ready `textures/`, `audio/`,
/// `scripts/` (with Lua bytecode inspection), `data/`, `other/`, plus `kit-manifest.json`.
pub fn extract_defold(
    input: &Path,
    output_dir: &Path,
    limit: usize,
    include_other: bool,
) -> Result<DefoldExtractReport> {
    let disc = discover_defold_archive(input)?;
    let arci_bytes = fs::read(&disc.arci_path)?;
    let (ver, _hlen, entries) = parse_arci(&arci_bytes)?;
    let arcd = concat_arcd(&disc.arcd_paths)?;
    let manifest_paths = disc
        .dmanifest_path
        .as_ref()
        .and_then(|p| fs::read(p).ok())
        .map(|b| extract_dmanifest_paths(&b))
        .unwrap_or_default();

    fs::create_dir_all(output_dir)?;
    let tex_dir = output_dir.join("textures");
    let aud_dir = output_dir.join("audio");
    let script_dir = output_dir.join("scripts");
    let data_dir = output_dir.join("data");
    let other_dir = output_dir.join("other");

    if !manifest_paths.is_empty() {
        fs::create_dir_all(&data_dir)?;
        fs::write(
            data_dir.join("dmanifest-paths.json"),
            serde_json::to_string_pretty(&manifest_paths)?,
        )?;
    }

    let mut kind_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut assets = Vec::new();
    let mut images_exported = 0usize;
    let mut audio_exported = 0usize;
    let mut lua_scripts_exported = 0usize;
    let mut data_exported = 0usize;
    let mut other_exported = 0usize;
    let mut counters: HashMap<&'static str, usize> = HashMap::new();
    let cap = limit.max(1);

    for e in &entries {
        let start = e.resource_offset as usize;
        let raw_len = if e.is_compressed {
            e.compressed_size as usize
        } else {
            e.size as usize
        };
        let Some(end) = start.checked_add(raw_len) else {
            continue;
        };
        if end > arcd.len() || raw_len == 0 {
            continue;
        }
        let slice = &arcd[start..end];
        let payload = if e.is_compressed {
            match decompress_lz4_block(slice, e.size as usize) {
                Ok(dec) => dec,
                Err(_) => continue,
            }
        } else {
            slice.to_vec()
        };

        let (kind, ext, out_bytes) = classify_defold_payload(&payload);
        *kind_counts.entry(format!("{kind}:{ext}")).or_insert(0) += 1;

        if kind == "other" && !include_other {
            continue;
        }
        if assets.len() >= cap {
            continue;
        }

        let target_dir = match kind {
            "image" => {
                images_exported += 1;
                &tex_dir
            }
            "audio" => {
                audio_exported += 1;
                &aud_dir
            }
            "lua" => {
                lua_scripts_exported += 1;
                &script_dir
            }
            "data" => {
                data_exported += 1;
                &data_dir
            }
            _ => {
                other_exported += 1;
                &other_dir
            }
        };
        fs::create_dir_all(target_dir)?;
        let n = counters.entry(kind).or_insert(0);
        *n += 1;
        let fname = format!("{kind}_{:04}_e{}.{ext}", *n, e.index);
        let dest = target_dir.join(&fname);
        fs::write(&dest, &out_bytes).with_context(|| format!("writing {}", dest.display()))?;

        let lua_functions = if kind == "lua" {
            let opts = crate::lua_bc::LuaOptions::default();
            let lrep = crate::lua_bc::inspect(&out_bytes, &opts);
            if let Ok(decomp) = crate::lua_bc::decompile(&out_bytes, None, &opts) {
                let lua_src = target_dir.join(format!("{kind}_{:04}_e{}.lua", *n, e.index));
                let _ = fs::write(&lua_src, decomp.source.as_bytes());
            }
            Some(lrep.proto_count)
        } else {
            None
        };

        assets.push(DefoldExtractedAsset {
            index: e.index,
            kind: kind.to_owned(),
            output_path: dest.display().to_string(),
            bytes: out_bytes.len(),
            lua_functions,
        });
    }

    let manifest_path = output_dir.join("kit-manifest.json");
    let report = DefoldExtractReport {
        status: "complete",
        archive_dir: disc.archive_dir.display().to_string(),
        arci_version: ver,
        total_entries: entries.len(),
        extracted_count: assets.len(),
        images_exported,
        audio_exported,
        lua_scripts_exported,
        data_exported,
        other_exported,
        kind_counts,
        manifest_paths_found: manifest_paths.len(),
        output_dir: output_dir.display().to_string(),
        manifest_path: manifest_path.display().to_string(),
        assets,
    };
    fs::write(&manifest_path, serde_json::to_string_pretty(&report)?)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4_block_decompresses_literals_and_overlapping_rle_match() {
        // Token 0x24 = 2 literals ("AB"), match_len = 4 + 4 = 8 from offset 2 -> "ABABABABAB"
        let compressed = [0x24u8, b'A', b'B', 0x02, 0x00];
        let out = decompress_lz4_block(&compressed, 10).unwrap();
        assert_eq!(out, b"ABABABABAB");
    }

    #[test]
    fn defold_archive_splits_lz4_and_extracts_media() {
        let jpg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00";
        let ogg = b"OggS\x00\x02sample_ogg_stream";
        // LZ4 literal-only block for JSON `{"ok":true}` (11 bytes -> token 0xB0)
        let json_raw = br#"{"ok":true}"#;
        let mut json_lz4 = vec![0xb0u8];
        json_lz4.extend_from_slice(json_raw);

        let mut arcd = Vec::new();
        let off0 = arcd.len() as u32;
        arcd.extend_from_slice(jpg);
        let off1 = arcd.len() as u32;
        arcd.extend_from_slice(ogg);
        let off2 = arcd.len() as u32;
        arcd.extend_from_slice(&json_lz4);

        // Split arcd across 2 pieces
        let split_at = arcd.len() / 2;
        let mut arci = Vec::new();
        arci.extend_from_slice(&5u32.to_be_bytes()); // version 5
        arci.extend_from_slice(&0u32.to_be_bytes()); // pad
        arci.extend_from_slice(&0u64.to_be_bytes()); // userdata
        arci.extend_from_slice(&3u32.to_be_bytes()); // entry_count
        arci.extend_from_slice(&32u32.to_be_bytes()); // entry_offset
        let hash_off = 32u32 + 3 * 16;
        arci.extend_from_slice(&hash_off.to_be_bytes()); // hash_offset
        arci.extend_from_slice(&20u32.to_be_bytes()); // hash_length
        // Entries
        for (off, sz, csz) in [
            (off0, jpg.len() as u32, u32::MAX),
            (off1, ogg.len() as u32, u32::MAX),
            (off2, json_raw.len() as u32, json_lz4.len() as u32),
        ] {
            arci.extend_from_slice(&off.to_be_bytes());
            arci.extend_from_slice(&sz.to_be_bytes());
            arci.extend_from_slice(&csz.to_be_bytes());
            arci.extend_from_slice(&0u32.to_be_bytes());
        }
        arci.extend_from_slice(&vec![0xabu8; 3 * 64]); // 3 SHA-1 hash slots

        let root = crate::store::trust::tests::scratch("defold-unpack");
        let staging = crate::store::Materialization::new(&root).unwrap();
        let dir = staging.directory();
        let arch = dir.join("archive");
        fs::create_dir_all(&arch).unwrap();
        fs::write(arch.join("game.arci"), &arci).unwrap();
        fs::write(arch.join("game.arcd0"), &arcd[..split_at]).unwrap();
        fs::write(arch.join("game.arcd1"), &arcd[split_at..]).unwrap();
        fs::write(
            arch.join("game.dmanifest"),
            b"\x0a\x10/main/hero.jpg\x0a\x10/sfx/hit.ogg",
        )
        .unwrap();

        let insp = inspect_path(dir, 0, 10);
        assert_eq!(insp.status, "complete");
        assert_eq!(insp.total_entries, 3);
        assert_eq!(insp.compressed_entries, 1);
        assert_eq!(insp.manifest_paths_found, 2);

        let out_dir = dir.join("out");
        let rep = extract_defold(dir, &out_dir, 100, false).unwrap();
        assert_eq!(rep.images_exported, 1);
        assert_eq!(rep.audio_exported, 1);
        assert_eq!(rep.data_exported, 1);
    }
}

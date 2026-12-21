//! Pure-Rust Godot Engine `.pck` (`GDPC` v1–v4) archive inspector and media/resource extractor.
//!
//! Supports Godot 3.x (`GDPC v1`) and Godot 4.x (`GDPC v2/v3/v4`, including `PACK_REL_FILEBASE`),
//! unwrapping `.ctex`/`.stex` textures to `.webp`/`.png`/`.jpg` (plus raw GPU texture decoding),
//! `.oggstr`/`.oggvorbisstr` -> `.ogg`, `.mp3str` -> `.mp3`, and extracting `.json`/`.tscn`/
//! `.tres`/`.gd`/`.gdc`/fonts/3D scenes for HTML5 conversion.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use flate2::{Compression, Crc, write::ZlibEncoder};
use serde::{Deserialize, Serialize};

pub const GDPC_MAGIC: &[u8; 4] = b"GDPC";
const MAX_PCK_FILES: usize = 500_000;
const MAX_PCK_PATH_BYTES: usize = 4096;
const MAX_EXTRACT_ENTRY_BYTES: u64 = 256 * 1024 * 1024;
const PACK_DIR_ENCRYPTED: u32 = 1 << 0;
const PACK_REL_FILEBASE: u32 = 1 << 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GodotPckEntry {
    pub index: usize,
    pub path: String,
    pub offset: u64,
    pub size: u64,
    pub flags: u32,
    pub encrypted: bool,
    pub md5: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GodotPckReport {
    pub status: &'static str,
    pub pack_version: u32,
    pub engine_version: String,
    pub flags: u32,
    pub dir_encrypted: bool,
    pub rel_filebase: bool,
    pub file_base: u64,
    pub dir_offset: u64,
    pub total_files: usize,
    pub total_payload_bytes: u64,
    pub extension_counts: BTreeMap<String, usize>,
    pub offset: usize,
    pub entries: Vec<GodotPckEntry>,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GodotExtractedAsset {
    pub source_path: String,
    pub kind: String,
    pub output_path: String,
    pub bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GodotExtractReport {
    pub status: &'static str,
    pub input_path: String,
    pub pack_version: u32,
    pub engine_version: String,
    pub total_files: usize,
    pub extracted_count: usize,
    pub images_exported: usize,
    pub audio_exported: usize,
    pub data_exported: usize,
    pub scripts_exported: usize,
    pub fonts_exported: usize,
    pub other_exported: usize,
    pub skipped_encrypted: usize,
    pub output_dir: String,
    pub manifest_path: String,
    pub assets: Vec<GodotExtractedAsset>,
}

struct ParsedPckHeader {
    pack_version: u32,
    ver_major: u32,
    ver_minor: u32,
    ver_patch: u32,
    flags: u32,
    file_base: u64,
    dir_offset: u64,
}

pub fn has_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 20 && &bytes[..4] == GDPC_MAGIC
}

fn read_u32_le<R: Read>(r: &mut R) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64_le<R: Read>(r: &mut R) -> Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn parse_header<R: Read + Seek>(reader: &mut R, file_len: u64) -> Result<ParsedPckHeader> {
    reader.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    ensure!(&magic == GDPC_MAGIC, "missing GDPC magic");
    let pack_version = read_u32_le(reader)?;
    ensure!(
        (1..=4).contains(&pack_version),
        "unsupported Godot PCK format version {pack_version}"
    );
    let ver_major = read_u32_le(reader)?;
    let ver_minor = read_u32_le(reader)?;
    let ver_patch = read_u32_le(reader)?;

    let (flags, file_base, dir_offset) = match pack_version {
        1 => (0u32, 0u64, 84u64),
        2 => {
            let flags = read_u32_le(reader)?;
            let file_base = read_u64_le(reader)?;
            (flags, file_base, 96u64)
        }
        3 | 4 => {
            let flags = read_u32_le(reader)?;
            let file_base = read_u64_le(reader)?;
            let dir_offset = read_u64_le(reader)?;
            (flags, file_base, dir_offset)
        }
        _ => bail!("unsupported Godot PCK version {pack_version}"),
    };

    ensure!(
        dir_offset <= file_len,
        "Godot PCK directory offset 0x{dir_offset:x} exceeds file size {file_len}"
    );

    Ok(ParsedPckHeader {
        pack_version,
        ver_major,
        ver_minor,
        ver_patch,
        flags,
        file_base,
        dir_offset,
    })
}

fn parse_directory<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    hdr: &ParsedPckHeader,
) -> Result<Vec<GodotPckEntry>> {
    if (hdr.flags & PACK_DIR_ENCRYPTED) != 0 {
        return Ok(Vec::new());
    }
    reader.seek(SeekFrom::Start(hdr.dir_offset))?;
    let file_count = read_u32_le(reader)? as usize;
    ensure!(
        file_count <= MAX_PCK_FILES,
        "Godot PCK file count {file_count} exceeds limit"
    );

    let mut entries = Vec::with_capacity(file_count.min(65_536));
    for idx in 0..file_count {
        let plen = read_u32_le(reader)? as usize;
        ensure!(
            plen <= MAX_PCK_PATH_BYTES,
            "Godot PCK entry {idx} path length {plen} exceeds limit"
        );
        let mut pbuf = vec![0u8; plen];
        reader.read_exact(&mut pbuf)?;
        while pbuf.last() == Some(&0) {
            pbuf.pop();
        }
        let path = String::from_utf8_lossy(&pbuf).into_owned();
        let raw_offset = read_u64_le(reader)?;
        let size = read_u64_le(reader)?;
        let mut md5 = [0u8; 16];
        reader.read_exact(&mut md5)?;
        let entry_flags = if hdr.pack_version >= 2 {
            read_u32_le(reader)?
        } else {
            0
        };

        let abs_offset = if hdr.pack_version >= 2 {
            hdr.file_base.saturating_add(raw_offset)
        } else {
            raw_offset
        };
        let encrypted = (entry_flags & 1) != 0;
        if abs_offset.saturating_add(size) <= file_len {
            entries.push(GodotPckEntry {
                index: idx,
                path,
                offset: abs_offset,
                size,
                flags: entry_flags,
                encrypted,
                md5: hex_lower(&md5),
            });
        }
    }
    Ok(entries)
}

pub fn inspect_reader<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    offset: usize,
    limit: usize,
) -> GodotPckReport {
    let hdr = match parse_header(reader, file_len) {
        Ok(h) => h,
        Err(err) => {
            return GodotPckReport {
                status: "failed",
                pack_version: 0,
                engine_version: String::new(),
                flags: 0,
                dir_encrypted: false,
                rel_filebase: false,
                file_base: 0,
                dir_offset: 0,
                total_files: 0,
                total_payload_bytes: 0,
                extension_counts: BTreeMap::new(),
                offset,
                entries: Vec::new(),
                has_more: false,
                next_offset: None,
                message: Some(err.to_string()),
            };
        }
    };
    let engine_version = format!("{}.{}.{}", hdr.ver_major, hdr.ver_minor, hdr.ver_patch);
    let dir_encrypted = (hdr.flags & PACK_DIR_ENCRYPTED) != 0;
    let rel_filebase = (hdr.flags & PACK_REL_FILEBASE) != 0;
    if dir_encrypted {
        return GodotPckReport {
            status: "encrypted_directory",
            pack_version: hdr.pack_version,
            engine_version,
            flags: hdr.flags,
            dir_encrypted: true,
            rel_filebase,
            file_base: hdr.file_base,
            dir_offset: hdr.dir_offset,
            total_files: 0,
            total_payload_bytes: 0,
            extension_counts: BTreeMap::new(),
            offset,
            entries: Vec::new(),
            has_more: false,
            next_offset: None,
            message: Some("Godot PCK directory table is AES-encrypted".to_owned()),
        };
    }

    match parse_directory(reader, file_len, &hdr) {
        Ok(all) => {
            let total_files = all.len();
            let mut total_payload_bytes = 0u64;
            let mut ext_counts: BTreeMap<String, usize> = BTreeMap::new();
            for e in &all {
                total_payload_bytes = total_payload_bytes.saturating_add(e.size);
                let ext = Path::new(&e.path)
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_else(|| "(none)".to_owned());
                *ext_counts.entry(ext).or_insert(0) += 1;
            }
            let clamped = limit.max(1);
            let start = offset.min(total_files);
            let end = start.saturating_add(clamped).min(total_files);
            let has_more = end < total_files;
            GodotPckReport {
                status: "complete",
                pack_version: hdr.pack_version,
                engine_version,
                flags: hdr.flags,
                dir_encrypted: false,
                rel_filebase,
                file_base: hdr.file_base,
                dir_offset: hdr.dir_offset,
                total_files,
                total_payload_bytes,
                extension_counts: ext_counts,
                offset: start,
                entries: all[start..end].to_vec(),
                has_more,
                next_offset: has_more.then_some(end),
                message: None,
            }
        }
        Err(err) => GodotPckReport {
            status: "failed",
            pack_version: hdr.pack_version,
            engine_version,
            flags: hdr.flags,
            dir_encrypted: false,
            rel_filebase,
            file_base: hdr.file_base,
            dir_offset: hdr.dir_offset,
            total_files: 0,
            total_payload_bytes: 0,
            extension_counts: BTreeMap::new(),
            offset,
            entries: Vec::new(),
            has_more: false,
            next_offset: None,
            message: Some(err.to_string()),
        },
    }
}

pub fn inspect_path(path: &Path, offset: usize, limit: usize) -> GodotPckReport {
    let Ok(mut file) = File::open(path) else {
        return GodotPckReport {
            status: "failed",
            pack_version: 0,
            engine_version: String::new(),
            flags: 0,
            dir_encrypted: false,
            rel_filebase: false,
            file_base: 0,
            dir_offset: 0,
            total_files: 0,
            total_payload_bytes: 0,
            extension_counts: BTreeMap::new(),
            offset,
            entries: Vec::new(),
            has_more: false,
            next_offset: None,
            message: Some(format!("could not open {}", path.display())),
        };
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    inspect_reader(&mut file, len, offset, limit)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn encode_rgba8_png(width: u32, height: u32, rgba8: &[u8]) -> Result<Vec<u8>> {
    let row_bytes = (width as usize) * 4;
    ensure!(rgba8.len() == row_bytes * (height as usize));
    let mut out = Vec::with_capacity(rgba8.len() / 2 + 128);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 6;
    write_png_chunk(&mut out, b"IHDR", &ihdr)?;
    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::fast());
    for row in rgba8.chunks_exact(row_bytes) {
        zlib.write_all(&[0])?;
        zlib.write_all(row)?;
    }
    let compressed = zlib.finish()?;
    write_png_chunk(&mut out, b"IDAT", &compressed)?;
    write_png_chunk(&mut out, b"IEND", &[])?;
    Ok(out)
}

fn write_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len()).context("PNG chunk too large")?;
    let mut crc = Crc::new();
    crc.update(kind);
    crc.update(data);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc.sum().to_be_bytes());
    Ok(())
}

/// Unwrap Godot `.ctex` (`GST2`) / `.stex` (`GDST`) compressed textures into
/// browser-ready `.webp`, `.png`, or `.jpg`.
fn decode_godot_texture(raw: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    let scan_end = raw.len().min(256);
    // 1. Embedded WebP (`RIFF....WEBP`)
    for i in 0..scan_end.saturating_sub(12) {
        if &raw[i..i + 4] == b"RIFF" && &raw[i + 8..i + 12] == b"WEBP" {
            let riff_sz = u32::from_le_bytes(raw[i + 4..i + 8].try_into().unwrap()) as usize + 8;
            let end = i.saturating_add(riff_sz).min(raw.len());
            return Some(("webp", raw[i..end].to_vec()));
        }
    }
    // 2. Embedded PNG
    if let Some(pos) = find_subslice(&raw[..scan_end], b"\x89PNG\r\n\x1a\n") {
        return Some(("png", raw[pos..].to_vec()));
    }
    // 3. Embedded JPEG (only if valid SOF/JFIF/Exif marker after header)
    for i in 0..scan_end.saturating_sub(4) {
        if raw[i] == 0xff
            && raw[i + 1] == 0xd8
            && raw[i + 2] == 0xff
            && matches!(raw[i + 3], 0xe0 | 0xe1 | 0xdb | 0xfe)
        {
            return Some(("jpg", raw[i..].to_vec()));
        }
    }
    // 4. Uncompressed `GST2` (Godot 4) RGBA8 / RGB8 fallback
    // GST2 header: magic(4) + ver(4) + w(4) + h(4) + flags(4) + limit(4) + reserved(12) +
    // data_format(4: 0=Image,1=PNG,2=WebP,3=Basis) + w2(2) + h2(2) + mipmaps(4) + img_fmt(4)
    if raw.len() > 56 && &raw[..4] == b"GST2" {
        let data_fmt = u32::from_le_bytes(raw[36..40].try_into().unwrap());
        let w = u32::from(u16::from_le_bytes(raw[40..42].try_into().unwrap()));
        let h = u32::from(u16::from_le_bytes(raw[42..44].try_into().unwrap()));
        let img_fmt = u32::from_le_bytes(raw[48..52].try_into().unwrap());
        if data_fmt == 0 && w > 0 && h > 0 && w <= 8192 && h <= 8192 {
            let pix = &raw[52..];
            // Godot Image::Format: 4=RGB8, 5=RGBA8, 17=DXT1, 19=DXT5, 25=BPTC_RGBA (BC7)
            match img_fmt {
                5 if pix.len() >= (w as usize) * (h as usize) * 4 => {
                    if let Ok(png) = encode_rgba8_png(w, h, &pix[..(w as usize) * (h as usize) * 4])
                    {
                        return Some(("png", png));
                    }
                }
                4 if pix.len() >= (w as usize) * (h as usize) * 3 => {
                    let mut rgba = Vec::with_capacity((w as usize) * (h as usize) * 4);
                    for rgb in pix[..(w as usize) * (h as usize) * 3].chunks_exact(3) {
                        rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
                    }
                    if let Ok(png) = encode_rgba8_png(w, h, &rgba) {
                        return Some(("png", png));
                    }
                }
                17 | 19 | 25 => {
                    let mut img = vec![0u32; (w as usize) * (h as usize)];
                    let ok = match img_fmt {
                        17 => texture2ddecoder::decode_bc1(pix, w as usize, h as usize, &mut img),
                        19 => texture2ddecoder::decode_bc3(pix, w as usize, h as usize, &mut img),
                        25 => texture2ddecoder::decode_bc7(pix, w as usize, h as usize, &mut img),
                        _ => Err("unsupported"),
                    };
                    if ok.is_ok() {
                        let mut rgba = Vec::with_capacity(img.len() * 4);
                        for px in img {
                            let [b, g, r, a] = px.to_le_bytes();
                            rgba.extend_from_slice(&[r, g, b, a]);
                        }
                        if let Ok(png) = encode_rgba8_png(w, h, &rgba) {
                            return Some(("png", png));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    None
}

/// Unwrap Godot `.oggstr`/`.oggvorbisstr` or `.mp3str` binary resources into raw `.ogg`/`.mp3`.
fn decode_godot_audio(ext: &str, raw: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    match ext {
        "oggstr" | "oggvorbisstr" => {
            let pos = find_subslice(raw, b"OggS")?;
            Some(("ogg", raw[pos..].to_vec()))
        }
        "mp3str" => {
            if let Some(pos) = find_subslice(raw, b"ID3") {
                return Some(("mp3", raw[pos..].to_vec()));
            }
            for i in 0..raw.len().saturating_sub(4) {
                if raw[i] == 0xff && matches!(raw[i + 1], 0xfb | 0xfa | 0xf3 | 0xf2 | 0xe3) {
                    return Some(("mp3", raw[i..].to_vec()));
                }
            }
            None
        }
        _ => None,
    }
}

fn sanitize_stem(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['.', '_', '-']);
    if trimmed.is_empty() {
        fallback.to_owned()
    } else if trimmed.len() > 120 {
        trimmed[..120].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn unique_file(dir: &Path, stem: &str, ext: &str, used: &mut HashMap<String, usize>) -> PathBuf {
    let key = format!("{}.{}", stem.to_ascii_lowercase(), ext.to_ascii_lowercase());
    let n = used.entry(key).or_insert(0);
    *n += 1;
    let name = if *n == 1 {
        format!("{stem}.{ext}")
    } else {
        format!("{stem}_{}.{ext}", *n)
    };
    dir.join(name)
}

/// Discover the primary `.pck` file inside a directory or return the given file path.
pub fn discover_pck_file(input: &Path) -> Option<PathBuf> {
    if input.is_file() {
        let mut f = File::open(input).ok()?;
        let mut head = [0u8; 20];
        let n = f.read(&mut head).ok()?;
        return has_magic(&head[..n]).then(|| input.to_path_buf());
    }
    if !input.is_dir() {
        return None;
    }
    let mut cands = Vec::new();
    let mut stack = vec![(input.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() && depth < 3 {
                stack.push((p, depth + 1));
            } else if p.is_file() {
                let lower = p
                    .file_name()
                    .map(|s| s.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                if lower.ends_with(".pck")
                    && let Ok(mut f) = File::open(&p)
                {
                    let mut head = [0u8; 20];
                    if f.read(&mut head).is_ok_and(|n| has_magic(&head[..n])) {
                        let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                        cands.push((sz, p));
                    }
                }
            }
        }
    }
    cands.sort_by_key(|(sz, _)| std::cmp::Reverse(*sz));
    cands.into_iter().next().map(|(_, p)| p)
}

/// Unpack a Godot `.pck` (`GDPC v1–v4`) into a browser-ready HTML5 asset directory:
/// `textures/`, `audio/`, `data/`, `scripts/`, `fonts/`, `other/`, plus `kit-manifest.json`.
pub fn extract_pck(
    input: &Path,
    output_dir: &Path,
    limit: usize,
    decode_media: bool,
) -> Result<GodotExtractReport> {
    let pck_path = discover_pck_file(input)
        .with_context(|| format!("no valid GDPC .pck found at {}", input.display()))?;
    let mut file =
        File::open(&pck_path).with_context(|| format!("opening {}", pck_path.display()))?;
    let file_len = file.metadata()?.len();
    let hdr = parse_header(&mut file, file_len)?;
    ensure!(
        (hdr.flags & PACK_DIR_ENCRYPTED) == 0,
        "Godot PCK directory table is encrypted"
    );
    let entries = parse_directory(&mut file, file_len, &hdr)?;
    let engine_version = format!("{}.{}.{}", hdr.ver_major, hdr.ver_minor, hdr.ver_patch);

    fs::create_dir_all(output_dir)?;
    let tex_dir = output_dir.join("textures");
    let aud_dir = output_dir.join("audio");
    let data_dir = output_dir.join("data");
    let script_dir = output_dir.join("scripts");
    let font_dir = output_dir.join("fonts");
    let other_dir = output_dir.join("other");

    let mut used = HashMap::new();
    let mut assets = Vec::new();
    let mut images_exported = 0usize;
    let mut audio_exported = 0usize;
    let mut data_exported = 0usize;
    let mut scripts_exported = 0usize;
    let mut fonts_exported = 0usize;
    let mut other_exported = 0usize;
    let mut skipped_encrypted = 0usize;
    let cap = limit.max(1);

    for e in &entries {
        if assets.len() >= cap {
            break;
        }
        if e.encrypted {
            skipped_encrypted += 1;
            continue;
        }
        if e.size == 0 || e.size > MAX_EXTRACT_ENTRY_BYTES {
            continue;
        }
        let clean_rel = e
            .path
            .strip_prefix("res://")
            .unwrap_or(&e.path)
            .trim_start_matches('/');
        let file_name = Path::new(clean_rel)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("asset");
        let ext = Path::new(file_name)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let raw_stem = Path::new(file_name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("asset");
        // Strip `.png-hash` / `.ogg-hash` Godot import cache names back to readable base name
        let nice_stem = raw_stem.split_once('.').map(|(a, _)| a).unwrap_or(raw_stem);
        let stem = sanitize_stem(nice_stem, &format!("entry_{}", e.index));

        file.seek(SeekFrom::Start(e.offset))?;
        let mut buf = vec![0u8; e.size as usize];
        file.read_exact(&mut buf)?;

        let (kind, target_dir, out_ext, out_bytes, note) =
            if decode_media && matches!(ext.as_str(), "ctex" | "stex") {
                if let Some((dext, decoded)) = decode_godot_texture(&buf) {
                    images_exported += 1;
                    ("image", &tex_dir, dext.to_owned(), decoded, None)
                } else {
                    other_exported += 1;
                    (
                        "texture_raw",
                        &other_dir,
                        ext.clone(),
                        buf,
                        Some("unrecognized ctex/stex inner payload".to_owned()),
                    )
                }
            } else if matches!(
                ext.as_str(),
                "png" | "webp" | "jpg" | "jpeg" | "svg" | "bmp"
            ) {
                images_exported += 1;
                ("image", &tex_dir, ext.clone(), buf, None)
            } else if decode_media && matches!(ext.as_str(), "oggstr" | "oggvorbisstr" | "mp3str") {
                if let Some((dext, decoded)) = decode_godot_audio(&ext, &buf) {
                    audio_exported += 1;
                    ("audio", &aud_dir, dext.to_owned(), decoded, None)
                } else {
                    other_exported += 1;
                    ("audio_raw", &other_dir, ext.clone(), buf, None)
                }
            } else if matches!(ext.as_str(), "ogg" | "mp3" | "wav" | "m4a" | "sample") {
                audio_exported += 1;
                ("audio", &aud_dir, ext.clone(), buf, None)
            } else if matches!(ext.as_str(), "gd" | "gdc" | "gdshader" | "shader") {
                scripts_exported += 1;
                ("script", &script_dir, ext.clone(), buf, None)
            } else if matches!(ext.as_str(), "ttf" | "otf" | "woff" | "woff2" | "fontdata") {
                fonts_exported += 1;
                ("font", &font_dir, ext.clone(), buf, None)
            } else if matches!(
                ext.as_str(),
                "json" | "tscn" | "tres" | "cfg" | "txt" | "csv" | "xml" | "ini" | "glb" | "gltf"
            ) {
                data_exported += 1;
                ("data", &data_dir, ext.clone(), buf, None)
            } else {
                // Skip tiny `.import` / `.remap` / `.md5` cache sidecars unless needed
                if matches!(ext.as_str(), "import" | "remap" | "md5" | "uid") {
                    continue;
                }
                other_exported += 1;
                let fallback_ext = if ext.is_empty() {
                    "bin".to_owned()
                } else {
                    ext.clone()
                };
                ("other", &other_dir, fallback_ext, buf, None)
            };

        fs::create_dir_all(target_dir)?;
        let dest = unique_file(target_dir, &stem, &out_ext, &mut used);
        fs::write(&dest, &out_bytes).with_context(|| format!("writing {}", dest.display()))?;
        assets.push(GodotExtractedAsset {
            source_path: e.path.clone(),
            kind: kind.to_owned(),
            output_path: dest.display().to_string(),
            bytes: out_bytes.len(),
            note,
        });
    }

    let manifest_path = output_dir.join("kit-manifest.json");
    let report = GodotExtractReport {
        status: "complete",
        input_path: pck_path.display().to_string(),
        pack_version: hdr.pack_version,
        engine_version,
        total_files: entries.len(),
        extracted_count: assets.len(),
        images_exported,
        audio_exported,
        data_exported,
        scripts_exported,
        fonts_exported,
        other_exported,
        skipped_encrypted,
        output_dir: output_dir.display().to_string(),
        manifest_path: manifest_path.display().to_string(),
        assets,
    };
    fs::write(&manifest_path, serde_json::to_string_pretty(&report)?)?;
    Ok(report)
}

/// Helper to construct a synthetic Godot `.pck` (`GDPC v1..=v4`) in tests.
pub fn build_sample_pck(pack_version: u32, entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(GDPC_MAGIC);
    out.extend_from_slice(&pack_version.to_le_bytes());
    out.extend_from_slice(&4u32.to_le_bytes()); // major
    out.extend_from_slice(&5u32.to_le_bytes()); // minor
    out.extend_from_slice(&0u32.to_le_bytes()); // patch

    let mut dir_buf = Vec::new();
    dir_buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());

    let mut payload_buf = Vec::new();
    let header_len = match pack_version {
        1 => 84usize,
        2 => 96usize,
        _ => 104usize,
    };

    // Pre-size directory to compute payload offsets
    let mut dir_size = 4usize;
    for (name, _) in entries {
        let padded = (name.len() + 3) & !3;
        dir_size += 4 + padded + 8 + 8 + 16 + if pack_version >= 2 { 4 } else { 0 };
    }

    let (flags, file_base, dir_offset) = if pack_version >= 3 {
        let fb = header_len as u64;
        // Put payloads first at header_len, directory after payloads (Godot 4.5+ v3/v4 layout)
        for (name, data) in entries {
            let rel_off = payload_buf.len() as u64;
            payload_buf.extend_from_slice(data);
            let mut pb = name.as_bytes().to_vec();
            while pb.len() % 4 != 0 {
                pb.push(0);
            }
            dir_buf.extend_from_slice(&(pb.len() as u32).to_le_bytes());
            dir_buf.extend_from_slice(&pb);
            dir_buf.extend_from_slice(&rel_off.to_le_bytes());
            dir_buf.extend_from_slice(&(data.len() as u64).to_le_bytes());
            dir_buf.extend_from_slice(&[0u8; 16]);
            dir_buf.extend_from_slice(&0u32.to_le_bytes());
        }
        (PACK_REL_FILEBASE, fb, fb + payload_buf.len() as u64)
    } else {
        let fb = if pack_version == 2 {
            (header_len + dir_size) as u64
        } else {
            0u64
        };
        let base_for_v1 = (header_len + dir_size) as u64;
        for (name, data) in entries {
            let off = if pack_version == 2 {
                payload_buf.len() as u64
            } else {
                base_for_v1 + payload_buf.len() as u64
            };
            payload_buf.extend_from_slice(data);
            let mut pb = name.as_bytes().to_vec();
            while pb.len() % 4 != 0 {
                pb.push(0);
            }
            dir_buf.extend_from_slice(&(pb.len() as u32).to_le_bytes());
            dir_buf.extend_from_slice(&pb);
            dir_buf.extend_from_slice(&off.to_le_bytes());
            dir_buf.extend_from_slice(&(data.len() as u64).to_le_bytes());
            dir_buf.extend_from_slice(&[0u8; 16]);
            if pack_version >= 2 {
                dir_buf.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        (0u32, fb, header_len as u64)
    };

    if pack_version == 1 {
        out.extend_from_slice(&[0u8; 64]);
        out.extend_from_slice(&dir_buf);
        out.extend_from_slice(&payload_buf);
    } else if pack_version == 2 {
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&file_base.to_le_bytes());
        out.extend_from_slice(&[0u8; 64]);
        out.extend_from_slice(&dir_buf);
        out.extend_from_slice(&payload_buf);
    } else {
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&file_base.to_le_bytes());
        out.extend_from_slice(&dir_offset.to_le_bytes());
        out.extend_from_slice(&[0u8; 64]);
        out.extend_from_slice(&payload_buf);
        out.extend_from_slice(&dir_buf);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn godot_pck_v1_and_v4_inspect_and_decode_ctex_and_audio() {
        // Fake GST2 wrapping a WebP image
        let mut fake_ctex = vec![0u8; 56];
        fake_ctex[0..4].copy_from_slice(b"GST2");
        let webp_payload = b"RIFF\x10\x00\x00\x00WEBPVP8 \x04\x00\x00\x00\x00\x00\x00\x00";
        fake_ctex.extend_from_slice(webp_payload);

        let mut fake_oggstr = b"RSRC\x00\x00\x00\x00fakehdr".to_vec();
        fake_oggstr.extend_from_slice(b"OggS\x00\x02test_vorbis_page");

        let mut fake_mp3str = b"RSRC\x00\x00\x00\x00".to_vec();
        fake_mp3str.extend_from_slice(b"ID3\x03\x00\x00\x00\x00\x00\x00frame");

        let entries: &[(&str, &[u8])] = &[
            ("res://.godot/imported/hero.png-abc123.ctex", &fake_ctex),
            (
                "res://.godot/imported/bgm.ogg-def456.oggvorbisstr",
                &fake_oggstr,
            ),
            ("res://audio/sfx.mp3str", &fake_mp3str),
            ("res://data/levels.json", br#"{"level":1}"#),
            ("res://scripts/player.gd", b"extends Node2D\n"),
        ];

        for ver in [1u32, 4u32] {
            let pck = build_sample_pck(ver, entries);
            assert!(has_magic(&pck));
            let root = crate::store::trust::tests::scratch(&format!("godot-pck-v{ver}"));
            let staging = crate::store::Materialization::new(&root).unwrap();
            let dir = staging.directory();
            let pck_path = dir.join("index.pck");
            let out_dir = dir.join("out");
            fs::write(&pck_path, &pck).unwrap();

            let rep = inspect_path(&pck_path, 0, 50);
            assert_eq!(rep.status, "complete");
            assert_eq!(rep.pack_version, ver);
            assert_eq!(rep.total_files, 5);

            let ext = extract_pck(&pck_path, &out_dir, 100, true).unwrap();
            assert_eq!(ext.status, "complete");
            assert_eq!(ext.images_exported, 1);
            assert_eq!(ext.audio_exported, 2);
            assert_eq!(ext.data_exported, 1);
            assert_eq!(ext.scripts_exported, 1);
            assert!(ext.assets[0].output_path.ends_with(".webp"));
            assert!(ext.assets[1].output_path.ends_with(".ogg"));
            assert!(ext.assets[2].output_path.ends_with(".mp3"));
        }
    }
}

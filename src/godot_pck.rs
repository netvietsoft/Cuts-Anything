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

/// Encode mono or stereo signed 16-bit LE PCM samples into a standard RIFF WAVE file.
fn encode_pcm16_wav(samples: &[i16], channels: u16, sample_rate: u32) -> Vec<u8> {
    let ch = channels.max(1);
    let sr = sample_rate.max(1000);
    let data_bytes = (samples.len() * 2) as u32;
    let byte_rate = sr.saturating_mul(u32::from(ch)).saturating_mul(2);
    let block_align = ch.saturating_mul(2);
    let mut out = Vec::with_capacity(44 + data_bytes as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36u32.saturating_add(data_bytes)).to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&ch.to_le_bytes());
    out.extend_from_slice(&sr.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    for &s in samples {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

/// Pure-Rust Quite OK Audio (QOA, `qoaf`) decoder matching the official QOA specification
/// (used by Godot 4.x `AudioStreamWAV` format=3).
fn decode_qoa_to_pcm16(qoa: &[u8]) -> Option<(Vec<i16>, u16, u32)> {
    const QOA_DEQUANT_TAB: [[i32; 8]; 16] = [
        [1, -1, 3, -3, 5, -5, 7, -7],
        [5, -5, 18, -18, 32, -32, 49, -49],
        [16, -16, 53, -53, 95, -95, 147, -147],
        [34, -34, 113, -113, 203, -203, 315, -315],
        [63, -63, 210, -210, 378, -378, 588, -588],
        [104, -104, 345, -345, 621, -621, 966, -966],
        [158, -158, 528, -528, 950, -950, 1477, -1477],
        [228, -228, 760, -760, 1368, -1368, 2128, -2128],
        [316, -316, 1053, -1053, 1895, -1895, 2947, -2947],
        [422, -422, 1405, -1405, 2529, -2529, 3934, -3934],
        [548, -548, 1828, -1828, 3290, -3290, 5117, -5117],
        [696, -696, 2320, -2320, 4176, -4176, 6496, -6496],
        [868, -868, 2893, -2893, 5207, -5207, 8099, -8099],
        [1064, -1064, 3548, -3548, 6386, -6386, 9933, -9933],
        [1286, -1286, 4288, -4288, 7718, -7718, 12005, -12005],
        [1536, -1536, 5120, -5120, 9216, -9216, 14336, -14336],
    ];
    if qoa.len() < 16 || &qoa[0..4] != b"qoaf" {
        return None;
    }
    let total_samples = u32::from_be_bytes(qoa[4..8].try_into().ok()?) as usize;
    let mut pos = 8usize;
    let mut out_channels = 0u16;
    let mut out_rate = 0u32;
    let mut out = Vec::with_capacity(total_samples.min(16_000_000));

    while pos + 8 <= qoa.len() {
        let fhdr = u64::from_be_bytes(qoa[pos..pos + 8].try_into().ok()?);
        let ch = ((fhdr >> 56) & 0xff) as usize;
        let sr = ((fhdr >> 32) & 0x00ff_ffff) as u32;
        let fsamples = ((fhdr >> 16) & 0xffff) as usize;
        let fsize = (fhdr & 0xffff) as usize;
        if ch == 0 || ch > 8 || sr == 0 || fsamples == 0 || fsize < 8 + ch * 16 {
            break;
        }
        if pos + fsize > qoa.len() {
            break;
        }
        if out_channels == 0 {
            out_channels = ch as u16;
            out_rate = sr;
        }
        let frame_end = pos + fsize;
        pos += 8;

        let mut history = [[0i32; 4]; 8];
        let mut weights = [[0i32; 4]; 8];
        for c in 0..ch {
            let h = u64::from_be_bytes(qoa[pos..pos + 8].try_into().ok()?);
            let w = u64::from_be_bytes(qoa[pos + 8..pos + 16].try_into().ok()?);
            pos += 16;
            for i in 0..4 {
                history[c][i] = ((h >> (48 - i * 16)) & 0xffff) as u16 as i16 as i32;
                weights[c][i] = ((w >> (48 - i * 16)) & 0xffff) as u16 as i16 as i32;
            }
        }

        let base_out = out.len();
        out.resize(base_out + fsamples * ch, 0i16);
        let mut sample_idx = 0usize;
        while sample_idx < fsamples {
            let slice_len = (fsamples - sample_idx).min(20);
            for c in 0..ch {
                if pos + 8 > frame_end {
                    break;
                }
                let mut slice = u64::from_be_bytes(qoa[pos..pos + 8].try_into().ok()?);
                pos += 8;
                let sf = ((slice >> 60) & 0xf) as usize;
                slice <<= 4;
                for si in 0..slice_len {
                    let mut pred = 0i64;
                    for i in 0..4 {
                        pred += i64::from(history[c][i]) * i64::from(weights[c][i]);
                    }
                    let predicted = (pred >> 13) as i32;
                    let quantized = ((slice >> 61) & 0x7) as usize;
                    slice <<= 3;
                    let dequantized = QOA_DEQUANT_TAB[sf][quantized];
                    let reconstructed = (predicted + dequantized).clamp(-32768, 32767);
                    let delta = dequantized >> 4;
                    for i in 0..4 {
                        weights[c][i] += if history[c][i] < 0 { -delta } else { delta };
                    }
                    history[c][0] = history[c][1];
                    history[c][1] = history[c][2];
                    history[c][2] = history[c][3];
                    history[c][3] = reconstructed;
                    out[base_out + (sample_idx + si) * ch + c] = reconstructed as i16;
                }
            }
            sample_idx += slice_len;
        }
        pos = frame_end;
    }

    if out.is_empty() || out_channels == 0 || out_rate == 0 {
        None
    } else {
        Some((out, out_channels, out_rate))
    }
}

/// Pure-Rust IMA-ADPCM decoder for Godot `AudioStreamSample` / `AudioStreamWAV` (format=2).
fn decode_ima_adpcm_to_pcm16(raw: &[u8], stereo: bool) -> Option<Vec<i16>> {
    const INDEX_TAB: [i32; 16] = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];
    const STEP_TAB: [i32; 89] = [
        7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60,
        66, 73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371,
        408, 449, 494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878,
        2066, 2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845,
        8630, 9493, 10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086,
        29794, 32767,
    ];
    let ch = if stereo { 2usize } else { 1usize };
    if raw.len() < ch * 4 + 1 {
        return None;
    }
    let mut pred = [0i32; 2];
    let mut idx = [0i32; 2];
    for c in 0..ch {
        let base = c * 4;
        pred[c] = i32::from(i16::from_le_bytes([raw[base], raw[base + 1]]));
        idx[c] = i32::from(raw[base + 2]).clamp(0, 88);
    }
    let body = &raw[ch * 4..];
    let mut out = Vec::with_capacity(body.len() * 2 + ch);
    for &p in pred.iter().take(ch) {
        out.push(p as i16);
    }
    let step_nibble = |nibble: u8, p: &mut i32, si: &mut i32| -> i16 {
        let step = STEP_TAB[(*si).clamp(0, 88) as usize];
        let mut diff = step >> 3;
        if (nibble & 1) != 0 {
            diff += step >> 2;
        }
        if (nibble & 2) != 0 {
            diff += step >> 1;
        }
        if (nibble & 4) != 0 {
            diff += step;
        }
        if (nibble & 8) != 0 {
            *p -= diff;
        } else {
            *p += diff;
        }
        *p = (*p).clamp(-32768, 32767);
        *si = (*si + INDEX_TAB[(nibble & 0xf) as usize]).clamp(0, 88);
        *p as i16
    };
    if !stereo {
        for &b in body {
            out.push(step_nibble(b & 0xf, &mut pred[0], &mut idx[0]));
            out.push(step_nibble((b >> 4) & 0xf, &mut pred[0], &mut idx[0]));
        }
    } else {
        for &b in body {
            out.push(step_nibble(b & 0xf, &mut pred[0], &mut idx[0]));
            out.push(step_nibble((b >> 4) & 0xf, &mut pred[1], &mut idx[1]));
        }
    }
    Some(out)
}

struct RsrcReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> RsrcReader<'a> {
    fn new(buf: &'a [u8], pos: usize) -> Self {
        Self { buf, pos }
    }
    fn u32(&mut self) -> Option<u32> {
        let s = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_le_bytes(s.try_into().ok()?))
    }
    fn i32(&mut self) -> Option<i32> {
        self.u32().map(|v| v as i32)
    }
    fn u64(&mut self) -> Option<u64> {
        let s = self.buf.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(u64::from_le_bytes(s.try_into().ok()?))
    }
    fn i64(&mut self) -> Option<i64> {
        self.u64().map(|v| v as i64)
    }
    fn string(&mut self) -> Option<String> {
        let len = self.u32()? as usize;
        if len > 1_048_576 {
            return None;
        }
        let s = self.buf.get(self.pos..self.pos + len)?;
        self.pos += len;
        let trimmed = s.strip_suffix(&[0]).unwrap_or(s);
        Some(String::from_utf8_lossy(trimmed).into_owned())
    }
    fn packed_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        let s = self.buf.get(self.pos..self.pos + len)?;
        let aligned = (len + 3) & !3;
        self.pos = self.pos.checked_add(aligned)?;
        Some(s)
    }
}

struct ParsedRsrcHeader {
    strings: Vec<String>,
    internals: Vec<(String, usize)>,
}

fn parse_rsrc_header(raw: &[u8]) -> Option<ParsedRsrcHeader> {
    if raw.len() < 96 || &raw[0..4] != b"RSRC" {
        return None;
    }
    let mut r = RsrcReader::new(raw, 4);
    let be = r.u32()?;
    let _use_real64 = r.u32()?;
    let _ver_maj = r.u32()?;
    let _ver_min = r.u32()?;
    let fmt_ver = r.u32()?;
    if be != 0 || fmt_ver > 20 {
        return None;
    }
    let _rtype = r.string()?;
    let _import_md_off = r.u64()?;
    let flags = r.u32()?;
    if fmt_ver >= 4 {
        let _uid = r.i64()?;
        if (flags & 8) != 0 {
            let _script_cls = r.string()?;
        }
        r.pos = r.pos.checked_add(11 * 4)?;
    } else {
        r.pos = r.pos.checked_add(13 * 4)?;
    }
    let scnt = r.u32()? as usize;
    if scnt > 65_536 {
        return None;
    }
    let mut strings = Vec::with_capacity(scnt);
    for _ in 0..scnt {
        strings.push(r.string()?);
    }
    let ext_cnt = r.u32()? as usize;
    if ext_cnt > 65_536 {
        return None;
    }
    for _ in 0..ext_cnt {
        let _t = r.string()?;
        let _p = r.string()?;
        if fmt_ver >= 4 && (flags & 2) != 0 {
            let _uid = r.i64()?;
        }
    }
    let int_cnt = r.u32()? as usize;
    if int_cnt > 4096 {
        return None;
    }
    let mut internals = Vec::with_capacity(int_cnt);
    for _ in 0..int_cnt {
        let ipath = r.string()?;
        let ioff = r.u64()? as usize;
        internals.push((ipath, ioff));
    }
    Some(ParsedRsrcHeader { strings, internals })
}

fn skip_rsrc_variant(r: &mut RsrcReader<'_>, vtype: u32) -> bool {
    match vtype {
        1 => true,                        // NIL
        2 | 3 | 4 => r.u32().is_some(),   // BOOL, INT, FLOAT32
        5 => r.string().is_some(),        // STRING
        42 | 43 => r.u64().is_some(),     // INT64, FLOAT64
        31 => r.packed_bytes().is_some(), // PackedByteArray
        32 | 33 => r
            .u32()
            .and_then(|n| {
                r.pos = r.pos.checked_add((n as usize).checked_mul(4)?)?;
                Some(())
            })
            .is_some(),
        45 | 46 | 48 => r
            .u32()
            .and_then(|n| {
                r.pos = r.pos.checked_add((n as usize).checked_mul(8)?)?;
                Some(())
            })
            .is_some(),
        _ => false,
    }
}

/// Decode Godot 3 (`AudioStreamSample`) or Godot 4 (`AudioStreamWAV`) `.sample` binary RSRC
/// into a browser-playable PCM16 `.wav` (supports 8-bit PCM, 16-bit PCM, IMA-ADPCM, and QOA).
fn decode_godot_sample_to_wav(raw: &[u8]) -> Option<Vec<u8>> {
    let hdr = parse_rsrc_header(raw)?;
    let mut format = 0i32;
    let mut mix_rate = 44_100u32;
    let mut stereo = false;
    let mut data: Option<&[u8]> = None;

    for (_, ioff) in &hdr.internals {
        let mut r = RsrcReader::new(raw, *ioff);
        let Some(cname) = r.string() else {
            continue;
        };
        if cname != "AudioStreamSample" && cname != "AudioStreamWAV" {
            continue;
        }
        let Some(pcnt) = r.u32() else {
            continue;
        };
        for _ in 0..pcnt.min(64) {
            let (Some(nidx), Some(vtype)) = (r.u32(), r.u32()) else {
                break;
            };
            let pname = hdr
                .strings
                .get(nidx as usize)
                .map(String::as_str)
                .unwrap_or("");
            match (pname, vtype) {
                ("data", 31) => {
                    data = r.packed_bytes();
                }
                ("format", 3) => {
                    if let Some(v) = r.i32() {
                        format = v;
                    }
                }
                ("mix_rate", 3) => {
                    if let Some(v) = r.i32()
                        && v > 0
                    {
                        mix_rate = v as u32;
                    }
                }
                ("stereo", 2) => {
                    if let Some(v) = r.u32() {
                        stereo = v != 0;
                    }
                }
                _ => {
                    if !skip_rsrc_variant(&mut r, vtype) {
                        break;
                    }
                }
            }
        }
    }

    let payload = data?;
    if payload.is_empty() {
        return None;
    }
    let channels: u16 = if stereo { 2 } else { 1 };
    match format {
        0 => {
            // Godot 8-bit signed PCM -> 16-bit PCM WAV
            let samples: Vec<i16> = payload.iter().map(|&b| i16::from(b as i8) << 8).collect();
            Some(encode_pcm16_wav(&samples, channels, mix_rate))
        }
        1 => {
            let samples: Vec<i16> = payload
                .chunks_exact(2)
                .map(|c| i16::from_le_bytes([c[0], c[1]]))
                .collect();
            if samples.is_empty() {
                None
            } else {
                Some(encode_pcm16_wav(&samples, channels, mix_rate))
            }
        }
        2 => {
            let samples = decode_ima_adpcm_to_pcm16(payload, stereo)?;
            Some(encode_pcm16_wav(&samples, channels, mix_rate))
        }
        3 => {
            let (samples, qch, qsr) = decode_qoa_to_pcm16(payload)?;
            Some(encode_pcm16_wav(&samples, qch, qsr))
        }
        _ => None,
    }
}

/// Exact RFC 3533 Ogg CRC-32 (polynomial 0x04C11DB7, MSB-first, no init/final XOR).
fn ogg_crc32(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &b in data {
        crc ^= u32::from(b) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Reconstruct a valid RFC 3533 `.ogg` stream from a Godot 4 `OggPacketSequence`
/// binary RSRC (`.oggvorbisstr` without raw `OggS` page headers).
fn decode_godot4_ogg_packet_sequence(raw: &[u8]) -> Option<Vec<u8>> {
    let hdr = parse_rsrc_header(raw)?;
    let mut pages: Vec<Vec<&[u8]>> = Vec::new();
    let mut granules: Vec<i64> = Vec::new();

    for (_, ioff) in &hdr.internals {
        let mut r = RsrcReader::new(raw, *ioff);
        let Some(cname) = r.string() else {
            continue;
        };
        if cname != "OggPacketSequence" {
            continue;
        }
        let Some(pcnt) = r.u32() else {
            continue;
        };
        for _ in 0..pcnt.min(32) {
            let (Some(nidx), Some(vtype)) = (r.u32(), r.u32()) else {
                break;
            };
            let pname = hdr
                .strings
                .get(nidx as usize)
                .map(String::as_str)
                .unwrap_or("");
            match (pname, vtype) {
                ("packet_data", 30) => {
                    let Some(pc) = r.u32() else { break };
                    let page_cnt = (pc & 0x7fff_ffff) as usize;
                    if page_cnt > 200_000 {
                        return None;
                    }
                    for _ in 0..page_cnt {
                        if r.u32() != Some(30) {
                            return None;
                        }
                        let pkt_cnt = (r.u32()? & 0x7fff_ffff) as usize;
                        let mut pkts = Vec::with_capacity(pkt_cnt);
                        for _ in 0..pkt_cnt {
                            if r.u32() != Some(31) {
                                return None;
                            }
                            pkts.push(r.packed_bytes()?);
                        }
                        pages.push(pkts);
                    }
                }
                ("granule_positions", 45 | 48) => {
                    let Some(gc) = r.u32() else { break };
                    let gcnt = gc as usize;
                    if gcnt > 200_000 {
                        return None;
                    }
                    granules.reserve(gcnt);
                    for _ in 0..gcnt {
                        granules.push(r.i64()?);
                    }
                }
                _ => {
                    if !skip_rsrc_variant(&mut r, vtype) {
                        break;
                    }
                }
            }
        }
    }

    if pages.is_empty() {
        return None;
    }

    let serial: u32 = 0x474f_4454; // "GODT"
    let mut ogg_out = Vec::new();
    let mut seq = 0u32;
    let total_pages = pages.len();

    for (pi, pkts) in pages.iter().enumerate() {
        let gran = granules.get(pi).copied().unwrap_or(0);
        // Build segment lacing table & concatenated body; split if >255 segments
        let mut all_segs: Vec<u8> = Vec::new();
        let mut body_all: Vec<u8> = Vec::new();
        for pkt in pkts {
            let mut rem = pkt.len();
            while rem >= 255 {
                all_segs.push(255);
                rem -= 255;
            }
            all_segs.push(rem as u8);
            body_all.extend_from_slice(pkt);
        }

        let mut seg_idx = 0usize;
        let mut body_idx = 0usize;
        let mut sub_idx = 0usize;
        while seg_idx < all_segs.len() || (all_segs.is_empty() && sub_idx == 0) {
            let take = (all_segs.len() - seg_idx).min(255);
            let seg_slice = &all_segs[seg_idx..seg_idx + take];
            let chunk_bytes: usize = seg_slice.iter().map(|&x| usize::from(x)).sum();
            let is_last_sub = seg_idx + take >= all_segs.len();
            let mut htype = 0u8;
            if sub_idx > 0 {
                htype |= 0x01; // continued packet
            }
            if pi == 0 && sub_idx == 0 {
                htype |= 0x02; // BOS
            }
            if pi + 1 == total_pages && is_last_sub {
                htype |= 0x04; // EOS
            }
            let page_gran = if is_last_sub { gran } else { -1i64 };

            let page_start = ogg_out.len();
            ogg_out.extend_from_slice(b"OggS");
            ogg_out.push(0); // version
            ogg_out.push(htype);
            ogg_out.extend_from_slice(&page_gran.to_le_bytes());
            ogg_out.extend_from_slice(&serial.to_le_bytes());
            ogg_out.extend_from_slice(&seq.to_le_bytes());
            ogg_out.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder
            ogg_out.push(seg_slice.len() as u8);
            ogg_out.extend_from_slice(seg_slice);
            ogg_out.extend_from_slice(&body_all[body_idx..body_idx + chunk_bytes]);
            let crc = ogg_crc32(&ogg_out[page_start..]);
            ogg_out[page_start + 22..page_start + 26].copy_from_slice(&crc.to_le_bytes());

            seq = seq.wrapping_add(1);
            seg_idx += take;
            body_idx += chunk_bytes;
            sub_idx += 1;
            if all_segs.is_empty() {
                break;
            }
        }
    }

    if ogg_out.starts_with(b"OggS") {
        Some(ogg_out)
    } else {
        None
    }
}

/// Unwrap Godot `.oggstr`/`.oggvorbisstr`, `.mp3str`, or `.sample` binary resources into
/// browser-ready `.ogg`, `.mp3`, or `.wav`.
fn decode_godot_audio(ext: &str, raw: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    match ext {
        "oggstr" | "oggvorbisstr" => {
            if let Some(pos) = find_subslice(raw, b"OggS") {
                return Some(("ogg", raw[pos..].to_vec()));
            }
            let rebuilt = decode_godot4_ogg_packet_sequence(raw)?;
            Some(("ogg", rebuilt))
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
        "sample" => {
            let wav = decode_godot_sample_to_wav(raw)?;
            Some(("wav", wav))
        }
        _ => None,
    }
}

fn godot_entry_priority(path: &str) -> u8 {
    let ext = Path::new(path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "ttf" | "otf" | "woff" | "woff2" | "fontdata" => 0,
        "gd" | "gdc" | "gdshader" | "shader" => 1,
        "ogg" | "mp3" | "wav" | "m4a" | "oggstr" | "oggvorbisstr" | "mp3str" | "sample" => 2,
        "json" | "tscn" | "tres" | "cfg" | "txt" | "csv" | "xml" | "ini" | "glb" | "gltf" => 3,
        "ctex" | "stex" | "png" | "webp" | "jpg" | "jpeg" | "svg" | "bmp" => 4,
        _ => 5,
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

    // Prioritize fonts, scripts, audio, and data ahead of bulk textures so `--limit`
    // never starves audio/scripts/fonts in large Godot packs (e.g. >800 `.ctex` files).
    let mut ordered_indices: Vec<usize> = (0..entries.len()).collect();
    ordered_indices.sort_by_key(|&i| (godot_entry_priority(&entries[i].path), i));

    for idx in ordered_indices {
        let e = &entries[idx];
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
            } else if decode_media
                && matches!(
                    ext.as_str(),
                    "oggstr" | "oggvorbisstr" | "mp3str" | "sample"
                )
            {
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
            } else if decode_media && ext == "gdc" && crate::game_formats::has_gdsc_magic(&buf) {
                scripts_exported += 1;
                if let Ok(gd_src) = crate::game_formats::decompile_godot_gdc(&buf) {
                    (
                        "script",
                        &script_dir,
                        "gd".to_owned(),
                        gd_src.into_bytes(),
                        Some("decompiled from GDSC bytecode".to_owned()),
                    )
                } else {
                    ("script", &script_dir, ext.clone(), buf, None)
                }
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
            assert!(ext.assets.iter().any(|a| a.output_path.ends_with(".webp")));
            assert!(ext.assets.iter().any(|a| a.output_path.ends_with(".ogg")));
            assert!(ext.assets.iter().any(|a| a.output_path.ends_with(".mp3")));
        }
    }

    fn build_min_rsrc(
        fmt_ver: u32,
        rtype: &str,
        strings: &[&str],
        body_class: &str,
        props: &[(u32, u32, Vec<u8>)],
    ) -> Vec<u8> {
        let mut out = b"RSRC".to_vec();
        for v in [0u32, 0, 4, 6, fmt_ver] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        let rtb = format!("{rtype}\0");
        out.extend_from_slice(&(rtb.len() as u32).to_le_bytes());
        out.extend_from_slice(rtb.as_bytes());
        out.extend_from_slice(&0u64.to_le_bytes()); // import_md_off
        out.extend_from_slice(&0u32.to_le_bytes()); // flags
        if fmt_ver >= 4 {
            out.extend_from_slice(&(-1i64).to_le_bytes());
            out.extend_from_slice(&[0u8; 44]);
        } else {
            out.extend_from_slice(&[0u8; 52]);
        }
        out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        for s in strings {
            let sb = format!("{s}\0");
            out.extend_from_slice(&(sb.len() as u32).to_le_bytes());
            out.extend_from_slice(sb.as_bytes());
        }
        out.extend_from_slice(&0u32.to_le_bytes()); // ext_cnt
        out.extend_from_slice(&1u32.to_le_bytes()); // int_cnt
        let ipath = b"local://1\0";
        out.extend_from_slice(&(ipath.len() as u32).to_le_bytes());
        out.extend_from_slice(ipath);
        let off_pos = out.len();
        out.extend_from_slice(&0u64.to_le_bytes());
        let ioff = out.len() as u64;
        out[off_pos..off_pos + 8].copy_from_slice(&ioff.to_le_bytes());

        let cb = format!("{body_class}\0");
        out.extend_from_slice(&(cb.len() as u32).to_le_bytes());
        out.extend_from_slice(cb.as_bytes());
        out.extend_from_slice(&(props.len() as u32).to_le_bytes());
        for (nidx, vtype, vbytes) in props {
            out.extend_from_slice(&nidx.to_le_bytes());
            out.extend_from_slice(&vtype.to_le_bytes());
            out.extend_from_slice(vbytes);
        }
        out
    }

    #[test]
    fn decodes_godot_sample_pcm_adpcm_qoa_and_ogg_packet_sequence() {
        // 1. PCM16 AudioStreamSample -> WAV
        let pcm = [100i16, -100, 200, -200];
        let mut pba = (8u32).to_le_bytes().to_vec();
        for s in pcm {
            pba.extend_from_slice(&s.to_le_bytes());
        }
        let sample_pcm = build_min_rsrc(
            3,
            "AudioStreamSample",
            &["data", "format", "mix_rate"],
            "AudioStreamSample",
            &[
                (0, 31, pba),
                (1, 3, 1i32.to_le_bytes().to_vec()),
                (2, 3, 22050i32.to_le_bytes().to_vec()),
            ],
        );
        let (ext, wav) = decode_godot_audio("sample", &sample_pcm).unwrap();
        assert_eq!(ext, "wav");
        assert!(wav.starts_with(b"RIFF") && &wav[8..12] == b"WAVE");
        assert_eq!(u32::from_le_bytes(wav[24..28].try_into().unwrap()), 22050);

        // 2. QOA AudioStreamWAV -> WAV (minimal 1-frame 20-sample QOA)
        let mut qoa = b"qoaf".to_vec();
        qoa.extend_from_slice(&20u32.to_be_bytes());
        let fhdr: u64 = (1u64 << 56) | (44100u64 << 32) | (20u64 << 16) | 32u64;
        qoa.extend_from_slice(&fhdr.to_be_bytes());
        qoa.extend_from_slice(&[0u8; 16]); // LMS state
        qoa.extend_from_slice(&0u64.to_be_bytes()); // 1 slice of 20 samples
        let mut qba = (qoa.len() as u32).to_le_bytes().to_vec();
        qba.extend_from_slice(&qoa);
        while qba.len() % 4 != 0 {
            qba.push(0);
        }
        let sample_qoa = build_min_rsrc(
            6,
            "AudioStreamWAV",
            &["data", "format"],
            "AudioStreamWAV",
            &[(0, 31, qba), (1, 3, 3i32.to_le_bytes().to_vec())],
        );
        let (qext, qwav) = decode_godot_audio("sample", &sample_qoa).unwrap();
        assert_eq!(qext, "wav");
        assert!(qwav.starts_with(b"RIFF") && qwav.len() == 44 + 20 * 2);

        // 3. Godot 4 OggPacketSequence -> standard OggS with CRC
        let pkt = b"\x01vorbis\x00\x00\x00\x00\x01";
        let mut arr = 1u32.to_le_bytes().to_vec(); // 1 page
        arr.extend_from_slice(&30u32.to_le_bytes()); // inner Array
        arr.extend_from_slice(&1u32.to_le_bytes()); // 1 packet
        arr.extend_from_slice(&31u32.to_le_bytes()); // PackedByteArray
        arr.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        arr.extend_from_slice(pkt);
        while arr.len() % 4 != 0 {
            arr.push(0);
        }
        let mut gr = 1u32.to_le_bytes().to_vec();
        gr.extend_from_slice(&0i64.to_le_bytes());
        let ogg_seq = build_min_rsrc(
            6,
            "AudioStreamOggVorbis",
            &["packet_data", "granule_positions"],
            "OggPacketSequence",
            &[(0, 30, arr), (1, 48, gr)],
        );
        let (oext, ogg) = decode_godot_audio("oggvorbisstr", &ogg_seq).unwrap();
        assert_eq!(oext, "ogg");
        assert!(ogg.starts_with(b"OggS"));
        assert_eq!(ogg[5], 0x06); // BOS | EOS (single-page stream)
        assert!(find_subslice(&ogg, b"\x01vorbis").is_some());
    }
}

//! Pure-Rust Adobe Flash SWF (`FWS` / `CWS` / `ZWS`) inspector and asset extractor.
//!
//! Decompresses `CWS` (zlib) SWF payloads, parses the SWF RECT/FPS header and tag stream,
//! and exports:
//! - `DefineBitsJPEG2/3/4` (tags 21, 35, 90) -> `.jpg` / `.png` / `.gif`
//! - `DefineBitsLossless` / `DefineBitsLossless2` (tags 20, 36) -> RGBA8 `.png`
//! - `DefineSound` (tag 14) -> `.mp3` / `.wav`
//! - `SymbolClass` (tag 76) -> symbol-to-character-id mapping (`scripts/symbols.json`)
//! - `DoABC` (tags 72, 82) -> ActionScript 3 script block inventory (`scripts/abc-inventory.json`)
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use flate2::read::ZlibDecoder;
use flate2::{Compression, Crc, write::ZlibEncoder};
use serde::{Deserialize, Serialize};
use serde_json::json;

const MAX_SWF_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;
const MAX_SWF_TAGS: usize = 500_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwfSymbolEntry {
    pub tag_id: u16,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwfAbcBlock {
    pub index: usize,
    pub tag_type: u16,
    pub name: String,
    pub byte_size: usize,
    pub sample_identifiers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwfInspectReport {
    pub status: &'static str,
    pub signature: String,
    pub version: u8,
    pub compressed_size: usize,
    pub decompressed_size: usize,
    pub stage_width_px: f32,
    pub stage_height_px: f32,
    pub frame_rate: f32,
    pub frame_count: u16,
    pub total_tags: usize,
    pub images_found: usize,
    pub sounds_found: usize,
    #[serde(default)]
    pub shapes_found: usize,
    pub symbol_count: usize,
    pub abc_blocks_found: usize,
    pub tag_counts: BTreeMap<u16, usize>,
    pub symbols: Vec<SwfSymbolEntry>,
    pub abc_blocks: Vec<SwfAbcBlock>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwfExtractedAsset {
    pub character_id: u16,
    pub kind: String,
    pub tag_type: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol_name: Option<String>,
    pub output_path: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwfExtractReport {
    pub status: &'static str,
    pub input_path: String,
    pub signature: String,
    pub version: u8,
    pub stage_width_px: f32,
    pub stage_height_px: f32,
    pub frame_rate: f32,
    pub frame_count: u16,
    pub images_exported: usize,
    pub sounds_exported: usize,
    #[serde(default)]
    pub shapes_exported: usize,
    #[serde(default)]
    pub as3_classes_decompiled: usize,
    pub symbol_count: usize,
    pub abc_blocks_found: usize,
    pub output_dir: String,
    pub manifest_path: String,
    pub assets: Vec<SwfExtractedAsset>,
}

pub fn has_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 8
        && matches!(&bytes[..3], b"FWS" | b"CWS" | b"ZWS")
        && (1..=60).contains(&bytes[3])
}

struct ParsedSwf {
    signature: String,
    version: u8,
    compressed_size: usize,
    decompressed_size: usize,
    stage_width_px: f32,
    stage_height_px: f32,
    frame_rate: f32,
    frame_count: u16,
    tags: Vec<(u16, Vec<u8>)>,
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn read_ubits(&mut self, n: usize) -> Option<u32> {
        let mut val = 0u32;
        for _ in 0..n {
            let byte_idx = self.bit_pos / 8;
            let bit_idx = 7 - (self.bit_pos % 8);
            let b = *self.data.get(byte_idx)?;
            val = (val << 1) | u32::from((b >> bit_idx) & 1);
            self.bit_pos += 1;
        }
        Some(val)
    }

    fn read_sbits(&mut self, n: usize) -> Option<i32> {
        if n == 0 {
            return Some(0);
        }
        let u = self.read_ubits(n)?;
        let sign = 1u32 << (n - 1);
        if (u & sign) != 0 {
            Some((u | !((1u32 << n) - 1)) as i32)
        } else {
            Some(u as i32)
        }
    }

    fn byte_offset_aligned(&self) -> usize {
        self.bit_pos.div_ceil(8)
    }
}

fn parse_swf_bytes(raw: &[u8]) -> Result<ParsedSwf> {
    ensure!(raw.len() >= 12 && has_magic(raw), "not a valid SWF file");
    let sig = String::from_utf8_lossy(&raw[..3]).into_owned();
    let version = raw[3];
    let compressed_size = raw.len();

    let body: Vec<u8> = match sig.as_str() {
        "FWS" => raw[8..].to_vec(),
        "CWS" => {
            let mut dec = ZlibDecoder::new(&raw[8..]);
            let mut out = Vec::new();
            dec.by_ref()
                .take((MAX_SWF_DECOMPRESSED_BYTES as u64) + 1)
                .read_to_end(&mut out)
                .context("decompressing CWS zlib SWF stream")?;
            ensure!(
                out.len() <= MAX_SWF_DECOMPRESSED_BYTES,
                "decompressed SWF exceeds 256 MiB safety limit"
            );
            out
        }
        "ZWS" => {
            // SWF 13+ LZMA-compressed format: [8..12] compressed_len, [12..17] 5-byte LZMA1 props, [17..] raw LZMA1.
            ensure!(raw.len() >= 18, "truncated ZWS LZMA SWF header");
            let uncomp_len = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
            let want = uncomp_len.saturating_sub(8).min(MAX_SWF_DECOMPRESSED_BYTES);
            let p0 = raw[12];
            ensure!(p0 < 225, "invalid ZWS LZMA properties byte {p0}");
            let lc = u32::from(p0 % 9);
            let lp = u32::from((p0 / 9) % 5);
            let pb = u32::from(p0 / 45);
            crate::pbzx_xz::decode_raw_lzma_stream(lc, lp, pb, &raw[17..], want.max(1024))
                .map_err(|e| anyhow::anyhow!("decompressing ZWS LZMA SWF stream: {e}"))?
        }
        _ => bail!("unsupported SWF signature '{sig}'"),
    };
    let decompressed_size = body.len() + 8;

    let mut br = BitReader::new(&body);
    let nbits = br.read_ubits(5).context("SWF RECT nbits")? as usize;
    ensure!(nbits <= 31, "invalid SWF RECT nbits {nbits}");
    let xmin = br.read_sbits(nbits).context("SWF RECT xmin")?;
    let xmax = br.read_sbits(nbits).context("SWF RECT xmax")?;
    let ymin = br.read_sbits(nbits).context("SWF RECT ymin")?;
    let ymax = br.read_sbits(nbits).context("SWF RECT ymax")?;
    let mut pos = br.byte_offset_aligned();
    ensure!(pos + 4 <= body.len(), "truncated SWF header after RECT");
    let fps_raw = u16::from_le_bytes([body[pos], body[pos + 1]]);
    let frame_count = u16::from_le_bytes([body[pos + 2], body[pos + 3]]);
    pos += 4;

    let stage_width_px = (xmax.saturating_sub(xmin)) as f32 / 20.0;
    let stage_height_px = (ymax.saturating_sub(ymin)) as f32 / 20.0;
    let frame_rate = f32::from(fps_raw) / 256.0;

    let mut tags = Vec::new();
    while pos + 2 <= body.len() && tags.len() < MAX_SWF_TAGS {
        let code_len = u16::from_le_bytes([body[pos], body[pos + 1]]);
        pos += 2;
        let tag_type = code_len >> 6;
        let mut tag_len = usize::from(code_len & 0x3f);
        if tag_len == 0x3f {
            if pos + 4 > body.len() {
                break;
            }
            tag_len = u32::from_le_bytes(body[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
        }
        if tag_type == 0 {
            break;
        }
        let end = pos.saturating_add(tag_len).min(body.len());
        tags.push((tag_type, body[pos..end].to_vec()));
        pos = end;
    }

    Ok(ParsedSwf {
        signature: sig,
        version,
        compressed_size,
        decompressed_size,
        stage_width_px,
        stage_height_px,
        frame_rate,
        frame_count,
        tags,
    })
}

fn parse_symbol_class(payload: &[u8]) -> Vec<SwfSymbolEntry> {
    let mut out = Vec::new();
    if payload.len() < 2 {
        return out;
    }
    let count = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let mut pos = 2usize;
    for _ in 0..count {
        if pos + 2 > payload.len() {
            break;
        }
        let tag_id = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
        pos += 2;
        let Some(rel) = payload[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        let name = String::from_utf8_lossy(&payload[pos..pos + rel]).into_owned();
        pos += rel + 1;
        out.push(SwfSymbolEntry { tag_id, name });
    }
    out
}

fn extract_abc_sample_identifiers(abc: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < abc.len() && out.len() < 48 {
        if abc[i].is_ascii_alphabetic() || abc[i] == b'_' {
            let start = i;
            while i < abc.len()
                && (abc[i].is_ascii_alphanumeric() || matches!(abc[i], b'_' | b'.' | b':' | b'$'))
            {
                i += 1;
            }
            let len = i - start;
            if (4..=80).contains(&len) {
                let s = String::from_utf8_lossy(&abc[start..i]).into_owned();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

fn parse_do_abc(index: usize, tag_type: u16, payload: &[u8]) -> SwfAbcBlock {
    let (name, abc_slice) = if tag_type == 82 && payload.len() > 5 {
        let mut p = 4usize; // flags
        let rel = payload[p..].iter().position(|&b| b == 0).unwrap_or(0);
        let nm = String::from_utf8_lossy(&payload[p..p + rel]).into_owned();
        p = (p + rel + 1).min(payload.len());
        (nm, &payload[p..])
    } else {
        (format!("abc_{index}"), payload)
    };
    SwfAbcBlock {
        index,
        tag_type,
        name: if name.is_empty() {
            format!("abc_{index}")
        } else {
            name
        },
        byte_size: abc_slice.len(),
        sample_identifiers: extract_abc_sample_identifiers(abc_slice),
    }
}

fn strip_swf_jpeg_errata(data: &[u8]) -> &[u8] {
    if data.len() >= 4 && data[0] == 0xff && data[1] == 0xd9 && data[2] == 0xff && data[3] == 0xd8 {
        &data[4..]
    } else {
        data
    }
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

fn decode_define_bits_lossless(tag_type: u16, payload: &[u8]) -> Option<(u16, Vec<u8>)> {
    if payload.len() < 8 {
        return None;
    }
    let has_alpha = tag_type == 36;
    let char_id = u16::from_le_bytes([payload[0], payload[1]]);
    let fmt = payload[2];
    let width = u32::from(u16::from_le_bytes([payload[3], payload[4]]));
    let height = u32::from(u16::from_le_bytes([payload[5], payload[6]]));
    if width == 0 || height == 0 || width > 8192 || height > 8192 {
        return None;
    }
    let (color_table_size, z_start) = if fmt == 3 {
        (usize::from(*payload.get(7)?) + 1, 8usize)
    } else {
        (0usize, 7usize)
    };
    let mut dec = ZlibDecoder::new(payload.get(z_start..)?);
    let mut raw = Vec::new();
    dec.by_ref()
        .take(64 * 1024 * 1024)
        .read_to_end(&mut raw)
        .ok()?;

    let w = width as usize;
    let h = height as usize;
    let mut rgba = vec![0u8; w * h * 4];
    match fmt {
        3 => {
            let entry_sz = if has_alpha { 4usize } else { 3usize };
            let pal_bytes = color_table_size * entry_sz;
            if raw.len() < pal_bytes {
                return None;
            }
            let pal = &raw[..pal_bytes];
            let stride = (w + 3) & !3;
            let pix = &raw[pal_bytes..];
            if pix.len() < stride * h {
                return None;
            }
            for y in 0..h {
                for x in 0..w {
                    let idx = usize::from(pix[y * stride + x]).min(color_table_size - 1);
                    let po = idx * entry_sz;
                    let d = (y * w + x) * 4;
                    rgba[d] = pal[po];
                    rgba[d + 1] = pal[po + 1];
                    rgba[d + 2] = pal[po + 2];
                    rgba[d + 3] = if has_alpha { pal[po + 3] } else { 255 };
                }
            }
        }
        5 => {
            if raw.len() < w * h * 4 {
                return None;
            }
            for i in 0..w * h {
                let s = i * 4;
                let a = if has_alpha { raw[s] } else { 255 };
                let (r, g, b) = if has_alpha && a > 0 && a < 255 {
                    let af = f32::from(a);
                    (
                        ((f32::from(raw[s + 1]) * 255.0 / af).round()).clamp(0.0, 255.0) as u8,
                        ((f32::from(raw[s + 2]) * 255.0 / af).round()).clamp(0.0, 255.0) as u8,
                        ((f32::from(raw[s + 3]) * 255.0 / af).round()).clamp(0.0, 255.0) as u8,
                    )
                } else {
                    (raw[s + 1], raw[s + 2], raw[s + 3])
                };
                rgba[s] = r;
                rgba[s + 1] = g;
                rgba[s + 2] = b;
                rgba[s + 3] = a;
            }
        }
        _ => return None,
    }
    let png = encode_rgba8_png(width, height, &rgba).ok()?;
    Some((char_id, png))
}

fn wrap_pcm_wav(pcm: &[u8], channels: u16, sample_rate: u32, bits: u16) -> Vec<u8> {
    let block_align = channels * (bits / 8).max(1);
    let byte_rate = sample_rate * u32::from(block_align);
    let data_len = u32::try_from(pcm.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(44 + pcm.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(data_len.saturating_add(36)).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&bits.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(pcm);
    out
}

fn decode_define_sound(payload: &[u8]) -> Option<(u16, &'static str, Vec<u8>)> {
    if payload.len() < 8 {
        return None;
    }
    let char_id = u16::from_le_bytes([payload[0], payload[1]]);
    let flags = payload[2];
    let format = flags >> 4;
    let rate_idx = usize::from((flags >> 2) & 0x03);
    let is_16bit = (flags & 0x02) != 0;
    let is_stereo = (flags & 0x01) != 0;
    let rates = [5512u32, 11025, 22050, 44100];
    let freq = rates[rate_idx];
    let channels = if is_stereo { 2u16 } else { 1u16 };
    let bits = if is_16bit { 16u16 } else { 8u16 };
    let data = &payload[7..];
    match format {
        2 => {
            // MP3: skip 2-byte SeekSamples
            let mp3 = data.get(2..)?;
            if mp3.is_empty() {
                return None;
            }
            Some((char_id, "mp3", mp3.to_vec()))
        }
        0 | 3 => {
            if data.is_empty() {
                return None;
            }
            Some((char_id, "wav", wrap_pcm_wav(data, channels, freq, bits)))
        }
        _ => Some((char_id, "bin", data.to_vec())),
    }
}

pub fn discover_swf_file(input: &Path) -> Option<PathBuf> {
    if input.is_file() {
        let mut f = File::open(input).ok()?;
        let mut head = [0u8; 8];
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
            } else if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("swf"))
                && let Ok(mut f) = File::open(&p)
            {
                let mut head = [0u8; 8];
                if f.read(&mut head).is_ok_and(|n| has_magic(&head[..n])) {
                    let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    cands.push((sz, p));
                }
            }
        }
    }
    cands.sort_by_key(|(sz, _)| std::cmp::Reverse(*sz));
    cands.into_iter().next().map(|(_, p)| p)
}

pub fn inspect_path(path: &Path) -> SwfInspectReport {
    let Some(swf_path) = discover_swf_file(path) else {
        return SwfInspectReport {
            status: "failed",
            signature: String::new(),
            version: 0,
            compressed_size: 0,
            decompressed_size: 0,
            stage_width_px: 0.0,
            stage_height_px: 0.0,
            frame_rate: 0.0,
            frame_count: 0,
            total_tags: 0,
            images_found: 0,
            sounds_found: 0,
            shapes_found: 0,
            symbol_count: 0,
            abc_blocks_found: 0,
            tag_counts: BTreeMap::new(),
            symbols: Vec::new(),
            abc_blocks: Vec::new(),
            message: Some(format!("no valid SWF found at {}", path.display())),
        };
    };
    let raw = match fs::read(&swf_path) {
        Ok(b) => b,
        Err(err) => {
            return SwfInspectReport {
                status: "failed",
                signature: String::new(),
                version: 0,
                compressed_size: 0,
                decompressed_size: 0,
                stage_width_px: 0.0,
                stage_height_px: 0.0,
                frame_rate: 0.0,
                frame_count: 0,
                total_tags: 0,
                images_found: 0,
                sounds_found: 0,
                shapes_found: 0,
                symbol_count: 0,
                abc_blocks_found: 0,
                tag_counts: BTreeMap::new(),
                symbols: Vec::new(),
                abc_blocks: Vec::new(),
                message: Some(err.to_string()),
            };
        }
    };
    let parsed = match parse_swf_bytes(&raw) {
        Ok(p) => p,
        Err(err) => {
            return SwfInspectReport {
                status: "failed",
                signature: String::from_utf8_lossy(&raw[..raw.len().min(3)]).into_owned(),
                version: raw.get(3).copied().unwrap_or(0),
                compressed_size: raw.len(),
                decompressed_size: 0,
                stage_width_px: 0.0,
                stage_height_px: 0.0,
                frame_rate: 0.0,
                frame_count: 0,
                total_tags: 0,
                images_found: 0,
                sounds_found: 0,
                shapes_found: 0,
                symbol_count: 0,
                abc_blocks_found: 0,
                tag_counts: BTreeMap::new(),
                symbols: Vec::new(),
                abc_blocks: Vec::new(),
                message: Some(err.to_string()),
            };
        }
    };

    let mut tag_counts = BTreeMap::new();
    let mut images_found = 0usize;
    let mut sounds_found = 0usize;
    let mut shapes_found = 0usize;
    let mut symbols = Vec::new();
    let mut abc_blocks = Vec::new();
    for (tt, payload) in &parsed.tags {
        *tag_counts.entry(*tt).or_insert(0) += 1;
        match *tt {
            20 | 21 | 35 | 36 | 90 => images_found += 1,
            14 => sounds_found += 1,
            2 | 22 | 32 | 83 => shapes_found += 1,
            76 => symbols.extend(parse_symbol_class(payload)),
            72 | 82 => abc_blocks.push(parse_do_abc(abc_blocks.len(), *tt, payload)),
            _ => {}
        }
    }

    SwfInspectReport {
        status: "complete",
        signature: parsed.signature,
        version: parsed.version,
        compressed_size: parsed.compressed_size,
        decompressed_size: parsed.decompressed_size,
        stage_width_px: parsed.stage_width_px,
        stage_height_px: parsed.stage_height_px,
        frame_rate: parsed.frame_rate,
        frame_count: parsed.frame_count,
        total_tags: parsed.tags.len(),
        images_found,
        sounds_found,
        shapes_found,
        symbol_count: symbols.len(),
        abc_blocks_found: abc_blocks.len(),
        tag_counts,
        symbols,
        abc_blocks,
        message: None,
    }
}

fn sanitize_name(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        fallback.to_owned()
    } else if cleaned.len() > 100 {
        cleaned[..100].to_owned()
    } else {
        cleaned
    }
}

/// Extract all images, audio tracks, SymbolClass table, and DoABC script inventory from an SWF.
pub fn extract_swf(input: &Path, output_dir: &Path, limit: usize) -> Result<SwfExtractReport> {
    let swf_path = discover_swf_file(input)
        .with_context(|| format!("no valid SWF found at {}", input.display()))?;
    let raw = fs::read(&swf_path)?;
    let parsed = parse_swf_bytes(&raw)?;

    let mut symbols = Vec::new();
    let mut symbol_map: HashMap<u16, String> = HashMap::new();
    let mut abc_blocks = Vec::new();
    for (tt, payload) in &parsed.tags {
        if *tt == 76 {
            for sym in parse_symbol_class(payload) {
                symbol_map
                    .entry(sym.tag_id)
                    .or_insert_with(|| sym.name.clone());
                symbols.push(sym);
            }
        } else if *tt == 72 || *tt == 82 {
            abc_blocks.push(parse_do_abc(abc_blocks.len(), *tt, payload));
        }
    }

    fs::create_dir_all(output_dir)?;
    let tex_dir = output_dir.join("textures");
    let aud_dir = output_dir.join("audio");
    let script_dir = output_dir.join("scripts");
    fs::create_dir_all(&script_dir)?;
    if !symbols.is_empty() {
        fs::write(
            script_dir.join("symbols.json"),
            serde_json::to_string_pretty(&symbols)?,
        )?;
    }
    if !abc_blocks.is_empty() {
        fs::write(
            script_dir.join("abc-inventory.json"),
            serde_json::to_string_pretty(&abc_blocks)?,
        )?;
    }
    let mut as3_classes_decompiled = 0usize;
    let as3_dir = script_dir.join("as3");
    let as2_dir = script_dir.join("as2");
    let mut as2_idx = 0usize;
    for (tt, payload) in &parsed.tags {
        if *tt == 72 || *tt == 82 {
            // Try primary AVM2 decompiler, then fall back to rich `swf_as3::decompile_abc_bytes`.
            let mut emitted_here = 0usize;
            if let Ok(classes) = crate::game_formats::decompile_avm2_abc(payload, *tt == 82) {
                for cls in classes {
                    let dest = as3_dir.join(&cls.relative_path);
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&dest, cls.source.as_bytes())?;
                    as3_classes_decompiled += 1;
                    emitted_here += 1;
                }
            }
            if emitted_here == 0 {
                let abc_slice = if *tt == 82 && payload.len() > 5 {
                    let rel = payload[4..].iter().position(|&b| b == 0).unwrap_or(0);
                    &payload[(5 + rel).min(payload.len())..]
                } else {
                    payload.as_slice()
                };
                if let Some(abc_rep) = crate::swf_as3::decompile_abc_bytes(abc_slice) {
                    for cls in abc_rep.classes {
                        let dest = output_dir.join(&cls.relative_path);
                        if let Some(parent) = dest.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::write(&dest, cls.source.as_bytes())?;
                        as3_classes_decompiled += 1;
                    }
                }
            }
        } else if (*tt == 12 || *tt == 59)
            && let Ok(as2_src) = crate::game_vm_extra::decompile_swf_avm1_actions(
                if *tt == 59 && payload.len() >= 2 {
                    &payload[2..]
                } else {
                    payload
                },
                Some(if *tt == 59 {
                    "init_action"
                } else {
                    "do_action"
                }),
            )
        {
            let prefix = if *tt == 59 { "init" } else { "frame" };
            let dest = as2_dir.join(format!("{prefix}_{as2_idx}.as"));
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest, as2_src.as_bytes())?;
            as2_idx += 1;
            as3_classes_decompiled += 1;
        } else if *tt == 39 && payload.len() >= 6 {
            // `DefineSprite` (tag 39): [sprite_id:u16, frame_count:u16, nested_tags...]
            // Most AVM1 Flash games store their core logic inside DefineSprite nested DoAction tags!
            let sprite_id = u16::from_le_bytes([payload[0], payload[1]]);
            let mut sp = 4usize;
            let mut sub_frame = 0usize;
            while sp + 2 <= payload.len() && sub_frame < 256 {
                let cl = u16::from_le_bytes([payload[sp], payload[sp + 1]]);
                sp += 2;
                let sub_tt = cl >> 6;
                let mut sub_len = usize::from(cl & 0x3f);
                if sub_len == 0x3f {
                    if sp + 4 > payload.len() {
                        break;
                    }
                    sub_len = u32::from_le_bytes(payload[sp..sp + 4].try_into().unwrap()) as usize;
                    sp += 4;
                }
                if sub_tt == 0 {
                    break;
                }
                let sub_end = sp.saturating_add(sub_len).min(payload.len());
                if sub_tt == 12
                    && let Ok(as2_src) = crate::game_vm_extra::decompile_swf_avm1_actions(
                        &payload[sp..sub_end],
                        Some(&format!("sprite_{sprite_id}_frame_{sub_frame}")),
                    )
                {
                    let sym_prefix = symbol_map
                        .get(&sprite_id)
                        .map(|s| sanitize_name(s, &format!("sprite_{sprite_id}")))
                        .unwrap_or_else(|| format!("sprite_{sprite_id}"));
                    let dest = as2_dir.join(format!("{sym_prefix}_f{sub_frame}.as"));
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&dest, as2_src.as_bytes())?;
                    as2_idx += 1;
                    as3_classes_decompiled += 1;
                    sub_frame += 1;
                }
                sp = sub_end;
            }
        }
    }

    let vec_dir = output_dir.join("vectors");
    let mut assets = Vec::new();
    let mut images_exported = 0usize;
    let mut sounds_exported = 0usize;
    let mut shapes_exported = 0usize;
    let cap = limit.max(1);

    for (tt, payload) in &parsed.tags {
        if assets.len() >= cap {
            break;
        }
        match *tt {
            21 | 35 | 90 => {
                if payload.len() < 6 {
                    continue;
                }
                let char_id = u16::from_le_bytes([payload[0], payload[1]]);
                let img_slice = match *tt {
                    21 => strip_swf_jpeg_errata(&payload[2..]),
                    35 => {
                        let aoff = u32::from_le_bytes(payload[2..6].try_into().unwrap()) as usize;
                        let end = (6 + aoff).min(payload.len());
                        strip_swf_jpeg_errata(&payload[6..end])
                    }
                    90 => {
                        if payload.len() < 8 {
                            continue;
                        }
                        let aoff = u32::from_le_bytes(payload[2..6].try_into().unwrap()) as usize;
                        let end = (8 + aoff).min(payload.len());
                        strip_swf_jpeg_errata(&payload[8..end])
                    }
                    _ => continue,
                };
                if img_slice.is_empty() {
                    continue;
                }
                let ext = if img_slice.starts_with(b"\x89PNG\r\n\x1a\n") {
                    "png"
                } else if img_slice.starts_with(b"GIF8") {
                    "gif"
                } else {
                    "jpg"
                };
                fs::create_dir_all(&tex_dir)?;
                let sym = symbol_map.get(&char_id).cloned();
                let stem = sym
                    .as_deref()
                    .map(|s| sanitize_name(s, &format!("img_{char_id}")))
                    .unwrap_or_else(|| format!("img_{char_id}"));
                let dest = tex_dir.join(format!("{stem}_{char_id}.{ext}"));
                fs::write(&dest, img_slice)?;
                images_exported += 1;
                assets.push(SwfExtractedAsset {
                    character_id: char_id,
                    kind: "image".to_owned(),
                    tag_type: *tt,
                    symbol_name: sym,
                    output_path: dest.display().to_string(),
                    bytes: img_slice.len(),
                });
            }
            20 | 36 => {
                if let Some((char_id, png)) = decode_define_bits_lossless(*tt, payload) {
                    fs::create_dir_all(&tex_dir)?;
                    let sym = symbol_map.get(&char_id).cloned();
                    let stem = sym
                        .as_deref()
                        .map(|s| sanitize_name(s, &format!("img_{char_id}")))
                        .unwrap_or_else(|| format!("img_{char_id}"));
                    let dest = tex_dir.join(format!("{stem}_{char_id}.png"));
                    fs::write(&dest, &png)?;
                    images_exported += 1;
                    assets.push(SwfExtractedAsset {
                        character_id: char_id,
                        kind: "image".to_owned(),
                        tag_type: *tt,
                        symbol_name: sym,
                        output_path: dest.display().to_string(),
                        bytes: png.len(),
                    });
                }
            }
            14 => {
                if let Some((char_id, ext, bytes)) = decode_define_sound(payload) {
                    fs::create_dir_all(&aud_dir)?;
                    let sym = symbol_map.get(&char_id).cloned();
                    let stem = sym
                        .as_deref()
                        .map(|s| sanitize_name(s, &format!("snd_{char_id}")))
                        .unwrap_or_else(|| format!("snd_{char_id}"));
                    let dest = aud_dir.join(format!("{stem}_{char_id}.{ext}"));
                    fs::write(&dest, &bytes)?;
                    sounds_exported += 1;
                    assets.push(SwfExtractedAsset {
                        character_id: char_id,
                        kind: "audio".to_owned(),
                        tag_type: *tt,
                        symbol_name: sym,
                        output_path: dest.display().to_string(),
                        bytes: bytes.len(),
                    });
                }
            }
            2 | 22 | 32 | 83 => {
                if let Some((char_id, svg)) =
                    crate::game_formats::decode_swf_shape_to_svg(*tt, payload)
                {
                    fs::create_dir_all(&vec_dir)?;
                    let sym = symbol_map.get(&char_id).cloned();
                    let stem = sym
                        .as_deref()
                        .map(|s| sanitize_name(s, &format!("shape_{char_id}")))
                        .unwrap_or_else(|| format!("shape_{char_id}"));
                    let dest = vec_dir.join(format!("{stem}_{char_id}.svg"));
                    fs::write(&dest, svg.as_bytes())?;
                    shapes_exported += 1;
                    assets.push(SwfExtractedAsset {
                        character_id: char_id,
                        kind: "vector_svg".to_owned(),
                        tag_type: *tt,
                        symbol_name: sym,
                        output_path: dest.display().to_string(),
                        bytes: svg.len(),
                    });
                }
            }
            _ => {}
        }
    }

    let manifest_path = output_dir.join("kit-manifest.json");
    let report = SwfExtractReport {
        status: "complete",
        input_path: swf_path.display().to_string(),
        signature: parsed.signature,
        version: parsed.version,
        stage_width_px: parsed.stage_width_px,
        stage_height_px: parsed.stage_height_px,
        frame_rate: parsed.frame_rate,
        frame_count: parsed.frame_count,
        images_exported,
        sounds_exported,
        shapes_exported,
        as3_classes_decompiled,
        symbol_count: symbols.len(),
        abc_blocks_found: abc_blocks.len(),
        output_dir: output_dir.display().to_string(),
        manifest_path: manifest_path.display().to_string(),
        assets,
    };
    fs::write(&manifest_path, serde_json::to_string_pretty(&report)?)?;
    let _ = json!({}); // keep serde_json cleanly used
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_swf_tag(out: &mut Vec<u8>, tag_type: u16, payload: &[u8]) {
        if payload.len() < 0x3f {
            let hdr = (tag_type << 6) | (payload.len() as u16);
            out.extend_from_slice(&hdr.to_le_bytes());
        } else {
            let hdr = (tag_type << 6) | 0x3f;
            out.extend_from_slice(&hdr.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        }
        out.extend_from_slice(payload);
    }

    #[test]
    fn cws_swf_extracts_jpeg_lossless_mp3_symbols_and_abc() {
        let mut body = Vec::new();
        // RECT with nbits=0 (5 zero bits -> 1 byte 0x00), fps=30.0 (30<<8), frames=1
        body.push(0x00);
        body.extend_from_slice(&(30u16 << 8).to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());

        // Tag 21 (DefineBitsJPEG2) char_id=10
        let mut t21 = 10u16.to_le_bytes().to_vec();
        t21.extend_from_slice(b"\xff\xd8\xff\xe0\x00\x10JFIF\xff\xd9");
        push_swf_tag(&mut body, 21, &t21);

        // Tag 36 (DefineBitsLossless2) char_id=11, fmt=5, 2x2 ARGB
        let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
        z.write_all(&[
            255, 255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255,
        ])
        .unwrap();
        let zpx = z.finish().unwrap();
        let mut t36 = Vec::new();
        t36.extend_from_slice(&11u16.to_le_bytes());
        t36.push(5);
        t36.extend_from_slice(&2u16.to_le_bytes());
        t36.extend_from_slice(&2u16.to_le_bytes());
        t36.extend_from_slice(&zpx);
        push_swf_tag(&mut body, 36, &t36);

        // Tag 14 (DefineSound) char_id=12, MP3 (fmt=2 -> flags=0x2F)
        let mut t14 = Vec::new();
        t14.extend_from_slice(&12u16.to_le_bytes());
        t14.push(0x2f);
        t14.extend_from_slice(&1152u32.to_le_bytes());
        t14.extend_from_slice(&0i16.to_le_bytes()); // SeekSamples
        t14.extend_from_slice(b"\xff\xfb\x90\x00mp3frame");
        push_swf_tag(&mut body, 14, &t14);

        // Tag 76 (SymbolClass): 10->"HeroSprite", 12->"JumpSfx"
        let mut t76 = Vec::new();
        t76.extend_from_slice(&2u16.to_le_bytes());
        t76.extend_from_slice(&10u16.to_le_bytes());
        t76.extend_from_slice(b"HeroSprite\0");
        t76.extend_from_slice(&12u16.to_le_bytes());
        t76.extend_from_slice(b"JumpSfx\0");
        push_swf_tag(&mut body, 76, &t76);

        // Tag 82 (DoABC)
        let mut t82 = vec![1, 0, 0, 0];
        t82.extend_from_slice(b"MainTimeline\0GameController");
        push_swf_tag(&mut body, 82, &t82);

        // End tag (0)
        body.extend_from_slice(&0u16.to_le_bytes());

        // Compress into CWS
        let mut zc = ZlibEncoder::new(Vec::new(), Compression::fast());
        zc.write_all(&body).unwrap();
        let compressed = zc.finish().unwrap();
        let mut swf = b"CWS".to_vec();
        swf.push(50);
        swf.extend_from_slice(&((body.len() + 8) as u32).to_le_bytes());
        swf.extend_from_slice(&compressed);

        let root = crate::store::trust::tests::scratch("swf-unpack");
        let staging = crate::store::Materialization::new(&root).unwrap();
        let dir = staging.directory();
        let swf_path = dir.join("game.swf");
        let out_dir = dir.join("out");
        fs::write(&swf_path, &swf).unwrap();

        let insp = inspect_path(&swf_path);
        assert_eq!(insp.status, "complete");
        assert_eq!(insp.signature, "CWS");
        assert_eq!(insp.images_found, 2);
        assert_eq!(insp.sounds_found, 1);
        assert_eq!(insp.symbol_count, 2);
        assert_eq!(insp.abc_blocks_found, 1);

        let ext = extract_swf(&swf_path, &out_dir, 100).unwrap();
        assert_eq!(ext.images_exported, 2);
        assert_eq!(ext.sounds_exported, 1);
        assert!(out_dir.join("textures/HeroSprite_10.jpg").is_file());
        assert!(out_dir.join("audio/JumpSfx_12.mp3").is_file());
    }
}

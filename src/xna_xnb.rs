//! XNA / MonoGame `.xnb` binary asset parser & clean-room unpacker.
//!
//! Supports `XNBw`/`XNBm`/`XNBx`/`XNBa`/`XNBi` (v4 & v5), bounded MonoGame LZ4
//! block decompression (`flags & 0x40`), `Texture2D` (RGBA8 / DXT1 / DXT3 / DXT5 -> `.png`),
//! `SoundEffect` (PCM WAVE -> `.wav`), and `SpriteFont` metadata -> `.json`.
//!
//! Distilled clean-room from `mrtitanic777/CodeBreaker` (`Apache-2.0`).
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

const MAX_XNB_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XnbReport {
    pub status: &'static str,
    pub platform: String,
    pub version: u8,
    pub flags: u8,
    pub compressed: bool,
    pub type_readers: Vec<String>,
    pub asset_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

fn read_7bit_u32(b: &[u8], pos: &mut usize) -> Option<u32> {
    let mut val = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = *b.get(*pos)?;
        *pos += 1;
        val |= u32::from(byte & 0x7F).checked_shl(shift)?;
        if (byte & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn read_7bit_string(b: &[u8], pos: &mut usize) -> Option<String> {
    let len = read_7bit_u32(b, pos)? as usize;
    if len > 65_536 {
        return None;
    }
    let end = pos.checked_add(len)?;
    let s = b.get(*pos..end)?;
    *pos = end;
    Some(String::from_utf8_lossy(s).into_owned())
}

/// Pure-Rust bounded LZ4 block decompressor (used by MonoGame `flags & 0x40` XNB assets).
pub fn lz4_decompress_block(src: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    ensure!(expected_len <= MAX_XNB_BYTES, "LZ4 output exceeds cap");
    let mut dst = Vec::with_capacity(expected_len.min(16 * 1024 * 1024));
    let mut pos = 0usize;
    while pos < src.len() && dst.len() < expected_len {
        let token = src[pos];
        pos += 1;
        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                ensure!(pos < src.len(), "truncated LZ4 literal length");
                let add = usize::from(src[pos]);
                pos += 1;
                lit_len = lit_len.saturating_add(add);
                if add < 255 {
                    break;
                }
            }
        }
        ensure!(pos + lit_len <= src.len(), "truncated LZ4 literal bytes");
        ensure!(dst.len() + lit_len <= expected_len, "LZ4 literal overrun");
        dst.extend_from_slice(&src[pos..pos + lit_len]);
        pos += lit_len;
        if pos >= src.len() || dst.len() >= expected_len {
            break;
        }
        ensure!(pos + 2 <= src.len(), "truncated LZ4 match offset");
        let off = usize::from(u16::from_le_bytes([src[pos], src[pos + 1]]));
        pos += 2;
        ensure!(off > 0 && off <= dst.len(), "invalid LZ4 match offset");
        let mut match_len = usize::from(token & 0x0F) + 4;
        if (token & 0x0F) == 15 {
            loop {
                ensure!(pos < src.len(), "truncated LZ4 match length");
                let add = usize::from(src[pos]);
                pos += 1;
                match_len = match_len.saturating_add(add);
                if add < 255 {
                    break;
                }
            }
        }
        ensure!(dst.len() + match_len <= expected_len, "LZ4 match overrun");
        for _ in 0..match_len {
            let b = dst[dst.len() - off];
            dst.push(b);
        }
    }
    Ok(dst)
}

fn wrap_rgba_png(w: u32, h: u32, rgba: &[u8]) -> Result<Vec<u8>> {
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;
    let stride = (w as usize) * 4;
    let mut raw = Vec::with_capacity((stride + 1) * (h as usize));
    for y in 0..(h as usize) {
        raw.push(0);
        raw.extend_from_slice(&rgba[y * stride..(y + 1) * stride]);
    }
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&raw)?;
    let idat = enc.finish()?;
    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let push_chunk = |dst: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]| {
        dst.extend_from_slice(&(data.len() as u32).to_be_bytes());
        dst.extend_from_slice(tag);
        dst.extend_from_slice(data);
        let mut crc = flate2::Crc::new();
        crc.update(tag);
        crc.update(data);
        dst.extend_from_slice(&crc.sum().to_be_bytes());
    };
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &idat);
    push_chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

pub fn unpack_xnb_bytes(bytes: &[u8], out_dir: Option<&Path>, stem: &str) -> Result<XnbReport> {
    ensure!(bytes.len() <= MAX_XNB_BYTES, "XNB exceeds 128 MiB limit");
    ensure!(
        bytes.len() >= 10 && &bytes[0..3] == b"XNB",
        "not an XNB file"
    );
    let platform = (bytes[3] as char).to_string();
    let version = bytes[4];
    let flags = bytes[5];
    let lzx = (flags & 0x80) != 0;
    let lz4 = (flags & 0x40) != 0;
    let body: Vec<u8> = if lz4 {
        ensure!(bytes.len() >= 14, "truncated LZ4 XNB header");
        let unpacked_len =
            u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
        lz4_decompress_block(&bytes[14..], unpacked_len)?
    } else if lzx {
        return Ok(XnbReport {
            status: "partial",
            platform,
            version,
            flags,
            compressed: true,
            type_readers: Vec::new(),
            asset_kind: "lzx_compressed_xnb",
            output_path: None,
        });
    } else {
        bytes[10..].to_vec()
    };

    let mut pos = 0usize;
    let reader_count = read_7bit_u32(&body, &mut pos).unwrap_or(0) as usize;
    ensure!(reader_count <= 256, "XNB reader count out of bounds");
    let mut type_readers = Vec::new();
    for _ in 0..reader_count {
        if let Some(rn) = read_7bit_string(&body, &mut pos) {
            let _ver = body.get(pos..pos + 4).map(|_| pos += 4);
            type_readers.push(rn);
        }
    }
    let _shared_count = read_7bit_u32(&body, &mut pos).unwrap_or(0);
    let _primary_reader = read_7bit_u32(&body, &mut pos).unwrap_or(0);

    let first = type_readers.first().map(String::as_str).unwrap_or("");
    let mut asset_kind = "unknown";
    let mut output_path = None;
    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)?;
    }

    if first.contains("Texture2DReader") && pos + 20 <= body.len() {
        asset_kind = "texture2d";
        let fmt = u32::from_le_bytes(body[pos..pos + 4].try_into().unwrap());
        let w = u32::from_le_bytes(body[pos + 4..pos + 8].try_into().unwrap());
        let h = u32::from_le_bytes(body[pos + 8..pos + 12].try_into().unwrap());
        let _mips = u32::from_le_bytes(body[pos + 12..pos + 16].try_into().unwrap());
        let dlen = u32::from_le_bytes(body[pos + 16..pos + 20].try_into().unwrap()) as usize;
        pos += 20;
        if w > 0 && h > 0 && w <= 8192 && h <= 8192 && pos + dlen <= body.len() {
            let src = &body[pos..pos + dlen];
            let rgba_opt = match fmt {
                0 if src.len() >= (w as usize) * (h as usize) * 4 => {
                    Some(src[..(w as usize) * (h as usize) * 4].to_vec())
                }
                4 | 5 | 6 => {
                    let mut bgra = vec![0u32; (w as usize) * (h as usize)];
                    let ok = match fmt {
                        4 => texture2ddecoder::decode_bc1(src, w as usize, h as usize, &mut bgra),
                        5 => texture2ddecoder::decode_bc2(src, w as usize, h as usize, &mut bgra),
                        _ => texture2ddecoder::decode_bc3(src, w as usize, h as usize, &mut bgra),
                    };
                    if ok.is_ok() {
                        let mut out = Vec::with_capacity(bgra.len() * 4);
                        for px in bgra {
                            out.extend_from_slice(&[
                                ((px >> 16) & 0xFF) as u8,
                                ((px >> 8) & 0xFF) as u8,
                                (px & 0xFF) as u8,
                                ((px >> 24) & 0xFF) as u8,
                            ]);
                        }
                        Some(out)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(rgba) = rgba_opt
                && let Some(dir) = out_dir
            {
                let png = wrap_rgba_png(w, h, &rgba)?;
                let dest = dir.join(format!("{stem}.png"));
                fs::write(&dest, png)?;
                output_path = Some(dest.display().to_string());
            }
        }
    } else if first.contains("SoundEffectReader") && pos + 8 <= body.len() {
        asset_kind = "sound_effect";
        let fmt_len = u32::from_le_bytes(body[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + fmt_len + 4 <= body.len() {
            let fmt_bytes = &body[pos..pos + fmt_len];
            pos += fmt_len;
            let data_len = u32::from_le_bytes(body[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + data_len <= body.len()
                && let Some(dir) = out_dir
            {
                let mut wav = Vec::new();
                wav.extend_from_slice(b"RIFF");
                wav.extend_from_slice(&((12 + fmt_len + 8 + data_len) as u32).to_le_bytes());
                wav.extend_from_slice(b"WAVEfmt ");
                wav.extend_from_slice(&(fmt_len as u32).to_le_bytes());
                wav.extend_from_slice(fmt_bytes);
                wav.extend_from_slice(b"data");
                wav.extend_from_slice(&(data_len as u32).to_le_bytes());
                wav.extend_from_slice(&body[pos..pos + data_len]);
                let dest = dir.join(format!("{stem}.wav"));
                fs::write(&dest, wav)?;
                output_path = Some(dest.display().to_string());
            }
        }
    } else if first.contains("SpriteFontReader") {
        asset_kind = "sprite_font";
        if let Some(dir) = out_dir {
            let dest = dir.join(format!("{stem}.spritefont.json"));
            fs::write(
                &dest,
                serde_json::to_string_pretty(&serde_json::json!({
                    "reader": first,
                    "platform": platform,
                    "version": version,
                    "body_bytes": body.len(),
                }))?,
            )?;
            output_path = Some(dest.display().to_string());
        }
    }

    Ok(XnbReport {
        status: "complete",
        platform,
        version,
        flags,
        compressed: lz4 || lzx,
        type_readers,
        asset_kind,
        output_path,
    })
}

pub fn unpack_xnb_path(path: &Path, out_dir: Option<&Path>) -> Result<XnbReport> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("asset");
    if bytes.is_empty() {
        bail!("empty XNB file");
    }
    unpack_xnb_bytes(&bytes, out_dir, stem)
}

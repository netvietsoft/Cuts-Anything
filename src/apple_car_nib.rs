//! Clean-room Apple `Assets.car` (`BOMStore` + `CARHEADER` + `CSIHeader`),
//! compiled Interface Builder `NIBArchive` (`.nib`) inspector, and 1-touch
//! `.ipa` / `.app` project unpacker (`cuts ipa-project-unpack`).
//!
//! Strictly respects FairPlay DRM: encrypted `LC_ENCRYPTION_INFO[_64]` binaries
//! (`cryptid != 0`) are reported transparently, never decrypted or bypassed.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero new crates. Zero network calls.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::apple_bundle;
use crate::oss_resolver::OssPolicy;

const BOM_MAGIC: &[u8; 8] = b"BOMStore";
const NIB_MAGIC: &[u8; 10] = b"NIBArchive";
const CAR_MAGIC_RATC: &[u8; 4] = b"RATC";
const CAR_MAGIC_CTAR: &[u8; 4] = b"CTAR";
const CSI_MAGIC_MTSC: &[u8; 4] = b"MTSC";
const CSI_MAGIC_CSTM: &[u8; 4] = b"CSTM";
const MAX_BOM_BLOCKS: usize = 65_536;
const MAX_CAR_ASSETS: usize = 4_096;
const MAX_NIB_ITEMS: usize = 4_096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarHeaderInfo {
    pub coreui_version: u32,
    pub storage_version: u32,
    pub rendition_count: u32,
    pub main_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarRenditionEntry {
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub scale: u32,
    pub pixel_format: String,
    pub layout: u16,
    pub payload_kind: &'static str,
    pub payload_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exported_file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetsCarReport {
    pub status: &'static str,
    pub bom_version: u32,
    pub block_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<CarHeaderInfo>,
    pub renditions_found: usize,
    pub exported_count: usize,
    pub renditions: Vec<CarRenditionEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NibArchiveReport {
    pub status: &'static str,
    pub protocol_version: u32,
    pub format_version: u32,
    pub object_count: u32,
    pub key_count: u32,
    pub value_count: u32,
    pub class_count: u32,
    pub classes: Vec<String>,
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpaProjectUnpackReport {
    pub status: &'static str,
    pub input_kind: &'static str,
    pub fairplay_encrypted: bool,
    pub cars_parsed: usize,
    pub total_car_renditions: usize,
    pub car_assets_exported: usize,
    pub nibs_parsed: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apple_bundle_summary: Option<serde_json::Value>,
    pub car_reports: Vec<AssetsCarReport>,
    pub nib_reports: Vec<NibArchiveReport>,
    pub written_files: Vec<String>,
}

fn r_u32_be(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn r_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn r_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn cstr_bounded(b: &[u8], max_len: usize) -> String {
    let cap = b.len().min(max_len);
    let end = b[..cap].iter().position(|&c| c == 0).unwrap_or(cap);
    String::from_utf8_lossy(&b[..end]).trim().to_owned()
}

fn sanitize_asset_filename(raw: &str, idx: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['_', '.']);
    if trimmed.is_empty() {
        format!("asset_{idx}")
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn png_chunk(tag: &[u8; 4], data: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut c = flate2::Crc::new();
    c.update(tag);
    c.update(data);
    out.extend_from_slice(&c.sum().to_be_bytes());
}

fn encode_rgba_rows_to_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let px = (width as usize).checked_mul(height as usize)?;
    if px == 0 || px > 16_777_216 || rgba.len() < px.checked_mul(4)? {
        return None;
    }
    let stride = width as usize * 4;
    let mut raw = Vec::with_capacity(height as usize * (stride + 1));
    for y in 0..height as usize {
        raw.push(0);
        raw.extend_from_slice(&rgba[y * stride..(y + 1) * stride]);
    }
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&raw).ok()?;
    let idat = enc.finish().ok()?;
    let mut png = Vec::with_capacity(idat.len() + 64);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 6;
    png_chunk(b"IHDR", &ihdr, &mut png);
    png_chunk(b"IDAT", &idat, &mut png);
    png_chunk(b"IEND", &[], &mut png);
    Some(png)
}

fn encode_bgra_to_png_strided(
    width: u32,
    height: u32,
    bgra: &[u8],
    is_argb: bool,
) -> Option<Vec<u8>> {
    let w = width as usize;
    let h = height as usize;
    let px = w.checked_mul(h)?;
    if px == 0 || px > 16_777_216 {
        return None;
    }
    let tight = w.checked_mul(4)?;
    let aligned = (tight + 15) & !15;
    let stride = if bgra.len() >= h.checked_mul(aligned)? && bgra.len() != h * tight {
        aligned
    } else if bgra.len() >= h.checked_mul(tight)? {
        tight
    } else {
        return None;
    };
    let mut rgba = Vec::with_capacity(px * 4);
    for y in 0..h {
        let row = &bgra[y * stride..y * stride + tight];
        for p in row.chunks_exact(4) {
            if is_argb {
                rgba.extend_from_slice(&[p[1], p[2], p[3], p[0]]);
            } else {
                rgba.extend_from_slice(&[p[2], p[1], p[0], p[3]]);
            }
        }
    }
    encode_rgba_rows_to_png(width, height, &rgba)
}

fn encode_ga8_to_png(width: u32, height: u32, ga: &[u8]) -> Option<Vec<u8>> {
    let px = (width as usize).checked_mul(height as usize)?;
    if px == 0 || px > 16_777_216 || ga.len() < px.checked_mul(2)? {
        return None;
    }
    let mut rgba = Vec::with_capacity(px * 4);
    for p in ga[..px * 2].chunks_exact(2) {
        rgba.extend_from_slice(&[p[0], p[0], p[0], p[1]]);
    }
    encode_rgba_rows_to_png(width, height, &rgba)
}

fn decode_lzfse_bounded(input: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut dec = lzfse_rust::LzfseRingDecoder::default();
    let mut cursor = std::io::Cursor::new(input);
    dec.decode(&mut cursor, &mut out).ok()?;
    if out.is_empty() || out.len() > limit {
        return None;
    }
    Some(out)
}

fn try_decompress_celm(payload: &[u8], comp_hint: u32) -> Option<(&'static str, Vec<u8>)> {
    const MAX_OUT: usize = 32 * 1024 * 1024;
    if payload.starts_with(b"bvx2")
        || payload.starts_with(b"bvx-")
        || payload.starts_with(b"bvx1")
        || payload.starts_with(b"bvx$")
    {
        return decode_lzfse_bounded(payload, MAX_OUT).map(|b| ("lzfse", b));
    }
    if payload.starts_with(b"bvxn") {
        if let Some(b) = decode_lzfse_bounded(payload, MAX_OUT) {
            return Some(("lzvn", b));
        }
        if payload.len() > 12 {
            let mut out = Vec::new();
            if crate::lzvn::decode(&payload[12..], &mut out, None, MAX_OUT).is_ok()
                && !out.is_empty()
            {
                return Some(("lzvn", out));
            }
        }
    }
    if payload.len() >= 2 && payload[0] == 0x78 && matches!(payload[1], 0x01 | 0x5e | 0x9c | 0xda) {
        let mut dec = flate2::read::ZlibDecoder::new(payload).take(MAX_OUT as u64);
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return Some(("zlib", out));
        }
    }
    if comp_hint == 1 || comp_hint == 3 {
        let mut out = Vec::new();
        if crate::lzvn::decode(payload, &mut out, None, MAX_OUT).is_ok() && !out.is_empty() {
            return Some(("lzvn", out));
        }
    }
    if comp_hint == 2 {
        let mut dec = flate2::read::ZlibDecoder::new(payload).take(MAX_OUT as u64);
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return Some(("zlib", out));
        }
    }
    if comp_hint == 4 {
        return decode_lzfse_bounded(payload, MAX_OUT).map(|b| ("lzfse", b));
    }
    None
}

fn try_decode_astc_to_png(width: u32, height: u32, data: &[u8]) -> Option<Vec<u8>> {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || w > 4096 || h > 4096 {
        return None;
    }
    for (bx, by) in [(4usize, 4usize), (6, 6), (8, 8)] {
        let blocks_x = w.div_ceil(bx);
        let blocks_y = h.div_ceil(by);
        let need = blocks_x.checked_mul(blocks_y)?.checked_mul(16)?;
        if data.len() == need || data.len() >= need && (bx, by) == (4, 4) {
            let mut img = vec![0u32; w * h];
            let slice = &data[..need];
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                texture2ddecoder::decode_astc(slice, w, h, bx, by, &mut img)
            }));
            if let Ok(Ok(())) = res {
                let mut rgba = Vec::with_capacity(w * h * 4);
                for px in img {
                    let b = px.to_le_bytes();
                    rgba.extend_from_slice(&[b[2], b[1], b[0], b[3]]);
                }
                return encode_rgba_rows_to_png(width, height, &rgba);
            }
        }
    }
    None
}

fn extract_embedded_rendition_payload(
    block: &[u8],
    width: u32,
    height: u32,
    pixel_format: &str,
) -> (&'static str, &'static str, Vec<u8>) {
    // Prefer direct embedded image/vector signatures inside CSI/CELM body.
    if let Some(pos) = block.windows(8).position(|w| w == b"\x89PNG\r\n\x1a\n") {
        let end = block[pos..]
            .windows(8)
            .position(|w| w == b"IEND\xae\x42\x60\x82")
            .map(|e| pos + e + 8)
            .unwrap_or(block.len());
        return ("png", "png", block[pos..end].to_vec());
    }
    if let Some(pos) = block.windows(3).position(|w| w == b"\xff\xd8\xff") {
        let end = block[pos..]
            .windows(2)
            .rposition(|w| w == b"\xff\xd9")
            .map(|e| pos + e + 2)
            .unwrap_or(block.len());
        return ("jpeg", "jpg", block[pos..end].to_vec());
    }
    if let Some(pos) = block.windows(5).position(|w| w == b"%PDF-") {
        return ("pdf", "pdf", block[pos..].to_vec());
    }
    if let Some(pos) = block.windows(4).position(|w| w == b"<svg") {
        let end = block[pos..]
            .windows(6)
            .position(|w| w == b"</svg>")
            .map(|e| pos + e + 6)
            .unwrap_or(block.len());
        return ("svg", "svg", block[pos..end].to_vec());
    }
    if let Some(pos) = block.windows(4).position(|w| w == b"MLEC" || w == b"CELM") {
        let hdr_len_16 = 16usize.min(block.len() - pos);
        let hdr_len_12 = 12usize.min(block.len() - pos);
        let comp_16 = r_u32_le(block, pos + 8).unwrap_or(0);
        let comp_12 = r_u32_le(block, pos + 4).unwrap_or(0);
        let payload_16 = &block[pos + hdr_len_16..];
        let payload_12 = &block[pos + hdr_len_12..];

        let decoded_pair = try_decompress_celm(payload_16, comp_16)
            .or_else(|| try_decompress_celm(payload_12, comp_12));
        let (codec_tag, pixel_bytes): (&'static str, std::borrow::Cow<'_, [u8]>) =
            if let Some((tag, dec)) = decoded_pair {
                (tag, std::borrow::Cow::Owned(dec))
            } else {
                ("raw", std::borrow::Cow::Borrowed(payload_12))
            };

        if width > 0 && height > 0 && width <= 4096 && height <= 4096 {
            let pf_up = pixel_format.to_ascii_uppercase();
            if pf_up.contains("ASTC")
                && let Some(png) = try_decode_astc_to_png(width, height, &pixel_bytes)
            {
                let kind = match codec_tag {
                    "lzfse" | "lzvn" | "zlib" => "celm_astc_compressed_to_png",
                    _ => "celm_astc_to_png",
                };
                return (kind, "png", png);
            }
            if pf_up.starts_with("GA8")
                && let Some(png) = encode_ga8_to_png(width, height, &pixel_bytes)
            {
                return ("celm_ga8_to_png", "png", png);
            }
            let is_argb = pf_up == "ARGB";
            if let Some(png) = encode_bgra_to_png_strided(width, height, &pixel_bytes, is_argb) {
                let kind = match codec_tag {
                    "lzfse" => "celm_lzfse_to_png",
                    "lzvn" => "celm_lzvn_to_png",
                    "zlib" => "celm_zlib_to_png",
                    _ => "raw_bgra_to_png",
                };
                return (kind, "png", png);
            }
        }
        return ("celm_compressed", "bin", pixel_bytes.into_owned());
    }
    ("metadata_only", "", Vec::new())
}

/// Clean-room parser & asset extractor for Apple `Assets.car` (`BOMStore`).
pub fn inspect_or_unpack_assets_car(
    bytes: &[u8],
    out_dir: Option<&Path>,
) -> Result<AssetsCarReport> {
    ensure!(
        bytes.len() >= 32 && &bytes[0..8] == BOM_MAGIC,
        "input is not an Apple BOMStore Assets.car file"
    );
    let bom_version = r_u32_be(bytes, 8).unwrap_or(0);
    let _num_blocks_hdr = r_u32_be(bytes, 12).unwrap_or(0);
    let index_off = r_u32_be(bytes, 16).context("BOM index_offset")? as usize;
    let index_len = r_u32_be(bytes, 20).context("BOM index_length")? as usize;
    let vars_off = r_u32_be(bytes, 24).context("BOM vars_offset")? as usize;
    let vars_len = r_u32_be(bytes, 28).context("BOM vars_length")? as usize;

    let idx_slice = bytes
        .get(
            index_off
                ..index_off
                    .checked_add(index_len)
                    .context("BOM index overflow")?,
        )
        .context("BOM index out of bounds")?;
    let tbl_count = r_u32_be(idx_slice, 0).unwrap_or(0) as usize;
    ensure!(tbl_count <= MAX_BOM_BLOCKS, "BOM block count exceeds cap");

    let mut blocks: Vec<(usize, usize)> = Vec::with_capacity(tbl_count.min(4096));
    for i in 0..tbl_count {
        let base = 4 + i * 8;
        if let (Some(addr), Some(len)) = (r_u32_be(idx_slice, base), r_u32_be(idx_slice, base + 4))
        {
            blocks.push((addr as usize, len as usize));
        }
    }

    let mut header: Option<CarHeaderInfo> = None;
    if let Some(vars_slice) = bytes.get(vars_off..vars_off.saturating_add(vars_len))
        && let Some(vcnt) = r_u32_be(vars_slice, 0)
    {
        let mut p = 4usize;
        for _ in 0..(vcnt as usize).min(4096) {
            let Some(bidx) = r_u32_be(vars_slice, p) else {
                break;
            };
            p += 4;
            let Some(&nlen) = vars_slice.get(p) else {
                break;
            };
            p += 1;
            let Some(nbytes) = vars_slice.get(p..p + usize::from(nlen)) else {
                break;
            };
            p += usize::from(nlen);
            if nbytes == b"CARHEADER"
                && let Some(&(baddr, blen)) = blocks.get(bidx as usize)
                && let Some(cb) = bytes.get(baddr..baddr.saturating_add(blen))
                && cb.len() >= 20
                && (&cb[0..4] == CAR_MAGIC_RATC || &cb[0..4] == CAR_MAGIC_CTAR)
            {
                let main_version = if cb.len() > 20 {
                    cstr_bounded(&cb[20..], 128)
                } else {
                    String::new()
                };
                header = Some(CarHeaderInfo {
                    coreui_version: r_u32_le(cb, 4).unwrap_or(0),
                    storage_version: r_u32_le(cb, 8).unwrap_or(0),
                    rendition_count: r_u32_le(cb, 16).unwrap_or(0),
                    main_version,
                });
            }
        }
    }

    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)
            .with_context(|| format!("create Assets.car output dir {}", dir.display()))?;
    }

    let mut renditions = Vec::new();
    let mut exported_count = 0usize;
    for &(baddr, blen) in &blocks {
        if renditions.len() >= MAX_CAR_ASSETS {
            break;
        }
        if blen < 40 {
            continue;
        }
        let Some(blk) = bytes.get(baddr..baddr.saturating_add(blen)) else {
            continue;
        };
        if &blk[0..4] != CSI_MAGIC_MTSC && &blk[0..4] != CSI_MAGIC_CSTM {
            continue;
        }
        let width = r_u32_le(blk, 12).unwrap_or(0);
        let height = r_u32_le(blk, 16).unwrap_or(0);
        let scale_raw = r_u32_le(blk, 20).unwrap_or(100);
        let scale = (scale_raw / 100).max(1);
        let pixel_format = String::from_utf8_lossy(&blk[24..28]).trim().to_owned();
        let layout = r_u16_le(blk, 32).unwrap_or(0);
        let raw_name = blk
            .get(36..)
            .map(|s| cstr_bounded(s, 128))
            .unwrap_or_default();
        let name = if raw_name.is_empty() {
            format!("rendition_{}", renditions.len())
        } else {
            raw_name
        };

        let (payload_kind, ext, data) =
            extract_embedded_rendition_payload(blk, width, height, &pixel_format);
        let mut exported_file = None;
        if let Some(dir) = out_dir
            && !data.is_empty()
            && !ext.is_empty()
        {
            let fname = format!(
                "{}_{}x.{ext}",
                sanitize_asset_filename(&name, renditions.len()),
                scale
            );
            let out_p = dir.join(&fname);
            if fs::write(&out_p, &data).is_ok() {
                exported_count += 1;
                exported_file = Some(out_p.display().to_string());
            }
        }
        renditions.push(CarRenditionEntry {
            name,
            width,
            height,
            scale,
            pixel_format,
            layout,
            payload_kind,
            payload_size: data.len(),
            exported_file,
        });
    }

    Ok(AssetsCarReport {
        status: "complete",
        bom_version,
        block_count: blocks.len(),
        header,
        renditions_found: renditions.len(),
        exported_count,
        renditions,
    })
}

fn read_nib_varint(b: &[u8], pos: &mut usize) -> Option<u32> {
    let mut val = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = *b.get(*pos)?;
        *pos += 1;
        val |= u32::from(byte & 0x7f) << shift;
        if (byte & 0x80) != 0 {
            return Some(val);
        }
        shift += 7;
    }
    Some(val)
}

fn read_nib_string_table(b: &[u8], off: usize, count: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = off;
    for _ in 0..count.min(MAX_NIB_ITEMS) {
        let Some(len) = read_nib_varint(b, &mut pos).map(|n| n as usize) else {
            break;
        };
        if len > 256 {
            break;
        }
        let Some(slice) = b.get(pos..pos.saturating_add(len)) else {
            break;
        };
        pos += len;
        let s = String::from_utf8_lossy(slice)
            .trim_end_matches('\0')
            .to_owned();
        if !s.is_empty() {
            out.push(s);
        }
    }
    out
}

/// Clean-room inspector for Apple compiled Interface Builder `NIBArchive` (`.nib`).
pub fn inspect_nib_archive_bytes(bytes: &[u8]) -> Result<NibArchiveReport> {
    ensure!(
        bytes.len() >= 50 && &bytes[0..10] == NIB_MAGIC,
        "input is not a compiled Apple NIBArchive file"
    );
    let protocol_version = r_u32_le(bytes, 10).unwrap_or(0);
    let format_version = r_u32_le(bytes, 14).unwrap_or(0);
    let object_count = r_u32_le(bytes, 18).unwrap_or(0);
    let _obj_off = r_u32_le(bytes, 22).unwrap_or(0);
    let key_count = r_u32_le(bytes, 26).unwrap_or(0);
    let key_off = r_u32_le(bytes, 30).unwrap_or(0) as usize;
    let value_count = r_u32_le(bytes, 34).unwrap_or(0);
    let _val_off = r_u32_le(bytes, 38).unwrap_or(0);
    let class_count = r_u32_le(bytes, 42).unwrap_or(0);
    let class_off = r_u32_le(bytes, 46).unwrap_or(0) as usize;

    let keys = read_nib_string_table(bytes, key_off, key_count as usize);
    // Class table entries in NIBArchive hold `(len_varint, extra_count_varint, extra_u32s, utf8_name)`.
    let mut classes = Vec::new();
    let mut cp = class_off;
    for _ in 0..(class_count as usize).min(MAX_NIB_ITEMS) {
        let Some(name_len) = read_nib_varint(bytes, &mut cp).map(|n| n as usize) else {
            break;
        };
        let extra_cnt = read_nib_varint(bytes, &mut cp).unwrap_or(0) as usize;
        cp = cp.saturating_add(extra_cnt.saturating_mul(4));
        if name_len > 256 {
            break;
        }
        let Some(slice) = bytes.get(cp..cp.saturating_add(name_len)) else {
            break;
        };
        cp += name_len;
        let cls = String::from_utf8_lossy(slice)
            .trim_end_matches('\0')
            .to_owned();
        if !cls.is_empty() {
            classes.push(cls);
        }
    }

    Ok(NibArchiveReport {
        status: "complete",
        protocol_version,
        format_version,
        object_count,
        key_count,
        value_count,
        class_count,
        classes,
        keys,
    })
}

fn collect_app_car_and_nib(
    root: &Path,
    depth: usize,
    cars: &mut Vec<(String, Vec<u8>)>,
    nibs: &mut Vec<(String, Vec<u8>)>,
) {
    if depth > 6 {
        return;
    }
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            collect_app_car_and_nib(&p, depth + 1, cars, nibs);
        } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            let low = ext.to_ascii_lowercase();
            let nm = p.display().to_string();
            if low == "car" && cars.len() < 16 {
                if let Ok(buf) = fs::read(&p)
                    && buf.len() <= 128 * 1024 * 1024
                {
                    cars.push((nm, buf));
                }
            } else if low == "nib" && nibs.len() < 128 {
                if let Ok(buf) = fs::read(&p)
                    && buf.len() <= 16 * 1024 * 1024
                {
                    nibs.push((nm, buf));
                }
            }
        }
    }
}

/// 1-Touch unpacker for `.car`, `.nib`, `.ipa`, or `.app` directories.
pub fn unpack_ipa_project(target: &Path, out_dir: Option<&Path>) -> Result<IpaProjectUnpackReport> {
    let ext = target
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if ext == "car" {
        let bytes = fs::read(target).with_context(|| format!("read {}", target.display()))?;
        let rep = inspect_or_unpack_assets_car(&bytes, out_dir)?;
        let written: Vec<String> = rep
            .renditions
            .iter()
            .filter_map(|r| r.exported_file.clone())
            .collect();
        return Ok(IpaProjectUnpackReport {
            status: "complete",
            input_kind: "assets_car",
            fairplay_encrypted: false,
            cars_parsed: 1,
            total_car_renditions: rep.renditions_found,
            car_assets_exported: rep.exported_count,
            nibs_parsed: 0,
            apple_bundle_summary: None,
            car_reports: vec![rep],
            nib_reports: Vec::new(),
            written_files: written,
        });
    }

    if ext == "nib" {
        let bytes = fs::read(target).with_context(|| format!("read {}", target.display()))?;
        let rep = inspect_nib_archive_bytes(&bytes)?;
        let mut written = Vec::new();
        if let Some(dir) = out_dir {
            fs::create_dir_all(dir)?;
            let out_p = dir.join("nib_structure.json");
            fs::write(&out_p, serde_json::to_string_pretty(&rep)?)?;
            written.push(out_p.display().to_string());
        }
        return Ok(IpaProjectUnpackReport {
            status: "complete",
            input_kind: "nib_archive",
            fairplay_encrypted: false,
            cars_parsed: 0,
            total_car_renditions: 0,
            car_assets_exported: 0,
            nibs_parsed: 1,
            apple_bundle_summary: None,
            car_reports: Vec::new(),
            nib_reports: vec![rep],
            written_files: written,
        });
    }

    if !target.is_dir() && ext != "ipa" {
        bail!("expected .ipa, .app directory, Assets.car, or .nib file");
    }

    let mut written_files = Vec::new();
    let mut apple_bundle_summary = None;
    let mut fairplay_encrypted = false;
    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)?;
        if let Ok(bundle_rep) =
            apple_bundle::reconstruct_apple_app(target, dir, None, OssPolicy::Auto, &[], 128)
        {
            fairplay_encrypted = bundle_rep.fairplay_encrypted;
            apple_bundle_summary = serde_json::to_value(&bundle_rep).ok();
        }
    }

    let mut car_blobs = Vec::new();
    let mut nib_blobs = Vec::new();
    if target.is_dir() {
        collect_app_car_and_nib(target, 0, &mut car_blobs, &mut nib_blobs);
    } else {
        let f = File::open(target).with_context(|| format!("open {}", target.display()))?;
        let mut archive = ZipArchive::new(f)?;
        for i in 0..archive.len().min(65_536) {
            let nm = archive
                .by_index_raw(i)
                .ok()
                .and_then(|e| e.name().ok().map(|s| s.into_owned()))
                .unwrap_or_default();
            let low = nm.to_ascii_lowercase();
            if low.ends_with(".car") && car_blobs.len() < 16 {
                if let Ok(mut e) = archive.by_index(i)
                    && e.size() <= 128 * 1024 * 1024
                {
                    let mut buf = Vec::new();
                    if e.read_to_end(&mut buf).is_ok() {
                        car_blobs.push((nm, buf));
                    }
                }
            } else if low.ends_with(".nib") && nib_blobs.len() < 128 {
                if let Ok(mut e) = archive.by_index(i)
                    && e.size() <= 16 * 1024 * 1024
                {
                    let mut buf = Vec::new();
                    if e.read_to_end(&mut buf).is_ok() {
                        nib_blobs.push((nm, buf));
                    }
                }
            }
        }
    }

    let mut car_reports = Vec::new();
    let mut total_car_renditions = 0usize;
    let mut car_assets_exported = 0usize;
    for (idx, (nm, buf)) in car_blobs.iter().enumerate() {
        let sub_dir = out_dir.map(|d| d.join("Assets.xcassets").join(format!("car_{idx}")));
        if let Ok(rep) = inspect_or_unpack_assets_car(buf, sub_dir.as_deref()) {
            total_car_renditions += rep.renditions_found;
            car_assets_exported += rep.exported_count;
            for r in &rep.renditions {
                if let Some(ref ef) = r.exported_file {
                    written_files.push(ef.clone());
                }
            }
            let _ = nm;
            car_reports.push(rep);
        }
    }

    let mut nib_reports = Vec::new();
    let mut unique_classes = BTreeSet::new();
    for (idx, (nm, buf)) in nib_blobs.iter().enumerate() {
        if let Ok(rep) = inspect_nib_archive_bytes(buf) {
            for c in &rep.classes {
                unique_classes.insert(c.clone());
            }
            if let Some(dir) = out_dir {
                let ib_dir = dir.join("InterfaceBuilder");
                fs::create_dir_all(&ib_dir)?;
                let base = Path::new(nm)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("view");
                let out_p = ib_dir.join(format!(
                    "{idx:02}_{}.nib.json",
                    sanitize_asset_filename(base, idx)
                ));
                fs::write(&out_p, serde_json::to_string_pretty(&rep)?)?;
                written_files.push(out_p.display().to_string());
            }
            nib_reports.push(rep);
        }
    }

    if let Some(dir) = out_dir {
        let swift_pkg = dir.join("Package.swift");
        let pkg_name = target
            .file_stem()
            .and_then(|s| s.to_str())
            .map(|s| sanitize_asset_filename(s, 0))
            .unwrap_or_else(|| "RecoveredAppleApp".to_owned());
        let manifest_swift = format!(
            "// swift-tools-version: 5.9\nimport PackageDescription\n\nlet package = Package(\n    name: \"{pkg_name}\",\n    targets: [.target(name: \"{pkg_name}\", path: \"apple\")]\n)\n"
        );
        fs::write(&swift_pkg, manifest_swift)?;
        written_files.push(swift_pkg.display().to_string());

        let m_path = dir.join("ipa-project-manifest.json");
        let report = IpaProjectUnpackReport {
            status: if fairplay_encrypted {
                "fairplay_encrypted"
            } else {
                "complete"
            },
            input_kind: if target.is_dir() { "app_bundle" } else { "ipa" },
            fairplay_encrypted,
            cars_parsed: car_reports.len(),
            total_car_renditions,
            car_assets_exported,
            nibs_parsed: nib_reports.len(),
            apple_bundle_summary,
            car_reports,
            nib_reports,
            written_files: written_files.clone(),
        };
        fs::write(&m_path, serde_json::to_string_pretty(&report)?)?;
        return Ok(report);
    }

    Ok(IpaProjectUnpackReport {
        status: if fairplay_encrypted {
            "fairplay_encrypted"
        } else {
            "complete"
        },
        input_kind: if target.is_dir() { "app_bundle" } else { "ipa" },
        fairplay_encrypted,
        cars_parsed: car_reports.len(),
        total_car_renditions,
        car_assets_exported,
        nibs_parsed: nib_reports.len(),
        apple_bundle_summary,
        car_reports,
        nib_reports,
        written_files,
    })
}

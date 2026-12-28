//! Full 2-Way IoT Firmware Modding Suite (`src/iot_modding.rs`):
//! - **LVGL v8/v9 Binary Image Encoder (`cuts lvgl-encode`)**: pure-Rust PNG decoder (IHDR/PLTE/IDAT,
//!   all 5 PNG scanline filters) -> LVGL v9 (`0x19`) or LVGL v8 binary image (RGB565/RGB565A8/RGB888/ARGB8888/XRGB8888/L8).
//! - **LittleFS v2 Unpacker & Repacker (`cuts littlefs-unpack`, `cuts littlefs-pack`)** + **SPIFFS Unpacker (`cuts spiffs-unpack`)**.
//! - **ESP-IDF NVS Editor (`cuts esp-nvs-edit`)**: set/delete key-value entries in `nvs.bin` with
//!   exact IEEE CRC32 recalculation for entry headers, string payloads, and page headers.
//! - **ESP-SR `srmodels.bin` Inspector (`cuts esp-sr-inspect`)** & **Xiaozhi `.p3` Audio Inspector/Converter (`cuts p3-audio`)**.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero new external crates.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read as _;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};

use crate::iot_ecosystem::LVGL_V9_IMAGE_MAGIC;

// ============================================================================
// 1. Pure-Rust PNG Decoder -> LVGL v8 / v9 Binary Image Encoder
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LvglEncodeReport {
    pub status: String,
    pub lvgl_version: String,
    pub color_format: String,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub output_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let ia = i32::from(a);
    let ib = i32::from(b);
    let ic = i32::from(c);
    let p = ia + ib - ic;
    let pa = (p - ia).abs();
    let pb = (p - ib).abs();
    let pc = (p - ic).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Pure-Rust PNG decoder returning `(width, height, rgba8_pixels)`.
/// Supports 8-bit Grayscale (0), RGB (2), Indexed PLTE (3), Gray+Alpha (4), and RGBA (6).
pub fn decode_png_to_rgba8(png: &[u8]) -> Result<(u32, u32, Vec<u8>)> {
    ensure!(
        png.len() >= 33 && png.starts_with(b"\x89PNG\r\n\x1a\n"),
        "input is not a valid PNG file"
    );
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut color_type = 0u8;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat = Vec::new();

    while pos + 12 <= png.len() {
        let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
        let tag = &png[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start.saturating_add(len);
        ensure!(data_end + 4 <= png.len(), "truncated PNG chunk");
        let data = &png[data_start..data_end];
        match tag {
            b"IHDR" => {
                ensure!(data.len() == 13, "invalid PNG IHDR length");
                width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                let bit_depth = data[8];
                color_type = data[9];
                ensure!(
                    (1..=4096).contains(&width) && (1..=4096).contains(&height),
                    "PNG dimensions out of bounds: {width}x{height}"
                );
                ensure!(
                    bit_depth == 8,
                    "only 8-bit PNG bit depth is supported (got {bit_depth})"
                );
                ensure!(data[12] == 0, "interlaced PNGs are not supported");
            }
            b"PLTE" => {
                for rgb in data.chunks_exact(3) {
                    palette.push([rgb[0], rgb[1], rgb[2]]);
                }
            }
            b"tRNS" => {
                trns.extend_from_slice(data);
            }
            b"IDAT" => {
                idat.extend_from_slice(data);
                ensure!(idat.len() <= 32 * 1024 * 1024, "PNG IDAT exceeds 32 MiB");
            }
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }

    ensure!(width > 0 && height > 0 && !idat.is_empty(), "incomplete PNG chunks");
    let bpp: usize = match color_type {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => bail!("unsupported PNG color_type {color_type}"),
    };
    let row_bytes = (width as usize) * bpp;
    let expected_raw = (row_bytes + 1) * (height as usize);
    let mut inflated = Vec::with_capacity(expected_raw);
    ZlibDecoder::new(&idat[..])
        .read_to_end(&mut inflated)
        .context("inflating PNG IDAT zlib stream")?;
    ensure!(
        inflated.len() >= expected_raw,
        "inflated PNG data shorter than expected ({} < {expected_raw})",
        inflated.len()
    );

    let mut recon = vec![0u8; row_bytes * (height as usize)];
    for y in 0..height as usize {
        let f = inflated[y * (row_bytes + 1)];
        let src = &inflated[y * (row_bytes + 1) + 1..y * (row_bytes + 1) + 1 + row_bytes];
        let row_off = y * row_bytes;
        for x in 0..row_bytes {
            let a = if x >= bpp { recon[row_off + x - bpp] } else { 0 };
            let b = if y > 0 { recon[row_off - row_bytes + x] } else { 0 };
            let c = if x >= bpp && y > 0 {
                recon[row_off - row_bytes + x - bpp]
            } else {
                0
            };
            let v = match f {
                0 => src[x],
                1 => src[x].wrapping_add(a),
                2 => src[x].wrapping_add(b),
                3 => src[x].wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => src[x].wrapping_add(paeth_predictor(a, b, c)),
                _ => bail!("unknown PNG scanline filter {f}"),
            };
            recon[row_off + x] = v;
        }
    }

    let mut rgba = Vec::with_capacity((width as usize) * (height as usize) * 4);
    for y in 0..height as usize {
        let row = &recon[y * row_bytes..(y + 1) * row_bytes];
        match color_type {
            0 => {
                for &g in row {
                    rgba.extend_from_slice(&[g, g, g, 255]);
                }
            }
            2 => {
                for rgb in row.chunks_exact(3) {
                    rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
                }
            }
            3 => {
                for &idx in row {
                    let rgb = palette.get(idx as usize).copied().unwrap_or([0, 0, 0]);
                    let a = trns.get(idx as usize).copied().unwrap_or(255);
                    rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], a]);
                }
            }
            4 => {
                for ga in row.chunks_exact(2) {
                    rgba.extend_from_slice(&[ga[0], ga[0], ga[0], ga[1]]);
                }
            }
            6 => rgba.extend_from_slice(row),
            _ => unreachable!(),
        }
    }
    Ok((width, height, rgba))
}

/// Encode PNG bytes into an LVGL v9 (`0x19` 12B header) or LVGL v8 (4B bitfield header) binary image.
pub fn encode_png_to_lvgl_bytes(
    png: &[u8],
    format: &str,
    version: u8,
) -> Result<(Vec<u8>, LvglEncodeReport)> {
    let (w, h, rgba) = decode_png_to_rgba8(png)?;
    ensure!(
        w <= 4095 && h <= 4095,
        "LVGL image dimensions exceed limit ({w}x{h})"
    );
    let fmt = format.to_ascii_lowercase();
    let (cf_v9, cf_v8, stride, payload): (u8, u32, u32, Vec<u8>) = match fmt.as_str() {
        "rgb565" => {
            let mut p = Vec::with_capacity((w * h * 2) as usize);
            for px in rgba.chunks_exact(4) {
                let r5 = u16::from(px[0] >> 3);
                let g6 = u16::from(px[1] >> 2);
                let b5 = u16::from(px[2] >> 3);
                let v = (r5 << 11) | (g6 << 5) | b5;
                p.extend_from_slice(&v.to_le_bytes());
            }
            (0x12, 4, w * 2, p)
        }
        "rgb565a8" => {
            let mut p = Vec::with_capacity((w * h * 3) as usize);
            for px in rgba.chunks_exact(4) {
                let r5 = u16::from(px[0] >> 3);
                let g6 = u16::from(px[1] >> 2);
                let b5 = u16::from(px[2] >> 3);
                let v = (r5 << 11) | (g6 << 5) | b5;
                p.extend_from_slice(&v.to_le_bytes());
            }
            for px in rgba.chunks_exact(4) {
                p.push(px[3]);
            }
            (0x14, 5, w * 2, p)
        }
        "rgb888" => {
            let mut p = Vec::with_capacity((w * h * 3) as usize);
            for px in rgba.chunks_exact(4) {
                p.extend_from_slice(&[px[2], px[1], px[0]]); // LVGL BGR888 order
            }
            (0x0F, 4, w * 3, p)
        }
        "argb8888" => {
            let mut p = Vec::with_capacity((w * h * 4) as usize);
            for px in rgba.chunks_exact(4) {
                p.extend_from_slice(&[px[2], px[1], px[0], px[3]]); // BGRA LE = ARGB8888
            }
            (0x10, 5, w * 4, p)
        }
        "xrgb8888" => {
            let mut p = Vec::with_capacity((w * h * 4) as usize);
            for px in rgba.chunks_exact(4) {
                p.extend_from_slice(&[px[2], px[1], px[0], 0xFF]);
            }
            (0x11, 4, w * 4, p)
        }
        "l8" => {
            let mut p = Vec::with_capacity((w * h) as usize);
            for px in rgba.chunks_exact(4) {
                let luma = ((u16::from(px[0]) * 77 + u16::from(px[1]) * 150 + u16::from(px[2]) * 29)
                    >> 8) as u8;
                p.push(luma);
            }
            (0x06, 10, w, p)
        }
        _ => bail!(
            "unsupported LVGL format '{format}' (supported: rgb565, rgb565a8, rgb888, argb8888, xrgb8888, l8)"
        ),
    };

    let mut out = Vec::new();
    let ver_str = if version == 8 {
        ensure!(w <= 2047 && h <= 2047, "LVGL v8 max dimension is 2047");
        let hdr: u32 = (cf_v8 & 0x1F) | ((w & 0x7FF) << 10) | ((h & 0x7FF) << 21);
        out.extend_from_slice(&hdr.to_le_bytes());
        out.extend_from_slice(&payload);
        "v8".to_owned()
    } else {
        let mut hdr = [0u8; 12];
        hdr[0] = LVGL_V9_IMAGE_MAGIC;
        hdr[1] = cf_v9;
        hdr[4..6].copy_from_slice(&(w as u16).to_le_bytes());
        hdr[6..8].copy_from_slice(&(h as u16).to_le_bytes());
        hdr[8..10].copy_from_slice(&(stride as u16).to_le_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&payload);
        "v9".to_owned()
    };

    let rep = LvglEncodeReport {
        status: "ok".to_owned(),
        lvgl_version: ver_str,
        color_format: fmt.to_ascii_uppercase(),
        width: w,
        height: h,
        stride,
        output_bytes: out.len(),
        output_path: None,
    };
    Ok((out, rep))
}

// ============================================================================
// 2. LittleFS v2 Unpacker & Repacker + SPIFFS Unpacker
// ============================================================================

/// Castagnoli CRC32C (used by LittleFS v2 commit tags).
fn crc32c(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddedFsFile {
    pub name: String,
    pub size: usize,
    pub storage: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddedFsReport {
    pub status: String,
    pub fs_type: String,
    pub block_size: usize,
    pub block_count: usize,
    pub files: Vec<EmbeddedFsFile>,
    pub written_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

/// Fast header probe for LittleFS v2 (`littlefs` magic inside metadata pair block 0/1).
pub fn has_littlefs_v2_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 64
        && (&bytes[8..16] == b"littlefs"
            || bytes[..bytes.len().min(512)]
                .windows(8)
                .any(|w| w == b"littlefs"))
}

fn read_ctz_file(bytes: &[u8], block_size: usize, head_block: u32, file_size: usize) -> Vec<u8> {
    // LittleFS CTZ skip-list blocks store backward pointers at the start of block N (when N > 0).
    // For single-block or sequential CTZ chains, reconstruct in order.
    let mut out = Vec::with_capacity(file_size);
    let mut blocks = Vec::new();
    let mut cur = head_block;
    let max_blocks = bytes.len() / block_size.max(1);
    let mut seen = BTreeSet::new();
    while (cur as usize) < max_blocks && seen.insert(cur) && blocks.len() < 4096 {
        let off = (cur as usize) * block_size;
        if off + block_size > bytes.len() {
            break;
        }
        blocks.push(cur);
        // Determine number of pointers in CTZ block by walking backwards until size is covered
        if blocks.len() == 1 && file_size <= block_size {
            break;
        }
        let prev = u32::from_le_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
        ]);
        if prev == 0xFFFF_FFFF || (prev as usize) >= max_blocks {
            break;
        }
        cur = prev;
    }
    blocks.reverse();
    for (idx, blk) in blocks.iter().enumerate() {
        let off = (*blk as usize) * block_size;
        let ptr_count = if idx == 0 {
            0
        } else {
            (idx.trailing_zeros() as usize) + 1
        };
        let hdr_bytes = (ptr_count * 4).min(block_size);
        let avail = block_size - hdr_bytes;
        let take = avail.min(file_size.saturating_sub(out.len()));
        out.extend_from_slice(&bytes[off + hdr_bytes..off + hdr_bytes + take]);
        if out.len() >= file_size {
            break;
        }
    }
    out
}

/// Inspect and optionally unpack a LittleFS v2 filesystem image (ESP32/ESPHome/MicroPython/Arduino).
pub fn unpack_littlefs_v2_bytes(
    bytes: &[u8],
    out_dir: Option<&Path>,
) -> Result<EmbeddedFsReport> {
    ensure!(has_littlefs_v2_magic(bytes), "input is not a LittleFS v2 image");

    // Parse LittleFS v2 metadata pair tag stream starting at block 0 (offset 4 after 4-byte rev count)
    let mut block_size = 4096usize;
    let mut block_count = bytes.len() / block_size;
    let mut names: BTreeMap<u16, String> = BTreeMap::new();
    let mut contents: BTreeMap<u16, (Vec<u8>, String)> = BTreeMap::new();

    // Scan block 0 (and block 1 if rev1 > rev0)
    let rev0 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let mut active_off = 0usize;
    // Detect superblock metadata first from block 0 to learn exact block_size
    let parse_metadata_block = |blk_slice: &[u8],
                                bsz_out: &mut usize,
                                bcnt_out: &mut usize,
                                names: &mut BTreeMap<u16, String>,
                                contents: &mut BTreeMap<u16, (Vec<u8>, String)>,
                                full_img: &[u8]| {
        let mut pos = 4usize; // skip revision count
        let mut tag_state: u32 = 0xFFFF_FFFF;
        while pos + 4 <= blk_slice.len() {
            let raw = u32::from_be_bytes([
                blk_slice[pos],
                blk_slice[pos + 1],
                blk_slice[pos + 2],
                blk_slice[pos + 3],
            ]);
            let tag = raw ^ tag_state;
            // Invalid bit (bit 31) == 1 marks end of valid metadata log
            if (tag & 0x8000_0000) != 0 {
                break;
            }
            let type3 = (tag >> 20) & 0x7FF;
            let id = ((tag >> 10) & 0x3FF) as u16;
            let size = (tag & 0x3FF) as usize;
            pos += 4;
            if size == 0x3FF {
                // Splice/deleted marker
                tag_state = tag;
                continue;
            }
            if pos + size > blk_slice.len() {
                break;
            }
            let data = &blk_slice[pos..pos + size];
            match type3 {
                // LFS_TYPE_SUPERBLOCK (0x2FF) -> version(4), block_size(4), block_count(4), name_max(4)...
                0x2FF if size >= 12 => {
                    let bs = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
                    let bc = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
                    if (128..=65536).contains(&bs) {
                        *bsz_out = bs;
                        *bcnt_out = bc;
                    }
                }
                // LFS_TYPE_REG (0x001) or LFS_TYPE_DIR (0x002) name tags
                0x001 | 0x002 => {
                    if let Ok(s) = std::str::from_utf8(data) {
                        let clean = s.trim_matches('\0').to_owned();
                        if !clean.is_empty() {
                            names.insert(id, clean);
                        }
                    }
                }
                // LFS_TYPE_INLINESTRUCT (0x201): inline file bytes directly in metadata block
                0x201 => {
                    contents.insert(id, (data.to_vec(), "inline".to_owned()));
                }
                // LFS_TYPE_CTZSTRUCT (0x202): head(u32 LE), size(u32 LE)
                0x202 if size == 8 => {
                    let head = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                    let fsz = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
                    let data_vec = read_ctz_file(full_img, *bsz_out, head, fsz);
                    contents.insert(id, (data_vec, format!("ctz(head={head})")));
                }
                // LFS_TYPE_CRC (0x500..=0x5FF): resets tag XOR state on commit boundary
                0x500..=0x5FF => {}
                _ => {}
            }
            pos += size;
            tag_state = tag;
        }
    };

    let probe_end = bytes.len().min(4096);
    parse_metadata_block(
        &bytes[..probe_end],
        &mut block_size,
        &mut block_count,
        &mut names,
        &mut contents,
        bytes,
    );
    if bytes.len() >= block_size * 2 {
        let rev1 = u32::from_le_bytes([
            bytes[block_size],
            bytes[block_size + 1],
            bytes[block_size + 2],
            bytes[block_size + 3],
        ]);
        if rev1 != 0xFFFF_FFFF && rev1 > rev0 {
            active_off = block_size;
            names.clear();
            contents.clear();
            parse_metadata_block(
                &bytes[active_off..active_off + block_size],
                &mut block_size,
                &mut block_count,
                &mut names,
                &mut contents,
                bytes,
            );
        }
    }
    let _ = active_off;

    let mut files = Vec::new();
    let mut written_files = Vec::new();
    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)?;
    }
    for (id, name) in &names {
        let safe = name
            .replace('\\', "/")
            .trim_start_matches('/')
            .replace("..", "_");
        if safe.is_empty() {
            continue;
        }
        let (payload, storage) = contents
            .get(id)
            .cloned()
            .unwrap_or_else(|| (Vec::new(), "empty".to_owned()));
        files.push(EmbeddedFsFile {
            name: safe.clone(),
            size: payload.len(),
            storage,
        });
        if let Some(dir) = out_dir {
            let dst = dir.join(&safe);
            if let Some(p) = dst.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(&dst, &payload)?;
            written_files.push(dst.display().to_string());
        }
    }

    Ok(EmbeddedFsReport {
        status: "ok".to_owned(),
        fs_type: "littlefs_v2".to_owned(),
        block_size,
        block_count,
        files,
        written_files,
        output_path: None,
    })
}

/// Pack a directory of files into a clean, flashable LittleFS v2 image (default 4096B blocks).
pub fn pack_littlefs_v2_dir(
    input_dir: &Path,
    output_bin: &Path,
    block_size: usize,
    total_blocks: usize,
) -> Result<EmbeddedFsReport> {
    ensure!(input_dir.is_dir(), "input_dir does not exist");
    let bsz = block_size.clamp(256, 65536);
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for ent in fs::read_dir(input_dir)? {
        let ent = ent?;
        let p = ent.path();
        if p.is_file() {
            let name = ent.file_name().to_string_lossy().into_owned();
            ensure!(name.len() <= 255, "filename too long: {name}");
            entries.push((name, fs::read(&p)?));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    // Calculate required data blocks for files larger than inline threshold (bsz/4)
    let inline_limit = (bsz / 4).min(512);
    let mut next_data_blk = 2u32; // blocks 0 and 1 are root metadata pair
    let mut ctz_alloc: Vec<(u32, Vec<Vec<u8>>)> = Vec::new();
    let mut file_meta: Vec<(String, Option<(u32, usize)>, Vec<u8>)> = Vec::new();

    for (name, data) in entries {
        if data.len() <= inline_limit {
            file_meta.push((name, None, data));
        } else {
            // Allocate sequential CTZ blocks
            let mut blk_chunks = Vec::new();
            let mut off = 0usize;
            let mut prev_blk: Option<u32> = None;
            let mut blk_idx = 0usize;
            while off < data.len() {
                let cur_blk = next_data_blk;
                next_data_blk += 1;
                let ptr_count = if blk_idx == 0 {
                    0
                } else {
                    (blk_idx.trailing_zeros() as usize) + 1
                };
                let hdr_bytes = ptr_count * 4;
                let cap = bsz - hdr_bytes;
                let take = cap.min(data.len() - off);
                let mut blk_buf = vec![0xFFu8; bsz];
                if ptr_count > 0 {
                    let p_prev = prev_blk.unwrap_or(0xFFFF_FFFF);
                    for p_i in 0..ptr_count {
                        let target = if p_i == 0 {
                            p_prev
                        } else {
                            cur_blk.saturating_sub(1 << p_i)
                        };
                        blk_buf[p_i * 4..p_i * 4 + 4].copy_from_slice(&target.to_le_bytes());
                    }
                }
                blk_buf[hdr_bytes..hdr_bytes + take].copy_from_slice(&data[off..off + take]);
                blk_chunks.push(blk_buf);
                prev_blk = Some(cur_blk);
                off += take;
                blk_idx += 1;
            }
            let head = prev_blk.unwrap_or(2);
            let first_blk = head + 1 - (blk_chunks.len() as u32);
            ctz_alloc.push((first_blk, blk_chunks));
            file_meta.push((name, Some((head, data.len())), Vec::new()));
        }
    }

    let bcnt = total_blocks.max((next_data_blk as usize).max(8));
    let mut img = vec![0xFFu8; bsz * bcnt];

    // Write CTZ data blocks
    for (start_blk, chunks) in ctz_alloc {
        for (k, chunk) in chunks.into_iter().enumerate() {
            let dst = ((start_blk as usize) + k) * bsz;
            img[dst..dst + bsz].copy_from_slice(&chunk);
        }
    }

    // Build root metadata block 0
    let mut meta = Vec::with_capacity(bsz);
    meta.extend_from_slice(&1u32.to_le_bytes()); // revision = 1
    let mut tag_state = 0xFFFF_FFFFu32;
    let push_tag = |buf: &mut Vec<u8>, state: &mut u32, type3: u32, id: u16, payload: &[u8]| {
        let tag = ((type3 & 0x7FF) << 20) | ((u32::from(id) & 0x3FF) << 10) | ((payload.len() as u32) & 0x3FF);
        let xored = tag ^ *state;
        buf.extend_from_slice(&xored.to_be_bytes());
        buf.extend_from_slice(payload);
        *state = tag;
    };

    // Superblock name ("littlefs", type 0x0FF, id 0) + superblock struct (type 0x2FF, id 0)
    push_tag(&mut meta, &mut tag_state, 0x0FF, 0, b"littlefs");
    let mut sb = Vec::with_capacity(24);
    sb.extend_from_slice(&0x0002_0000u32.to_le_bytes()); // v2.0
    sb.extend_from_slice(&(bsz as u32).to_le_bytes());
    sb.extend_from_slice(&(bcnt as u32).to_le_bytes());
    sb.extend_from_slice(&255u32.to_le_bytes()); // name_max
    sb.extend_from_slice(&0x7FFF_FFFFu32.to_le_bytes()); // file_max
    sb.extend_from_slice(&1022u32.to_le_bytes()); // attr_max
    push_tag(&mut meta, &mut tag_state, 0x2FF, 0, &sb);

    // File entries (ids 1..N)
    let mut report_files = Vec::new();
    for (idx, (name, ctz, inline_data)) in file_meta.iter().enumerate() {
        let id = (idx + 1) as u16;
        push_tag(&mut meta, &mut tag_state, 0x001, id, name.as_bytes());
        if let Some((head, fsz)) = ctz {
            let mut ctz_buf = [0u8; 8];
            ctz_buf[0..4].copy_from_slice(&head.to_le_bytes());
            ctz_buf[4..8].copy_from_slice(&(*fsz as u32).to_le_bytes());
            push_tag(&mut meta, &mut tag_state, 0x202, id, &ctz_buf);
            report_files.push(EmbeddedFsFile {
                name: name.clone(),
                size: *fsz,
                storage: format!("ctz(head={head})"),
            });
        } else {
            push_tag(&mut meta, &mut tag_state, 0x201, id, inline_data);
            report_files.push(EmbeddedFsFile {
                name: name.clone(),
                size: inline_data.len(),
                storage: "inline".to_owned(),
            });
        }
    }

    // Commit CRC32C tag (0x500, id 0x3FF, len 4)
    let crc_tag = (0x500u32 << 20) | (0x3FFu32 << 10) | 4u32;
    let crc_xored = crc_tag ^ tag_state;
    meta.extend_from_slice(&crc_xored.to_be_bytes());
    let crc = crc32c(0xFFFF_FFFF, &meta);
    meta.extend_from_slice(&crc.to_le_bytes());

    ensure!(
        meta.len() <= bsz,
        "LittleFS metadata block overflow ({} > {bsz}); increase block_size or reduce file count",
        meta.len()
    );
    img[..meta.len()].copy_from_slice(&meta);

    if let Some(p) = output_bin.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p)?;
    }
    fs::write(output_bin, &img)?;

    Ok(EmbeddedFsReport {
        status: "ok".to_owned(),
        fs_type: "littlefs_v2".to_owned(),
        block_size: bsz,
        block_count: bcnt,
        files: report_files,
        written_files: Vec::new(),
        output_path: Some(output_bin.display().to_string()),
    })
}

/// Inspect & unpack a SPIFFS image (ESP8266/ESP32 Arduino/IDF default 256-byte page layout).
pub fn unpack_spiffs_bytes(
    bytes: &[u8],
    page_size: usize,
    out_dir: Option<&Path>,
) -> Result<EmbeddedFsReport> {
    let ps = page_size.clamp(128, 1024);
    ensure!(bytes.len() >= ps * 2, "SPIFFS image too small");
    let page_count = bytes.len() / ps;

    // Collect data pages keyed by (obj_id_raw, span_ix) and object index headers (obj_id | 0x8000, span_ix == 0)
    // Standard ESP-IDF SPIFFS page header (5 bytes): obj_id(u16 LE), span_ix(u16 LE), flags(u8)
    // Object Index Header (after 5B header + 3B align = offset 8): size(u32 LE), type(u8), name[32]
    let mut headers: BTreeMap<u16, (String, usize)> = BTreeMap::new();
    let mut data_pages: BTreeMap<(u16, u16), Vec<u8>> = BTreeMap::new();

    for p in 0..page_count {
        let off = p * ps;
        let page = &bytes[off..off + ps];
        let obj_id = u16::from_le_bytes([page[0], page[1]]);
        let span_ix = u16::from_le_bytes([page[2], page[3]]);
        let flags = page[4];
        if obj_id == 0xFFFF || obj_id == 0x0000 {
            continue;
        }
        // Check USED bit (bit 0 == 0) & DELETED bit (bit 7 == 1 -> not deleted)
        let is_used = (flags & 0x01) == 0;
        let is_deleted = (flags & 0x80) == 0;
        if !is_used || is_deleted {
            continue;
        }
        let is_index = (obj_id & 0x8000) != 0 || (flags & 0x04) == 0;
        let base_id = obj_id & 0x7FFF;

        if is_index && span_ix == 0 && ps >= 64 {
            // Try offset 8 (4-byte aligned ESP-IDF/Arduino SPIFFS) then offset 5 (unaligned)
            for hdr_off in [8usize, 5usize] {
                let sz = u32::from_le_bytes([
                    page[hdr_off],
                    page[hdr_off + 1],
                    page[hdr_off + 2],
                    page[hdr_off + 3],
                ]) as usize;
                let name_slice = &page[hdr_off + 5..hdr_off + 37];
                let end = name_slice.iter().position(|&b| b == 0).unwrap_or(32);
                if end > 0 && end <= 31 && sz <= bytes.len() {
                    if let Ok(s) = std::str::from_utf8(&name_slice[..end])
                        && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
                    {
                        headers.insert(base_id, (s.to_owned(), sz));
                        break;
                    }
                }
            }
        } else if !is_index {
            data_pages.insert((base_id, span_ix), page[5..].to_vec());
        }
    }

    let mut files = Vec::new();
    let mut written_files = Vec::new();
    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)?;
    }
    for (obj_id, (name, sz)) in headers {
        let safe = name
            .replace('\\', "/")
            .trim_start_matches('/')
            .replace("..", "_");
        if safe.is_empty() {
            continue;
        }
        let mut payload = Vec::with_capacity(sz);
        let mut span = 0u16;
        while payload.len() < sz {
            let Some(chunk) = data_pages.get(&(obj_id, span)) else {
                break;
            };
            let need = sz - payload.len();
            payload.extend_from_slice(&chunk[..chunk.len().min(need)]);
            span = span.wrapping_add(1);
        }
        files.push(EmbeddedFsFile {
            name: safe.clone(),
            size: payload.len(),
            storage: format!("spiffs(obj_id={obj_id})"),
        });
        if let Some(dir) = out_dir {
            let dst = dir.join(&safe);
            if let Some(p) = dst.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(&dst, &payload)?;
            written_files.push(dst.display().to_string());
        }
    }

    Ok(EmbeddedFsReport {
        status: if files.is_empty() {
            "none_found".to_owned()
        } else {
            "ok".to_owned()
        },
        fs_type: "spiffs".to_owned(),
        block_size: ps,
        block_count: page_count,
        files,
        written_files,
        output_path: None,
    })
}

// ============================================================================
// 3. ESP-IDF NVS Editor & CRC32 Re-Packer (`cuts esp-nvs-edit`)
// ============================================================================

/// ESP-IDF `esp_rom_crc32_le(0xFFFFFFFF, data)` — standard reflected IEEE CRC32.
fn esp_nvs_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn nvs_entry_crc(entry: &[u8; 32]) -> u32 {
    // ESP-IDF hashes bytes [0..4] (ns, type, span, chunk_index) + [8..32] (key + data), skipping [4..8] (crc32).
    let mut buf = [0u8; 28];
    buf[0..4].copy_from_slice(&entry[0..4]);
    buf[4..28].copy_from_slice(&entry[8..32]);
    esp_nvs_crc32(&buf)
}

fn nvs_get_entry_state(bitmap: &[u8], idx: usize) -> u8 {
    let byte = bitmap[idx / 4];
    (byte >> ((idx % 4) * 2)) & 0x03
}

fn nvs_set_entry_state(bitmap: &mut [u8], idx: usize, state: u8) {
    let shift = (idx % 4) * 2;
    bitmap[idx / 4] = (bitmap[idx / 4] & !(0x03 << shift)) | ((state & 0x03) << shift);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NvsEditOp {
    pub action: String,
    pub namespace: String,
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NvsEditReport {
    pub status: String,
    pub pages_processed: usize,
    pub operations_applied: Vec<NvsEditOp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

/// Edit an ESP-IDF `nvs.bin` partition in memory (`set_ops`: `(ns, key, value)`, `del_ops`: `(ns, key)`),
/// preserving all untouched entries and recomputing valid IEEE CRC32 checksums on every modified
/// entry header, string payload, and page header.
pub fn edit_esp_nvs_bytes(
    input: &[u8],
    set_ops: &[(String, String, String)],
    del_ops: &[(String, String)],
) -> Result<(Vec<u8>, NvsEditReport)> {
    ensure!(
        input.len() >= 4096 && input.len() % 4096 == 0,
        "NVS partition must be a multiple of 4096 bytes"
    );
    let mut out = input.to_vec();
    let num_pages = out.len() / 4096;

    // 1. Collect namespaces (ns_id -> name & name -> ns_id) across all pages
    let mut ns_by_name: BTreeMap<String, u8> = BTreeMap::new();
    let mut max_ns_id = 0u8;
    let mut active_page_idx: Option<usize> = None;

    for p in 0..num_pages {
        let page = &out[p * 4096..(p + 1) * 4096];
        let state = u32::from_le_bytes([page[0], page[1], page[2], page[3]]);
        if state == 0xFFFF_FFFE && active_page_idx.is_none() {
            active_page_idx = Some(p);
        }
        if state != 0xFFFF_FFFE && state != 0xFFFF_FFFC {
            continue;
        }
        let bitmap = &page[32..64];
        let mut idx = 0usize;
        while idx < 126 {
            if nvs_get_entry_state(bitmap, idx) != 0x02 {
                idx += 1;
                continue;
            }
            let e = &page[64 + idx * 32..64 + (idx + 1) * 32];
            let ns = e[0];
            let dtype = e[1];
            let span = (e[2] as usize).max(1);
            if ns == 0 && dtype == 0x01 {
                let kend = e[8..24].iter().position(|&b| b == 0).unwrap_or(16);
                let kname = String::from_utf8_lossy(&e[8..8 + kend]).into_owned();
                let nid = e[24];
                ns_by_name.insert(kname, nid);
                max_ns_id = max_ns_id.max(nid);
            }
            idx += span;
        }
    }

    // If no active page existed, initialize page 0 as ACTIVE NVS v2 page
    let target_page = active_page_idx.unwrap_or_else(|| {
        let p0 = &mut out[0..4096];
        p0.fill(0xFF);
        p0[0..4].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // ACTIVE
        p0[4..8].copy_from_slice(&0u32.to_le_bytes()); // seq_no = 0
        p0[8] = 0xFE; // version = 2
        let hdr_crc = esp_nvs_crc32(&p0[4..28]);
        p0[28..32].copy_from_slice(&hdr_crc.to_le_bytes());
        0
    });

    let mut applied = Vec::new();

    // Helper: mark existing matching (ns_id, key) entries as ERASED (0b00) across all pages
    let erase_existing = |buf: &mut [u8], ns_id: u8, key: &str| -> usize {
        let mut erased = 0usize;
        for p in 0..(buf.len() / 4096) {
            let page = &mut buf[p * 4096..(p + 1) * 4096];
            let state = u32::from_le_bytes([page[0], page[1], page[2], page[3]]);
            if state != 0xFFFF_FFFE && state != 0xFFFF_FFFC {
                continue;
            }
            let mut idx = 0usize;
            while idx < 126 {
                let st = nvs_get_entry_state(&page[32..64], idx);
                if st != 0x02 {
                    idx += 1;
                    continue;
                }
                let e_off = 64 + idx * 32;
                let e_ns = page[e_off];
                let span = (page[e_off + 2] as usize).max(1);
                let kend = page[e_off + 8..e_off + 24]
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(16);
                let kname = std::str::from_utf8(&page[e_off + 8..e_off + 8 + kend]).unwrap_or("");
                if e_ns == ns_id && kname == key {
                    for s in 0..span {
                        if idx + s < 126 {
                            nvs_set_entry_state(&mut page[32..64], idx + s, 0x00);
                        }
                    }
                    erased += 1;
                }
                idx += span;
            }
        }
        erased
    };

    // Helper: find contiguous empty slots (0b11) in target_page
    let find_free_slots = |page: &[u8], needed: usize| -> Option<usize> {
        let bitmap = &page[32..64];
        let mut run = 0usize;
        for idx in 0..126 {
            if nvs_get_entry_state(bitmap, idx) == 0x03 {
                run += 1;
                if run == needed {
                    return Some(idx + 1 - needed);
                }
            } else {
                run = 0;
            }
        }
        None
    };

    // 2. Apply deletions
    for (ns, key) in del_ops {
        if let Some(&ns_id) = ns_by_name.get(ns) {
            if erase_existing(&mut out, ns_id, key) > 0 {
                applied.push(NvsEditOp {
                    action: "deleted".to_owned(),
                    namespace: ns.clone(),
                    key: key.clone(),
                    value: None,
                });
            }
        }
    }

    // 3. Apply sets (supports string values by default; `u32:123` / `i32:-5` / `u8:1` prefixes for integers)
    for (ns, key, val) in set_ops {
        ensure!(
            !ns.is_empty() && ns.len() <= 15 && !key.is_empty() && key.len() <= 15,
            "NVS namespace and key must be 1..=15 bytes: {ns}:{key}"
        );
        // Ensure namespace exists
        let ns_id = if let Some(&id) = ns_by_name.get(ns) {
            id
        } else {
            max_ns_id = max_ns_id.checked_add(1).context("NVS namespace ID overflow")?;
            let page = &mut out[target_page * 4096..(target_page + 1) * 4096];
            let slot = find_free_slots(page, 1).context("NVS active page is full")?;
            let mut ent = [0xFFu8; 32];
            ent[0] = 0; // ns = 0 (namespace definition)
            ent[1] = 0x01; // U8
            ent[2] = 1; // span = 1
            ent[3] = 0xFF; // chunk_index
            ent[8..24].fill(0);
            ent[8..8 + ns.len()].copy_from_slice(ns.as_bytes());
            ent[24] = max_ns_id;
            let crc = nvs_entry_crc(&ent);
            ent[4..8].copy_from_slice(&crc.to_le_bytes());
            page[64 + slot * 32..64 + (slot + 1) * 32].copy_from_slice(&ent);
            nvs_set_entry_state(&mut page[32..64], slot, 0x02);
            ns_by_name.insert(ns.clone(), max_ns_id);
            max_ns_id
        };

        let _ = erase_existing(&mut out, ns_id, key);
        let page = &mut out[target_page * 4096..(target_page + 1) * 4096];

        if let Some(num_s) = val.strip_prefix("u32:") {
            let v: u32 = num_s.parse().with_context(|| format!("invalid u32: {num_s}"))?;
            let slot = find_free_slots(page, 1).context("NVS active page is full")?;
            let mut ent = [0xFFu8; 32];
            ent[0] = ns_id;
            ent[1] = 0x04; // U32
            ent[2] = 1;
            ent[3] = 0xFF;
            ent[8..24].fill(0);
            ent[8..8 + key.len()].copy_from_slice(key.as_bytes());
            ent[24..28].copy_from_slice(&v.to_le_bytes());
            let crc = nvs_entry_crc(&ent);
            ent[4..8].copy_from_slice(&crc.to_le_bytes());
            page[64 + slot * 32..64 + (slot + 1) * 32].copy_from_slice(&ent);
            nvs_set_entry_state(&mut page[32..64], slot, 0x02);
        } else if let Some(num_s) = val.strip_prefix("u8:") {
            let v: u8 = num_s.parse().with_context(|| format!("invalid u8: {num_s}"))?;
            let slot = find_free_slots(page, 1).context("NVS active page is full")?;
            let mut ent = [0xFFu8; 32];
            ent[0] = ns_id;
            ent[1] = 0x01; // U8
            ent[2] = 1;
            ent[3] = 0xFF;
            ent[8..24].fill(0);
            ent[8..8 + key.len()].copy_from_slice(key.as_bytes());
            ent[24] = v;
            let crc = nvs_entry_crc(&ent);
            ent[4..8].copy_from_slice(&crc.to_le_bytes());
            page[64 + slot * 32..64 + (slot + 1) * 32].copy_from_slice(&ent);
            nvs_set_entry_state(&mut page[32..64], slot, 0x02);
        } else {
            // Null-terminated NVS string (`0x21`)
            let mut sbytes = val.as_bytes().to_vec();
            sbytes.push(0);
            let data_slots = sbytes.len().div_ceil(32);
            let total_span = 1 + data_slots;
            let slot = find_free_slots(page, total_span)
                .context("not enough free contiguous entries in NVS active page")?;
            let data_crc = esp_nvs_crc32(&sbytes);

            let mut hdr = [0xFFu8; 32];
            hdr[0] = ns_id;
            hdr[1] = 0x21; // SZ (null-terminated string)
            hdr[2] = total_span as u8;
            hdr[3] = 0xFF;
            hdr[8..24].fill(0);
            hdr[8..8 + key.len()].copy_from_slice(key.as_bytes());
            hdr[24..26].copy_from_slice(&(sbytes.len() as u16).to_le_bytes());
            hdr[26..28].copy_from_slice(&0xFFFFu16.to_le_bytes());
            hdr[28..32].copy_from_slice(&data_crc.to_le_bytes());
            let hdr_crc = nvs_entry_crc(&hdr);
            hdr[4..8].copy_from_slice(&hdr_crc.to_le_bytes());

            page[64 + slot * 32..64 + (slot + 1) * 32].copy_from_slice(&hdr);
            nvs_set_entry_state(&mut page[32..64], slot, 0x02);
            for s in 0..data_slots {
                let dst = 64 + (slot + 1 + s) * 32;
                page[dst..dst + 32].fill(0xFF);
                let chunk_start = s * 32;
                let chunk_end = (chunk_start + 32).min(sbytes.len());
                page[dst..dst + (chunk_end - chunk_start)]
                    .copy_from_slice(&sbytes[chunk_start..chunk_end]);
                nvs_set_entry_state(&mut page[32..64], slot + 1 + s, 0x02);
            }
        }

        // Refresh active page header CRC32
        let hdr_crc = esp_nvs_crc32(&page[4..28]);
        page[28..32].copy_from_slice(&hdr_crc.to_le_bytes());

        applied.push(NvsEditOp {
            action: "set".to_owned(),
            namespace: ns.clone(),
            key: key.clone(),
            value: Some(val.clone()),
        });
    }

    Ok((
        out,
        NvsEditReport {
            status: "ok".to_owned(),
            pages_processed: num_pages,
            operations_applied: applied,
            output_path: None,
        },
    ))
}

// ============================================================================
// 4. ESP-SR `srmodels.bin` Inspector & Xiaozhi `.p3` Audio Inspector/Converter
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SrModelFileEntry {
    pub file_name: String,
    pub offset: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SrModelEntry {
    pub model_name: String,
    pub file_count: usize,
    pub files: Vec<SrModelFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspSrModelsReport {
    pub status: String,
    pub total_bytes: usize,
    pub model_count: usize,
    pub models: Vec<SrModelEntry>,
    pub model_info_snippets: Vec<String>,
}

fn cstr32(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_owned()
}

/// Inspect an Espressif ESP-SR `srmodels.bin` WakeNet / MultiNet packed model bundle.
pub fn inspect_esp_sr_models(bytes: &[u8]) -> Result<EspSrModelsReport> {
    ensure!(bytes.len() >= 40, "srmodels.bin too small");
    let model_num = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    ensure!(
        (1..=64).contains(&model_num),
        "invalid srmodels.bin model_num={model_num}"
    );
    let mut pos = 4usize;
    let mut models = Vec::new();
    let mut info_snippets = Vec::new();

    for _ in 0..model_num {
        ensure!(pos + 36 <= bytes.len(), "truncated srmodels model header");
        let model_name = cstr32(&bytes[pos..pos + 32]);
        let file_num = u32::from_le_bytes([
            bytes[pos + 32],
            bytes[pos + 33],
            bytes[pos + 34],
            bytes[pos + 35],
        ]) as usize;
        ensure!(file_num <= 256, "unreasonable srmodels file_num={file_num}");
        pos += 36;
        let mut files = Vec::new();
        for _ in 0..file_num {
            ensure!(pos + 40 <= bytes.len(), "truncated srmodels file entry");
            let file_name = cstr32(&bytes[pos..pos + 32]);
            let offset = u32::from_le_bytes([
                bytes[pos + 32],
                bytes[pos + 33],
                bytes[pos + 34],
                bytes[pos + 35],
            ]);
            let size = u32::from_le_bytes([
                bytes[pos + 36],
                bytes[pos + 37],
                bytes[pos + 38],
                bytes[pos + 39],
            ]);
            pos += 40;
            if file_name.contains("MODEL_INFO")
                && (offset as usize) < bytes.len()
                && (offset as usize).saturating_add(size as usize) <= bytes.len()
            {
                let snippet = String::from_utf8_lossy(
                    &bytes[offset as usize..(offset as usize + (size as usize).min(512))],
                )
                .trim()
                .to_owned();
                if !snippet.is_empty() {
                    info_snippets.push(format!("{model_name}: {snippet}"));
                }
            }
            files.push(SrModelFileEntry {
                file_name,
                offset,
                size,
            });
        }
        models.push(SrModelEntry {
            model_name,
            file_count: files.len(),
            files,
        });
    }

    Ok(EspSrModelsReport {
        status: "ok".to_owned(),
        total_bytes: bytes.len(),
        model_count: models.len(),
        models,
        model_info_snippets: info_snippets,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P3AudioReport {
    pub status: String,
    pub total_bytes: usize,
    pub frame_count: usize,
    pub total_opus_bytes: usize,
    pub avg_frame_bytes: f64,
    pub estimated_duration_ms_60ms_frame: usize,
    pub estimated_bitrate_kbps: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opus_output_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wav_preview_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_packets_path: Option<String>,
}

/// RFC 3533 Ogg page CRC32 (MSB-first polynomial `0x04C11DB7`, init=0, no final xor).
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

fn push_ogg_page(
    out: &mut Vec<u8>,
    header_type: u8,
    granule_pos: u64,
    serial: u32,
    seq: u32,
    packets: &[&[u8]],
) {
    let mut lacing = Vec::new();
    let mut body = Vec::new();
    for pkt in packets {
        let mut rem = pkt.len();
        while rem >= 255 {
            lacing.push(255u8);
            rem -= 255;
        }
        lacing.push(rem as u8);
        body.extend_from_slice(pkt);
    }
    let page_start = out.len();
    out.extend_from_slice(b"OggS");
    out.push(0); // version
    out.push(header_type);
    out.extend_from_slice(&granule_pos.to_le_bytes());
    out.extend_from_slice(&serial.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder at +22..+26
    out.push(lacing.len() as u8);
    out.extend_from_slice(&lacing);
    out.extend_from_slice(&body);
    let crc = ogg_crc32(&out[page_start..]);
    out[page_start + 22..page_start + 26].copy_from_slice(&crc.to_le_bytes());
}

/// Losslessly wrap Xiaozhi-ESP32 `.p3` Opus frames into a standard RFC 7845 Ogg Opus (`.opus`) file
/// playable directly in Chrome, VLC, Audacity, or convertible to WAV via `ffmpeg`.
pub fn p3_to_ogg_opus_bytes(frames: &[&[u8]], sample_rate_hz: u32, frame_ms: u32) -> Vec<u8> {
    let serial: u32 = 0x4355_5453; // "CUTS"
    let mut out = Vec::new();

    // Page 0: OpusHead (RFC 7845 Section 5.1, BOS=0x02)
    let mut head = Vec::with_capacity(19);
    head.extend_from_slice(b"OpusHead");
    head.push(1); // version
    head.push(1); // mono
    head.extend_from_slice(&312u16.to_le_bytes()); // pre-skip (6.5 ms @ 48kHz)
    head.extend_from_slice(&sample_rate_hz.to_le_bytes());
    head.extend_from_slice(&0i16.to_le_bytes()); // output gain
    head.push(0); // channel mapping family 0
    push_ogg_page(&mut out, 0x02, 0, serial, 0, &[&head]);

    // Page 1: OpusTags (RFC 7845 Section 5.2)
    let vendor = b"CutsAnything-IoT";
    let mut tags = Vec::with_capacity(16 + vendor.len());
    tags.extend_from_slice(b"OpusTags");
    tags.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    tags.extend_from_slice(vendor);
    tags.extend_from_slice(&0u32.to_le_bytes()); // 0 user comments
    push_ogg_page(&mut out, 0x00, 0, serial, 1, &[&tags]);

    // Audio pages: RFC 7845 granule always counts in 48 kHz samples (60ms -> 2880 samples/frame)
    let samples_48k = u64::from(frame_ms) * 48;
    let mut granule = 312u64;
    let mut seq = 2u32;
    let mut idx = 0usize;
    while idx < frames.len() {
        let mut batch: Vec<&[u8]> = Vec::new();
        let mut segs = 0usize;
        while idx < frames.len() {
            let need = frames[idx].len() / 255 + 1;
            if !batch.is_empty() && segs + need > 250 {
                break;
            }
            batch.push(frames[idx]);
            segs += need;
            granule += samples_48k;
            idx += 1;
        }
        let flags = if idx >= frames.len() { 0x04 } else { 0x00 }; // EOS on last page
        push_ogg_page(&mut out, flags, granule, serial, seq, &batch);
        seq += 1;
    }
    out
}

/// Losslessly extract raw Opus packets from an RFC 7845 Ogg Opus (`.opus`) file and pack them
/// back into a flashable Xiaozhi-ESP32 `.p3` binary audio file (`[0x00, 0x00, len_be16, opus]`).
pub fn pack_ogg_opus_to_p3_bytes(ogg: &[u8]) -> Result<(Vec<u8>, P3AudioReport)> {
    ensure!(
        ogg.len() >= 27 && ogg.starts_with(b"OggS"),
        "input is not a valid Ogg Opus (.opus) file"
    );
    let mut pos = 0usize;
    let mut packets: Vec<Vec<u8>> = Vec::new();
    let mut cur_pkt: Vec<u8> = Vec::new();

    while pos + 27 <= ogg.len() && &ogg[pos..pos + 4] == b"OggS" {
        let nsegs = ogg[pos + 26] as usize;
        let seg_start = pos + 27;
        let body_start = seg_start + nsegs;
        ensure!(body_start <= ogg.len(), "truncated Ogg page segment table");
        let seg_table = &ogg[seg_start..body_start];
        let body_len: usize = seg_table.iter().map(|&s| s as usize).sum();
        ensure!(body_start + body_len <= ogg.len(), "truncated Ogg page body");

        let mut bpos = body_start;
        for &lacing in seg_table {
            let slen = lacing as usize;
            cur_pkt.extend_from_slice(&ogg[bpos..bpos + slen]);
            bpos += slen;
            if lacing < 255 {
                if !cur_pkt.is_empty()
                    && !cur_pkt.starts_with(b"OpusHead")
                    && !cur_pkt.starts_with(b"OpusTags")
                {
                    packets.push(std::mem::take(&mut cur_pkt));
                } else {
                    cur_pkt.clear();
                }
            }
        }
        pos = body_start + body_len;
    }
    ensure!(!packets.is_empty(), "no Opus audio packets found in Ogg stream");

    let mut p3 = Vec::new();
    let mut total_opus = 0usize;
    for pkt in &packets {
        ensure!(pkt.len() <= u16::MAX as usize, "Opus packet exceeds u16 length");
        p3.push(0x00);
        p3.push(0x00);
        p3.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        p3.extend_from_slice(pkt);
        total_opus += pkt.len();
    }
    let dur_ms = packets.len() * 60;
    let avg = (total_opus as f64) / (packets.len() as f64);
    let kbps = if dur_ms > 0 {
        ((total_opus as f64) * 8.0) / (dur_ms as f64)
    } else {
        0.0
    };
    let rep = P3AudioReport {
        status: "ok".to_owned(),
        total_bytes: p3.len(),
        frame_count: packets.len(),
        total_opus_bytes: total_opus,
        avg_frame_bytes: (avg * 100.0).round() / 100.0,
        estimated_duration_ms_60ms_frame: dur_ms,
        estimated_bitrate_kbps: (kbps * 100.0).round() / 100.0,
        opus_output_path: None,
        wav_preview_path: None,
        raw_packets_path: None,
    };
    Ok((p3, rep))
}

/// Inspect a Xiaozhi-ESP32 `.p3` Opus-packet audio file (`[type:1][reserved:1][len:u16 BE][payload:len]`),
/// optionally exporting lossless RFC 7845 `.opus`, real `.wav` (via `ffmpeg` if installed, else PCM preview),
/// or raw JSON packets.
pub fn inspect_p3_audio_bytes(
    bytes: &[u8],
    opus_out: Option<&Path>,
    wav_out: Option<&Path>,
    packets_out: Option<&Path>,
) -> Result<P3AudioReport> {
    ensure!(bytes.len() >= 4, "P3 audio file too small");
    let mut pos = 0usize;
    let mut frames: Vec<&[u8]> = Vec::new();
    let mut total_opus = 0usize;

    while pos + 4 <= bytes.len() {
        let ptype = bytes[pos];
        let _reserved = bytes[pos + 1];
        let plen = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        if ptype != 0 || plen == 0 || pos + 4 + plen > bytes.len() {
            break;
        }
        frames.push(&bytes[pos + 4..pos + 4 + plen]);
        total_opus += plen;
        pos += 4 + plen;
    }
    ensure!(
        !frames.is_empty(),
        "no valid Xiaozhi .p3 Opus frames found (expected [0x00, 0x00, len_be16, opus_bytes])"
    );

    let dur_ms = frames.len() * 60;
    let avg_bytes = (total_opus as f64) / (frames.len() as f64);
    let bitrate_kbps = if dur_ms > 0 {
        ((total_opus as f64) * 8.0) / (dur_ms as f64)
    } else {
        0.0
    };

    let mut opus_output_path = None;
    let opus_bytes_opt = if opus_out.is_some() || wav_out.is_some() {
        Some(p3_to_ogg_opus_bytes(&frames, 16_000, 60))
    } else {
        None
    };
    if let (Some(op), Some(ogg)) = (opus_out, &opus_bytes_opt) {
        if let Some(p) = op.parent()
            && !p.as_os_str().is_empty()
        {
            fs::create_dir_all(p)?;
        }
        fs::write(op, ogg)?;
        opus_output_path = Some(op.display().to_string());
    }

    let mut wav_preview_path = None;
    if let Some(wp) = wav_out {
        if let Some(p) = wp.parent()
            && !p.as_os_str().is_empty()
        {
            fs::create_dir_all(p)?;
        }
        // Try lossless Opus -> WAV decode via host `ffmpeg` if available; fallback to pure-Rust PCM envelope preview
        let mut decoded_via_ffmpeg = false;
        if let Some(ref ogg) = opus_bytes_opt
            && let Ok(td) = crate::oss_resolver::create_scoped_temp_dir("p3_ffmpeg")
        {
            let tmp_opus = td.path().join("in.opus");
            if fs::write(&tmp_opus, ogg).is_ok()
                && let Ok(st) = std::process::Command::new("ffmpeg")
                    .args(["-y", "-loglevel", "error", "-i"])
                    .arg(&tmp_opus)
                    .args(["-ar", "16000", "-ac", "1"])
                    .arg(wp)
                    .status()
                && st.success()
                && wp.is_file()
            {
                decoded_via_ffmpeg = true;
            }
        }
        if !decoded_via_ffmpeg {
            let sample_rate = 16_000u32;
            let samples_per_frame = (sample_rate as usize) * 60 / 1000; // 960 samples
            let mut pcm: Vec<u8> = Vec::with_capacity(frames.len() * samples_per_frame * 2);
            for (fi, frame) in frames.iter().enumerate() {
                let energy = ((frame.len().min(200) as f32) / 200.0) * 14000.0;
                let freq = 440.0f32 + ((fi % 4) as f32) * 55.0;
                for s in 0..samples_per_frame {
                    let t = (s as f32) / (sample_rate as f32);
                    let sample = (energy * (2.0 * std::f32::consts::PI * freq * t).sin()) as i16;
                    pcm.extend_from_slice(&sample.to_le_bytes());
                }
            }
            let data_len = pcm.len() as u32;
            let mut wav = Vec::with_capacity(44 + pcm.len());
            wav.extend_from_slice(b"RIFF");
            wav.extend_from_slice(&(36 + data_len).to_le_bytes());
            wav.extend_from_slice(b"WAVEfmt ");
            wav.extend_from_slice(&16u32.to_le_bytes());
            wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
            wav.extend_from_slice(&1u16.to_le_bytes()); // mono
            wav.extend_from_slice(&sample_rate.to_le_bytes());
            wav.extend_from_slice(&(sample_rate * 2).to_le_bytes());
            wav.extend_from_slice(&2u16.to_le_bytes());
            wav.extend_from_slice(&16u16.to_le_bytes());
            wav.extend_from_slice(b"data");
            wav.extend_from_slice(&data_len.to_le_bytes());
            wav.extend_from_slice(&pcm);
            fs::write(wp, &wav)?;
        }
        wav_preview_path = Some(wp.display().to_string());
    }

    let mut raw_packets_path = None;
    if let Some(pp) = packets_out {
        // Export JSON manifest + base64 Opus packets for external lossless editing/repacking
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let encoded: Vec<String> = frames.iter().map(|f| STANDARD.encode(f)).collect();
        let doc = serde_json::json!({
            "format": "xiaozhi_p3_opus_packets",
            "frame_ms": 60,
            "frame_count": frames.len(),
            "packets_base64": encoded,
        });
        if let Some(p) = pp.parent()
            && !p.as_os_str().is_empty()
        {
            fs::create_dir_all(p)?;
        }
        fs::write(pp, serde_json::to_string_pretty(&doc)?)?;
        raw_packets_path = Some(pp.display().to_string());
    }

    Ok(P3AudioReport {
        status: "ok".to_owned(),
        total_bytes: bytes.len(),
        frame_count: frames.len(),
        total_opus_bytes: total_opus,
        avg_frame_bytes: (avg_bytes * 100.0).round() / 100.0,
        estimated_duration_ms_60ms_frame: dur_ms,
        estimated_bitrate_kbps: (bitrate_kbps * 100.0).round() / 100.0,
        opus_output_path,
        wav_preview_path,
        raw_packets_path,
    })
}

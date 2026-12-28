//! IoT Firmware Filesystem & Boot Container Inspector/Unpacker (`cuts iot-fs`).
//!
//! Pure-Rust, zero-unsafe inspector and extractor for embedded Linux & smart-appliance firmware:
//! - **SquashFS v4 (`hsqs`)**: superblock parsing + real file extraction for uncompressed, `gzip`
//!   (`flate2`), and `zstd` (`ruzstd`) images (walking inode/directory tables), plus raw `.sqsh`
//!   slice carving for other codecs.
//! - **JFFS2 (`0x1985`)**: parses `DIRENT` (`0xE001`) + `INODE` (`0xE002`, raw `NONE` & `ZLIB`)
//!   nodes and reconstructs real files into `--out`.
//! - **UBIFS (`0x0610_1831`)**: superblock node header inspection (LEB/PEB sizes).
//! - **CPIO SVR4 newc (`070701`/`070702`)**: full initramfs listing and extraction.
//! - **U-Boot Legacy `uImage` (`0x27051956`)** & **FIT `.itb` / FDT (`0xD00DFEED`)**: parses
//!   headers, lists sub-images (kernel/DTB/ramdisk), and extracts payloads.
//! - **Android / Smart-TV / IoT OTA `payload.bin` (`CrAU`)**: parses `CrAU` header & scans
//!   protobuf `DeltaArchiveManifest` partition entries.
//! - **LittleFS v2 (`littlefs`)**: auto-detects and unpacks embedded LittleFS v2 partitions.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero new external crates.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::Path;

use anyhow::{Result, ensure};
use flate2::read::ZlibDecoder;
use ruzstd::decoding::StreamingDecoder;
use serde::{Deserialize, Serialize};

use crate::quarantine_zip::load_input_bytes_maybe_zip;

pub const MAX_IOT_BYTES: usize = 256 * 1024 * 1024;
const SQUASHFS_MAGIC_LE: &[u8; 4] = b"hsqs";
const SQUASHFS_MAGIC_BE: &[u8; 4] = b"sqsh";
const UBIFS_NODE_MAGIC: u32 = 0x0610_1831;
const JFFS2_MAGIC_LE: u16 = 0x1985;
const CRAMFS_MAGIC_LE: u32 = 0x28CD_3D45;
const UIMAGE_MAGIC_BE: u32 = 0x2705_1956;
const FDT_MAGIC_BE: u32 = 0xD00D_FEED;
const CRAU_OTA_MAGIC: &[u8; 4] = b"CrAU";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IotFsImage {
    pub fs_type: &'static str,
    pub offset: usize,
    pub compression: Option<&'static str>,
    pub block_size: Option<u32>,
    pub inode_count: Option<u32>,
    pub bytes_used: Option<u64>,
    pub recovered_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IotFsReport {
    pub status: &'static str,
    pub sample_name: String,
    pub images: Vec<IotFsImage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extracted_files: Vec<String>,
    pub message: Option<String>,
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u32_be(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_u64_be(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn squashfs_compression_name(id: u16) -> &'static str {
    match id {
        1 => "gzip",
        2 => "lzma",
        3 => "lzo",
        4 => "xz",
        5 => "lz4",
        6 => "zstd",
        _ => "unknown",
    }
}

fn uimage_comp_name(c: u8) -> &'static str {
    match c {
        0 => "none",
        1 => "gzip",
        2 => "bzip2",
        3 => "lzma",
        4 => "lzo",
        5 => "lz4",
        6 => "zstd",
        _ => "unknown",
    }
}

/// Pure-Rust LZ4 raw block decompressor (for SquashFS v4 `comp_id == 5`).
pub fn lz4_decompress_block(raw: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len().saturating_mul(2).min(max_out));
    let mut pos = 0usize;
    while pos < raw.len() {
        let token = raw[pos];
        pos += 1;
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let b = *raw.get(pos)?;
                pos += 1;
                lit_len = lit_len.saturating_add(b as usize);
                if b != 255 {
                    break;
                }
            }
        }
        if pos.checked_add(lit_len)? > raw.len() || out.len().saturating_add(lit_len) > max_out {
            return None;
        }
        out.extend_from_slice(&raw[pos..pos + lit_len]);
        pos += lit_len;
        if pos >= raw.len() {
            break;
        }
        if pos + 2 > raw.len() {
            return None;
        }
        let offset = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        if offset == 0 || offset > out.len() {
            return None;
        }
        let mut match_len = ((token & 0x0F) as usize) + 4;
        if (token & 0x0F) == 15 {
            loop {
                let b = *raw.get(pos)?;
                pos += 1;
                match_len = match_len.saturating_add(b as usize);
                if b != 255 {
                    break;
                }
            }
        }
        if out.len().saturating_add(match_len) > max_out {
            return None;
        }
        for _ in 0..match_len {
            let byte = out[out.len() - offset];
            out.push(byte);
        }
    }
    Some(out)
}

fn decompress_sqsh_chunk(comp_id: u16, raw: &[u8], is_uncompressed: bool) -> Option<Vec<u8>> {
    if is_uncompressed {
        return Some(raw.to_vec());
    }
    match comp_id {
        1 => {
            // gzip / zlib
            let mut out = Vec::new();
            ZlibDecoder::new(raw).read_to_end(&mut out).ok()?;
            Some(out)
        }
        2 => {
            // LZMA-Alone (13-byte header: props[1] + dict[4] + uncomp_size_le64[8] + stream)
            if raw.len() < 14 {
                return None;
            }
            let sz_raw = u64::from_le_bytes([
                raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11], raw[12],
            ]);
            let expected = if sz_raw == u64::MAX || sz_raw == 0 {
                1024 * 1024
            } else {
                (sz_raw as usize).min(8 * 1024 * 1024)
            };
            // `upx_lzma_decompress` expects 5-byte props+dict followed by stream (or raw props)
            let mut packed = Vec::with_capacity(raw.len() - 8);
            packed.extend_from_slice(&raw[0..5]);
            packed.extend_from_slice(&raw[13..]);
            crate::upx::upx_lzma_decompress(&packed, expected).ok()
        }
        4 => {
            // XZ (LZMA2 container) via built-in pure-Rust `pbzx_xz::decode`
            let mut out = Vec::new();
            crate::pbzx_xz::decode(raw, &mut out, 8 * 1024 * 1024).ok()?;
            Some(out)
        }
        5 => {
            // Pure-Rust LZ4 block decompression
            lz4_decompress_block(raw, 8 * 1024 * 1024)
        }
        6 => {
            // zstd
            let mut dec = StreamingDecoder::new(raw).ok()?;
            let mut out = Vec::new();
            dec.read_to_end(&mut out).ok()?;
            Some(out)
        }
        _ => None,
    }
}

/// Read SquashFS v4 metadata stream starting at `table_start + block_off`, returning
/// a contiguous buffer spanning consecutive 8 KiB metadata blocks.
fn read_sqsh_metadata(
    img: &[u8],
    table_start: usize,
    block_off: usize,
    comp_id: u16,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let mut pos = table_start.checked_add(block_off)?;
    let mut out = Vec::new();
    while pos + 2 <= img.len() && out.len() < max_bytes {
        let hdr = read_u16_le(img, pos)?;
        pos += 2;
        let uncompressed = (hdr & 0x8000) != 0;
        let len = (hdr & 0x7FFF) as usize;
        if len == 0 || pos + len > img.len() {
            break;
        }
        let chunk = decompress_sqsh_chunk(comp_id, &img[pos..pos + len], uncompressed)?;
        out.extend_from_slice(&chunk);
        pos += len;
    }
    Some(out)
}

/// Pure-Rust SquashFS v4 file lister & extractor (supports uncompressed, gzip, zstd).
fn walk_squashfs_v4(
    img: &[u8],
    extract_dir: Option<&Path>,
) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut written = Vec::new();
    if img.len() < 96 || &img[0..4] != SQUASHFS_MAGIC_LE {
        return (names, written);
    }
    let block_size = read_u32_le(img, 12).unwrap_or(0) as usize;
    let comp_id = read_u16_le(img, 20).unwrap_or(0);
    let root_inode_ref = read_u64_le(img, 32).unwrap_or(0);
    let inode_table_start = read_u64_le(img, 64).unwrap_or(0) as usize;
    let dir_table_start = read_u64_le(img, 72).unwrap_or(0) as usize;
    if inode_table_start >= img.len() || dir_table_start >= img.len() || block_size == 0 {
        return (names, written);
    }
    if let Some(d) = extract_dir {
        let _ = std::fs::create_dir_all(d);
    }

    // Read a single inode from inode table using a 64-bit inode_ref ((block_off << 16) | byte_off)
    let read_inode = |iref: u64| -> Option<Vec<u8>> {
        let blk_off = ((iref >> 16) & 0xFFFF_FFFF) as usize;
        let byte_off = (iref & 0xFFFF) as usize;
        let buf = read_sqsh_metadata(img, inode_table_start, blk_off, comp_id, byte_off + 256)?;
        if byte_off + 16 > buf.len() {
            return None;
        }
        Some(buf[byte_off..].to_vec())
    };

    // BFS directories starting at root_inode_ref
    let mut queue: Vec<(String, u64)> = vec![(String::new(), root_inode_ref)];
    let mut visited = BTreeSet::new();

    while let Some((prefix, iref)) = queue.pop() {
        if !visited.insert(iref) || names.len() >= 1024 {
            continue;
        }
        let Some(inode) = read_inode(iref) else {
            continue;
        };
        let itype = read_u16_le(&inode, 0).unwrap_or(0);
        // BasicDirectory (1): header 16B + dir_block_start(u32 @16), hard_links(u32 @20),
        // file_size(u16 @24), block_offset(u16 @26)
        // ExtendedDirectory (8): header 16B + hard_links(u32 @16), file_size(u32 @20),
        // dir_block_start(u32 @24), parent_ino(u32 @28), i_count(u16 @32), block_offset(u16 @34)
        let (dir_blk, dir_sz, dir_off) = match itype {
            1 if inode.len() >= 28 => (
                read_u32_le(&inode, 16).unwrap_or(0) as usize,
                read_u16_le(&inode, 24).unwrap_or(0) as usize,
                read_u16_le(&inode, 26).unwrap_or(0) as usize,
            ),
            8 if inode.len() >= 36 => (
                read_u32_le(&inode, 24).unwrap_or(0) as usize,
                read_u32_le(&inode, 20).unwrap_or(0) as usize,
                read_u16_le(&inode, 34).unwrap_or(0) as usize,
            ),
            _ => continue,
        };
        let payload_len = dir_sz.saturating_sub(3);
        if payload_len == 0 {
            continue;
        }
        let Some(dir_buf) =
            read_sqsh_metadata(img, dir_table_start, dir_blk, comp_id, dir_off + payload_len + 64)
        else {
            continue;
        };
        let mut p = dir_off;
        let end = (dir_off + payload_len).min(dir_buf.len());
        while p + 12 <= end {
            let count = (read_u32_le(&dir_buf, p).unwrap_or(0) as usize).saturating_add(1);
            let start_blk = read_u32_le(&dir_buf, p + 4).unwrap_or(0) as u64;
            p += 12;
            for _ in 0..count {
                if p + 8 > end {
                    break;
                }
                let ent_off = read_u16_le(&dir_buf, p).unwrap_or(0) as u64;
                let ent_type = read_u16_le(&dir_buf, p + 4).unwrap_or(0);
                let name_len = (read_u16_le(&dir_buf, p + 6).unwrap_or(0) as usize).saturating_add(1);
                p += 8;
                if p + name_len > end {
                    break;
                }
                let raw_name = String::from_utf8_lossy(&dir_buf[p..p + name_len]).into_owned();
                p += name_len;
                let safe = raw_name
                    .replace('\\', "/")
                    .trim_matches('/')
                    .replace("..", "_");
                if safe.is_empty() {
                    continue;
                }
                let full_path = if prefix.is_empty() {
                    safe
                } else {
                    format!("{prefix}/{safe}")
                };
                let child_ref = (start_blk << 16) | ent_off;
                if ent_type == 1 || ent_type == 8 {
                    queue.push((full_path, child_ref));
                } else if ent_type == 2 || ent_type == 9 {
                    names.push(full_path.clone());
                    if let Some(dir) = extract_dir
                        && let Some(finode) = read_inode(child_ref)
                    {
                        // BasicFile (2): blocks_start(u32 @16), frag_idx(u32 @20), block_off(u32 @24),
                        // file_size(u32 @28), block_sizes[..] @32
                        if read_u16_le(&finode, 0) == Some(2) && finode.len() >= 32 {
                            let mut bpos = read_u32_le(&finode, 16).unwrap_or(0) as usize;
                            let fsize = read_u32_le(&finode, 28).unwrap_or(0) as usize;
                            let n_blocks = fsize.div_ceil(block_size);
                            let mut fdata = Vec::with_capacity(fsize.min(8 * 1024 * 1024));
                            let mut ok = true;
                            for bi in 0..n_blocks {
                                let Some(bspec) = read_u32_le(&finode, 32 + bi * 4) else {
                                    ok = false;
                                    break;
                                };
                                let uncomp = (bspec & (1 << 24)) != 0;
                                let blen = (bspec & 0x00FF_FFFF) as usize;
                                if blen == 0 {
                                    let remain = fsize.saturating_sub(fdata.len()).min(block_size);
                                    fdata.resize(fdata.len() + remain, 0);
                                    continue;
                                }
                                if bpos + blen > img.len() {
                                    ok = false;
                                    break;
                                }
                                if let Some(dec) =
                                    decompress_sqsh_chunk(comp_id, &img[bpos..bpos + blen], uncomp)
                                {
                                    fdata.extend_from_slice(&dec);
                                } else {
                                    ok = false;
                                    break;
                                }
                                bpos += blen;
                            }
                            if ok && fdata.len() >= fsize {
                                fdata.truncate(fsize);
                                let dst = dir.join(&full_path);
                                if let Some(parent) = dst.parent() {
                                    let _ = std::fs::create_dir_all(parent);
                                }
                                if std::fs::write(&dst, &fdata).is_ok() {
                                    written.push(dst.display().to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    (names, written)
}

/// Extract JFFS2 files by joining `DIRENT` (0xE001) names with `INODE` (0xE002) data fragments
/// (supports `JFFS2_COMPR_NONE` = 0 and `JFFS2_COMPR_ZLIB` = 6).
fn extract_jffs2_files(bytes: &[u8], out_dir: &Path) -> Vec<String> {
    let mut dirents: BTreeMap<u32, (u32, String)> = BTreeMap::new(); // ino -> (pino, name)
    let mut inodes: BTreeMap<u32, Vec<(u32, u32, Vec<u8>)>> = BTreeMap::new(); // ino -> [(version, offset, data)]

    let mut j = 0usize;
    while j + 12 <= bytes.len() {
        if read_u16_le(bytes, j) == Some(JFFS2_MAGIC_LE) {
            let nodetype = read_u16_le(bytes, j + 2).unwrap_or(0);
            let totlen = read_u32_le(bytes, j + 4).unwrap_or(0) as usize;
            if totlen >= 12 && j + totlen <= bytes.len() {
                if nodetype == 0xE001 && totlen >= 40 {
                    let pino = read_u32_le(bytes, j + 12).unwrap_or(1);
                    let ino = read_u32_le(bytes, j + 20).unwrap_or(0);
                    let nsize = bytes[j + 36] as usize;
                    if ino != 0 && 40 + nsize <= totlen
                        && let Ok(name) = std::str::from_utf8(&bytes[j + 40..j + 40 + nsize])
                        && !name.is_empty()
                    {
                        dirents.insert(ino, (pino, name.to_owned()));
                    }
                } else if nodetype == 0xE002 && totlen >= 68 {
                    let ino = read_u32_le(bytes, j + 12).unwrap_or(0);
                    let version = read_u32_le(bytes, j + 16).unwrap_or(0);
                    let offset = read_u32_le(bytes, j + 44).unwrap_or(0);
                    let csize = read_u32_le(bytes, j + 48).unwrap_or(0) as usize;
                    let compr = bytes[j + 56];
                    if ino != 0 && 68 + csize <= totlen {
                        let raw = &bytes[j + 68..j + 68 + csize];
                        let dec = match compr {
                            0 => Some(raw.to_vec()),
                            6 => {
                                let mut out = Vec::new();
                                ZlibDecoder::new(raw).read_to_end(&mut out).ok().map(|_| out)
                            }
                            _ => None,
                        };
                        if let Some(data) = dec {
                            inodes.entry(ino).or_default().push((version, offset, data));
                        }
                    }
                }
                j = j.saturating_add(((totlen + 3) & !3).max(4));
                continue;
            }
        }
        j += 4;
    }

    let mut written = Vec::new();
    let _ = std::fs::create_dir_all(out_dir);
    for (ino, mut frags) in inodes {
        let Some((_, name)) = dirents.get(&ino) else {
            continue;
        };
        let safe = name
            .replace('\\', "/")
            .trim_matches('/')
            .replace("..", "_");
        if safe.is_empty() {
            continue;
        }
        frags.sort_by_key(|(ver, _, _)| *ver);
        let max_end = frags
            .iter()
            .map(|(_, off, d)| (*off as usize).saturating_add(d.len()))
            .max()
            .unwrap_or(0);
        if max_end == 0 || max_end > 16 * 1024 * 1024 {
            continue;
        }
        let mut buf = vec![0u8; max_end];
        for (_, off, data) in frags {
            let s = off as usize;
            buf[s..s + data.len()].copy_from_slice(&data);
        }
        let dst = out_dir.join(&safe);
        if std::fs::write(&dst, &buf).is_ok() {
            written.push(dst.display().to_string());
        }
    }
    written
}

/// Scan UBIFS `DENT_NODE` (type=2) + `DATA_NODE` (type=1, NONE=0 / ZLIB=2) and optionally extract files.
fn walk_ubifs_nodes(bytes: &[u8], extract_dir: Option<&Path>) -> (Vec<String>, Vec<String>) {
    let mut dirents: BTreeMap<u64, String> = BTreeMap::new();
    let mut blocks: BTreeMap<u64, BTreeMap<u32, Vec<u8>>> = BTreeMap::new();
    let mut pos = 0usize;
    while pos + 24 <= bytes.len() {
        if read_u32_le(bytes, pos) == Some(UBIFS_NODE_MAGIC) {
            let nlen = read_u32_le(bytes, pos + 16).unwrap_or(0) as usize;
            let ntype = bytes[pos + 20];
            if nlen >= 24 && pos + nlen <= bytes.len() {
                if ntype == 2 && nlen >= 56 {
                    // UBIFS_DENT_NODE: inum(u64 @32), name_len(u16 @50), name(@56..56+name_len)
                    let inum = read_u64_le(bytes, pos + 32).unwrap_or(0);
                    let name_len = read_u16_le(bytes, pos + 50).unwrap_or(0) as usize;
                    if inum != 0
                        && name_len > 0
                        && 56 + name_len <= nlen
                        && let Ok(name) =
                            std::str::from_utf8(&bytes[pos + 56..pos + 56 + name_len])
                    {
                        let clean = name.trim_end_matches('\0').trim();
                        if !clean.is_empty()
                            && clean.chars().all(|c| c.is_ascii_graphic() || c == ' ')
                        {
                            dirents.insert(inum, clean.to_owned());
                        }
                    }
                } else if ntype == 1 && nlen >= 48 {
                    // UBIFS_DATA_NODE: key0=inum(u32 @24), key1=block_num|(1<<29) (u32 @28),
                    // uncomp_size(u32 @32), compr_type(u16 @36), data(@48..nlen)
                    let inum = u64::from(read_u32_le(bytes, pos + 24).unwrap_or(0));
                    let key1 = read_u32_le(bytes, pos + 28).unwrap_or(0);
                    let blk_num = key1 & 0x1FFF_FFFF;
                    let compr_type = read_u16_le(bytes, pos + 36).unwrap_or(0);
                    let payload = &bytes[pos + 48..pos + nlen];
                    let dec = match compr_type {
                        0 => Some(payload.to_vec()),
                        2 => {
                            let mut out = Vec::new();
                            ZlibDecoder::new(payload)
                                .read_to_end(&mut out)
                                .ok()
                                .map(|_| out)
                        }
                        _ => None,
                    };
                    if inum != 0
                        && let Some(data) = dec
                    {
                        blocks.entry(inum).or_default().insert(blk_num, data);
                    }
                }
                pos = pos.saturating_add(((nlen + 7) & !7).max(8));
                continue;
            }
        }
        pos += 8;
    }

    let names: Vec<String> = dirents.values().cloned().collect();
    let mut written = Vec::new();
    if let Some(dir) = extract_dir {
        let _ = std::fs::create_dir_all(dir);
        for (inum, name) in &dirents {
            if let Some(blk_map) = blocks.get(inum) {
                let safe = name
                    .replace('\\', "/")
                    .trim_matches('/')
                    .replace("..", "_");
                if safe.is_empty() {
                    continue;
                }
                let mut content = Vec::new();
                for data in blk_map.values() {
                    content.extend_from_slice(data);
                }
                let dst = dir.join(&safe);
                if std::fs::write(&dst, &content).is_ok() {
                    written.push(dst.display().to_string());
                }
            }
        }
    }
    (names, written)
}

/// Pure-Rust CramFS (`0x28cd3d45`) directory lister & zlib-block file extractor.
fn walk_cramfs(img: &[u8], extract_dir: Option<&Path>) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut written = Vec::new();
    if img.len() < 64 || read_u32_le(img, 0) != Some(CRAMFS_MAGIC_LE) {
        return (names, written);
    }
    if let Some(d) = extract_dir {
        let _ = std::fs::create_dir_all(d);
    }
    // Root inode sits at offset 48 (12 bytes).
    let parse_inode = |off: usize| -> Option<(u16, usize, usize, usize)> {
        if off + 12 > img.len() {
            return None;
        }
        let mode = read_u16_le(img, off)?;
        let sz_gid = read_u32_le(img, off + 4)?;
        let size = (sz_gid & 0x00FF_FFFF) as usize;
        let nl_off = read_u32_le(img, off + 8)?;
        let namelen = ((nl_off & 0x3F) as usize) * 4;
        let data_off = ((nl_off >> 6) as usize) * 4;
        Some((mode, size, namelen, data_off))
    };
    let Some((root_mode, root_size, _, root_off)) = parse_inode(48) else {
        return (names, written);
    };
    if (root_mode & 0xF000) != 0x4000 {
        return (names, written);
    }
    let mut stack: Vec<(String, usize, usize)> = vec![(String::new(), root_off, root_size)];
    let mut visited = BTreeSet::new();
    while let Some((prefix, dir_off, dir_size)) = stack.pop() {
        if !visited.insert(dir_off) || dir_off >= img.len() || names.len() >= 1024 {
            continue;
        }
        let end = dir_off.saturating_add(dir_size).min(img.len());
        let mut p = dir_off;
        while p + 12 <= end {
            let Some((mode, size, namelen, data_off)) = parse_inode(p) else {
                break;
            };
            p += 12;
            if namelen == 0 || p + namelen > end {
                break;
            }
            let raw_name = &img[p..p + namelen];
            let nend = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
            let name = String::from_utf8_lossy(&raw_name[..nend]).into_owned();
            p += namelen;
            let safe = name.replace('\\', "/").trim_matches('/').replace("..", "_");
            if safe.is_empty() {
                continue;
            }
            let full = if prefix.is_empty() {
                safe
            } else {
                format!("{prefix}/{safe}")
            };
            let ftype = mode & 0xF000;
            if ftype == 0x4000 {
                stack.push((full, data_off, size));
            } else if ftype == 0x8000 {
                names.push(full.clone());
                if let Some(dir) = extract_dir {
                    let nblocks = size.div_ceil(4096);
                    let ptrs_end = data_off.saturating_add(nblocks * 4);
                    if nblocks > 0 && ptrs_end <= img.len() {
                        let mut fdata = Vec::with_capacity(size.min(8 * 1024 * 1024));
                        let mut blk_start = ptrs_end;
                        let mut ok = true;
                        for bi in 0..nblocks {
                            let Some(blk_end) = read_u32_le(img, data_off + bi * 4).map(|v| v as usize) else {
                                ok = false;
                                break;
                            };
                            if blk_end < blk_start || blk_end > img.len() {
                                ok = false;
                                break;
                            }
                            let mut out = Vec::new();
                            if ZlibDecoder::new(&img[blk_start..blk_end])
                                .read_to_end(&mut out)
                                .is_ok()
                            {
                                fdata.extend_from_slice(&out);
                            } else {
                                ok = false;
                                break;
                            }
                            blk_start = blk_end;
                        }
                        if ok {
                            fdata.truncate(size);
                            let dst = dir.join(&full);
                            if let Some(parent) = dst.parent() {
                                let _ = std::fs::create_dir_all(parent);
                            }
                            if std::fs::write(&dst, &fdata).is_ok() {
                                written.push(dst.display().to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    (names, written)
}

/// Pure-Rust FAT12 / FAT16 / FAT32 boot-sector parser, directory lister, and cluster-chain extractor.
fn walk_fat_fs(img: &[u8], extract_dir: Option<&Path>) -> Option<(u8, u32, Vec<String>, Vec<String>)> {
    if img.len() < 512 || img[510] != 0x55 || img[511] != 0xAA {
        return None;
    }
    let bps = read_u16_le(img, 11)? as usize;
    let spc = img[13] as usize;
    let reserved_sec = read_u16_le(img, 14)? as usize;
    let num_fats = img[16] as usize;
    let root_entries = read_u16_le(img, 17)? as usize;
    let tot16 = read_u16_le(img, 19)? as usize;
    let fat16_sz = read_u16_le(img, 22)? as usize;
    let tot32 = read_u32_le(img, 32)? as usize;
    let fat32_sz = read_u32_le(img, 36)? as usize;
    if !matches!(bps, 512 | 1024 | 2048 | 4096)
        || spc == 0
        || !spc.is_power_of_two()
        || !(1..=2).contains(&num_fats)
        || reserved_sec == 0
    {
        return None;
    }
    let has_sig = &img[54..57] == b"FAT" || &img[82..85] == b"FAT";
    let fat_sz = if fat16_sz != 0 { fat16_sz } else { fat32_sz };
    let total_sec = if tot16 != 0 { tot16 } else { tot32 };
    if fat_sz == 0 || total_sec == 0 || (!has_sig && root_entries == 0 && fat32_sz == 0) {
        return None;
    }
    let root_dir_sectors = (root_entries * 32).div_ceil(bps);
    let first_data_sec = reserved_sec + num_fats * fat_sz + root_dir_sectors;
    if first_data_sec >= total_sec {
        return None;
    }
    let count_of_clusters = (total_sec - first_data_sec) / spc;
    let fat_bits: u8 = if count_of_clusters < 4085 {
        12
    } else if count_of_clusters < 65525 {
        16
    } else {
        32
    };
    let fat_offset = reserved_sec * bps;
    let data_offset = first_data_sec * bps;
    let cluster_bytes = spc * bps;

    let next_cluster = |c: u32| -> Option<u32> {
        let cu = c as usize;
        match fat_bits {
            12 => {
                let off = fat_offset + cu + (cu / 2);
                let val = read_u16_le(img, off)?;
                let entry = if cu & 1 == 1 { val >> 4 } else { val & 0x0FFF };
                (entry >= 2 && entry < 0x0FF8).then_some(u32::from(entry))
            }
            16 => {
                let val = read_u16_le(img, fat_offset + cu * 2)?;
                (val >= 2 && val < 0xFFF8).then_some(u32::from(val))
            }
            _ => {
                let val = read_u32_le(img, fat_offset + cu * 4)? & 0x0FFF_FFFF;
                (val >= 2 && val < 0x0FFF_FFF8).then_some(val)
            }
        }
    };

    let read_cluster_chain = |start_c: u32, max_len: usize| -> Vec<u8> {
        let mut out = Vec::new();
        let mut cur = start_c;
        let mut seen = BTreeSet::new();
        while cur >= 2 && seen.insert(cur) && out.len() < max_len {
            let off = data_offset + ((cur as usize).saturating_sub(2)) * cluster_bytes;
            if off + cluster_bytes > img.len() {
                break;
            }
            out.extend_from_slice(&img[off..off + cluster_bytes]);
            match next_cluster(cur) {
                Some(n) => cur = n,
                None => break,
            }
        }
        out
    };

    if let Some(d) = extract_dir {
        let _ = std::fs::create_dir_all(d);
    }

    let mut names = Vec::new();
    let mut written = Vec::new();
    let mut dir_queue: Vec<(String, Vec<u8>)> = Vec::new();
    if fat_bits == 32 {
        let root_c = read_u32_le(img, 44).unwrap_or(2);
        dir_queue.push((String::new(), read_cluster_chain(root_c, 256 * 1024)));
    } else {
        let root_off = (reserved_sec + num_fats * fat_sz) * bps;
        let root_len = root_entries * 32;
        if root_off + root_len <= img.len() {
            dir_queue.push((String::new(), img[root_off..root_off + root_len].to_vec()));
        }
    }

    while let Some((prefix, entries)) = dir_queue.pop() {
        let mut p = 0usize;
        while p + 32 <= entries.len() && names.len() < 1024 {
            let first = entries[p];
            if first == 0x00 {
                break;
            }
            let attr = entries[p + 11];
            if first == 0xE5 || attr == 0x0F || (attr & 0x08) != 0 {
                p += 32;
                continue;
            }
            let base = String::from_utf8_lossy(&entries[p..p + 8]).trim().to_owned();
            let ext = String::from_utf8_lossy(&entries[p + 8..p + 11]).trim().to_owned();
            let name = if ext.is_empty() {
                base
            } else {
                format!("{base}.{ext}")
            };
            let hi = read_u16_le(&entries, p + 20).unwrap_or(0) as u32;
            let lo = read_u16_le(&entries, p + 26).unwrap_or(0) as u32;
            let start_c = if fat_bits == 32 { (hi << 16) | lo } else { lo };
            let fsize = read_u32_le(&entries, p + 28).unwrap_or(0) as usize;
            p += 32;
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            let safe = name.replace(['/', '\\'], "_");
            let full = if prefix.is_empty() {
                safe
            } else {
                format!("{prefix}/{safe}")
            };
            if (attr & 0x10) != 0 {
                if start_c >= 2 {
                    dir_queue.push((full, read_cluster_chain(start_c, 256 * 1024)));
                }
            } else {
                names.push(full.clone());
                if let Some(dir) = extract_dir {
                    let mut data = read_cluster_chain(start_c, fsize.saturating_add(cluster_bytes));
                    data.truncate(fsize);
                    let dst = dir.join(&full);
                    if let Some(parent) = dst.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    if std::fs::write(&dst, &data).is_ok() {
                        written.push(dst.display().to_string());
                    }
                }
            }
        }
    }

    Some((fat_bits, cluster_bytes as u32, names, written))
}

/// Scan lightweight Protobuf strings (partition names) inside an Android/IoT OTA `CrAU` manifest.
fn parse_crau_ota_partitions(bytes: &[u8], off: usize) -> Vec<String> {
    let mut parts = Vec::new();
    if off + 24 > bytes.len() || &bytes[off..off + 4] != CRAU_OTA_MAGIC {
        return parts;
    }
    let manifest_len = read_u64_be(bytes, off + 12).unwrap_or(0) as usize;
    let manifest_start = off + 24;
    let manifest_end = manifest_start.saturating_add(manifest_len).min(bytes.len());
    if manifest_end <= manifest_start {
        return parts;
    }
    let m = &bytes[manifest_start..manifest_end];
    // Scan DeltaArchiveManifest top-level field 13 (`partitions`, wire type 2 -> tag 0x6A)
    let mut p = 0usize;
    while p < m.len() && parts.len() < 64 {
        let tag = m[p];
        p += 1;
        let wire = tag & 0x07;
        let field = tag >> 3;
        // Read varint
        let read_varint = |buf: &[u8], pos: &mut usize| -> Option<u64> {
            let mut v = 0u64;
            let mut shift = 0u32;
            for _ in 0..10 {
                let b = *buf.get(*pos)?;
                *pos += 1;
                v |= u64::from(b & 0x7F) << shift;
                if (b & 0x80) == 0 {
                    return Some(v);
                }
                shift += 7;
            }
            None
        };
        match wire {
            0 => {
                if read_varint(m, &mut p).is_none() {
                    break;
                }
            }
            1 => p = p.saturating_add(8),
            2 => {
                let Some(len) = read_varint(m, &mut p).map(|v| v as usize) else {
                    break;
                };
                if p + len > m.len() {
                    break;
                }
                let sub = &m[p..p + len];
                // PartitionUpdate field 1 is `partition_name` (tag 0x0A)
                if field == 13 && sub.len() >= 3 && sub[0] == 0x0A {
                    let mut sp = 1usize;
                    if let Some(nlen) = read_varint(sub, &mut sp).map(|v| v as usize)
                        && sp + nlen <= sub.len()
                        && let Ok(name) = std::str::from_utf8(&sub[sp..sp + nlen])
                        && !name.is_empty()
                    {
                        parts.push(name.to_owned());
                    }
                }
                p += len;
            }
            5 => p = p.saturating_add(4),
            _ => break,
        }
    }
    parts
}

/// Parse U-Boot FIT `.itb` / FDT (`0xD00DFEED`) node names and optionally extract `data` properties.
fn parse_fdt_fit(bytes: &[u8], off: usize, extract_dir: Option<&Path>) -> (Vec<String>, Vec<String>) {
    let mut nodes = Vec::new();
    let mut written = Vec::new();
    if off + 40 > bytes.len() || read_u32_be(bytes, off) != Some(FDT_MAGIC_BE) {
        return (nodes, written);
    }
    let totalsize = read_u32_be(bytes, off + 4).unwrap_or(0) as usize;
    let off_struct = read_u32_be(bytes, off + 8).unwrap_or(0) as usize;
    let off_strings = read_u32_be(bytes, off + 12).unwrap_or(0) as usize;
    let sz_struct = read_u32_be(bytes, off + 36).unwrap_or(0) as usize;
    let end = off.saturating_add(totalsize).min(bytes.len());
    let s_start = off.saturating_add(off_struct);
    let s_end = s_start.saturating_add(sz_struct).min(end);
    let str_start = off.saturating_add(off_strings);
    if s_start >= s_end || str_start >= end {
        return (nodes, written);
    }
    if let Some(d) = extract_dir {
        let _ = std::fs::create_dir_all(d);
    }

    let mut cur_node = String::from("root");
    let mut p = s_start;
    while p + 4 <= s_end && nodes.len() < 128 {
        let tok = read_u32_be(bytes, p).unwrap_or(9);
        p += 4;
        match tok {
            1 => {
                // FDT_BEGIN_NODE
                let nend = bytes[p..s_end].iter().position(|&b| b == 0).unwrap_or(0);
                let name = String::from_utf8_lossy(&bytes[p..p + nend]).into_owned();
                if !name.is_empty() {
                    cur_node = name.clone();
                    nodes.push(name);
                }
                p = (p + nend + 1 + 3) & !3;
            }
            2 => {} // FDT_END_NODE
            3 => {
                // FDT_PROP: len(u32 BE), nameoff(u32 BE), data[len]
                if p + 8 > s_end {
                    break;
                }
                let plen = read_u32_be(bytes, p).unwrap_or(0) as usize;
                let nameoff = read_u32_be(bytes, p + 4).unwrap_or(0) as usize;
                p += 8;
                if p + plen > s_end {
                    break;
                }
                let prop_off = str_start.saturating_add(nameoff);
                let prop_name = if prop_off < end {
                    let pe = bytes[prop_off..end].iter().position(|&b| b == 0).unwrap_or(0);
                    String::from_utf8_lossy(&bytes[prop_off..prop_off + pe]).into_owned()
                } else {
                    String::new()
                };
                if prop_name == "data" && plen > 0 {
                    if let Some(d) = extract_dir {
                        let safe = cur_node.replace(['/', '\\', '@', ':'], "_");
                        let dst = d.join(format!("{safe}.bin"));
                        if std::fs::write(&dst, &bytes[p..p + plen]).is_ok() {
                            written.push(dst.display().to_string());
                        }
                    }
                }
                p = (p + plen + 3) & !3;
            }
            4 => {} // FDT_NOP
            9 => break, // FDT_END
            _ => break,
        }
    }
    (nodes, written)
}

pub fn inspect_iot_bytes(sample_name: &str, bytes: &[u8]) -> Result<IotFsReport> {
    ensure!(
        bytes.len() <= MAX_IOT_BYTES,
        "firmware image exceeds iot-fs limit"
    );
    let mut images = Vec::new();

    // 1. Scan SquashFS v4 superblocks (`hsqs` / `sqsh`, 96-byte superblock).
    let mut pos = 0usize;
    while pos + 96 <= bytes.len() && images.len() < 16 {
        let Some(rel) = bytes[pos..]
            .windows(4)
            .position(|w| w == SQUASHFS_MAGIC_LE || w == SQUASHFS_MAGIC_BE)
        else {
            break;
        };
        let off = pos + rel;
        let is_le = &bytes[off..off + 4] == SQUASHFS_MAGIC_LE;
        if is_le && off + 96 <= bytes.len() {
            let inode_count = read_u32_le(bytes, off + 4).unwrap_or(0);
            let block_size = read_u32_le(bytes, off + 12).unwrap_or(0);
            let comp_id = read_u16_le(bytes, off + 20).unwrap_or(0);
            let ver_major = read_u16_le(bytes, off + 28).unwrap_or(0);
            let bytes_used = read_u64_le(bytes, off + 40).unwrap_or(0);
            if ver_major == 4
                && block_size.is_power_of_two()
                && (4096..=1_048_576).contains(&block_size)
            {
                let (recovered_names, _) = walk_squashfs_v4(&bytes[off..], None);
                images.push(IotFsImage {
                    fs_type: "squashfs_v4",
                    offset: off,
                    compression: Some(squashfs_compression_name(comp_id)),
                    block_size: Some(block_size),
                    inode_count: Some(inode_count),
                    bytes_used: Some(bytes_used),
                    recovered_names,
                });
                pos = off.saturating_add(96);
                continue;
            }
        }
        pos = off + 4;
    }

    // 2. Scan JFFS2 dirent nodes (nodetype `0xE001`, magic `0x1985`).
    let mut jffs_names = BTreeSet::new();
    let mut jffs_off: Option<usize> = None;
    let mut j = 0usize;
    while j + 40 <= bytes.len() && jffs_names.len() < 256 {
        if read_u16_le(bytes, j) == Some(JFFS2_MAGIC_LE) {
            let nodetype = read_u16_le(bytes, j + 2).unwrap_or(0);
            let totlen = read_u32_le(bytes, j + 4).unwrap_or(0) as usize;
            if nodetype == 0xE001 && totlen >= 40 && j + totlen <= bytes.len() {
                let nsize = bytes[j + 36] as usize;
                if 40 + nsize <= totlen
                    && let Ok(name) = std::str::from_utf8(&bytes[j + 40..j + 40 + nsize])
                    && !name.is_empty()
                    && name.chars().all(|c| c.is_ascii_graphic() || c == ' ')
                {
                    if jffs_off.is_none() {
                        jffs_off = Some(j);
                    }
                    jffs_names.insert(name.to_owned());
                }
                j = j.saturating_add(((totlen + 3) & !3).max(4));
                continue;
            }
        }
        j += 4;
    }
    if let Some(off) = jffs_off {
        images.push(IotFsImage {
            fs_type: "jffs2",
            offset: off,
            compression: Some("jffs2_zlib_rtime"),
            block_size: None,
            inode_count: Some(jffs_names.len() as u32),
            bytes_used: None,
            recovered_names: jffs_names.into_iter().collect(),
        });
    }

    // 3. Scan UBIFS superblock nodes (node_type 6 at +20, magic 0x0610_1831) + recover DENT/DATA names.
    let mut u = 0usize;
    while u + 48 <= bytes.len() && images.len() < 24 {
        if read_u32_le(bytes, u) == Some(UBIFS_NODE_MAGIC) && bytes.get(u + 20) == Some(&6) {
            let leb_size = read_u32_le(bytes, u + 36).unwrap_or(0);
            let (ubifs_names, _) = walk_ubifs_nodes(&bytes[u..], None);
            images.push(IotFsImage {
                fs_type: "ubifs",
                offset: u,
                compression: Some("lzo_or_zlib"),
                block_size: (leb_size > 0).then_some(leb_size),
                inode_count: (!ubifs_names.is_empty()).then_some(ubifs_names.len() as u32),
                bytes_used: None,
                recovered_names: ubifs_names,
            });
            u += 48;
        } else {
            u += 4;
        }
    }

    // 3b. Scan CramFS (`0x28cd3d45`) embedded compressed ROM filesystems.
    if let Some(cram_off) = bytes
        .windows(4)
        .position(|w| w == CRAMFS_MAGIC_LE.to_le_bytes())
        && cram_off + 64 <= bytes.len()
    {
        let cram_sz = read_u32_le(bytes, cram_off + 4).unwrap_or(0) as u64;
        let (cram_names, _) = walk_cramfs(&bytes[cram_off..], None);
        if cram_sz >= 64 || !cram_names.is_empty() {
            images.push(IotFsImage {
                fs_type: "cramfs",
                offset: cram_off,
                compression: Some("zlib"),
                block_size: Some(4096),
                inode_count: Some(cram_names.len() as u32),
                bytes_used: (cram_sz > 0).then_some(cram_sz),
                recovered_names: cram_names,
            });
        }
    }

    // 3c. Scan FAT12/FAT16/FAT32 (ESP-IDF Wear-Levelling / SD / flash data partitions).
    if let Some((fat_bits, clus_sz, fat_names, _)) = walk_fat_fs(bytes, None) {
        let fs_label = match fat_bits {
            12 => "fat12",
            16 => "fat16",
            _ => "fat32",
        };
        images.push(IotFsImage {
            fs_type: fs_label,
            offset: 0,
            compression: Some("none"),
            block_size: Some(clus_sz),
            inode_count: Some(fat_names.len() as u32),
            bytes_used: Some(bytes.len() as u64),
            recovered_names: fat_names,
        });
    }

    // 4. Scan CPIO SVR4 newc (`070701` / `070702`) archives (Linux initramfs).
    if let Some(cpio_off) = bytes
        .windows(6)
        .position(|w| w == b"070701" || w == b"070702")
    {
        let names = list_cpio_entries(bytes, cpio_off, None).unwrap_or_default();
        if !names.is_empty() {
            images.push(IotFsImage {
                fs_type: "cpio_newc",
                offset: cpio_off,
                compression: Some("none"),
                block_size: None,
                inode_count: Some(names.len() as u32),
                bytes_used: None,
                recovered_names: names.into_iter().take(256).collect(),
            });
        }
    }

    // 5. Scan U-Boot Legacy `uImage` (`0x27051956`, 64-byte big-endian header).
    if let Some(ui_off) = bytes
        .windows(4)
        .position(|w| w == UIMAGE_MAGIC_BE.to_be_bytes())
        && ui_off + 64 <= bytes.len()
    {
        let data_sz = read_u32_be(bytes, ui_off + 12).unwrap_or(0) as u64;
        let comp = bytes[ui_off + 31];
        let name_raw = &bytes[ui_off + 32..ui_off + 64];
        let nend = name_raw.iter().position(|&b| b == 0).unwrap_or(32);
        let name = String::from_utf8_lossy(&name_raw[..nend]).trim().to_owned();
        if data_sz > 0 && ui_off as u64 + 64 + data_sz <= bytes.len() as u64 {
            images.push(IotFsImage {
                fs_type: "uboot_uimage",
                offset: ui_off,
                compression: Some(uimage_comp_name(comp)),
                block_size: None,
                inode_count: Some(1),
                bytes_used: Some(64 + data_sz),
                recovered_names: if name.is_empty() {
                    vec!["uImage_payload.bin".to_owned()]
                } else {
                    vec![name]
                },
            });
        }
    }

    // 6. Scan U-Boot FIT `.itb` / Flattened Device Tree (`0xD00DFEED`).
    if let Some(fdt_off) = bytes
        .windows(4)
        .position(|w| w == FDT_MAGIC_BE.to_be_bytes())
        && fdt_off + 40 <= bytes.len()
    {
        let tsz = read_u32_be(bytes, fdt_off + 4).unwrap_or(0) as u64;
        if tsz >= 40 && fdt_off as u64 + tsz <= bytes.len() as u64 {
            let (nodes, _) = parse_fdt_fit(bytes, fdt_off, None);
            images.push(IotFsImage {
                fs_type: "uboot_fit_fdt",
                offset: fdt_off,
                compression: Some("none"),
                block_size: None,
                inode_count: Some(nodes.len() as u32),
                bytes_used: Some(tsz),
                recovered_names: nodes,
            });
        }
    }

    // 7. Scan Android / Smart-TV / IoT OTA `payload.bin` (`CrAU`).
    if bytes.starts_with(CRAU_OTA_MAGIC) && bytes.len() >= 24 {
        let parts = parse_crau_ota_partitions(bytes, 0);
        let mlen = read_u64_be(bytes, 12).unwrap_or(0);
        images.push(IotFsImage {
            fs_type: "android_ota_crau",
            offset: 0,
            compression: Some("brillo_ota"),
            block_size: Some(4096),
            inode_count: Some(parts.len() as u32),
            bytes_used: Some(24 + mlen),
            recovered_names: parts,
        });
    }

    // 8. Scan LittleFS v2 (`littlefs`).
    if crate::iot_modding::has_littlefs_v2_magic(bytes)
        && let Ok(lfs) = crate::iot_modding::unpack_littlefs_v2_bytes(bytes, None)
    {
        images.push(IotFsImage {
            fs_type: "littlefs_v2",
            offset: 0,
            compression: Some("none"),
            block_size: Some(lfs.block_size as u32),
            inode_count: Some(lfs.files.len() as u32),
            bytes_used: Some((lfs.block_size * lfs.block_count) as u64),
            recovered_names: lfs.files.into_iter().map(|f| f.name).collect(),
        });
    }

    Ok(IotFsReport {
        status: if images.is_empty() {
            "none_found"
        } else {
            "complete"
        },
        sample_name: sample_name.to_owned(),
        images,
        extracted_files: Vec::new(),
        message: None,
    })
}

fn parse_hex8(b: &[u8]) -> Option<usize> {
    let s = std::str::from_utf8(b).ok()?;
    usize::from_str_radix(s, 16).ok()
}

fn list_cpio_entries(
    bytes: &[u8],
    start: usize,
    extract_dir: Option<&Path>,
) -> Result<Vec<String>> {
    let mut pos = start;
    let mut out = Vec::new();
    if let Some(dir) = extract_dir {
        std::fs::create_dir_all(dir)?;
    }
    while pos + 110 <= bytes.len() && out.len() < 4096 {
        let magic = &bytes[pos..pos + 6];
        if magic != b"070701" && magic != b"070702" {
            break;
        }
        let Some(filesize) = parse_hex8(&bytes[pos + 54..pos + 62]) else {
            break;
        };
        let Some(namesize) = parse_hex8(&bytes[pos + 94..pos + 102]) else {
            break;
        };
        let name_start = pos + 110;
        let name_end = name_start.saturating_add(namesize);
        if name_end > bytes.len() || namesize == 0 {
            break;
        }
        let raw_name = &bytes[name_start..name_end];
        let trimmed = raw_name.strip_suffix(&[0]).unwrap_or(raw_name);
        let name = String::from_utf8_lossy(trimmed).into_owned();
        let data_start = (name_end + 3) & !3;
        let data_end = data_start.saturating_add(filesize);
        if name == "TRAILER!!!" {
            break;
        }
        if data_end > bytes.len() {
            break;
        }
        let safe = name
            .replace('\\', "/")
            .trim_start_matches('/')
            .replace("..", "_");
        if !safe.is_empty() && safe != "." {
            if let Some(dir) = extract_dir
                && filesize > 0
                && filesize <= 32 * 1024 * 1024
            {
                let dest = dir.join(&safe);
                if let Some(p) = dest.parent() {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&dest, &bytes[data_start..data_end])?;
                out.push(dest.display().to_string());
            } else {
                out.push(safe);
            }
        }
        pos = (data_end + 3) & !3;
    }
    Ok(out)
}

pub fn inspect_iot_path(path: &Path, zip_password: Option<&str>) -> Result<IotFsReport> {
    unpack_iot_path(path, zip_password, None)
}

/// Inspect and optionally unpack embedded IoT filesystems (SquashFS v4 gzip/zstd + raw slices,
/// JFFS2 inodes, CPIO initramfs, U-Boot uImage/FIT, Android OTA CrAU, LittleFS v2) into `output_dir`.
pub fn unpack_iot_path(
    path: &Path,
    zip_password: Option<&str>,
    output_dir: Option<&Path>,
) -> Result<IotFsReport> {
    let (name, bytes) = load_input_bytes_maybe_zip(path, zip_password, None)?;
    let mut rep = inspect_iot_bytes(&name, &bytes)?;
    if let Some(dir) = output_dir {
        std::fs::create_dir_all(dir)?;
        for (idx, img) in rep.images.iter().enumerate() {
            match img.fs_type {
                "cpio_newc" => {
                    let sub = dir.join(format!("cpio_{idx}"));
                    if let Ok(files) = list_cpio_entries(&bytes, img.offset, Some(&sub)) {
                        rep.extracted_files.extend(files);
                    }
                }
                "squashfs_v4" => {
                    let sub = dir.join(format!("squashfs_{idx}"));
                    let (_, extracted) = walk_squashfs_v4(&bytes[img.offset..], Some(&sub));
                    if !extracted.is_empty() {
                        rep.extracted_files.extend(extracted);
                    } else {
                        let len = img
                            .bytes_used
                            .map(|n| n as usize)
                            .unwrap_or_else(|| bytes.len().saturating_sub(img.offset))
                            .min(bytes.len().saturating_sub(img.offset));
                        let dest = dir.join(format!("squashfs_{idx}_0x{:x}.sqsh", img.offset));
                        std::fs::write(&dest, &bytes[img.offset..img.offset + len])?;
                        rep.extracted_files.push(dest.display().to_string());
                    }
                }
                "jffs2" => {
                    let sub = dir.join(format!("jffs2_{idx}"));
                    rep.extracted_files
                        .extend(extract_jffs2_files(&bytes[img.offset..], &sub));
                }
                "ubifs" => {
                    let sub = dir.join(format!("ubifs_{idx}"));
                    let (_, files) = walk_ubifs_nodes(&bytes[img.offset..], Some(&sub));
                    rep.extracted_files.extend(files);
                }
                "cramfs" => {
                    let sub = dir.join(format!("cramfs_{idx}"));
                    let (_, files) = walk_cramfs(&bytes[img.offset..], Some(&sub));
                    rep.extracted_files.extend(files);
                }
                "fat12" | "fat16" | "fat32" => {
                    let sub = dir.join(format!("{}_{idx}", img.fs_type));
                    if let Some((_, _, _, files)) = walk_fat_fs(&bytes[img.offset..], Some(&sub)) {
                        rep.extracted_files.extend(files);
                    }
                }
                "uboot_uimage" => {
                    let data_sz = read_u32_be(&bytes, img.offset + 12).unwrap_or(0) as usize;
                    let start = img.offset + 64;
                    if start + data_sz <= bytes.len() {
                        let dest = dir.join(format!("uimage_{idx}_payload.bin"));
                        std::fs::write(&dest, &bytes[start..start + data_sz])?;
                        rep.extracted_files.push(dest.display().to_string());
                    }
                }
                "uboot_fit_fdt" => {
                    let sub = dir.join(format!("fit_{idx}"));
                    let (_, files) = parse_fdt_fit(&bytes, img.offset, Some(&sub));
                    rep.extracted_files.extend(files);
                }
                "littlefs_v2" => {
                    let sub = dir.join(format!("littlefs_{idx}"));
                    if let Ok(lfs) =
                        crate::iot_modding::unpack_littlefs_v2_bytes(&bytes[img.offset..], Some(&sub))
                    {
                        rep.extracted_files.extend(lfs.written_files);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_squashfs_v4_jffs2_dirent_and_ubifs() {
        let mut fw = vec![0u8; 256];
        // SquashFS v4 at 0
        fw[0..4].copy_from_slice(b"hsqs");
        fw[4..8].copy_from_slice(&12u32.to_le_bytes()); // inodes
        fw[12..16].copy_from_slice(&131_072u32.to_le_bytes()); // block_size
        fw[20..22].copy_from_slice(&4u16.to_le_bytes()); // xz
        fw[28..30].copy_from_slice(&4u16.to_le_bytes()); // v4
        fw[40..48].copy_from_slice(&256u64.to_le_bytes());

        // JFFS2 dirent for "init" at 128
        let j = 128usize;
        fw[j..j + 2].copy_from_slice(&JFFS2_MAGIC_LE.to_le_bytes());
        fw[j + 2..j + 4].copy_from_slice(&0xE001u16.to_le_bytes());
        fw[j + 4..j + 8].copy_from_slice(&44u32.to_le_bytes());
        fw[j + 36] = 4;
        fw[j + 40..j + 44].copy_from_slice(b"init");

        // UBIFS superblock at 192
        let u = 192usize;
        fw[u..u + 4].copy_from_slice(&UBIFS_NODE_MAGIC.to_le_bytes());
        fw[u + 20] = 6;
        fw[u + 36..u + 40].copy_from_slice(&126_976u32.to_le_bytes());

        let rep = inspect_iot_bytes("router.bin", &fw).unwrap();
        assert_eq!(rep.status, "complete");
        assert!(
            rep.images
                .iter()
                .any(|i| i.fs_type == "squashfs_v4" && i.compression == Some("xz"))
        );
        assert!(
            rep.images
                .iter()
                .any(|i| i.fs_type == "jffs2" && i.recovered_names.iter().any(|n| n == "init"))
        );
        assert!(
            rep.images
                .iter()
                .any(|i| i.fs_type == "ubifs" && i.block_size == Some(126_976))
        );
    }
}

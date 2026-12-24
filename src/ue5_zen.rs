//! Unreal Engine 5 Zen IOStore (`.utoc` + `.ucas`) inspector/extractor and
//! Zen Package (`.uasset`) summary -> C++ / Blueprint header reconstructor.
//!
//! Encrypted containers require an explicit caller-supplied 256-bit AES key (`aes_key_hex`).
//! Supports uncompressed, Zlib/Gzip, and pure-Rust LZ4 block decompression.
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use aes::Aes256;
use aes::cipher::{BlockDecrypt, KeyInit};
use anyhow::{Context, Result, ensure};
use flate2::read::{GzDecoder, ZlibDecoder};
use serde::{Deserialize, Serialize};

pub const UTOC_MAGIC: [u8; 16] = *b"-==--==--==--==-";
pub const MAX_UTOC_BYTES: usize = 256 * 1024 * 1024;
const MAX_TOC_ENTRIES: usize = 500_000;
const MAX_BLOCK_ENTRIES: usize = 2_000_000;
const MAX_BLOCK_UNCOMPRESSED: usize = 16 * 1024 * 1024;
const MAX_EXTRACT_TOTAL: usize = 512 * 1024 * 1024;

pub fn has_utoc_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 16 && bytes[..16] == UTOC_MAGIC
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ue5IoStoreEntry {
    pub index: usize,
    pub chunk_id_hex: String,
    pub chunk_type: u8,
    pub chunk_type_name: &'static str,
    pub offset: u64,
    pub length: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ue5IoStoreReport {
    pub status: &'static str,
    pub version: u8,
    pub container_id: u64,
    pub encrypted: bool,
    pub compressed: bool,
    pub indexed: bool,
    pub compression_block_size: u32,
    pub compression_methods: Vec<String>,
    pub mount_point: String,
    pub total_entries: usize,
    pub total_compressed_blocks: usize,
    pub offset: usize,
    pub entries: Vec<Ue5IoStoreEntry>,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ue5IoStoreExtractReport {
    pub status: &'static str,
    pub version: u8,
    pub files_extracted: usize,
    pub files_skipped_encrypted: usize,
    pub files_skipped_unsupported_codec: usize,
    pub skipped_oodle_kraken: usize,
    pub skipped_oodle_leviathan: usize,
    pub zen_headers_generated: usize,
    pub kismet_blueprints_lifted: usize,
    pub output_dir: String,
    pub extracted_paths: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZenPackageSummaryReport {
    pub status: &'static str,
    pub header_size: u32,
    pub name_count: usize,
    pub import_count: usize,
    pub export_count: usize,
    pub names: Vec<String>,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    pub hpp_summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kismet_cs: Option<String>,
}

#[derive(Debug, Clone)]
struct TocHeader {
    version: u8,
    compression_block_size: u32,
    container_id: u64,
    container_flags: u8,
    toc_chunk_perfect_hash_seeds_count: u32,
    toc_chunks_without_perfect_hash_count: u32,
}

#[derive(Debug, Clone)]
struct TocChunkId {
    raw: [u8; 12],
    chunk_type: u8,
}

#[derive(Debug, Clone)]
struct TocOffsetLen {
    offset: u64,
    length: u64,
}

#[derive(Debug, Clone)]
struct TocCompressedBlock {
    offset: u64,
    compressed_size: u32,
    uncompressed_size: u32,
    method_idx: u8,
}

struct ParsedUtoc {
    header: TocHeader,
    chunk_ids: Vec<TocChunkId>,
    offsets: Vec<TocOffsetLen>,
    blocks: Vec<TocCompressedBlock>,
    methods: Vec<String>,
    mount_point: String,
    entry_paths: BTreeMap<usize, String>,
    dir_index_locked: bool,
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_u40_be(b: &[u8]) -> u64 {
    (u64::from(b[0]) << 32)
        | (u64::from(b[1]) << 24)
        | (u64::from(b[2]) << 16)
        | (u64::from(b[3]) << 8)
        | u64::from(b[4])
}

fn read_u40_le(b: &[u8]) -> u64 {
    u64::from(b[0])
        | (u64::from(b[1]) << 8)
        | (u64::from(b[2]) << 16)
        | (u64::from(b[3]) << 24)
        | (u64::from(b[4]) << 32)
}

fn read_u24_le(b: &[u8]) -> u32 {
    u32::from(b[0]) | (u32::from(b[1]) << 8) | (u32::from(b[2]) << 16)
}

fn chunk_type_name(t: u8) -> &'static str {
    match t {
        1 => "ExportBundleData",
        2 => "BulkData",
        3 => "OptionalBulkData",
        4 => "MemoryMappedBulkData",
        5 => "ScriptObjects",
        6 => "ContainerHeader",
        7 => "ExternalFile",
        8 => "ShaderCodeLibrary",
        9 => "ShaderCode",
        10 => "PackageStoreEntry",
        11 => "DerivedData",
        12 => "EditorDerivedData",
        13 => "PackageResource",
        _ => "Unknown",
    }
}

fn parse_aes_key(hex_opt: Option<&str>) -> Result<Option<[u8; 32]>> {
    let Some(raw) = hex_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let clean = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    ensure!(
        clean.len() == 64,
        "AES-256 key must be 64 hex chars (32 bytes)"
    );
    let mut key = [0u8; 32];
    for i in 0..32 {
        key[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .context("invalid hex digit in AES key")?;
    }
    Ok(Some(key))
}

fn decrypt_aes_ecb_in_place(data: &mut [u8], key: &[u8; 32]) {
    let cipher = Aes256::new(key.into());
    for chunk in data.chunks_exact_mut(16) {
        let block = aes::cipher::generic_array::GenericArray::from_mut_slice(chunk);
        cipher.decrypt_block(block);
    }
}

fn read_fstring(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let len = read_u32_le(bytes, *pos)? as i32;
    *pos += 4;
    if len == 0 {
        return Some(String::new());
    }
    if len > 0 {
        let n = len as usize;
        if n > 1_048_576 {
            return None;
        }
        let s = bytes.get(*pos..pos.checked_add(n)?)?;
        *pos += n;
        let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
        Some(String::from_utf8_lossy(&s[..end]).into_owned())
    } else {
        let chars = len.checked_neg()? as usize;
        if chars > 524_288 {
            return None;
        }
        let byte_len = chars.checked_mul(2)?;
        let s = bytes.get(*pos..pos.checked_add(byte_len)?)?;
        *pos += byte_len;
        let units: Vec<u16> = s
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        Some(String::from_utf16_lossy(&units))
    }
}

fn parse_directory_index(idx_bytes: &[u8]) -> Option<(String, BTreeMap<usize, String>)> {
    let mut pos = 0usize;
    let mount_point = read_fstring(idx_bytes, &mut pos)?;
    let dir_count = read_u32_le(idx_bytes, pos)? as usize;
    pos += 4;
    if dir_count > 100_000 {
        return None;
    }
    let mut dirs = Vec::with_capacity(dir_count.min(1024));
    for _ in 0..dir_count {
        let name = read_u32_le(idx_bytes, pos)?;
        let first_child = read_u32_le(idx_bytes, pos + 4)?;
        let next_sibling = read_u32_le(idx_bytes, pos + 8)?;
        let first_file = read_u32_le(idx_bytes, pos + 12)?;
        pos += 16;
        dirs.push((name, first_child, next_sibling, first_file));
    }
    let file_count = read_u32_le(idx_bytes, pos)? as usize;
    pos += 4;
    if file_count > MAX_TOC_ENTRIES {
        return None;
    }
    let mut files = Vec::with_capacity(file_count.min(1024));
    for _ in 0..file_count {
        let name = read_u32_le(idx_bytes, pos)?;
        let next_file = read_u32_le(idx_bytes, pos + 4)?;
        let user_data = read_u32_le(idx_bytes, pos + 8)?;
        pos += 12;
        files.push((name, next_file, user_data));
    }
    let str_count = read_u32_le(idx_bytes, pos)? as usize;
    pos += 4;
    if str_count > MAX_TOC_ENTRIES {
        return None;
    }
    let mut strings = Vec::with_capacity(str_count.min(1024));
    for _ in 0..str_count {
        strings.push(read_fstring(idx_bytes, &mut pos)?);
    }

    let mut out = BTreeMap::new();
    let mut stack: Vec<(usize, String, usize)> = Vec::new();
    if !dirs.is_empty() {
        stack.push((0, String::new(), 0));
    }
    let mut steps = 0usize;
    while let Some((d_idx, prefix, depth)) = stack.pop() {
        steps += 1;
        if steps > MAX_TOC_ENTRIES || depth > 64 {
            break;
        }
        let Some(&(name_i, first_child, next_sibling, first_file)) = dirs.get(d_idx) else {
            continue;
        };
        let dname = if name_i != u32::MAX {
            strings
                .get(name_i as usize)
                .map(String::as_str)
                .unwrap_or("")
        } else {
            ""
        };
        let cur_dir = if dname.is_empty() {
            prefix.clone()
        } else if prefix.is_empty() {
            dname.to_owned()
        } else {
            format!("{prefix}/{dname}")
        };

        let mut f_idx = first_file;
        let mut f_steps = 0usize;
        while f_idx != u32::MAX && f_steps < 100_000 {
            f_steps += 1;
            let Some(&(fn_i, next_f, user_data)) = files.get(f_idx as usize) else {
                break;
            };
            if let Some(fname) = strings.get(fn_i as usize) {
                let full = if cur_dir.is_empty() {
                    fname.clone()
                } else {
                    format!("{cur_dir}/{fname}")
                };
                out.insert(user_data as usize, full);
            }
            f_idx = next_f;
        }
        if next_sibling != u32::MAX && (next_sibling as usize) < dirs.len() {
            stack.push((next_sibling as usize, prefix, depth));
        }
        if first_child != u32::MAX && (first_child as usize) < dirs.len() {
            stack.push((first_child as usize, cur_dir, depth + 1));
        }
    }
    Some((mount_point, out))
}

fn parse_utoc(bytes: &[u8], aes_key: Option<&[u8; 32]>) -> Result<ParsedUtoc> {
    ensure!(bytes.len() >= 144, "truncated UE5 .utoc header");
    ensure!(bytes[..16] == UTOC_MAGIC, "invalid UE5 .utoc magic");

    let version = bytes[16];
    ensure!(
        (1..=8).contains(&version),
        "unsupported UE5 .utoc version {version}"
    );
    let toc_header_size = read_u32_le(bytes, 20).unwrap_or(144);
    let toc_entry_count = read_u32_le(bytes, 24).unwrap_or(0);
    let toc_compressed_block_entry_count = read_u32_le(bytes, 28).unwrap_or(0);
    let toc_compressed_block_entry_size = read_u32_le(bytes, 32).unwrap_or(12);
    let compression_method_name_count = read_u32_le(bytes, 36).unwrap_or(0);
    let compression_method_name_length = read_u32_le(bytes, 40).unwrap_or(32);
    let compression_block_size = read_u32_le(bytes, 44).unwrap_or(65536);
    let directory_index_size = read_u32_le(bytes, 48).unwrap_or(0);
    let partition_count = read_u32_le(bytes, 52).unwrap_or(1);
    let container_id = read_u64_le(bytes, 56).unwrap_or(0);
    let container_flags = bytes[80];
    let toc_chunk_perfect_hash_seeds_count = read_u32_le(bytes, 84).unwrap_or(0);
    let toc_chunks_without_perfect_hash_count = read_u32_le(bytes, 96).unwrap_or(0);

    ensure!(
        toc_entry_count as usize <= MAX_TOC_ENTRIES,
        ".utoc entry count {toc_entry_count} exceeds limit"
    );
    ensure!(
        toc_compressed_block_entry_count as usize <= MAX_BLOCK_ENTRIES,
        ".utoc block count exceeds limit"
    );
    ensure!(
        toc_compressed_block_entry_size == 12,
        "unsupported .utoc compressed block entry size {toc_compressed_block_entry_size}"
    );
    ensure!(
        compression_method_name_count <= 32 && compression_method_name_length <= 64,
        "invalid .utoc compression method table"
    );

    let _ = partition_count;
    let header = TocHeader {
        version,
        compression_block_size: compression_block_size.max(1),
        container_id,
        container_flags,
        toc_chunk_perfect_hash_seeds_count,
        toc_chunks_without_perfect_hash_count,
    };

    let mut pos = (toc_header_size as usize).max(144);
    let n_entries = toc_entry_count as usize;

    let mut chunk_ids = Vec::with_capacity(n_entries.min(4096));
    let ids_bytes = n_entries
        .checked_mul(12)
        .context(".utoc chunk_ids size overflow")?;
    ensure!(
        pos.checked_add(ids_bytes).is_some_and(|e| e <= bytes.len()),
        "truncated .utoc FIoChunkId table"
    );
    for i in 0..n_entries {
        let mut raw = [0u8; 12];
        raw.copy_from_slice(&bytes[pos + i * 12..pos + i * 12 + 12]);
        let chunk_type = raw[11];
        chunk_ids.push(TocChunkId { raw, chunk_type });
    }
    pos += ids_bytes;

    let off_bytes = n_entries
        .checked_mul(10)
        .context(".utoc offsets size overflow")?;
    ensure!(
        pos.checked_add(off_bytes).is_some_and(|e| e <= bytes.len()),
        "truncated .utoc FIoOffsetAndLength table"
    );
    let mut offsets = Vec::with_capacity(n_entries.min(4096));
    for i in 0..n_entries {
        let s = &bytes[pos + i * 10..pos + i * 10 + 10];
        offsets.push(TocOffsetLen {
            offset: read_u40_be(&s[0..5]),
            length: read_u40_be(&s[5..10]),
        });
    }
    pos += off_bytes;

    // Optional perfect hash tables (v4+).
    if version >= 4 && header.toc_chunk_perfect_hash_seeds_count > 0 {
        let skip = (header.toc_chunk_perfect_hash_seeds_count as usize)
            .checked_mul(4)
            .context("hash seeds overflow")?;
        if let Some(next) = pos.checked_add(skip)
            && next <= bytes.len()
        {
            pos = next;
        }
    }
    if version >= 4 && header.toc_chunks_without_perfect_hash_count > 0 {
        let skip = (header.toc_chunks_without_perfect_hash_count as usize)
            .checked_mul(4)
            .context("no-hash indices overflow")?;
        if let Some(next) = pos.checked_add(skip)
            && next <= bytes.len()
        {
            pos = next;
        }
    }

    let n_blocks = toc_compressed_block_entry_count as usize;
    let blk_bytes = n_blocks
        .checked_mul(12)
        .context(".utoc blocks size overflow")?;
    ensure!(
        pos.checked_add(blk_bytes).is_some_and(|e| e <= bytes.len()),
        "truncated .utoc compressed block table"
    );
    let mut blocks = Vec::with_capacity(n_blocks.min(4096));
    for i in 0..n_blocks {
        let s = &bytes[pos + i * 12..pos + i * 12 + 12];
        blocks.push(TocCompressedBlock {
            offset: read_u40_le(&s[0..5]),
            compressed_size: read_u24_le(&s[5..8]),
            uncompressed_size: read_u24_le(&s[8..11]),
            method_idx: s[11],
        });
    }
    pos += blk_bytes;

    let mut methods = vec!["None".to_owned()];
    let m_stride = compression_method_name_length as usize;
    let m_total = (compression_method_name_count as usize)
        .checked_mul(m_stride)
        .context("method table overflow")?;
    if pos.checked_add(m_total).is_some_and(|e| e <= bytes.len()) {
        for i in 0..compression_method_name_count as usize {
            let s = &bytes[pos + i * m_stride..pos + (i + 1) * m_stride];
            let z = s.iter().position(|&b| b == 0).unwrap_or(s.len());
            let name = String::from_utf8_lossy(&s[..z]).into_owned();
            if !name.is_empty() {
                methods.push(name);
            }
        }
        pos += m_total;
    }

    // Optional TOC signature block when Signed (bit 2 = 0x04).
    if (container_flags & 0x04) != 0 && pos + 4 <= bytes.len() {
        let sig_size = read_u32_le(bytes, pos).unwrap_or(0) as usize;
        pos += 4;
        // Skip TocSignature + BlockSignature + ChunkHash array (20B each).
        let skip = sig_size
            .saturating_mul(2)
            .saturating_add(n_blocks.saturating_mul(20));
        if let Some(next) = pos.checked_add(skip)
            && next <= bytes.len()
        {
            pos = next;
        }
    }

    let mut mount_point = String::new();
    let mut entry_paths = BTreeMap::new();
    let mut dir_index_locked = false;
    let is_encrypted = (container_flags & 0x02) != 0;
    if (container_flags & 0x08) != 0 && directory_index_size > 0 {
        let d_sz = directory_index_size as usize;
        if let Some(end) = pos.checked_add(d_sz)
            && end <= bytes.len()
        {
            if is_encrypted {
                if let Some(key) = aes_key {
                    let mut dec = bytes[pos..end].to_vec();
                    decrypt_aes_ecb_in_place(&mut dec, key);
                    if let Some((mp, map)) = parse_directory_index(&dec) {
                        mount_point = mp;
                        entry_paths = map;
                    } else {
                        dir_index_locked = true;
                    }
                } else {
                    dir_index_locked = true;
                }
            } else if let Some((mp, map)) = parse_directory_index(&bytes[pos..end]) {
                mount_point = mp;
                entry_paths = map;
            }
        }
    }

    Ok(ParsedUtoc {
        header,
        chunk_ids,
        offsets,
        blocks,
        methods,
        mount_point,
        entry_paths,
        dir_index_locked,
    })
}

fn hex_12(raw: &[u8; 12]) -> String {
    let mut s = String::with_capacity(24);
    for b in raw {
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn inspect_utoc_bytes(
    bytes: &[u8],
    aes_key_hex: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<Ue5IoStoreReport> {
    ensure!(bytes.len() <= MAX_UTOC_BYTES, ".utoc exceeds size limit");
    let key = parse_aes_key(aes_key_hex)?;
    let parsed = parse_utoc(bytes, key.as_ref())?;
    let total = parsed.chunk_ids.len();
    let lim = limit.clamp(1, 500);
    let start = offset.min(total);
    let end = start.saturating_add(lim).min(total);
    let mut entries = Vec::with_capacity(end - start);
    for i in start..end {
        entries.push(Ue5IoStoreEntry {
            index: i,
            chunk_id_hex: hex_12(&parsed.chunk_ids[i].raw),
            chunk_type: parsed.chunk_ids[i].chunk_type,
            chunk_type_name: chunk_type_name(parsed.chunk_ids[i].chunk_type),
            offset: parsed.offsets[i].offset,
            length: parsed.offsets[i].length,
            path: parsed.entry_paths.get(&i).cloned(),
        });
    }
    let encrypted = (parsed.header.container_flags & 0x02) != 0;
    let status = if parsed.dir_index_locked && key.is_none() {
        "encrypted"
    } else {
        "complete"
    };
    let message = if parsed.dir_index_locked && key.is_none() {
        Some("UE5 IOStore directory index is AES-256 encrypted; pass --aes-key <64-hex>".to_owned())
    } else {
        None
    };
    Ok(Ue5IoStoreReport {
        status,
        version: parsed.header.version,
        container_id: parsed.header.container_id,
        encrypted,
        compressed: (parsed.header.container_flags & 0x01) != 0,
        indexed: (parsed.header.container_flags & 0x08) != 0,
        compression_block_size: parsed.header.compression_block_size,
        compression_methods: parsed.methods,
        mount_point: parsed.mount_point,
        total_entries: total,
        total_compressed_blocks: parsed.blocks.len(),
        offset: start,
        entries,
        has_more: end < total,
        next_offset: (end < total).then_some(end),
        message,
    })
}

pub fn inspect_utoc_path(
    utoc_path: &Path,
    aes_key_hex: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<Ue5IoStoreReport> {
    let meta = fs::metadata(utoc_path)?;
    ensure!(
        meta.len() <= MAX_UTOC_BYTES as u64,
        ".utoc exceeds size limit"
    );
    let bytes = fs::read(utoc_path)?;
    inspect_utoc_bytes(&bytes, aes_key_hex, offset, limit)
}

/// Pure-Rust bounded LZ4 raw block decompressor (for UE5 IOStore LZ4-compressed blocks).
pub(crate) fn decompress_lz4_block(src: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    ensure!(
        expected_len <= MAX_BLOCK_UNCOMPRESSED,
        "LZ4 block uncompressed size exceeds limit"
    );
    let mut dst = Vec::with_capacity(expected_len.min(65536));
    let mut sp = 0usize;
    while sp < src.len() {
        let token = src[sp];
        sp += 1;
        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                let b = *src.get(sp).context("truncated LZ4 literal length")?;
                sp += 1;
                lit_len = lit_len
                    .checked_add(usize::from(b))
                    .context("LZ4 overflow")?;
                if b != 255 {
                    break;
                }
            }
        }
        ensure!(
            sp.checked_add(lit_len).is_some_and(|e| e <= src.len()),
            "truncated LZ4 literals"
        );
        ensure!(
            dst.len()
                .checked_add(lit_len)
                .is_some_and(|e| e <= MAX_BLOCK_UNCOMPRESSED),
            "LZ4 output exceeds limit"
        );
        dst.extend_from_slice(&src[sp..sp + lit_len]);
        sp += lit_len;
        if sp >= src.len() {
            break;
        }
        let off_bytes = src.get(sp..sp + 2).context("truncated LZ4 match offset")?;
        sp += 2;
        let offset = u16::from_le_bytes([off_bytes[0], off_bytes[1]]) as usize;
        ensure!(
            offset > 0 && offset <= dst.len(),
            "invalid LZ4 match offset"
        );
        let mut match_len = usize::from(token & 0x0F) + 4;
        if (token & 0x0F) == 15 {
            loop {
                let b = *src.get(sp).context("truncated LZ4 match length")?;
                sp += 1;
                match_len = match_len
                    .checked_add(usize::from(b))
                    .context("LZ4 overflow")?;
                if b != 255 {
                    break;
                }
            }
        }
        ensure!(
            dst.len()
                .checked_add(match_len)
                .is_some_and(|e| e <= MAX_BLOCK_UNCOMPRESSED),
            "LZ4 match exceeds limit"
        );
        for _ in 0..match_len {
            let b = dst[dst.len() - offset];
            dst.push(b);
        }
    }
    Ok(dst)
}

fn sanitize_rel_path(raw: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for c in Path::new(&raw.replace('\\', "/")).components() {
        if let Component::Normal(s) = c {
            let clean: String = s
                .to_string_lossy()
                .chars()
                .map(|ch| {
                    if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                        ch
                    } else {
                        '_'
                    }
                })
                .collect();
            if !clean.is_empty() && clean != "." && clean != ".." {
                out.push(clean);
            }
        }
    }
    if out.as_os_str().is_empty() {
        out.push("chunk.bin");
    }
    out
}

pub fn extract_iostore(
    utoc_path: &Path,
    ucas_path: Option<&Path>,
    output_dir: &Path,
    aes_key_hex: Option<&str>,
    max_files: usize,
) -> Result<Ue5IoStoreExtractReport> {
    let key = parse_aes_key(aes_key_hex)?;
    let utoc_bytes = fs::read(utoc_path)?;
    ensure!(
        utoc_bytes.len() <= MAX_UTOC_BYTES,
        ".utoc exceeds size limit"
    );
    let parsed = parse_utoc(&utoc_bytes, key.as_ref())?;
    let default_ucas = utoc_path.with_extension("ucas");
    let actual_ucas = ucas_path.unwrap_or(&default_ucas);
    ensure!(
        actual_ucas.is_file(),
        "companion .ucas file not found at {}",
        actual_ucas.display()
    );
    let mut ucas = File::open(actual_ucas)?;
    let ucas_len = ucas.metadata()?.len();
    fs::create_dir_all(output_dir)?;

    let encrypted = (parsed.header.container_flags & 0x02) != 0;
    let blk_sz = u64::from(parsed.header.compression_block_size);
    let mut files_extracted = 0usize;
    let mut files_skipped_encrypted = 0usize;
    let mut files_skipped_unsupported_codec = 0usize;
    let mut skipped_oodle_kraken = 0usize;
    let mut skipped_oodle_leviathan = 0usize;
    let mut zen_headers_generated = 0usize;
    let mut kismet_blueprints_lifted = 0usize;
    let mut extracted_paths = Vec::new();
    let mut total_written = 0usize;

    for i in 0..parsed.chunk_ids.len().min(max_files.max(1)) {
        if total_written >= MAX_EXTRACT_TOTAL {
            break;
        }
        let ol = &parsed.offsets[i];
        if ol.length == 0 {
            continue;
        }
        if encrypted && key.is_none() {
            files_skipped_encrypted += 1;
            continue;
        }
        let first_blk = (ol.offset / blk_sz) as usize;
        let end_off = ol.offset.saturating_add(ol.length);
        let last_blk = (end_off.saturating_sub(1) / blk_sz) as usize;
        if last_blk >= parsed.blocks.len() {
            continue;
        }
        let mut combined = Vec::new();
        let mut codec_err = false;
        for bi in first_blk..=last_blk {
            let blk = &parsed.blocks[bi];
            let mut read_len = blk.compressed_size as usize;
            if encrypted {
                read_len = read_len.div_ceil(16) * 16;
            }
            if blk
                .offset
                .checked_add(read_len as u64)
                .is_none_or(|e| e > ucas_len)
            {
                codec_err = true;
                break;
            }
            ucas.seek(SeekFrom::Start(blk.offset))?;
            let mut raw = vec![0u8; read_len];
            ucas.read_exact(&mut raw)?;
            if encrypted && let Some(k) = key.as_ref() {
                decrypt_aes_ecb_in_place(&mut raw, k);
            }
            raw.truncate(blk.compressed_size as usize);
            let method = parsed
                .methods
                .get(usize::from(blk.method_idx))
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| "none".to_owned());
            let decoded = match method.as_str() {
                "none" | "" => raw,
                "zlib" => {
                    let mut out = Vec::new();
                    ZlibDecoder::new(&raw[..])
                        .take(MAX_BLOCK_UNCOMPRESSED as u64)
                        .read_to_end(&mut out)?;
                    out
                }
                "gzip" => {
                    let mut out = Vec::new();
                    GzDecoder::new(&raw[..])
                        .take(MAX_BLOCK_UNCOMPRESSED as u64)
                        .read_to_end(&mut out)?;
                    out
                }
                "lz4" => decompress_lz4_block(&raw, blk.uncompressed_size as usize)?,
                other => {
                    if raw.len() == blk.uncompressed_size as usize && !raw.is_empty() {
                        // Raw stored block inside an Oodle-labeled container: safe memcpy.
                        raw
                    } else {
                        if other.contains("oodle")
                            || other.contains("kraken")
                            || other.contains("leviathan")
                            || matches!(raw.first(), Some(0x8C | 0xCC))
                        {
                            let is_lev = other.contains("leviathan")
                                || raw.get(1).is_some_and(|&b| (b & 0x0F) == 0x0C);
                            if is_lev {
                                skipped_oodle_leviathan += 1;
                            } else {
                                skipped_oodle_kraken += 1;
                            }
                        }
                        files_skipped_unsupported_codec += 1;
                        codec_err = true;
                        break;
                    }
                }
            };
            combined.extend_from_slice(&decoded);
        }
        if codec_err {
            continue;
        }
        let start_in_first = (ol.offset % blk_sz) as usize;
        let len = ol.length as usize;
        if start_in_first
            .checked_add(len)
            .is_none_or(|e| e > combined.len())
        {
            continue;
        }
        let payload = &combined[start_in_first..start_in_first + len];
        let rel = parsed.entry_paths.get(&i).cloned().unwrap_or_else(|| {
            format!(
                "chunks/{}_{}.bin",
                chunk_type_name(parsed.chunk_ids[i].chunk_type),
                hex_12(&parsed.chunk_ids[i].raw)
            )
        });
        let dest = output_dir.join(sanitize_rel_path(&rel));
        if let Some(p) = dest.parent() {
            fs::create_dir_all(p)?;
        }
        fs::write(&dest, payload)?;
        total_written += payload.len();
        files_extracted += 1;
        extracted_paths.push(dest.display().to_string());

        if parsed.chunk_ids[i].chunk_type == 1
            && let Ok(zen) = parse_zen_package_summary(payload)
        {
            let hpp_path = dest.with_extension("zen.hpp");
            fs::write(&hpp_path, zen.hpp_summary.as_bytes())?;
            zen_headers_generated += 1;
            if let Some(cs) = zen.kismet_cs {
                let cs_path = dest.with_extension("bp.cs");
                fs::write(&cs_path, cs.as_bytes())?;
                kismet_blueprints_lifted += 1;
            }
        }
    }

    let status = if files_skipped_encrypted > 0 && files_extracted == 0 {
        "encrypted"
    } else if files_skipped_unsupported_codec > 0 {
        "partial"
    } else {
        "complete"
    };
    let message = if files_skipped_unsupported_codec > 0 {
        Some(format!(
            "Some blocks use unsupported codecs (oodle_kraken={skipped_oodle_kraken}, oodle_leviathan={skipped_oodle_leviathan}, other={}); supply uncompressed/LZ4/Zlib chunks or an authorized Oodle sidecar",
            files_skipped_unsupported_codec
                .saturating_sub(skipped_oodle_kraken + skipped_oodle_leviathan)
        ))
    } else {
        None
    };
    Ok(Ue5IoStoreExtractReport {
        status,
        version: parsed.header.version,
        files_extracted,
        files_skipped_encrypted,
        files_skipped_unsupported_codec,
        skipped_oodle_kraken,
        skipped_oodle_leviathan,
        zen_headers_generated,
        kismet_blueprints_lifted,
        output_dir: output_dir.display().to_string(),
        extracted_paths,
        message,
    })
}

/// Decode a UE5 `FSerializedNameHeader` batch into UTF-8 strings.
fn parse_zen_name_batch(bytes: &[u8], start: usize, end: usize) -> Vec<String> {
    let mut out = Vec::new();
    let end = end.min(bytes.len());
    if start + 8 > end {
        return out;
    }
    let count = read_u32_le(bytes, start).unwrap_or(0) as usize;
    let num_str_bytes = read_u32_le(bytes, start + 4).unwrap_or(0) as usize;
    let hdr_pos = start + 16; // count(4) + num_str_bytes(4) + hash_ver(8)
    let hash_bytes = count.saturating_mul(8);
    let headers_off = hdr_pos.saturating_add(hash_bytes);
    let strings_off = headers_off.saturating_add(count.saturating_mul(2));
    if count == 0 || count > 16_384 || strings_off.saturating_add(num_str_bytes) > end {
        return out;
    }
    let mut cursor = strings_off;
    for i in 0..count {
        let h_off = headers_off + i * 2;
        if h_off + 2 > end {
            break;
        }
        // FSerializedNameHeader is 16-bit big-endian: bit 15 = bIsUtf16, bits 0..15 = length.
        let hdr = u16::from_be_bytes([bytes[h_off], bytes[h_off + 1]]);
        let is_utf16 = (hdr & 0x8000) != 0;
        let len = usize::from(hdr & 0x7FFF);
        if is_utf16 {
            let blen = len.saturating_mul(2);
            if cursor + blen > end {
                break;
            }
            let u16s: Vec<u16> = bytes[cursor..cursor + blen]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            out.push(String::from_utf16_lossy(&u16s));
            cursor += blen;
        } else {
            if cursor + len > end {
                break;
            }
            out.push(String::from_utf8_lossy(&bytes[cursor..cursor + len]).into_owned());
            cursor += len;
        }
    }
    out
}

/// Parse an Unreal Engine 5 Zen Package Summary (`.uasset` in IOStore ExportBundleData)
/// for UE 5.0–5.5, synthesize a readable C++ header summary, and lift embedded
/// `UFunction` Kismet bytecode via `crate::unreal::decompile_kismet_bytecode` when present.
pub fn parse_zen_package_summary(bytes: &[u8]) -> Result<ZenPackageSummaryReport> {
    ensure!(bytes.len() >= 64, "truncated Zen package summary");
    let has_ver = read_u32_le(bytes, 0).unwrap_or(0);
    let header_size = read_u32_le(bytes, 4).unwrap_or(0);
    ensure!(
        bytes.get(0..4) == Some(b"ZNP1")
            || (has_ver <= 1 && header_size >= 64 && (header_size as usize) <= bytes.len()),
        "invalid Zen package summary header"
    );

    let mut names = Vec::new();
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut kismet_cs: Option<String> = None;

    if bytes.get(0..4) == Some(b"ZNP1") {
        let mut p = 4usize;
        let nc = read_u32_le(bytes, p).unwrap_or(0) as usize;
        p += 4;
        for _ in 0..nc.min(4096) {
            if let Some(s) = read_fstring(bytes, &mut p) {
                names.push(s);
            }
        }
        let ec = read_u32_le(bytes, p).unwrap_or(0) as usize;
        p += 4;
        for _ in 0..ec.min(4096) {
            if let Some(s) = read_fstring(bytes, &mut p) {
                exports.push(s);
            }
        }
        // Optional Kismet marker `"KSMT"` + u32 len + bytecode bytes.
        if bytes.get(p..p + 4) == Some(b"KSMT") {
            let klen = read_u32_le(bytes, p + 4).unwrap_or(0) as usize;
            let kstart = p + 8;
            if klen > 0 && kstart.checked_add(klen).is_some_and(|e| e <= bytes.len()) {
                let fn_name = exports.first().map(String::as_str).unwrap_or("ExecuteZen");
                if let Ok(de) = crate::unreal::decompile_kismet_bytecode(
                    fn_name,
                    &bytes[kstart..kstart + klen],
                    &names,
                ) {
                    kismet_cs = Some(de.code);
                }
            }
        }
    } else {
        // Real FZenPackageSummary offsets (UE 5.0-5.2 & 5.3-5.5 share leading layout):
        //   +0x00 bHasVersioningInfo(u32), +0x04 HeaderSize(u32), +0x08 Name(FMappedName u64),
        //   +0x10 PackageFlags(u32), +0x14 CookedHeaderSize(u32),
        //   +0x18 ImportedPublicExportHashesOffset(i32), +0x1C ImportMapOffset(i32),
        //   +0x20 ExportMapOffset(i32), +0x24 ExportBundleEntriesOffset(i32), ...
        let cooked_end = (header_size as usize).min(bytes.len());
        let import_off = read_u32_le(bytes, 0x1C).unwrap_or(0) as usize;
        let export_off = read_u32_le(bytes, 0x20).unwrap_or(0) as usize;
        let bundle_off = read_u32_le(bytes, 0x24).unwrap_or(0) as usize;

        // Try structured FSerializedNameHeader NameMap right after summary (UE 5.0-5.5: ~0x40..0x60).
        for candidate in [0x40usize, 0x48, 0x50, 0x58, 0x60] {
            let batch_end = if import_off > candidate && import_off <= cooked_end {
                import_off
            } else {
                cooked_end
            };
            let parsed_names = parse_zen_name_batch(bytes, candidate, batch_end);
            if !parsed_names.is_empty() {
                names = parsed_names;
                break;
            }
        }

        // Parse FPackageObjectIndex ImportMap (8 bytes each; top 2 bits encode import kind).
        if import_off >= 0x40 && export_off > import_off && export_off <= cooked_end {
            let mut p = import_off;
            while p + 8 <= export_off && imports.len() < 4096 {
                let raw = u64::from_le_bytes(bytes[p..p + 8].try_into().unwrap());
                let kind = match raw >> 62 {
                    0 => "Export",
                    1 => "ScriptImport",
                    2 => "PackageImport",
                    _ => "Null",
                };
                if kind != "Null" {
                    imports.push(format!("{kind}:0x{:016x}", raw & 0x3FFF_FFFF_FFFF_FFFF));
                }
                p += 8;
            }
        }

        // Parse 72-byte FZenExportMapEntry ExportMap entries.
        let exp_end = if bundle_off > export_off && bundle_off <= cooked_end {
            bundle_off
        } else {
            cooked_end
        };
        if export_off >= 0x40 && exp_end >= export_off + 72 {
            let mut p = export_off;
            while p + 72 <= exp_end && exports.len() < 4096 {
                // FMappedName ObjectName sits at +0x10 inside FZenExportMapEntry (u32 index).
                let name_idx = read_u32_le(bytes, p + 0x10).unwrap_or(0) as usize;
                let exp_name = names
                    .get(name_idx)
                    .cloned()
                    .unwrap_or_else(|| format!("Export_{}", exports.len()));
                exports.push(exp_name);
                p += 72;
            }
        }

        // Fallback ASCII scan when the summary uses a compact/custom header.
        if names.is_empty() {
            let hdr_slice = &bytes[..cooked_end];
            let mut i = 64usize;
            while i + 4 < hdr_slice.len() && names.len() < 512 {
                let b = hdr_slice[i];
                if b.is_ascii_alphabetic() || b == b'/' || b == b'_' {
                    let start = i;
                    while i < hdr_slice.len()
                        && (hdr_slice[i].is_ascii_alphanumeric()
                            || matches!(hdr_slice[i], b'_' | b'/' | b'.'))
                        && i - start < 128
                    {
                        i += 1;
                    }
                    if i - start >= 3
                        && let Ok(s) = std::str::from_utf8(&hdr_slice[start..i])
                    {
                        if s.starts_with("BP_") || s.starts_with("DA_") || s.starts_with("WBP_") {
                            exports.push(s.to_owned());
                        }
                        names.push(s.to_owned());
                    }
                } else {
                    i += 1;
                }
            }
        }

        // Optional trailing Kismet bytecode after CookedHeaderSize: `"KSMT"` + u32 len.
        if let Some(rel) = bytes[cooked_end..].windows(4).position(|w| w == b"KSMT") {
            let kp = cooked_end + rel;
            let klen = read_u32_le(bytes, kp + 4).unwrap_or(0) as usize;
            let kstart = kp + 8;
            if klen > 0 && kstart.checked_add(klen).is_some_and(|e| e <= bytes.len()) {
                let fn_name = exports.first().map(String::as_str).unwrap_or("ExecuteZen");
                if let Ok(de) = crate::unreal::decompile_kismet_bytecode(
                    fn_name,
                    &bytes[kstart..kstart + klen],
                    &names,
                ) {
                    kismet_cs = Some(de.code);
                }
            }
        }
    }

    let mut hpp = String::new();
    let _ = writeln!(hpp, "// Reconstructed UE5 Zen Package Summary");
    let _ = writeln!(hpp, "#pragma once");
    let _ = writeln!(
        hpp,
        "// HeaderSize: {header_size} bytes | Names: {} | Imports: {} | Exports: {}\n",
        names.len(),
        imports.len(),
        exports.len()
    );
    for exp in exports.iter().take(128) {
        let safe: String = exp
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let _ = writeln!(hpp, "class {safe} : public UObject {{");
        let _ = writeln!(hpp, "public:");
        let _ = writeln!(hpp, "    // Exported from UE5 Zen IOStore package");
        let _ = writeln!(hpp, "}};\n");
    }

    Ok(ZenPackageSummaryReport {
        status: "complete",
        header_size,
        name_count: names.len(),
        import_count: imports.len(),
        export_count: exports.len(),
        names,
        imports,
        exports,
        hpp_summary: hpp,
        kismet_cs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_fstring(out: &mut Vec<u8>, s: &str) {
        let len = (s.len() + 1) as u32;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }

    #[test]
    fn ue5_utoc_and_ucas_zlib_extracts_cleanly() {
        let payload = b"Hello UE5 Zen IOStore!".to_vec();
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        use std::io::Write as _;
        z.write_all(&payload).unwrap();
        let compressed = z.finish().unwrap();

        let mut dir_idx = Vec::new();
        push_fstring(&mut dir_idx, "../../../Game/");
        dir_idx.extend_from_slice(&1u32.to_le_bytes()); // 1 dir
        dir_idx.extend_from_slice(&u32::MAX.to_le_bytes()); // name
        dir_idx.extend_from_slice(&u32::MAX.to_le_bytes()); // first_child
        dir_idx.extend_from_slice(&u32::MAX.to_le_bytes()); // next_sibling
        dir_idx.extend_from_slice(&0u32.to_le_bytes()); // first_file
        dir_idx.extend_from_slice(&1u32.to_le_bytes()); // 1 file
        dir_idx.extend_from_slice(&0u32.to_le_bytes()); // name_idx = 0
        dir_idx.extend_from_slice(&u32::MAX.to_le_bytes()); // next_file
        dir_idx.extend_from_slice(&0u32.to_le_bytes()); // user_data = entry 0
        dir_idx.extend_from_slice(&1u32.to_le_bytes()); // 1 string
        push_fstring(&mut dir_idx, "Content/Config/Game.ini");

        let mut utoc = vec![0u8; 144];
        utoc[..16].copy_from_slice(&UTOC_MAGIC);
        utoc[16] = 3; // version 3
        utoc[20..24].copy_from_slice(&144u32.to_le_bytes());
        utoc[24..28].copy_from_slice(&1u32.to_le_bytes()); // 1 entry
        utoc[28..32].copy_from_slice(&1u32.to_le_bytes()); // 1 block
        utoc[32..36].copy_from_slice(&12u32.to_le_bytes());
        utoc[36..40].copy_from_slice(&1u32.to_le_bytes()); // 1 codec name
        utoc[40..44].copy_from_slice(&32u32.to_le_bytes());
        utoc[44..48].copy_from_slice(&65536u32.to_le_bytes());
        utoc[48..52].copy_from_slice(&(dir_idx.len() as u32).to_le_bytes());
        utoc[52..56].copy_from_slice(&1u32.to_le_bytes());
        utoc[80] = 0x01 | 0x08; // Compressed | Indexed

        // ChunkId (12B)
        utoc.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 1]);
        // OffsetAndLength (5B BE offset=0, 5B BE length)
        utoc.extend_from_slice(&[0, 0, 0, 0, 0]);
        utoc.extend_from_slice(&(payload.len() as u64).to_be_bytes()[3..8]);
        // CompressedBlockEntry (12B: 5B LE offset=0, 3B LE comp, 3B LE uncomp, 1B method=1)
        utoc.extend_from_slice(&[0, 0, 0, 0, 0]);
        utoc.extend_from_slice(&(compressed.len() as u32).to_le_bytes()[0..3]);
        utoc.extend_from_slice(&(payload.len() as u32).to_le_bytes()[0..3]);
        utoc.push(1);
        // Compression method name "Zlib" (32B)
        let mut m = [0u8; 32];
        m[..4].copy_from_slice(b"Zlib");
        utoc.extend_from_slice(&m);
        utoc.extend_from_slice(&dir_idx);

        assert!(has_utoc_magic(&utoc));
        let rep = inspect_utoc_bytes(&utoc, None, 0, 10).unwrap();
        assert_eq!(rep.status, "complete");
        assert_eq!(rep.mount_point, "../../../Game/");
        assert_eq!(
            rep.entries[0].path.as_deref(),
            Some("Content/Config/Game.ini")
        );

        let root = crate::store::trust::tests::scratch("ue5-utoc");
        let st = crate::store::Materialization::new(&root).unwrap();
        let dir = st.directory();
        let utoc_p = dir.join("pakchunk0.utoc");
        let ucas_p = dir.join("pakchunk0.ucas");
        let out_p = dir.join("out");
        fs::write(&utoc_p, &utoc).unwrap();
        fs::write(&ucas_p, &compressed).unwrap();
        let ext = extract_iostore(&utoc_p, Some(&ucas_p), &out_p, None, 10).unwrap();
        assert_eq!(ext.files_extracted, 1);
        assert_eq!(
            fs::read(out_p.join("Content/Config/Game.ini")).unwrap(),
            payload
        );
    }
}

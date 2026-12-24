//! Pure-Rust UnityFS archive (`data.unity3d`, `.bundle`) inspector and streaming node extractor.

use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use zip::{CompressionMethod, ZipArchive};

pub const MAGIC: &[u8; 8] = b"UnityFS\0";
pub const MAX_BLOCKS_INFO_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_EXTRACT_NODE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_BLOCK_OR_NODE_COUNT: i32 = 1_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnityFsBlockInfo {
    pub uncompressed_size: u32,
    pub compressed_size: u32,
    pub flags: u16,
    pub compression: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnityFsNode {
    pub index: usize,
    pub path: String,
    pub offset: u64,
    pub size: u64,
    pub flags: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnityFsReport {
    pub status: &'static str,
    pub format_version: u32,
    pub unity_version: String,
    pub engine_revision: String,
    pub bundle_size: u64,
    pub flags: u32,
    pub header_compression: &'static str,
    pub data_offset: u64,
    pub block_count: usize,
    pub total_uncompressed_bytes: u64,
    pub total_nodes: usize,
    pub nodes: Vec<UnityFsNode>,
    pub offset: usize,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

struct ParsedUnityFs {
    format_version: u32,
    unity_version: String,
    engine_revision: String,
    bundle_size: u64,
    flags: u32,
    header_compression: &'static str,
    data_offset: u64,
    blocks: Vec<UnityFsBlockInfo>,
    nodes: Vec<UnityFsNode>,
}

pub fn has_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && &bytes[0..8] == MAGIC
}

fn compression_name(kind: u32) -> &'static str {
    match kind {
        0 => "none",
        1 => "lzma",
        2 => "lz4",
        3 => "lz4hc",
        4 => "lzham",
        _ => "unknown",
    }
}

pub fn decompress_lz4_block(src: &[u8], uncompressed_len: usize) -> Result<Vec<u8>> {
    if uncompressed_len == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(uncompressed_len.min(64 * 1024 * 1024));
    let mut ip = 0usize;

    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                let b = *src.get(ip).context("truncated LZ4 literal length")?;
                ip += 1;
                lit_len = lit_len
                    .checked_add(usize::from(b))
                    .context("LZ4 literal length overflow")?;
                if b != 255 {
                    break;
                }
            }
        }

        let lit_end = ip
            .checked_add(lit_len)
            .context("LZ4 literal end overflow")?;
        let lit = src
            .get(ip..lit_end)
            .context("LZ4 literal slice out of bounds")?;
        if out.len().checked_add(lit_len) > Some(uncompressed_len) {
            bail!(
                "LZ4 literals exceed expected uncompressed length ({} + {lit_len} > {uncompressed_len})",
                out.len()
            );
        }
        out.extend_from_slice(lit);
        ip = lit_end;

        if ip == src.len() {
            break;
        }

        let off_bytes = src.get(ip..ip + 2).context("truncated LZ4 match offset")?;
        ip += 2;
        let offset = usize::from(u16::from_le_bytes([off_bytes[0], off_bytes[1]]));
        if offset == 0 || offset > out.len() {
            bail!("invalid LZ4 match offset {offset} at out len {}", out.len());
        }

        let mut match_len = usize::from(token & 0x0f) + 4;
        if (token & 0x0f) == 15 {
            loop {
                let b = *src.get(ip).context("truncated LZ4 match length")?;
                ip += 1;
                match_len = match_len
                    .checked_add(usize::from(b))
                    .context("LZ4 match length overflow")?;
                if b != 255 {
                    break;
                }
            }
        }

        if out.len().checked_add(match_len) > Some(uncompressed_len) {
            bail!(
                "LZ4 match exceeds expected uncompressed length ({} + {match_len} > {uncompressed_len})",
                out.len()
            );
        }
        for _ in 0..match_len {
            let b = out[out.len() - offset];
            out.push(b);
        }
    }

    ensure!(
        out.len() == uncompressed_len,
        "LZ4 decoded {} bytes, expected {uncompressed_len}",
        out.len()
    );
    Ok(out)
}

fn decompress_unity_lzma_block(src: &[u8], uncompressed_len: usize) -> Result<Vec<u8>> {
    ensure!(
        src.len() >= 5,
        "UnityFS LZMA stream too short ({} bytes)",
        src.len()
    );
    let props = src[0];
    ensure!(
        props < 225,
        "invalid UnityFS LZMA properties byte 0x{props:02x}"
    );
    let lc = u32::from(props % 9);
    let rem = props / 9;
    let lp = u32::from(rem % 5);
    let pb = u32::from(rem / 5);
    crate::pbzx_xz::decode_raw_lzma(lc, lp, pb, &src[5..], uncompressed_len)
        .map_err(|e| anyhow::anyhow!("UnityFS LZMA error: {e}"))
}

fn decompress_unity_block(kind: u32, src: &[u8], uncompressed_len: usize) -> Result<Vec<u8>> {
    match kind {
        0 => {
            ensure!(
                src.len() == uncompressed_len,
                "raw UnityFS block length {} != {uncompressed_len}",
                src.len()
            );
            Ok(src.to_vec())
        }
        1 => decompress_unity_lzma_block(src, uncompressed_len),
        2 | 3 => decompress_lz4_block(src, uncompressed_len),
        other => bail!("unsupported UnityFS block compression mode {other}"),
    }
}

fn read_be_u16(slice: &[u8], pos: &mut usize) -> Result<u16> {
    let b = slice
        .get(*pos..*pos + 2)
        .context("unexpected EOF reading u16_be")?;
    *pos += 2;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn read_be_u32(slice: &[u8], pos: &mut usize) -> Result<u32> {
    let b = slice
        .get(*pos..*pos + 4)
        .context("unexpected EOF reading u32_be")?;
    *pos += 4;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_be_i32(slice: &[u8], pos: &mut usize) -> Result<i32> {
    let b = slice
        .get(*pos..*pos + 4)
        .context("unexpected EOF reading i32_be")?;
    *pos += 4;
    Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_be_u64(slice: &[u8], pos: &mut usize) -> Result<u64> {
    let b = slice
        .get(*pos..*pos + 8)
        .context("unexpected EOF reading u64_be")?;
    *pos += 8;
    Ok(u64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_cstr(slice: &[u8], pos: &mut usize, max_len: usize) -> Result<String> {
    let start = *pos;
    let limit = (start + max_len).min(slice.len());
    let Some(rel_nul) = slice[start..limit].iter().position(|&b| b == 0) else {
        bail!("unterminated NUL string in UnityFS header at 0x{start:x}");
    };
    let s = String::from_utf8_lossy(&slice[start..start + rel_nul]).into_owned();
    *pos = start + rel_nul + 1;
    Ok(s)
}

fn parse_unityfs<R: Read + Seek>(reader: &mut R, file_len: u64) -> Result<ParsedUnityFs> {
    ensure!(file_len >= 32, "UnityFS input too small ({file_len} bytes)");
    reader.seek(SeekFrom::Start(0))?;
    let head_len = usize::try_from(file_len.min(4096))?;
    let mut head = vec![0u8; head_len];
    reader.read_exact(&mut head)?;

    ensure!(has_magic(&head), "missing UnityFS magic");
    let mut pos = 8usize;
    let format_version = read_be_u32(&head, &mut pos)?;
    ensure!(
        (6..=10).contains(&format_version),
        "unsupported UnityFS format version {format_version}"
    );
    let unity_version = read_cstr(&head, &mut pos, 256)?;
    let engine_revision = read_cstr(&head, &mut pos, 256)?;
    let bundle_size = read_be_u64(&head, &mut pos)?;
    ensure!(
        bundle_size <= file_len,
        "UnityFS header size ({bundle_size}) exceeds input length ({file_len})"
    );
    let compressed_blocks_info_size = read_be_u32(&head, &mut pos)?;
    let uncompressed_blocks_info_size = read_be_u32(&head, &mut pos)?;
    let flags = read_be_u32(&head, &mut pos)?;

    let comp_info_len = usize::try_from(compressed_blocks_info_size)?;
    let uncomp_info_len = usize::try_from(uncompressed_blocks_info_size)?;
    ensure!(
        comp_info_len <= MAX_BLOCKS_INFO_BYTES && uncomp_info_len <= MAX_BLOCKS_INFO_BYTES,
        "UnityFS blocks info size exceeds limit"
    );

    let mut cursor = pos as u64;
    if format_version >= 7 {
        cursor = (cursor + 15) & !15;
    }

    let (blocks_info_offset, data_offset) = if (flags & 0x80) != 0 {
        let info_off = bundle_size
            .checked_sub(u64::from(compressed_blocks_info_size))
            .context("UnityFS BlocksInfoAtTheEnd underflows bundle_size")?;
        let d_off = if (flags & 0x200) != 0 {
            (cursor + 15) & !15
        } else {
            cursor
        };
        (info_off, d_off)
    } else {
        let after_info = cursor
            .checked_add(u64::from(compressed_blocks_info_size))
            .context("UnityFS blocks_info end overflow")?;
        let d_off = if (flags & 0x200) != 0 {
            (after_info + 15) & !15
        } else {
            after_info
        };
        (cursor, d_off)
    };

    ensure!(
        blocks_info_offset
            .checked_add(u64::from(compressed_blocks_info_size))
            .is_some_and(|end| end <= file_len),
        "UnityFS blocks info range exceeds file bounds"
    );
    reader.seek(SeekFrom::Start(blocks_info_offset))?;
    let mut comp_info = vec![0u8; comp_info_len];
    reader.read_exact(&mut comp_info)?;

    let info_comp_kind = flags & 0x3f;
    let info_bytes = decompress_unity_block(info_comp_kind, &comp_info, uncomp_info_len)?;

    let mut bpos = 16usize; // skip 16-byte uncompressed_data_hash
    ensure!(
        info_bytes.len() >= 24,
        "decompressed UnityFS blocks info too short"
    );
    let block_count = read_be_i32(&info_bytes, &mut bpos)?;
    ensure!(
        (0..=MAX_BLOCK_OR_NODE_COUNT).contains(&block_count)
            && (block_count as usize).saturating_mul(10) <= info_bytes.len().saturating_sub(bpos),
        "invalid UnityFS block count {block_count}"
    );
    let mut blocks = Vec::with_capacity(block_count as usize);
    for _ in 0..block_count {
        let uncompressed_size = read_be_u32(&info_bytes, &mut bpos)?;
        let compressed_size = read_be_u32(&info_bytes, &mut bpos)?;
        let bflags = read_be_u16(&info_bytes, &mut bpos)?;
        let compression = compression_name(u32::from(bflags & 0x3f));
        blocks.push(UnityFsBlockInfo {
            uncompressed_size,
            compressed_size,
            flags: bflags,
            compression,
        });
    }

    let node_count = read_be_i32(&info_bytes, &mut bpos)?;
    ensure!(
        (0..=MAX_BLOCK_OR_NODE_COUNT).contains(&node_count)
            && (node_count as usize).saturating_mul(21) <= info_bytes.len().saturating_sub(bpos),
        "invalid UnityFS node count {node_count}"
    );
    let mut nodes = Vec::with_capacity(node_count as usize);
    for index in 0..(node_count as usize) {
        let offset = read_be_u64(&info_bytes, &mut bpos)?;
        let size = read_be_u64(&info_bytes, &mut bpos)?;
        let status_flags = read_be_u32(&info_bytes, &mut bpos)?;
        let node_path = read_cstr(&info_bytes, &mut bpos, 4096)?;
        nodes.push(UnityFsNode {
            index,
            path: node_path,
            offset,
            size,
            flags: status_flags,
        });
    }

    Ok(ParsedUnityFs {
        format_version,
        unity_version,
        engine_revision,
        bundle_size,
        flags,
        header_compression: compression_name(info_comp_kind),
        data_offset,
        blocks,
        nodes,
    })
}

pub fn inspect_reader<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    offset: usize,
    limit: usize,
) -> UnityFsReport {
    match parse_unityfs(reader, file_len) {
        Ok(parsed) => {
            let total_uncompressed_bytes = parsed
                .blocks
                .iter()
                .map(|b| u64::from(b.uncompressed_size))
                .sum();
            let total_nodes = parsed.nodes.len();
            let clamped_limit = limit.max(1);
            let start = offset.min(total_nodes);
            let end = start.saturating_add(clamped_limit).min(total_nodes);
            let has_more = end < total_nodes;
            UnityFsReport {
                status: "complete",
                format_version: parsed.format_version,
                unity_version: parsed.unity_version,
                engine_revision: parsed.engine_revision,
                bundle_size: parsed.bundle_size,
                flags: parsed.flags,
                header_compression: parsed.header_compression,
                data_offset: parsed.data_offset,
                block_count: parsed.blocks.len(),
                total_uncompressed_bytes,
                total_nodes,
                nodes: parsed.nodes[start..end].to_vec(),
                offset: start,
                has_more,
                next_offset: has_more.then_some(end),
                message: None,
            }
        }
        Err(error) => UnityFsReport {
            status: "failed",
            format_version: 0,
            unity_version: String::new(),
            engine_revision: String::new(),
            bundle_size: file_len,
            flags: 0,
            header_compression: "unknown",
            data_offset: 0,
            block_count: 0,
            total_uncompressed_bytes: 0,
            total_nodes: 0,
            nodes: Vec::new(),
            offset,
            has_more: false,
            next_offset: None,
            message: Some(error.to_string()),
        },
    }
}

pub fn extract_node_to_writer<R: Read + Seek, W: Write>(
    reader: &mut R,
    file_len: u64,
    selector: &str,
    max_bytes: u64,
    out: &mut W,
) -> Result<UnityFsNode> {
    let parsed = parse_unityfs(reader, file_len)?;
    let node = if let Ok(idx) = selector.parse::<usize>() {
        parsed
            .nodes
            .get(idx)
            .cloned()
            .with_context(|| format!("UnityFS node index {idx} out of range"))?
    } else {
        parsed
            .nodes
            .iter()
            .find(|n| n.path == selector)
            .cloned()
            .with_context(|| format!("UnityFS node '{selector}' not found"))?
    };

    ensure!(
        node.size <= max_bytes,
        "UnityFS node '{}' ({} bytes) exceeds extraction limit ({max_bytes})",
        node.path,
        node.size
    );

    if node.size == 0 {
        return Ok(node);
    }

    let node_start = node.offset;
    let node_end = node
        .offset
        .checked_add(node.size)
        .context("UnityFS node end overflow")?;

    let mut raw_off = parsed.data_offset;
    let mut virt_off = 0u64;
    let mut written = 0u64;

    for block in &parsed.blocks {
        let b_comp = u64::from(block.compressed_size);
        let b_uncomp = u64::from(block.uncompressed_size);
        let virt_end = virt_off
            .checked_add(b_uncomp)
            .context("UnityFS virtual block offset overflow")?;

        if virt_end > node_start && virt_off < node_end {
            ensure!(
                raw_off
                    .checked_add(b_comp)
                    .is_some_and(|end| end <= file_len),
                "UnityFS block compressed payload exceeds file size"
            );
            reader.seek(SeekFrom::Start(raw_off))?;
            let comp_len = usize::try_from(b_comp)?;
            let uncomp_len = usize::try_from(b_uncomp)?;
            let mut comp_buf = vec![0u8; comp_len];
            reader.read_exact(&mut comp_buf)?;
            let block_data =
                decompress_unity_block(u32::from(block.flags & 0x3f), &comp_buf, uncomp_len)?;

            let slice_start = usize::try_from(node_start.saturating_sub(virt_off))?;
            let slice_end = usize::try_from(node_end.min(virt_end) - virt_off)?;
            out.write_all(&block_data[slice_start..slice_end])?;
            written += (slice_end - slice_start) as u64;
        }

        raw_off = raw_off
            .checked_add(b_comp)
            .context("UnityFS raw block offset overflow")?;
        virt_off = virt_end;
        if virt_off >= node_end {
            break;
        }
    }

    ensure!(
        written == node.size,
        "UnityFS node '{}' wrote {written} bytes, expected {}",
        node.path,
        node.size
    );
    Ok(node)
}

fn with_member_reader<T>(
    path: &Path,
    member: Option<&str>,
    f: impl FnOnce(&mut dyn ReadSeek, u64) -> Result<T>,
) -> Result<T> {
    if crate::split_apk::is_split_container_path(path) {
        let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
        let target_vp = if let Some(m) = member {
            m.to_owned()
        } else {
            vc.find_by_suffix("data.unity3d")
                .into_iter()
                .next()
                .or_else(|| vc.find_by_suffix(".bundle").into_iter().next())
                .map(|e| e.virtual_path.clone())
                .context("no UnityFS container found in split APK/XAPK")?
        };
        let buf = vc.read_entry(&target_vp)?;
        let len = buf.len() as u64;
        let mut cursor = Cursor::new(buf);
        return f(&mut cursor, len);
    }
    if let Some(member_name) = member {
        let zip_file =
            File::open(path).with_context(|| format!("opening archive {}", path.display()))?;
        let mut archive = ZipArchive::new(zip_file)?;
        let entry = archive
            .by_name(member_name)
            .with_context(|| format!("member '{member_name}' not found in {}", path.display()))?;
        let entry_len = entry.size();
        if entry.compression() == CompressionMethod::Stored
            && let Some(start) = entry.data_start()
        {
            drop(entry);
            drop(archive);
            let mut slice = crate::artifact::SliceReader::new(File::open(path)?, start, entry_len)?;
            return f(&mut slice, entry_len);
        }
        ensure!(
            entry_len <= MAX_EXTRACT_NODE_BYTES,
            "compressed UnityFS member '{member_name}' ({entry_len} bytes) exceeds limit"
        );
        let mut buf = Vec::with_capacity(usize::try_from(entry_len)?);
        entry
            .take(MAX_EXTRACT_NODE_BYTES + 1)
            .read_to_end(&mut buf)?;
        let len = buf.len() as u64;
        let mut cursor = Cursor::new(buf);
        f(&mut cursor, len)
    } else {
        let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let len = file.metadata()?.len();
        f(&mut file, len)
    }
}

trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

pub fn inspect_path(
    path: &Path,
    member: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<UnityFsReport> {
    with_member_reader(path, member, |reader, len| {
        let mut wrap = DynReadSeek(reader);
        Ok(inspect_reader(&mut wrap, len, offset, limit))
    })
}

pub fn extract_path(
    path: &Path,
    member: Option<&str>,
    selector: &str,
    max_bytes: u64,
    output_path: &Path,
) -> Result<UnityFsNode> {
    with_member_reader(path, member, |reader, len| {
        let mut wrap = DynReadSeek(reader);
        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = File::create(output_path)
            .with_context(|| format!("creating {}", output_path.display()))?;
        extract_node_to_writer(&mut wrap, len, selector, max_bytes, &mut out)
    })
}

struct DynReadSeek<'a>(&'a mut dyn ReadSeek);

impl Read for DynReadSeek<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Seek for DynReadSeek<'_> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.0.seek(pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lz4_store_uncompressed(data: &[u8]) -> Vec<u8> {
        // Valid raw LZ4 block consisting purely of literals (compression type = lz4/none test helper)
        let mut out = Vec::new();
        let n = data.len();
        if n < 15 {
            out.push((n as u8) << 4);
        } else {
            out.push(0xf0);
            let mut rem = n - 15;
            while rem >= 255 {
                out.push(255);
                rem -= 255;
            }
            out.push(rem as u8);
        }
        out.extend_from_slice(data);
        out
    }

    fn build_synthetic_unityfs(nodes_data: &[(&str, &[u8])]) -> Vec<u8> {
        let mut raw_data = Vec::new();
        let mut offsets = Vec::with_capacity(nodes_data.len());
        for (_, data) in nodes_data {
            offsets.push((raw_data.len() as u64, data.len() as u64));
            raw_data.extend_from_slice(data);
        }
        let comp_block = lz4_store_uncompressed(&raw_data);

        let mut blocks_info = Vec::new();
        blocks_info.extend_from_slice(&[0u8; 16]); // hash
        blocks_info.extend_from_slice(&1i32.to_be_bytes());
        blocks_info.extend_from_slice(&(raw_data.len() as u32).to_be_bytes());
        blocks_info.extend_from_slice(&(comp_block.len() as u32).to_be_bytes());
        blocks_info.extend_from_slice(&2u16.to_be_bytes()); // LZ4 block
        blocks_info.extend_from_slice(&(nodes_data.len() as i32).to_be_bytes());
        for (i, (name, _)) in nodes_data.iter().enumerate() {
            let (off, sz) = offsets[i];
            blocks_info.extend_from_slice(&off.to_be_bytes());
            blocks_info.extend_from_slice(&sz.to_be_bytes());
            blocks_info.extend_from_slice(&4u32.to_be_bytes());
            blocks_info.extend_from_slice(name.as_bytes());
            blocks_info.push(0);
        }
        let comp_info = lz4_store_uncompressed(&blocks_info);

        let mut hdr = Vec::new();
        hdr.extend_from_slice(MAGIC);
        hdr.extend_from_slice(&8u32.to_be_bytes());
        hdr.extend_from_slice(b"5.x.x\0");
        hdr.extend_from_slice(b"2021.3.45f2\0");
        let size_pos = hdr.len();
        hdr.extend_from_slice(&0u64.to_be_bytes());
        hdr.extend_from_slice(&(comp_info.len() as u32).to_be_bytes());
        hdr.extend_from_slice(&(blocks_info.len() as u32).to_be_bytes());
        hdr.extend_from_slice(&0x0000_0242u32.to_be_bytes()); // LZ4 + has dir + align-data

        while hdr.len() % 16 != 0 {
            hdr.push(0);
        }
        hdr.extend_from_slice(&comp_info);
        while hdr.len() % 16 != 0 {
            hdr.push(0);
        }
        hdr.extend_from_slice(&comp_block);

        let total = hdr.len() as u64;
        hdr[size_pos..size_pos + 8].copy_from_slice(&total.to_be_bytes());
        hdr
    }

    #[test]
    fn roundtrip_lz4_block_and_synthetic_unityfs_nodes() {
        // Test LZ4 block overlapping backreference copy: "ABCDABCDABCD!"
        let lz4_stream = [0x44, b'A', b'B', b'C', b'D', 0x04, 0x00, 0x10, b'!'];
        let decoded = decompress_lz4_block(&lz4_stream, 13).expect("decode lz4 backreference");
        assert_eq!(&decoded, b"ABCDABCDABCD!");

        let a = b"UnityFS level0 synthetic payload".as_slice();
        let b = b"UnityFS sharedassets0 synthetic asset".as_slice();
        let bundle = build_synthetic_unityfs(&[
            ("CAB-test/level0", a),
            ("CAB-test/sharedassets0.assets", b),
        ]);
        assert!(has_magic(&bundle));
        let len = bundle.len() as u64;
        let mut cursor = Cursor::new(bundle);
        let rep = inspect_reader(&mut cursor, len, 0, 100);
        assert_eq!(rep.status, "complete");
        assert_eq!(rep.format_version, 8);
        assert_eq!(rep.total_nodes, 2);
        assert_eq!(rep.nodes[0].path, "CAB-test/level0");
        assert_eq!(rep.nodes[1].path, "CAB-test/sharedassets0.assets");

        let mut out0 = Vec::new();
        let node0 =
            extract_node_to_writer(&mut cursor, len, "0", MAX_EXTRACT_NODE_BYTES, &mut out0)
                .expect("extract node 0");
        assert_eq!(node0.path, "CAB-test/level0");
        assert_eq!(out0.as_slice(), a);

        let mut out1 = Vec::new();
        let node1 = extract_node_to_writer(
            &mut cursor,
            len,
            "CAB-test/sharedassets0.assets",
            MAX_EXTRACT_NODE_BYTES,
            &mut out1,
        )
        .expect("extract node 1 by path");
        assert_eq!(node1.index, 1);
        assert_eq!(out1.as_slice(), b);
    }

    #[test]
    fn inspects_and_extracts_real_1941_air_attack_unity_bundles_when_present() {
        if let Some(bundle_os) = std::env::var_os("CUTS_TEST_UNITYFS_BUNDLE") {
            let data_unity3d = Path::new(&bundle_os);
            if data_unity3d.exists() {
                let rep = inspect_path(data_unity3d, None, 0, 20).expect("inspect data.unity3d");
                assert_eq!(rep.status, "complete");
                assert!(rep.total_nodes > 0, "expected nodes in data.unity3d");
                let mut file = File::open(data_unity3d).expect("open data.unity3d");
                let len = file.metadata().expect("meta").len();
                let mut sink = Vec::new();
                let extracted =
                    extract_node_to_writer(&mut file, len, "0", MAX_EXTRACT_NODE_BYTES, &mut sink)
                        .expect("extract node 0 from data.unity3d");
                assert_eq!(sink.len() as u64, extracted.size);
            }
        }

        if let Some(apk_os) = std::env::var_os("CUTS_TEST_UNITYFS_APK") {
            let apk = Path::new(&apk_os);
            if apk.exists() {
                let rep = inspect_path(apk, Some("assets/aa/catalog.bundle"), 0, 20)
                    .expect("inspect catalog.bundle inside APK");
                assert_eq!(rep.status, "complete");
                assert!(rep.total_nodes > 0, "expected nodes in catalog.bundle");
                let mut zip_file = File::open(apk).expect("open apk");
                let mut archive = ZipArchive::new(&mut zip_file).expect("open zip");
                let mut entry = archive
                    .by_name("assets/aa/catalog.bundle")
                    .expect("catalog.bundle entry");
                let mut raw = Vec::new();
                entry.read_to_end(&mut raw).expect("read catalog.bundle");
                let len = raw.len() as u64;
                let mut cursor = Cursor::new(raw);
                let mut out = Vec::new();
                let n0 =
                    extract_node_to_writer(&mut cursor, len, "0", MAX_EXTRACT_NODE_BYTES, &mut out)
                        .expect("extract LZMA node 0 from catalog.bundle");
                assert_eq!(out.len() as u64, n0.size);
            }
        }
    }
}

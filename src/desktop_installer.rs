//! Pure-Rust Desktop Setup Installer peeler (`VirtualDesktopContainer`).
//!
//! Stream-reads nested Windows installer archives without executing any binary
//! or dropping live payloads to disk:
//! - Outer `.zip` wrapping a Windows installer `.exe`
//! - NSIS-3 (`0xDEADBEEF` `NullsoftInst`) PE overlay carving embedded `app-64.7z` / `app-32.7z` / `app.asar`
//! - Pure-Rust 7z (`7z\xbc\xaf\x27\x1c`) header & stream decoder (`Copy`, `LZMA`, `LZMA2`, `BCJ x86`)
//!   reusing `crate::pbzx_xz` (`0` new crates, `0` unsafe)
//! - Squirrel.Windows (PE overlay ZIP / `.nupkg` -> `lib/net45/resources/app.asar`)
//! - Inno Setup (`Inno Setup Setup Data (...)` banner & honest partial status)
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls. Bounded reads.

use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use flate2::read::{DeflateDecoder, ZlibDecoder};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::pbzx_xz;

pub const MAX_INSTALLER_SCAN_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_7Z_UNPACK_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_CONTAINER_ENTRIES: usize = 65_536;
pub const MAX_ZIP_RATIO: u64 = 100;
const SEVEN_Z_MAGIC: &[u8; 6] = b"7z\xbc\xaf\x27\x1c";
const NSIS_MAGIC: &[u8; 16] = b"\xef\xbe\xad\xdeNullsoftInst";
const INNO_BANNER_PREFIX: &[u8] = b"Inno Setup Setup Data (";
const INNO_STREAM_ZLIB_MAGIC: &[u8; 4] = b"zlb\x1a";
const INNO_STREAM_LZMA_MAGIC: &[u8; 4] = b"lzm\x1a";
const INNO_STREAM_RAW_MAGIC: &[u8; 4] = b"raw\x1a";
const MAX_SCAN_WINDOW: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallerKind {
    Nsis,
    SevenZip,
    Squirrel,
    InnoSetup,
    ZipWrappedNsis,
    ZipWrappedSevenZip,
    ZipWrappedInno,
    ZipWrappedSquirrel,
}

impl InstallerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nsis => "nsis",
            Self::SevenZip => "7z",
            Self::Squirrel => "squirrel",
            Self::InnoSetup => "inno_setup",
            Self::ZipWrappedNsis => "zip_nsis",
            Self::ZipWrappedSevenZip => "zip_7z",
            Self::ZipWrappedInno => "zip_inno",
            Self::ZipWrappedSquirrel => "zip_squirrel",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallerEntry {
    pub virtual_path: String,
    pub size: u64,
    pub offset: u64,
    pub method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopInstallerReport {
    pub status: &'static str,
    pub kind: InstallerKind,
    pub file_size: u64,
    pub overlay_offset: Option<u64>,
    pub embedded_archive_offset: Option<u64>,
    pub embedded_archive_kind: Option<String>,
    pub entry_count: usize,
    pub extracted_count: usize,
    pub entries: Vec<InstallerEntry>,
    #[serde(default)]
    pub written_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SevenZCoder {
    pub codec_id: Vec<u8>,
    pub properties: Vec<u8>,
    pub num_in: usize,
    pub num_out: usize,
    pub first_in: usize,
    pub first_out: usize,
}

#[derive(Debug, Clone)]
pub struct SevenZFolder {
    pub pack_offset: u64,
    pub pack_size: u64,
    pub unpack_size: u64,
    pub coders: Vec<(Vec<u8>, Vec<u8>)>, // (codec_id, properties)
    pub coder_nodes: Vec<SevenZCoder>,
    pub bind_pairs: Vec<(usize, usize)>, // (in_port, out_port)
    pub packed_in_ports: Vec<usize>,
    pub coder_unpack_sizes: Vec<u64>,
    pub pack_slices: Vec<(u64, u64)>, // (abs_offset, size) per packed stream
}

#[derive(Debug, Clone)]
pub struct SevenZArchive {
    pub archive_base_offset: u64,
    pub folders: Vec<SevenZFolder>,
    pub files: Vec<(String, u64, Option<usize>)>, // (name, size, folder_idx)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InnoChunkCodec {
    Stored,
    Zlib,
    Deflate,
    Lzma1,
}

#[derive(Debug, Clone)]
struct InnoFileEntry {
    virtual_path: String,
    data_offset: u64,
    packed_size: u64,
    unpacked_size: u64,
    codec: InnoChunkCodec,
}

#[derive(Debug, Clone)]
struct InnoSetupArchive {
    version: String,
    encrypted: bool,
    files: Vec<InnoFileEntry>,
}

#[derive(Debug, Clone)]
pub struct VirtualDesktopContainer {
    pub path: PathBuf,
    pub kind: InstallerKind,
    pub file_size: u64,
    pub overlay_offset: Option<u64>,
    pub embedded_archive_offset: Option<u64>,
    pub embedded_archive_kind: Option<String>,
    pub entries: Vec<InstallerEntry>,
    seven_z: Option<SevenZArchive>,
    inno: Option<InnoSetupArchive>,
    inner_zip_member: Option<String>,
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(bytes);
    c.sum()
}

fn read_pe_overlay_offset(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < 0x100 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(bytes.get(0x3c..0x40)?.try_into().ok()?) as usize;
    if bytes.get(e_lfanew..e_lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let num_sections =
        u16::from_le_bytes(bytes.get(e_lfanew + 6..e_lfanew + 8)?.try_into().ok()?) as usize;
    let opt_size =
        u16::from_le_bytes(bytes.get(e_lfanew + 20..e_lfanew + 22)?.try_into().ok()?) as usize;
    if num_sections == 0 || num_sections > 96 {
        return None;
    }
    let sec_start = e_lfanew.checked_add(24)?.checked_add(opt_size)?;
    let mut max_end = 0u64;
    for i in 0..num_sections {
        let off = sec_start.checked_add(i * 40)?;
        let raw_size = u32::from_le_bytes(bytes.get(off + 16..off + 20)?.try_into().ok()?) as u64;
        let raw_ptr = u32::from_le_bytes(bytes.get(off + 20..off + 24)?.try_into().ok()?) as u64;
        let end = raw_ptr.saturating_add(raw_size);
        if end > max_end {
            max_end = end;
        }
    }
    (max_end > 0).then_some(max_end)
}

fn read_7z_varu64(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    *pos += 1;
    let mut mask = 0x80u8;
    let mut value = 0u64;
    for i in 0..8u32 {
        if (first & mask) == 0 {
            let high = u64::from(first & (mask.wrapping_sub(1)));
            return Some(value | (high << (8 * i)));
        }
        let b = *buf.get(*pos)?;
        *pos += 1;
        value |= u64::from(b) << (8 * i);
        mask >>= 1;
    }
    Some(value)
}

/// Apply inverse 7z BCJ x86 (`E8`/`E9` relative-to-absolute reversal).
pub fn decode_bcj_x86(data: &mut [u8]) {
    if data.len() < 5 {
        return;
    }
    let mut i = 0usize;
    let limit = data.len() - 4;
    while i < limit {
        if data[i] == 0xE8 || data[i] == 0xE9 {
            let rel = u32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]);
            let abs = rel.wrapping_sub((i + 5) as u32);
            data[i + 1..i + 5].copy_from_slice(&abs.to_le_bytes());
            i += 5;
        } else {
            i += 1;
        }
    }
}

/// Pure-Rust 7-Zip 4-stream `BCJ2` x86 jump filter decoder (`codec_id = [0x03, 0x03, 0x01, 0x1b]`).
/// Reconstructs `unpack_size` bytes from `(main, call, jump, rc)` streams using 258 adaptive
/// 11-bit range-coder probability contexts (`256` for `E8`, `1` for `E9`, `1` for `0F 80..8F`).
pub fn decode_bcj2(
    main: &[u8],
    call: &[u8],
    jump: &[u8],
    rc: &[u8],
    unpack_size: usize,
) -> Result<Vec<u8>> {
    ensure!(
        unpack_size <= MAX_7Z_UNPACK_BYTES,
        "7z BCJ2 unpack size ({unpack_size} B) exceeds limit"
    );
    if unpack_size == 0 {
        return Ok(Vec::new());
    }
    ensure!(
        rc.len() >= 5,
        "7z BCJ2 range-coder stream truncated (< 5 bytes)"
    );
    let mut range = 0xFFFF_FFFFu32;
    let mut code = 0u32;
    let mut rc_pos = 0usize;
    for _ in 0..5 {
        code = (code << 8) | u32::from(rc[rc_pos]);
        rc_pos += 1;
    }

    let mut probs = [1024u16; 258];
    let mut main_pos = 0usize;
    let mut call_pos = 0usize;
    let mut jump_pos = 0usize;
    let mut prev_byte = 0u8;
    let mut out = Vec::with_capacity(unpack_size.min(16 * 1024 * 1024));

    while main_pos < main.len() && out.len() < unpack_size {
        let b = main[main_pos];
        main_pos += 1;
        out.push(b);
        if out.len() == unpack_size {
            break;
        }

        let prob_idx = if b == 0xE8 {
            Some(usize::from(prev_byte))
        } else if b == 0xE9 {
            Some(256usize)
        } else if prev_byte == 0x0F && (b & 0xF0) == 0x80 {
            Some(257usize)
        } else {
            None
        };

        let Some(pidx) = prob_idx else {
            prev_byte = b;
            continue;
        };

        if range < 0x0100_0000 {
            let next_rc = *rc
                .get(rc_pos)
                .context("7z BCJ2 range-coder stream truncated during normalization")?;
            rc_pos += 1;
            range <<= 8;
            code = (code << 8) | u32::from(next_rc);
        }

        let ttt = u32::from(probs[pidx]);
        let bound = (range >> 11) * ttt;
        if code < bound {
            range = bound;
            probs[pidx] = (ttt + ((2048 - ttt) >> 5)) as u16;
            prev_byte = b;
        } else {
            range -= bound;
            code -= bound;
            probs[pidx] = (ttt - (ttt >> 5)) as u16;

            let abs_target = if b == 0xE8 {
                let end = call_pos
                    .checked_add(4)
                    .context("7z BCJ2 call offset overflow")?;
                let s = call
                    .get(call_pos..end)
                    .context("7z BCJ2 call stream truncated")?;
                call_pos = end;
                u32::from_be_bytes([s[0], s[1], s[2], s[3]])
            } else {
                let end = jump_pos
                    .checked_add(4)
                    .context("7z BCJ2 jump offset overflow")?;
                let s = jump
                    .get(jump_pos..end)
                    .context("7z BCJ2 jump stream truncated")?;
                jump_pos = end;
                u32::from_be_bytes([s[0], s[1], s[2], s[3]])
            };

            let rel = abs_target.wrapping_sub((out.len() + 4) as u32);
            let rel_bytes = rel.to_le_bytes();
            let take_n = (unpack_size - out.len()).min(4);
            out.extend_from_slice(&rel_bytes[..take_n]);
            prev_byte = rel_bytes[3];
        }
    }

    Ok(out)
}

fn eval_single_7z_coder(
    codec_id: &[u8],
    props: &[u8],
    inputs: &[Vec<u8>],
    unpack_len: usize,
) -> Result<Vec<u8>> {
    ensure!(
        unpack_len <= MAX_7Z_UNPACK_BYTES,
        "7z coder unpack size ({unpack_len} B) exceeds limit"
    );
    match codec_id {
        [0x00] => {
            let mut out = inputs.first().cloned().unwrap_or_default();
            if unpack_len > 0 && out.len() > unpack_len {
                out.truncate(unpack_len);
            }
            Ok(out)
        }
        [0x21] => {
            let src = inputs.first().context("7z LZMA2 missing input stream")?;
            let mut out = pbzx_xz::decode_lzma2_raw(src, MAX_7Z_UNPACK_BYTES)
                .map_err(|e| anyhow::anyhow!("7z LZMA2 decode failed: {e}"))?;
            if unpack_len > 0 && out.len() > unpack_len {
                out.truncate(unpack_len);
            }
            Ok(out)
        }
        [0x03, 0x01, 0x01] => {
            let src = inputs.first().context("7z LZMA1 missing input stream")?;
            ensure!(props.len() >= 5, "7z LZMA1 missing 5-byte properties");
            let p0 = props[0];
            ensure!(p0 < 9 * 5 * 5, "7z LZMA1 invalid properties byte");
            let lc = u32::from(p0 % 9);
            let lp = u32::from((p0 / 9) % 5);
            let pb = u32::from(p0 / 45);
            let mut out = pbzx_xz::decode_raw_lzma(lc, lp, pb, src, unpack_len)
                .map_err(|e| anyhow::anyhow!("7z LZMA1 decode failed: {e}"))?;
            if unpack_len > 0 && out.len() > unpack_len {
                out.truncate(unpack_len);
            }
            Ok(out)
        }
        [0x03, 0x03, 0x01, 0x03] => {
            let mut cur = inputs.first().cloned().unwrap_or_default();
            decode_bcj_x86(&mut cur);
            if unpack_len > 0 && cur.len() > unpack_len {
                cur.truncate(unpack_len);
            }
            Ok(cur)
        }
        [0x03, 0x03, 0x01, 0x1b] => {
            ensure!(
                inputs.len() >= 4,
                "7z BCJ2 coder requires 4 input streams, got {}",
                inputs.len()
            );
            decode_bcj2(&inputs[0], &inputs[1], &inputs[2], &inputs[3], unpack_len)
        }
        [0x04, 0x01, 0x08] => {
            let src = inputs.first().context("7z Deflate missing input stream")?;
            let mut dec = DeflateDecoder::new(src.as_slice());
            let mut out = Vec::new();
            dec.by_ref()
                .take(MAX_7Z_UNPACK_BYTES as u64)
                .read_to_end(&mut out)?;
            if unpack_len > 0 && out.len() > unpack_len {
                out.truncate(unpack_len);
            }
            Ok(out)
        }
        other => bail!("unsupported 7z coder id {other:02x?}"),
    }
}

fn eval_7z_folder_out_port(
    folder: &SevenZFolder,
    packed_streams: &[Vec<u8>],
    out_port: usize,
    depth: usize,
) -> Result<Vec<u8>> {
    ensure!(depth <= 16, "7z folder bind-pair graph exceeds depth limit");
    let coder = folder
        .coder_nodes
        .iter()
        .find(|c| out_port >= c.first_out && out_port < c.first_out + c.num_out)
        .context("7z folder output port not mapped to coder")?;
    let mut inputs = Vec::with_capacity(coder.num_in);
    for k in 0..coder.num_in {
        let in_port = coder.first_in + k;
        if let Some(&(_, upstream_out)) = folder.bind_pairs.iter().find(|&&(ip, _)| ip == in_port) {
            inputs.push(eval_7z_folder_out_port(
                folder,
                packed_streams,
                upstream_out,
                depth + 1,
            )?);
        } else if let Some(ps_idx) = folder
            .packed_in_ports
            .iter()
            .position(|&ip| ip == in_port)
        {
            let buf = packed_streams
                .get(ps_idx)
                .context("7z packed stream index out of range")?
                .clone();
            inputs.push(buf);
        } else {
            bail!("7z folder input port {in_port} unbound");
        }
    }
    let target_unpack = folder
        .coder_unpack_sizes
        .get(out_port)
        .copied()
        .unwrap_or(folder.unpack_size);
    ensure!(
        target_unpack <= MAX_7Z_UNPACK_BYTES as u64,
        "7z stream unpack size ({target_unpack} B) exceeds limit"
    );
    eval_single_7z_coder(
        &coder.codec_id,
        &coder.properties,
        &inputs,
        usize::try_from(target_unpack)?,
    )
}

fn read_and_decompress_7z_folder(file: &mut File, folder: &SevenZFolder) -> Result<Vec<u8>> {
    ensure!(
        folder.unpack_size <= MAX_7Z_UNPACK_BYTES as u64,
        "7z unpacked folder ({} B) exceeds limit",
        folder.unpack_size
    );
    if folder.pack_slices.len() > 1 || folder.coder_nodes.iter().any(|c| c.num_in > 1) {
        let mut packed_streams = Vec::with_capacity(folder.pack_slices.len());
        let mut total_packed = 0u64;
        for &(off, sz) in &folder.pack_slices {
            total_packed = total_packed.saturating_add(sz);
            ensure!(
                total_packed <= MAX_7Z_UNPACK_BYTES as u64,
                "7z multi-stream packed folder exceeds limit"
            );
            file.seek(SeekFrom::Start(off))?;
            let mut buf = vec![0u8; usize::try_from(sz)?];
            file.read_exact(&mut buf)?;
            packed_streams.push(buf);
        }
        let total_out: usize = folder.coder_nodes.iter().map(|c| c.num_out).sum();
        let final_out = (0..total_out)
            .find(|op| !folder.bind_pairs.iter().any(|&(_, bop)| bop == *op))
            .unwrap_or(0);
        return eval_7z_folder_out_port(folder, &packed_streams, final_out, 0);
    }
    ensure!(
        folder.pack_size <= MAX_7Z_UNPACK_BYTES as u64,
        "7z packed folder exceeds limit"
    );
    file.seek(SeekFrom::Start(folder.pack_offset))?;
    let mut packed = vec![0u8; usize::try_from(folder.pack_size)?];
    file.read_exact(&mut packed)?;
    decompress_7z_folder_stream(folder, &packed)
}

fn decompress_7z_folder_stream(folder: &SevenZFolder, packed: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        folder.unpack_size <= MAX_7Z_UNPACK_BYTES as u64,
        "7z unpacked folder ({} B) exceeds limit",
        folder.unpack_size
    );
    if !folder.coder_nodes.is_empty() && folder.pack_slices.len() <= 1 {
        let total_out: usize = folder.coder_nodes.iter().map(|c| c.num_out).sum();
        if total_out > 0 && folder.packed_in_ports.len() == 1 {
            let final_out = (0..total_out)
                .find(|op| !folder.bind_pairs.iter().any(|&(_, bop)| bop == *op))
                .unwrap_or(0);
            return eval_7z_folder_out_port(folder, &[packed.to_vec()], final_out, 0);
        }
    }
    let unpack_len = usize::try_from(folder.unpack_size)?;
    let mut cur = packed.to_vec();
    for (codec_id, props) in folder.coders.iter().rev() {
        cur = eval_single_7z_coder(codec_id, props, &[cur], unpack_len)?;
    }
    Ok(cur)
}

#[derive(Debug, Clone)]
struct RawFolderDef {
    coders: Vec<(Vec<u8>, Vec<u8>)>,
    coder_nodes: Vec<SevenZCoder>,
    bind_pairs: Vec<(usize, usize)>,
    packed_in_ports: Vec<usize>,
    total_out: usize,
}

fn parse_7z_streams_info(
    hdr: &[u8],
    pos: &mut usize,
    archive_base: u64,
    after_start_hdr: u64,
) -> Option<Vec<SevenZFolder>> {
    let mut pack_pos = 0u64;
    let mut pack_sizes = Vec::<u64>::new();
    let mut folders_raw = Vec::<RawFolderDef>::new();
    let mut all_unpack_sizes = Vec::<u64>::new();

    while *pos < hdr.len() {
        let id = hdr[*pos];
        *pos += 1;
        match id {
            0x00 => break, // kEnd
            0x06 => {
                // kPackInfo
                pack_pos = read_7z_varu64(hdr, pos)?;
                let num_pack = read_7z_varu64(hdr, pos)? as usize;
                if num_pack > 4096 {
                    return None;
                }
                while *pos < hdr.len() {
                    let sub = hdr[*pos];
                    *pos += 1;
                    match sub {
                        0x00 => break,
                        0x09 => {
                            // kSize
                            for _ in 0..num_pack {
                                pack_sizes.push(read_7z_varu64(hdr, pos)?);
                            }
                        }
                        0x0a => {
                            // kCRC (skip)
                            let all_def = *hdr.get(*pos)?;
                            *pos += 1;
                            if all_def != 0 {
                                *pos = pos.checked_add(num_pack * 4)?;
                            } else {
                                let bm = num_pack.div_ceil(8);
                                let slice = hdr.get(*pos..*pos + bm)?;
                                let cnt =
                                    slice.iter().map(|b| b.count_ones() as usize).sum::<usize>();
                                *pos = pos.checked_add(bm + cnt * 4)?;
                            }
                        }
                        _ => return None,
                    }
                }
            }
            0x07 => {
                // kUnPackInfo
                while *pos < hdr.len() {
                    let sub = hdr[*pos];
                    *pos += 1;
                    match sub {
                        0x00 => break,
                        0x0b => {
                            // kFolder
                            let num_folders = read_7z_varu64(hdr, pos)? as usize;
                            if num_folders > 4096 {
                                return None;
                            }
                            let external = *hdr.get(*pos)?;
                            *pos += 1;
                            if external != 0 {
                                return None;
                            }
                            for _ in 0..num_folders {
                                let num_coders = read_7z_varu64(hdr, pos)? as usize;
                                if num_coders == 0 || num_coders > 16 {
                                    return None;
                                }
                                let mut coders = Vec::with_capacity(num_coders);
                                let mut coder_nodes = Vec::with_capacity(num_coders);
                                let mut total_in = 0usize;
                                let mut total_out = 0usize;
                                for _ in 0..num_coders {
                                    let flags = *hdr.get(*pos)?;
                                    *pos += 1;
                                    let id_size = usize::from(flags & 0x0f);
                                    let is_complex = (flags & 0x10) != 0;
                                    let has_attrs = (flags & 0x20) != 0;
                                    let codec_id = hdr.get(*pos..*pos + id_size)?.to_vec();
                                    *pos += id_size;
                                    let (num_in, num_out) = if is_complex {
                                        let nin = read_7z_varu64(hdr, pos)? as usize;
                                        let nout = read_7z_varu64(hdr, pos)? as usize;
                                        if nin == 0 || nin > 16 || nout == 0 || nout > 16 {
                                            return None;
                                        }
                                        (nin, nout)
                                    } else {
                                        (1, 1)
                                    };
                                    let props = if has_attrs {
                                        let p_len = read_7z_varu64(hdr, pos)? as usize;
                                        if p_len > 256 {
                                            return None;
                                        }
                                        let p = hdr.get(*pos..*pos + p_len)?.to_vec();
                                        *pos += p_len;
                                        p
                                    } else {
                                        Vec::new()
                                    };
                                    coder_nodes.push(SevenZCoder {
                                        codec_id: codec_id.clone(),
                                        properties: props.clone(),
                                        num_in,
                                        num_out,
                                        first_in: total_in,
                                        first_out: total_out,
                                    });
                                    total_in = total_in.checked_add(num_in)?;
                                    total_out = total_out.checked_add(num_out)?;
                                    coders.push((codec_id, props));
                                }
                                let num_bind_pairs = total_out.saturating_sub(1);
                                let mut bind_pairs = Vec::with_capacity(num_bind_pairs);
                                for _ in 0..num_bind_pairs {
                                    let in_idx = read_7z_varu64(hdr, pos)? as usize;
                                    let out_idx = read_7z_varu64(hdr, pos)? as usize;
                                    bind_pairs.push((in_idx, out_idx));
                                }
                                let num_packed_streams = total_in.checked_sub(num_bind_pairs)?;
                                let mut packed_in_ports = Vec::with_capacity(num_packed_streams);
                                if num_packed_streams > 1 {
                                    for _ in 0..num_packed_streams {
                                        packed_in_ports.push(read_7z_varu64(hdr, pos)? as usize);
                                    }
                                } else if num_packed_streams == 1 {
                                    let unbound = (0..total_in)
                                        .find(|ip| !bind_pairs.iter().any(|&(bip, _)| bip == *ip))
                                        .unwrap_or(0);
                                    packed_in_ports.push(unbound);
                                }
                                folders_raw.push(RawFolderDef {
                                    coders,
                                    coder_nodes,
                                    bind_pairs,
                                    packed_in_ports,
                                    total_out,
                                });
                            }
                        }
                        0x0c => {
                            // kCodersUnPackSize: `total_out` sizes per folder.
                            let expected: usize = folders_raw.iter().map(|f| f.total_out).sum();
                            for _ in 0..expected {
                                all_unpack_sizes.push(read_7z_varu64(hdr, pos)?);
                            }
                        }
                        0x0a => {
                            let all_def = *hdr.get(*pos)?;
                            *pos += 1;
                            if all_def != 0 {
                                *pos = pos.checked_add(folders_raw.len() * 4)?;
                            } else {
                                let bm = folders_raw.len().div_ceil(8);
                                let slice = hdr.get(*pos..*pos + bm)?;
                                let cnt =
                                    slice.iter().map(|b| b.count_ones() as usize).sum::<usize>();
                                *pos = pos.checked_add(bm + cnt * 4)?;
                            }
                        }
                        _ => return None,
                    }
                }
            }
            0x08 => {
                // kSubStreamsInfo (skip cleanly by stopping only on matching kEnd)
                while *pos < hdr.len() {
                    let sub = hdr[*pos];
                    *pos += 1;
                    match sub {
                        0x00 => break,
                        0x0d => {
                            for _ in 0..folders_raw.len() {
                                let _ = read_7z_varu64(hdr, pos)?;
                            }
                        }
                        0x09 => {
                            break;
                        }
                        _ => break,
                    }
                }
            }
            _ => break,
        }
    }

    let mut cur_off = archive_base
        .checked_add(after_start_hdr)?
        .checked_add(pack_pos)?;
    let mut pack_idx = 0usize;
    let mut unpack_cursor = 0usize;
    let mut out = Vec::with_capacity(folders_raw.len());
    for raw in folders_raw {
        let num_ps = raw.packed_in_ports.len().max(1);
        let mut pack_slices = Vec::with_capacity(num_ps);
        let first_off = cur_off;
        let mut total_p_sz = 0u64;
        for _ in 0..num_ps {
            let p_sz = pack_sizes.get(pack_idx).copied().unwrap_or(0);
            pack_idx += 1;
            pack_slices.push((cur_off, p_sz));
            cur_off = cur_off.saturating_add(p_sz);
            total_p_sz = total_p_sz.saturating_add(p_sz);
        }
        let end_u = (unpack_cursor + raw.total_out).min(all_unpack_sizes.len());
        let coder_unpack_sizes = if unpack_cursor < end_u {
            all_unpack_sizes[unpack_cursor..end_u].to_vec()
        } else {
            vec![total_p_sz; raw.total_out]
        };
        unpack_cursor += raw.total_out;
        let final_out = (0..raw.total_out)
            .find(|op| !raw.bind_pairs.iter().any(|&(_, bop)| bop == *op))
            .unwrap_or(0);
        let u_sz = coder_unpack_sizes
            .get(final_out)
            .copied()
            .unwrap_or(total_p_sz);
        out.push(SevenZFolder {
            pack_offset: first_off,
            pack_size: total_p_sz,
            unpack_size: u_sz,
            coders: raw.coders,
            coder_nodes: raw.coder_nodes,
            bind_pairs: raw.bind_pairs,
            packed_in_ports: raw.packed_in_ports,
            coder_unpack_sizes,
            pack_slices,
        });
    }
    Some(out)
}

fn parse_7z_files_info(
    hdr: &[u8],
    pos: &mut usize,
    folder_count: usize,
) -> Vec<(String, u64, Option<usize>)> {
    let mut files = Vec::new();
    let Some(num_files) = read_7z_varu64(hdr, pos).map(|n| (n as usize).min(MAX_CONTAINER_ENTRIES))
    else {
        return files;
    };
    let mut names = vec![String::new(); num_files];
    let mut empty_mask = vec![false; num_files];
    while *pos < hdr.len() {
        let prop_id = hdr[*pos];
        *pos += 1;
        if prop_id == 0x00 {
            break;
        }
        let Some(size) = read_7z_varu64(hdr, pos).map(|s| s as usize) else {
            break;
        };
        let Some(end) = pos.checked_add(size).filter(|&e| e <= hdr.len()) else {
            break;
        };
        let body = &hdr[*pos..end];
        match prop_id {
            0x0e => {
                // kEmptyStream
                for i in 0..num_files {
                    let byte = body.get(i / 8).copied().unwrap_or(0);
                    empty_mask[i] = (byte & (0x80 >> (i & 7))) != 0;
                }
            }
            0x11 => {
                // kName (external byte + UTF-16LE NUL-terminated strings)
                if body.first() == Some(&0) {
                    let mut p = 1usize;
                    for slot in &mut names {
                        let start = p;
                        while p + 1 < body.len() && (body[p] != 0 || body[p + 1] != 0) {
                            p += 2;
                        }
                        let units: Vec<u16> = body[start..p]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        *slot = String::from_utf16_lossy(&units);
                        p = (p + 2).min(body.len());
                    }
                }
            }
            _ => {}
        }
        *pos = end;
    }

    let mut non_empty_seen = 0usize;
    for (i, nm) in names.into_iter().enumerate() {
        let fidx = if empty_mask[i] || folder_count == 0 {
            None
        } else {
            let chosen = non_empty_seen.min(folder_count - 1);
            non_empty_seen += 1;
            Some(chosen)
        };
        if !nm.is_empty() {
            files.push((nm, 0, fidx));
        }
    }
    files
}

fn parse_7z_at(file: &mut File, file_len: u64, base_off: u64) -> Result<SevenZArchive> {
    ensure!(
        base_off.checked_add(32).is_some_and(|e| e <= file_len),
        "7z start header truncated"
    );
    file.seek(SeekFrom::Start(base_off))?;
    let mut start = [0u8; 32];
    file.read_exact(&mut start)?;
    ensure!(&start[0..6] == SEVEN_Z_MAGIC, "invalid 7z signature");
    let start_crc = u32::from_le_bytes(start[8..12].try_into().unwrap());
    let next_hdr_off = u64::from_le_bytes(start[12..20].try_into().unwrap());
    let next_hdr_sz = u64::from_le_bytes(start[20..28].try_into().unwrap());
    let next_hdr_crc = u32::from_le_bytes(start[28..32].try_into().unwrap());
    ensure!(
        crc32(&start[12..32]) == start_crc,
        "7z StartHeader CRC mismatch"
    );
    ensure!(
        next_hdr_sz <= 64 * 1024 * 1024,
        "7z NextHeader exceeds 64 MiB limit"
    );
    let hdr_abs = base_off
        .checked_add(32)
        .and_then(|v| v.checked_add(next_hdr_off))
        .context("7z NextHeader offset overflow")?;
    ensure!(
        hdr_abs
            .checked_add(next_hdr_sz)
            .is_some_and(|e| e <= file_len),
        "7z NextHeader exceeds archive size"
    );
    file.seek(SeekFrom::Start(hdr_abs))?;
    let mut hdr = vec![0u8; usize::try_from(next_hdr_sz)?];
    file.read_exact(&mut hdr)?;
    ensure!(crc32(&hdr) == next_hdr_crc, "7z NextHeader CRC mismatch");

    // Decode EncodedHeader (0x17) if packed.
    let mut decoded_hdr = hdr;
    if decoded_hdr.first() == Some(&0x17) {
        let mut p = 1usize;
        if let Some(folders) = parse_7z_streams_info(&decoded_hdr, &mut p, base_off, 32)
            && let Some(f0) = folders.first()
            && f0
                .pack_offset
                .checked_add(f0.pack_size)
                .is_some_and(|e| e <= file_len)
            && f0.pack_size <= 64 * 1024 * 1024
        {
            decoded_hdr = read_and_decompress_7z_folder(file, f0)?;
        }
    }

    let mut folders = Vec::new();
    let mut files = Vec::new();
    if decoded_hdr.first() == Some(&0x01) {
        let mut p = 1usize;
        while p < decoded_hdr.len() {
            let id = decoded_hdr[p];
            p += 1;
            match id {
                0x00 => break,
                0x04 => {
                    if let Some(fs) = parse_7z_streams_info(&decoded_hdr, &mut p, base_off, 32) {
                        folders = fs;
                    }
                }
                0x05 => {
                    files = parse_7z_files_info(&decoded_hdr, &mut p, folders.len());
                    break;
                }
                _ => break,
            }
        }
    }

    // Populate approximate sizes from folder unpack sizes for single-file folders.
    if folders.len() == 1 && files.len() == 1 {
        files[0].1 = folders[0].unpack_size;
    } else {
        for f in &mut files {
            if let Some(fi) = f.2
                && let Some(folder) = folders.get(fi)
            {
                f.1 = folder.unpack_size;
            }
        }
    }

    Ok(SevenZArchive {
        archive_base_offset: base_off,
        folders,
        files,
    })
}

// ============================================================================
// Inno Setup 5.x / 6.x Unencrypted Stream & Header Parser
// ============================================================================

fn extract_inno_dest_paths(header_bytes: &[u8]) -> Vec<String> {
    let mut paths = Vec::new();
    for prefix in [
        b"{app}\\".as_slice(),
        b"{tmp}\\".as_slice(),
        b"{sys}\\".as_slice(),
        b"{pf}\\".as_slice(),
        b"{commonappdata}\\".as_slice(),
    ] {
        let mut pos = 0usize;
        while let Some(rel) = find_bytes(&header_bytes[pos..], prefix) {
            let start = pos + rel + prefix.len();
            let end_rel = header_bytes[start..]
                .iter()
                .take(240)
                .position(|&b| b == 0 || b < 0x20 || matches!(b, b'"' | b'*' | b'?' | b'<' | b'>' | b'|'))
                .unwrap_or(header_bytes[start..].len().min(240));
            if end_rel > 0
                && let Ok(s) = std::str::from_utf8(&header_bytes[start..start + end_rel])
            {
                let norm = s.trim().replace('\\', "/");
                if !norm.is_empty() && !paths.contains(&norm) {
                    paths.push(norm);
                }
            }
            pos = start + end_rel.max(1);
            if paths.len() >= MAX_CONTAINER_ENTRIES {
                break;
            }
        }
    }
    paths
}

fn decode_inno_crc_chunked_block(raw: &[u8]) -> Option<(bool, Vec<u8>, usize)> {
    // Standard Inno Setup 5.x/6.x block stream right after 64-byte version banner:
    // [hdr_crc32: u32][compressed_flag: u8][4096-byte CRC-prefixed chunks...]
    if raw.len() < 9 {
        return None;
    }
    let comp_flag = raw[4];
    if (comp_flag & 0x82) != 0 {
        return Some((true, Vec::new(), 5));
    }
    let first_chunk_crc = u32::from_le_bytes([raw[5], raw[6], raw[7], raw[8]]);
    let max_first = (raw.len() - 9).min(4096);
    if max_first == 0 || crc32(&raw[9..9 + max_first]) != first_chunk_crc {
        return None;
    }
    let mut stream = Vec::new();
    stream.extend_from_slice(&raw[9..9 + max_first]);
    let mut cursor = 9 + max_first;
    while max_first == 4096 && cursor + 4 < raw.len() && stream.len() < 4 * 1024 * 1024 {
        let ccrc = u32::from_le_bytes([
            raw[cursor],
            raw[cursor + 1],
            raw[cursor + 2],
            raw[cursor + 3],
        ]);
        let avail = (raw.len() - (cursor + 4)).min(4096);
        if avail > 0 && crc32(&raw[cursor + 4..cursor + 4 + avail]) == ccrc {
            stream.extend_from_slice(&raw[cursor + 4..cursor + 4 + avail]);
            cursor += 4 + avail;
            if avail < 4096 {
                break;
            }
        } else {
            break;
        }
    }
    let decoded = if comp_flag == 0 {
        stream
    } else if comp_flag == 1 {
        if stream.starts_with(&[0x78]) {
            let mut z = ZlibDecoder::new(stream.as_slice());
            let mut out = Vec::new();
            let _ = z.by_ref().take(8 * 1024 * 1024).read_to_end(&mut out);
            if out.is_empty() { stream } else { out }
        } else if stream.len() > 5 && stream[0] < 9 * 5 * 5 {
            let p0 = stream[0];
            let lc = u32::from(p0 % 9);
            let lp = u32::from((p0 / 9) % 5);
            let pb = u32::from(p0 / 45);
            pbzx_xz::decode_raw_lzma(lc, lp, pb, &stream[5..], 2 * 1024 * 1024).unwrap_or(stream)
        } else {
            let mut d = DeflateDecoder::new(stream.as_slice());
            let mut out = Vec::new();
            let _ = d.by_ref().take(8 * 1024 * 1024).read_to_end(&mut out);
            if out.is_empty() { stream } else { out }
        }
    } else {
        return None;
    };
    Some((false, decoded, cursor))
}

fn parse_inno_setup_bytes(buf: &[u8], base_abs_off: u64) -> InnoSetupArchive {
    let banner_end = buf[..buf.len().min(64)]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(buf.len().min(64));
    let version = String::from_utf8_lossy(&buf[..banner_end]).trim().to_owned();
    let after_banner = &buf[buf.len().min(64)..];

    if find_bytes(&after_banner[..after_banner.len().min(256)], b"ENCRYPTED").is_some()
        || find_bytes(&after_banner[..after_banner.len().min(256)], b"InnoCrypt").is_some()
    {
        return InnoSetupArchive {
            version,
            encrypted: true,
            files: Vec::new(),
        };
    }

    let mut candidate_names = Vec::new();
    let mut scan_from = 0usize;
    if let Some((enc, hdr_decoded, consumed)) = decode_inno_crc_chunked_block(after_banner) {
        if enc || find_bytes(&hdr_decoded, b"ENCRYPTED").is_some() {
            return InnoSetupArchive {
                version,
                encrypted: true,
                files: Vec::new(),
            };
        }
        candidate_names = extract_inno_dest_paths(&hdr_decoded);
        scan_from = consumed;
    }
    if candidate_names.is_empty() {
        candidate_names = extract_inno_dest_paths(&after_banner[..after_banner.len().min(262_144)]);
    }

    let mut files = Vec::new();
    let mut p = scan_from;
    while p + 6 <= after_banner.len() && files.len() < MAX_CONTAINER_ENTRIES {
        let tag = &after_banner[p..p + 4];
        let codec_opt = if tag == INNO_STREAM_ZLIB_MAGIC {
            Some(InnoChunkCodec::Zlib)
        } else if tag == INNO_STREAM_LZMA_MAGIC {
            Some(InnoChunkCodec::Lzma1)
        } else if tag == INNO_STREAM_RAW_MAGIC {
            Some(InnoChunkCodec::Stored)
        } else {
            None
        };
        let Some(codec) = codec_opt else {
            p += 1;
            continue;
        };

        let mut matched_chunk = false;
        if p + 12 <= after_banner.len() {
            let packed_sz = u32::from_le_bytes([
                after_banner[p + 4],
                after_banner[p + 5],
                after_banner[p + 6],
                after_banner[p + 7],
            ]) as usize;
            let unpacked_sz = u32::from_le_bytes([
                after_banner[p + 8],
                after_banner[p + 9],
                after_banner[p + 10],
                after_banner[p + 11],
            ]) as usize;
            let looks_raw_zlib = codec == InnoChunkCodec::Zlib
                && after_banner[p + 4] == 0x78
                && matches!(after_banner[p + 5], 0x01 | 0x5E | 0x9C | 0xDA)
                && p + 12 + packed_sz > after_banner.len();
            if !looks_raw_zlib
                && packed_sz > 0
                && packed_sz <= MAX_7Z_UNPACK_BYTES
                && unpacked_sz <= MAX_7Z_UNPACK_BYTES
                && p + 12 + packed_sz <= after_banner.len()
            {
                let vpath = candidate_names
                    .get(files.len())
                    .cloned()
                    .unwrap_or_else(|| format!("inno_payload_{}.bin", files.len()));
                let abs_data_off = base_abs_off + 64 + (p + 12) as u64;
                files.push(InnoFileEntry {
                    virtual_path: vpath,
                    data_offset: abs_data_off,
                    packed_size: packed_sz as u64,
                    unpacked_size: unpacked_sz as u64,
                    codec,
                });
                p += 12 + packed_sz;
                matched_chunk = true;
            }
        }

        if !matched_chunk
            && codec == InnoChunkCodec::Zlib
            && p + 6 <= after_banner.len()
            && after_banner[p + 4] == 0x78
            && matches!(after_banner[p + 5], 0x01 | 0x5E | 0x9C | 0xDA)
        {
            let z_start = p + 4;
            let next_tag = find_bytes(&after_banner[z_start + 2..], INNO_STREAM_ZLIB_MAGIC)
                .map(|r| z_start + 2 + r)
                .unwrap_or(after_banner.len());
            let z_slice = &after_banner[z_start..next_tag];
            let mut z = ZlibDecoder::new(z_slice);
            let mut probe_out = Vec::new();
            if z.by_ref()
                .take((MAX_7Z_UNPACK_BYTES as u64).min(32 * 1024 * 1024))
                .read_to_end(&mut probe_out)
                .is_ok()
                && !probe_out.is_empty()
            {
                let vpath = candidate_names
                    .get(files.len())
                    .cloned()
                    .unwrap_or_else(|| format!("inno_payload_{}.bin", files.len()));
                let abs_data_off = base_abs_off + 64 + z_start as u64;
                files.push(InnoFileEntry {
                    virtual_path: vpath,
                    data_offset: abs_data_off,
                    packed_size: z_slice.len() as u64,
                    unpacked_size: probe_out.len() as u64,
                    codec: InnoChunkCodec::Zlib,
                });
                p = next_tag;
                continue;
            }
        }
        if !matched_chunk {
            p += 4;
        }
    }

    InnoSetupArchive {
        version,
        encrypted: false,
        files,
    }
}

fn parse_inno_setup_at(file: &mut File, file_len: u64, banner_off: u64) -> Result<InnoSetupArchive> {
    ensure!(banner_off < file_len, "Inno Setup offset out of bounds");
    let read_cap = (file_len - banner_off).min(32 * 1024 * 1024) as usize;
    file.seek(SeekFrom::Start(banner_off))?;
    let mut buf = vec![0u8; read_cap];
    file.read_exact(&mut buf)?;
    Ok(parse_inno_setup_bytes(&buf, banner_off))
}

fn decompress_inno_entry(file: &mut File, entry: &InnoFileEntry) -> Result<Vec<u8>> {
    ensure!(
        entry.packed_size <= MAX_7Z_UNPACK_BYTES as u64
            && entry.unpacked_size <= MAX_7Z_UNPACK_BYTES as u64,
        "Inno Setup stream exceeds unpack limit"
    );
    file.seek(SeekFrom::Start(entry.data_offset))?;
    let mut raw = vec![0u8; usize::try_from(entry.packed_size)?];
    file.read_exact(&mut raw)?;
    match entry.codec {
        InnoChunkCodec::Stored => Ok(raw),
        InnoChunkCodec::Zlib => {
            let mut z = ZlibDecoder::new(raw.as_slice());
            let mut out = Vec::new();
            z.by_ref()
                .take(MAX_7Z_UNPACK_BYTES as u64)
                .read_to_end(&mut out)?;
            Ok(out)
        }
        InnoChunkCodec::Deflate => {
            let mut d = DeflateDecoder::new(raw.as_slice());
            let mut out = Vec::new();
            d.by_ref()
                .take(MAX_7Z_UNPACK_BYTES as u64)
                .read_to_end(&mut out)?;
            Ok(out)
        }
        InnoChunkCodec::Lzma1 => {
            ensure!(raw.len() >= 5, "Inno LZMA1 stream truncated (< 5 bytes)");
            let p0 = raw[0];
            ensure!(p0 < 9 * 5 * 5, "Inno LZMA1 invalid properties byte");
            let lc = u32::from(p0 % 9);
            let lp = u32::from((p0 / 9) % 5);
            let pb = u32::from(p0 / 45);
            let unpack_len = usize::try_from(entry.unpacked_size)?;
            pbzx_xz::decode_raw_lzma(lc, lp, pb, &raw[5..], unpack_len)
                .map_err(|e| anyhow::anyhow!("Inno LZMA1 decode failed: {e}"))
        }
    }
}

fn scan_file_for_markers(
    file: &mut File,
    file_len: u64,
    start_off: u64,
) -> (Option<u64>, Option<u64>, Option<u64>, Option<&'static str>) {
    let mut nsis_off = None;
    let mut embedded_7z = None;
    let mut inno_off = None;
    let mut embedded_kind = None;
    let mut pos = start_off.min(file_len);
    let max_pos = start_off.saturating_add(128 * 1024 * 1024).min(file_len);
    let mut buf = vec![
        0u8;
        MAX_SCAN_WINDOW
            .min(max_pos.saturating_sub(pos) as usize)
            .max(1)
    ];
    while pos < max_pos {
        let to_read = (max_pos - pos).min(buf.len() as u64) as usize;
        if file.seek(SeekFrom::Start(pos)).is_err() {
            break;
        }
        if file.read_exact(&mut buf[..to_read]).is_err() {
            break;
        }
        let chunk = &buf[..to_read];
        if nsis_off.is_none()
            && let Some(rel) = find_bytes(chunk, NSIS_MAGIC)
        {
            nsis_off = Some(pos + rel as u64);
        }
        if embedded_7z.is_none()
            && let Some(rel) = find_bytes(chunk, SEVEN_Z_MAGIC)
        {
            embedded_7z = Some(pos + rel as u64);
            embedded_kind = Some("7z");
        }
        if inno_off.is_none()
            && let Some(rel) = find_bytes(chunk, INNO_BANNER_PREFIX)
                .or_else(|| find_bytes(chunk, b"Inno Setup Setup Data"))
        {
            inno_off = Some(pos + rel as u64);
            if embedded_7z.is_none() {
                embedded_kind = Some("inno_setup");
            }
        }
        if nsis_off.is_some() && embedded_7z.is_some() {
            break;
        }
        if to_read < 64 {
            break;
        }
        pos += (to_read - 32) as u64;
    }
    (nsis_off, embedded_7z, inno_off, embedded_kind)
}

impl VirtualDesktopContainer {
    /// Open and index a Windows setup installer (`.exe`, `.zip`, `.7z`, `.nupkg`) without
    /// dropping any live payload to disk.
    pub fn open(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
        let file_size = meta.len();
        ensure!(
            file_size <= MAX_INSTALLER_SCAN_BYTES,
            "installer ({file_size} bytes) exceeds 2 GiB limit"
        );
        let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        let head_len = file_size.min(64 * 1024) as usize;
        let mut head = vec![0u8; head_len];
        file.read_exact(&mut head)?;

        // Standalone 7z archive
        if head.starts_with(SEVEN_Z_MAGIC) {
            let sz = parse_7z_at(&mut file, file_size, 0)?;
            let entries = sz
                .files
                .iter()
                .map(|(nm, s, _)| InstallerEntry {
                    virtual_path: nm.clone(),
                    size: *s,
                    offset: 0,
                    method: "7z".to_owned(),
                })
                .collect();
            return Ok(Self {
                path: path.to_path_buf(),
                kind: InstallerKind::SevenZip,
                file_size,
                overlay_offset: None,
                embedded_archive_offset: Some(0),
                embedded_archive_kind: Some("7z".to_owned()),
                entries,
                seven_z: Some(sz),
                inno: None,
                inner_zip_member: None,
            });
        }

        // Direct Inno Setup `Setup.0` / `.bin` slice starting with `Inno Setup Setup Data`
        if head.starts_with(INNO_BANNER_PREFIX) || head.starts_with(b"Inno Setup Setup Data") {
            let inno_arch = parse_inno_setup_at(&mut file, file_size, 0)?;
            let entries = inno_arch
                .files
                .iter()
                .map(|f| InstallerEntry {
                    virtual_path: f.virtual_path.clone(),
                    size: f.unpacked_size,
                    offset: f.data_offset,
                    method: match f.codec {
                        InnoChunkCodec::Stored => "inno_stored".to_owned(),
                        InnoChunkCodec::Zlib => "inno_zlib".to_owned(),
                        InnoChunkCodec::Deflate => "inno_deflate".to_owned(),
                        InnoChunkCodec::Lzma1 => "inno_lzma1".to_owned(),
                    },
                })
                .collect();
            return Ok(Self {
                path: path.to_path_buf(),
                kind: InstallerKind::InnoSetup,
                file_size,
                overlay_offset: Some(0),
                embedded_archive_offset: Some(0),
                embedded_archive_kind: Some(inno_arch.version.clone()),
                entries,
                seven_z: None,
                inno: Some(inno_arch),
                inner_zip_member: None,
            });
        }

        // ZIP / Squirrel .nupkg wrapper
        if head.starts_with(b"PK\x03\x04") {
            let mut zip = ZipArchive::new(File::open(path)?)?;
            let mut entries = Vec::new();
            let mut inner_exe = None;
            let mut has_asar = false;
            for i in 0..zip.len().min(MAX_CONTAINER_ENTRIES) {
                let Ok(e) = zip.by_index_raw(i) else { continue };
                let Ok(nm) = e.name().map(|c| c.into_owned()) else {
                    continue;
                };
                let low = nm.to_ascii_lowercase();
                if low.ends_with(".asar") {
                    has_asar = true;
                }
                if inner_exe.is_none() && low.ends_with(".exe") && e.size() > 64 * 1024 {
                    inner_exe = Some(nm.clone());
                }
                entries.push(InstallerEntry {
                    virtual_path: nm,
                    size: e.size(),
                    offset: 0,
                    method: "zip".to_owned(),
                });
            }
            if has_asar {
                return Ok(Self {
                    path: path.to_path_buf(),
                    kind: InstallerKind::Squirrel,
                    file_size,
                    overlay_offset: None,
                    embedded_archive_offset: None,
                    embedded_archive_kind: Some("nupkg".to_owned()),
                    entries,
                    seven_z: None,
                    inno: None,
                    inner_zip_member: None,
                });
            }
            if let Some(exe_name) = inner_exe {
                let mut e = zip.by_name(&exe_name)?;
                let cap = e.size().min(128 * 1024 * 1024) as usize;
                let mut buf = Vec::with_capacity(cap.min(1024 * 1024));
                e.by_ref().take(cap as u64).read_to_end(&mut buf)?;
                let ov = read_pe_overlay_offset(&buf);
                let kind = if find_bytes(&buf, NSIS_MAGIC).is_some() {
                    InstallerKind::ZipWrappedNsis
                } else if find_bytes(&buf, SEVEN_Z_MAGIC).is_some() {
                    InstallerKind::ZipWrappedSevenZip
                } else if find_bytes(&buf, b"Inno Setup Setup Data").is_some() {
                    InstallerKind::ZipWrappedInno
                } else {
                    InstallerKind::ZipWrappedSquirrel
                };
                return Ok(Self {
                    path: path.to_path_buf(),
                    kind,
                    file_size,
                    overlay_offset: ov,
                    embedded_archive_offset: find_bytes(&buf, SEVEN_Z_MAGIC).map(|v| v as u64),
                    embedded_archive_kind: Some(exe_name.clone()),
                    entries,
                    seven_z: None,
                    inno: None,
                    inner_zip_member: Some(exe_name),
                });
            }
            bail!("ZIP archive does not contain an installer EXE or Squirrel ASAR");
        }

        // PE installer (.exe)
        let ov_off = read_pe_overlay_offset(&head);
        let scan_start = ov_off.unwrap_or(0);
        let (nsis_off, embedded_7z, inno_off, embedded_kind) =
            scan_file_for_markers(&mut file, file_size, scan_start);

        if let Some(sz_off) = embedded_7z {
            let sz_opt = parse_7z_at(&mut file, file_size, sz_off).ok();
            let entries = sz_opt
                .as_ref()
                .map(|sz| {
                    sz.files
                        .iter()
                        .map(|(nm, s, _)| InstallerEntry {
                            virtual_path: nm.clone(),
                            size: *s,
                            offset: sz_off,
                            method: "7z".to_owned(),
                        })
                        .collect()
                })
                .unwrap_or_default();
            let kind = if nsis_off.is_some() {
                InstallerKind::Nsis
            } else {
                InstallerKind::SevenZip
            };
            return Ok(Self {
                path: path.to_path_buf(),
                kind,
                file_size,
                overlay_offset: ov_off,
                embedded_archive_offset: Some(sz_off),
                embedded_archive_kind: Some("7z".to_owned()),
                entries,
                seven_z: sz_opt,
                inno: None,
                inner_zip_member: None,
            });
        }

        if let Some(no) = nsis_off {
            // Check for direct embedded ASAR inside NSIS payload as well.
            let mut entries = vec![InstallerEntry {
                virtual_path: "nsis_payload.bin".to_owned(),
                size: file_size.saturating_sub(no),
                offset: no,
                method: "nsis".to_owned(),
            }];
            let asar_hit = scan_for_asar_offset(&mut file, file_size, no);
            if let Some(ao) = asar_hit {
                entries.push(InstallerEntry {
                    virtual_path: "resources/app.asar".to_owned(),
                    size: file_size.saturating_sub(ao),
                    offset: ao,
                    method: "asar_carved".to_owned(),
                });
            }
            return Ok(Self {
                path: path.to_path_buf(),
                kind: InstallerKind::Nsis,
                file_size,
                overlay_offset: ov_off,
                embedded_archive_offset: asar_hit,
                embedded_archive_kind: asar_hit.map(|_| "asar".to_owned()),
                entries,
                seven_z: None,
                inno: None,
                inner_zip_member: None,
            });
        }

        if embedded_kind == Some("inno_setup") {
            let banner_off = inno_off.or(ov_off).unwrap_or(0);
            let inno_opt = parse_inno_setup_at(&mut file, file_size, banner_off).ok();
            let entries = inno_opt
                .as_ref()
                .map(|ia| {
                    ia.files
                        .iter()
                        .map(|f| InstallerEntry {
                            virtual_path: f.virtual_path.clone(),
                            size: f.unpacked_size,
                            offset: f.data_offset,
                            method: match f.codec {
                                InnoChunkCodec::Stored => "inno_stored".to_owned(),
                                InnoChunkCodec::Zlib => "inno_zlib".to_owned(),
                                InnoChunkCodec::Deflate => "inno_deflate".to_owned(),
                                InnoChunkCodec::Lzma1 => "inno_lzma1".to_owned(),
                            },
                        })
                        .collect()
                })
                .unwrap_or_default();
            return Ok(Self {
                path: path.to_path_buf(),
                kind: InstallerKind::InnoSetup,
                file_size,
                overlay_offset: ov_off,
                embedded_archive_offset: Some(banner_off),
                embedded_archive_kind: inno_opt
                    .as_ref()
                    .map(|ia| ia.version.clone())
                    .or_else(|| Some("inno_setup".to_owned())),
                entries,
                seven_z: None,
                inno: inno_opt,
                inner_zip_member: None,
            });
        }

        // Check Squirrel PE overlay ZIP
        if let Some(ov) = ov_off
            && ov + 4 <= file_size
        {
            file.seek(SeekFrom::Start(ov))?;
            let mut sig = [0u8; 4];
            if file.read_exact(&mut sig).is_ok() && &sig == b"PK\x03\x04" {
                return Ok(Self {
                    path: path.to_path_buf(),
                    kind: InstallerKind::Squirrel,
                    file_size,
                    overlay_offset: ov_off,
                    embedded_archive_offset: Some(ov),
                    embedded_archive_kind: Some("zip_overlay".to_owned()),
                    entries: Vec::new(),
                    seven_z: None,
                    inno: None,
                    inner_zip_member: None,
                });
            }
        }

        bail!("file does not match NSIS, 7z, Squirrel, or Inno Setup installer formats")
    }

    pub fn probe_kind(path: &Path) -> Option<InstallerKind> {
        Self::open(path).ok().map(|c| c.kind)
    }

    /// Read a specific virtual member inside a 7z/Inno/ZIP installer container into RAM.
    pub fn read_entry(&self, virtual_path: &str) -> Result<Vec<u8>> {
        if let Some(ref sz) = self.seven_z {
            let (idx, (nm, _, fidx_opt)) = sz
                .files
                .iter()
                .enumerate()
                .find(|(_, (n, _, _))| {
                    n.eq_ignore_ascii_case(virtual_path) || n.ends_with(virtual_path)
                })
                .with_context(|| format!("7z entry '{virtual_path}' not found"))?;
            let _ = (idx, nm);
            let fidx = fidx_opt.context("7z entry is empty/directory")?;
            let folder = sz.folders.get(fidx).context("7z folder missing")?;
            let mut file = File::open(&self.path)?;
            return read_and_decompress_7z_folder(&mut file, folder);
        }
        if let Some(ref inno) = self.inno {
            ensure!(
                !inno.encrypted,
                "Inno Setup archive is encrypted/password-protected"
            );
            let hit = inno
                .files
                .iter()
                .find(|e| {
                    e.virtual_path.eq_ignore_ascii_case(virtual_path)
                        || e.virtual_path.ends_with(virtual_path)
                })
                .with_context(|| format!("Inno Setup entry '{virtual_path}' not found"))?;
            let mut file = File::open(&self.path)?;
            return decompress_inno_entry(&mut file, hit);
        }
        if matches!(
            self.kind,
            InstallerKind::Squirrel
                | InstallerKind::ZipWrappedNsis
                | InstallerKind::ZipWrappedSevenZip
                | InstallerKind::ZipWrappedInno
                | InstallerKind::ZipWrappedSquirrel
        ) {
            let mut zip = ZipArchive::new(File::open(&self.path)?)?;
            let mut e = zip.by_name(virtual_path)?;
            ensure!(
                e.size() <= MAX_7Z_UNPACK_BYTES as u64,
                "ZIP member exceeds unpack cap"
            );
            if e.compressed_size() > 0
                && e.size() > e.compressed_size().saturating_mul(MAX_ZIP_RATIO)
                && e.size() > 1024 * 1024
            {
                bail!("ZIP compression ratio exceeds 100:1 bomb limit");
            }
            let mut buf = Vec::with_capacity(e.size().min(16 * 1024 * 1024) as usize);
            e.read_to_end(&mut buf)?;
            return Ok(buf);
        }
        bail!(
            "entry extraction unsupported for installer kind {}",
            self.kind.as_str()
        )
    }

    pub fn extract_to_dir(&self, out_dir: &Path) -> Result<Vec<String>> {
        fs::create_dir_all(out_dir)?;
        let mut written = Vec::new();
        if let Some(ref sz) = self.seven_z {
            let mut file = File::open(&self.path)?;
            for (nm, _, fidx_opt) in &sz.files {
                let Some(fidx) = fidx_opt else { continue };
                let Some(folder) = sz.folders.get(*fidx) else {
                    continue;
                };
                if folder.pack_size > MAX_7Z_UNPACK_BYTES as u64 {
                    continue;
                }
                let decoded = read_and_decompress_7z_folder(&mut file, folder)?;
                let rel = sanitize_rel_path(nm);
                let dst = out_dir.join(&rel);
                if let Some(p) = dst.parent() {
                    fs::create_dir_all(p)?;
                }
                fs::write(&dst, decoded)?;
                written.push(rel.to_string_lossy().replace('\\', "/"));
            }
        } else if let Some(ref inno) = self.inno
            && !inno.encrypted
            && !inno.files.is_empty()
        {
            let mut file = File::open(&self.path)?;
            let mut total = 0usize;
            for entry in &inno.files {
                let decoded = decompress_inno_entry(&mut file, entry)?;
                if total.saturating_add(decoded.len()) > MAX_7Z_UNPACK_BYTES {
                    break;
                }
                total += decoded.len();
                let rel = sanitize_rel_path(&entry.virtual_path);
                let dst = out_dir.join(&rel);
                if let Some(p) = dst.parent() {
                    fs::create_dir_all(p)?;
                }
                fs::write(&dst, decoded)?;
                written.push(rel.to_string_lossy().replace('\\', "/"));
            }
        } else if let Some(ref inner_exe) = self.inner_zip_member {
            let data = self.read_entry(inner_exe)?;
            let rel = sanitize_rel_path(inner_exe);
            let dst = out_dir.join(&rel);
            fs::write(&dst, data)?;
            written.push(rel.to_string_lossy().replace('\\', "/"));
        } else if self.kind == InstallerKind::Squirrel {
            let mut zip = ZipArchive::new(File::open(&self.path)?)?;
            let mut total = 0u64;
            for i in 0..zip.len().min(MAX_CONTAINER_ENTRIES) {
                let Ok(mut e) = zip.by_index(i) else { continue };
                if e.is_dir() {
                    continue;
                }
                if total.saturating_add(e.size()) > MAX_7Z_UNPACK_BYTES as u64 {
                    break;
                }
                let Ok(nm) = e.name().map(|c| c.into_owned()) else {
                    continue;
                };
                let mut buf = Vec::new();
                e.read_to_end(&mut buf)?;
                let rel = sanitize_rel_path(&nm);
                let dst = out_dir.join(&rel);
                if let Some(p) = dst.parent() {
                    fs::create_dir_all(p)?;
                }
                fs::write(&dst, &buf)?;
                total = total.saturating_add(buf.len() as u64);
                written.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
        Ok(written)
    }

    pub fn to_report(
        &self,
        extracted_count: usize,
        written_files: Vec<String>,
    ) -> DesktopInstallerReport {
        let inno_encrypted = self.inno.as_ref().is_some_and(|ia| ia.encrypted);
        let status = match self.kind {
            InstallerKind::InnoSetup if inno_encrypted || self.entries.is_empty() => "partial",
            _ if self.entries.is_empty() => "partial",
            _ => "complete",
        };
        let message = match self.kind {
            InstallerKind::InnoSetup if inno_encrypted => Some(
                "Inno Setup archive is password-protected/encrypted; reported as partial"
                    .to_owned(),
            ),
            InstallerKind::InnoSetup if self.entries.is_empty() => Some(
                "Inno Setup banner detected; proprietary/encrypted Inno chunks are reported as partial"
                    .to_owned(),
            ),
            _ => None,
        };
        DesktopInstallerReport {
            status,
            kind: self.kind,
            file_size: self.file_size,
            overlay_offset: self.overlay_offset,
            embedded_archive_offset: self.embedded_archive_offset,
            embedded_archive_kind: self.embedded_archive_kind.clone(),
            entry_count: self.entries.len(),
            extracted_count,
            entries: self.entries.clone(),
            written_files,
            message,
        }
    }
}

fn scan_for_asar_offset(file: &mut File, file_len: u64, start_off: u64) -> Option<u64> {
    let mut pos = start_off;
    let end = start_off.saturating_add(64 * 1024 * 1024).min(file_len);
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    while pos < end {
        let n = (end - pos).min(buf.len() as u64) as usize;
        file.seek(SeekFrom::Start(pos)).ok()?;
        file.read_exact(&mut buf[..n]).ok()?;
        if let Some(rel) = find_bytes(&buf[..n], b"{\"files\"")
            && rel >= 16
        {
            let cand = &buf[rel - 16..rel + 8.min(n - rel)];
            if crate::asar::has_magic(cand) {
                return Some(pos + (rel - 16) as u64);
            }
        }
        if n < 64 {
            break;
        }
        pos += (n - 32) as u64;
    }
    None
}

fn sanitize_rel_path(raw: &str) -> PathBuf {
    let norm = raw.replace('\\', "/");
    let mut out = PathBuf::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        let clean: String = seg
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@' | '$') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if !clean.is_empty()
            && Path::new(&clean)
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
        {
            out.push(clean);
        }
    }
    if out.as_os_str().is_empty() {
        out.push("payload.bin");
    }
    out
}

pub fn inspect_or_unpack_installer(
    path: &Path,
    out_dir: Option<&Path>,
    list_only: bool,
) -> Result<DesktopInstallerReport> {
    let vc = VirtualDesktopContainer::open(path)?;
    if !list_only && let Some(dir) = out_dir {
        let written = vc.extract_to_dir(dir)?;
        let cnt = written.len();
        return Ok(vc.to_report(cnt, written));
    }
    Ok(vc.to_report(0, Vec::new()))
}

/// Fuzz-safe in-memory probe for `fuzz_desktop_installer`.
pub fn fuzz_probe_installer_bytes(bytes: &[u8]) {
    if bytes.len() > 2 * 1024 * 1024 {
        return;
    }
    let _ = read_pe_overlay_offset(bytes);
    let mut p = 0usize;
    let _ = read_7z_varu64(bytes, &mut p);
    let _ = parse_7z_streams_info(bytes, &mut p, 0, 32);
    if bytes.starts_with(SEVEN_Z_MAGIC) {
        let mut copy = bytes.to_vec();
        decode_bcj_x86(&mut copy);
    }
    if bytes.len() >= 16 {
        let q = bytes.len() / 4;
        let _ = decode_bcj2(
            &bytes[..q],
            &bytes[q..2 * q],
            &bytes[2 * q..3 * q],
            &bytes[3 * q..],
            (q * 2).min(4096),
        );
    }
    if find_bytes(&bytes[..bytes.len().min(512)], b"Inno Setup Setup Data").is_some() {
        let _ = parse_inno_setup_bytes(bytes, 0);
    }
    let _ = Cursor::new(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write as _;

    #[test]
    fn bcj2_four_stream_decoder_reconstructs_x86_call_and_jump_targets() {
        let main = [0x55u8, 0xE8, 0xE9, 0xC3];
        let call = 0x0000_1006u32.to_be_bytes();
        let jump = 0x0000_200Bu32.to_be_bytes();
        let rc = [0x00u8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        let out = decode_bcj2(&main, &call, &jump, &rc, 12).expect("decode bcj2");
        assert_eq!(
            out,
            vec![
                0x55,
                0xE8, 0x00, 0x10, 0x00, 0x00,
                0xE9, 0x00, 0x20, 0x00, 0x00,
                0xC3,
            ]
        );
    }

    #[test]
    fn seven_z_bcj2_multi_stream_archive_unpacks_in_ram() {
        let main = [0x90u8, 0xE8, 0xC3];
        let call = 0x0000_0406u32.to_be_bytes();
        let jump: [u8; 0] = [];
        let rc = [0x00u8, 0xFF, 0xFF, 0xFF, 0xFF];
        let mut packed_data = Vec::new();
        packed_data.extend_from_slice(&main);
        packed_data.extend_from_slice(&call);
        packed_data.extend_from_slice(&jump);
        packed_data.extend_from_slice(&rc);

        let mut name_body = vec![0u8];
        for ch in "app.exe".encode_utf16() {
            name_body.extend_from_slice(&ch.to_le_bytes());
        }
        name_body.extend_from_slice(&[0, 0]);

        let mut hdr = vec![
            0x01, 0x04, 0x06, 0x00, 0x04, 0x09, 3, 4, 0, 5, 0x00, 0x07, 0x0b, 0x01, 0x00, 0x01,
            0x14, 0x03, 0x03, 0x01, 0x1b, 0x04, 0x01, 0x00, 0x01, 0x02, 0x03, 0x0c, 0x07, 0x00,
            0x00, 0x05, 0x01, 0x11, name_body.len() as u8,
        ];
        hdr.extend_from_slice(&name_body);
        hdr.extend_from_slice(&[0x00, 0x00]);

        let next_hdr_off = packed_data.len() as u64;
        let next_hdr_sz = hdr.len() as u64;
        let next_hdr_crc = crc32(&hdr);
        let mut start_tail = [0u8; 20];
        start_tail[0..8].copy_from_slice(&next_hdr_off.to_le_bytes());
        start_tail[8..16].copy_from_slice(&next_hdr_sz.to_le_bytes());
        start_tail[16..20].copy_from_slice(&next_hdr_crc.to_le_bytes());
        let start_crc = crc32(&start_tail);

        let mut archive = Vec::new();
        archive.extend_from_slice(SEVEN_Z_MAGIC);
        archive.extend_from_slice(&[0x00, 0x04]);
        archive.extend_from_slice(&start_crc.to_le_bytes());
        archive.extend_from_slice(&start_tail);
        archive.extend_from_slice(&packed_data);
        archive.extend_from_slice(&hdr);

        let td = crate::oss_resolver::create_scoped_temp_dir("bcj2_7z_test").unwrap();
        let p = td.path().join("setup.7z");
        fs::write(&p, &archive).unwrap();

        let vc = VirtualDesktopContainer::open(&p).expect("open 7z bcj2");
        assert_eq!(vc.entries.len(), 1);
        assert_eq!(vc.entries[0].virtual_path, "app.exe");
        let unpacked = vc.read_entry("app.exe").expect("unpack bcj2 entry");
        assert_eq!(unpacked, vec![0x90, 0xE8, 0x00, 0x04, 0x00, 0x00, 0xC3]);
    }

    #[test]
    fn inno_setup_unencrypted_zlib_extracts_complete_and_encrypted_stays_partial() {
        let mut banner = [0u8; 64];
        let b_str = b"Inno Setup Setup Data (6.2.2)";
        banner[..b_str.len()].copy_from_slice(b_str);

        let hdr_plain = b"AppName=SyntheticDesktop\0{app}\\resources\\main.js\0";
        let mut z_hdr_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        z_hdr_enc.write_all(hdr_plain).unwrap();
        let z_hdr = z_hdr_enc.finish().unwrap();

        let mut ov = Vec::new();
        ov.extend_from_slice(&banner);
        ov.extend_from_slice(&0u32.to_le_bytes());
        ov.push(1);
        ov.extend_from_slice(&crc32(&z_hdr).to_le_bytes());
        ov.extend_from_slice(&z_hdr);

        let file_body = b"export const BOOT = 'inno_unpacked_ok';\n";
        let mut z_file_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        z_file_enc.write_all(file_body).unwrap();
        let z_file = z_file_enc.finish().unwrap();
        ov.extend_from_slice(INNO_STREAM_ZLIB_MAGIC);
        ov.extend_from_slice(&(z_file.len() as u32).to_le_bytes());
        ov.extend_from_slice(&(file_body.len() as u32).to_le_bytes());
        ov.extend_from_slice(&z_file);

        let td = crate::oss_resolver::create_scoped_temp_dir("inno_test").unwrap();
        let p = td.path().join("inno_unencrypted.bin");
        fs::write(&p, &ov).unwrap();

        let out_dir = td.path().join("unpacked");
        let rep = inspect_or_unpack_installer(&p, Some(&out_dir), false).expect("unpack inno");
        assert_eq!(rep.status, "complete");
        assert_eq!(rep.extracted_count, 1);
        assert_eq!(rep.entries[0].virtual_path, "resources/main.js");
        let disk_bytes = fs::read(out_dir.join("resources/main.js")).unwrap();
        assert_eq!(disk_bytes, file_body);

        let mut enc_ov = Vec::new();
        enc_ov.extend_from_slice(&banner);
        enc_ov.extend_from_slice(&0u32.to_le_bytes());
        enc_ov.push(0x81);
        enc_ov.extend_from_slice(b"ENCRYPTED_PAYLOAD");
        let p_enc = td.path().join("inno_encrypted.bin");
        fs::write(&p_enc, &enc_ov).unwrap();
        let rep_enc = inspect_or_unpack_installer(&p_enc, None, true).expect("inspect enc inno");
        assert_eq!(rep_enc.status, "partial");
        assert!(rep_enc.message.as_deref().unwrap_or("").contains("partial"));
    }
}

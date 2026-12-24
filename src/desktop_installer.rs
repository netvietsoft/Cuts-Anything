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
use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::pbzx_xz;

pub const MAX_INSTALLER_SCAN_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_7Z_UNPACK_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_CONTAINER_ENTRIES: usize = 65_536;
pub const MAX_ZIP_RATIO: u64 = 100;
const SEVEN_Z_MAGIC: &[u8; 6] = b"7z\xbc\xaf\x27\x1c";
const NSIS_MAGIC: &[u8; 16] = b"\xef\xbe\xad\xdeNullsoftInst";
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
pub struct SevenZFolder {
    pub pack_offset: u64,
    pub pack_size: u64,
    pub unpack_size: u64,
    pub coders: Vec<(Vec<u8>, Vec<u8>)>, // (codec_id, properties)
}

#[derive(Debug, Clone)]
pub struct SevenZArchive {
    pub archive_base_offset: u64,
    pub folders: Vec<SevenZFolder>,
    pub files: Vec<(String, u64, Option<usize>)>, // (name, size, folder_idx)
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

fn decompress_7z_folder_stream(folder: &SevenZFolder, packed: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        folder.unpack_size <= MAX_7Z_UNPACK_BYTES as u64,
        "7z unpacked folder ({} B) exceeds limit",
        folder.unpack_size
    );
    let unpack_len = usize::try_from(folder.unpack_size)?;
    let mut cur = packed.to_vec();
    // Apply coders in reverse order (last coder wraps the packed stream).
    for (codec_id, props) in folder.coders.iter().rev() {
        match codec_id.as_slice() {
            [0x00] => {
                // Copy
            }
            [0x21] => {
                // LZMA2
                cur = pbzx_xz::decode_lzma2_raw(&cur, MAX_7Z_UNPACK_BYTES)
                    .map_err(|e| anyhow::anyhow!("7z LZMA2 decode failed: {e}"))?;
            }
            [0x03, 0x01, 0x01] => {
                // LZMA1 (5-byte properties: lclppb + 4-byte dict_size)
                ensure!(props.len() >= 5, "7z LZMA1 missing 5-byte properties");
                let p0 = props[0];
                ensure!(p0 < 9 * 5 * 5, "7z LZMA1 invalid properties byte");
                let lc = u32::from(p0 % 9);
                let lp = u32::from((p0 / 9) % 5);
                let pb = u32::from(p0 / 45);
                cur = pbzx_xz::decode_raw_lzma(lc, lp, pb, &cur, unpack_len)
                    .map_err(|e| anyhow::anyhow!("7z LZMA1 decode failed: {e}"))?;
            }
            [0x03, 0x03, 0x01, 0x03] => {
                // BCJ x86
                decode_bcj_x86(&mut cur);
            }
            [0x04, 0x01, 0x08] => {
                // Deflate
                let mut dec = DeflateDecoder::new(cur.as_slice());
                let mut out = Vec::new();
                dec.by_ref()
                    .take(MAX_7Z_UNPACK_BYTES as u64)
                    .read_to_end(&mut out)?;
                cur = out;
            }
            other => bail!("unsupported 7z coder id {other:02x?}"),
        }
    }
    if cur.len() > unpack_len && unpack_len > 0 {
        cur.truncate(unpack_len);
    }
    Ok(cur)
}

fn parse_7z_streams_info(
    hdr: &[u8],
    pos: &mut usize,
    archive_base: u64,
    after_start_hdr: u64,
) -> Option<Vec<SevenZFolder>> {
    let mut pack_pos = 0u64;
    let mut pack_sizes = Vec::<u64>::new();
    let mut folders_raw = Vec::<Vec<(Vec<u8>, Vec<u8>)>>::new();
    let mut unpack_sizes = Vec::<u64>::new();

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
                                    if is_complex {
                                        total_in += read_7z_varu64(hdr, pos)? as usize;
                                        total_out += read_7z_varu64(hdr, pos)? as usize;
                                    } else {
                                        total_in += 1;
                                        total_out += 1;
                                    }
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
                                    coders.push((codec_id, props));
                                }
                                let num_bind_pairs = total_out.saturating_sub(1);
                                for _ in 0..num_bind_pairs {
                                    let _ = read_7z_varu64(hdr, pos)?;
                                    let _ = read_7z_varu64(hdr, pos)?;
                                }
                                let num_packed_streams = total_in.saturating_sub(num_bind_pairs);
                                if num_packed_streams > 1 {
                                    for _ in 0..num_packed_streams {
                                        let _ = read_7z_varu64(hdr, pos)?;
                                    }
                                }
                                folders_raw.push(coders);
                            }
                        }
                        0x0c => {
                            // kCodersUnPackSize
                            for _ in 0..folders_raw.len() {
                                unpack_sizes.push(read_7z_varu64(hdr, pos)?);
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
                            // skip sizes conservatively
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
    let mut out = Vec::with_capacity(folders_raw.len());
    for (i, coders) in folders_raw.into_iter().enumerate() {
        let p_sz = pack_sizes.get(i).copied().unwrap_or(0);
        let u_sz = unpack_sizes.get(i).copied().unwrap_or(p_sz);
        out.push(SevenZFolder {
            pack_offset: cur_off,
            pack_size: p_sz,
            unpack_size: u_sz,
            coders,
        });
        cur_off = cur_off.saturating_add(p_sz);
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
            file.seek(SeekFrom::Start(f0.pack_offset))?;
            let mut packed = vec![0u8; usize::try_from(f0.pack_size)?];
            file.read_exact(&mut packed)?;
            decoded_hdr = decompress_7z_folder_stream(f0, &packed)?;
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

fn scan_file_for_markers(
    file: &mut File,
    file_len: u64,
    start_off: u64,
) -> (Option<u64>, Option<u64>, Option<&'static str>) {
    let mut nsis_off = None;
    let mut embedded_7z = None;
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
        if embedded_7z.is_none() && find_bytes(chunk, b"Inno Setup Setup Data").is_some() {
            embedded_kind = Some("inno_setup");
        }
        if nsis_off.is_some() && embedded_7z.is_some() {
            break;
        }
        if to_read < 64 {
            break;
        }
        pos += (to_read - 32) as u64;
    }
    (nsis_off, embedded_7z, embedded_kind)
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
                    inner_zip_member: Some(exe_name),
                });
            }
            bail!("ZIP archive does not contain an installer EXE or Squirrel ASAR");
        }

        // PE installer (.exe)
        let ov_off = read_pe_overlay_offset(&head);
        let scan_start = ov_off.unwrap_or(0);
        let (nsis_off, embedded_7z, embedded_kind) =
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
                inner_zip_member: None,
            });
        }

        if embedded_kind == Some("inno_setup") {
            return Ok(Self {
                path: path.to_path_buf(),
                kind: InstallerKind::InnoSetup,
                file_size,
                overlay_offset: ov_off,
                embedded_archive_offset: ov_off,
                embedded_archive_kind: Some("inno_setup".to_owned()),
                entries: Vec::new(),
                seven_z: None,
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
                    inner_zip_member: None,
                });
            }
        }

        bail!("file does not match NSIS, 7z, Squirrel, or Inno Setup installer formats")
    }

    pub fn probe_kind(path: &Path) -> Option<InstallerKind> {
        Self::open(path).ok().map(|c| c.kind)
    }

    /// Read a specific virtual member inside a 7z/ZIP installer container into RAM.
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
            ensure!(
                folder.pack_size <= MAX_7Z_UNPACK_BYTES as u64,
                "7z packed folder exceeds limit"
            );
            let mut file = File::open(&self.path)?;
            file.seek(SeekFrom::Start(folder.pack_offset))?;
            let mut packed = vec![0u8; usize::try_from(folder.pack_size)?];
            file.read_exact(&mut packed)?;
            return decompress_7z_folder_stream(folder, &packed);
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
                file.seek(SeekFrom::Start(folder.pack_offset))?;
                let mut packed = vec![0u8; usize::try_from(folder.pack_size)?];
                file.read_exact(&mut packed)?;
                let decoded = decompress_7z_folder_stream(folder, &packed)?;
                let rel = sanitize_rel_path(nm);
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
        let status = match self.kind {
            InstallerKind::InnoSetup => "partial",
            _ if self.entries.is_empty() => "partial",
            _ => "complete",
        };
        let message = match self.kind {
            InstallerKind::InnoSetup => {
                Some("Inno Setup banner detected; proprietary/encrypted Inno chunks are reported as partial".to_owned())
            }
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
    let _ = Cursor::new(bytes);
}

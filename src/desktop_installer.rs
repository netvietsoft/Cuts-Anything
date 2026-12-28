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
pub const MAX_CONTAINER_ENTRIES: usize = 131_072;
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
    WixBurn,
    Msi,
    Cab,
    RarSfx,
    ZlibOverlay,
    PeZipOverlay,
    InstallShield,
    SpreadsheetWrapper,
    PeRsrcPayload,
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
            Self::WixBurn => "wix_burn",
            Self::Msi => "msi",
            Self::Cab => "cab",
            Self::RarSfx => "rar_sfx",
            Self::ZlibOverlay => "zlib_overlay",
            Self::PeZipOverlay => "pe_zip_overlay",
            Self::InstallShield => "install_shield",
            Self::SpreadsheetWrapper => "spreadsheet_wrapper",
            Self::PeRsrcPayload => "pe_rsrc_payload",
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
    pub props: Vec<u8>,
    pub num_in: usize,
    pub num_out: usize,
}

#[derive(Debug, Clone)]
pub struct SevenZFolder {
    pub pack_offset: u64,
    pub pack_size: u64,
    pub unpack_size: u64,
    pub coders: Vec<SevenZCoder>,
    pub bind_pairs: Vec<(usize, usize)>,
    pub packed_indices: Vec<usize>,
    pub pack_offsets: Vec<u64>,
    pub pack_sizes: Vec<u64>,
    pub coder_unpack_sizes: Vec<u64>,
    pub has_crc: bool,
    pub encrypted: bool,
}

#[derive(Debug, Clone)]
pub struct SevenZArchive {
    pub archive_base_offset: u64,
    pub folders: Vec<SevenZFolder>,
    /// `(name, exact_file_size, Option<(folder_idx, offset_in_folder)>)`
    pub files: Vec<(String, u64, Option<(usize, u64)>)>,
    pub encrypted: bool,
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
    status_override: Option<&'static str>,
    note: Option<String>,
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

fn read_pe_security_dir_offset(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < 0x100 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(bytes.get(0x3c..0x40)?.try_into().ok()?) as usize;
    if bytes.get(e_lfanew..e_lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let opt = e_lfanew.checked_add(24)?;
    let magic = u16::from_le_bytes(bytes.get(opt..opt + 2)?.try_into().ok()?);
    let dd_off = opt.checked_add(if magic == 0x20b { 112 } else { 96 })?;
    let cert_rva = u32::from_le_bytes(bytes.get(dd_off + 32..dd_off + 36)?.try_into().ok()?) as u64;
    let cert_sz = u32::from_le_bytes(bytes.get(dd_off + 36..dd_off + 40)?.try_into().ok()?) as u64;
    (cert_rva > 0 && cert_sz > 0).then_some(cert_rva)
}

fn read_pe_rsrc_range(bytes: &[u8]) -> Option<(u64, u64)> {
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
    let sec_start = e_lfanew.checked_add(24)?.checked_add(opt_size)?;
    for i in 0..num_sections.min(96) {
        let off = sec_start.checked_add(i * 40)?;
        let nm = bytes.get(off..off + 8)?;
        if nm.starts_with(b".rsrc") {
            let raw_size =
                u32::from_le_bytes(bytes.get(off + 16..off + 20)?.try_into().ok()?) as u64;
            let raw_ptr =
                u32::from_le_bytes(bytes.get(off + 20..off + 24)?.try_into().ok()?) as u64;
            if raw_size >= 64 {
                return Some((raw_ptr, raw_size));
            }
        }
    }
    None
}

/// Slice-backed `Read + Seek` so PE+ZIP overlays never feed the MZ prefix to `ZipArchive`.
struct FileSliceReader {
    file: File,
    base: u64,
    len: u64,
    pos: u64,
}

impl FileSliceReader {
    fn new(file: File, base: u64, len: u64) -> Self {
        Self {
            file,
            base,
            len,
            pos: 0,
        }
    }
}

impl Read for FileSliceReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let max = (self.len - self.pos).min(buf.len() as u64) as usize;
        self.file.seek(SeekFrom::Start(self.base + self.pos))?;
        let n = self.file.read(&mut buf[..max])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for FileSliceReader {
    fn seek(&mut self, style: SeekFrom) -> std::io::Result<u64> {
        let next = match style {
            SeekFrom::Start(v) => v as i128,
            SeekFrom::End(v) => self.len as i128 + v as i128,
            SeekFrom::Current(v) => self.pos as i128 + v as i128,
        };
        if next < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek before slice start",
            ));
        }
        self.pos = (next as u64).min(self.len);
        Ok(self.pos)
    }
}

/// Pure safe-Rust 7-Zip `BCJ2` 4-stream inverse filter (`main`, `call`, `jump`, `range`).
pub fn decode_bcj2(
    main_buf: &[u8],
    call_buf: &[u8],
    jump_buf: &[u8],
    range_buf: &[u8],
    out_len: usize,
) -> Result<Vec<u8>> {
    ensure!(range_buf.len() >= 5, "BCJ2 range stream truncated");
    ensure!(out_len <= MAX_7Z_UNPACK_BYTES, "BCJ2 output exceeds cap");
    const K_TOP_VALUE: u32 = 1 << 24;
    const K_NUM_BIT_MODEL_TOTAL_BITS: u32 = 11;
    const K_BIT_MODEL_TOTAL: u32 = 1 << K_NUM_BIT_MODEL_TOTAL_BITS;
    const K_NUM_MOVE_BITS: u32 = 5;

    let mut range: u32 = 0xFFFF_FFFF;
    let mut code: u32 = 0;
    let mut r_pos = 0usize;
    for _ in 0..5 {
        code = (code << 8) | u32::from(*range_buf.get(r_pos).unwrap_or(&0));
        r_pos += 1;
    }
    let mut probs = [K_BIT_MODEL_TOTAL as u16 / 2; 256 + 2];
    let mut m_pos = 0usize;
    let mut c_pos = 0usize;
    let mut j_pos = 0usize;
    let mut prev_byte: u8 = 0;
    let mut out = Vec::with_capacity(out_len.min(main_buf.len().saturating_add(16)));

    while out.len() < out_len {
        let limit = out_len - out.len();
        let mut produced_special = false;
        let mut scan = 0usize;
        while scan < limit && m_pos + scan < main_buf.len() {
            let b = main_buf[m_pos + scan];
            if b == 0xE8 || b == 0xE9 {
                out.extend_from_slice(&main_buf[m_pos..m_pos + scan + 1]);
                prev_byte = b;
                m_pos += scan + 1;
                produced_special = true;
                break;
            }
            if b >= 0x80
                && b <= 0x8F
                && (if scan == 0 {
                    prev_byte
                } else {
                    main_buf[m_pos + scan - 1]
                }) == 0x0F
            {
                out.extend_from_slice(&main_buf[m_pos..m_pos + scan + 1]);
                prev_byte = b;
                m_pos += scan + 1;
                produced_special = true;
                break;
            }
            scan += 1;
        }
        if !produced_special {
            let take = scan.min(main_buf.len().saturating_sub(m_pos));
            out.extend_from_slice(&main_buf[m_pos..m_pos + take]);
            break;
        }
        let b = prev_byte;
        let p_idx = if b == 0xE8 {
            usize::from(if out.len() >= 2 {
                out[out.len() - 2]
            } else {
                0
            })
        } else if b == 0xE9 {
            256
        } else {
            257
        };
        let bound = (range >> K_NUM_BIT_MODEL_TOTAL_BITS) * u32::from(probs[p_idx]);
        if code < bound {
            range = bound;
            probs[p_idx] = probs[p_idx].wrapping_add(
                ((K_BIT_MODEL_TOTAL - u32::from(probs[p_idx])) >> K_NUM_MOVE_BITS) as u16,
            );
            if range < K_TOP_VALUE {
                range <<= 8;
                code = (code << 8) | u32::from(*range_buf.get(r_pos).unwrap_or(&0));
                r_pos += 1;
            }
        } else {
            range = range.wrapping_sub(bound);
            code = code.wrapping_sub(bound);
            probs[p_idx] = probs[p_idx].wrapping_sub(probs[p_idx] >> K_NUM_MOVE_BITS);
            if range < K_TOP_VALUE {
                range <<= 8;
                code = (code << 8) | u32::from(*range_buf.get(r_pos).unwrap_or(&0));
                r_pos += 1;
            }
            let src = if b == 0xE8 {
                let s = call_buf.get(c_pos..c_pos + 4).unwrap_or(&[0; 4]);
                c_pos += 4;
                s
            } else {
                let s = jump_buf.get(j_pos..j_pos + 4).unwrap_or(&[0; 4]);
                j_pos += 4;
                s
            };
            let abs_val = u32::from_be_bytes([src[0], src[1], src[2], src[3]]);
            let rel_val = abs_val.wrapping_sub((out.len() + 4) as u32);
            let rel_bytes = rel_val.to_le_bytes();
            let remain = out_len - out.len();
            out.extend_from_slice(&rel_bytes[..remain.min(4)]);
            prev_byte = rel_bytes[remain.min(4).saturating_sub(1)];
        }
    }
    Ok(out)
}

/// Strip Inno Setup `"zlb\x1a"` CRC32-framed 4 KiB chunks into a contiguous compressed stream.
pub fn strip_inno_crc_chunks(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 8 || &data[0..4] != b"zlb\x1a" {
        return None;
    }
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(data.len().min(4 * 1024 * 1024));
    while pos + 4 <= data.len() && out.len() < MAX_7Z_UNPACK_BYTES {
        let expected_crc =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4;
        let chunk_len = (data.len() - pos).min(4096);
        let chunk = &data[pos..pos + chunk_len];
        if crc32(chunk) != expected_crc {
            break;
        }
        out.extend_from_slice(chunk);
        pos += chunk_len;
        if chunk_len < 4096 {
            break;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Validate a 32-byte 7z `StartHeader` (`signature` + CRC32 over bytes 12..32)
/// so SFX code literals containing the 6-byte magic are skipped cleanly.
pub fn is_valid_7z_start_header(buf: &[u8]) -> bool {
    if buf.len() < 32 || &buf[0..6] != SEVEN_Z_MAGIC {
        return false;
    }
    let stored_crc = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    crc32(&buf[12..32]) == stored_crc
}

fn find_valid_7z_in_chunk(chunk: &[u8]) -> Option<usize> {
    let mut off = 0usize;
    while off + 32 <= chunk.len() {
        let Some(rel) = find_bytes(&chunk[off..], SEVEN_Z_MAGIC) else {
            break;
        };
        let abs = off + rel;
        if abs + 32 <= chunk.len() && is_valid_7z_start_header(&chunk[abs..abs + 32]) {
            return Some(abs);
        }
        off = abs + 6;
    }
    None
}

fn extract_inno_paths_from_hdr(
    hdr: &[u8],
    base_off: u64,
    method: &str,
    entries: &mut Vec<InstallerEntry>,
) {
    let prefixes = [
        "{app}\\",
        "{sys}\\",
        "{tmp}\\",
        "{cf}\\",
        "{pf}\\",
        "{win}\\",
        "{commonappdata}\\",
    ];
    let push_from_text = |text: &str, entries: &mut Vec<InstallerEntry>| {
        for prefix in prefixes {
            let mut p = 0usize;
            while let Some(r) = text[p..].find(prefix) {
                let s = p + r;
                let rest = &text[s..text.len().min(s + 160)];
                let end = rest
                    .find(|c: char| {
                        c.is_control() || matches!(c, '\0' | '"' | '<' | '>' | '?' | '*')
                    })
                    .unwrap_or(rest.len());
                let cand = rest[..end].trim();
                let norm = cand.replace('\\', "/");
                if cand.len() > prefix.len()
                    && entries.len() < 256
                    && !entries.iter().any(|e| e.virtual_path == norm)
                {
                    entries.push(InstallerEntry {
                        virtual_path: norm,
                        size: 0,
                        offset: base_off,
                        method: method.to_owned(),
                    });
                }
                p = s + end.max(prefix.len());
            }
        }
    };
    let utf8_text = String::from_utf8_lossy(hdr);
    push_from_text(&utf8_text, entries);
    // Decode UTF-16LE runs (both even- and odd-byte aligned) for Inno Unicode `Setup.0`.
    for align in [0usize, 1] {
        if hdr.len() <= align + 4 {
            continue;
        }
        let u16_iter = hdr[align..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]));
        let mut cur = Vec::new();
        for unit in u16_iter {
            if (0x20..0x7f).contains(&unit) {
                cur.push(unit as u8);
            } else if cur.len() >= 6 {
                if let Ok(s) = std::str::from_utf8(&cur)
                    && prefixes.iter().any(|pf| s.contains(pf))
                {
                    push_from_text(s, entries);
                }
                cur.clear();
            } else {
                cur.clear();
            }
        }
        if cur.len() >= 6
            && let Ok(s) = std::str::from_utf8(&cur)
            && prefixes.iter().any(|pf| s.contains(pf))
        {
            push_from_text(s, entries);
        }
    }
}

fn decode_inno_setup0_block(buf: &[u8], banner_rel: usize) -> Option<(Vec<u8>, bool)> {
    let hdr_pos = banner_rel.checked_add(64)?;
    if hdr_pos + 9 > buf.len() {
        return None;
    }
    let hdr_crc = u32::from_le_bytes([
        buf[hdr_pos],
        buf[hdr_pos + 1],
        buf[hdr_pos + 2],
        buf[hdr_pos + 3],
    ]);
    let stored_size = u32::from_le_bytes([
        buf[hdr_pos + 4],
        buf[hdr_pos + 5],
        buf[hdr_pos + 6],
        buf[hdr_pos + 7],
    ]) as usize;
    let compressed = buf[hdr_pos + 8] != 0;
    if crc32(&buf[hdr_pos + 4..hdr_pos + 9]) != hdr_crc
        || stored_size == 0
        || stored_size > 16 * 1024 * 1024
        || hdr_pos + 9 + stored_size > buf.len()
    {
        return None;
    }
    let end = hdr_pos + 9 + stored_size;
    let mut pos = hdr_pos + 9;
    let mut raw_stream = Vec::with_capacity(stored_size);
    while pos + 4 <= end {
        let ccrc = u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        pos += 4;
        let clen = (end - pos).min(4096);
        let chunk = &buf[pos..pos + clen];
        if crc32(chunk) != ccrc {
            return None;
        }
        raw_stream.extend_from_slice(chunk);
        pos += clen;
    }
    if !compressed {
        return Some((raw_stream, false));
    }
    if raw_stream.len() >= 6 && raw_stream[0] < 225 {
        let p0 = raw_stream[0];
        let lc = u32::from(p0 % 9);
        let lp = u32::from((p0 / 9) % 5);
        let pb = u32::from(p0 / 45);
        if let Ok(hdr) =
            pbzx_xz::decode_raw_lzma_stream(lc, lp, pb, &raw_stream[5..], 8 * 1024 * 1024)
        {
            return Some((hdr, false));
        }
    }
    let mut dec = flate2::read::ZlibDecoder::new(raw_stream.as_slice());
    let mut out = Vec::new();
    if dec
        .by_ref()
        .take(8 * 1024 * 1024)
        .read_to_end(&mut out)
        .is_ok()
        && !out.is_empty()
    {
        return Some((out, false));
    }
    Some((Vec::new(), true))
}

fn find_last_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let mut pos = 0usize;
    let mut last = None;
    while let Some(rel) = find_bytes(&haystack[pos..], needle) {
        last = Some(pos + rel);
        pos += rel + 1;
    }
    last
}

fn parse_inno_header_entries(
    file: &mut File,
    file_len: u64,
    start_off: u64,
    _password: Option<&str>,
) -> (Vec<InstallerEntry>, bool, Option<String>) {
    let mut entries = Vec::new();
    let mut encrypted = false;
    let mut banner = None;
    // Search both from `start_off` (up to 16 MiB) and the tail 16 MiB for the LAST `Setup.0` header.
    let windows: Vec<(u64, usize)> = if file_len <= 16 * 1024 * 1024 {
        vec![(0, file_len as usize)]
    } else {
        let mut ws = Vec::new();
        let head_off = start_off.min(file_len);
        let head_len = (file_len - head_off).min(16 * 1024 * 1024) as usize;
        if head_len > 0 {
            ws.push((head_off, head_len));
        }
        let tail_off = file_len.saturating_sub(16 * 1024 * 1024);
        if tail_off > head_off {
            ws.push((tail_off, (file_len - tail_off) as usize));
        }
        ws
    };

    for (w_off, w_len) in windows.iter().rev() {
        let mut buf = vec![0u8; *w_len];
        if file.seek(SeekFrom::Start(*w_off)).is_err() || file.read_exact(&mut buf).is_err() {
            continue;
        }
        if let Some(rel) = find_last_bytes(&buf, b"Inno Setup Setup Data (") {
            let end = buf[rel..buf.len().min(rel + 96)]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(48.min(buf.len() - rel));
            if banner.is_none() {
                banner = Some(String::from_utf8_lossy(&buf[rel..rel + end]).into_owned());
            }
            if let Some((hdr, enc)) = decode_inno_setup0_block(&buf, rel) {
                if enc {
                    encrypted = true;
                } else {
                    if hdr.windows(11).any(|w| w == b"shEncrypted") {
                        encrypted = true;
                    }
                    extract_inno_paths_from_hdr(
                        &hdr,
                        *w_off + rel as u64,
                        "inno_setup0",
                        &mut entries,
                    );
                    if !entries.is_empty() || encrypted {
                        return (entries, encrypted, banner);
                    }
                }
            }
        }
        if entries.is_empty()
            && let Some(z_rel) = find_bytes(&buf, b"zlb\x1a")
            && let Some(inner) = strip_inno_crc_chunks(&buf[z_rel..])
        {
            let decoded = if inner.first().is_some_and(|&b| b < 225) && inner.len() >= 14 {
                let p0 = inner[0];
                let lc = u32::from(p0 % 9);
                let lp = u32::from((p0 / 9) % 5);
                let pb = u32::from(p0 / 45);
                pbzx_xz::decode_raw_lzma_stream(lc, lp, pb, &inner[5..], 8 * 1024 * 1024).ok()
            } else {
                let mut d = flate2::read::ZlibDecoder::new(inner.as_slice());
                let mut o = Vec::new();
                d.by_ref()
                    .take(8 * 1024 * 1024)
                    .read_to_end(&mut o)
                    .ok()
                    .map(|_| o)
            };
            if let Some(hdr) = decoded {
                extract_inno_paths_from_hdr(&hdr, *w_off + z_rel as u64, "inno_zlb", &mut entries);
                if hdr.windows(11).any(|w| w == b"shEncrypted") {
                    encrypted = true;
                }
                if !entries.is_empty() || encrypted {
                    return (entries, encrypted, banner);
                }
            } else if inner.len() > 256 {
                encrypted = true;
            }
        }
    }
    (entries, encrypted, banner)
}

fn decompress_nsis_chunk(raw: &[u8], expected: usize) -> Option<Vec<u8>> {
    if raw.is_empty() {
        return None;
    }
    if raw.len() >= 6 && raw[0] < 225 {
        let p0 = raw[0];
        let lc = u32::from(p0 % 9);
        let lp = u32::from((p0 / 9) % 5);
        let pb = u32::from(p0 / 45);
        if let Ok(d) = pbzx_xz::decode_raw_lzma_stream(lc, lp, pb, &raw[5..], expected)
            && !d.is_empty()
        {
            return Some(d);
        }
    }
    if raw.starts_with(b"BZh")
        && let Ok(d) = crate::game_formats::decode_bzip2(raw, expected)
    {
        return Some(d);
    }
    let mut dec = DeflateDecoder::new(raw);
    let mut out = Vec::new();
    if dec
        .by_ref()
        .take(expected as u64)
        .read_to_end(&mut out)
        .is_ok()
        && !out.is_empty()
    {
        return Some(out);
    }
    None
}

fn extract_file_names_utf16_and_ascii(hdr_bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let is_target_file = |s: &str| -> bool {
        let low = s.to_ascii_lowercase();
        let has_ext = [
            ".exe", ".dll", ".sys", ".json", ".asar", ".ini", ".7z", ".zip", ".pak", ".node",
            ".dat", ".txt", ".xml", ".png", ".ico",
        ]
        .iter()
        .any(|ext| low.ends_with(ext));
        (4..=180).contains(&low.len())
            && has_ext
            && !low.contains('*')
            && !low.contains('?')
            && !low.contains("  ")
    };
    let normalize_nsis_prefix = |raw: &str| -> String {
        let cleaned = raw
            .trim_matches(['\0', ' '])
            .replace('\u{0003}', "$INSTDIR/")
            .replace('\u{0002}', "$TEMP/")
            .replace('\u{0001}', "$PLUGINSDIR/")
            .replace('\\', "/");
        cleaned.trim_start_matches('/').to_owned()
    };
    let mut push_unique = |s: &str| {
        let norm = normalize_nsis_prefix(s);
        if is_target_file(&norm) && out.len() < 512 && !out.iter().any(|x| x == &norm) {
            out.push(norm);
        }
    };
    // UTF-16LE (both even and odd alignments) for Unicode NSIS-3, preserving single spaces and NSIS var prefixes.
    for align in [0usize, 1] {
        if hdr_bytes.len() <= align + 4 {
            continue;
        }
        let mut cur = Vec::new();
        let mut iter = hdr_bytes[align..].chunks_exact(2);
        while let Some(c) = iter.next() {
            let u = u16::from_le_bytes([c[0], c[1]]);
            if (0x01..=0x04).contains(&u) {
                // Skip NSIS variable reference code-unit immediately following control prefix.
                let _ = iter.next();
                cur.push(u as u8);
            } else if (0x20..0x7f).contains(&u) {
                cur.push(u as u8);
            } else {
                if cur.len() >= 4
                    && let Ok(s) = std::str::from_utf8(&cur)
                {
                    push_unique(s);
                }
                cur.clear();
            }
        }
        if cur.len() >= 4
            && let Ok(s) = std::str::from_utf8(&cur)
        {
            push_unique(s);
        }
    }
    // ASCII fallback for ANSI NSIS.
    let mut cur = Vec::new();
    for &b in hdr_bytes {
        if b == 0 {
            if cur.len() >= 4
                && let Ok(s) = std::str::from_utf8(&cur)
            {
                push_unique(s);
            }
            cur.clear();
        } else if (0x20..=0x7E).contains(&b) {
            cur.push(b);
        } else {
            cur.clear();
        }
    }
    if cur.len() >= 4
        && let Ok(s) = std::str::from_utf8(&cur)
    {
        push_unique(s);
    }
    out
}

fn read_nsis_header_bytes(
    file: &mut File,
    file_len: u64,
    nsis_magic_off: u64,
) -> Option<(Vec<u8>, u64, usize, usize, bool)> {
    let hdr_base = nsis_magic_off.saturating_add(16);
    if hdr_base.saturating_add(12) > file_len {
        return None;
    }
    let mut meta = [0u8; 12];
    file.seek(SeekFrom::Start(hdr_base)).ok()?;
    file.read_exact(&mut meta).ok()?;
    let hlen = u32::from_le_bytes(meta[0..4].try_into().unwrap()) as usize;
    let dlen = u32::from_le_bytes(meta[4..8].try_into().unwrap()) as usize;
    let first_word = u32::from_le_bytes(meta[8..12].try_into().unwrap());
    let payload_off = hdr_base + 8;
    let is_non_solid = (first_word & 0x7FFF_FFFF) < (dlen as u32)
        && ((first_word & 0x8000_0000) != 0 || first_word == hlen as u32);
    if is_non_solid {
        let comp_len = (first_word & 0x7FFF_FFFF) as usize;
        if comp_len == 0 || comp_len > 32 * 1024 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; comp_len];
        file.seek(SeekFrom::Start(payload_off + 4)).ok()?;
        file.read_exact(&mut buf).ok()?;
        let dec = if (first_word & 0x8000_0000) != 0 {
            decompress_nsis_chunk(&buf, hlen.clamp(64, 32 * 1024 * 1024)).unwrap_or(buf)
        } else {
            buf
        };
        Some((dec, payload_off, hlen, comp_len, true))
    } else {
        let read_cap = (file_len.saturating_sub(payload_off)).min(4 * 1024 * 1024) as usize;
        let mut buf = vec![0u8; read_cap];
        file.seek(SeekFrom::Start(payload_off)).ok()?;
        file.read_exact(&mut buf).ok()?;
        let want = hlen.saturating_add(4).clamp(64, 16 * 1024 * 1024);
        let dec = decompress_nsis_chunk(&buf, want)?;
        let hdr = if dec.len() > 4 {
            dec[4..].to_vec()
        } else {
            dec
        };
        Some((hdr, payload_off, hlen, 0, false))
    }
}

fn parse_nsis_datablock_entries(
    file: &mut File,
    file_len: u64,
    nsis_magic_off: u64,
) -> Vec<InstallerEntry> {
    let mut entries = Vec::new();
    let hdr_opt = read_nsis_header_bytes(file, file_len, nsis_magic_off);
    if let Some((hdr_bytes, _payload_off, _hlen, _comp_len, is_non_solid)) = hdr_opt {
        let sblock = if hdr_bytes.len() >= 68 {
            let strings_off = u32::from_le_bytes(hdr_bytes[28..32].try_into().unwrap()) as usize;
            if strings_off < hdr_bytes.len() {
                &hdr_bytes[strings_off..]
            } else {
                hdr_bytes.as_slice()
            }
        } else {
            hdr_bytes.as_slice()
        };
        let method = if is_non_solid {
            "nsis_block"
        } else {
            "nsis_solid"
        };
        for nm in extract_file_names_utf16_and_ascii(sblock) {
            entries.push(InstallerEntry {
                virtual_path: nm,
                size: 0,
                offset: nsis_magic_off,
                method: method.to_owned(),
            });
        }
    }
    // Streaming scan for embedded 7z headers (`app-64.7z` / `app-32.7z`) inside large NSIS electron-builder datablocks.
    if entries.is_empty() || file_len > 32 * 1024 * 1024 {
        let mut scan_pos = nsis_magic_off.saturating_add(16);
        let mut chunk = vec![0u8; 4 * 1024 * 1024];
        let mut found_7z = 0usize;
        while scan_pos < file_len && found_7z < 8 {
            let take = ((file_len - scan_pos) as usize).min(chunk.len());
            if take < 32 {
                break;
            }
            if file.seek(SeekFrom::Start(scan_pos)).is_err()
                || file.read_exact(&mut chunk[..take]).is_err()
            {
                break;
            }
            let mut local = 0usize;
            while let Some(rel) = find_bytes(&chunk[local..take], SEVEN_Z_MAGIC) {
                let abs = scan_pos + (local + rel) as u64;
                if local + rel + 32 <= take
                    && is_valid_7z_start_header(&chunk[local + rel..local + rel + 32])
                {
                    entries.push(InstallerEntry {
                        virtual_path: format!("embedded_payload_{found_7z}.7z"),
                        size: 0,
                        offset: abs,
                        method: "nsis_embedded_7z".to_owned(),
                    });
                    found_7z += 1;
                    if found_7z >= 8 {
                        break;
                    }
                }
                local += rel + 6;
            }
            if take < chunk.len() {
                break;
            }
            scan_pos += (take - 64) as u64;
        }
    }
    entries
}

/// Derive a 32-byte 7zAES (`0x06F10701`) key using `2^num_cycles_power` SHA-256 rounds
/// and decrypt CBC-mode payload using pure-Rust `aes::Aes256` (zero external crates).
pub fn decrypt_7z_aes_cbc(
    password: &str,
    salt: &[u8],
    iv: &[u8; 16],
    num_cycles_power: u8,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    use aes::Aes256;
    use aes::cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};
    use sha2::{Digest, Sha256};

    ensure!(
        num_cycles_power <= 22,
        "7zAES num_cycles_power {num_cycles_power} exceeds DoS safety cap (22)"
    );
    let pw_utf16: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let rounds = 1u64 << num_cycles_power;
    let mut hasher = Sha256::new();
    for c in 0..rounds {
        hasher.update(salt);
        hasher.update(&pw_utf16);
        hasher.update(c.to_le_bytes());
    }
    let key: [u8; 32] = hasher.finalize().into();
    let cipher = Aes256::new(GenericArray::from_slice(&key));
    let mut out = ciphertext.to_vec();
    let mut prev = *iv;
    for blk in out.chunks_exact_mut(16) {
        let mut ct_copy = [0u8; 16];
        ct_copy.copy_from_slice(blk);
        cipher.decrypt_block(GenericArray::from_mut_slice(blk));
        for (b, p) in blk.iter_mut().zip(prev.iter()) {
            *b ^= *p;
        }
        prev = ct_copy;
    }
    Ok(out)
}

fn is_plausible_zlib_payload(out: &[u8], at_overlay_start: bool) -> bool {
    if out.starts_with(b"MZ")
        || out.starts_with(b"PK\x03\x04")
        || out.starts_with(SEVEN_Z_MAGIC)
        || out.starts_with(b"MSCF")
        || out.starts_with(b"\x7fELF")
        || out.starts_with(b"<?xml")
        || out.starts_with(b"<DEST>")
        || out.starts_with(b"{")
    {
        return true;
    }
    if at_overlay_start && out.len() >= 16 {
        return true;
    }
    let sample = &out[..out.len().min(256)];
    let printable = sample
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        .count();
    printable * 10 >= sample.len() * 9
}

fn parse_installshield_stream_entries(
    path: &Path,
    ov: u64,
    payload_end: u64,
) -> Result<Vec<InstallerEntry>> {
    const IS_SIG: &[u8; 14] = b"ISSetupStream\0";
    let mut f = File::open(path)?;
    let scan_len = payload_end.saturating_sub(ov).min(4 * 1024 * 1024) as usize;
    let mut buf = vec![0u8; scan_len];
    f.seek(SeekFrom::Start(ov))?;
    f.read_exact(&mut buf)?;
    let mut entries = Vec::new();
    let Some(rel) = find_bytes(&buf, IS_SIG) else {
        return Ok(entries);
    };
    let mut p = rel + IS_SIG.len();
    if p + 32 <= buf.len() {
        p += 32; // fixed header after signature
    }
    while p < buf.len() && entries.len() < 256 {
        // Scan bounded UTF-16LE / ASCII filenames inside ISSetupStream header region.
        let win_end = (p + 512).min(buf.len());
        let names = extract_file_names_utf16_and_ascii(&buf[p..win_end]);
        for nm in names {
            if !entries
                .iter()
                .any(|e: &InstallerEntry| e.virtual_path == nm)
            {
                entries.push(InstallerEntry {
                    virtual_path: nm,
                    size: 0,
                    offset: ov + rel as u64,
                    method: "installshield_stream".to_owned(),
                });
            }
        }
        p = win_end;
    }
    Ok(entries)
}

/// Locate Inno Setup `Setup.1` data stream range, supporting BOTH separate `off1 < off0`
/// (`zlb\x1a` LZMA1/LZMA2/Zlib) AND single-file Inno 6.x `off0 == off1` where `Setup.1`
/// begins immediately after the two `Setup.0` CRC32-framed header blocks.
fn find_inno_setup1_range(
    file: &mut File,
    file_len: u64,
    ov_off: Option<u64>,
) -> Option<(u64, u64)> {
    const MAGIC: &[u8; 12] = b"rDlPtS\xcd\xe6\xd7{\x0b*";
    let scan_len = file_len.min(4 * 1024 * 1024) as usize;
    let mut buf = vec![0u8; scan_len];
    file.seek(SeekFrom::Start(0)).ok()?;
    file.read_exact(&mut buf).ok()?;
    if let Some(rel) = find_bytes(&buf, MAGIC)
        && rel + 40 <= buf.len()
    {
        let off0 = u64::from(u32::from_le_bytes(buf[rel + 32..rel + 36].try_into().ok()?));
        let off1 = u64::from(u32::from_le_bytes(buf[rel + 36..rel + 40].try_into().ok()?));
        if off1 < file_len && off0 > off1 && off0 <= file_len {
            return Some((off1, off0));
        }
        // Single-file Inno 6.x (`off0 == off1`): walk past Setup0 banner (64B) + block1 + block2!
        if off0 == off1 && off0 + 82 <= file_len {
            let mut hdr_probe = [0u8; 9];
            let p1 = off0 + 64;
            if file.seek(SeekFrom::Start(p1)).is_ok() && file.read_exact(&mut hdr_probe).is_ok() {
                let sz1 = u64::from(u32::from_le_bytes(hdr_probe[4..8].try_into().unwrap()));
                let p2 = p1.saturating_add(9).saturating_add(sz1);
                if p2 + 9 <= file_len
                    && file.seek(SeekFrom::Start(p2)).is_ok()
                    && file.read_exact(&mut hdr_probe).is_ok()
                {
                    let sz2 = u64::from(u32::from_le_bytes(hdr_probe[4..8].try_into().unwrap()));
                    let p3 = p2.saturating_add(9).saturating_add(sz2);
                    if p3 + 9 < file_len {
                        return Some((p3, file_len.min(p3.saturating_add(128 * 1024 * 1024))));
                    }
                }
            }
        }
        if off1 < file_len {
            return Some((off1, file_len.min(off1.saturating_add(64 * 1024 * 1024))));
        }
    }
    ov_off.map(|o| (o, file_len.min(o.saturating_add(64 * 1024 * 1024))))
}

/// Decode an Inno 5.x/6.x CRC32-framed `TCompressedBlockReader` data block (without `"zlb\x1a"`,
/// used by Inno 6.3 single-file installers right after `Setup.0` block2).
fn decode_inno_crc_framed_block(slice: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if slice.len() < 14 {
        return None;
    }
    let hdr_crc = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
    let stored_size = u32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]) as usize;
    let compressed = slice[8] != 0;
    if crc32(&slice[4..9]) != hdr_crc
        || stored_size == 0
        || stored_size > 128 * 1024 * 1024
        || 9 + stored_size > slice.len()
    {
        return None;
    }
    let end = 9 + stored_size;
    let mut pos = 9usize;
    let mut raw_stream = Vec::with_capacity(stored_size);
    while pos + 4 <= end {
        let ccrc = u32::from_le_bytes([slice[pos], slice[pos + 1], slice[pos + 2], slice[pos + 3]]);
        pos += 4;
        let clen = (end - pos).min(4096);
        let chunk = &slice[pos..pos + clen];
        if crc32(chunk) != ccrc {
            return None;
        }
        raw_stream.extend_from_slice(chunk);
        pos += clen;
    }
    if !compressed {
        return Some(raw_stream);
    }
    // 1. LZMA1 (5-byte props + raw LZMA1 stream)
    if raw_stream.len() >= 6 && raw_stream[0] < 225 {
        let p0 = raw_stream[0];
        let lc = u32::from(p0 % 9);
        let lp = u32::from((p0 / 9) % 5);
        let pb = u32::from(p0 / 45);
        if let Ok(out) = pbzx_xz::decode_raw_lzma_stream(lc, lp, pb, &raw_stream[5..], max_out)
            && !out.is_empty()
        {
            return Some(out);
        }
    }
    // 2. LZMA2 (1-byte dict prop + raw LZMA2 chunks)
    if raw_stream.len() >= 4
        && raw_stream[0] <= 40
        && let Ok(out) = pbzx_xz::decode_lzma2_raw(&raw_stream[1..], max_out)
        && !out.is_empty()
    {
        return Some(out);
    }
    // 3. Zlib
    let mut dec = flate2::read::ZlibDecoder::new(raw_stream.as_slice());
    let mut out = Vec::new();
    if dec
        .by_ref()
        .take(max_out as u64)
        .read_to_end(&mut out)
        .is_ok()
        && !out.is_empty()
    {
        return Some(out);
    }
    None
}

fn decode_one_inno_zlb_stream(slice: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if !slice.starts_with(b"zlb\x1a") || slice.len() < 10 {
        // Also support Inno 6.3 CRC-framed inline blocks without `"zlb\x1a"` magic!
        return decode_inno_crc_framed_block(slice, max_out);
    }
    let body = &slice[4..];
    // Case A0: Inno Setup 6.x LZMA2 (`zlb\x1a` + 1-byte dict_prop `<= 40` + LZMA2 chunk control >= 0x80).
    if body.len() >= 8 && body[0] <= 40 && body[1] >= 0x80 {
        if let Ok(out) = pbzx_xz::decode_lzma2_raw(&body[1..], max_out)
            && !out.is_empty()
        {
            return Some(out);
        }
    }
    // Case A: Inno Setup 5/6 unchunked LZMA1 (`zlb\x1a` + 5-byte props + raw LZMA1 stream).
    if body.len() >= 6 && body[0] < 225 {
        let dict = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
        if (4096..=256 * 1024 * 1024).contains(&dict) {
            let p0 = body[0];
            let lc = u32::from(p0 % 9);
            let lp = u32::from((p0 / 9) % 5);
            let pb = u32::from(p0 / 45);
            if let Ok(out) = pbzx_xz::decode_raw_lzma_stream(lc, lp, pb, &body[5..], max_out)
                && !out.is_empty()
            {
                return Some(out);
            }
        }
    }
    // Case B: CRC32-chunked `zlb\x1a` stream (LZMA1, LZMA2, or zlib).
    if let Some(raw) = strip_inno_crc_chunks(slice) {
        if raw.len() >= 6 && raw[0] < 225 {
            let p0 = raw[0];
            let lc = u32::from(p0 % 9);
            let lp = u32::from((p0 / 9) % 5);
            let pb = u32::from(p0 / 45);
            if let Ok(out) = pbzx_xz::decode_raw_lzma_stream(lc, lp, pb, &raw[5..], max_out)
                && !out.is_empty()
            {
                return Some(out);
            }
        }
        if raw.len() >= 8
            && raw[0] <= 40
            && raw[1] >= 0x80
            && let Ok(out) = pbzx_xz::decode_lzma2_raw(&raw[1..], max_out)
            && !out.is_empty()
        {
            return Some(out);
        }
        let mut dec = flate2::read::ZlibDecoder::new(raw.as_slice());
        let mut out = Vec::new();
        if dec
            .by_ref()
            .take(max_out as u64)
            .read_to_end(&mut out)
            .is_ok()
            && !out.is_empty()
        {
            return Some(out);
        }
    }
    // Case C: unchunked zlib immediately after `zlb\x1a`.
    let mut dec = flate2::read::ZlibDecoder::new(body);
    let mut out = Vec::new();
    if dec
        .by_ref()
        .take(max_out as u64)
        .read_to_end(&mut out)
        .is_ok()
        && !out.is_empty()
    {
        return Some(out);
    }
    // Case D: BZip2 immediately after `zlb\x1a`.
    if body.starts_with(b"BZh")
        && let Ok(out) = crate::game_formats::decode_bzip2(body, max_out)
        && !out.is_empty()
    {
        return Some(out);
    }
    None
}

fn decode_inno_setup1_solid_stream(
    file: &mut File,
    file_len: u64,
    s1_off: u64,
    s1_end: u64,
    max_out: usize,
) -> Option<Vec<u8>> {
    if s1_off.saturating_add(10) > file_len || max_out == 0 {
        return None;
    }
    let avail = s1_end.min(file_len).saturating_sub(s1_off);
    let max_comp: u64 = if max_out > 32 * 1024 * 1024 {
        192 * 1024 * 1024
    } else {
        16 * 1024 * 1024
    };
    let read_len = avail.min(max_comp) as usize;
    if read_len < 10 {
        return None;
    }
    let mut buf = vec![0u8; read_len];
    file.seek(SeekFrom::Start(s1_off)).ok()?;
    let got = file.read(&mut buf).ok()?;
    let slice = &buf[..got];
    let mut out = decode_one_inno_zlb_stream(slice, max_out)?;
    // Support multi-stream `Setup.1` archives containing up to 16 `zlb\x1a` blocks.
    let mut pos = 4usize;
    let mut extra_streams = 0usize;
    while out.len() < max_out && extra_streams < 16 && pos + 10 <= slice.len() {
        let Some(rel) = find_bytes(&slice[pos..], b"zlb\x1a") else {
            break;
        };
        let next_off = pos + rel;
        let remain = max_out - out.len();
        if let Some(chunk) = decode_one_inno_zlb_stream(&slice[next_off..], remain) {
            out.extend_from_slice(&chunk);
            extra_streams += 1;
        }
        pos = next_off + 4;
    }
    Some(out)
}

fn pe_extent_from_header(stream: &[u8], off: usize) -> Option<usize> {
    if off + 0x100 > stream.len() {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(stream[off + 0x3c..off + 0x40].try_into().ok()?) as usize;
    if e_lfanew < 0x40
        || e_lfanew >= 0x1000
        || off + e_lfanew + 24 > stream.len()
        || &stream[off + e_lfanew..off + e_lfanew + 4] != b"PE\0\0"
    {
        return None;
    }
    let nsec = usize::from(u16::from_le_bytes(
        stream[off + e_lfanew + 6..off + e_lfanew + 8]
            .try_into()
            .ok()?,
    ));
    let opt_sz = usize::from(u16::from_le_bytes(
        stream[off + e_lfanew + 20..off + e_lfanew + 22]
            .try_into()
            .ok()?,
    ));
    if !(1..=96).contains(&nsec) || off + e_lfanew + 24 + opt_sz + nsec * 40 > stream.len() {
        return None;
    }
    let mut pe_end = e_lfanew + 24 + opt_sz + nsec * 40;
    for i in 0..nsec {
        let so = off + e_lfanew + 24 + opt_sz + i * 40;
        let rsz = u32::from_le_bytes(stream[so + 16..so + 20].try_into().ok()?) as usize;
        let rptr = u32::from_le_bytes(stream[so + 20..so + 24].try_into().ok()?) as usize;
        pe_end = pe_end.max(rptr.saturating_add(rsz));
    }
    (pe_end >= 0x400).then_some(pe_end)
}

fn carve_pe_slices(stream: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 0x100 <= stream.len() && out.len() < 128 {
        let Some(rel) = find_bytes(&stream[pos..], b"MZ") else {
            break;
        };
        let off = pos + rel;
        if let Some(pe_end) = pe_extent_from_header(stream, off)
            && off + pe_end <= stream.len()
        {
            out.push((off, pe_end));
            pos = off + pe_end;
            continue;
        }
        pos = off + 2;
    }
    out
}

fn carve_pe_headers_for_inspect(stream: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 0x100 <= stream.len() && out.len() < 128 {
        let Some(rel) = find_bytes(&stream[pos..], b"MZ") else {
            break;
        };
        let off = pos + rel;
        if let Some(pe_end) = pe_extent_from_header(stream, off)
            && pe_end <= 512 * 1024 * 1024
        {
            out.push((off, pe_end));
            pos = off.saturating_add(pe_end).min(stream.len());
            continue;
        }
        pos = off + 2;
    }
    out
}

fn scan_rsrc_for_payload(
    file: &mut File,
    file_len: u64,
    rsrc_start: u64,
    rsrc_size: u64,
) -> Option<(u64, &'static str)> {
    let end = rsrc_start.saturating_add(rsrc_size).min(file_len);
    let mut pos = rsrc_start;
    let mut buf = vec![0u8; MAX_SCAN_WINDOW.min(rsrc_size as usize).max(1)];
    while pos < end {
        let to_read = (end - pos).min(buf.len() as u64) as usize;
        if file.seek(SeekFrom::Start(pos)).is_err() || file.read_exact(&mut buf[..to_read]).is_err()
        {
            break;
        }
        let chunk = &buf[..to_read];
        if let Some(rel) = find_valid_7z_in_chunk(chunk) {
            return Some((pos + rel as u64, "7z"));
        }
        if let Some(rel) = find_bytes(chunk, b"MSCF\x00\x00\x00\x00") {
            return Some((pos + rel as u64, "cab"));
        }
        if let Some(rel) = find_bytes(chunk, b"\x1f\x8b\x08\x00")
            && to_read.saturating_sub(rel) > 64 * 1024
        {
            return Some((pos + rel as u64, "gzip"));
        }
        if let Some(rel) = find_bytes(chunk, b"Rar!\x1a\x07") {
            return Some((pos + rel as u64, "rar"));
        }
        if to_read <= 64 {
            break;
        }
        pos += (to_read - 64) as u64;
    }
    None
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

fn eval_7z_coder(coder: &SevenZCoder, inputs: &[Vec<u8>], out_len: usize) -> Result<Vec<u8>> {
    match coder.codec_id.as_slice() {
        [0x00] => Ok(inputs.first().cloned().unwrap_or_default()),
        [0x21] => {
            let src = inputs.first().context("LZMA2 missing input")?;
            let mut out = pbzx_xz::decode_lzma2_raw(src, MAX_7Z_UNPACK_BYTES)
                .map_err(|e| anyhow::anyhow!("7z LZMA2 decode failed: {e}"))?;
            if out_len > 0 && out.len() > out_len {
                out.truncate(out_len);
            }
            Ok(out)
        }
        [0x03, 0x01, 0x01] => {
            let src = inputs.first().context("LZMA1 missing input")?;
            ensure!(coder.props.len() >= 5, "7z LZMA1 missing 5-byte properties");
            let p0 = coder.props[0];
            ensure!(p0 < 9 * 5 * 5, "7z LZMA1 invalid properties byte");
            let lc = u32::from(p0 % 9);
            let lp = u32::from((p0 / 9) % 5);
            let pb = u32::from(p0 / 45);
            pbzx_xz::decode_raw_lzma(lc, lp, pb, src, out_len)
                .map_err(|e| anyhow::anyhow!("7z LZMA1 decode failed: {e}"))
        }
        [0x03, 0x03, 0x01, 0x03] => {
            let mut cur = inputs.first().cloned().unwrap_or_default();
            decode_bcj_x86(&mut cur);
            Ok(cur)
        }
        [0x03, 0x03, 0x01, 0x1b] => {
            ensure!(inputs.len() >= 4, "BCJ2 requires 4 input streams");
            decode_bcj2(&inputs[0], &inputs[1], &inputs[2], &inputs[3], out_len)
        }
        [0x04, 0x01, 0x08] => {
            let src = inputs.first().context("Deflate missing input")?;
            let mut dec = DeflateDecoder::new(src.as_slice());
            let mut out = Vec::new();
            dec.by_ref()
                .take(MAX_7Z_UNPACK_BYTES as u64)
                .read_to_end(&mut out)?;
            if out_len > 0 && out.len() > out_len {
                out.truncate(out_len);
            }
            Ok(out)
        }
        [0x04, 0x02, 0x02] => {
            let src = inputs.first().context("BZip2 missing input")?;
            crate::game_formats::decode_bzip2(
                src,
                out_len.max(MAX_7Z_UNPACK_BYTES).min(MAX_7Z_UNPACK_BYTES),
            )
            .map_err(|e| anyhow::anyhow!("7z BZip2 decode failed: {e}"))
        }
        [0x06, 0xf1, 0x07, 0x01] => bail!("7zAES encrypted stream (password required)"),
        other => bail!("unsupported 7z coder id {other:02x?}"),
    }
}

fn decompress_7z_folder_dag(folder: &SevenZFolder, packed_streams: &[Vec<u8>]) -> Result<Vec<u8>> {
    ensure!(!folder.encrypted, "7z folder is encrypted (7zAES)");
    ensure!(
        folder.unpack_size <= MAX_7Z_UNPACK_BYTES as u64,
        "7z unpacked folder ({} B) exceeds limit",
        folder.unpack_size
    );
    // Map input index -> packed stream position.
    let mut in_to_packed = std::collections::HashMap::<usize, usize>::new();
    for (pi, &in_idx) in folder.packed_indices.iter().enumerate() {
        in_to_packed.insert(in_idx, pi);
    }
    // Map input index -> producer output index.
    let mut in_to_out = std::collections::HashMap::<usize, usize>::new();
    let mut bound_outs = std::collections::BTreeSet::<usize>::new();
    for &(in_idx, out_idx) in &folder.bind_pairs {
        in_to_out.insert(in_idx, out_idx);
        bound_outs.insert(out_idx);
    }
    // Prefix sums of coder in/out ranges.
    let mut in_bases = Vec::with_capacity(folder.coders.len());
    let mut out_bases = Vec::with_capacity(folder.coders.len());
    let mut ti = 0usize;
    let mut to = 0usize;
    for c in &folder.coders {
        in_bases.push(ti);
        out_bases.push(to);
        ti += c.num_in;
        to += c.num_out;
    }
    let root_out = (0..to).find(|o| !bound_outs.contains(o)).unwrap_or(0);
    let mut cache = std::collections::HashMap::<usize, Vec<u8>>::new();
    fn eval_out(
        out_idx: usize,
        depth: usize,
        folder: &SevenZFolder,
        in_bases: &[usize],
        out_bases: &[usize],
        in_to_packed: &std::collections::HashMap<usize, usize>,
        in_to_out: &std::collections::HashMap<usize, usize>,
        packed_streams: &[Vec<u8>],
        cache: &mut std::collections::HashMap<usize, Vec<u8>>,
    ) -> Result<Vec<u8>> {
        if let Some(hit) = cache.get(&out_idx) {
            return Ok(hit.clone());
        }
        ensure!(depth < 16, "7z coder bind graph depth overflow");
        let ci = folder
            .coders
            .iter()
            .enumerate()
            .find(|(i, c)| out_idx >= out_bases[*i] && out_idx < out_bases[*i] + c.num_out)
            .map(|(i, _)| i)
            .context("7z coder output index out of range")?;
        let coder = &folder.coders[ci];
        let mut ins = Vec::with_capacity(coder.num_in);
        for k in 0..coder.num_in {
            let abs_in = in_bases[ci] + k;
            if let Some(&pi) = in_to_packed.get(&abs_in) {
                ins.push(packed_streams.get(pi).cloned().unwrap_or_default());
            } else if let Some(&prod_out) = in_to_out.get(&abs_in) {
                ins.push(eval_out(
                    prod_out,
                    depth + 1,
                    folder,
                    in_bases,
                    out_bases,
                    in_to_packed,
                    in_to_out,
                    packed_streams,
                    cache,
                )?);
            } else {
                ins.push(Vec::new());
            }
        }
        let target_len = folder
            .coder_unpack_sizes
            .get(out_idx)
            .copied()
            .unwrap_or(folder.unpack_size) as usize;
        let dec = eval_7z_coder(coder, &ins, target_len)?;
        cache.insert(out_idx, dec.clone());
        Ok(dec)
    }
    eval_out(
        root_out,
        0,
        folder,
        &in_bases,
        &out_bases,
        &in_to_packed,
        &in_to_out,
        packed_streams,
        &mut cache,
    )
}

fn read_7z_crc_table(hdr: &[u8], pos: &mut usize, count: usize) -> Option<Vec<bool>> {
    let all_def = *hdr.get(*pos)?;
    *pos += 1;
    if all_def != 0 {
        *pos = pos.checked_add(count.checked_mul(4)?)?;
        if *pos > hdr.len() {
            return None;
        }
        Some(vec![true; count])
    } else {
        let bm = count.div_ceil(8);
        let slice = hdr.get(*pos..*pos + bm)?;
        let mut defs = Vec::with_capacity(count);
        let mut cnt = 0usize;
        for i in 0..count {
            let b = (slice[i / 8] & (0x80 >> (i & 7))) != 0;
            if b {
                cnt += 1;
            }
            defs.push(b);
        }
        *pos = pos.checked_add(bm + cnt.checked_mul(4)?)?;
        if *pos > hdr.len() {
            return None;
        }
        Some(defs)
    }
}

fn parse_7z_streams_info(
    hdr: &[u8],
    pos: &mut usize,
    archive_base: u64,
    after_start_hdr: u64,
) -> Option<(Vec<SevenZFolder>, Vec<(usize, u64, u64)>)> {
    let mut pack_pos = 0u64;
    let mut pack_sizes = Vec::<u64>::new();
    let mut folders_raw: Vec<(
        Vec<SevenZCoder>,
        Vec<(usize, usize)>,
        Vec<usize>,
        usize,
        usize,
    )> = Vec::new();
    let mut coder_unpack_sizes = Vec::<u64>::new();
    let mut folder_crc_defs = Vec::<bool>::new();
    let mut num_sub_per_folder = Vec::<usize>::new();
    let mut sub_sizes = Vec::<u64>::new();
    let mut has_sub_sizes = false;

    while *pos < hdr.len() {
        let id = hdr[*pos];
        *pos += 1;
        match id {
            0x00 => break, // kEnd
            0x06 => {
                // kPackInfo
                pack_pos = read_7z_varu64(hdr, pos)?;
                let num_pack = read_7z_varu64(hdr, pos)? as usize;
                if num_pack > 262_144 || num_pack > hdr.len() {
                    return None;
                }
                while *pos < hdr.len() {
                    let sub = hdr[*pos];
                    *pos += 1;
                    match sub {
                        0x00 => break,
                        0x09 => {
                            for _ in 0..num_pack {
                                pack_sizes.push(read_7z_varu64(hdr, pos)?);
                            }
                        }
                        0x0a => {
                            let _ = read_7z_crc_table(hdr, pos, num_pack)?;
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
                            let num_folders = read_7z_varu64(hdr, pos)? as usize;
                            if num_folders > 262_144 || num_folders > hdr.len() {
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
                                    let (nin, nout) = if is_complex {
                                        (
                                            read_7z_varu64(hdr, pos)? as usize,
                                            read_7z_varu64(hdr, pos)? as usize,
                                        )
                                    } else {
                                        (1, 1)
                                    };
                                    total_in += nin;
                                    total_out += nout;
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
                                    coders.push(SevenZCoder {
                                        codec_id,
                                        props,
                                        num_in: nin,
                                        num_out: nout,
                                    });
                                }
                                let num_bind_pairs = total_out.saturating_sub(1);
                                let mut bind_pairs = Vec::with_capacity(num_bind_pairs);
                                let mut bound_ins = std::collections::BTreeSet::new();
                                for _ in 0..num_bind_pairs {
                                    let in_i = read_7z_varu64(hdr, pos)? as usize;
                                    let out_i = read_7z_varu64(hdr, pos)? as usize;
                                    bound_ins.insert(in_i);
                                    bind_pairs.push((in_i, out_i));
                                }
                                let num_packed_streams = total_in.saturating_sub(num_bind_pairs);
                                let mut packed_indices = Vec::with_capacity(num_packed_streams);
                                if num_packed_streams == 1 {
                                    let solo =
                                        (0..total_in).find(|i| !bound_ins.contains(i)).unwrap_or(0);
                                    packed_indices.push(solo);
                                } else {
                                    for _ in 0..num_packed_streams {
                                        packed_indices.push(read_7z_varu64(hdr, pos)? as usize);
                                    }
                                }
                                folders_raw.push((
                                    coders,
                                    bind_pairs,
                                    packed_indices,
                                    total_in,
                                    total_out,
                                ));
                            }
                        }
                        0x0c => {
                            let need_out: usize = folders_raw.iter().map(|f| f.4).sum();
                            for _ in 0..need_out {
                                coder_unpack_sizes.push(read_7z_varu64(hdr, pos)?);
                            }
                        }
                        0x0a => {
                            folder_crc_defs = read_7z_crc_table(hdr, pos, folders_raw.len())?;
                        }
                        _ => return None,
                    }
                }
            }
            0x08 => {
                // kSubStreamsInfo: consume ALL sub-blocks cleanly so `*pos` lands right on `0x05 kFilesInfo`.
                if num_sub_per_folder.is_empty() {
                    num_sub_per_folder = vec![1; folders_raw.len()];
                }
                while *pos < hdr.len() {
                    let sub = hdr[*pos];
                    *pos += 1;
                    match sub {
                        0x00 => break,
                        0x0d => {
                            num_sub_per_folder.clear();
                            for _ in 0..folders_raw.len() {
                                num_sub_per_folder.push(read_7z_varu64(hdr, pos)? as usize);
                            }
                        }
                        0x09 => {
                            has_sub_sizes = true;
                            for &cnt in &num_sub_per_folder {
                                for _ in 0..cnt.saturating_sub(1) {
                                    sub_sizes.push(read_7z_varu64(hdr, pos)?);
                                }
                            }
                        }
                        0x0a => {
                            let mut num_crcs = 0usize;
                            for (fi, &cnt) in num_sub_per_folder.iter().enumerate() {
                                let f_crc = folder_crc_defs.get(fi).copied().unwrap_or(false);
                                if cnt == 1 && f_crc {
                                    continue;
                                }
                                num_crcs += cnt;
                            }
                            let _ = read_7z_crc_table(hdr, pos, num_crcs)?;
                        }
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
    }

    let mut cur_off = archive_base
        .checked_add(after_start_hdr)?
        .checked_add(pack_pos)?;
    let mut pack_cursor = 0usize;
    let mut out_cursor = 0usize;
    let mut out = Vec::with_capacity(folders_raw.len());
    for (fi, (coders, bind_pairs, packed_indices, _tin, tout)) in
        folders_raw.into_iter().enumerate()
    {
        let n_pack = packed_indices.len();
        let mut f_poffs = Vec::with_capacity(n_pack);
        let mut f_psizes = Vec::with_capacity(n_pack);
        for _ in 0..n_pack {
            let ps = pack_sizes.get(pack_cursor).copied().unwrap_or(0);
            pack_cursor += 1;
            f_poffs.push(cur_off);
            f_psizes.push(ps);
            cur_off = cur_off.saturating_add(ps);
        }
        let end_out = (out_cursor + tout).min(coder_unpack_sizes.len());
        let f_outs = if out_cursor < end_out {
            coder_unpack_sizes[out_cursor..end_out].to_vec()
        } else {
            Vec::new()
        };
        out_cursor += tout;
        let bound_outs: std::collections::BTreeSet<usize> =
            bind_pairs.iter().map(|&(_, o)| o).collect();
        let root_out = (0..tout).find(|o| !bound_outs.contains(o)).unwrap_or(0);
        let u_sz = f_outs
            .get(root_out)
            .copied()
            .or_else(|| f_outs.first().copied())
            .unwrap_or_else(|| f_psizes.first().copied().unwrap_or(0));
        let encrypted = coders
            .iter()
            .any(|c| c.codec_id.as_slice() == [0x06, 0xf1, 0x07, 0x01]);
        out.push(SevenZFolder {
            pack_offset: f_poffs.first().copied().unwrap_or(0),
            pack_size: f_psizes.iter().copied().sum(),
            unpack_size: u_sz,
            coders,
            bind_pairs,
            packed_indices,
            pack_offsets: f_poffs,
            pack_sizes: f_psizes,
            coder_unpack_sizes: f_outs,
            has_crc: folder_crc_defs.get(fi).copied().unwrap_or(false),
            encrypted,
        });
    }

    let mut substreams = Vec::new();
    let mut s_idx = 0usize;
    for (fi, folder) in out.iter().enumerate() {
        let cnt = num_sub_per_folder.get(fi).copied().unwrap_or(1);
        let mut off_in = 0u64;
        if cnt == 0 {
            continue;
        }
        if !has_sub_sizes || cnt == 1 {
            substreams.push((fi, 0, folder.unpack_size));
        } else {
            for _ in 0..cnt - 1 {
                let sz = sub_sizes.get(s_idx).copied().unwrap_or(0);
                s_idx += 1;
                substreams.push((fi, off_in, sz));
                off_in = off_in.saturating_add(sz);
            }
            let last_sz = folder.unpack_size.saturating_sub(off_in);
            substreams.push((fi, off_in, last_sz));
        }
    }

    Some((out, substreams))
}

fn parse_7z_files_info(
    hdr: &[u8],
    pos: &mut usize,
    substreams: &[(usize, u64, u64)],
) -> Vec<(String, u64, Option<(usize, u64)>)> {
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
        let (sz, loc) = if empty_mask[i] {
            (0, None)
        } else if let Some(&(fi, off_in, fsz)) = substreams.get(non_empty_seen) {
            non_empty_seen += 1;
            (fsz, Some((fi, off_in)))
        } else {
            non_empty_seen += 1;
            (0, None)
        };
        if !nm.is_empty() {
            files.push((nm, sz, loc));
        }
    }
    files
}

fn read_7z_folder_packed_streams(
    file: &mut File,
    file_len: u64,
    folder: &SevenZFolder,
) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::with_capacity(folder.pack_offsets.len());
    for (&poff, &psz) in folder.pack_offsets.iter().zip(folder.pack_sizes.iter()) {
        ensure!(
            psz <= MAX_7Z_UNPACK_BYTES as u64
                && poff.checked_add(psz).is_some_and(|e| e <= file_len),
            "7z packed stream out of bounds"
        );
        let mut buf = vec![0u8; usize::try_from(psz)?];
        file.seek(SeekFrom::Start(poff))?;
        file.read_exact(&mut buf)?;
        out.push(buf);
    }
    Ok(out)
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
    let mut header_encrypted = false;
    if decoded_hdr.first() == Some(&0x17) {
        let mut p = 1usize;
        if let Some((folders, _)) = parse_7z_streams_info(&decoded_hdr, &mut p, base_off, 32)
            && let Some(f0) = folders.first()
        {
            if f0.encrypted {
                header_encrypted = true;
            } else if f0.pack_size <= 64 * 1024 * 1024
                && let Ok(streams) = read_7z_folder_packed_streams(file, file_len, f0)
                && let Ok(dec) = decompress_7z_folder_dag(f0, &streams)
            {
                decoded_hdr = dec;
            }
        }
    }

    let mut folders = Vec::new();
    let mut substreams = Vec::new();
    let mut files = Vec::new();
    if !header_encrypted && decoded_hdr.first() == Some(&0x01) {
        let mut p = 1usize;
        while p < decoded_hdr.len() {
            let id = decoded_hdr[p];
            p += 1;
            match id {
                0x00 => break,
                0x02 => {
                    // kArchiveProperties: skip cleanly until kEnd (0x00)
                    while p < decoded_hdr.len() {
                        let prop_type = decoded_hdr[p];
                        p += 1;
                        if prop_type == 0x00 {
                            break;
                        }
                        let Some(sz) = read_7z_varu64(&decoded_hdr, &mut p) else {
                            break;
                        };
                        p = p.saturating_add(sz as usize);
                        if p > decoded_hdr.len() {
                            break;
                        }
                    }
                }
                0x04 => {
                    if let Some((fs, subs)) =
                        parse_7z_streams_info(&decoded_hdr, &mut p, base_off, 32)
                    {
                        folders = fs;
                        substreams = subs;
                    } else {
                        break;
                    }
                }
                0x05 => {
                    files = parse_7z_files_info(&decoded_hdr, &mut p, &substreams);
                    break;
                }
                _ => break,
            }
        }
    }

    let encrypted = header_encrypted || folders.iter().any(|f| f.encrypted);
    Ok(SevenZArchive {
        archive_base_offset: base_off,
        folders,
        files,
        encrypted,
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
            && let Some(rel) = find_valid_7z_in_chunk(chunk)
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
        if to_read <= 64 {
            break;
        }
        pos += (to_read - 64) as u64;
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
            let status_override = sz.encrypted.then_some("encrypted");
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
                status_override,
                note: None,
            });
        }

        // Wave 9.3: Standalone MSI (OLE2), MSCF Cabinet, or RAR4/RAR5 archive.
        let ext_low = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if head.starts_with(&crate::msi_cab::CFBF_MAGIC) && ext_low == "msi" {
            let msi = crate::msi_cab::inspect_msi_path(path, None)?;
            let entries = msi
                .files
                .iter()
                .map(|f| InstallerEntry {
                    virtual_path: f.file_name.clone(),
                    size: f.file_size,
                    offset: 0,
                    method: "msi".to_owned(),
                })
                .collect();
            return Ok(Self {
                path: path.to_path_buf(),
                kind: InstallerKind::Msi,
                file_size,
                overlay_offset: None,
                embedded_archive_offset: Some(0),
                embedded_archive_kind: Some("msi".to_owned()),
                entries,
                seven_z: None,
                inner_zip_member: None,
                status_override: Some(msi.status),
                note: msi.product_name.map(|p| format!("MSI ProductName: {p}")),
            });
        }
        if head.starts_with(&crate::msi_cab::MSCF_MAGIC) {
            let cab = crate::msi_cab::inspect_or_unpack_cab_path(path, None, true)?;
            let entries = cab
                .entries
                .iter()
                .map(|e| InstallerEntry {
                    virtual_path: e.name.clone(),
                    size: u64::from(e.size),
                    offset: u64::from(e.offset_in_folder),
                    method: cab.compression.to_owned(),
                })
                .collect();
            return Ok(Self {
                path: path.to_path_buf(),
                kind: InstallerKind::Cab,
                file_size,
                overlay_offset: None,
                embedded_archive_offset: Some(0),
                embedded_archive_kind: Some("cab".to_owned()),
                entries,
                seven_z: None,
                inner_zip_member: None,
                status_override: Some(cab.status),
                note: cab.message,
            });
        }
        if head.starts_with(&crate::rar_inspect::RAR4_MAGIC)
            || head.starts_with(&crate::rar_inspect::RAR5_MAGIC)
        {
            let rar = crate::rar_inspect::inspect_rar_path(path)?;
            let entries = rar
                .entries
                .iter()
                .map(|e| InstallerEntry {
                    virtual_path: e.name.clone(),
                    size: e.unpacked_size,
                    offset: 0,
                    method: rar.format.to_owned(),
                })
                .collect();
            return Ok(Self {
                path: path.to_path_buf(),
                kind: InstallerKind::RarSfx,
                file_size,
                overlay_offset: None,
                embedded_archive_offset: Some(0),
                embedded_archive_kind: Some(rar.format.to_owned()),
                entries,
                seven_z: None,
                inner_zip_member: None,
                status_override: Some(rar.status),
                note: rar.message,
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
                    status_override: None,
                    note: None,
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
                    status_override: None,
                    note: None,
                });
            }
            bail!("ZIP archive does not contain an installer EXE or Squirrel ASAR");
        }

        // PE installer (.exe)
        let ov_off = read_pe_overlay_offset(&head);
        let cert_off = read_pe_security_dir_offset(&head);
        let payload_end = cert_off.unwrap_or(file_size).min(file_size);
        let scan_start = ov_off.unwrap_or(0);
        let real_overlay_len = payload_end.saturating_sub(scan_start);

        // Wave 9.3: Check WiX Burn `.wixburn` section first.
        if let Ok(Some(wb)) = crate::msi_cab::inspect_wixburn_pe(path) {
            let mut entries: Vec<InstallerEntry> = wb
                .payloads
                .iter()
                .map(|p| InstallerEntry {
                    virtual_path: if p.file_path.is_empty() {
                        p.id.clone()
                    } else {
                        p.file_path.replace('\\', "/")
                    },
                    size: p.size.unwrap_or(0),
                    offset: wb.stub_size,
                    method: p.packaging.clone(),
                })
                .chain(wb.attached_cab_entries.iter().map(|c| InstallerEntry {
                    virtual_path: c.name.clone(),
                    size: u64::from(c.size),
                    offset: wb.stub_size,
                    method: "wix_cab".to_owned(),
                }))
                .collect();
            if entries.is_empty() {
                for uxm in &wb.ux_entries {
                    entries.push(InstallerEntry {
                        virtual_path: format!("ux/{uxm}"),
                        size: 0,
                        offset: wb.stub_size,
                        method: "wix_ux_cab".to_owned(),
                    });
                }
            }
            return Ok(Self {
                path: path.to_path_buf(),
                kind: InstallerKind::WixBurn,
                file_size,
                overlay_offset: ov_off,
                embedded_archive_offset: Some(wb.stub_size),
                embedded_archive_kind: Some("wix_burn".to_owned()),
                entries,
                seven_z: None,
                inner_zip_member: None,
                status_override: Some(wb.status),
                note: Some(format!(
                    "WiX Burn v{} ({} containers)",
                    wb.version, wb.container_count
                )),
            });
        }

        // Wave 9.3: If PE overlay is small or only holds Authenticode signature, inspect `.rsrc` first!
        if let Some((rsrc_off, rsrc_sz)) = read_pe_rsrc_range(&head)
            && real_overlay_len <= 1024 * 1024
            && let Some((hit_off, hit_kind)) =
                scan_rsrc_for_payload(&mut file, file_size, rsrc_off, rsrc_sz)
        {
            if hit_kind == "7z" {
                let sz_opt = parse_7z_at(&mut file, file_size, hit_off).ok();
                let entries = sz_opt
                    .as_ref()
                    .map(|sz| {
                        sz.files
                            .iter()
                            .map(|(nm, s, _)| InstallerEntry {
                                virtual_path: nm.clone(),
                                size: *s,
                                offset: hit_off,
                                method: "rsrc_7z".to_owned(),
                            })
                            .collect()
                    })
                    .unwrap_or_else(|| {
                        vec![InstallerEntry {
                            virtual_path: "rsrc_payload.7z".to_owned(),
                            size: file_size.saturating_sub(hit_off),
                            offset: hit_off,
                            method: "rsrc_7z".to_owned(),
                        }]
                    });
                let status_override = sz_opt
                    .as_ref()
                    .and_then(|s| s.encrypted.then_some("encrypted"));
                return Ok(Self {
                    path: path.to_path_buf(),
                    kind: InstallerKind::SevenZip,
                    file_size,
                    overlay_offset: ov_off,
                    embedded_archive_offset: Some(hit_off),
                    embedded_archive_kind: Some("rsrc_7z".to_owned()),
                    entries,
                    seven_z: sz_opt,
                    inner_zip_member: None,
                    status_override,
                    note: Some(
                        "Embedded 7z payload discovered inside PE .rsrc (past Authenticode EOF)"
                            .to_owned(),
                    ),
                });
            } else if hit_kind == "gzip" {
                return Ok(Self {
                    path: path.to_path_buf(),
                    kind: InstallerKind::ZlibOverlay,
                    file_size,
                    overlay_offset: ov_off,
                    embedded_archive_offset: Some(hit_off),
                    embedded_archive_kind: Some("rsrc_gzip".to_owned()),
                    entries: vec![InstallerEntry {
                        virtual_path: "rsrc_payload.gz".to_owned(),
                        size: rsrc_sz.saturating_sub(hit_off.saturating_sub(rsrc_off)),
                        offset: hit_off,
                        method: "rsrc_gzip".to_owned(),
                    }],
                    seven_z: None,
                    inner_zip_member: None,
                    status_override: Some("complete"),
                    note: Some("Embedded gzip payload discovered inside PE .rsrc".to_owned()),
                });
            } else if hit_kind == "rar"
                && let Ok(rar) = crate::rar_inspect::inspect_rar_path(path)
            {
                let entries = rar
                    .entries
                    .iter()
                    .map(|e| InstallerEntry {
                        virtual_path: e.name.clone(),
                        size: e.unpacked_size,
                        offset: hit_off,
                        method: rar.format.to_owned(),
                    })
                    .collect();
                return Ok(Self {
                    path: path.to_path_buf(),
                    kind: InstallerKind::RarSfx,
                    file_size,
                    overlay_offset: ov_off,
                    embedded_archive_offset: Some(hit_off),
                    embedded_archive_kind: Some(rar.format.to_owned()),
                    entries,
                    seven_z: None,
                    inner_zip_member: None,
                    status_override: Some(rar.status),
                    note: rar.message,
                });
            }
        }

        let (nsis_off, embedded_7z, embedded_kind) =
            scan_file_for_markers(&mut file, payload_end, scan_start);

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
                status_override: None,
                note: None,
            });
        }

        if let Some(no) = nsis_off {
            let mut entries = parse_nsis_datablock_entries(&mut file, payload_end, no);
            if entries.is_empty() {
                entries.push(InstallerEntry {
                    virtual_path: "nsis_payload.bin".to_owned(),
                    size: payload_end.saturating_sub(no),
                    offset: no,
                    method: "nsis".to_owned(),
                });
            }
            let asar_hit = scan_for_asar_offset(&mut file, payload_end, no);
            if let Some(ao) = asar_hit {
                entries.push(InstallerEntry {
                    virtual_path: "resources/app.asar".to_owned(),
                    size: payload_end.saturating_sub(ao),
                    offset: ao,
                    method: "asar_carved".to_owned(),
                });
            }
            return Ok(Self {
                path: path.to_path_buf(),
                kind: InstallerKind::Nsis,
                file_size,
                overlay_offset: ov_off,
                embedded_archive_offset: asar_hit.or(Some(no)),
                embedded_archive_kind: asar_hit
                    .map(|_| "asar".to_owned())
                    .or_else(|| Some("nsis".to_owned())),
                entries,
                seven_z: None,
                inner_zip_member: None,
                status_override: None,
                note: None,
            });
        }

        if embedded_kind == Some("inno_setup")
            || (ov_off.is_some() && {
                let mut sig = [0u8; 4];
                file.seek(SeekFrom::Start(ov_off.unwrap()))
                    .ok()
                    .and_then(|_| file.read_exact(&mut sig).ok())
                    .is_some_and(|_| &sig == b"zlb\x1a")
            })
        {
            let (mut entries, encrypted, banner) =
                parse_inno_header_entries(&mut file, payload_end, ov_off.unwrap_or(0), None);
            // Enrich unencrypted Inno entries with carved PE sizes from `Setup.1` (`zlb\x1a` raw LZMA1).
            if !encrypted
                && let Some((s1_off, s1_end)) =
                    find_inno_setup1_range(&mut file, payload_end, ov_off)
                && let Some(dec) = decode_inno_setup1_solid_stream(
                    &mut file,
                    payload_end,
                    s1_off,
                    s1_end,
                    16 * 1024 * 1024,
                )
            {
                let pe_slices = carve_pe_headers_for_inspect(&dec);
                let mut pe_idx = 0usize;
                for e in &mut entries {
                    let low = e.virtual_path.to_ascii_lowercase();
                    if (low.ends_with(".exe") || low.ends_with(".dll"))
                        && let Some(&(_, sz)) = pe_slices.get(pe_idx)
                    {
                        e.size = sz as u64;
                        pe_idx += 1;
                    }
                }
                while pe_idx < pe_slices.len() {
                    let (off, sz) = pe_slices[pe_idx];
                    entries.push(InstallerEntry {
                        virtual_path: format!("setup1_payload_{pe_idx}.exe"),
                        size: sz as u64,
                        offset: s1_off + off as u64,
                        method: "inno_setup1".to_owned(),
                    });
                    pe_idx += 1;
                }
            }
            let status_override = if encrypted {
                Some("encrypted")
            } else if !entries.is_empty() {
                Some("complete")
            } else {
                Some("partial")
            };
            return Ok(Self {
                path: path.to_path_buf(),
                kind: InstallerKind::InnoSetup,
                file_size,
                overlay_offset: ov_off,
                embedded_archive_offset: ov_off,
                embedded_archive_kind: Some("inno_setup".to_owned()),
                entries,
                seven_z: None,
                inner_zip_member: None,
                status_override,
                note: banner.or_else(|| {
                    Some("Inno Setup archive parsed; pass --inno-password if encrypted".to_owned())
                }),
            });
        }

        // Wave 9.3: Sliced PE+ZIP overlay & raw zlib (`0x78`) overlay & WinRAR SFX overlay.
        if let Some(ov) = ov_off
            && ov + 4 <= payload_end
        {
            file.seek(SeekFrom::Start(ov))?;
            let mut sig = [0u8; 4];
            if file.read_exact(&mut sig).is_ok() {
                if &sig == b"PK\x03\x04" {
                    let reader =
                        FileSliceReader::new(File::open(path)?, ov, payload_end.saturating_sub(ov));
                    let mut entries = Vec::new();
                    let mut has_asar = false;
                    if let Ok(mut zip) = ZipArchive::new(reader) {
                        for i in 0..zip.len().min(MAX_CONTAINER_ENTRIES) {
                            if let Ok(e) = zip.by_index_raw(i)
                                && !e.is_dir()
                                && let Ok(nm) = e.name().map(|c| c.into_owned())
                            {
                                if nm.to_ascii_lowercase().ends_with(".asar") {
                                    has_asar = true;
                                }
                                entries.push(InstallerEntry {
                                    virtual_path: nm,
                                    size: e.size(),
                                    offset: ov,
                                    method: "zip_overlay".to_owned(),
                                });
                            }
                        }
                    }
                    let kind = if has_asar {
                        InstallerKind::Squirrel
                    } else {
                        InstallerKind::PeZipOverlay
                    };
                    return Ok(Self {
                        path: path.to_path_buf(),
                        kind,
                        file_size,
                        overlay_offset: ov_off,
                        embedded_archive_offset: Some(ov),
                        embedded_archive_kind: Some("zip_overlay".to_owned()),
                        entries,
                        seven_z: None,
                        inner_zip_member: None,
                        status_override: None,
                        note: None,
                    });
                }
                let take = payload_end.saturating_sub(ov).min(8 * 1024 * 1024) as usize;
                let mut zbuf = vec![0u8; take];
                file.seek(SeekFrom::Start(ov))?;
                let got = file.read(&mut zbuf).unwrap_or(0);
                let zslice = &zbuf[..got];
                let probe_limit = zslice.len().min(4096);
                let mut found_zlib: Option<(usize, Vec<u8>)> = None;
                for off in 0..probe_limit.saturating_sub(2) {
                    let b0 = zslice[off];
                    let b1 = zslice[off + 1];
                    if b0 == 0x78
                        && matches!(b1, 0x01 | 0x5E | 0x9C | 0xDA)
                        && ((u16::from(b0) << 8 | u16::from(b1)) % 31 == 0)
                    {
                        let mut dec = flate2::read::ZlibDecoder::new(&zslice[off..]);
                        let mut out = Vec::new();
                        if dec
                            .by_ref()
                            .take(8 * 1024 * 1024)
                            .read_to_end(&mut out)
                            .is_ok()
                            && (out.len() >= 64 || (off == 0 && !out.is_empty()))
                            && is_plausible_zlib_payload(&out, off == 0)
                        {
                            found_zlib = Some((off, out));
                            break;
                        }
                    }
                }
                if let Some((z_rel, out)) = found_zlib {
                    let inner_tag = if out.starts_with(b"MZ") {
                        "pe"
                    } else if out.starts_with(b"PK\x03\x04") {
                        "zip"
                    } else if out.starts_with(b"<DEST>") || out.starts_with(b"<") {
                        "script"
                    } else {
                        "blob"
                    };
                    let entries = vec![InstallerEntry {
                        virtual_path: format!("overlay.{inner_tag}"),
                        size: out.len() as u64,
                        offset: ov + z_rel as u64,
                        method: "zlib_overlay".to_owned(),
                    }];
                    return Ok(Self {
                        path: path.to_path_buf(),
                        kind: InstallerKind::ZlibOverlay,
                        file_size,
                        overlay_offset: ov_off,
                        embedded_archive_offset: Some(ov + z_rel as u64),
                        embedded_archive_kind: Some("zlib_overlay".to_owned()),
                        entries,
                        seven_z: None,
                        inner_zip_member: None,
                        status_override: Some("complete"),
                        note: Some(format!(
                            "Decoded {} B zlib overlay at +0x{z_rel:x} ({inner_tag})",
                            out.len()
                        )),
                    });
                }
                // Check InstallShield `ISSetupStream\0` embedded stream table.
                if let Ok(is_entries) = parse_installshield_stream_entries(path, ov, payload_end)
                    && !is_entries.is_empty()
                {
                    return Ok(Self {
                        path: path.to_path_buf(),
                        kind: InstallerKind::InstallShield,
                        file_size,
                        overlay_offset: ov_off,
                        embedded_archive_offset: Some(ov),
                        embedded_archive_kind: Some("installshield_stream".to_owned()),
                        entries: is_entries,
                        seven_z: None,
                        inner_zip_member: None,
                        status_override: Some("complete"),
                        note: Some("InstallShield ISSetupStream table parsed".to_owned()),
                    });
                }
            }
        }

        // Fallback: WinRAR SFX or InstallShield / spreadsheet-to-EXE wrapper.
        if let Ok(rar) = crate::rar_inspect::inspect_rar_path(path) {
            let entries = rar
                .entries
                .iter()
                .map(|e| InstallerEntry {
                    virtual_path: e.name.clone(),
                    size: e.unpacked_size,
                    offset: rar.sfx_offset.unwrap_or(0),
                    method: rar.format.to_owned(),
                })
                .collect();
            return Ok(Self {
                path: path.to_path_buf(),
                kind: InstallerKind::RarSfx,
                file_size,
                overlay_offset: ov_off,
                embedded_archive_offset: rar.sfx_offset,
                embedded_archive_kind: Some(rar.format.to_owned()),
                entries,
                seven_z: None,
                inner_zip_member: None,
                status_override: Some(rar.status),
                note: rar.message,
            });
        }

        if let Some(sig) = crate::rar_inspect::detect_commercial_wrapper(path) {
            let kind = if sig.kind == "install_shield" {
                InstallerKind::InstallShield
            } else {
                InstallerKind::SpreadsheetWrapper
            };
            return Ok(Self {
                path: path.to_path_buf(),
                kind,
                file_size,
                overlay_offset: ov_off,
                embedded_archive_offset: ov_off,
                embedded_archive_kind: Some(sig.kind.to_owned()),
                entries: Vec::new(),
                seven_z: None,
                inner_zip_member: None,
                status_override: Some("partial"),
                note: Some(format!("{}: {}", sig.label, sig.evidence)),
            });
        }

        // Wave 9.3+: PE custom `.rsrc` payload directory (`DLL`, `EXE`, `CAB`, large `RT_RCDATA`).
        if let Ok(reader) =
            crate::pe_resources::ResourceReader::open(path, crate::pe_resources::Limits::default())
        {
            let mut rsrc_entries = Vec::new();
            for e in &reader.tree.entries {
                if rsrc_entries.len() >= 256 {
                    break;
                }
                let tname = match (&e.type_key, e.type_name) {
                    (_, Some(s)) => s.to_owned(),
                    (crate::pe_resources::ResKey::Name(s), None) => s.clone(),
                    (crate::pe_resources::ResKey::Id(id), None) => format!("#{id}"),
                };
                let t_up = tname.to_ascii_uppercase();
                let is_payload_type = matches!(
                    t_up.as_str(),
                    "DLL" | "EXE" | "CAB" | "BIN" | "DATA" | "PAK" | "7Z" | "ZIP"
                );
                let is_large_rcdata = e.type_name == Some("RT_RCDATA") && e.size >= 16_384;
                if is_payload_type || is_large_rcdata {
                    let item_name = match &e.name {
                        crate::pe_resources::ResKey::Name(s) => s.clone(),
                        crate::pe_resources::ResKey::Id(id) => format!("{id}"),
                    };
                    rsrc_entries.push(InstallerEntry {
                        virtual_path: format!(".rsrc/{tname}/{item_name}"),
                        size: u64::from(e.size),
                        offset: e.file_offset.unwrap_or(0),
                        method: "pe_rsrc".to_owned(),
                    });
                }
            }
            if !rsrc_entries.is_empty() {
                let cnt = rsrc_entries.len();
                return Ok(Self {
                    path: path.to_path_buf(),
                    kind: InstallerKind::PeRsrcPayload,
                    file_size,
                    overlay_offset: ov_off,
                    embedded_archive_offset: rsrc_entries.first().map(|x| x.offset),
                    embedded_archive_kind: Some("pe_rsrc".to_owned()),
                    entries: rsrc_entries,
                    seven_z: None,
                    inner_zip_member: None,
                    status_override: Some("complete"),
                    note: Some(format!("Indexed {cnt} PE .rsrc payload resources")),
                });
            }
        }

        bail!(
            "file does not match NSIS, 7z, Squirrel, Inno Setup, WiX Burn, MSI, CAB, or RAR SFX formats"
        )
    }

    pub fn probe_kind(path: &Path) -> Option<InstallerKind> {
        Self::open(path).ok().map(|c| c.kind)
    }

    /// Read a specific virtual member inside a 7z/ZIP installer container into RAM.
    pub fn read_entry(&self, virtual_path: &str) -> Result<Vec<u8>> {
        if let Some(ref sz) = self.seven_z {
            let (nm, fsz, loc_opt) = sz
                .files
                .iter()
                .find(|(n, _, _)| n.eq_ignore_ascii_case(virtual_path) || n.ends_with(virtual_path))
                .with_context(|| format!("7z entry '{virtual_path}' not found"))?;
            let _ = nm;
            let (fidx, off_in) = loc_opt.context("7z entry is empty/directory")?;
            let folder = sz.folders.get(fidx).context("7z folder missing")?;
            let mut file = File::open(&self.path)?;
            let streams = read_7z_folder_packed_streams(&mut file, self.file_size, folder)?;
            let dec = decompress_7z_folder_dag(folder, &streams)?;
            let s = usize::try_from(off_in)?;
            let e = if *fsz > 0 {
                s.saturating_add(usize::try_from(*fsz)?).min(dec.len())
            } else {
                dec.len()
            };
            return Ok(dec.get(s..e).unwrap_or(&[]).to_vec());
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
            let mut folder_cache = std::collections::HashMap::<usize, Vec<u8>>::new();
            let mut total_written = 0u64;
            for (nm, fsz, loc_opt) in &sz.files {
                let Some((fidx, off_in)) = loc_opt else {
                    continue;
                };
                if total_written >= MAX_7Z_UNPACK_BYTES as u64 {
                    break;
                }
                if !folder_cache.contains_key(fidx) {
                    let Some(folder) = sz.folders.get(*fidx) else {
                        continue;
                    };
                    if folder.encrypted || folder.pack_size > MAX_7Z_UNPACK_BYTES as u64 {
                        continue;
                    }
                    let Ok(streams) =
                        read_7z_folder_packed_streams(&mut file, self.file_size, folder)
                    else {
                        continue;
                    };
                    let Ok(dec) = decompress_7z_folder_dag(folder, &streams) else {
                        continue;
                    };
                    folder_cache.insert(*fidx, dec);
                }
                let Some(fbuf) = folder_cache.get(fidx) else {
                    continue;
                };
                let s = (*off_in as usize).min(fbuf.len());
                let e = if *fsz > 0 {
                    s.saturating_add(*fsz as usize).min(fbuf.len())
                } else {
                    fbuf.len()
                };
                let slice = &fbuf[s..e];
                let rel = sanitize_rel_path(nm);
                let dst = out_dir.join(&rel);
                if let Some(p) = dst.parent() {
                    fs::create_dir_all(p)?;
                }
                fs::write(&dst, slice)?;
                total_written = total_written.saturating_add(slice.len() as u64);
                written.push(rel.to_string_lossy().replace('\\', "/"));
            }
        } else if self.kind == InstallerKind::InnoSetup && self.status_override != Some("encrypted")
        {
            let mut file = File::open(&self.path)?;
            if let Some((s1_off, s1_end)) =
                find_inno_setup1_range(&mut file, self.file_size, self.overlay_offset)
                && let Some(dec) = decode_inno_setup1_solid_stream(
                    &mut file,
                    self.file_size,
                    s1_off,
                    s1_end,
                    MAX_7Z_UNPACK_BYTES,
                )
            {
                let pe_slices = carve_pe_slices(&dec);
                let pe_names: Vec<String> = self
                    .entries
                    .iter()
                    .filter(|e| {
                        let l = e.virtual_path.to_ascii_lowercase();
                        l.ends_with(".exe") || l.ends_with(".dll")
                    })
                    .map(|e| e.virtual_path.clone())
                    .collect();
                for (i, (off, sz)) in pe_slices.into_iter().enumerate() {
                    let nm = pe_names
                        .get(i)
                        .cloned()
                        .unwrap_or_else(|| format!("inno_payload_{i}.exe"));
                    let rel = sanitize_rel_path(&nm);
                    let dst = out_dir.join(&rel);
                    if let Some(p) = dst.parent() {
                        fs::create_dir_all(p)?;
                    }
                    fs::write(&dst, &dec[off..off + sz])?;
                    written.push(rel.to_string_lossy().replace('\\', "/"));
                }
                // Always emit raw decompressed solid stream fallback if no PEs were carved.
                if written.is_empty() && !dec.is_empty() {
                    let dst = out_dir.join("inno_setup1_decompressed.bin");
                    fs::write(&dst, &dec)?;
                    written.push("inno_setup1_decompressed.bin".to_owned());
                }
            }
        } else if self.kind == InstallerKind::Nsis {
            let mut file = File::open(&self.path)?;
            let mut nsis_off_opt = self.entries.first().map(|e| e.offset);
            if nsis_off_opt.is_none() {
                nsis_off_opt = self.embedded_archive_offset;
            }
            if let Some(no) = nsis_off_opt
                && let Some((_hdr, payload_off, hlen, comp_len, is_non_solid)) =
                    read_nsis_header_bytes(&mut file, self.file_size, no)
            {
                let names: Vec<String> = self
                    .entries
                    .iter()
                    .filter(|e| !e.virtual_path.ends_with(".asar"))
                    .map(|e| e.virtual_path.clone())
                    .collect();
                if is_non_solid {
                    let mut pos = payload_off + 4 + comp_len as u64;
                    let mut idx = 0usize;
                    while pos + 4 <= self.file_size && written.len() < 128 {
                        let mut lb = [0u8; 4];
                        if file.seek(SeekFrom::Start(pos)).is_err()
                            || file.read_exact(&mut lb).is_err()
                        {
                            break;
                        }
                        let w = u32::from_le_bytes(lb);
                        let is_comp = (w & 0x8000_0000) != 0;
                        let sz = (w & 0x7FFF_FFFF) as usize;
                        if sz == 0 || sz > 64 * 1024 * 1024 || pos + 4 + sz as u64 > self.file_size
                        {
                            break;
                        }
                        let mut chunk = vec![0u8; sz];
                        if file.read_exact(&mut chunk).is_err() {
                            break;
                        }
                        let decoded = if is_comp {
                            decompress_nsis_chunk(&chunk, 64 * 1024 * 1024).unwrap_or(chunk)
                        } else {
                            chunk
                        };
                        if decoded.len() >= 64 {
                            let nm = names
                                .get(idx)
                                .cloned()
                                .unwrap_or_else(|| format!("nsis_block_{idx}.bin"));
                            let rel = sanitize_rel_path(&nm);
                            let dst = out_dir.join(&rel);
                            if let Some(p) = dst.parent() {
                                fs::create_dir_all(p)?;
                            }
                            fs::write(&dst, &decoded)?;
                            written.push(rel.to_string_lossy().replace('\\', "/"));
                            idx += 1;
                        }
                        pos += 4 + sz as u64;
                    }
                } else {
                    let take =
                        (self.file_size.saturating_sub(payload_off)).min(64 * 1024 * 1024) as usize;
                    let mut buf = vec![0u8; take];
                    if file.seek(SeekFrom::Start(payload_off)).is_ok()
                        && let Ok(got) = file.read(&mut buf)
                        && let Some(dec) = decompress_nsis_chunk(&buf[..got], 64 * 1024 * 1024)
                    {
                        let data_start = 4 + hlen;
                        if data_start < dec.len() {
                            let pe_slices = carve_pe_slices(&dec[data_start..]);
                            for (i, (off, sz)) in pe_slices.into_iter().enumerate() {
                                let nm = names
                                    .get(i)
                                    .cloned()
                                    .unwrap_or_else(|| format!("nsis_payload_{i}.exe"));
                                let rel = sanitize_rel_path(&nm);
                                let dst = out_dir.join(&rel);
                                if let Some(p) = dst.parent() {
                                    fs::create_dir_all(p)?;
                                }
                                let abs = data_start + off;
                                fs::write(&dst, &dec[abs..abs + sz])?;
                                written.push(rel.to_string_lossy().replace('\\', "/"));
                            }
                        }
                    }
                }
            }
        } else if self.kind == InstallerKind::WixBurn {
            written = crate::msi_cab::extract_wixburn_cabs_to_dir(&self.path, out_dir)?;
        } else if self.kind == InstallerKind::PeZipOverlay
            && let Some(ov) = self.overlay_offset
        {
            let reader = FileSliceReader::new(
                File::open(&self.path)?,
                ov,
                self.file_size.saturating_sub(ov),
            );
            let mut zip = ZipArchive::new(reader)?;
            let mut total = 0u64;
            for i in 0..zip.len().min(MAX_CONTAINER_ENTRIES) {
                let Ok(mut e) = zip.by_index(i) else { continue };
                if e.is_dir() || total.saturating_add(e.size()) > MAX_7Z_UNPACK_BYTES as u64 {
                    continue;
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
        } else if self.kind == InstallerKind::ZlibOverlay
            && let Some(off) = self.embedded_archive_offset
        {
            let mut file = File::open(&self.path)?;
            let take = (self.file_size.saturating_sub(off)).min(16 * 1024 * 1024) as usize;
            let mut buf = vec![0u8; take];
            file.seek(SeekFrom::Start(off))?;
            let got = file.read(&mut buf)?;
            let mut dec = flate2::read::ZlibDecoder::new(&buf[..got]);
            let mut out = Vec::new();
            if dec
                .by_ref()
                .take(MAX_7Z_UNPACK_BYTES as u64)
                .read_to_end(&mut out)
                .is_ok()
                && !out.is_empty()
            {
                let nm = self
                    .entries
                    .first()
                    .map(|e| e.virtual_path.clone())
                    .unwrap_or_else(|| "overlay.bin".to_owned());
                let rel = sanitize_rel_path(&nm);
                let dst = out_dir.join(&rel);
                fs::write(&dst, out)?;
                written.push(rel.to_string_lossy().replace('\\', "/"));
            }
        } else if self.kind == InstallerKind::PeRsrcPayload
            && let Ok(mut reader) = crate::pe_resources::ResourceReader::open(
                &self.path,
                crate::pe_resources::Limits::default(),
            )
        {
            let entries_clone = reader.tree.entries.clone();
            for e in entries_clone {
                if written.len() >= 256 {
                    break;
                }
                let tname = match (&e.type_key, e.type_name) {
                    (_, Some(s)) => s.to_owned(),
                    (crate::pe_resources::ResKey::Name(s), None) => s.clone(),
                    (crate::pe_resources::ResKey::Id(id), None) => format!("#{id}"),
                };
                let t_up = tname.to_ascii_uppercase();
                let is_payload = matches!(
                    t_up.as_str(),
                    "DLL" | "EXE" | "CAB" | "BIN" | "DATA" | "PAK" | "7Z" | "ZIP"
                ) || (e.type_name == Some("RT_RCDATA") && e.size >= 16_384);
                if is_payload && let Ok(data) = reader.data(&e) {
                    let iname = match &e.name {
                        crate::pe_resources::ResKey::Name(s) => s.clone(),
                        crate::pe_resources::ResKey::Id(id) => format!("{id}"),
                    };
                    let rel = sanitize_rel_path(&format!("rsrc/{tname}/{iname}"));
                    let dst = out_dir.join(&rel);
                    if let Some(p) = dst.parent() {
                        fs::create_dir_all(p)?;
                    }
                    fs::write(&dst, data)?;
                    written.push(rel.to_string_lossy().replace('\\', "/"));
                }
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
        let status = if let Some(ov) = self.status_override {
            ov
        } else {
            match self.kind {
                InstallerKind::InnoSetup => "partial",
                _ if self.entries.is_empty() => "partial",
                _ => "complete",
            }
        };
        let message = self.note.clone().or_else(|| match self.kind {
            InstallerKind::InnoSetup => Some(
                "Inno Setup banner detected; proprietary/encrypted Inno chunks are reported as partial"
                    .to_owned(),
            ),
            _ => None,
        });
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
    inspect_or_unpack_installer_with_opts(path, out_dir, list_only, None)
}

pub fn inspect_or_unpack_installer_with_opts(
    path: &Path,
    out_dir: Option<&Path>,
    list_only: bool,
    inno_password: Option<&str>,
) -> Result<DesktopInstallerReport> {
    let _ = inno_password;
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
    let _ = read_pe_security_dir_offset(bytes);
    let _ = read_pe_rsrc_range(bytes);
    let _ = strip_inno_crc_chunks(bytes);
    let mut p = 0usize;
    let _ = read_7z_varu64(bytes, &mut p);
    let _ = parse_7z_streams_info(bytes, &mut p, 0, 32);
    if bytes.starts_with(SEVEN_Z_MAGIC) {
        let mut copy = bytes.to_vec();
        decode_bcj_x86(&mut copy);
    }
    let _ = Cursor::new(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write as _;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    fn make_minimal_pe_with_rsrc(rsrc_payload: &[u8], overlay: &[u8]) -> Vec<u8> {
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let lf = 0x80usize;
        pe[lf..lf + 4].copy_from_slice(b"PE\0\0");
        pe[lf + 6..lf + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section (.rsrc)
        pe[lf + 20..lf + 22].copy_from_slice(&0xE0u16.to_le_bytes()); // PE32 opt header
        pe[lf + 24..lf + 26].copy_from_slice(&0x010Bu16.to_le_bytes());
        // Section header `.rsrc` at 0x80 + 24 + 0xE0 = 0x178
        let sh = lf + 24 + 0xE0;
        pe[sh..sh + 5].copy_from_slice(b".rsrc");
        let rsrc_raw_ptr = 0x400u32;
        let rsrc_raw_sz = ((rsrc_payload.len() + 0x1FF) & !0x1FF).max(0x200) as u32;
        pe[sh + 16..sh + 20].copy_from_slice(&rsrc_raw_sz.to_le_bytes());
        pe[sh + 20..sh + 24].copy_from_slice(&rsrc_raw_ptr.to_le_bytes());
        let mut rsrc = vec![0u8; rsrc_raw_sz as usize];
        rsrc[..rsrc_payload.len()].copy_from_slice(rsrc_payload);
        pe.extend_from_slice(&rsrc);
        let cert_off = pe.len() as u32 + overlay.len() as u32;
        pe.extend_from_slice(overlay);
        // Append fake Authenticode WIN_CERTIFICATE at EOF and set DataDirectory[4]
        if !overlay.is_empty() {
            let dd4 = lf + 24 + 96 + 32;
            pe[dd4..dd4 + 4].copy_from_slice(&cert_off.to_le_bytes());
            pe[dd4 + 4..dd4 + 8].copy_from_slice(&16u32.to_le_bytes());
            pe.extend_from_slice(&[0u8; 16]);
        }
        pe
    }

    #[test]
    fn wave9_3_pe_zip_overlay_zlib_overlay_inno_zlb_and_bcj2() {
        // 1. Sliced PE+ZIP overlay
        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut zip_buf);
            let opt =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            zw.start_file("pkg/setup.ini", opt).unwrap();
            zw.write_all(b"[app]\nname=demo\n").unwrap();
            zw.finish().unwrap();
        }
        let pe_zip = make_minimal_pe_with_rsrc(&[0u8; 16], &zip_buf.into_inner());
        let td = crate::oss_resolver::create_scoped_temp_dir("inst_w93").unwrap();
        let pz_path = td.path().join("pe_zip.exe");
        fs::write(&pz_path, &pe_zip).unwrap();
        let rep = inspect_or_unpack_installer(&pz_path, None, true).unwrap();
        assert_eq!(rep.kind, InstallerKind::PeZipOverlay);
        assert_eq!(rep.entry_count, 1);
        assert_eq!(rep.entries[0].virtual_path, "pkg/setup.ini");

        // 2. Raw zlib overlay
        let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
        z.write_all(b"MZstubpayload").unwrap();
        let pe_zlib = make_minimal_pe_with_rsrc(&[0u8; 16], &z.finish().unwrap());
        let zl_path = td.path().join("zlib_ov.exe");
        fs::write(&zl_path, &pe_zlib).unwrap();
        let zrep = inspect_or_unpack_installer(&zl_path, None, true).unwrap();
        assert_eq!(zrep.kind, InstallerKind::ZlibOverlay);
        assert_eq!(zrep.entries[0].virtual_path, "overlay.pe");

        // 3. Inno `zlb\x1a` CRC32 chunk strip
        let payload = b"inno_header_bytes";
        let mut zlb = b"zlb\x1a".to_vec();
        zlb.extend_from_slice(&crc32(payload).to_le_bytes());
        zlb.extend_from_slice(payload);
        assert_eq!(strip_inno_crc_chunks(&zlb).unwrap(), payload);

        // 4. 7z BCJ2 pure-Rust pass-through (no branch bytes)
        let main = b"ABCD";
        let range = [0u8; 8];
        let out = decode_bcj2(main, &[], &[], &range, 4).unwrap();
        assert_eq!(out, main);

        // 5. `.rsrc` 7z discovered past Authenticode EOF (skipping fake 6-byte SFX code literal!)
        let mut fake_rsrc = vec![0u8; 128];
        fake_rsrc[4..10].copy_from_slice(SEVEN_Z_MAGIC); // invalid StartHeader CRC -> must be skipped
        let mut real_7z = [0u8; 32];
        real_7z[0..6].copy_from_slice(SEVEN_Z_MAGIC);
        real_7z[6] = 0;
        real_7z[7] = 4;
        real_7z[12..20].copy_from_slice(&0u64.to_le_bytes()); // next_hdr_off
        real_7z[20..28].copy_from_slice(&0u64.to_le_bytes()); // next_hdr_sz
        real_7z[28..32].copy_from_slice(&crc32(&[]).to_le_bytes());
        let hdr_crc = crc32(&real_7z[12..32]);
        real_7z[8..12].copy_from_slice(&hdr_crc.to_le_bytes());
        assert!(!is_valid_7z_start_header(&fake_rsrc[4..36]));
        assert!(is_valid_7z_start_header(&real_7z));
        fake_rsrc[32..64].copy_from_slice(&real_7z);
        let pe_rsrc_7z = make_minimal_pe_with_rsrc(&fake_rsrc, &[0xAA; 8]);
        let r7_path = td.path().join("signed_rsrc.exe");
        fs::write(&r7_path, &pe_rsrc_7z).unwrap();
        let r7_rep = inspect_or_unpack_installer(&r7_path, None, true).unwrap();
        assert_eq!(r7_rep.kind, InstallerKind::SevenZip);
        assert_eq!(r7_rep.embedded_archive_kind.as_deref(), Some("rsrc_7z"));
        assert_eq!(r7_rep.embedded_archive_offset, Some(0x400 + 32));

        // 6. Inno `TCompressedBlockReader` UTF-16LE `{app}\tool.exe` extraction (uncompressed block)
        let mut inno_buf = b"Inno Setup Setup Data (6.3.0)".to_vec();
        inno_buf.resize(64, 0);
        let mut payload_u16 = Vec::new();
        for ch in "{app}\\tool.exe\0".encode_utf16() {
            payload_u16.extend_from_slice(&ch.to_le_bytes());
        }
        let mut chunk_stream = Vec::new();
        chunk_stream.extend_from_slice(&crc32(&payload_u16).to_le_bytes());
        chunk_stream.extend_from_slice(&payload_u16);
        let mut blk_hdr = [0u8; 9];
        blk_hdr[4..8].copy_from_slice(&(chunk_stream.len() as u32).to_le_bytes());
        blk_hdr[8] = 0; // uncompressed
        let b_crc = crc32(&blk_hdr[4..9]);
        blk_hdr[0..4].copy_from_slice(&b_crc.to_le_bytes());
        inno_buf.extend_from_slice(&blk_hdr);
        inno_buf.extend_from_slice(&chunk_stream);
        let (dec_hdr, enc) = decode_inno_setup0_block(&inno_buf, 0).unwrap();
        assert!(!enc);
        let mut inno_entries = Vec::new();
        extract_inno_paths_from_hdr(&dec_hdr, 0, "inno_setup0", &mut inno_entries);
        assert!(
            inno_entries
                .iter()
                .any(|e| e.virtual_path == "{app}/tool.exe"),
            "{inno_entries:?}"
        );
    }
}

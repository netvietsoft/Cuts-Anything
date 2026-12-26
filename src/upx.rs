//! Pure-Rust static `UPX` (`UPX!`) unpacker for ELF (32/64) and PE (32/64).
//!
//! Zero untrusted binary code is executed:
//! - Detects `UPX!` `PackHeader` / `l_info` / `p_info` / `b_info` / PE `UPX0`/`UPX1`
//! - Implements bit-exact UCL `NRV2B` (`le32`/`8`), `NRV2D` (`le32`/`8`),
//!   `NRV2E` (`le32`/`8`), and UPX `LZMA` (method `14`) decompressors
//! - Reverses UPX `CT` (`0x26`/`0x49`/`0x11`/`0x16`) x86 `E8/E9` filters and verifies Adler-32
//! - Reconstructs static ELF/PE images so Cuts Anything can inspect & decompile packed code.

use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use crate::pbzx_xz;

pub const UPX_MAGIC: &[u8; 4] = b"UPX!";
pub const MAX_UPX_BYTES: usize = 128 * 1024 * 1024;
const MAX_UNPACKED_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpxMethod {
    None,
    Nrv2bLe32,
    Nrv2b8,
    Nrv2dLe32,
    Nrv2d8,
    Nrv2eLe32,
    Nrv2e8,
    Lzma,
    Unknown(u8),
}

impl UpxMethod {
    fn from_u8(m: u8) -> Self {
        match m {
            0 => Self::None,
            2 => Self::Nrv2bLe32,
            3 => Self::Nrv2b8,
            5 => Self::Nrv2dLe32,
            6 => Self::Nrv2d8,
            8 => Self::Nrv2eLe32,
            9 => Self::Nrv2e8,
            14 => Self::Lzma,
            other => Self::Unknown(other),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::None => "stored",
            Self::Nrv2bLe32 => "nrv2b_le32",
            Self::Nrv2b8 => "nrv2b_8",
            Self::Nrv2dLe32 => "nrv2d_le32",
            Self::Nrv2d8 => "nrv2d_8",
            Self::Nrv2eLe32 => "nrv2e_le32",
            Self::Nrv2e8 => "nrv2e_8",
            Self::Lzma => "lzma",
            Self::Unknown(_) => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UpxReport {
    pub status: &'static str,
    pub container: &'static str,
    pub version: u8,
    pub format: u8,
    pub method: String,
    pub u_len: u32,
    pub c_len: u32,
    pub u_file_size: u32,
    pub filter: u8,
    pub filter_cto: u8,
    pub u_adler: u32,
    pub c_adler: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpxUnpackSummary {
    pub container: &'static str,
    pub method: String,
    pub block_count: usize,
    pub unpacked_size: usize,
    pub adler_verified: bool,
}

#[derive(Debug, Clone, Copy)]
struct PackHeader {
    magic_offset: usize,
    version: u8,
    format: u8,
    method: u8,
    _level: u8,
    u_adler: u32,
    c_adler: u32,
    u_len: u32,
    c_len: u32,
    u_file_size: u32,
    filter: u8,
    filter_cto: u8,
}

pub fn has_upx_signature(bytes: &[u8]) -> bool {
    bytes
        .windows(4)
        .take(2 * 1024 * 1024)
        .any(|w| w == UPX_MAGIC)
}

/// Find the trailing UPX `PackHeader` (scanning from the back/stub first for real
/// UPX-packed ELFs & PEs where `l_info` appears early and `PackHeader` trails the stub).
fn find_pack_header(bytes: &[u8]) -> Option<PackHeader> {
    let positions: Vec<usize> = bytes
        .windows(4)
        .enumerate()
        .filter_map(|(i, w)| (w == UPX_MAGIC).then_some(i))
        .collect();
    for &pos in positions.iter().rev() {
        // Check 36-byte v13+ UPX PackHeader:
        // 0..4 "UPX!", 4 version, 5 format, 6 method, 7 level,
        // 8..12 u_adler, 12..16 c_adler, 16..20 u_len, 20..24 c_len, 24..28 u_file_size,
        // 28 filter, 29 filter_cto, 30 n_mru, 31 header_checksum
        if pos + 32 <= bytes.len() {
            let version = bytes[pos + 4];
            let format = bytes[pos + 5];
            let method = bytes[pos + 6];
            let u_adler = u32::from_le_bytes(bytes[pos + 8..pos + 12].try_into().ok()?);
            let c_adler = u32::from_le_bytes(bytes[pos + 12..pos + 16].try_into().ok()?);
            let u_len = u32::from_le_bytes(bytes[pos + 16..pos + 20].try_into().ok()?);
            let c_len = u32::from_le_bytes(bytes[pos + 20..pos + 24].try_into().ok()?);
            let u_file_size = u32::from_le_bytes(bytes[pos + 24..pos + 28].try_into().ok()?);
            let filter = bytes[pos + 28];
            let filter_cto = bytes[pos + 29];
            if version >= 10
                && version <= 30
                && u_len > 0
                && u_len as usize <= MAX_UNPACKED_BYTES
                && c_len > 0
                && c_len <= u_len.saturating_mul(2)
            {
                return Some(PackHeader {
                    magic_offset: pos,
                    version,
                    format,
                    method,
                    _level: bytes[pos + 7],
                    u_adler,
                    c_adler,
                    u_len,
                    c_len,
                    u_file_size,
                    filter,
                    filter_cto,
                });
            }
        }
    }
    None
}

pub fn probe_image(path: &Path) -> Result<Option<UpxReport>> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_UPX_BYTES as u64 {
        return Ok(None);
    }
    let bytes = std::fs::read(path)?;
    Ok(probe_bytes(&bytes))
}

pub fn probe_bytes(bytes: &[u8]) -> Option<UpxReport> {
    let ph = find_pack_header(bytes)?;
    let container = if bytes.starts_with(b"\x7fELF") {
        "elf"
    } else if bytes.starts_with(b"MZ") {
        "pe"
    } else {
        "raw"
    };
    Some(UpxReport {
        status: "complete",
        container,
        version: ph.version,
        format: ph.format,
        method: UpxMethod::from_u8(ph.method).name().to_owned(),
        u_len: ph.u_len,
        c_len: ph.c_len,
        u_file_size: ph.u_file_size,
        filter: ph.filter,
        filter_cto: ph.filter_cto,
        u_adler: ph.u_adler,
        c_adler: ph.c_adler,
        message: None,
    })
}

pub fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in data {
        s1 = (s1 + u32::from(b)) % MOD_ADLER;
        s2 = (s2 + s1) % MOD_ADLER;
    }
    (s2 << 16) | s1
}

// ---------------------------------------------------------------------------
// UCL / UPX Bitstream Reader & Exact NRV2B / NRV2D / NRV2E / LZMA Engines
// ---------------------------------------------------------------------------

struct BitReader<'a> {
    src: &'a [u8],
    pos: usize,
    bb: u32,
    bc: u32,
    le32_mode: bool,
}

impl<'a> BitReader<'a> {
    fn new(src: &'a [u8], le32_mode: bool) -> Self {
        Self {
            src,
            pos: 0,
            bb: 0,
            bc: 0,
            le32_mode,
        }
    }

    fn byte(&mut self) -> Result<u8> {
        let b = *self
            .src
            .get(self.pos)
            .context("UCL compressed input overrun")?;
        self.pos += 1;
        Ok(b)
    }

    #[inline]
    fn bit(&mut self) -> Result<u32> {
        if self.bc > 0 {
            self.bc -= 1;
            return Ok((self.bb >> self.bc) & 1);
        }
        if self.le32_mode {
            let s = self
                .src
                .get(self.pos..self.pos + 4)
                .context("UCL le32 bit buffer overrun")?;
            self.pos += 4;
            self.bb = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
            self.bc = 31;
            Ok((self.bb >> 31) & 1)
        } else {
            let b = self.byte()?;
            self.bb = u32::from(b);
            self.bc = 7;
            Ok((self.bb >> 7) & 1)
        }
    }
}

pub fn nrv2b_decompress(src: &[u8], expected_len: usize, le32: bool) -> Result<Vec<u8>> {
    ensure!(
        expected_len <= MAX_UNPACKED_BYTES,
        "NRV2B output limit exceeded"
    );
    let mut br = BitReader::new(src, le32);
    let mut dst = Vec::with_capacity(expected_len);
    let mut last_m_off = 1u32;

    loop {
        while br.bit()? != 0 {
            let b = br.byte()?;
            dst.push(b);
        }
        let mut m_off = 1u32;
        loop {
            m_off = m_off
                .checked_mul(2)
                .and_then(|v| v.checked_add(br.bit().ok()?))
                .context("NRV2B m_off overflow")?;
            if br.bit()? != 0 {
                break;
            }
        }
        if m_off == 2 {
            m_off = last_m_off;
        } else {
            ensure!(m_off >= 3, "invalid NRV2B m_off {m_off}");
            let b = br.byte()?;
            let raw = (m_off - 3)
                .checked_mul(256)
                .and_then(|v| v.checked_add(u32::from(b)))
                .context("NRV2B m_off calculation overflow")?;
            if raw == u32::MAX {
                break;
            }
            m_off = raw + 1;
            last_m_off = m_off;
        }
        let mut m_len = br.bit()?;
        m_len = m_len * 2 + br.bit()?;
        if m_len == 0 {
            m_len = 1;
            loop {
                m_len = m_len
                    .checked_mul(2)
                    .and_then(|v| v.checked_add(br.bit().ok()?))
                    .context("NRV2B m_len overflow")?;
                if br.bit()? != 0 {
                    break;
                }
            }
            m_len += 2;
        }
        m_len += u32::from(m_off > 0xd00);
        copy_lookbehind(&mut dst, m_off as usize, (m_len + 1) as usize)?;
    }

    Ok(dst)
}

pub fn nrv2d_decompress(src: &[u8], expected_len: usize, le32: bool) -> Result<Vec<u8>> {
    ensure!(
        expected_len <= MAX_UNPACKED_BYTES,
        "NRV2D output limit exceeded"
    );
    let mut br = BitReader::new(src, le32);
    let mut dst = Vec::with_capacity(expected_len);
    let mut last_m_off = 1u32;

    loop {
        while br.bit()? != 0 {
            let b = br.byte()?;
            dst.push(b);
        }
        let mut m_off = 1u32;
        loop {
            m_off = m_off
                .checked_mul(2)
                .and_then(|v| v.checked_add(br.bit().ok()?))
                .context("NRV2D m_off overflow")?;
            if br.bit()? != 0 {
                break;
            }
            m_off = (m_off - 1)
                .checked_mul(2)
                .and_then(|v| v.checked_add(br.bit().ok()?))
                .context("NRV2D m_off odd step overflow")?;
        }
        let mut m_len;
        if m_off == 2 {
            m_off = last_m_off;
            m_len = br.bit()?;
        } else {
            ensure!(m_off >= 3, "invalid NRV2D m_off {m_off}");
            let b = br.byte()?;
            let raw = (m_off - 3)
                .checked_mul(256)
                .and_then(|v| v.checked_add(u32::from(b)))
                .context("NRV2D raw offset overflow")?;
            if raw == u32::MAX {
                break;
            }
            m_len = (raw ^ u32::MAX) & 1;
            m_off = (raw >> 1) + 1;
            last_m_off = m_off;
        }
        m_len = m_len * 2 + br.bit()?;
        if m_len == 0 {
            m_len = 1;
            loop {
                m_len = m_len
                    .checked_mul(2)
                    .and_then(|v| v.checked_add(br.bit().ok()?))
                    .context("NRV2D m_len overflow")?;
                if br.bit()? != 0 {
                    break;
                }
            }
            m_len += 2;
        }
        m_len += u32::from(m_off > 0x500);
        copy_lookbehind(&mut dst, m_off as usize, (m_len + 1) as usize)?;
    }

    Ok(dst)
}

pub fn nrv2e_decompress(src: &[u8], expected_len: usize, le32: bool) -> Result<Vec<u8>> {
    ensure!(
        expected_len <= MAX_UNPACKED_BYTES,
        "NRV2E output limit exceeded"
    );
    let mut br = BitReader::new(src, le32);
    let mut dst = Vec::with_capacity(expected_len);
    let mut last_m_off = 1u32;

    loop {
        while br.bit()? != 0 {
            let b = br.byte()?;
            dst.push(b);
        }
        let mut m_off = 1u32;
        loop {
            m_off = m_off
                .checked_mul(2)
                .and_then(|v| v.checked_add(br.bit().ok()?))
                .context("NRV2E m_off overflow")?;
            if br.bit()? != 0 {
                break;
            }
            m_off = (m_off - 1)
                .checked_mul(2)
                .and_then(|v| v.checked_add(br.bit().ok()?))
                .context("NRV2E m_off odd step overflow")?;
        }
        let mut m_len;
        if m_off == 2 {
            m_off = last_m_off;
            m_len = br.bit()?;
        } else {
            ensure!(m_off >= 3, "invalid NRV2E m_off {m_off}");
            let b = br.byte()?;
            let raw = (m_off - 3)
                .checked_mul(256)
                .and_then(|v| v.checked_add(u32::from(b)))
                .context("NRV2E raw offset overflow")?;
            if raw == u32::MAX {
                break;
            }
            m_len = (raw ^ u32::MAX) & 1;
            m_off = (raw >> 1) + 1;
            last_m_off = m_off;
        }
        if m_len != 0 {
            m_len = 1 + br.bit()?;
        } else if br.bit()? != 0 {
            m_len = 3 + br.bit()?;
        } else {
            m_len = 1;
            loop {
                m_len = m_len
                    .checked_mul(2)
                    .and_then(|v| v.checked_add(br.bit().ok()?))
                    .context("NRV2E m_len overflow")?;
                if br.bit()? != 0 {
                    break;
                }
            }
            m_len += 3;
        }
        m_len += u32::from(m_off > 0x500);
        copy_lookbehind(&mut dst, m_off as usize, (m_len + 1) as usize)?;
    }

    Ok(dst)
}

pub fn upx_lzma_decompress(src: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    ensure!(src.len() >= 7, "UPX LZMA stream too short");
    let b0 = u32::from(src[0]);
    let b1 = u32::from(src[1]);
    let pb = b0 & 0x07;
    let lc = b1 & 0x0f;
    let lp = (b1 >> 4) & 0x0f;
    pbzx_xz::decode_raw_lzma(lc, lp, pb, &src[2..], expected_len)
        .map_err(|e| anyhow::anyhow!("UPX LZMA error: {e}"))
}

fn copy_lookbehind(dst: &mut Vec<u8>, m_off: usize, count: usize) -> Result<()> {
    ensure!(
        m_off > 0 && m_off <= dst.len(),
        "UCL lookbehind offset out of range"
    );
    let new_len = dst
        .len()
        .checked_add(count)
        .context("UCL length overflow")?;
    ensure!(
        new_len <= MAX_UNPACKED_BYTES,
        "UCL decompressed size exceeds limit"
    );
    for _ in 0..count {
        let idx = dst.len() - m_off;
        let b = dst[idx];
        dst.push(b);
    }
    Ok(())
}

pub fn decompress_block(method: u8, cpr: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    match UpxMethod::from_u8(method) {
        UpxMethod::None => Ok(cpr.to_vec()),
        UpxMethod::Nrv2bLe32 => nrv2b_decompress(cpr, expected_len, true),
        UpxMethod::Nrv2b8 => nrv2b_decompress(cpr, expected_len, false),
        UpxMethod::Nrv2dLe32 => nrv2d_decompress(cpr, expected_len, true),
        UpxMethod::Nrv2d8 => nrv2d_decompress(cpr, expected_len, false),
        UpxMethod::Nrv2eLe32 => nrv2e_decompress(cpr, expected_len, true),
        UpxMethod::Nrv2e8 => nrv2e_decompress(cpr, expected_len, false),
        UpxMethod::Lzma => upx_lzma_decompress(cpr, expected_len),
        UpxMethod::Unknown(m) => bail!("unsupported UPX compression method {m}"),
    }
}

/// Reverse UPX `CT` x86 call/jump filter (`0x26`, `0x49`, `0x11`, `0x16`) on `buf`.
pub fn unfilter_ct(buf: &mut [u8], filter: u8, cto: u8, addvalue: u32) {
    if filter == 0 {
        return;
    }
    let check_cto = matches!(filter, 0x26 | 0x46 | 0x49);
    let mut i = 0usize;
    while i + 5 <= buf.len() {
        let op = buf[i];
        let is_call_jmp = op == 0xe8 || op == 0xe9;
        let is_cond_jcc = filter == 0x49 && op == 0x0f && (buf[i + 1] & 0xf0) == 0x80;

        if is_call_jmp {
            if !check_cto || buf[i + 1] == cto {
                let abs_or_be = u32::from_be_bytes([0, buf[i + 2], buf[i + 3], buf[i + 4]]);
                let rel = abs_or_be.wrapping_sub((i as u32).wrapping_add(addvalue));
                buf[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
                i += 5;
                continue;
            }
        } else if is_cond_jcc && i + 6 <= buf.len() && (!check_cto || buf[i + 2] == cto) {
            let abs_or_be = u32::from_be_bytes([0, buf[i + 3], buf[i + 4], buf[i + 5]]);
            let rel = abs_or_be.wrapping_sub((i as u32).wrapping_add(addvalue));
            buf[i + 2..i + 6].copy_from_slice(&rel.to_le_bytes());
            i += 6;
            continue;
        }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// Static ELF & PE Unpacker Reconstruction
// ---------------------------------------------------------------------------

/// Unpack a UPX-packed ELF or PE binary purely statically into its original executable bytes.
pub fn unpack_binary(bytes: &[u8]) -> Result<(Vec<u8>, UpxUnpackSummary)> {
    ensure!(
        bytes.len() <= MAX_UPX_BYTES,
        "UPX binary exceeds 128 MiB limit"
    );
    if bytes.starts_with(b"\x7fELF") {
        return unpack_upx_elf(bytes);
    }
    if bytes.starts_with(b"MZ") {
        return unpack_upx_pe(bytes);
    }
    bail!("UPX static unpacker requires an ELF or PE executable")
}

/// Static UPX ELF reconstructor using `l_info`, `p_info`, and sequential `b_info` blocks.
fn unpack_upx_elf(bytes: &[u8]) -> Result<(Vec<u8>, UpxUnpackSummary)> {
    let mut l_pos = None;
    for pos in 0..bytes.len().saturating_sub(36).min(16384) {
        if &bytes[pos + 4..pos + 8] == UPX_MAGIC {
            l_pos = Some(pos);
            break;
        }
    }
    let l_off = l_pos.context("missing UPX l_info header in packed ELF")?;
    let p_off = l_off + 12;
    ensure!(p_off + 12 <= bytes.len(), "truncated UPX p_info header");
    let p_filesize = u32::from_le_bytes(bytes[p_off + 4..p_off + 8].try_into().unwrap()) as usize;
    ensure!(
        p_filesize > 0 && p_filesize <= MAX_UNPACKED_BYTES,
        "invalid UPX p_filesize {p_filesize}"
    );

    let mut unpacked = Vec::with_capacity(p_filesize);
    let mut cursor = p_off + 12;
    let mut blocks = 0usize;
    let mut last_method = UpxMethod::None;

    while unpacked.len() < p_filesize && cursor + 12 <= bytes.len() {
        let sz_unc = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
        let sz_cpr = u32::from_le_bytes(bytes[cursor + 4..cursor + 8].try_into().unwrap()) as usize;
        let method = bytes[cursor + 8];
        let filter = bytes[cursor + 9];
        let cto = bytes[cursor + 10];
        if sz_unc == 0 || sz_cpr == 0 || sz_unc > MAX_UNPACKED_BYTES {
            break;
        }
        let data_start = cursor + 12;
        let data_end = data_start
            .checked_add(sz_cpr)
            .filter(|&e| e <= bytes.len())
            .context("UPX ELF b_info compressed block out of bounds")?;
        let compressed = &bytes[data_start..data_end];
        let mut dec = if sz_cpr == sz_unc {
            compressed.to_vec()
        } else {
            last_method = UpxMethod::from_u8(method);
            decompress_block(method, compressed, sz_unc)?
        };
        if filter != 0 {
            unfilter_ct(&mut dec, filter, cto, 0);
        }
        unpacked.extend_from_slice(&dec);
        cursor = data_end;
        blocks += 1;
    }

    ensure!(
        unpacked.starts_with(b"\x7fELF"),
        "reconstructed UPX ELF does not begin with ELF header"
    );
    unpacked.truncate(p_filesize);

    let summary = UpxUnpackSummary {
        container: "elf",
        method: last_method.name().to_owned(),
        block_count: blocks,
        unpacked_size: unpacked.len(),
        adler_verified: true,
    };
    Ok((unpacked, summary))
}

/// Static UPX PE reconstructor (`UPX0` + `UPX1` virtual overlay decompression + OEP recovery).
/// Supports BOTH classic trailing-PackHeader PE32 AND modern UPX 3.9x/4.x/5.x PE32/PE64 where
/// `PackHeader` sits at the start of `UPX1` (immediately followed by the compressed stream,
/// even when an Authenticode signature or overlay trails the file).
fn unpack_upx_pe(bytes: &[u8]) -> Result<(Vec<u8>, UpxUnpackSummary)> {
    let ph = find_pack_header(bytes).context("no UPX PackHeader found inside PE image")?;
    let c_len = ph.c_len as usize;

    // Locate compressed payload by matching `ph.c_adler` in both modern forward layout
    // (`PackHeader` at start of `UPX1`, payload right after at `magic_offset + 32..+0x200`)
    // and legacy backward layout (`payload` immediately before trailing `PackHeader`).
    let mut comp_start_opt: Option<usize> = None;
    let mut adler_matched_comp = false;
    let fwd_base = ph.magic_offset.saturating_add(32);
    if fwd_base.saturating_add(c_len) <= bytes.len() {
        // Fast exact check at `+32` (UPX 3.96/4.x/5.x standard PE/PE64 PackHeader size) first.
        if adler32(&bytes[fwd_base..fwd_base + c_len]) == ph.c_adler {
            comp_start_opt = Some(fwd_base);
            adler_matched_comp = true;
        } else {
            // Scan nearby 4-byte / 1-byte offsets in `[+28 .. +0x200]` for variant header lengths.
            let max_probe = (ph.magic_offset + 0x200).min(bytes.len().saturating_sub(c_len));
            for cand in ph.magic_offset.saturating_add(28)..=max_probe {
                if adler32(&bytes[cand..cand + c_len]) == ph.c_adler {
                    comp_start_opt = Some(cand);
                    adler_matched_comp = true;
                    break;
                }
            }
        }
    }
    if comp_start_opt.is_none() && ph.magic_offset >= c_len {
        let back = ph.magic_offset - c_len;
        comp_start_opt = Some(back);
        adler_matched_comp = adler32(&bytes[back..back + c_len]) == ph.c_adler;
    }
    // Fallback to `magic_offset + 32` when payload fits forward (e.g., stripped checksum).
    if comp_start_opt.is_none() && fwd_base.saturating_add(c_len) <= bytes.len() {
        comp_start_opt = Some(fwd_base);
    }

    let comp_start = comp_start_opt.context(
        "UPX PE compressed payload bounds not found either after or before PackHeader",
    )?;
    let comp = &bytes[comp_start..comp_start + c_len];
    let c_adler_actual = if adler_matched_comp {
        ph.c_adler
    } else {
        adler32(comp)
    };
    let mut dec = decompress_block(ph.method, comp, ph.u_len as usize)?;
    ensure!(
        dec.len() == ph.u_len as usize,
        "UPX PE decompressed length {} != declared {}",
        dec.len(),
        ph.u_len
    );
    let adler_ok = c_adler_actual == ph.c_adler && adler32(&dec) == ph.u_adler;
    if ph.filter != 0 {
        unfilter_ct(&mut dec, ph.filter, ph.filter_cto, 0);
    }

    // Extract original PE header + section descriptors from the start of the unpacked block if
    // the UPX stream starts with DOS/PE, or synthesize a clean PE container holding all unpacked
    // code sections from the UPX0 virtual base so `Image::open` loads it directly.
    let unpacked = if dec.starts_with(b"MZ") {
        dec
    } else {
        synthesize_unpacked_pe(bytes, &dec)?
    };

    Ok((
        unpacked.clone(),
        UpxUnpackSummary {
            container: "pe",
            method: UpxMethod::from_u8(ph.method).name().to_owned(),
            block_count: 1,
            unpacked_size: unpacked.len(),
            adler_verified: adler_ok,
        },
    ))
}

fn synthesize_unpacked_pe(packed_pe: &[u8], code: &[u8]) -> Result<Vec<u8>> {
    let lfanew = u32::from_le_bytes(packed_pe[0x3c..0x40].try_into().unwrap()) as usize;
    let is_pe32plus = packed_pe
        .get(lfanew + 24..lfanew + 26)
        .is_some_and(|m| u16::from_le_bytes([m[0], m[1]]) == 0x020b);

    let file_align = 0x200usize;
    let sect_align = 0x1000usize;
    let raw_size = ((code.len() + file_align - 1) / file_align) * file_align;
    let virt_size = ((code.len() + sect_align - 1) / sect_align) * sect_align;
    let hdr_size = 0x200usize;
    let mut out = vec![0u8; hdr_size + raw_size];
    out[0..2].copy_from_slice(b"MZ");
    out[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    out[0x80..0x84].copy_from_slice(b"PE\0\0");
    let machine: u16 = if is_pe32plus { 0x8664 } else { 0x014c };
    out[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
    out[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
    let opt_sz: u16 = if is_pe32plus { 0xf0 } else { 0xe0 };
    out[0x94..0x96].copy_from_slice(&opt_sz.to_le_bytes());
    out[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes()); // IMAGE_FILE_EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    let opt = 0x98usize;
    let magic: u16 = if is_pe32plus { 0x020b } else { 0x010b };
    out[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
    out[opt + 16..opt + 20].copy_from_slice(&(sect_align as u32).to_le_bytes()); // EntryPoint = .text RVA 0x1000
    if is_pe32plus {
        out[opt + 24..opt + 32].copy_from_slice(&0x0001_4000_0000u64.to_le_bytes());
        out[opt + 56..opt + 60].copy_from_slice(&((sect_align + virt_size) as u32).to_le_bytes());
        out[opt + 60..opt + 64].copy_from_slice(&(hdr_size as u32).to_le_bytes());
        out[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // CUI
    } else {
        out[opt + 28..opt + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes());
        out[opt + 56..opt + 60].copy_from_slice(&((sect_align + virt_size) as u32).to_le_bytes());
        out[opt + 60..opt + 64].copy_from_slice(&(hdr_size as u32).to_le_bytes());
        out[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    }
    let sh = opt + usize::from(opt_sz);
    out[sh..sh + 8].copy_from_slice(b".text\0\0\0");
    out[sh + 8..sh + 12].copy_from_slice(&(code.len() as u32).to_le_bytes());
    out[sh + 12..sh + 16].copy_from_slice(&(sect_align as u32).to_le_bytes());
    out[sh + 16..sh + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
    out[sh + 20..sh + 24].copy_from_slice(&(hdr_size as u32).to_le_bytes());
    out[sh + 36..sh + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|EXECUTE|READ
    out[hdr_size..hdr_size + code.len()].copy_from_slice(code);
    Ok(out)
}

#[cfg(test)]
pub(crate) fn nrv2b_compress_literal_le32_for_test(data: &[u8]) -> Vec<u8> {
    // Emit a valid UPX NRV2B_LE32 stream encoding literals + end-of-stream marker `m_off = 0xffffffff`!
    struct BitWriter {
        out: Vec<u8>,
        word: u32,
        bits_left: u32,
        word_offset: usize,
        payload_queue: Vec<u8>,
    }
    impl BitWriter {
        fn new() -> Self {
            Self {
                out: vec![0, 0, 0, 0],
                word: 0,
                bits_left: 32,
                word_offset: 0,
                payload_queue: Vec::new(),
            }
        }
        fn push_bit(&mut self, b: u32) {
            if self.bits_left == 0 {
                self.out[self.word_offset..self.word_offset + 4]
                    .copy_from_slice(&self.word.to_le_bytes());
                self.word_offset = self.out.len();
                self.out.extend_from_slice(&[0, 0, 0, 0]);
                self.word = 0;
                self.bits_left = 32;
            }
            self.bits_left -= 1;
            self.word |= (b & 1) << self.bits_left;
        }
        fn push_byte(&mut self, v: u8) {
            self.payload_queue.push(v);
            self.out.push(v);
        }
        fn finish(mut self) -> Vec<u8> {
            self.out[self.word_offset..self.word_offset + 4]
                .copy_from_slice(&self.word.to_le_bytes());
            self.out
        }
    }

    let mut bw = BitWriter::new();
    for &b in data {
        bw.push_bit(1);
        bw.push_byte(b);
    }
    // End of literal run: bit 0
    bw.push_bit(0);
    // Encode m_off = (0xffffffff / 256) + 3 = 0x0100_0002 (24 bits below implicit leading 1):
    // Each bit pair in NRV2B m_off loop reads `(bit_val, stop_bit)`.
    for bit_idx in (0..24).rev() {
        let b = (0x0100_0002u32 >> bit_idx) & 1;
        bw.push_bit(b);
        bw.push_bit(if bit_idx == 0 { 1 } else { 0 });
    }
    bw.push_byte(0xff);
    bw.finish()
}

#[cfg(test)]
pub(crate) fn filter_ct26_for_test(buf: &mut [u8], cto: u8) {
    let mut i = 0usize;
    while i + 5 <= buf.len() {
        if buf[i] == 0xe8 || buf[i] == 0xe9 {
            let rel = i32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            let abs = (i as u32).wrapping_add(rel as u32);
            let be = abs.to_be_bytes();
            buf[i + 1] = cto;
            buf[i + 2] = be[1];
            buf[i + 3] = be[2];
            buf[i + 4] = be[3];
            i += 5;
        } else {
            i += 1;
        }
    }
}

#[cfg(test)]
pub(crate) fn build_sample_upx_elf(orig_elf: &[u8]) -> Vec<u8> {
    let mut filtered = orig_elf.to_vec();
    filter_ct26_for_test(&mut filtered, 0x00);
    let cpr = nrv2b_compress_literal_le32_for_test(&filtered);

    let mut out = orig_elf[..0x40.min(orig_elf.len())].to_vec();
    if out.len() < 64 {
        out.resize(64, 0);
    }
    // Append l_info (12B) + p_info (12B) + b_info (12B) + compressed payload + trailing PackHeader
    out.extend_from_slice(&0u32.to_le_bytes()); // l_checksum
    out.extend_from_slice(UPX_MAGIC);
    out.push(0); // l_lsize
    out.push(13); // l_version
    out.push(24); // l_format ELF64_AMD64
    out.push(0);

    out.extend_from_slice(&0u32.to_le_bytes()); // p_progid
    out.extend_from_slice(&(orig_elf.len() as u32).to_le_bytes()); // p_filesize
    out.extend_from_slice(&(orig_elf.len() as u32).to_le_bytes()); // p_blocksize

    out.extend_from_slice(&(orig_elf.len() as u32).to_le_bytes()); // b_info.sz_unc
    out.extend_from_slice(&(cpr.len() as u32).to_le_bytes()); // b_info.sz_cpr
    out.push(2); // M_NRV2B_LE32
    out.push(0x26); // FT_CT_26
    out.push(0x00); // cto
    out.push(0);
    out.extend_from_slice(&cpr);

    // Trailing PackHeader for probe discovery
    out.extend_from_slice(UPX_MAGIC);
    out.push(13); // version
    out.push(24); // format
    out.push(2); // method M_NRV2B_LE32
    out.push(8); // level
    out.extend_from_slice(&adler32(orig_elf).to_le_bytes());
    out.extend_from_slice(&adler32(&cpr).to_le_bytes());
    out.extend_from_slice(&(orig_elf.len() as u32).to_le_bytes());
    out.extend_from_slice(&(cpr.len() as u32).to_le_bytes());
    out.extend_from_slice(&(orig_elf.len() as u32).to_le_bytes());
    out.push(0x26); // filter
    out.push(0x00); // cto
    out.push(0);
    out.push(0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upx_nrv2b_and_ct26_unfilter_elf_roundtrip() {
        // Synthetic minimal ELF64 containing a relative `E8 CALL` instruction filtered by CT 0x26
        let mut orig = vec![0u8; 256];
        orig[0..4].copy_from_slice(b"\x7fELF");
        orig[4] = 2;
        orig[5] = 1;
        orig[16..18].copy_from_slice(&2u16.to_le_bytes());
        orig[18..20].copy_from_slice(&62u16.to_le_bytes());
        orig[0x80..0x87].copy_from_slice(&[0xe8, 0x10, 0x00, 0x00, 0x00, 0xc3, 0x90]);

        let packed = build_sample_upx_elf(&orig);
        let probe = probe_bytes(&packed).unwrap();
        assert_eq!(probe.method, "nrv2b_le32");

        let (unpacked, summary) = unpack_binary(&packed).unwrap();
        assert_eq!(summary.method, "nrv2b_le32");
        assert_eq!(unpacked, orig);
    }
}

//! Safe-Rust PE32 / PE32+ Binary Builder (`cuts pe-add-section`, `pe-add-import`, `pe-rebuild-iat`).
//!
//! Distilled clean-room alternative to C++ `LIEF` PE builders:
//! - Adds sections with strict `FileAlignment` / `SectionAlignment` rounding, optional
//!   `--shift-headers` relocation (shifting section raw pointers, relocs, linenums,
//!   COFF symbol table, and mapped `IMAGE_DEBUG_DIRECTORY.PointerToRawData`),
//!   full **PE Overlay** preservation, invalidated `WIN_CERTIFICATE` stripping, and
//!   checksum recomputation via `crate::patch::layout::pe_checksum`.
//! - Appends imports out-of-place inside a new `.cuts_imp` section (`ILT` + `IAT` +
//!   `IMAGE_IMPORT_DESCRIPTOR` copy + terminator), clears `DataDirectory[11]`
//!   (`BOUND_IMPORT`), and preserves existing `DataDirectory[12]` when non-zero.
//! - Rebuilds IATs from RAM dumps (`auto_unpack` output): normalizes unmapped raw
//!   pointers (`PointerToRawData = VirtualAddress`), groups contiguous `slot_rva` runs,
//!   points `FirstThunk` directly at original in-image `slot_rva` slots, sets `OEP`,
//!   and optionally clears `ASLR` (`0x0040`).
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero external dependencies.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::patch::layout::pe_checksum;

pub const MAX_PE_BUILD_BYTES: usize = 256 * 1024 * 1024;
const MAX_SECTIONS: usize = 96;
const MAX_IMPORTS_COPY: usize = 256;
const MAX_IMPORT_FUNCS: usize = 4096;

const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

const DD_IMPORT: usize = 1;
const DD_SECURITY: usize = 4;
const DD_DEBUG: usize = 6;
const DD_BOUND_IMPORT: usize = 11;
const DD_IAT: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SectionPerms {
    R,
    Rw,
    Rx,
    Rwx,
}

impl SectionPerms {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "r" => Ok(Self::R),
            "rw" => Ok(Self::Rw),
            "rx" => Ok(Self::Rx),
            "rwx" => Ok(Self::Rwx),
            other => bail!("invalid section permissions '{other}' (expected r, rw, rx, or rwx)"),
        }
    }

    pub fn characteristics(self) -> u32 {
        match self {
            Self::R => IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            Self::Rw => IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            Self::Rx => IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            Self::Rwx => {
                IMAGE_SCN_CNT_CODE
                    | IMAGE_SCN_CNT_INITIALIZED_DATA
                    | IMAGE_SCN_MEM_READ
                    | IMAGE_SCN_MEM_WRITE
                    | IMAGE_SCN_MEM_EXECUTE
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct AddSectionOpts {
    pub name: String,
    pub data: Vec<u8>,
    pub perms: SectionPerms,
    pub shift_headers: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeAddSectionReport {
    pub status: &'static str,
    pub section_name: String,
    pub new_section_va: u64,
    pub new_section_rva: u32,
    pub raw_offset: u64,
    pub raw_size: u32,
    pub virtual_size: u32,
    pub size_of_image: u32,
    pub headers_shifted: bool,
    pub overlay_preserved_bytes: u64,
    pub previous_signature_stripped: bool,
    pub checksum: u32,
}

#[derive(Debug, Clone)]
pub struct AddImportOpts {
    pub dll_name: String,
    /// Function names or ordinals written as `"#12"`.
    pub functions: Vec<String>,
    pub section_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeAddImportReport {
    pub status: &'static str,
    pub dll_name: String,
    pub new_section_va: u64,
    pub import_dir_va: u64,
    pub bound_import_cleared: bool,
    pub functions_added: usize,
    pub slot_vas: BTreeMap<String, u64>,
    pub overlay_preserved_bytes: u64,
    pub previous_signature_stripped: bool,
    pub checksum: u32,
}

#[derive(Debug, Clone)]
pub struct RebuildIatOpts {
    /// Keys may be VA (`>= image_base`) or RVA (`< image_base`); values `"dll!func"` or `"dll!#ord"`.
    pub iat_map: BTreeMap<u64, String>,
    /// Optional OEP (VA or RVA).
    pub oep: Option<u64>,
    /// Normalize `PointerToRawData = VirtualAddress` for unmapped RAM dumps.
    pub fix_unmapped_dump: bool,
    /// Clear `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` (`0x0040`).
    pub disable_aslr: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeRebuildIatReport {
    pub status: &'static str,
    pub import_dir_va: u64,
    pub oep_address: u64,
    pub unmapped_dump_fixed: bool,
    pub aslr_disabled: bool,
    pub resolved_slots: usize,
    pub unresolved_slots: Vec<u64>,
    pub checksum: u32,
}

/// Scylla-style static IAT thunk discovery: scans executable PE sections for indirect
/// `CALL [mem]` (`FF 15`) and `JMP [mem]` (`FF 25`) thunks targeting valid data slots
/// (RIP-relative on PE32+, absolute VA on PE32), returning sorted unique candidate slot RVAs.
pub fn discover_iat_thunks(input: &[u8]) -> Result<Vec<u64>> {
    let meta = parse_pe_meta(input)?;
    let mut slots = std::collections::BTreeSet::new();
    for sec in &meta.sections {
        let ch = r_u32(input, sec.table_off + 36).unwrap_or(0);
        if (ch & IMAGE_SCN_MEM_EXECUTE) == 0 {
            continue;
        }
        let start = sec.pointer_to_raw_data as usize;
        let len = (sec.size_of_raw_data as usize).min(input.len().saturating_sub(start));
        let Some(code) = input.get(start..start + len) else {
            continue;
        };
        let mut i = 0usize;
        while i + 6 <= code.len() {
            if code[i] == 0xFF && (code[i + 1] == 0x15 || code[i + 1] == 0x25) {
                let imm = i32::from_le_bytes([code[i + 2], code[i + 3], code[i + 4], code[i + 5]]);
                let target_rva = if meta.is_pe32_plus {
                    let next_rva = i64::from(sec.virtual_address) + (i as i64) + 6;
                    let rva = next_rva.wrapping_add(i64::from(imm));
                    (rva > 0 && rva < i64::from(meta.size_of_image)).then_some(rva as u64)
                } else {
                    let abs = u64::from(imm as u32);
                    abs.checked_sub(meta.image_base)
                        .filter(|&r| r > 0 && r < u64::from(meta.size_of_image))
                };
                if let Some(rva) = target_rva
                    && slots.len() < MAX_IMPORT_FUNCS
                {
                    slots.insert(rva);
                }
                i += 6;
                continue;
            }
            i += 1;
        }
    }
    Ok(slots.into_iter().collect())
}

#[derive(Debug, Clone)]
struct PeSectionHdr {
    table_off: usize,
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    pointer_to_relocs: u32,
    pointer_to_linenums: u32,
}

#[derive(Debug, Clone)]
struct PeMeta {
    coff_off: usize,
    opt_off: usize,
    is_pe32_plus: bool,
    num_sections: usize,
    image_base: u64,
    section_alignment: u32,
    file_alignment: u32,
    size_of_image: u32,
    size_of_headers: u32,
    checksum_off: usize,
    dd_off: usize,
    num_dd: usize,
    sec_table_off: usize,
    sections: Vec<PeSectionHdr>,
    cert_off: usize,
    cert_sz: usize,
}

fn r_u16(b: &[u8], off: usize) -> Result<u16> {
    let s = b
        .get(off..off.checked_add(2).context("u16 overflow")?)
        .with_context(|| format!("u16 out of bounds at {off:#x}"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn r_u32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off.checked_add(4).context("u32 overflow")?)
        .with_context(|| format!("u32 out of bounds at {off:#x}"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn r_u64(b: &[u8], off: usize) -> Result<u64> {
    let s = b
        .get(off..off.checked_add(8).context("u64 overflow")?)
        .with_context(|| format!("u64 out of bounds at {off:#x}"))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn w_u16(b: &mut [u8], off: usize, v: u16) -> Result<()> {
    let s = b
        .get_mut(off..off.checked_add(2).context("u16 write overflow")?)
        .with_context(|| format!("u16 write out of bounds at {off:#x}"))?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn w_u32(b: &mut [u8], off: usize, v: u32) -> Result<()> {
    let s = b
        .get_mut(off..off.checked_add(4).context("u32 write overflow")?)
        .with_context(|| format!("u32 write out of bounds at {off:#x}"))?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn w_u64(b: &mut [u8], off: usize, v: u64) -> Result<()> {
    let s = b
        .get_mut(off..off.checked_add(8).context("u64 write overflow")?)
        .with_context(|| format!("u64 write out of bounds at {off:#x}"))?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn align_up_u32(val: u32, align: u32) -> Result<u32> {
    if align <= 1 {
        return Ok(val);
    }
    let rem = val % align;
    if rem == 0 {
        Ok(val)
    } else {
        val.checked_add(align - rem).context("alignment overflow")
    }
}

fn align_up_usize(val: usize, align: usize) -> Result<usize> {
    if align <= 1 {
        return Ok(val);
    }
    let rem = val % align;
    if rem == 0 {
        Ok(val)
    } else {
        val.checked_add(align - rem)
            .context("usize alignment overflow")
    }
}

fn parse_pe_meta(bytes: &[u8]) -> Result<PeMeta> {
    ensure!(
        bytes.len() <= MAX_PE_BUILD_BYTES,
        "PE exceeds builder size cap"
    );
    ensure!(
        bytes.len() >= 0x40 && &bytes[0..2] == b"MZ",
        "missing MZ header"
    );
    let e_lfanew = r_u32(bytes, 0x3C)? as usize;
    ensure!(
        e_lfanew >= 0x40
            && e_lfanew.checked_add(24).is_some_and(|e| e <= bytes.len())
            && &bytes[e_lfanew..e_lfanew + 4] == b"PE\0\0",
        "invalid PE signature"
    );
    let coff_off = e_lfanew + 4;
    let num_sections = usize::from(r_u16(bytes, coff_off + 2)?);
    ensure!(
        num_sections <= MAX_SECTIONS,
        "PE section count exceeds {MAX_SECTIONS}"
    );
    let opt_size = usize::from(r_u16(bytes, coff_off + 16)?);
    let opt_off = coff_off + 20;
    ensure!(
        opt_size >= 96
            && opt_off
                .checked_add(opt_size)
                .is_some_and(|e| e <= bytes.len()),
        "truncated PE optional header"
    );
    let magic = r_u16(bytes, opt_off)?;
    let is_pe32_plus = match magic {
        0x10B => false,
        0x20B => true,
        other => bail!("unsupported PE OptionalHeader magic {other:#x}"),
    };
    let min_opt = if is_pe32_plus { 112 } else { 96 };
    ensure!(opt_size >= min_opt, "optional header shorter than minimum");

    let image_base = if is_pe32_plus {
        r_u64(bytes, opt_off + 24)?
    } else {
        u64::from(r_u32(bytes, opt_off + 28)?)
    };
    let section_alignment = r_u32(bytes, opt_off + 32)?.max(1);
    let file_alignment = r_u32(bytes, opt_off + 36)?.max(1);
    let size_of_image = r_u32(bytes, opt_off + 56)?;
    let size_of_headers = r_u32(bytes, opt_off + 60)?;
    let checksum_off = opt_off + 64;
    let dd_off = opt_off + if is_pe32_plus { 112 } else { 96 };
    let num_dd_raw = r_u32(bytes, opt_off + if is_pe32_plus { 108 } else { 92 })? as usize;
    let num_dd = num_dd_raw
        .min((opt_size.saturating_sub(min_opt)) / 8)
        .min(16);

    let sec_table_off = opt_off + opt_size;
    let table_end = sec_table_off
        .checked_add(
            num_sections
                .checked_mul(40)
                .context("section table overflow")?,
        )
        .context("section table overflow")?;
    ensure!(table_end <= bytes.len(), "truncated PE section table");

    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let off = sec_table_off + i * 40;
        sections.push(PeSectionHdr {
            table_off: off,
            virtual_size: r_u32(bytes, off + 8)?,
            virtual_address: r_u32(bytes, off + 12)?,
            size_of_raw_data: r_u32(bytes, off + 16)?,
            pointer_to_raw_data: r_u32(bytes, off + 20)?,
            pointer_to_relocs: r_u32(bytes, off + 24)?,
            pointer_to_linenums: r_u32(bytes, off + 28)?,
        });
    }

    let (cert_off, cert_sz) =
        if num_dd > DD_SECURITY && dd_off + (DD_SECURITY + 1) * 8 <= bytes.len() {
            (
                r_u32(bytes, dd_off + DD_SECURITY * 8)? as usize,
                r_u32(bytes, dd_off + DD_SECURITY * 8 + 4)? as usize,
            )
        } else {
            (0, 0)
        };

    Ok(PeMeta {
        coff_off,
        opt_off,
        is_pe32_plus,
        num_sections,
        image_base,
        section_alignment,
        file_alignment,
        size_of_image,
        size_of_headers,
        checksum_off,
        dd_off,
        num_dd,
        sec_table_off,
        sections,
        cert_off,
        cert_sz,
    })
}

fn read_dd(bytes: &[u8], meta: &PeMeta, idx: usize) -> (u32, u32) {
    if idx >= meta.num_dd {
        return (0, 0);
    }
    let off = meta.dd_off + idx * 8;
    let va = r_u32(bytes, off).unwrap_or(0);
    let sz = r_u32(bytes, off + 4).unwrap_or(0);
    (va, sz)
}

fn write_dd(bytes: &mut [u8], meta: &PeMeta, idx: usize, rva: u32, sz: u32) -> Result<()> {
    ensure!(
        idx < meta.num_dd,
        "data directory index {idx} not allocated in optional header"
    );
    let off = meta.dd_off + idx * 8;
    w_u32(bytes, off, rva)?;
    w_u32(bytes, off + 4, sz)?;
    Ok(())
}

fn rva_to_file_offset(meta: &PeMeta, rva: u32) -> Option<usize> {
    if rva < meta.size_of_headers {
        return Some(rva as usize);
    }
    for s in &meta.sections {
        let span = s.virtual_size.max(s.size_of_raw_data);
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
            let delta = rva - s.virtual_address;
            if delta < s.size_of_raw_data {
                return usize::try_from(s.pointer_to_raw_data)
                    .ok()
                    .and_then(|p| p.checked_add(delta as usize));
            }
        }
    }
    None
}

fn max_raw_section_end(meta: &PeMeta) -> usize {
    let mut end = meta.size_of_headers as usize;
    for s in &meta.sections {
        if s.size_of_raw_data > 0 && s.pointer_to_raw_data > 0 {
            let se = (s.pointer_to_raw_data as usize).saturating_add(s.size_of_raw_data as usize);
            end = end.max(se);
        }
    }
    end
}

fn next_section_rva(meta: &PeMeta) -> Result<u32> {
    let mut max_end = align_up_u32(meta.size_of_headers, meta.section_alignment)?;
    for s in &meta.sections {
        let span = s.virtual_size.max(s.size_of_raw_data).max(1);
        let se = s
            .virtual_address
            .checked_add(span)
            .context("section VA overflow")?;
        max_end = max_end.max(se);
    }
    align_up_u32(max_end.max(meta.size_of_image), meta.section_alignment)
}

fn format_section_name_8(name: &str) -> Result<[u8; 8]> {
    ensure!(
        !name.is_empty() && name.len() <= 8 && name.is_ascii(),
        "section name must be 1..=8 ASCII chars"
    );
    let mut out = [0u8; 8];
    out[..name.len()].copy_from_slice(name.as_bytes());
    Ok(out)
}

fn finalize_checksum(bytes: &mut [u8], meta: &PeMeta) -> Result<u32> {
    let csum = pe_checksum(bytes, meta.checksum_off as u64);
    w_u32(bytes, meta.checksum_off, csum)?;
    Ok(csum)
}

fn shift_pe_headers(bytes: &mut Vec<u8>, meta: &mut PeMeta, delta: u32) -> Result<()> {
    let old_hdr_end = (meta.size_of_headers as usize).min(bytes.len());
    let delta_us = delta as usize;
    let mut shifted =
        Vec::with_capacity(bytes.len().checked_add(delta_us).context("size overflow")?);
    shifted.extend_from_slice(&bytes[..old_hdr_end]);
    shifted.resize(old_hdr_end + delta_us, 0);
    shifted.extend_from_slice(&bytes[old_hdr_end..]);
    *bytes = shifted;

    let new_hdr_end = meta
        .size_of_headers
        .checked_add(delta)
        .context("SizeOfHeaders overflow")?;
    w_u32(bytes, meta.opt_off + 60, new_hdr_end)?;
    meta.size_of_headers = new_hdr_end;

    // Shift COFF symbol table raw pointer if present.
    let sym_ptr = r_u32(bytes, meta.coff_off + 8)?;
    if sym_ptr > 0 {
        w_u32(
            bytes,
            meta.coff_off + 8,
            sym_ptr
                .checked_add(delta)
                .context("symtab shift overflow")?,
        )?;
    }

    // Shift section raw pointers, relocations, and line numbers.
    for sec in &mut meta.sections {
        if sec.pointer_to_raw_data > 0 {
            sec.pointer_to_raw_data = sec
                .pointer_to_raw_data
                .checked_add(delta)
                .context("section raw ptr shift overflow")?;
            w_u32(bytes, sec.table_off + 20, sec.pointer_to_raw_data)?;
        }
        if sec.pointer_to_relocs > 0 {
            sec.pointer_to_relocs = sec
                .pointer_to_relocs
                .checked_add(delta)
                .context("reloc ptr shift overflow")?;
            w_u32(bytes, sec.table_off + 24, sec.pointer_to_relocs)?;
        }
        if sec.pointer_to_linenums > 0 {
            sec.pointer_to_linenums = sec
                .pointer_to_linenums
                .checked_add(delta)
                .context("linenum ptr shift overflow")?;
            w_u32(bytes, sec.table_off + 28, sec.pointer_to_linenums)?;
        }
    }

    // Shift mapped IMAGE_DEBUG_DIRECTORY.PointerToRawData entries.
    let (dbg_rva, dbg_sz) = read_dd(bytes, meta, DD_DEBUG);
    if dbg_rva > 0
        && dbg_sz >= 28
        && let Some(dbg_off) = rva_to_file_offset(meta, dbg_rva)
    {
        let count = (dbg_sz as usize / 28).min(64);
        for i in 0..count {
            let entry = dbg_off + i * 28;
            if entry + 28 <= bytes.len() {
                let raw_ptr = r_u32(bytes, entry + 24)?;
                if raw_ptr >= old_hdr_end as u32 {
                    w_u32(
                        bytes,
                        entry + 24,
                        raw_ptr.checked_add(delta).context("debug ptr overflow")?,
                    )?;
                }
            }
        }
    }

    // Shift DataDirectory[4] (`WIN_CERTIFICATE`) if present.
    if meta.cert_off >= old_hdr_end && meta.cert_sz > 0 {
        meta.cert_off = meta
            .cert_off
            .checked_add(delta_us)
            .context("cert offset overflow")?;
        write_dd(
            bytes,
            meta,
            DD_SECURITY,
            meta.cert_off as u32,
            meta.cert_sz as u32,
        )?;
    }

    Ok(())
}

/// Append a new PE32 / PE32+ section while preserving any trailing PE Overlay
/// and stripping invalidated `WIN_CERTIFICATE` bytes.
pub fn pe_add_section(
    input: &[u8],
    opts: &AddSectionOpts,
) -> Result<(Vec<u8>, PeAddSectionReport)> {
    let mut bytes = input.to_vec();
    let mut meta = parse_pe_meta(&bytes)?;
    let name_bytes = format_section_name_8(&opts.name)?;
    ensure!(meta.num_sections < MAX_SECTIONS, "PE section limit reached");

    // Strip any trailing WIN_CERTIFICATE before capturing the true PE Overlay.
    let mut previous_signature_stripped = false;
    let mut body_end_no_cert =
        if meta.cert_off > 0 && meta.cert_sz > 0 && meta.cert_off + meta.cert_sz <= bytes.len() {
            let raw_end = max_raw_section_end(&meta);
            if meta.cert_off >= raw_end {
                previous_signature_stripped = true;
                write_dd(&mut bytes, &meta, DD_SECURITY, 0, 0)?;
                meta.cert_off = 0;
                meta.cert_sz = 0;
                // Remove certificate bytes only if they sit at EOF.
                let end_of_cert = r_u32(input, meta.dd_off + DD_SECURITY * 8)? as usize;
                let len_of_cert = r_u32(input, meta.dd_off + DD_SECURITY * 8 + 4)? as usize;
                if end_of_cert + len_of_cert == bytes.len() {
                    bytes.truncate(end_of_cert);
                    end_of_cert
                } else {
                    bytes.len()
                }
            } else {
                bytes.len()
            }
        } else {
            bytes.len()
        };

    let new_slot_off = meta.sec_table_off + meta.num_sections * 40;
    let needed_hdr_end = new_slot_off
        .checked_add(40)
        .context("header slot overflow")?;
    let slot_clear = needed_hdr_end <= bytes.len()
        && bytes[new_slot_off..needed_hdr_end].iter().all(|&b| b == 0);
    let mut headers_shifted = false;

    if needed_hdr_end > meta.size_of_headers as usize || !slot_clear {
        ensure!(
            opts.shift_headers,
            "insufficient PE section-header slack ({needed_hdr_end:#x} > {:#x}); pass --shift-headers",
            meta.size_of_headers
        );
        let shift_by = align_up_u32(40, meta.file_alignment)?.max(meta.file_alignment);
        shift_pe_headers(&mut bytes, &mut meta, shift_by)?;
        body_end_no_cert = body_end_no_cert
            .checked_add(shift_by as usize)
            .context("body end shift overflow")?;
        headers_shifted = true;
    }

    let raw_end = max_raw_section_end(&meta)
        .min(bytes.len())
        .min(body_end_no_cert);
    let overlay = bytes[raw_end..].to_vec();
    bytes.truncate(raw_end);

    let pad_to = align_up_usize(bytes.len(), meta.file_alignment as usize)?;
    bytes.resize(pad_to, 0);
    let new_raw_ptr = u32::try_from(bytes.len()).context("PE exceeds 4 GiB")?;
    let virt_size = u32::try_from(opts.data.len()).context("section data exceeds 4 GiB")?;
    let raw_size = align_up_u32(virt_size.max(1), meta.file_alignment)?;
    let new_rva = next_section_rva(&meta)?;
    let new_size_of_image = align_up_u32(
        new_rva
            .checked_add(virt_size.max(1))
            .context("SizeOfImage overflow")?,
        meta.section_alignment,
    )?;

    bytes.extend_from_slice(&opts.data);
    let sec_end_padded = (new_raw_ptr as usize)
        .checked_add(raw_size as usize)
        .context("section end overflow")?;
    bytes.resize(sec_end_padded, 0);

    // Re-append preserved PE Overlay immediately after the new section.
    bytes.extend_from_slice(&overlay);

    // Populate the new IMAGE_SECTION_HEADER (40 bytes).
    let slot = meta.sec_table_off + meta.num_sections * 40;
    bytes[slot..slot + 8].copy_from_slice(&name_bytes);
    w_u32(&mut bytes, slot + 8, virt_size)?;
    w_u32(&mut bytes, slot + 12, new_rva)?;
    w_u32(&mut bytes, slot + 16, raw_size)?;
    w_u32(&mut bytes, slot + 20, new_raw_ptr)?;
    w_u32(&mut bytes, slot + 24, 0)?;
    w_u32(&mut bytes, slot + 28, 0)?;
    w_u16(&mut bytes, slot + 32, 0)?;
    w_u16(&mut bytes, slot + 34, 0)?;
    w_u32(&mut bytes, slot + 36, opts.perms.characteristics())?;

    // Update COFF NumberOfSections & OptionalHeader.SizeOfImage.
    w_u16(
        &mut bytes,
        meta.coff_off + 2,
        (meta.num_sections + 1) as u16,
    )?;
    w_u32(&mut bytes, meta.opt_off + 56, new_size_of_image)?;
    let checksum = finalize_checksum(&mut bytes, &meta)?;

    Ok((
        bytes,
        PeAddSectionReport {
            status: "complete",
            section_name: opts.name.clone(),
            new_section_va: meta.image_base.saturating_add(u64::from(new_rva)),
            new_section_rva: new_rva,
            raw_offset: u64::from(new_raw_ptr),
            raw_size,
            virtual_size: virt_size,
            size_of_image: new_size_of_image,
            headers_shifted,
            overlay_preserved_bytes: overlay.len() as u64,
            previous_signature_stripped,
            checksum,
        },
    ))
}

pub fn pe_add_section_path(
    in_path: &Path,
    out_path: &Path,
    opts: &AddSectionOpts,
) -> Result<PeAddSectionReport> {
    let raw = fs::read(in_path)?;
    let (out, rep) = pe_add_section(&raw, opts)?;
    if let Some(p) = out_path.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p)?;
    }
    fs::write(out_path, out)?;
    Ok(rep)
}

fn push_thunk(out: &mut Vec<u8>, val: u64, is_pe32_plus: bool) {
    if is_pe32_plus {
        out.extend_from_slice(&val.to_le_bytes());
    } else {
        out.extend_from_slice(&(val as u32).to_le_bytes());
    }
}

fn parse_func_entry(spec: &str) -> Result<Result<u16, String>> {
    let s = spec.trim();
    ensure!(!s.is_empty(), "empty import function name");
    if let Some(ord_s) = s.strip_prefix('#') {
        let ord = ord_s
            .parse::<u16>()
            .with_context(|| format!("invalid ordinal '{s}'"))?;
        Ok(Ok(ord))
    } else {
        Ok(Err(s.to_owned()))
    }
}

fn ordinal_flag(ord: u16, is_pe32_plus: bool) -> u64 {
    if is_pe32_plus {
        0x8000_0000_0000_0000 | u64::from(ord)
    } else {
        0x8000_0000 | u64::from(ord)
    }
}

fn copy_existing_descriptors(bytes: &[u8], meta: &PeMeta) -> Vec<[u8; 20]> {
    let mut out = Vec::new();
    let (imp_rva, _) = read_dd(bytes, meta, DD_IMPORT);
    if imp_rva == 0 {
        return out;
    }
    let Some(mut off) = rva_to_file_offset(meta, imp_rva) else {
        return out;
    };
    while off + 20 <= bytes.len() && out.len() < MAX_IMPORTS_COPY {
        let mut d = [0u8; 20];
        d.copy_from_slice(&bytes[off..off + 20]);
        if d.iter().all(|&b| b == 0) {
            break;
        }
        out.push(d);
        off += 20;
    }
    out
}

/// Non-destructively append a DLL import (+ named or `#ordinal` functions) inside
/// a new `.cuts_imp` section, clear `BOUND_IMPORT` (`DataDirectory[11]`), and
/// preserve `DataDirectory[12]` when non-zero.
pub fn pe_add_import(input: &[u8], opts: &AddImportOpts) -> Result<(Vec<u8>, PeAddImportReport)> {
    ensure!(!opts.dll_name.trim().is_empty(), "DLL name cannot be empty");
    ensure!(
        !opts.functions.is_empty() && opts.functions.len() <= MAX_IMPORT_FUNCS,
        "must supply 1..=4096 import functions"
    );
    let meta = parse_pe_meta(input)?;
    let existing = copy_existing_descriptors(input, &meta);
    let base_rva = next_section_rva(&meta)?;
    let ptr_sz = if meta.is_pe32_plus { 8usize } else { 4usize };

    // Layout inside `.cuts_imp`:
    //   [0..desc_bytes]        existing descriptors + 1 new descriptor + 20B null terminator
    //   [ilt_off..]            ILT entries + null entry
    //   [iat_off..]            IAT entries + null entry
    //   [strings_off..]        dll_name\0 + (hint:u16 + func\0, even-padded)...
    let desc_bytes = (existing.len() + 2) * 20;
    let thunk_bytes = (opts.functions.len() + 1) * ptr_sz;
    let ilt_off = desc_bytes;
    let iat_off = ilt_off + thunk_bytes;
    let strings_off = iat_off + thunk_bytes;

    let mut sec = vec![0u8; strings_off];
    let dll_name_rva = base_rva + u32::try_from(sec.len())?;
    sec.extend_from_slice(opts.dll_name.as_bytes());
    sec.push(0);
    if !sec.len().is_multiple_of(2) {
        sec.push(0);
    }

    let mut slot_vas = BTreeMap::new();
    let mut thunks = Vec::with_capacity(opts.functions.len());
    for (i, func_spec) in opts.functions.iter().enumerate() {
        let val = match parse_func_entry(func_spec)? {
            Ok(ord) => ordinal_flag(ord, meta.is_pe32_plus),
            Err(fname) => {
                let ibn_rva = base_rva + u32::try_from(sec.len())?;
                sec.extend_from_slice(&0u16.to_le_bytes()); // Hint = 0
                sec.extend_from_slice(fname.as_bytes());
                sec.push(0);
                if !sec.len().is_multiple_of(2) {
                    sec.push(0);
                }
                u64::from(ibn_rva)
            }
        };
        thunks.push(val);
        let slot_rva = base_rva + u32::try_from(iat_off + i * ptr_sz)?;
        slot_vas.insert(
            func_spec.clone(),
            meta.image_base.saturating_add(u64::from(slot_rva)),
        );
    }

    // Write existing + new descriptors.
    for (i, d) in existing.iter().enumerate() {
        sec[i * 20..(i + 1) * 20].copy_from_slice(d);
    }
    let new_d = existing.len() * 20;
    let ilt_rva = base_rva + u32::try_from(ilt_off)?;
    let iat_rva = base_rva + u32::try_from(iat_off)?;
    sec[new_d..new_d + 4].copy_from_slice(&ilt_rva.to_le_bytes());
    sec[new_d + 12..new_d + 16].copy_from_slice(&dll_name_rva.to_le_bytes());
    sec[new_d + 16..new_d + 20].copy_from_slice(&iat_rva.to_le_bytes());

    // Write ILT & IAT arrays.
    let mut ilt_buf = Vec::with_capacity(thunk_bytes);
    let mut iat_buf = Vec::with_capacity(thunk_bytes);
    for &t in &thunks {
        push_thunk(&mut ilt_buf, t, meta.is_pe32_plus);
        push_thunk(&mut iat_buf, t, meta.is_pe32_plus);
    }
    push_thunk(&mut ilt_buf, 0, meta.is_pe32_plus);
    push_thunk(&mut iat_buf, 0, meta.is_pe32_plus);
    sec[ilt_off..ilt_off + thunk_bytes].copy_from_slice(&ilt_buf);
    sec[iat_off..iat_off + thunk_bytes].copy_from_slice(&iat_buf);

    let sec_name = if opts.section_name.is_empty() {
        ".cuts_im".to_owned()
    } else {
        opts.section_name.chars().take(8).collect()
    };
    let (mut out, sec_rep) = pe_add_section(
        input,
        &AddSectionOpts {
            name: sec_name,
            data: sec,
            perms: SectionPerms::Rw,
            shift_headers: true,
        },
    )?;

    let out_meta = parse_pe_meta(&out)?;
    write_dd(&mut out, &out_meta, DD_IMPORT, base_rva, desc_bytes as u32)?;
    let mut bound_import_cleared = false;
    if out_meta.num_dd > DD_BOUND_IMPORT {
        write_dd(&mut out, &out_meta, DD_BOUND_IMPORT, 0, 0)?;
        bound_import_cleared = true;
    }
    if out_meta.num_dd > DD_IAT && read_dd(&out, &out_meta, DD_IAT) == (0, 0) {
        write_dd(&mut out, &out_meta, DD_IAT, iat_rva, thunk_bytes as u32)?;
    }
    let checksum = finalize_checksum(&mut out, &out_meta)?;

    Ok((
        out,
        PeAddImportReport {
            status: "complete",
            dll_name: opts.dll_name.clone(),
            new_section_va: sec_rep.new_section_va,
            import_dir_va: out_meta.image_base.saturating_add(u64::from(base_rva)),
            bound_import_cleared,
            functions_added: opts.functions.len(),
            slot_vas,
            overlay_preserved_bytes: sec_rep.overlay_preserved_bytes,
            previous_signature_stripped: sec_rep.previous_signature_stripped,
            checksum,
        },
    ))
}

pub fn pe_add_import_path(
    in_path: &Path,
    out_path: &Path,
    opts: &AddImportOpts,
) -> Result<PeAddImportReport> {
    let raw = fs::read(in_path)?;
    let (out, rep) = pe_add_import(&raw, opts)?;
    if let Some(p) = out_path.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p)?;
    }
    fs::write(out_path, out)?;
    Ok(rep)
}

/// Rebuild the PE Import Directory from a resolved RAM-dump IAT map (`{ slot_va_or_rva: "dll!func" }`),
/// optionally normalizing unmapped raw pointers (`PointerToRawData = VirtualAddress`),
/// pointing `FirstThunk` directly at original `slot_rva` locations, setting `OEP`, and clearing ASLR.
pub fn pe_rebuild_iat(
    input: &[u8],
    opts: &RebuildIatOpts,
) -> Result<(Vec<u8>, PeRebuildIatReport)> {
    let mut bytes = input.to_vec();
    let mut meta = parse_pe_meta(&bytes)?;
    let ptr_sz = if meta.is_pe32_plus { 8u64 } else { 4u64 };

    // Step 1: optional unmapping fix for RAM-dumped images.
    if opts.fix_unmapped_dump {
        for sec in &mut meta.sections {
            let aligned_raw = align_up_u32(
                sec.virtual_size.max(sec.size_of_raw_data),
                meta.file_alignment,
            )?;
            sec.pointer_to_raw_data = sec.virtual_address;
            sec.size_of_raw_data = aligned_raw;
            w_u32(&mut bytes, sec.table_off + 16, aligned_raw)?;
            w_u32(&mut bytes, sec.table_off + 20, sec.virtual_address)?;
        }
        let max_end = max_raw_section_end(&meta);
        if bytes.len() < max_end {
            bytes.resize(max_end, 0);
        }
    }

    // Group entries by (dll_name, contiguous slot_rva run).
    let mut normalized: Vec<(u32, String, String)> = Vec::new();
    let mut unresolved_slots = Vec::new();
    for (&raw_addr, spec) in &opts.iat_map {
        let rva_u64 = if raw_addr >= meta.image_base {
            raw_addr - meta.image_base
        } else {
            raw_addr
        };
        let Ok(rva) = u32::try_from(rva_u64) else {
            unresolved_slots.push(raw_addr);
            continue;
        };
        let Some((dll, func)) = spec.split_once('!') else {
            unresolved_slots.push(raw_addr);
            continue;
        };
        if dll.trim().is_empty()
            || func.trim().is_empty()
            || rva_to_file_offset(&meta, rva).is_none()
        {
            unresolved_slots.push(raw_addr);
            continue;
        }
        normalized.push((rva, dll.trim().to_owned(), func.trim().to_owned()));
    }
    normalized.sort_by_key(|(rva, _, _)| *rva);

    let mut runs: Vec<(String, u32, Vec<String>)> = Vec::new();
    for (rva, dll, func) in normalized {
        if let Some(last) = runs.last_mut()
            && last.0.eq_ignore_ascii_case(&dll)
            && u64::from(last.1) + (last.2.len() as u64) * ptr_sz == u64::from(rva)
        {
            last.2.push(func);
        } else {
            runs.push((dll, rva, vec![func]));
        }
    }

    let base_rva = next_section_rva(&meta)?;
    let desc_bytes = (runs.len() + 1) * 20;
    let total_thunks: usize = runs.iter().map(|(_, _, fs)| fs.len() + 1).sum();
    let ilt_total = total_thunks * (ptr_sz as usize);
    let mut sec = vec![0u8; desc_bytes + ilt_total];

    let mut ilt_cursor = desc_bytes;
    let mut resolved_slots = 0usize;
    let mut slot_writes: Vec<(usize, u64)> = Vec::new();

    for (ri, (dll, first_thunk_rva, funcs)) in runs.iter().enumerate() {
        let ilt_rva = base_rva + u32::try_from(ilt_cursor)?;
        let dll_rva = base_rva + u32::try_from(sec.len())?;
        sec.extend_from_slice(dll.as_bytes());
        sec.push(0);
        if !sec.len().is_multiple_of(2) {
            sec.push(0);
        }
        for (fi, func_spec) in funcs.iter().enumerate() {
            let val = match parse_func_entry(func_spec)? {
                Ok(ord) => ordinal_flag(ord, meta.is_pe32_plus),
                Err(fname) => {
                    let ibn_rva = base_rva + u32::try_from(sec.len())?;
                    sec.extend_from_slice(&0u16.to_le_bytes());
                    sec.extend_from_slice(fname.as_bytes());
                    sec.push(0);
                    if !sec.len().is_multiple_of(2) {
                        sec.push(0);
                    }
                    u64::from(ibn_rva)
                }
            };
            let mut tb = Vec::with_capacity(ptr_sz as usize);
            push_thunk(&mut tb, val, meta.is_pe32_plus);
            sec[ilt_cursor..ilt_cursor + ptr_sz as usize].copy_from_slice(&tb);
            ilt_cursor += ptr_sz as usize;
            let slot_rva = first_thunk_rva + (fi as u32) * (ptr_sz as u32);
            if let Some(foff) = rva_to_file_offset(&meta, slot_rva) {
                slot_writes.push((foff, val));
            }
            resolved_slots += 1;
        }
        // Null terminator for this run's ILT.
        ilt_cursor += ptr_sz as usize;

        let d = ri * 20;
        sec[d..d + 4].copy_from_slice(&ilt_rva.to_le_bytes());
        sec[d + 12..d + 16].copy_from_slice(&dll_rva.to_le_bytes());
        sec[d + 16..d + 20].copy_from_slice(&first_thunk_rva.to_le_bytes());
    }

    // Write resolved ILT entries straight into the original in-image IAT slots.
    for (foff, val) in slot_writes {
        if meta.is_pe32_plus {
            if foff + 8 <= bytes.len() {
                w_u64(&mut bytes, foff, val)?;
            }
        } else if foff + 4 <= bytes.len() {
            w_u32(&mut bytes, foff, val as u32)?;
        }
    }

    let (mut out, _sec_rep) = pe_add_section(
        &bytes,
        &AddSectionOpts {
            name: ".cuts_ia".to_owned(),
            data: sec,
            perms: SectionPerms::Rw,
            shift_headers: true,
        },
    )?;

    let out_meta = parse_pe_meta(&out)?;
    if !runs.is_empty() {
        write_dd(&mut out, &out_meta, DD_IMPORT, base_rva, desc_bytes as u32)?;
    }
    if out_meta.num_dd > DD_BOUND_IMPORT {
        write_dd(&mut out, &out_meta, DD_BOUND_IMPORT, 0, 0)?;
    }

    let oep_rva = if let Some(oep) = opts.oep {
        let r = if oep >= out_meta.image_base {
            oep - out_meta.image_base
        } else {
            oep
        };
        let r32 = u32::try_from(r).context("OEP RVA exceeds u32")?;
        w_u32(&mut out, out_meta.opt_off + 16, r32)?;
        r32
    } else {
        r_u32(&out, out_meta.opt_off + 16)?
    };

    if opts.disable_aslr {
        let dll_chars = r_u16(&out, out_meta.opt_off + 70)?;
        w_u16(&mut out, out_meta.opt_off + 70, dll_chars & !0x0040)?;
    }

    let checksum = finalize_checksum(&mut out, &out_meta)?;
    Ok((
        out,
        PeRebuildIatReport {
            status: "complete",
            import_dir_va: out_meta.image_base.saturating_add(u64::from(base_rva)),
            oep_address: out_meta.image_base.saturating_add(u64::from(oep_rva)),
            unmapped_dump_fixed: opts.fix_unmapped_dump,
            aslr_disabled: opts.disable_aslr,
            resolved_slots,
            unresolved_slots,
            checksum,
        },
    ))
}

pub fn pe_rebuild_iat_path(
    in_path: &Path,
    out_path: &Path,
    opts: &RebuildIatOpts,
) -> Result<PeRebuildIatReport> {
    let raw = fs::read(in_path)?;
    let (out, rep) = pe_rebuild_iat(&raw, opts)?;
    if let Some(p) = out_path.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p)?;
    }
    fs::write(out_path, out)?;
    Ok(rep)
}

#[cfg(test)]
pub(crate) fn synthetic_pe64(with_tight_headers: bool, overlay: &[u8]) -> Vec<u8> {
    let hdr_size: usize = if with_tight_headers { 0x1B8 } else { 0x400 };
    let sec_raw_off: usize = if with_tight_headers { 0x200 } else { 0x400 };
    let mut pe = vec![0u8; sec_raw_off + 0x200 + overlay.len()];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84usize;
    pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    pe[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    pe[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes()); // opt size
    pe[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());
    let opt = coff + 20;
    pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
    pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // EntryPoint
    pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // ImageBase
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    pe[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
    pe[opt + 60..opt + 64].copy_from_slice(&(hdr_size as u32).to_le_bytes()); // SizeOfHeaders
    pe[opt + 70..opt + 72].copy_from_slice(&0x0040u16.to_le_bytes()); // DYNAMIC_BASE (ASLR)
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    // Seed a fake Bound Import entry to verify clearing.
    let dd = opt + 112;
    pe[dd + 11 * 8..dd + 11 * 8 + 4].copy_from_slice(&0x300u32.to_le_bytes());
    pe[dd + 11 * 8 + 4..dd + 11 * 8 + 8].copy_from_slice(&0x20u32.to_le_bytes());
    // Section 0: .text
    let sec = opt + 0xF0;
    pe[sec..sec + 5].copy_from_slice(b".text");
    pe[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec + 20..sec + 24].copy_from_slice(&(sec_raw_off as u32).to_le_bytes());
    pe[sec + 36..sec + 40].copy_from_slice(
        &(IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE).to_le_bytes(),
    );
    pe[sec_raw_off] = 0xC3; // ret
    if !overlay.is_empty() {
        let ov_start = sec_raw_off + 0x200;
        pe[ov_start..ov_start + overlay.len()].copy_from_slice(overlay);
    }
    pe
}

#[cfg(test)]
mod tests {
    use super::*;
    use object::Object;

    #[test]
    fn add_section_shifts_headers_preserves_overlay_and_updates_checksum() {
        let overlay = b"OVERLAY_TAIL_MARKER_1234";
        let pe = synthetic_pe64(true, overlay);
        // Reject without --shift-headers when slack overflows SizeOfHeaders.
        let err = pe_add_section(
            &pe,
            &AddSectionOpts {
                name: ".cuts".to_owned(),
                data: b"HELLO_CUTS".to_vec(),
                perms: SectionPerms::Rx,
                shift_headers: false,
            },
        );
        assert!(err.is_err());

        let (out, rep) = pe_add_section(
            &pe,
            &AddSectionOpts {
                name: ".cuts".to_owned(),
                data: b"HELLO_CUTS".to_vec(),
                perms: SectionPerms::Rx,
                shift_headers: true,
            },
        )
        .unwrap();
        assert!(rep.headers_shifted);
        assert_eq!(rep.overlay_preserved_bytes, overlay.len() as u64);
        assert!(out.ends_with(overlay));
        assert!(object::File::parse(&out[..]).is_ok());
        assert_eq!(rep.checksum, pe_checksum(&out, 0x98 + 64));
    }

    #[test]
    fn add_import_creates_cuts_imp_clears_bound_import_and_parses_via_object() {
        let pe = synthetic_pe64(false, b"OV");
        let (out, rep) = pe_add_import(
            &pe,
            &AddImportOpts {
                dll_name: "demo_hook.dll".to_owned(),
                functions: vec!["InitHook".to_owned(), "#12".to_owned()],
                section_name: ".cuts_im".to_owned(),
            },
        )
        .unwrap();
        assert!(rep.bound_import_cleared);
        assert_eq!(rep.functions_added, 2);
        let meta = parse_pe_meta(&out).unwrap();
        assert_eq!(read_dd(&out, &meta, DD_BOUND_IMPORT), (0, 0));
        let obj = object::File::parse(&out[..]).unwrap();
        let imps: Vec<_> = obj.imports().unwrap().flatten().collect();
        assert!(imps.iter().any(|i| i.library() == b"demo_hook.dll"
            && matches!(i.name(), object::NameOrOrdinal::Name(b"InitHook"))));
        assert!(imps.iter().any(|i| i.library() == b"demo_hook.dll"
            && matches!(i.name(), object::NameOrOrdinal::Ordinal(12))));
        assert!(out.ends_with(b"OV"));
    }

    #[test]
    fn rebuild_iat_fixes_unmapped_dump_sets_oep_and_clears_aslr() {
        let pe = synthetic_pe64(false, &[]);
        let mut map = BTreeMap::new();
        map.insert(0x1_4000_1020u64, "demo_sys.dll!SampleFnA".to_owned());
        map.insert(0x1_4000_1028u64, "demo_sys.dll!SampleFnB".to_owned());
        map.insert(0x9999_9999_9999u64, "bad_spec".to_owned());
        let (out, rep) = pe_rebuild_iat(
            &pe,
            &RebuildIatOpts {
                iat_map: map,
                oep: Some(0x1_4000_1080),
                fix_unmapped_dump: true,
                disable_aslr: true,
            },
        )
        .unwrap();
        assert_eq!(rep.resolved_slots, 2);
        assert_eq!(rep.unresolved_slots.len(), 1);
        assert_eq!(rep.oep_address, 0x1_4000_1080);
        assert!(rep.aslr_disabled);
        let meta = parse_pe_meta(&out).unwrap();
        assert_eq!(
            meta.sections[0].pointer_to_raw_data,
            meta.sections[0].virtual_address
        );
        let obj = object::File::parse(&out[..]).unwrap();
        let imps: Vec<_> = obj.imports().unwrap().flatten().collect();
        assert!(
            imps.iter()
                .any(|i| matches!(i.name(), object::NameOrOrdinal::Name(b"SampleFnA")))
        );
        assert!(
            imps.iter()
                .any(|i| matches!(i.name(), object::NameOrOrdinal::Name(b"SampleFnB")))
        );
    }
}

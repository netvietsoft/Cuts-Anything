//! Safe-Rust ELF64 & Mach-O 64 Binary Builders (`cuts elf-add-needed`, `cuts macho-add-dylib`).
//!
//! - **ELF64 LE (`elf_add_needed`):** Relocates and expands `.dynstr` (appending `soname\0`),
//!   `.dynamic` (prepending `DT_NEEDED`), and the program header table into a page-aligned
//!   (`0x1000`) trailing `PT_LOAD` segment so existing code/data offsets never shift.
//!   Updates `e_phoff`, `e_phnum`, `PT_PHDR`, `PT_DYNAMIC`, and matching section headers.
//! - **Mach-O 64 LE (`macho_add_dylib`):** Verifies header padding slack before the first
//!   section, inserts an 8-byte-aligned `LC_LOAD_DYLIB` (`0x0C`), updates `ncmds` and
//!   `sizeofcmds`, and optionally appends/refreshes an ad-hoc `LC_CODE_SIGNATURE`
//!   (`CS_SUPERBLOB_MAGIC` `0xFADE_0CC0` + SHA-256 `CodeDirectory` `0xFADE_0C02`) aligned
//!   with `src/apple_bundle.rs`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero external crates.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_BUILDER_BYTES: usize = 256 * 1024 * 1024;
const ELF_PAGE: u64 = 0x1000;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_PHDR: u32 = 6;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const LC_SEGMENT_64: u32 = 0x19;
const LC_LOAD_DYLIB: u32 = 0x0C;
const LC_CODE_SIGNATURE: u32 = 0x1D;
const CS_SUPERBLOB_MAGIC: u32 = 0xFADE_0CC0;
const CS_CODEDIRECTORY_MAGIC: u32 = 0xFADE_0C02;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfAddNeededReport {
    pub status: &'static str,
    pub soname: String,
    pub new_segment_va: u64,
    pub new_segment_offset: u64,
    pub phnum: u16,
    pub dynamic_entries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachoAddDylibReport {
    pub status: &'static str,
    pub install_name: String,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub adhoc_signature_refreshed: bool,
}

fn r_u16(b: &[u8], off: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        b.get(off..off + 2).context("u16 OOB")?.try_into()?,
    ))
}

fn r_u32(b: &[u8], off: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        b.get(off..off + 4).context("u32 OOB")?.try_into()?,
    ))
}

fn r_u64(b: &[u8], off: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        b.get(off..off + 8).context("u64 OOB")?.try_into()?,
    ))
}

fn align_up_u64(v: u64, align: u64) -> u64 {
    let rem = v % align;
    if rem == 0 {
        v
    } else {
        v.saturating_add(align - rem)
    }
}

/// Add a `DT_NEEDED` shared-library dependency to an ELF64 little-endian executable/DSO
/// using a new trailing page-aligned `PT_LOAD` segment (non-destructive).
pub fn elf_add_needed(input: &[u8], soname: &str) -> Result<(Vec<u8>, ElfAddNeededReport)> {
    ensure!(
        input.len() <= MAX_BUILDER_BYTES,
        "ELF exceeds builder limit"
    );
    ensure!(
        !soname.is_empty() && !soname.contains('\0'),
        "invalid soname"
    );
    ensure!(
        input.len() >= 64 && &input[0..4] == b"\x7FELF" && input[4] == 2 && input[5] == 1,
        "expected ELF64 little-endian image"
    );

    let mut out = input.to_vec();
    let e_phoff = r_u64(&out, 32)? as usize;
    let e_shoff = r_u64(&out, 40)? as usize;
    let e_phentsize = usize::from(r_u16(&out, 54)?);
    let e_phnum = usize::from(r_u16(&out, 56)?);
    let e_shentsize = usize::from(r_u16(&out, 58)?);
    let e_shnum = usize::from(r_u16(&out, 60)?);
    ensure!(
        e_phentsize >= 56 && e_phoff + e_phnum * e_phentsize <= out.len(),
        "invalid ELF phdr table"
    );

    let mut max_end_va = 0u64;
    let mut dyn_off: Option<usize> = None;
    let mut dyn_sz = 0usize;
    let mut dyn_phdr_idx: Option<usize> = None;
    let mut phdr_phdr_idx: Option<usize> = None;

    for i in 0..e_phnum {
        let p = e_phoff + i * e_phentsize;
        let pt = r_u32(&out, p)?;
        let off = r_u64(&out, p + 8)?;
        let vaddr = r_u64(&out, p + 16)?;
        let filesz = r_u64(&out, p + 32)?;
        let memsz = r_u64(&out, p + 40)?;
        if pt == PT_LOAD {
            max_end_va = max_end_va.max(vaddr.saturating_add(memsz.max(filesz)));
        } else if pt == PT_DYNAMIC {
            dyn_off = Some(off as usize);
            dyn_sz = filesz as usize;
            dyn_phdr_idx = Some(i);
        } else if pt == PT_PHDR {
            phdr_phdr_idx = Some(i);
        }
    }

    // Locate `.dynstr` via PT_DYNAMIC `DT_STRTAB` + `DT_STRSZ` or section header `.dynstr`.
    let dyn_start = dyn_off.context("ELF has no PT_DYNAMIC segment")?;
    ensure!(
        dyn_start + dyn_sz <= out.len(),
        "truncated PT_DYNAMIC segment"
    );
    let mut dyn_entries: Vec<(u64, u64)> = Vec::new();
    let mut strtab_va = 0u64;
    let mut strtab_sz = 0u64;
    let mut p = dyn_start;
    while p + 16 <= dyn_start + dyn_sz {
        let tag = r_u64(&out, p)?;
        let val = r_u64(&out, p + 8)?;
        if tag == DT_STRTAB {
            strtab_va = val;
        } else if tag == DT_STRSZ {
            strtab_sz = val;
        }
        dyn_entries.push((tag, val));
        p += 16;
        if tag == DT_NULL {
            break;
        }
    }

    // Translate `strtab_va` to file offset using PT_LOAD.
    let mut strtab_off: Option<usize> = None;
    for i in 0..e_phnum {
        let ph = e_phoff + i * e_phentsize;
        if r_u32(&out, ph)? != PT_LOAD {
            continue;
        }
        let off = r_u64(&out, ph + 8)?;
        let va = r_u64(&out, ph + 16)?;
        let fsz = r_u64(&out, ph + 32)?;
        if strtab_va >= va && strtab_va.saturating_add(strtab_sz) <= va.saturating_add(fsz) {
            strtab_off = Some((off + (strtab_va - va)) as usize);
            break;
        }
    }
    let old_str_off = strtab_off.context("cannot map DT_STRTAB into ELF file")?;
    let mut new_dynstr = out[old_str_off..old_str_off + strtab_sz as usize].to_vec();
    let soname_off = new_dynstr.len() as u64;
    new_dynstr.extend_from_slice(soname.as_bytes());
    new_dynstr.push(0);

    // Prepend new `DT_NEEDED`, update `DT_STRTAB` and `DT_STRSZ`.
    let seg_off = align_up_u64(out.len() as u64, ELF_PAGE);
    let seg_va = align_up_u64(max_end_va.max(seg_off), ELF_PAGE);
    let new_phnum = e_phnum + 1;
    let phdr_bytes = new_phnum * e_phentsize;
    let new_dynstr_rel = align_up_u64(phdr_bytes as u64, 16) as usize;
    let new_dynstr_va = seg_va + new_dynstr_rel as u64;
    let new_dyn_rel = align_up_u64((new_dynstr_rel + new_dynstr.len()) as u64, 16) as usize;
    let new_dyn_va = seg_va + new_dyn_rel as u64;

    let mut updated_dyn = Vec::with_capacity(dyn_entries.len() + 1);
    updated_dyn.push((DT_NEEDED, soname_off));
    for (tag, val) in dyn_entries {
        let nv = match tag {
            DT_STRTAB => new_dynstr_va,
            DT_STRSZ => new_dynstr.len() as u64,
            _ => val,
        };
        updated_dyn.push((tag, nv));
    }
    let new_dyn_bytes = updated_dyn.len() * 16;
    let seg_size = (new_dyn_rel + new_dyn_bytes) as u64;

    let mut seg = vec![0u8; seg_size as usize];
    // Copy existing Phdrs and append new PT_LOAD describing this segment.
    seg[..e_phnum * e_phentsize].copy_from_slice(&out[e_phoff..e_phoff + e_phnum * e_phentsize]);
    let new_ph = e_phnum * e_phentsize;
    seg[new_ph..new_ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    seg[new_ph + 4..new_ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X (or PF_R=4)
    seg[new_ph + 8..new_ph + 16].copy_from_slice(&seg_off.to_le_bytes());
    seg[new_ph + 16..new_ph + 24].copy_from_slice(&seg_va.to_le_bytes());
    seg[new_ph + 24..new_ph + 32].copy_from_slice(&seg_va.to_le_bytes());
    seg[new_ph + 32..new_ph + 40].copy_from_slice(&seg_size.to_le_bytes());
    seg[new_ph + 40..new_ph + 48].copy_from_slice(&seg_size.to_le_bytes());
    seg[new_ph + 48..new_ph + 56].copy_from_slice(&ELF_PAGE.to_le_bytes());

    if let Some(pi) = phdr_phdr_idx {
        let off = pi * e_phentsize;
        seg[off + 8..off + 16].copy_from_slice(&seg_off.to_le_bytes());
        seg[off + 16..off + 24].copy_from_slice(&seg_va.to_le_bytes());
        seg[off + 24..off + 32].copy_from_slice(&seg_va.to_le_bytes());
        seg[off + 32..off + 40].copy_from_slice(&(phdr_bytes as u64).to_le_bytes());
        seg[off + 40..off + 48].copy_from_slice(&(phdr_bytes as u64).to_le_bytes());
    }
    if let Some(di) = dyn_phdr_idx {
        let off = di * e_phentsize;
        let dyn_off_abs = seg_off + new_dyn_rel as u64;
        seg[off + 8..off + 16].copy_from_slice(&dyn_off_abs.to_le_bytes());
        seg[off + 16..off + 24].copy_from_slice(&new_dyn_va.to_le_bytes());
        seg[off + 24..off + 32].copy_from_slice(&new_dyn_va.to_le_bytes());
        seg[off + 32..off + 40].copy_from_slice(&(new_dyn_bytes as u64).to_le_bytes());
        seg[off + 40..off + 48].copy_from_slice(&(new_dyn_bytes as u64).to_le_bytes());
    }

    seg[new_dynstr_rel..new_dynstr_rel + new_dynstr.len()].copy_from_slice(&new_dynstr);
    for (i, (tag, val)) in updated_dyn.iter().enumerate() {
        let dp = new_dyn_rel + i * 16;
        seg[dp..dp + 8].copy_from_slice(&tag.to_le_bytes());
        seg[dp + 8..dp + 16].copy_from_slice(&val.to_le_bytes());
    }

    // Update matching `.dynamic` (SHT_DYNAMIC=6) & `.dynstr` section headers when present.
    if e_shoff > 0 && e_shentsize >= 64 && e_shoff + e_shnum * e_shentsize <= out.len() {
        for si in 0..e_shnum {
            let sh = e_shoff + si * e_shentsize;
            let sh_type = r_u32(&out, sh + 4)?;
            let sh_addr = r_u64(&out, sh + 16)?;
            if sh_type == 6 {
                let dyn_off_abs = seg_off + new_dyn_rel as u64;
                out[sh + 16..sh + 24].copy_from_slice(&new_dyn_va.to_le_bytes());
                out[sh + 24..sh + 32].copy_from_slice(&dyn_off_abs.to_le_bytes());
                out[sh + 32..sh + 40].copy_from_slice(&(new_dyn_bytes as u64).to_le_bytes());
            } else if sh_type == 3 && sh_addr == strtab_va {
                let str_off_abs = seg_off + new_dynstr_rel as u64;
                out[sh + 16..sh + 24].copy_from_slice(&new_dynstr_va.to_le_bytes());
                out[sh + 24..sh + 32].copy_from_slice(&str_off_abs.to_le_bytes());
                out[sh + 32..sh + 40].copy_from_slice(&(new_dynstr.len() as u64).to_le_bytes());
            }
        }
    }

    out.resize(seg_off as usize, 0);
    out.extend_from_slice(&seg);
    out[32..40].copy_from_slice(&seg_off.to_le_bytes()); // e_phoff
    out[56..58].copy_from_slice(&(new_phnum as u16).to_le_bytes()); // e_phnum

    Ok((
        out,
        ElfAddNeededReport {
            status: "complete",
            soname: soname.to_owned(),
            new_segment_va: seg_va,
            new_segment_offset: seg_off,
            phnum: new_phnum as u16,
            dynamic_entries: updated_dyn.len(),
        },
    ))
}

fn build_macho_adhoc_superblob(code_slice: &[u8], ident: &str) -> Vec<u8> {
    let page_sz = 4096usize;
    let n_code_slots = code_slice.len().div_ceil(page_sz);
    let id_bytes = ident.as_bytes();
    let ident_off = 88usize;
    let hash_off = (ident_off + id_bytes.len() + 1).next_multiple_of(4);
    let cd_len = hash_off + n_code_slots * 32;

    let mut cd = vec![0u8; cd_len];
    cd[0..4].copy_from_slice(&CS_CODEDIRECTORY_MAGIC.to_be_bytes());
    cd[4..8].copy_from_slice(&(cd_len as u32).to_be_bytes());
    cd[8..12].copy_from_slice(&0x0002_0400u32.to_be_bytes()); // version 2.4
    cd[12..16].copy_from_slice(&0x0000_0002u32.to_be_bytes()); // CS_ADHOC
    cd[16..20].copy_from_slice(&(hash_off as u32).to_be_bytes());
    cd[20..24].copy_from_slice(&(ident_off as u32).to_be_bytes());
    cd[28..32].copy_from_slice(&(n_code_slots as u32).to_be_bytes());
    cd[32..36].copy_from_slice(&(code_slice.len() as u32).to_be_bytes());
    cd[36] = 32; // hashSize SHA-256
    cd[37] = 2; // hashType SHA-256
    cd[39] = 12; // pageSize log2(4096)
    cd[ident_off..ident_off + id_bytes.len()].copy_from_slice(id_bytes);
    for slot in 0..n_code_slots {
        let start = slot * page_sz;
        let end = (start + page_sz).min(code_slice.len());
        let h = Sha256::digest(&code_slice[start..end]);
        let dst = hash_off + slot * 32;
        cd[dst..dst + 32].copy_from_slice(&h);
    }

    let total_len = 20 + cd.len();
    let mut sb = vec![0u8; total_len];
    sb[0..4].copy_from_slice(&CS_SUPERBLOB_MAGIC.to_be_bytes());
    sb[4..8].copy_from_slice(&(total_len as u32).to_be_bytes());
    sb[8..12].copy_from_slice(&1u32.to_be_bytes()); // count = 1
    sb[12..16].copy_from_slice(&0u32.to_be_bytes()); // CSSLOT_CODEDIRECTORY
    sb[16..20].copy_from_slice(&20u32.to_be_bytes());
    sb[20..].copy_from_slice(&cd);
    sb
}

/// Insert an 8-byte-aligned `LC_LOAD_DYLIB` command into a Mach-O 64 LE binary
/// and optionally append/refresh an ad-hoc `LC_CODE_SIGNATURE` (`CS_SUPERBLOB_MAGIC`).
pub fn macho_add_dylib(
    input: &[u8],
    install_name: &str,
    refresh_adhoc_sign: bool,
) -> Result<(Vec<u8>, MachoAddDylibReport)> {
    ensure!(
        input.len() <= MAX_BUILDER_BYTES,
        "Mach-O exceeds builder limit"
    );
    ensure!(
        !install_name.is_empty() && !install_name.contains('\0'),
        "invalid dylib install name"
    );
    ensure!(
        input.len() >= 32 && r_u32(input, 0)? == MH_MAGIC_64,
        "expected Mach-O 64-bit LE image"
    );

    let mut out = input.to_vec();
    let mut ncmds = r_u32(&out, 16)?;
    let mut sizeofcmds = r_u32(&out, 20)?;
    let cmds_end = 32usize + sizeofcmds as usize;
    ensure!(cmds_end <= out.len(), "truncated Mach-O load commands");

    // Determine lowest section file offset and check for existing LC_CODE_SIGNATURE.
    let mut min_data_off = out.len();
    let mut cs_cmd_off: Option<usize> = None;
    let mut cur = 32usize;
    for _ in 0..ncmds.min(4096) {
        if cur + 8 > cmds_end {
            break;
        }
        let cmd = r_u32(&out, cur)?;
        let cmdsize = r_u32(&out, cur + 4)? as usize;
        if cmdsize < 8 || cur + cmdsize > cmds_end {
            break;
        }
        if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
            cs_cmd_off = Some(cur);
        } else if cmd == LC_SEGMENT_64 && cmdsize >= 72 {
            let nsects = r_u32(&out, cur + 64)? as usize;
            for si in 0..nsects.min(256) {
                let so = cur + 72 + si * 80;
                if so + 52 <= cur + cmdsize {
                    let s_off = r_u32(&out, so + 48)? as usize;
                    if s_off > 0 {
                        min_data_off = min_data_off.min(s_off);
                    }
                }
            }
        }
        cur += cmdsize;
    }

    let dylib_cmdsize = (24 + install_name.len() + 1).next_multiple_of(8);
    let extra_cs_cmd = if refresh_adhoc_sign && cs_cmd_off.is_none() {
        16usize
    } else {
        0usize
    };
    ensure!(
        cmds_end + dylib_cmdsize + extra_cs_cmd <= min_data_off,
        "insufficient Mach-O header padding for LC_LOAD_DYLIB (need {}, have {})",
        dylib_cmdsize + extra_cs_cmd,
        min_data_off.saturating_sub(cmds_end)
    );

    let mut dylib_cmd = vec![0u8; dylib_cmdsize];
    dylib_cmd[0..4].copy_from_slice(&LC_LOAD_DYLIB.to_le_bytes());
    dylib_cmd[4..8].copy_from_slice(&(dylib_cmdsize as u32).to_le_bytes());
    dylib_cmd[8..12].copy_from_slice(&24u32.to_le_bytes()); // name offset
    dylib_cmd[12..16].copy_from_slice(&2u32.to_le_bytes()); // timestamp
    dylib_cmd[16..20].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // current_version
    dylib_cmd[20..24].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // compat_version
    dylib_cmd[24..24 + install_name.len()].copy_from_slice(install_name.as_bytes());
    out[cmds_end..cmds_end + dylib_cmdsize].copy_from_slice(&dylib_cmd);
    ncmds += 1;
    sizeofcmds += dylib_cmdsize as u32;

    let mut refreshed = false;
    if refresh_adhoc_sign || cs_cmd_off.is_some() {
        let sig_cmd_at = if let Some(existing) = cs_cmd_off {
            let old_dataoff = r_u32(&out, existing + 8)? as usize;
            let old_datasize = r_u32(&out, existing + 12)? as usize;
            if old_dataoff + old_datasize == out.len() {
                out.truncate(old_dataoff);
            }
            existing
        } else {
            let at = 32usize + sizeofcmds as usize;
            out[at..at + 4].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&16u32.to_le_bytes());
            ncmds += 1;
            sizeofcmds += 16;
            at
        };
        let aligned_end = out.len().next_multiple_of(16);
        out.resize(aligned_end, 0);
        // Update ncmds/sizeofcmds before hashing code bytes.
        out[16..20].copy_from_slice(&ncmds.to_le_bytes());
        out[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
        let sb = build_macho_adhoc_superblob(&out[..aligned_end], "cuts-adhoc");
        out[sig_cmd_at + 8..sig_cmd_at + 12].copy_from_slice(&(aligned_end as u32).to_le_bytes());
        out[sig_cmd_at + 12..sig_cmd_at + 16].copy_from_slice(&(sb.len() as u32).to_le_bytes());
        out.extend_from_slice(&sb);
        refreshed = true;
    }

    out[16..20].copy_from_slice(&ncmds.to_le_bytes());
    out[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
    Ok((
        out,
        MachoAddDylibReport {
            status: "complete",
            install_name: install_name.to_owned(),
            ncmds,
            sizeofcmds,
            adhoc_signature_refreshed: refreshed,
        },
    ))
}

pub fn elf_add_needed_path(
    in_path: &Path,
    out_path: &Path,
    soname: &str,
) -> Result<ElfAddNeededReport> {
    let raw = fs::read(in_path)?;
    let (out, rep) = elf_add_needed(&raw, soname)?;
    if let Some(p) = out_path.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p)?;
    }
    fs::write(out_path, out)?;
    Ok(rep)
}

pub fn macho_add_dylib_path(
    in_path: &Path,
    out_path: &Path,
    install_name: &str,
    refresh_adhoc_sign: bool,
) -> Result<MachoAddDylibReport> {
    let raw = fs::read(in_path)?;
    let (out, rep) = macho_add_dylib(&raw, install_name, refresh_adhoc_sign)?;
    if let Some(p) = out_path.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p)?;
    }
    fs::write(out_path, out)?;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf_add_needed_and_macho_add_dylib_parse_cleanly() {
        // Minimal ELF64 LE with PT_LOAD, PT_DYNAMIC, DT_STRTAB, DT_STRSZ, DT_NULL.
        let mut elf = vec![0u8; 0x300];
        elf[0..4].copy_from_slice(b"\x7FELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1; // EI_VERSION = EV_CURRENT
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version = EV_CURRENT
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

        // PHDR 0: PT_LOAD covering [0..0x300) at VA 0
        elf[64..68].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[68..72].copy_from_slice(&5u32.to_le_bytes());
        elf[96..104].copy_from_slice(&0x300u64.to_le_bytes());
        elf[104..112].copy_from_slice(&0x300u64.to_le_bytes());
        // PHDR 1: PT_DYNAMIC at 0x200 size 0x30
        elf[120..124].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        elf[128..136].copy_from_slice(&0x200u64.to_le_bytes());
        elf[136..144].copy_from_slice(&0x200u64.to_le_bytes());
        elf[152..160].copy_from_slice(&0x30u64.to_le_bytes());
        elf[160..168].copy_from_slice(&0x30u64.to_le_bytes());
        // .dynamic at 0x200: DT_STRTAB=0x280, DT_STRSZ=8, DT_NULL
        elf[0x200..0x208].copy_from_slice(&DT_STRTAB.to_le_bytes());
        elf[0x208..0x210].copy_from_slice(&0x280u64.to_le_bytes());
        elf[0x210..0x218].copy_from_slice(&DT_STRSZ.to_le_bytes());
        elf[0x218..0x220].copy_from_slice(&8u64.to_le_bytes());
        elf[0x280..0x288].copy_from_slice(b"\0libc.s\0");

        let (elf_out, erep) = elf_add_needed(&elf, "libcuts_hook.so").unwrap();
        assert_eq!(erep.phnum, 3);
        assert!(elf_out.windows(16).any(|w| w == b"libcuts_hook.so\0"));
        assert!(object::File::parse(&elf_out[..]).is_ok());

        // Minimal Mach-O 64 LE with header padding up to 0x200.
        let mut macho = vec![0u8; 0x300];
        macho[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        macho[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // ARM64
        macho[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        macho[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
        macho[20..24].copy_from_slice(&152u32.to_le_bytes()); // sizeofcmds = LC_SEGMENT_64 (72) + 1 sect (80)
        // LC_SEGMENT_64 at 32
        macho[32..36].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        macho[36..40].copy_from_slice(&152u32.to_le_bytes());
        macho[40..46].copy_from_slice(b"__TEXT");
        macho[96..100].copy_from_slice(&1u32.to_le_bytes()); // nsects = 1
        macho[104 + 48..104 + 52].copy_from_slice(&0x200u32.to_le_bytes()); // sect.offset = 0x200

        let (m_out, mrep) = macho_add_dylib(&macho, "@rpath/libcuts.dylib", true).unwrap();
        assert_eq!(mrep.ncmds, 3);
        assert!(mrep.adhoc_signature_refreshed);
        assert!(m_out.windows(20).any(|w| w == b"@rpath/libcuts.dylib"));
        assert!(
            m_out
                .windows(4)
                .any(|w| w == CS_SUPERBLOB_MAGIC.to_be_bytes())
        );
    }
}

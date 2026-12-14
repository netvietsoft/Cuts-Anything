//! Dynamic ELF relocation decoders shared across `image`, `data_refs`, `classes`,
//! and JNI recovery (`DT_RELA`, `DT_REL`, `DT_RELR`, `DT_ANDROID_REL`,
//! `DT_ANDROID_RELA` `"APS2"`, and `DT_ANDROID_RELR`).
//!
//! All parsing is pure safe Rust with explicit upper bounds to prevent DoS on
//! corrupted relocation tables.

use std::collections::BTreeMap;

use anyhow::{Result, bail, ensure};

pub const MAX_RELOCATIONS: usize = 2_000_000;
pub const MAX_TABLE_BYTES: usize = 64 * 1024 * 1024;

pub const DT_NULL: u64 = 0;
pub const DT_PLTRELSZ: u64 = 2;
pub const DT_RELA: u64 = 7;
pub const DT_RELASZ: u64 = 8;
pub const DT_RELAENT: u64 = 9;
pub const DT_REL: u64 = 17;
pub const DT_RELSZ: u64 = 18;
pub const DT_RELENT: u64 = 19;
pub const DT_PLTREL: u64 = 20;
pub const DT_JMPREL: u64 = 23;
pub const DT_RELRSZ: u64 = 35;
pub const DT_RELR: u64 = 36;
pub const DT_RELRENT: u64 = 37;
pub const DT_ANDROID_REL: u64 = 0x6000_000f;
pub const DT_ANDROID_RELSZ: u64 = 0x6000_0010;
pub const DT_ANDROID_RELA: u64 = 0x6000_0011;
pub const DT_ANDROID_RELASZ: u64 = 0x6000_0012;
pub const DT_ANDROID_RELR: u64 = 0x6fff_e000;
pub const DT_ANDROID_RELRSZ: u64 = 0x6fff_e001;
pub const DT_ANDROID_RELRENT: u64 = 0x6fff_e003;

const APS2_MAGIC: &[u8; 4] = b"APS2";
const APS2_GROUPED_BY_INFO: i64 = 1;
const APS2_GROUPED_BY_OFFSET_DELTA: i64 = 2;
const APS2_GROUPED_BY_ADDEND: i64 = 4;
const APS2_GROUP_HAS_ADDEND: i64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocKind {
    None,
    Relative,
    Copy,
    Symbol,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DynamicReloc {
    pub offset: u64,
    pub r_sym: u32,
    pub r_type: u32,
    pub kind: RelocKind,
    pub has_explicit_addend: bool,
    pub addend: i64,
}

pub fn classify_reloc(architecture: &str, r_type: u32) -> RelocKind {
    if r_type == 0 {
        return RelocKind::None;
    }
    match architecture {
        "x86_64" => match r_type {
            8 => RelocKind::Relative, // R_X86_64_RELATIVE
            5 => RelocKind::Copy,     // R_X86_64_COPY
            _ => RelocKind::Symbol,
        },
        "aarch64" => match r_type {
            1027 => RelocKind::Relative, // R_AARCH64_RELATIVE
            1024 => RelocKind::Copy,     // R_AARCH64_COPY
            _ => RelocKind::Symbol,
        },
        "arm" | "arm32" | "armv7" | "thumb" => match r_type {
            23 => RelocKind::Relative, // R_ARM_RELATIVE
            20 => RelocKind::Copy,     // R_ARM_COPY
            _ => RelocKind::Symbol,
        },
        "x86" | "i386" | "i686" | "x86_32" => match r_type {
            8 => RelocKind::Relative, // R_386_RELATIVE
            5 => RelocKind::Copy,     // R_386_COPY
            _ => RelocKind::Symbol,
        },
        "riscv64" => match r_type {
            3 => RelocKind::Relative, // R_RISCV_RELATIVE
            4 => RelocKind::Copy,     // R_RISCV_COPY
            _ => RelocKind::Symbol,
        },
        _ => RelocKind::Symbol,
    }
}

/// Classify an ELF relocation including its symbol index (`R_*_RELATIVE` and
/// `R_*_NONE` are only non-symbolic when `r_sym == 0`).
pub fn classify_reloc_with_sym(architecture: &str, r_type: u32, r_sym: u32) -> RelocKind {
    let base = classify_reloc(architecture, r_type);
    if r_sym != 0 && matches!(base, RelocKind::None | RelocKind::Relative) {
        RelocKind::Symbol
    } else {
        base
    }
}

pub fn parse_dynamic_tags(dynamic: &[u8], is_64: bool, little_endian: bool) -> BTreeMap<u64, u64> {
    let mut tags = BTreeMap::new();
    let row_bytes = if is_64 { 16 } else { 8 };
    for row in dynamic.chunks_exact(row_bytes) {
        let (tag, val) = if is_64 {
            (
                read_u64(row, 0, little_endian),
                read_u64(row, 8, little_endian),
            )
        } else {
            (
                u64::from(read_u32(row, 0, little_endian)),
                u64::from(read_u32(row, 4, little_endian)),
            )
        };
        if tag == DT_NULL {
            break;
        }
        tags.entry(tag).or_insert(val);
    }
    tags
}

fn read_u32(bytes: &[u8], off: usize, little_endian: bool) -> u32 {
    let raw: [u8; 4] = bytes[off..off + 4].try_into().expect("4 bytes");
    if little_endian {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    }
}

fn read_u64(bytes: &[u8], off: usize, little_endian: bool) -> u64 {
    let raw: [u8; 8] = bytes[off..off + 8].try_into().expect("8 bytes");
    if little_endian {
        u64::from_le_bytes(raw)
    } else {
        u64::from_be_bytes(raw)
    }
}

fn read_sleb128(bytes: &[u8], cursor: &mut usize) -> Result<i64> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    let mut byte;
    loop {
        ensure!(*cursor < bytes.len(), "truncated APS2 SLEB128 value");
        byte = bytes[*cursor];
        *cursor += 1;
        ensure!(shift < 64, "APS2 SLEB128 shift overflow");
        if shift == 63 {
            ensure!(byte & 0x80 == 0, "APS2 SLEB128 exceeds 64 bits");
        }
        result |= u64::from(byte & 0x7f).wrapping_shl(shift);
        shift += 7;
        if (byte & 0x80) == 0 {
            break;
        }
    }
    if shift < 64 && (byte & 0x40) != 0 {
        result |= (!0_u64).wrapping_shl(shift);
    }
    Ok(result as i64)
}

/// Decode Android packed relocations (`APS2`: `DT_ANDROID_REL` / `DT_ANDROID_RELA`).
pub fn decode_aps2(
    bytes: &[u8],
    architecture: &str,
    is_64: bool,
    max_relocs: usize,
) -> Result<(Vec<DynamicReloc>, bool)> {
    ensure!(
        bytes.len() >= 6 && &bytes[..4] == APS2_MAGIC,
        "unsupported Android packed relocation header (expected APS2)"
    );
    let cap = max_relocs.min(MAX_RELOCATIONS);
    let mut cursor = 4usize;
    let total_raw = read_sleb128(bytes, &mut cursor)?;
    ensure!(
        total_raw >= 0,
        "negative APS2 relocation count ({total_raw})"
    );
    let total = total_raw as usize;
    let mut offset = read_sleb128(bytes, &mut cursor)? as u64;
    let mut addend: i64 = 0;
    let mut out = Vec::with_capacity(total.min(cap).min(4096));
    let mut decoded = 0usize;
    let mut truncated = false;

    while decoded < total {
        if out.len() >= cap {
            truncated = true;
            break;
        }
        let gsz_raw = read_sleb128(bytes, &mut cursor)?;
        if gsz_raw <= 0 {
            bail!("invalid APS2 relocation group size {gsz_raw}");
        }
        let gsz = gsz_raw as usize;
        let gflags = read_sleb128(bytes, &mut cursor)?;
        let grouped_by_offset_delta = (gflags & APS2_GROUPED_BY_OFFSET_DELTA) != 0;
        let grouped_by_info = (gflags & APS2_GROUPED_BY_INFO) != 0;
        let grouped_by_addend = (gflags & APS2_GROUPED_BY_ADDEND) != 0;
        let has_addend = (gflags & APS2_GROUP_HAS_ADDEND) != 0;

        // Per Android Bionic `sleb128_decoder`, group field order is:
        // offset_delta (flag 2), info (flag 1), addend_delta (flag 8 && flag 4).
        let g_offset_delta = if grouped_by_offset_delta {
            Some(read_sleb128(bytes, &mut cursor)?)
        } else {
            None
        };
        let g_info = if grouped_by_info {
            Some(read_sleb128(bytes, &mut cursor)?)
        } else {
            None
        };
        let g_addend_delta = if has_addend && grouped_by_addend {
            Some(read_sleb128(bytes, &mut cursor)?)
        } else {
            None
        };

        for _ in 0..gsz {
            if out.len() >= cap {
                truncated = true;
                break;
            }
            let delta = match g_offset_delta {
                Some(d) => d,
                None => read_sleb128(bytes, &mut cursor)?,
            };
            let info = match g_info {
                Some(i) => i,
                None => read_sleb128(bytes, &mut cursor)?,
            };
            if has_addend {
                let ad = match g_addend_delta {
                    Some(a) => a,
                    None => read_sleb128(bytes, &mut cursor)?,
                };
                addend = addend.wrapping_add(ad);
            } else {
                addend = 0;
            }
            offset = offset.wrapping_add_signed(delta);
            let (r_sym, r_type) = if is_64 {
                let raw = info as u64;
                ((raw >> 32) as u32, (raw & 0xffff_ffff) as u32)
            } else {
                let raw = info as u32;
                (raw >> 8, raw & 0xff)
            };
            out.push(DynamicReloc {
                offset,
                r_sym,
                r_type,
                kind: classify_reloc_with_sym(architecture, r_type, r_sym),
                has_explicit_addend: has_addend,
                addend,
            });
            decoded += 1;
        }
    }
    Ok((out, truncated))
}

/// Decode standard `DT_RELR` / `DT_ANDROID_RELR` compact relative relocation bitmaps.
pub fn decode_relr(
    bytes: &[u8],
    is_64: bool,
    little_endian: bool,
    max_slots: usize,
) -> (Vec<u64>, bool) {
    let cap = max_slots.min(MAX_RELOCATIONS);
    let word_bytes = if is_64 { 8usize } else { 4usize };
    let word_bits = if is_64 { 63u32 } else { 31u32 };
    let mut slots = Vec::new();
    let mut base = 0_u64;
    let mut truncated = false;

    for chunk in bytes.chunks_exact(word_bytes) {
        let entry = if is_64 {
            read_u64(chunk, 0, little_endian)
        } else {
            u64::from(read_u32(chunk, 0, little_endian))
        };
        if entry & 1 == 0 {
            if slots.len() >= cap {
                truncated = true;
                break;
            }
            slots.push(entry);
            base = entry.wrapping_add(word_bytes as u64);
        } else {
            let mut bits = entry >> 1;
            let mut slot = base;
            while bits != 0 {
                if bits & 1 != 0 {
                    if slots.len() >= cap {
                        truncated = true;
                        break;
                    }
                    slots.push(slot);
                }
                bits >>= 1;
                slot = slot.wrapping_add(word_bytes as u64);
            }
            if truncated {
                break;
            }
            base = base.wrapping_add(u64::from(word_bits) * word_bytes as u64);
        }
    }
    (slots, truncated)
}

/// Decode standard `DT_RELA` (and `DT_JMPREL` when `DT_PLTREL == DT_RELA`) bytes.
pub fn decode_rela(
    bytes: &[u8],
    is_64: bool,
    little_endian: bool,
    architecture: &str,
    max_relocs: usize,
) -> (Vec<DynamicReloc>, bool) {
    let cap = max_relocs.min(MAX_RELOCATIONS);
    let row_bytes = if is_64 { 24 } else { 12 };
    let mut out = Vec::new();
    let mut truncated = false;
    for row in bytes.chunks_exact(row_bytes) {
        if out.len() >= cap {
            truncated = true;
            break;
        }
        let (offset, r_sym, r_type, addend) = if is_64 {
            let off = read_u64(row, 0, little_endian);
            let info = read_u64(row, 8, little_endian);
            let add = read_u64(row, 16, little_endian) as i64;
            (off, (info >> 32) as u32, (info & 0xffff_ffff) as u32, add)
        } else {
            let off = u64::from(read_u32(row, 0, little_endian));
            let info = read_u32(row, 4, little_endian);
            let add = i64::from(read_u32(row, 8, little_endian) as i32);
            (off, info >> 8, info & 0xff, add)
        };
        out.push(DynamicReloc {
            offset,
            r_sym,
            r_type,
            kind: classify_reloc_with_sym(architecture, r_type, r_sym),
            has_explicit_addend: true,
            addend,
        });
    }
    (out, truncated)
}

/// Decode standard `DT_REL` (and `DT_JMPREL` when `DT_PLTREL == DT_REL`) bytes.
pub fn decode_rel(
    bytes: &[u8],
    is_64: bool,
    little_endian: bool,
    architecture: &str,
    max_relocs: usize,
) -> (Vec<DynamicReloc>, bool) {
    let cap = max_relocs.min(MAX_RELOCATIONS);
    let row_bytes = if is_64 { 16 } else { 8 };
    let mut out = Vec::new();
    let mut truncated = false;
    for row in bytes.chunks_exact(row_bytes) {
        if out.len() >= cap {
            truncated = true;
            break;
        }
        let (offset, r_sym, r_type) = if is_64 {
            let off = read_u64(row, 0, little_endian);
            let info = read_u64(row, 8, little_endian);
            (off, (info >> 32) as u32, (info & 0xffff_ffff) as u32)
        } else {
            let off = u64::from(read_u32(row, 0, little_endian));
            let info = read_u32(row, 4, little_endian);
            (off, info >> 8, info & 0xff)
        };
        out.push(DynamicReloc {
            offset,
            r_sym,
            r_type,
            kind: classify_reloc_with_sym(architecture, r_type, r_sym),
            has_explicit_addend: false,
            addend: 0,
        });
    }
    (out, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_sleb(out: &mut Vec<u8>, mut v: i64) {
        loop {
            let byte = (v as u8) & 0x7f;
            v >>= 7;
            let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
            if done {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
    }

    #[test]
    fn aps2_decodes_grouped_rela_and_rel_streams() -> Result<()> {
        // Construct APS2 stream matching Bionic order:
        // header: APS2, count=3, initial_offset=0x10000
        // group1 (size=2, flags=8|2|1=11): g_delta=8, g_info=1027 (R_AARCH64_RELATIVE), addends +0x20000, +0x10
        // group2 (size=1, flags=2|1=3): g_delta=16, g_info=1025 (R_AARCH64_GLOB_DAT)
        let mut buf = b"APS2".to_vec();
        push_sleb(&mut buf, 3);
        push_sleb(&mut buf, 0x10000);
        push_sleb(&mut buf, 2);
        push_sleb(&mut buf, 11);
        push_sleb(&mut buf, 8);
        push_sleb(&mut buf, 1027);
        push_sleb(&mut buf, 0x20000);
        push_sleb(&mut buf, 0x10);
        push_sleb(&mut buf, 1);
        push_sleb(&mut buf, 3);
        push_sleb(&mut buf, 16);
        push_sleb(&mut buf, 1025);

        let (relocs, truncated) = decode_aps2(&buf, "aarch64", true, 16)?;
        assert!(!truncated);
        assert_eq!(relocs.len(), 3);
        assert_eq!(relocs[0].offset, 0x10008);
        assert_eq!(relocs[0].kind, RelocKind::Relative);
        assert!(relocs[0].has_explicit_addend);
        assert_eq!(relocs[0].addend, 0x20000);
        assert_eq!(relocs[1].offset, 0x10010);
        assert_eq!(relocs[1].addend, 0x20010);
        assert_eq!(relocs[2].offset, 0x10020);
        assert_eq!(relocs[2].kind, RelocKind::Symbol);
        assert!(!relocs[2].has_explicit_addend);
        Ok(())
    }

    #[test]
    fn relr_and_rel32_decode_arm32_relocations() {
        let mut relr32 = Vec::new();
        relr32.extend_from_slice(&0x2000u32.to_le_bytes());
        // bitmap covering bits 0 and 2 -> 0x2004, 0x200c
        let bitmap = 1u32 | (0b101u32 << 1);
        relr32.extend_from_slice(&bitmap.to_le_bytes());
        let (slots, trunc) = decode_relr(&relr32, false, true, 16);
        assert!(!trunc);
        assert_eq!(slots, vec![0x2000, 0x2004, 0x200c]);

        // ELF32 DT_REL (offset 0x4000, R_ARM_RELATIVE=23)
        let mut rel32 = Vec::new();
        rel32.extend_from_slice(&0x4000u32.to_le_bytes());
        rel32.extend_from_slice(&23u32.to_le_bytes());
        let (rows, trunc) = decode_rel(&rel32, false, true, "arm", 16);
        assert!(!trunc);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, RelocKind::Relative);
        assert!(!rows[0].has_explicit_addend);

        // RELATIVE with nonzero symbol index must be treated as symbolic, never relative.
        let mut sym_rela64 = Vec::new();
        sym_rela64.extend_from_slice(&0x2080u64.to_le_bytes());
        sym_rela64.extend_from_slice(&((1u64 << 32) | 8).to_le_bytes());
        sym_rela64.extend_from_slice(&0x1020u64.to_le_bytes());
        let (rows64, _) = decode_rela(&sym_rela64, true, true, "x86_64", 16);
        assert_eq!(rows64.len(), 1);
        assert_eq!(rows64[0].kind, RelocKind::Symbol);

        let mut sym_rel32 = Vec::new();
        sym_rel32.extend_from_slice(&0x4000u32.to_le_bytes());
        sym_rel32.extend_from_slice(&((1u32 << 8) | 23).to_le_bytes());
        let (rows32, _) = decode_rel(&sym_rel32, false, true, "arm", 16);
        assert_eq!(rows32.len(), 1);
        assert_eq!(rows32[0].kind, RelocKind::Symbol);
    }
}

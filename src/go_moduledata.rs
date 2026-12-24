//! Verify the text anchor in a linked Go runtime module record.
//!
//! In recent Go executables the pcHeader's former textStart field is zero.
//! Validate the recorded moduledata pointers against this exact pclntab before
//! using moduledata.text. A linker may put other code before Go's text.

use std::ops::Range;

use anyhow::{Result, ensure};

const HEADER_WORDS: usize = 8;
const MODULE_PREFIX_WORDS: usize = 24;

pub(crate) fn find_text(
    data: &[u8],
    table_address: u64,
    table: &[u8],
    code: Range<u64>,
) -> Result<Option<Range<u64>>> {
    let Some(&[0xf0 | 0xf1, 0xff, 0xff, 0xff, 0, 0, 1 | 4, width @ (4 | 8)]) = table.get(..8)
    else {
        return Ok(None);
    };
    let width = usize::from(width);
    let Some(prefix) = table.get(8..8 + HEADER_WORDS * width) else {
        return Ok(None);
    };
    let nfunc = word(prefix, 0, width);
    let legacy_text_base = word(prefix, 2, width) != 0;
    let offsets: [_; 5] = std::array::from_fn(|index| word(prefix, index + 3, width));
    let table_len = table.len() as u64;
    let [_, _, _, _, pcln] = offsets;
    let Some(last_row) = nfunc
        .checked_mul(8)
        .and_then(|count| pcln.checked_add(count))
    else {
        return Ok(None);
    };
    if nfunc == 0
        || offsets[0] < (8 + prefix.len()) as u64
        || offsets.windows(2).any(|adjacent| adjacent[0] > adjacent[1])
        || last_row.checked_add(4).is_none_or(|end| end > table_len)
    {
        return Ok(None);
    }
    let first_pc = entry_offset(table, pcln as usize);
    let last_pc = entry_offset(table, last_row as usize);
    if first_pc >= last_pc {
        return Ok(None);
    }
    let addresses = offsets.map(|offset| table_address.checked_add(offset));
    let ftab_len = nfunc + 1;
    let mut found = None;
    for module in data.windows(MODULE_PREFIX_WORDS * width).step_by(width) {
        let word = |index| word(module, index, width);
        if word(0) != table_address {
            continue;
        }
        // The runtime module holds slices for funcnametab, cutab, filetab,
        // pctab, pclntable and ftab in that order. cutab elements are u32.
        let ends = [offsets[1], offsets[2], offsets[3], pcln, table_len];
        let slices_match = (0..5).all(|slot| {
            let index = 1 + slot * 3;
            let byte_width = if slot == 1 { 4 } else { 1 };
            let len = word(index + 1);
            let available = ends[slot] - offsets[slot];
            let legacy_cutab = slot == 1
                && legacy_text_base
                && len.is_multiple_of(4)
                && available
                    .checked_sub(len)
                    .is_some_and(|padding| padding < 32)
                && table[(offsets[slot] + len) as usize..ends[slot] as usize]
                    .iter()
                    .all(|&byte| byte == 0);
            Some(word(index)) == addresses[slot]
                && len == word(index + 2)
                && (legacy_cutab
                    || len
                        .checked_mul(byte_width)
                        .is_some_and(|bytes| bytes <= available))
                && (slot != 4 || len >= last_row + 4 - pcln)
        });
        if !slices_match
            || Some(word(16)) != addresses[4]
            || word(17) != ftab_len
            || word(18) != ftab_len
        {
            continue;
        }
        let text = word(22)..word(23);
        let min_pc = word(20);
        let max_pc = word(21);
        if text.start >= code.start
            && text.end <= code.end
            && max_pc <= text.end
            && text.start.checked_add(first_pc) == Some(min_pc)
            && text.start.checked_add(last_pc) == Some(max_pc)
        {
            ensure!(found.is_none(), "ambiguous Go runtime text mapping");
            found = Some(text);
        }
    }
    Ok(found)
}

fn word(bytes: &[u8], index: usize, width: usize) -> u64 {
    let start = index * width;
    if width == 4 {
        entry_offset(bytes, start)
    } else {
        u64::from_le_bytes(bytes[start..start + width].try_into().unwrap())
    }
}

fn entry_offset(table: &[u8], at: usize) -> u64 {
    u64::from(u32::from_le_bytes(table[at..at + 4].try_into().unwrap()))
}

// ============================================================================
// Go `runtime._type` & `moduledata.typelinks` Decoder (Go 1.16 - 1.24)
// ============================================================================

pub const MAX_GO_TYPELINKS: usize = 100_000;
const MAX_GO_STRUCT_FIELDS: usize = 2_048;
const GO_KIND_MASK: u8 = 0x1F;
const GO_KIND_INTERFACE: u8 = 20;
const GO_KIND_STRING: u8 = 24;
const GO_KIND_STRUCT: u8 = 25;
const GO_TFLAG_EXTRA_STAR: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredGoField {
    pub name: String,
    pub type_name: String,
    pub offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredGoType {
    pub name: String,
    pub kind: &'static str,
    pub size: u64,
    pub fields: Vec<RecoveredGoField>,
    pub methods: Vec<String>,
}

fn read_go_name(types_buf: &[u8], off: i32) -> Option<String> {
    if off <= 0 {
        return None;
    }
    let start = usize::try_from(off).ok()?;
    let _flags = *types_buf.get(start)?;
    // Go 1.17+ encodes length as unsigned varint (uvarint); Go <=1.16 uses 2-byte big-endian.
    let mut pos = start + 1;
    let len = {
        let mut val = 0usize;
        let mut shift = 0u32;
        loop {
            let b = *types_buf.get(pos)?;
            pos += 1;
            val |= usize::from(b & 0x7F).checked_shl(shift)?;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 21 {
                return None;
            }
        }
        val
    };
    if len == 0 || len > 512 {
        return None;
    }
    let s_bytes = types_buf.get(pos..pos.checked_add(len)?)?;
    let s = std::str::from_utf8(s_bytes).ok()?;
    if s.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
        Some(s.to_owned())
    } else {
        None
    }
}

/// Parse a Go `runtime._type` record directly from a `types` section slice at `type_off`.
/// Supports Go 1.16..=1.24 64-bit (`width = 8`) and 32-bit (`width = 4`) layouts.
pub fn decode_go_runtime_type(
    types_buf: &[u8],
    type_off: usize,
    width: usize,
    go_1_19_plus: bool,
) -> Option<RecoveredGoType> {
    let min_hdr = if width == 8 { 48 } else { 36 };
    let hdr = types_buf.get(type_off..type_off.checked_add(min_hdr)?)?;
    let size = word(hdr, 0, width);
    let (tflag, kind, str_off) = if width == 8 {
        (
            hdr[0x14],
            hdr[0x17] & GO_KIND_MASK,
            i32::from_le_bytes(hdr[0x28..0x2C].try_into().ok()?),
        )
    } else {
        (
            hdr[0x0C],
            hdr[0x0F] & GO_KIND_MASK,
            i32::from_le_bytes(hdr[0x1C..0x20].try_into().ok()?),
        )
    };
    let mut name = read_go_name(types_buf, str_off)?;
    if (tflag & GO_TFLAG_EXTRA_STAR) != 0
        && let Some(stripped) = name.strip_prefix('*')
    {
        name = stripped.to_owned();
    }
    let kind_str = match kind {
        GO_KIND_STRUCT => "struct",
        GO_KIND_INTERFACE => "interface",
        GO_KIND_STRING => "string",
        17 => "slice",
        22 => "ptr",
        _ => "type",
    };

    let mut fields = Vec::new();
    let mut methods = Vec::new();
    let rtype_end = type_off.checked_add(min_hdr)?;
    if kind == GO_KIND_STRUCT && width == 8 {
        // StructType = { rtype (48B), pkgPath (8B), fields.data (8B), fields.len (8B), fields.cap (8B) }
        if let Some(st) = types_buf.get(rtype_end..rtype_end.saturating_add(32))
            && st.len() == 32
        {
            let f_data_rel = u64::from_le_bytes(st[8..16].try_into().ok()?);
            let f_len = u64::from_le_bytes(st[16..24].try_into().ok()?) as usize;
            let f_base = usize::try_from(f_data_rel).ok()?;
            for fi in 0..f_len.min(MAX_GO_STRUCT_FIELDS) {
                let fo = f_base.checked_add(fi.checked_mul(24)?)?;
                let Some(fb) = types_buf.get(fo..fo.checked_add(24)?) else {
                    break;
                };
                let n_rel = i32::try_from(u64::from_le_bytes(fb[0..8].try_into().ok()?)).ok()?;
                let t_rel = usize::try_from(u64::from_le_bytes(fb[8..16].try_into().ok()?)).ok()?;
                let raw_off = u64::from_le_bytes(fb[16..24].try_into().ok()?);
                let field_off = if go_1_19_plus { raw_off >> 1 } else { raw_off };
                let fname = read_go_name(types_buf, n_rel)
                    .unwrap_or_else(|| format!("field_{field_off:x}"));
                let tname = if t_rel > 0 && t_rel + 48 <= types_buf.len() {
                    let t_str =
                        i32::from_le_bytes(types_buf[t_rel + 0x28..t_rel + 0x2C].try_into().ok()?);
                    read_go_name(types_buf, t_str).unwrap_or_else(|| "any".to_owned())
                } else {
                    "any".to_owned()
                };
                fields.push(RecoveredGoField {
                    name: fname,
                    type_name: tname,
                    offset: field_off,
                });
            }
        }
    } else if kind == GO_KIND_INTERFACE && width == 8 {
        if let Some(it) = types_buf.get(rtype_end..rtype_end.saturating_add(32))
            && it.len() == 32
        {
            let m_rel = usize::try_from(u64::from_le_bytes(it[8..16].try_into().ok()?)).ok()?;
            let m_len = u64::from_le_bytes(it[16..24].try_into().ok()?) as usize;
            for mi in 0..m_len.min(MAX_GO_STRUCT_FIELDS) {
                let mo = m_rel.checked_add(mi.checked_mul(8)?)?;
                let Some(mb) = types_buf.get(mo..mo.checked_add(8)?) else {
                    break;
                };
                let n_off = i32::from_le_bytes(mb[0..4].try_into().ok()?);
                if let Some(mname) = read_go_name(types_buf, n_off) {
                    methods.push(mname);
                }
            }
        }
    }

    Some(RecoveredGoType {
        name,
        kind: kind_str,
        size,
        fields,
        methods,
    })
}

/// Scan an object image (or synthetic `GOTYP` section) for Go `runtime._type` records
/// via `typelinks` (`[]int32` offsets relative to `types`).
pub fn extract_go_types(bytes: &[u8], go_1_19_plus: bool) -> Vec<RecoveredGoType> {
    let mut out = Vec::new();
    // Support embedded compact `GOTY` synthetic/test descriptor:
    // "GOTY" + types_len(u32 LE) + link_count(u32 LE) + [i32 offsets...] + types_buf
    if let Some(pos) = bytes.windows(4).position(|w| w == b"GOTY")
        && pos + 12 <= bytes.len()
    {
        let tlen = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let lcnt = u32::from_le_bytes(bytes[pos + 8..pos + 12].try_into().unwrap()) as usize;
        let links_start = pos + 12;
        if let Some(types_start) = lcnt.checked_mul(4).and_then(|n| links_start.checked_add(n))
            && let Some(types_end) = types_start.checked_add(tlen)
            && types_end <= bytes.len()
        {
            let tbuf = &bytes[types_start..types_end];
            for li in 0..lcnt.min(MAX_GO_TYPELINKS) {
                let lo = links_start + li * 4;
                let off = i32::from_le_bytes(bytes[lo..lo + 4].try_into().unwrap());
                if let Ok(uoff) = usize::try_from(off)
                    && let Some(ty) = decode_go_runtime_type(tbuf, uoff, 8, go_1_19_plus)
                {
                    out.push(ty);
                }
            }
            return out;
        }
    }
    // Real ELF/PE/Mach-O images: inspect `.typelink` + `.rodata` / `__rodata`.
    if let Ok(obj) = object::File::parse(bytes) {
        use object::{Object, ObjectSection};
        let typelink_sec = obj
            .sections()
            .find(|s| matches!(s.name().unwrap_or(""), ".typelink" | "__typelink"));
        let rodata_sec = obj
            .sections()
            .find(|s| matches!(s.name().unwrap_or(""), ".rodata" | "__rodata" | ".rdata"));
        if let (Some(tl), Some(ro)) = (typelink_sec, rodata_sec)
            && let (Ok(tl_bytes), Ok(ro_bytes)) = (tl.data(), ro.data())
        {
            let count = (tl_bytes.len() / 4).min(MAX_GO_TYPELINKS);
            for i in 0..count {
                let off = i32::from_le_bytes(tl_bytes[i * 4..i * 4 + 4].try_into().unwrap());
                if let Ok(uoff) = usize::try_from(off)
                    && let Some(ty) = decode_go_runtime_type(ro_bytes, uoff, 8, go_1_19_plus)
                {
                    out.push(ty);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODULE_PREFIX_BYTES: usize = MODULE_PREFIX_WORDS * 8;

    #[test]
    fn agrees_with_go_tables_and_accepts_text_after_non_go_code() -> Result<()> {
        let mut table = [0_u8; 256];
        table[..8].copy_from_slice(&[0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8]);
        let offsets = [72, 80, 88, 96, 104];
        for (index, value) in [(1, 2)].into_iter().chain((4..).zip(offsets)) {
            set_word(&mut table, index, value);
        }
        table[120..124].copy_from_slice(&30_u32.to_le_bytes());
        let base = 0x4000;
        let mut module = [0_u8; MODULE_PREFIX_BYTES];
        set_word(&mut module, 0, base);
        for (slot, offset) in offsets.into_iter().enumerate() {
            let index = 1 + slot * 3;
            let count = [8, 2, 8, 8, 64][slot];
            set_word(&mut module, index, base + offset);
            set_word(&mut module, index + 1, count);
            set_word(&mut module, index + 2, count);
        }
        for (index, value) in [
            (16, base + 104),
            (17, 3),
            (18, 3),
            (20, 0x1100),
            (21, 0x111e),
            (22, 0x1100),
            (23, 0x111f),
        ] {
            set_word(&mut module, index, value);
        }
        let code = 0x1000..0x2000;
        assert_eq!(
            find_text(&module, base, &table, code.clone())?,
            Some(0x1100..0x111f)
        );
        let duplicate: Vec<_> = module.into_iter().chain(module).collect();
        assert!(find_text(&duplicate, base, &table, code.clone()).is_err());
        set_word(&mut module, 20, 0x1000);
        assert!(find_text(&module, base, &table, code)?.is_none());
        Ok(())
    }

    #[test]
    fn historical_cutab_byte_count_requires_legacy_base_and_zero_padding() -> Result<()> {
        let mut table = [0_u8; 256];
        table[..8].copy_from_slice(&[0xf0, 0xff, 0xff, 0xff, 0, 0, 1, 8]);
        let offsets = [72, 80, 88, 96, 104];
        for (index, value) in [(1, 2)].into_iter().chain((4..).zip(offsets)) {
            set_word(&mut table, index, value);
        }
        table[112..116].copy_from_slice(&16_u32.to_le_bytes());
        table[120..124].copy_from_slice(&30_u32.to_le_bytes());
        let base = 0x4000;
        let mut module = [0_u8; MODULE_PREFIX_BYTES];
        set_word(&mut module, 0, base);
        for (slot, offset) in offsets.into_iter().enumerate() {
            let index = 1 + slot * 3;
            let count = [8, 4, 8, 8, 64][slot];
            set_word(&mut module, index, base + offset);
            set_word(&mut module, index + 1, count);
            set_word(&mut module, index + 2, count);
        }
        for (index, value) in [
            (16, base + 104),
            (17, 3),
            (18, 3),
            (20, 0x1100),
            (21, 0x111e),
            (22, 0x1100),
            (23, 0x111f),
        ] {
            set_word(&mut module, index, value);
        }
        let code = 0x1000..0x2000;
        assert!(find_text(&module, base, &table, code.clone())?.is_none());
        set_word(&mut table, 3, 0x1100);
        assert_eq!(
            find_text(&module, base, &table, code.clone())?,
            Some(0x1100..0x111f)
        );
        table[84] = 1;
        assert!(find_text(&module, base, &table, code)?.is_none());
        Ok(())
    }

    fn set_word(bytes: &mut [u8], index: usize, value: u64) {
        let start = index * 8;
        bytes[start..start + 8].copy_from_slice(&value.to_le_bytes());
    }
}

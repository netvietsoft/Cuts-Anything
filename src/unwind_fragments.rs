//! Compiler-split parts of x86-64 functions, read from DWARF call frame
//! information (`.eh_frame`).
//!
//! GCC moves the unlikely blocks of a function into a separate part
//! (`f.cold` in a symbol table; a stripped image keeps only its unwind row)
//! that the function jumps to and that jumps back into it. The part runs in
//! the function's frame, and its frame description entry (FDE) says so: its
//! rules at its first instruction already describe that frame
//! (`DW_CFA_def_cfa: rbp+16`, saved registers), where a function entered
//! by a call starts with the common information entry's (CIE's) rules, the
//! canonical frame address at `rsp+8` and the return address just below it
//! (System V psABI, "DWARF Definition"). An FDE whose first instruction
//! changes a rule before any location advance describes such a part.
//!
//! This is evidence from the image's unwind table. Rows are read as the
//! FDE encodings say (DWARF 4 §6.4.1, LSB "Exception Frames"); anything the
//! reader does not understand makes the row not a fragment.

use std::collections::{BTreeMap, BTreeSet};

/// Bytes read for one CIE or the head of one FDE.
const ENTRY_BYTES: usize = 256;
/// DWARF register number of RSP on x86-64.
const RSP: u64 = 7;
/// DWARF register number of the return address column on x86-64.
const RETURN_ADDRESS: u64 = 16;

/// What the unwind table says about the code at each row's start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UnwindFacts {
    /// Rows whose FDE describes a part entered in another function's frame,
    /// with the exclusive end of the range each covers.
    pub fragments: BTreeMap<u64, u64>,
    /// Rows whose FDE was read completely and names no language-specific
    /// data area: no exception handler or landing pad covers the range.
    pub without_handlers: BTreeSet<u64>,
    /// The range `[start, end)` of every row, in the order of the index,
    /// when the ranges were asked for and every row was read; none
    /// otherwise. An address in no range has no frame description entry,
    /// so the unwinder finds no handler for it. Filled for AArch64 only
    /// ([`aarch64_facts`]).
    pub ranges: Option<Vec<(u64, u64)>>,
}

/// DWARF register number of the return address column on AArch64 (x30).
const AARCH64_RETURN_ADDRESS: u64 = 30;

/// [`facts`] for an AArch64 image: the rows without a handler and the range
/// of every row. Compiler-split parts are an x86-64 reading and are not
/// reported.
pub(crate) fn aarch64_facts(
    rows: &[(u64, u64)],
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> UnwindFacts {
    let mut found = facts_for(rows, read, AARCH64_RETURN_ADDRESS, true);
    found.fragments.clear();
    found
}

/// The facts of `rows` (function start, FDE address). `read(address,
/// limit)` returns up to `limit` mapped bytes at a virtual address.
pub(crate) fn facts(
    rows: &[(u64, u64)],
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> UnwindFacts {
    facts_for(rows, read, RETURN_ADDRESS, false)
}

fn facts_for(
    rows: &[(u64, u64)],
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
    return_column: u64,
    with_ranges: bool,
) -> UnwindFacts {
    let mut cies: BTreeMap<u64, Option<Cie>> = BTreeMap::new();
    let mut found = UnwindFacts::default();
    let mut ranges = with_ranges.then(Vec::new);
    for &(start, fde) in rows {
        let entry = read(fde, ENTRY_BYTES).and_then(|bytes| {
            let cie_address = cie_of(&bytes, fde)?;
            let cie = cies
                .entry(cie_address)
                .or_insert_with(|| {
                    read(cie_address, ENTRY_BYTES)
                        .and_then(|bytes| parse_cie(&bytes, return_column))
                })
                .clone()?;
            parse_fde(&bytes, fde, &cie)
                .filter(|entry| entry.begin == start)
                .map(|entry| (entry, cie.standard_entry))
        });
        let Some((entry, standard_entry)) = entry else {
            // A row that is not read leaves its range unknown.
            ranges = None;
            continue;
        };
        // Rows out of address order give no ranges: a lookup would miss one.
        if ranges
            .as_ref()
            .and_then(|ranges| ranges.last())
            .is_some_and(|&(previous, _)| previous > start)
        {
            ranges = None;
        }
        if let Some(ranges) = ranges.as_mut() {
            ranges.push((start, start.saturating_add(entry.range)));
        }
        if !entry.lsda {
            found.without_handlers.insert(start);
        }
        if entry.mid_frame && standard_entry && entry.range > 0 {
            found
                .fragments
                .insert(start, start.saturating_add(entry.range));
        }
    }
    found.ranges = ranges;
    found
}

/// The parts of an FDE this module reads.
struct Fde {
    begin: u64,
    range: u64,
    /// A nonzero language-specific data area pointer.
    lsda: bool,
    /// A rule changes at the first address, before any location advance,
    /// other than a restatement of the entry CFA offset.
    mid_frame: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Cie {
    /// The `R` augmentation's pointer encoding.
    pointer_encoding: u8,
    /// The `L` augmentation's LSDA pointer encoding, when present.
    lsda_encoding: Option<u8>,
    /// Whether the augmentation starts with `z` (an augmentation data
    /// length precedes the FDE's instructions).
    has_length: bool,
    /// The CIE's own initial instructions leave the entry state: the CFA
    /// at rsp+8 and the return address at CFA-8.
    standard_entry: bool,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn u8(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.at)?;
        self.at += 1;
        Some(byte)
    }

    fn u32(&mut self) -> Option<u32> {
        let end = self.at.checked_add(4)?;
        let raw = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(u32::from_le_bytes(raw.try_into().ok()?))
    }

    /// An unsigned LEB128 integer; none when it is truncated or does not
    /// fit 64 bits (the shared reader refuses both, it never cuts a value).
    fn uleb(&mut self) -> Option<u64> {
        let (value, length) = crate::leb128::uleb64(self.bytes.get(self.at..)?).ok()?;
        self.at += length;
        Some(value)
    }

    fn sleb(&mut self) -> Option<i64> {
        let (value, length) = crate::leb128::sleb64(self.bytes.get(self.at..)?).ok()?;
        self.at += length;
        Some(value)
    }

    /// An unsigned LEB128 length, and the position that many bytes on. None
    /// when the length does not fit the address space: a wrapped end would
    /// be a position inside the record.
    fn uleb_span(&mut self) -> Option<usize> {
        let length = usize::try_from(self.uleb()?).ok()?;
        self.at.checked_add(length)
    }

    fn skip(&mut self, count: usize) -> Option<()> {
        let end = self.at.checked_add(count)?;
        (end <= self.bytes.len()).then(|| self.at = end)
    }
}

/// The address of the CIE an FDE at `address` refers to.
fn cie_of(bytes: &[u8], address: u64) -> Option<u64> {
    let mut cursor = Cursor { bytes, at: 0 };
    let length = cursor.u32()?;
    if length == 0 || length == u32::MAX {
        return None;
    }
    let pointer = cursor.u32()?;
    if pointer == 0 {
        return None; // a CIE, not an FDE
    }
    address.checked_add(4)?.checked_sub(u64::from(pointer))
}

fn parse_cie(bytes: &[u8], return_column_expected: u64) -> Option<Cie> {
    let mut cursor = Cursor { bytes, at: 0 };
    let length = cursor.u32()?;
    if length == 0 || length == u32::MAX || cursor.u32()? != 0 {
        return None;
    }
    let end = 4 + length as usize;
    let version = cursor.u8()?;
    if !matches!(version, 1 | 3) {
        return None;
    }
    let mut augmentation = Vec::new();
    loop {
        match cursor.u8()? {
            0 => break,
            byte => augmentation.push(byte),
        }
    }
    let code_align = cursor.uleb()?;
    let data_align = cursor.sleb()?;
    let return_column = if version == 1 {
        u64::from(cursor.u8()?)
    } else {
        cursor.uleb()?
    };
    // The alignment factors scale the frame instructions, which only the
    // x86-64 reading interprets. AArch64 compilers write 1 or 4 for code
    // and -4 (clang) or -8 (GCC) for data.
    let factors_known = match return_column_expected {
        RETURN_ADDRESS => code_align == 1 && data_align == -8,
        _ => matches!(code_align, 1 | 4) && matches!(data_align, -4 | -8),
    };
    if !factors_known || return_column != return_column_expected {
        return None;
    }
    let mut pointer_encoding = 0;
    let mut lsda_encoding = None;
    let has_length = augmentation.first() == Some(&b'z');
    if has_length {
        let data_end = cursor.uleb_span()?;
        for &letter in &augmentation[1..] {
            match letter {
                b'R' => pointer_encoding = cursor.u8()?,
                b'L' => lsda_encoding = Some(cursor.u8()?),
                b'P' => {
                    let encoding = cursor.u8()?;
                    cursor.skip(pointer_size(encoding)?)?;
                }
                // Signal frame; AArch64 B-key return addresses and tagged frames.
                b'S' | b'B' | b'G' => {}
                _ => return None,
            }
        }
        cursor.at = data_end;
    } else if !augmentation.is_empty() {
        return None;
    }
    // The CIE's own initial instructions: the common entry state is
    // `DW_CFA_def_cfa: rsp+8` and `DW_CFA_offset: r16 at cfa-8`.
    let instructions = bytes.get(cursor.at..end.min(bytes.len()))?;
    let standard_entry =
        instructions.starts_with(&[0x0c, RSP as u8, 8, 0x80 | RETURN_ADDRESS as u8, 1]);
    Some(Cie {
        pointer_encoding,
        lsda_encoding,
        has_length,
        standard_entry,
    })
}

/// Bytes of an encoded pointer, by its DW_EH_PE format (low nibble).
fn pointer_size(encoding: u8) -> Option<usize> {
    match encoding & 0x0f {
        0x00 => Some(8), // absptr on a 64-bit target
        0x02 | 0x0a => Some(2),
        0x03 | 0x0b => Some(4),
        0x04 | 0x0c => Some(8),
        _ => None,
    }
}

/// The FDE at `address`, read under its CIE.
fn parse_fde(bytes: &[u8], address: u64, cie: &Cie) -> Option<Fde> {
    let mut cursor = Cursor { bytes, at: 0 };
    let length = cursor.u32()? as usize;
    cursor.u32()?;
    let end = 4 + length;
    let encoding = cie.pointer_encoding;
    let field = address.checked_add(cursor.at as u64)?;
    let size = pointer_size(encoding)?;
    let raw = bytes.get(cursor.at..cursor.at.checked_add(size)?)?;
    let value: i64 = match encoding & 0x0f {
        0x03 => i64::from(u32::from_le_bytes(raw.try_into().ok()?)),
        0x0b => i64::from(i32::from_le_bytes(raw.try_into().ok()?)),
        0x00 | 0x04 | 0x0c => i64::from_le_bytes(raw.try_into().ok()?),
        _ => return None,
    };
    cursor.skip(size)?;
    let begin = match encoding & 0x70 {
        0x00 => value as u64,
        0x10 => field.checked_add_signed(value)?,
        _ => return None,
    };
    let raw = bytes.get(cursor.at..cursor.at.checked_add(size)?)?;
    let range = match encoding & 0x0f {
        0x03 | 0x0b => u64::from(u32::from_le_bytes(raw.try_into().ok()?)),
        _ => u64::from_le_bytes(raw.try_into().ok()?),
    };
    cursor.skip(size)?;
    let mut lsda = false;
    if cie.has_length {
        let data_end = cursor.uleb_span()?;
        if let Some(lsda_encoding) = cie.lsda_encoding
            && lsda_encoding != 0xff
        {
            let width = pointer_size(lsda_encoding)?;
            let raw = bytes.get(cursor.at..cursor.at.checked_add(width)?)?;
            lsda = raw.iter().any(|&byte| byte != 0);
        }
        cursor.at = data_end;
    } else if cie.lsda_encoding.is_some() {
        return None;
    }
    // The first instruction that is not a no-op.
    let mut mid_frame = false;
    while cursor.at < end.min(bytes.len()) {
        let opcode = cursor.u8()?;
        mid_frame = match opcode {
            0x00 => continue, // DW_CFA_nop
            // DW_CFA_advance_loc, DW_CFA_set_loc, DW_CFA_advance_loc1/2/4:
            // the first rule change, if any, applies after the start.
            op if op & 0xc0 == 0x40 => false,
            0x01..=0x04 => false,
            // A def_cfa_offset that only restates the entry offset.
            0x0e => cursor.uleb()? != 8,
            // Any other instruction changes a rule at the first address:
            // def_cfa (0x0c), def_cfa_register (0x0d), offset (0x80 | reg)
            // and the rest.
            _ => true,
        };
        break;
    }
    Some(Fde {
        begin,
        range,
        lsda,
        mid_frame,
    })
}

#[cfg(test)]
mod leb_tests {
    use super::Cursor;

    #[test]
    fn a_uleb_that_does_not_fit_64_bits_is_refused() {
        // Finding 2-L12: the tenth byte carries bit 63 only; 0x7f there used
        // to be cut down to its lowest bit and returned as a value.
        let bytes = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
        assert_eq!(
            Cursor {
                bytes: &bytes,
                at: 0
            }
            .uleb(),
            None
        );
        let max = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        assert_eq!(Cursor { bytes: &max, at: 0 }.uleb(), Some(u64::MAX));
        // Eleven bytes, truncated input.
        let long = [0x80; 11];
        assert_eq!(
            Cursor {
                bytes: &long,
                at: 0
            }
            .uleb(),
            None
        );
        assert_eq!(
            Cursor {
                bytes: &[0x80],
                at: 0
            }
            .uleb(),
            None
        );
        // The position moves past exactly the integer read, and not at all
        // on a refusal.
        let mut cursor = Cursor {
            bytes: &[0x88, 0x01, 0x78, 0xff],
            at: 0,
        };
        assert_eq!(cursor.uleb(), Some(0x88));
        assert_eq!(cursor.sleb(), Some(-8));
        assert_eq!((cursor.sleb(), cursor.at), (None, 3));
    }

    #[test]
    fn a_length_that_wraps_the_position_is_refused() {
        // Finding 2-L8: `at + length` wrapped in release builds and left
        // the position inside the record.
        let mut bytes = vec![0xff; 9];
        bytes.push(0x01);
        let mut cursor = Cursor {
            bytes: &bytes,
            at: 0,
        };
        assert_eq!(cursor.uleb_span(), None);
        let mut cursor = Cursor {
            bytes: &[0x03, 0, 0, 0],
            at: 0,
        };
        assert_eq!(cursor.uleb_span(), Some(4));
        assert_eq!(
            Cursor {
                bytes: &[0; 8],
                at: usize::MAX - 1
            }
            .u32(),
            None
        );
        assert_eq!(
            Cursor {
                bytes: &[0; 8],
                at: 2
            }
            .skip(usize::MAX),
            None
        );
        assert_eq!(super::cie_of(&[8, 0, 0, 0, 1, 0, 0, 0], u64::MAX - 1), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A CIE as GCC writes it: version 1, "zR", code alignment 1, data
    /// alignment -8, return column 16, pcrel|sdata4, def_cfa rsp+8,
    /// offset r16 at cfa-8.
    fn cie() -> Vec<u8> {
        let body = [
            0, 0, 0, 0, // CIE id
            1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b, // version .. augmentation data
            0x0c, 7, 8, 0x90, 1, 0, 0, // def_cfa rsp+8; offset r16 cfa-8; nops
        ];
        let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
        bytes.extend(body);
        bytes
    }

    /// An FDE at `address` for `[begin, begin + range)` whose CIE is at
    /// `cie`, with `instructions`.
    fn fde(address: u64, cie: u64, begin: u64, range: u32, instructions: &[u8]) -> Vec<u8> {
        let mut body = ((address + 4 - cie) as u32).to_le_bytes().to_vec();
        let field = address + 8;
        body.extend(((begin as i64 - field as i64) as i32).to_le_bytes());
        body.extend(range.to_le_bytes());
        body.push(0); // augmentation data length
        body.extend(instructions);
        let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
        bytes.extend(body);
        bytes
    }

    #[test]
    fn a_part_entered_in_another_frame_is_a_fragment_and_a_function_is_not() {
        let cie_at = 0x1000;
        // GCC's cold part: def_cfa rbp+16 and saved registers at once.
        let cold = fde(
            0x1100,
            cie_at,
            0x4000,
            0x22,
            &[0x0c, 6, 16, 0x83, 4, 0x86, 2],
        );
        // An ordinary function: advance 1, then def_cfa_offset 16.
        let normal = fde(0x1200, cie_at, 0x5000, 0x40, &[0x41, 0x0e, 16, 0x86, 2]);
        // An entry that only restates the entry CFA offset.
        let restated = fde(0x1300, cie_at, 0x6000, 0x10, &[0x0e, 8]);
        let read = |address: u64, _limit: usize| -> Option<Vec<u8>> {
            match address {
                0x1000 => Some(cie()),
                0x1100 => Some(cold.clone()),
                0x1200 => Some(normal.clone()),
                0x1300 => Some(restated.clone()),
                _ => None,
            }
        };
        let found = facts(
            &[(0x4000, 0x1100), (0x5000, 0x1200), (0x6000, 0x1300)],
            read,
        );
        assert_eq!(
            found.fragments.into_iter().collect::<Vec<_>>(),
            vec![(0x4000, 0x4022)]
        );
        // "zR" names no LSDA: no row has a handler.
        assert_eq!(
            found.without_handlers.into_iter().collect::<Vec<_>>(),
            vec![0x4000, 0x5000, 0x6000]
        );
        // The x86-64 reading asks for no ranges.
        assert_eq!(found.ranges, None);
    }

    /// A CIE as clang writes it for AArch64: version 1, `augmentation`,
    /// code alignment 1, data alignment -4, return column 30, then the
    /// augmentation data and `def_cfa sp+0`.
    fn aarch64_cie(augmentation: &[u8], data: &[u8]) -> Vec<u8> {
        let mut body = vec![0, 0, 0, 0, 1];
        body.extend(augmentation);
        body.extend([0, 1, 0x7c, 30, data.len() as u8]);
        body.extend(data);
        body.extend([0x0c, 31, 0]);
        let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
        bytes.extend(body);
        bytes
    }

    #[test]
    fn aarch64_rows_give_their_ranges_and_the_rows_without_a_handler() {
        // "zR" at 0x1000: no row of it can name a handler. "zPLR" at
        // 0x1040: personality (pcrel|sdata4), LSDA and pointer encodings.
        let plain = aarch64_cie(b"zR", &[0x1b]);
        let cxx = aarch64_cie(b"zPLR", &[0x9b, 0, 0, 0, 0, 0x1b, 0x1b]);
        let quiet = fde(0x1100, 0x1000, 0x4000, 0x20, &[0x44, 0x0e, 16]);
        // An FDE of the C++ CIE: four bytes of augmentation data, the LSDA.
        let with_lsda = |address: u64, begin: u64, lsda: i32| {
            let mut body = ((address + 4 - 0x1040) as u32).to_le_bytes().to_vec();
            body.extend(((begin as i64 - (address + 8) as i64) as i32).to_le_bytes());
            body.extend(0x30_u32.to_le_bytes());
            body.push(4);
            body.extend(lsda.to_le_bytes());
            let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
            bytes.extend(body);
            bytes
        };
        let catching = with_lsda(0x1200, 0x5000, 0x123);
        let not_catching = with_lsda(0x1300, 0x6000, 0);
        let read = |address: u64, _limit: usize| -> Option<Vec<u8>> {
            match address {
                0x1000 => Some(plain.clone()),
                0x1040 => Some(cxx.clone()),
                0x1100 => Some(quiet.clone()),
                0x1200 => Some(catching.clone()),
                0x1300 => Some(not_catching.clone()),
                _ => None,
            }
        };
        let rows = [(0x4000, 0x1100), (0x5000, 0x1200), (0x6000, 0x1300)];
        let found = aarch64_facts(&rows, read);
        assert!(found.fragments.is_empty());
        assert_eq!(
            found.without_handlers.iter().copied().collect::<Vec<_>>(),
            vec![0x4000, 0x6000]
        );
        assert_eq!(
            found.ranges,
            Some(vec![(0x4000, 0x4020), (0x5000, 0x5030), (0x6000, 0x6030)])
        );
        // A row whose entry is not read leaves every range unknown, and so
        // do rows out of address order.
        let unread = aarch64_facts(&[(0x4000, 0x1100), (0x7000, 0x1900)], read);
        assert_eq!(unread.ranges, None);
        assert_eq!(
            unread.without_handlers.into_iter().collect::<Vec<_>>(),
            vec![0x4000]
        );
        let unordered = aarch64_facts(&[(0x6000, 0x1300), (0x4000, 0x1100)], read);
        assert_eq!(unordered.ranges, None);
        // An x86-64 CIE (return column 16) is not an AArch64 one.
        let foreign = |address: u64, _limit: usize| -> Option<Vec<u8>> {
            match address {
                0x1000 => Some(cie()),
                0x1100 => Some(quiet.clone()),
                _ => None,
            }
        };
        let refused = aarch64_facts(&[(0x4000, 0x1100)], foreign);
        assert!(refused.without_handlers.is_empty());
        assert_eq!(refused.ranges, None);
    }
}

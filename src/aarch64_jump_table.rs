use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::ops::Range;

use crate::analysis::{Block, FunctionGraph, InstructionRecord};
use crate::decompile::outlined::Written;
use crate::image::Image;
use crate::jump_table::{Dispatch, JumpTableEntry, JumpTableEvidence};

const MAX_ENTRIES: u32 = 128;
const ABSOLUTE_ROW_BYTES: usize = 8;
const NOP: u32 = 0xd503_201f;

pub(crate) fn infer(image: &Image, graph: &FunctionGraph) -> Option<Dispatch> {
    if !matches!(image.info.format.as_str(), "elf" | "macho" | "pe")
        || image.info.architecture != "aarch64"
    {
        return None;
    }
    let entry = graph
        .blocks
        .iter()
        .find(|block| block.start == graph.entry)?;
    let mut guard = entry.instructions.as_slice();
    let mut compare_address = graph.entry;
    if let [first, rest @ ..] = guard {
        if word(first, graph.entry) == Some(NOP) {
            guard = rest;
            compare_address = compare_address.checked_add(4)?;
        }
    }
    let [compare, branch] = guard else {
        return None;
    };
    let blocks = BlockLookup::new(&graph.blocks);
    infer_guarded(
        image,
        &blocks,
        compare,
        branch,
        compare_address,
        graph.entry,
    )
}

/// Blocks of one graph by start address. Dispatch inference looks up the
/// fall-through block once per candidate block, so a linear find was
/// quadratic in the block count (about 4e8 comparisons at the 20,000-block
/// graph ceiling). Sorted graphs use binary search; others a map. Both
/// return the first block with the start, as the linear find did.
enum BlockLookup<'a> {
    Sorted(&'a [Block]),
    Map(HashMap<u64, &'a Block>),
}

impl<'a> BlockLookup<'a> {
    fn new(blocks: &'a [Block]) -> Self {
        if blocks.is_sorted_by_key(|block| block.start) {
            return Self::Sorted(blocks);
        }
        let mut map = HashMap::with_capacity(blocks.len());
        for block in blocks {
            map.entry(block.start).or_insert(block);
        }
        Self::Map(map)
    }

    fn at(&self, start: u64) -> Option<&'a Block> {
        match self {
            Self::Sorted(blocks) => {
                let index = blocks.partition_point(|block| block.start < start);
                blocks.get(index).filter(|block| block.start == start)
            }
            Self::Map(map) => map.get(&start).copied(),
        }
    }
}

/// Every guarded dispatch in the function: any block that ends in the bounds
/// comparison and its branch, followed by the dispatch sequence. The caller
/// verifies that nothing reaches the dispatch except through its guard.
pub(crate) fn infer_all(
    image: &Image,
    graph: &FunctionGraph,
    allow_frozen_absolute: bool,
) -> Vec<Dispatch> {
    if !matches!(image.info.format.as_str(), "elf" | "macho" | "pe")
        || image.info.architecture != "aarch64"
    {
        return Vec::new();
    }
    let blocks = BlockLookup::new(&graph.blocks);
    graph
        .blocks
        .iter()
        .filter_map(|block| {
            let [before @ .., compare, branch] = block.instructions.as_slice() else {
                return None;
            };
            infer_guarded(
                image,
                &blocks,
                compare,
                branch,
                compare.address,
                compare.address,
            )
            .or_else(|| {
                infer_general(
                    image,
                    graph,
                    &blocks,
                    block.start,
                    before,
                    compare,
                    branch,
                    allow_frozen_absolute,
                )
            })
            .or_else(|| {
                let (before, compare) = separated_compare(&block.instructions)?;
                infer_general(
                    image,
                    graph,
                    &blocks,
                    block.start,
                    before,
                    compare,
                    branch,
                    allow_frozen_absolute,
                )
            })
            .or_else(|| {
                // B.HI or B.LS, the branches `infer_general` admits: checked
                // before the call's routine is read.
                if !matches!(
                    word(branch, branch.address)? & 0xff00_001f,
                    0x5400_0008 | 0x5400_0009
                ) {
                    return None;
                }
                let (run, compare) = outlined_compare(image, compare)?;
                let before = [before, &run[..]].concat();
                infer_general(
                    image,
                    graph,
                    &blocks,
                    block.start,
                    &before,
                    &compare,
                    branch,
                    allow_frozen_absolute,
                )
            })
        })
        .collect()
}

/// `ret` through X30.
const RET: u32 = 0xd65f_03c0;

/// `adr x30, #4`: at the address of a `bl`, the write of X30 the `bl` makes.
const LINK_WRITE: u32 = 0x1000_003e;

/// Most instructions before the `ret` of a routine read in place of its call
/// ([`straight_call`]).
const MAX_STRAIGHT_ROUTINE: usize = 16;

/// What runs for `call` when it is a `bl` to a routine that runs straight to
/// its `ret`: each of the routine's instructions continues at the next and
/// leaves X30 as the `bl` wrote it, so the `ret` continues after the `bl`.
/// Such routines are mostly code LLVM's machine outliner moved out of the
/// function, which need not keep the calling convention (`mov x21, x3; mov
/// x22, x2; ret` writes two registers a function preserves); read in place,
/// what they write and what they leave alone comes from their instructions.
///
/// The records are the `bl`'s write of X30 ([`LINK_WRITE`] at the `bl`),
/// then the routine's instructions at their addresses, in the order they
/// run. `None` for any other call.
fn straight_call(image: &Image, call: &InstructionRecord) -> Option<Vec<InstructionRecord>> {
    if call.flow != "call" || call.successors.is_empty() {
        return None;
    }
    let instruction = word(call, call.address)?;
    if instruction & 0xfc00_0000 != 0x9400_0000 {
        return None;
    }
    let routine = call
        .address
        .checked_add_signed(signed(instruction & 0x03ff_ffff, 26) * 4)?;
    if !routine.is_multiple_of(4) || !image.is_executable_address(routine) {
        return None;
    }
    let bytes = image
        .read_code(routine, 4 * (MAX_STRAIGHT_ROUTINE + 1))
        .ok()?;
    let words: Vec<u32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| u32::from_le_bytes(*chunk))
        .collect();
    let end = words.iter().position(|&word| word == RET)?;
    let mut run = vec![synthetic_record(call.address, LINK_WRITE)];
    for (index, &word) in words[..end].iter().enumerate() {
        let record = synthetic_record(routine.checked_add(4 * index as u64)?, word);
        let continues = crate::aarch64::decode(&word.to_le_bytes()).is_ok_and(|decoded| {
            crate::aarch64::flow(&decoded) == Some(iced_x86::FlowControl::Next)
        });
        if !continues || !preserves_gpr(&record, word, 30) {
            return None;
        }
        run.push(record);
    }
    Some(run)
}

/// `before` with each call [`straight_call`] reads replaced by what runs
/// for it; other calls stay calls.
fn expand_straight_calls<'a>(
    image: &Image,
    before: &'a [InstructionRecord],
) -> Cow<'a, [InstructionRecord]> {
    if !before.iter().any(|record| record.flow == "call") {
        return Cow::Borrowed(before);
    }
    let mut expanded = Vec::with_capacity(before.len());
    for record in before {
        match straight_call(image, record) {
            Some(run) => expanded.extend(run),
            None => expanded.push(record.clone()),
        }
    }
    Cow::Owned(expanded)
}

/// The bounds comparison a routine the compiler moved out of the function
/// makes for it (`bl R; b.hi default`, with R `sub w9, w8, #0x58; cmp w9,
/// #3; ret`): `call` is a call [`straight_call`] reads whose routine ends in
/// `cmp Wn|Xn, #imm12`. The `ret` continues after the `bl` with the flags of
/// that comparison.
///
/// Returns what runs before the comparison ([`straight_call`]'s records
/// without the last), and the comparison standing at the address of the
/// `bl`: the range the guard protects then starts after the `bl`, which no
/// other transfer may enter.
fn outlined_compare(
    image: &Image,
    call: &InstructionRecord,
) -> Option<(Vec<InstructionRecord>, InstructionRecord)> {
    let mut run = straight_call(image, call)?;
    if run.len() < 2 {
        return None;
    }
    let last = run.pop()?;
    let compare = word(&last, last.address)?;
    // CMP Wn|Xn, #imm12, as `infer_general` reads it.
    if compare & 0x7fc0_001f != 0x7100_001f {
        return None;
    }
    Some((run, synthetic_record(call.address, compare)))
}

/// The record of one instruction that continues at the next, as
/// [`word`] reads it.
fn synthetic_record(address: u64, word: u32) -> InstructionRecord {
    let bytes = word.to_le_bytes();
    InstructionRecord {
        address,
        size: 4,
        bytes: format!(
            "{:02x}{:02x}{:02x}{:02x}",
            bytes[0], bytes[1], bytes[2], bytes[3]
        ),
        text: String::new(),
        flow: "next".to_owned(),
        successors: vec![address.wrapping_add(4)],
        thumb_it: None,
        jump_table: None,
        go_call: None,
        pe_import: None,
        xbe_kernel_import: None,
    }
}

/// Instructions a compiler may schedule between the bounds comparison and
/// its branch.
const MAX_SEPARATING: usize = 3;

/// The bounds comparison of a block whose branch does not directly follow
/// it (`cmp w9, #0x26; mov w0, #-1; b.hi`), with everything before the
/// branch. Each instruction in between leaves the flags and the compared
/// register as the comparison left them; the comparison itself writes no
/// register, so the caller may treat all of it as code before the guard.
fn separated_compare(
    instructions: &[InstructionRecord],
) -> Option<(&[InstructionRecord], &InstructionRecord)> {
    let (_, before) = instructions.split_last()?;
    let last = before.len().checked_sub(1)?;
    for (distance, record) in before.iter().rev().enumerate().take(MAX_SEPARATING + 1) {
        let instruction = word(record, record.address)?;
        // CMP Wn|Xn, #imm12, as `infer_general` reads it.
        if instruction & 0x7fc0_001f == 0x7100_001f {
            let selector = register(instruction >> 5)?;
            let between = &before[last + 1 - distance..];
            return (distance != 0
                && between.iter().all(|record| {
                    word(record, record.address)
                        .is_some_and(|word| preserves_gpr(record, word, selector))
                }))
            .then_some((before, record));
        }
        if !keeps_flags(record, instruction) {
            return None;
        }
    }
    None
}

/// Whether `word` is of a class that never writes NZCV: a store, a NOP, an
/// address computation, a move-wide, or an arithmetic, logical or load
/// instruction of the forms [`single_destination`] lists without the
/// flag-setting bit; or any other instruction that, lifted exactly,
/// continues at the next one and writes no flags (`lsl x12, x1, #0x38`,
/// `fmov s5, wzr`, `ldr x1, [x28, w2, sxtw #3]`).
fn keeps_flags(record: &InstructionRecord, word: u32) -> bool {
    if record.flow != "next" {
        return false;
    }
    is_plain_store(word)
        || word == NOP
        || word & 0x1f00_0000 == 0x1000_0000 // ADR / ADRP
        || word & 0x1f80_0000 == 0x1280_0000 // move wide
        || (word & 0x1f00_0000 == 0x1100_0000 && word & (1 << 29) == 0) // ADD/SUB immediate
        || (word & 0x1f20_0000 == 0x0b00_0000 && word & (1 << 29) == 0) // ADD/SUB shifted register
        || (word & 0x1f80_0000 == 0x1200_0000 && (word >> 29) & 3 != 3) // AND/ORR/EOR immediate
        || (word & 0x1f00_0000 == 0x0a00_0000 && (word >> 29) & 3 != 3) // logical shifted register
        || matches!(
            word & 0xffc0_0000,
            0x3940_0000 | 0x7940_0000 | 0xb940_0000 | 0xf940_0000 // LDRB, LDRH, LDR
        )
        || written(word, record.address).is_some_and(|written| !written.flags)
}

/// Go's type-switch dispatcher bounds the index with UBFX or a low-bit AND.
/// Every possible index has a table row.
pub(crate) fn infer_bounded_absolute(
    image: &Image,
    graph: &FunctionGraph,
    allow_masked_and: bool,
) -> Vec<Dispatch> {
    if !matches!(image.info.format.as_str(), "elf" | "macho")
        || image.info.architecture != "aarch64"
    {
        return Vec::new();
    }
    let Some(owner) = verified_go_extent(image, graph.entry) else {
        return Vec::new();
    };
    graph
        .blocks
        .iter()
        .filter_map(|block| {
            let proof = bounded_absolute_suffix(&block.instructions, allow_masked_and)?;
            let end = proof.jump_address.checked_add(4)?;
            if proof.bounds_address < owner.start || end > owner.end {
                return None;
            }
            let size = proof.count * ABSOLUTE_ROW_BYTES;
            let (file_offset, bytes) = image
                .read_verified_bounded_dispatch_table(proof.table_address, size)
                .ok()?;
            if bytes.len() != size {
                return None;
            }
            let mut targets = BTreeSet::new();
            let mut entries = Vec::with_capacity(proof.count);
            for (index, row) in bytes.chunks_exact(ABSOLUTE_ROW_BYTES).enumerate() {
                let target = u64::from_le_bytes(row.try_into().ok()?);
                if (proof.bounds_address..end).contains(&target) {
                    return None;
                }
                verify_local_target(image, &owner, &mut targets, target)?;
                let delta = (index * ABSOLUTE_ROW_BYTES) as u64;
                entries.push(JumpTableEntry {
                    index: index as u32,
                    entry_address: proof.table_address.checked_add(delta)?,
                    file_offset: file_offset.checked_add(delta)?,
                    bytes: row.iter().map(|byte| format!("{byte:02x}")).collect(),
                    target_address: target,
                });
            }
            Some(Dispatch {
                jump_address: proof.jump_address,
                protected_start: proof.bounds_address.checked_add(4)?,
                compare_address: proof.bounds_address,
                taken_guard: None,
                evidence: JumpTableEvidence {
                    encoding: "aarch64_absolute_u64".to_owned(),
                    selector: format!("x{}", proof.selector),
                    guard_address: proof.bounds_address,
                    alternate_guard_address: None,
                    index_remap: None,
                    selector_proof: None,
                    reentry_guards: Vec::new(),
                    default_address: None,
                    table_address: proof.table_address,
                    table_file_offset: file_offset,
                    target_base: None,
                    entries,
                    assumptions: Vec::new(),
                },
            })
        })
        .collect()
}

fn verified_go_extent(image: &Image, entry: u64) -> Option<Range<u64>> {
    let functions = &image.go_call_index()?.table.entries;
    let index = functions
        .binary_search_by_key(&entry, |function| function.address)
        .ok()?;
    Some(entry..functions[index].end)
}

fn verify_local_target(
    image: &Image,
    owner: &Range<u64>,
    verified: &mut BTreeSet<u64>,
    target: u64,
) -> Option<()> {
    if !target.is_multiple_of(4)
        || target < owner.start
        || target.checked_add(4)? > owner.end
        || (verified.insert(target) && image.read_code(target, 4).ok()?.len() != 4)
    {
        return None;
    }
    Some(())
}

#[derive(Debug, PartialEq, Eq)]
struct BoundedAbsoluteSuffix {
    bounds_address: u64,
    selector: usize,
    count: usize,
    table_address: u64,
    jump_address: u64,
}

fn bounded_absolute_suffix(
    records: &[InstructionRecord],
    allow_masked_and: bool,
) -> Option<BoundedAbsoluteSuffix> {
    let [.., bound, page, add, load, branch] = records else {
        return None;
    };
    if branch.flow != "indirect_branch" {
        return None;
    }
    let address = bound.address;
    let page_address = address.checked_add(4)?;
    let jump_address = address.checked_add(16)?;
    let bound = word(bound, address)?;
    let immr = (bound >> 16) & 63;
    let imms = (bound >> 10) & 63;
    let bits = match bound & 0xffc0_0000 {
        // Non-wrapping UBFM Xd, Xn, #lsb, #last (UBFX).
        0xd340_0000 => imms.checked_sub(immr)? + 1,
        // AND Xd, Xn, #mask with N = 1 and no rotation: a single
        // 64-bit element with exactly imms + 1 low bits set.
        0x9240_0000 if allow_masked_and && immr == 0 => imms + 1,
        _ => return None,
    };
    let count = 1u32.checked_shl(bits)?;
    if count > MAX_ENTRIES {
        return None;
    }
    let selector = register(bound)?;
    // XZR is a constant source, so this table's full index domain would be spurious.
    register(bound >> 5)?;
    let page = word(page, page_address)?;
    let add = word(add, address.checked_add(8)?)?;
    let load = word(load, address.checked_add(12)?)?;
    let branch = word(branch, jump_address)?;
    let base = register(page)?;
    let target = register(load)?;
    if page & 0x9f00_0000 != 0x9000_0000
        || add & 0xffc0_0000 != 0x9100_0000
        || base == selector
        || register(add)? != base
        || register(add >> 5)? != base
        || load & 0xffe0_fc00 != 0xf860_7800
        || register(load >> 5)? != base
        || register(load >> 16)? != selector
        || branch != 0xd61f_0000 | ((target as u32) << 5)
    {
        return None;
    }
    let table_page = (page_address & !0xfff).checked_add_signed(adr_immediate(page) * 4096)?;
    let table_address = table_page.checked_add(u64::from((add >> 10) & 0xfff))?;
    if !table_address.is_multiple_of(ABSOLUTE_ROW_BYTES as u64) {
        return None;
    }
    Some(BoundedAbsoluteSuffix {
        bounds_address: address,
        selector,
        count: count as usize,
        table_address,
        jump_address,
    })
}

/// Instruction classes whose only register write is Rd (bits 4:0), and
/// whether that write is a 32-bit one, which clears bits 63:32 of the X
/// register: data processing (immediate and register classes) and loads
/// with an unsigned offset. `None` for every other class.
fn single_destination(word: u32) -> Option<bool> {
    let data_processing = word & 0x1f00_0000 == 0x1100_0000 // ADD/SUB immediate
        || word & 0x1f80_0000 == 0x1200_0000 // logical immediate
        || word & 0x1f80_0000 == 0x1280_0000 // move wide
        || word & 0x1f80_0000 == 0x1300_0000 // bitfield
        || word & 0x1f00_0000 == 0x0a00_0000 // logical shifted register
        || word & 0x1f20_0000 == 0x0b00_0000 // ADD/SUB shifted register
        || word & 0x1fe0_0000 == 0x1a80_0000; // conditional select
    if data_processing {
        return Some(word >> 31 == 0);
    }
    // LDRB, LDRH, LDR (32-bit) zero-extend; LDR (64-bit) does not.
    match word & 0xffc0_0000 {
        0x3940_0000 | 0x7940_0000 | 0xb940_0000 => Some(true),
        0xf940_0000 => Some(false),
        _ => None,
    }
}

fn writes_register_32(word: u32, reg: usize) -> Option<bool> {
    if let Some(narrow) = single_destination(word) {
        if (word & 31) as usize == reg {
            return Some(narrow);
        }
    }
    // LDURB / LDURH / LDUR (unscaled offset).
    if word & 0x3fe0_0c00 == 0x3840_0000 && (word & 31) as usize == reg {
        return Some((word >> 30) & 3 != 3);
    }
    // LDRB / LDRH / LDR (register offset).
    if word & 0x3fe0_0c00 == 0x3860_0800 && (word & 31) as usize == reg {
        return Some((word >> 30) & 3 != 3);
    }
    // LDR (literal): 32-bit Wt (`0x18...`) zero-extends, 64-bit Xt (`0x58...`) does not.
    if word & 0xbf00_0000 == 0x1800_0000 && (word & 31) as usize == reg {
        return Some((word >> 30) & 1 == 0);
    }
    // LDP / LDNP (pair load): both targets zero-extend when bit 31 is clear;
    // writeback modifies the 64-bit base register.
    if word & 0x3a40_0000 == 0x2840_0000 {
        let rt = (word & 31) as usize;
        let rt2 = ((word >> 10) & 31) as usize;
        let rn = ((word >> 5) & 31) as usize;
        let writeback = ((word >> 23) & 3) != 2;
        if writeback && rn == reg {
            return Some(false);
        }
        if rt == reg || rt2 == reg {
            return Some(word >> 31 == 0);
        }
    }
    None
}

/// Whether the last write of X`register` reaching the guard in `before`, or along
/// up to four unique predecessor blocks when `before` does not overwrite it, is a
/// 32-bit write that clears bits 63:32.
fn upper_half_is_zero(
    graph: &FunctionGraph,
    guard_block_start: u64,
    before: &[InstructionRecord],
    register: usize,
) -> bool {
    let scan = |insns: &[InstructionRecord]| -> Option<bool> {
        for record in insns.iter().rev() {
            if record.size != 4 || record.bytes.len() != 8 {
                return Some(false);
            }
            let Ok(word) = u32::from_str_radix(&record.bytes, 16).map(u32::swap_bytes) else {
                return Some(false);
            };
            // What the instruction writes, lifted exactly (`ror w9, w8,
            // #0x1`, `and x9, x8, #0x7`, `ldr w3, [x23, #0x48]!`).
            if let Some(written) = written(word, record.address)
                && written.general & (1 << register) != 0
            {
                return Some(written.upper_clear & (1 << register) != 0);
            }
            if let Some(narrow) = writes_register_32(word, register) {
                return Some(narrow);
            }
            if !preserves_gpr(record, word, register) {
                return Some(false);
            }
        }
        None
    };
    if let Some(known) = scan(before) {
        return known;
    }
    let mut cur = guard_block_start;
    let mut seen = Vec::with_capacity(4);
    for _ in 0..4 {
        // The caller enters the entry block too.
        if cur == graph.entry {
            return false;
        }
        seen.push(cur);
        let mut preds = graph
            .blocks
            .iter()
            .filter(|block| block.successors.contains(&cur));
        let Some(pred) = preds.next() else {
            return false;
        };
        if preds.next().is_some() || seen.contains(&pred.start) {
            return false;
        }
        if let Some(known) = scan(&pred.instructions) {
            return known;
        }
        cur = pred.start;
    }
    false
}

/// The registers that hold what X`selector` holds at the guard: the
/// destination of a `MOV Xd, Xselector` in `before`, or along up to four
/// unique predecessor blocks, with neither register written between that
/// instruction and the guard. GCC bounds `w0` and indexes the table with
/// the copy it made of `x0` (`mov x20, x0; ...; cmp w0, #16; b.hi`).
fn selector_copies(
    graph: &FunctionGraph,
    guard_block_start: u64,
    before: &[InstructionRecord],
    selector: usize,
) -> [bool; 31] {
    let mut copies = [false; 31];
    let mut written = [false; 31];
    // Whether the instructions before these may be read too.
    let mut scan = |instructions: &[InstructionRecord]| {
        for record in instructions.iter().rev() {
            let Some(word) = word(record, record.address) else {
                return false;
            };
            // MOV Xd, Xm (ORR Xd, XZR, Xm).
            if word & 0xffe0_ffe0 == 0xaa00_03e0
                && register(word >> 16) == Some(selector)
                && let Some(destination) = register(word)
                && destination != selector
                && !written[destination]
            {
                copies[destination] = true;
            }
            if !preserves_gpr(record, word, selector) {
                return false;
            }
            for (register, written) in written.iter_mut().enumerate() {
                *written |= !preserves_gpr(record, word, register);
            }
        }
        true
    };
    if !scan(before) {
        return copies;
    }
    let mut current = guard_block_start;
    let mut seen = Vec::with_capacity(4);
    for _ in 0..4 {
        // The caller enters the entry block too.
        if current == graph.entry {
            break;
        }
        seen.push(current);
        let mut predecessors = graph
            .blocks
            .iter()
            .filter(|block| block.successors.contains(&current));
        let Some(predecessor) = predecessors.next() else {
            break;
        };
        if predecessors.next().is_some()
            || seen.contains(&predecessor.start)
            || !scan(&predecessor.instructions)
        {
            break;
        }
        current = predecessor.start;
    }
    copies
}

/// STR, STRB, STRH (unsigned offset), STUR forms and STP (signed offset):
/// stores that write no register.
fn is_plain_store(word: u32) -> bool {
    word & 0x3fc0_0000 == 0x3900_0000
        || word & 0x3fe0_0c00 == 0x3800_0000
        || word & 0x7fc0_0000 == 0x2900_0000
}

/// Whether executing `word` (`record`) preserves physical GPR `reg`
/// (`0..31`, not SP/ZR).
pub(crate) fn preserves_gpr(record: &InstructionRecord, word: u32, reg: usize) -> bool {
    if reg >= 31 {
        return false;
    }
    if is_plain_store(word)
        || word == NOP
        || word & 0xfc00_0000 == 0x1400_0000 // B (unconditional direct)
        || word & 0xff00_0010 == 0x5400_0000 // B.cond
        || word & 0x7e00_0000 == 0x3400_0000 // CBZ / CBNZ
        || word & 0x7e00_0000 == 0x3600_0000
    // TBZ / TBNZ
    {
        return true;
    }
    if record.flow == "call" || record.flow == "indirect_call" {
        return (19..=28).contains(&reg);
    }
    if single_destination(word).is_some()
        || word & 0x1f00_0000 == 0x1000_0000 // ADR / ADRP
        || word & 0x3f00_0000 == 0x1800_0000 // LDR literal
        || word & 0xffc0_0000 == 0xb980_0000 // LDRSW (unsigned offset)
        || (word & 0x3fa0_0c00 == 0x3800_0000 && (word >> 22) & 3 != 0)
    // LDUR*
    {
        return (word & 31) as usize != reg;
    }
    if word & 0x3e00_0000 == 0x2800_0000 && (word >> 23) & 3 != 0 {
        let writeback = ((word >> 23) & 3) != 2;
        let load = word & (1 << 22) != 0;
        let base_ok = !writeback || ((word >> 5) & 31) as usize != reg;
        let target_ok =
            !load || (((word & 31) as usize != reg) && (((word >> 10) & 31) as usize != reg));
        return base_ok && target_ok;
    }
    if word & 0x3e00_0000 == 0x2c00_0000
        || word & 0x3f00_0000 == 0x3d00_0000
        || word & 0x3f20_0000 == 0x3c00_0000
    {
        return ((word >> 5) & 31) as usize != reg;
    }
    // BR Xn writes no register.
    if word & 0xffff_fc1f == 0xd61f_0000 {
        return true;
    }
    // Any other instruction (`fadd s0, s8, s10`, `mul w8, w8, w9`, `lsl
    // w10, w24, w8`): the registers it writes lifted exactly.
    general_writes(word, record.address).is_some_and(|written| written & (1 << reg) == 0)
}

/// Words whose writes [`written`] keeps at most.
const MAX_KNOWN_WRITES: usize = 1 << 16;

thread_local! {
    /// What [`crate::decompile::outlined::written`] gave for a word. The
    /// registers an A64 instruction writes, and whether it writes the flags,
    /// are in its encoding, not its address.
    static KNOWN_WRITES: std::cell::RefCell<HashMap<u32, Option<Written>>> =
        std::cell::RefCell::new(HashMap::new());
}

/// What `word` writes, when it lifts exactly and continues at the next
/// instruction.
fn written(word: u32, address: u64) -> Option<Written> {
    let found = KNOWN_WRITES.with(|known| {
        if let Some(&written) = known.borrow().get(&word) {
            return written;
        }
        let written = crate::decompile::outlined::written(word, address);
        let mut known = known.borrow_mut();
        if known.len() >= MAX_KNOWN_WRITES {
            known.clear();
        }
        known.insert(word, written);
        written
    })?;
    // ADR and ADRP write an address that their own address gives: whether
    // its upper half is clear is not in the encoding.
    Some(if word & 0x1f00_0000 == 0x1000_0000 {
        Written {
            upper_clear: 0,
            ..found
        }
    } else {
        found
    })
}

/// The general registers X0 to X30 `word` writes, one bit each, when it
/// lifts exactly and continues at the next instruction.
fn general_writes(word: u32, address: u64) -> Option<u32> {
    written(word, address).map(|written| written.general)
}

/// `AND Wd|Xd, Wn|Xn, #mask` with a mask of low bits (`and x8, x8,
/// #0xffffffff`, `and w8, w22, #0xff`): its destination, its source, the
/// mask, and whether it is the 64-bit form.
fn low_mask_and(word: u32) -> Option<(usize, usize, u64, bool)> {
    // AND (immediate): sf 00 100100 N immr imms Rn Rd.
    if word & 0x7f80_0000 != 0x1200_0000 {
        return None;
    }
    let wide = word >> 31 == 1;
    if !wide && word & (1 << 22) != 0 {
        return None;
    }
    let mask = crate::ir::aarch64_logical_immediate(word, if wide { 64 } else { 32 })?;
    if mask & mask.wrapping_add(1) != 0 {
        return None;
    }
    Some((register(word)?, register(word >> 5)?, mask, wide))
}

/// Seed `Value::Table` (`ADRP + ADD`) and `Value::TargetBase` (`ADR`) from blocks
/// strictly dominating `guard_block_start`, when every path from the setup to the
/// guard preserves the register.
fn seed_dominating_bases(
    graph: &FunctionGraph,
    guard_block_start: u64,
    selector: usize,
    registers: &mut [Value; 31],
) {
    let n = graph.blocks.len();
    if !(2..=2048).contains(&n) {
        return;
    }
    let mut index_by_start = HashMap::with_capacity(n);
    for (idx, block) in graph.blocks.iter().enumerate() {
        index_by_start.entry(block.start).or_insert(idx);
    }
    let Some(&entry_idx) = index_by_start.get(&graph.entry) else {
        return;
    };
    let Some(&guard_idx) = index_by_start.get(&guard_block_start) else {
        return;
    };
    if entry_idx == guard_idx {
        return;
    }

    let mut reachable = vec![false; n];
    let mut order = Vec::with_capacity(n);
    let mut stack = vec![entry_idx];
    reachable[entry_idx] = true;
    while let Some(b) = stack.pop() {
        order.push(b);
        for succ in &graph.blocks[b].successors {
            if let Some(&s) = index_by_start.get(succ)
                && !reachable[s]
            {
                reachable[s] = true;
                stack.push(s);
            }
        }
    }
    if !reachable[guard_idx] {
        return;
    }

    let mut preds = vec![Vec::new(); n];
    for &b in &order {
        for succ in &graph.blocks[b].successors {
            if let Some(&s) = index_by_start.get(succ)
                && reachable[s]
            {
                preds[s].push(b);
            }
        }
    }

    let words = n.div_ceil(64);
    let mut all_mask = vec![0_u64; words];
    for &b in &order {
        all_mask[b / 64] |= 1_u64 << (b % 64);
    }
    let mut dom = vec![all_mask.clone(); n];
    dom[entry_idx] = vec![0_u64; words];
    dom[entry_idx][entry_idx / 64] |= 1_u64 << (entry_idx % 64);

    let mut temp = vec![0_u64; words];
    for _ in 0..=n {
        let mut changed = false;
        for &b in &order {
            if b == entry_idx || preds[b].is_empty() {
                continue;
            }
            temp.copy_from_slice(&dom[preds[b][0]]);
            for &p in &preds[b][1..] {
                for w in 0..words {
                    temp[w] &= dom[p][w];
                }
            }
            temp[b / 64] |= 1_u64 << (b % 64);
            if temp != dom[b] {
                dom[b].copy_from_slice(&temp);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut strict_doms: Vec<(u32, usize)> = order
        .iter()
        .copied()
        .filter(|&d| d != guard_idx && (dom[guard_idx][d / 64] >> (d % 64)) & 1 != 0)
        .map(|d| (dom[d].iter().map(|w| w.count_ones()).sum::<u32>(), d))
        .collect();
    // Outermost (entry) to nearest dominator so inner setups override outer ones.
    strict_doms.sort_unstable();

    for (_, dom_idx) in strict_doms {
        let mut between = vec![false; n];
        let mut work = Vec::new();
        for &p in &preds[guard_idx] {
            if p != dom_idx && p != guard_idx && !between[p] {
                between[p] = true;
                work.push(p);
            }
        }
        while let Some(cur) = work.pop() {
            for &p in &preds[cur] {
                if p != dom_idx && p != guard_idx && !between[p] {
                    between[p] = true;
                    work.push(p);
                }
            }
        }
        // A path from the guard block back to it that avoids the dominating
        // block enters the guard block with what the guard block left: the
        // register must then keep its value through the guard block too
        // (its `add x23, x23, #0x10` would add again).
        let guard_reentered = graph.blocks[guard_idx].successors.iter().any(|successor| {
            index_by_start
                .get(successor)
                .is_some_and(|&s| s == guard_idx || between[s])
        });

        let insns = &graph.blocks[dom_idx].instructions;
        let mut idx = 0;
        while idx < insns.len() {
            let rec = &insns[idx];
            let pc = rec.address;
            let Some(w) = word(rec, pc) else {
                idx += 1;
                continue;
            };
            // The setup, and the index of the first instruction after it
            // that must leave its register alone.
            let candidate = if w & 0x9f00_0000 == 0x9000_0000
                && let Some(reg) = register(w)
            {
                let page = (pc & !0xfff).checked_add_signed(adr_immediate(w) * 4096);
                match page_offset(insns, idx, reg) {
                    Some((add, offset)) => page
                        .and_then(|p| p.checked_add(offset))
                        .map(|addr| (reg, Value::Table(addr), add + 1)),
                    // No ADD of the page in this block: the guard block may
                    // complete the address (`add x23, x23, #0xf5f`), when
                    // nothing on the way writes the register.
                    None => page.map(|p| (reg, Value::Page(p), idx + 1)),
                }
            } else if w & 0x9f00_0000 == 0x1000_0000
                && let Some(reg) = register(w)
                && let Some(addr) = adr(w, pc)
            {
                Some((reg, Value::TargetBase(addr), idx + 1))
            } else {
                None
            };
            if let Some((dst, val, after)) = candidate
                && dst != selector
            {
                let preserved_in_dom = insns[after..].iter().all(|later| {
                    word(later, later.address).is_some_and(|lw| preserves_gpr(later, lw, dst))
                });
                let preserved_between = preserved_in_dom
                    && between.iter().enumerate().all(|(b_idx, &in_set)| {
                        !(in_set || (b_idx == guard_idx && guard_reentered))
                            || graph.blocks[b_idx].instructions.iter().all(|rec_b| {
                                word(rec_b, rec_b.address)
                                    .is_some_and(|bw| preserves_gpr(rec_b, bw, dst))
                            })
                    });
                if preserved_between {
                    registers[dst] = val;
                }
            }
            idx += 1;
        }
    }
}

/// The `add X<reg>, X<reg>, #imm12` that completes the address an `adrp`
/// of X<reg> at `insns[at]` begins: the first later instruction that writes
/// X<reg>, every one before it leaving X<reg> alone (`adrp x22, page; mov
/// w0, w19; ...; add x22, x22, #0xb54`). Its index and `imm12`.
fn page_offset(insns: &[InstructionRecord], at: usize, reg: usize) -> Option<(usize, u64)> {
    for (index, record) in insns.iter().enumerate().skip(at + 1) {
        let w = word(record, record.address)?;
        // ADD Xd, Xn, #imm12 (64-bit, no shift).
        if w & 0xffc0_0000 == 0x9100_0000
            && register(w >> 5) == Some(reg)
            && register(w) == Some(reg)
        {
            return Some((index, u64::from((w >> 10) & 0xfff)));
        }
        if !preserves_gpr(record, w, reg) {
            return None;
        }
    }
    None
}

/// The dispatch forms of Go and of Clang with speculative load hardening,
/// which [`infer_guarded`] does not accept: a 64-bit bounds comparison, a
/// 32-bit comparison whose register the guard block zero-extends, the
/// re-clamp `cmp xN, #max; csel xN, xN, xzr, ls` inside the dispatch,
/// stores to the stack interleaved with the setup, and rows that hold
/// absolute 8-byte addresses (`ldr xT, [xB, xN, lsl #3]; br xT`). The guard
/// is a `b.hi` to the default before the dispatch, or a `b.ls` to the
/// dispatch before the default.
#[allow(clippy::too_many_arguments)]
fn infer_general(
    image: &Image,
    graph: &FunctionGraph,
    blocks: &BlockLookup<'_>,
    guard_block_start: u64,
    before: &[InstructionRecord],
    compare_record: &InstructionRecord,
    branch_record: &InstructionRecord,
    allow_frozen_absolute: bool,
) -> Option<Dispatch> {
    let compare_address = compare_record.address;
    let compare = word(compare_record, compare_address)?;
    // CMP Wn|Xn, #imm12 (SUBS ZR, Rn, #imm12, no shift), then B.HI or B.LS.
    if compare & 0x7fc0_001f != 0x7100_001f {
        return None;
    }
    let wide = compare >> 31 == 1;
    let selector = register(compare >> 5)?;
    let limit = (compare >> 10) & 0xfff;
    let count = limit + 1;
    if count > MAX_GENERAL_ENTRIES {
        return None;
    }
    let guard_address = branch_record.address;
    let branch = word(branch_record, guard_address)?;
    // B.HI branches to the default and falls into the dispatch; B.LS
    // branches to the dispatch and falls to the default. Either way the
    // dispatch runs exactly when the selector is at most the limit.
    let taken = match branch & 0xff00_001f {
        0x5400_0008 => false,
        0x5400_0009 => true,
        _ => return None,
    };
    let branch_target =
        guard_address.checked_add_signed(signed((branch >> 5) & 0x7ffff, 19) * 4)?;
    let fallthrough = guard_address.checked_add(4)?;
    let (dispatch_start, default_address) = if taken {
        (branch_target, fallthrough)
    } else {
        (fallthrough, branch_target)
    };
    // A taken guard's dispatch lies outside the comparison and its guard.
    if taken && (compare_address..fallthrough).contains(&dispatch_start) {
        return None;
    }
    let dispatch = blocks.at(dispatch_start)?;
    if dispatch.instructions.len() > 12 {
        return None;
    }
    let expanded = expand_straight_calls(image, before);
    let before: &[InstructionRecord] = &expanded;
    let mut registers = [Value::Unknown; 31];
    seed_dominating_bases(graph, guard_block_start, selector, &mut registers);
    let mut zero_ext = [false; 31];
    // The register and the mask of low bits whose AND the selector is (`and
    // w8, w22, #0xff; cmp w8, #0x4`), while neither register changes.
    let mut masked: Option<(usize, u64)> = None;
    let mut b_idx = 0;
    while b_idx < before.len() {
        let rec = &before[b_idx];
        let pc = rec.address;
        let Some(w) = word(rec, pc) else {
            registers
                .iter_mut()
                .enumerate()
                .filter(|(r, _)| *r != selector)
                .for_each(|(_, v)| *v = Value::Unknown);
            zero_ext = [false; 31];
            masked = None;
            b_idx += 1;
            continue;
        };
        match low_mask_and(w) {
            Some((destination, source, mask, wide))
                if destination == selector
                    && source != selector
                    && (!wide || mask <= 0xffff_ffff) =>
            {
                masked = Some((source, mask));
            }
            _ => {
                // An ADRP and its ADD, taken together below, write one
                // register.
                if !preserves_gpr(rec, w, selector)
                    || masked.is_some_and(|(source, _)| !preserves_gpr(rec, w, source))
                {
                    masked = None;
                }
            }
        }
        if w & 0x9f00_0000 == 0x9000_0000
            && b_idx + 1 < before.len()
            && let Some(next_w) = word(&before[b_idx + 1], pc.wrapping_add(4))
            && next_w & 0xffc0_0000 == 0x9100_0000
            && let Some(reg) = register(w)
            && register(next_w >> 5) == Some(reg)
            && register(next_w) == Some(reg)
        {
            if let Some(page) = (pc & !0xfff).checked_add_signed(adr_immediate(w) * 4096)
                && let Some(addr) = page.checked_add(u64::from((next_w >> 10) & 0xfff))
                && reg != selector
            {
                registers[reg] = Value::Table(addr);
                zero_ext[reg] = false;
            }
            if reg == selector {
                zero_ext = [false; 31];
            }
            b_idx += 2;
            continue;
        }
        // An ADRP whose ADD comes later (`adrp x23, page; adrp x24, page;
        // mov x22, x1; add x23, x23, #0xf5f`), or in a later block: the
        // register holds the page until an instruction writes it.
        if w & 0x9f00_0000 == 0x9000_0000
            && let Some(reg) = register(w)
        {
            match (pc & !0xfff).checked_add_signed(adr_immediate(w) * 4096) {
                Some(page) if reg != selector => registers[reg] = Value::Page(page),
                _ => registers[reg] = Value::Unknown,
            }
            if reg == selector {
                zero_ext = [false; 31];
            } else {
                zero_ext[reg] = false;
            }
            b_idx += 1;
            continue;
        }
        // ADD Xd, Xn, #imm12 on a page completes an address.
        if w & 0xffc0_0000 == 0x9100_0000
            && let Some(source) = register(w >> 5)
            && let Value::Page(page) = registers[source]
            && let Some(reg) = register(w)
        {
            match page.checked_add(u64::from((w >> 10) & 0xfff)) {
                Some(address) if reg != selector => registers[reg] = Value::Table(address),
                _ => registers[reg] = Value::Unknown,
            }
            if reg == selector {
                zero_ext = [false; 31];
            } else {
                zero_ext[reg] = false;
            }
            b_idx += 1;
            continue;
        }
        if w & 0x9f00_0000 == 0x1000_0000
            && let Some(reg) = register(w)
            && let Some(addr) = adr(w, pc)
        {
            if reg == selector {
                zero_ext = [false; 31];
            } else {
                registers[reg] = Value::TargetBase(addr);
                zero_ext[reg] = false;
            }
            b_idx += 1;
            continue;
        }
        let zext_pair = if w & 0xffe0_ffe0 == 0x2a00_03e0 {
            register(w).zip(register(w >> 16))
        } else if w & 0xffff_fc00 == 0xd340_7c00 || w & 0xffff_fc00 == 0x5300_7c00 {
            register(w).zip(register(w >> 5))
        } else {
            None
        };
        if !preserves_gpr(rec, w, selector) {
            zero_ext = [false; 31];
        }
        for r in 0..31 {
            if r != selector && !preserves_gpr(rec, w, r) {
                registers[r] = Value::Unknown;
                zero_ext[r] = false;
            }
        }
        if let Some((dst, src)) = zext_pair
            && (src == selector || zero_ext[src])
            && dst != selector
        {
            zero_ext[dst] = true;
        }
        b_idx += 1;
    }
    let self_zero_ext = before.iter().any(|rec| {
        word(rec, rec.address).is_some_and(|w| {
            (w & 0xffff_fc00 == 0xd340_7c00 || w & 0xffff_fc00 == 0x5300_7c00)
                && register(w) == Some(selector)
                && register(w >> 5) == Some(selector)
        })
    }) && !before
        .iter()
        .rev()
        .take_while(|rec| {
            word(rec, rec.address).is_none_or(|w| {
                !((w & 0xffff_fc00 == 0xd340_7c00 || w & 0xffff_fc00 == 0x5300_7c00)
                    && register(w) == Some(selector))
            })
        })
        .any(|rec| word(rec, rec.address).is_none_or(|w| !preserves_gpr(rec, w, selector)));
    registers[selector] = if wide
        || upper_half_is_zero(graph, guard_block_start, before, selector)
        || self_zero_ext
    {
        Value::Selector64
    } else {
        Value::Selector
    };
    for (r, &is_zext) in zero_ext.iter().enumerate() {
        if is_zext && r != selector {
            registers[r] = Value::ZeroExtendedSelector;
        }
    }
    let copies = selector_copies(graph, guard_block_start, before, selector);
    for (r, &is_copy) in copies.iter().enumerate() {
        if is_copy && r != selector {
            registers[r] = registers[selector];
        }
    }
    let mut signed_row = false;
    let mut address = dispatch_start;
    let mut table_setup = false;
    let mut target_setup = false;
    let mut loaded: Option<(u64, GeneralRow, usize)> = None;
    let mut computed: Option<(usize, u64)> = None;
    let mut jump = None;
    let mut instructions = dispatch.instructions.iter().peekable();
    while let Some(record) = instructions.next() {
        let instruction = word(record, address)?;
        let pc = address;
        address = address.checked_add(4)?;
        if instructions.peek().is_none() {
            // BR Xn.
            if instruction & 0xffff_fc1f != 0xd61f_0000 {
                return None;
            }
            jump = Some((pc, register(instruction >> 5)?));
            break;
        }
        // AND with a mask of low bits: of the selector, when the mask keeps
        // every value up to the limit (`and x8, x8, #0xffffffff`), or of
        // the register the guard block masked into the selector, with the
        // same mask (`and w8, w22, #0xff; cmp w8, #0x4; b.hi; and x8, x22,
        // #0xff`). Either gives the selector, zero-extended.
        if let Some((destination, source, mask, wide)) = low_mask_and(instruction) {
            let narrow = !wide || mask <= 0xffff_ffff;
            let of_selector = mask >= u64::from(limit)
                && match registers[source] {
                    Value::Selector => narrow,
                    Value::Selector64 | Value::ZeroExtendedSelector => true,
                    _ => false,
                };
            if of_selector || (narrow && masked == Some((source, mask))) {
                if needed(loaded, computed, destination) {
                    return None;
                }
                registers[destination] = if destination == selector {
                    Value::Selector64
                } else {
                    Value::ZeroExtendedSelector
                };
                if masked.is_some_and(|(source, _)| source == destination) {
                    masked = None;
                }
                continue;
            }
        }
        if masked.is_some_and(|(source, _)| !preserves_gpr(record, instruction, source)) {
            masked = None;
        }
        if is_plain_store(instruction) {
            continue;
        }
        // CMP Xs, #limit; CSEL Xs, Xs, XZR, LS clamps the selector.
        if instruction == (0xf100_001f | (limit << 10) | ((selector as u32) << 5)) {
            let next = word(instructions.next()?, address)?;
            address = address.checked_add(4)?;
            let s = selector as u32;
            if next != 0x9a9f_9000 | (s << 5) | s {
                return None;
            }
            registers[selector] = Value::Selector64;
            continue;
        }
        let relaxed_macho = image.info.format == "macho"
            && instruction & 0x9f00_0000 == 0x1000_0000
            && instructions.peek().and_then(|next| word(next, address)) == Some(NOP);
        if instruction == NOP && (table_setup || loaded.is_some()) {
            continue;
        }
        if (instruction & 0x9f00_0000 == 0x9000_0000) && loaded.is_some() {
            let dst = register(instruction)?;
            if dst != selector
                && loaded.is_none_or(|(_, _, row)| computed.is_some() || row != dst)
                && computed.is_none_or(|(target, _)| target != dst)
            {
                registers[dst] = Value::Unknown;
                continue;
            }
            return None;
        }
        // ADRP whose ADD does not directly follow it (`adrp x9, page;
        // mov w8, w1; add x9, x9, #0xa00`), or the address of something
        // else computed after the table's: the register holds the page
        // until an instruction below writes it.
        if instruction & 0x9f00_0000 == 0x9000_0000
            && (table_setup
                || instructions
                    .peek()
                    .and_then(|next| word(next, address))
                    .is_none_or(|second| {
                        second & 0xffc0_0000 != 0x9100_0000
                            || register(second >> 5) != register(instruction)
                            || register(second) != register(instruction)
                    }))
        {
            let destination = register(instruction)?;
            if destination == selector {
                return None;
            }
            let page = (pc & !0xfff).checked_add_signed(adr_immediate(instruction) * 4096)?;
            registers[destination] = Value::Page(page);
            continue;
        }
        // ADD Xd, Xn, #imm12 on a page completes an address.
        if instruction & 0xffc0_0000 == 0x9100_0000
            && let Some(source) = register(instruction >> 5)
            && let Value::Page(page) = registers[source]
        {
            let destination = register(instruction)?;
            if destination == selector || needed(loaded, computed, destination) {
                return None;
            }
            registers[destination] =
                Value::Table(page.checked_add(u64::from((instruction >> 10) & 0xfff))?);
            table_setup = true;
            continue;
        }
        if instruction & 0x9f00_0000 == 0x9000_0000 || instruction == NOP || relaxed_macho {
            if table_setup || loaded.is_some() {
                return None;
            }
            let second = word(instructions.next()?, address)?;
            let (destination, table_address) = if relaxed_macho {
                (register(instruction)?, adr(instruction, pc)?)
            } else if instruction == NOP {
                (register(second)?, adr(second, address)?)
            } else {
                let reg = register(instruction)?;
                if second & 0xffc0_0000 != 0x9100_0000
                    || register(second >> 5)? != reg
                    || register(second)? != reg
                {
                    return None;
                }
                let page = (pc & !0xfff).checked_add_signed(adr_immediate(instruction) * 4096)?;
                (reg, page.checked_add(u64::from((second >> 10) & 0xfff))?)
            };
            // The `adr` of `nop; adr` writes a register the check of the
            // `nop` above did not see.
            if masked.is_some_and(|(source, _)| source == destination) {
                masked = None;
            }
            registers[destination] = Value::Table(table_address);
            table_setup = true;
            address = address.checked_add(4)?;
            continue;
        }
        if instruction & 0x9f00_0000 == 0x1000_0000 {
            let destination = register(instruction)?;
            if target_setup {
                if computed.is_some()
                    && destination != selector
                    && computed.is_none_or(|(target, _)| target != destination)
                {
                    registers[destination] = Value::Unknown;
                    continue;
                }
                return None;
            }
            if needed(loaded, computed, destination) {
                return None;
            }
            registers[destination] = Value::TargetBase(adr(instruction, pc)?);
            target_setup = true;
            continue;
        }
        let zero_ext_src = if instruction & 0xffe0_ffe0 == 0x2a00_03e0 {
            register(instruction >> 16)
        } else if instruction & 0xffff_fc00 == 0xd340_7c00
            || instruction & 0xffff_fc00 == 0x5300_7c00
        {
            register(instruction >> 5)
        } else {
            None
        };
        // A copy of another register (`mov w20, w0`) is an unrelated
        // instruction, below.
        if let Some(src) = zero_ext_src
            && matches!(registers[src], Value::Selector | Value::Selector64)
        {
            let destination = register(instruction)?;
            if needed(loaded, computed, destination) {
                return None;
            }
            registers[destination] = Value::ZeroExtendedSelector;
            continue;
        }
        let row = match instruction & 0xffe0_fc00 {
            0x3860_4800 => Some((GeneralRow::Byte, true)), // LDRB Wt, [Xn, Wm, UXTW]
            0x3860_6800 => Some((GeneralRow::Byte, false)), // LDRB Wt, [Xn, Xm]
            0x7860_5800 => Some((GeneralRow::Half, true)), // LDRH Wt, [Xn, Wm, UXTW #1]
            0x7860_7800 => Some((GeneralRow::Half, false)), // LDRH Wt, [Xn, Xm, LSL #1]
            0xb8a0_7800 => Some((GeneralRow::Word, false)), // LDRSW Xt, [Xn, Xm, LSL #2]
            0xf860_7800 => Some((GeneralRow::Absolute, false)), // LDR Xt, [Xn, Xm, LSL #3]
            _ => None,
        };
        if let Some((row, uses_w)) = row {
            // The linker relaxes `adrp; add` of a near table to `nop; adr`,
            // which an earlier block may have run (`adr x12, table`).
            let (Value::Table(table_address) | Value::TargetBase(table_address)) =
                registers[register(instruction >> 5)?]
            else {
                return None;
            };
            let index = registers[register(instruction >> 16)?];
            let valid_index = if uses_w {
                matches!(index, Value::Selector | Value::Selector64)
            } else {
                matches!(index, Value::Selector64 | Value::ZeroExtendedSelector)
            };
            if loaded.is_some() || !valid_index {
                return None;
            }
            let destination = register(instruction)?;
            loaded = Some((table_address, row, destination));
            registers[destination] = Value::Unknown;
            continue;
        }
        // ADD Xd, Xbase, Xrow with the row encoding's shift.
        let matched_add = if let (Some((_, row, row_register)), true) = (loaded, computed.is_none())
        {
            let shift = match row {
                GeneralRow::Byte | GeneralRow::Half => Some(0x8b00_0800),
                GeneralRow::Word => Some(0x8b00_0000),
                GeneralRow::Absolute => None,
            };
            // GCC: ADD Xd, Xbase, Wrow, UXTB|SXTB|UXTH|SXTH #2, which reads
            // the row at its own width, as an unsigned or a signed count of
            // instructions.
            let extended = match (row, instruction & 0xffe0_fc00) {
                (GeneralRow::Byte, 0x8b20_0800) | (GeneralRow::Half, 0x8b20_2800) => Some(false),
                (GeneralRow::Byte, 0x8b20_8800) | (GeneralRow::Half, 0x8b20_a800) => Some(true),
                _ => None,
            };
            if (shift.is_some_and(|shift| instruction & 0xffe0_fc00 == shift) || extended.is_some())
                && let Some(rn) = register(instruction >> 5)
                && let Some(rm) = register(instruction >> 16)
            {
                let base_reg = if rm == row_register {
                    Some(rn)
                } else if extended.is_none() && row == GeneralRow::Word && rn == row_register {
                    Some(rm)
                } else {
                    None
                };
                if let Some(base_reg) = base_reg
                    && let Value::TargetBase(base) | Value::Table(base) = registers[base_reg]
                    && let Some(target) = register(instruction)
                {
                    registers[target] = Value::Unknown;
                    computed = Some((target, base));
                    signed_row = extended == Some(true);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };
        if matched_add {
            continue;
        }
        // Unrelated scheduled instruction inside the dispatch block (`mov w20,
        // w0`, `madd x0, x12, x9, x11`): it writes no register the dispatch
        // still reads. The selector is read last by the row load.
        let written = if single_destination(instruction).is_some() {
            // Rd 31 is the zero register or the stack pointer.
            Some(register(instruction).map_or(0, |dst| 1_u32 << dst))
        } else {
            general_writes(instruction, pc)
        };
        if let Some(written) = written
            && (0..31)
                .filter(|dst| written & (1 << dst) != 0)
                .all(|dst| (dst != selector || loaded.is_some()) && !needed(loaded, computed, dst))
        {
            for (dst, value) in registers.iter_mut().enumerate() {
                if written & (1 << dst) != 0 {
                    *value = Value::Unknown;
                }
            }
            continue;
        }
        return None;
    }
    let (jump_address, jump_register) = jump?;
    let (table_address, row, row_register) = loaded?;
    let (target_base, width, encoding_name) = match row {
        GeneralRow::Absolute => {
            if computed.is_some() || row_register != jump_register {
                return None;
            }
            (None, 8, "aarch64_absolute_u64")
        }
        _ => {
            let (target, base) = computed?;
            if target != jump_register {
                return None;
            }
            let (width, name) = match (row, signed_row) {
                (GeneralRow::Byte, false) => (1, "aarch64_pc_relative_u8_scaled4"),
                (GeneralRow::Byte, true) => (1, "aarch64_pc_relative_i8_scaled4"),
                (GeneralRow::Half, false) => (2, "aarch64_pc_relative_u16_scaled4"),
                (GeneralRow::Half, true) => (2, "aarch64_pc_relative_i16_scaled4"),
                _ => (4, "aarch64_pc_relative_i32"),
            };
            (Some(base), width, name)
        }
    };
    let dispatch_end = jump_address.checked_add(4)?;
    // The instructions the guard protects: from the comparison through the
    // dispatch, or, for a taken guard, from the comparison through the guard
    // and the dispatch apart from them.
    let protected = |address: u64| {
        if taken {
            (compare_address..fallthrough).contains(&address)
                || (dispatch_start..dispatch_end).contains(&address)
        } else {
            (compare_address..dispatch_end).contains(&address)
        }
    };
    if taken && (dispatch_start..dispatch_end).contains(&compare_address) {
        return None;
    }
    let valid_destination = |address: u64| {
        address.is_multiple_of(4) && !protected(address) && image.is_executable_address(address)
    };
    if !valid_destination(default_address)
        || target_base.is_some_and(|base| base % 4 != 0)
        || table_address % width as u64 != 0
    {
        return None;
    }
    let size = count as usize * width;
    let mut frozen_extent = None;
    let (table_file_offset, bytes) = match image.read_static_dispatch_table(table_address, size) {
        Ok(table) => table,
        Err(_) if allow_frozen_absolute && !taken && matches!(row, GeneralRow::Absolute) => {
            let extent = verified_go_extent(image, graph.entry)?;
            if compare_address < extent.start || dispatch_end > extent.end {
                return None;
            }
            frozen_extent = Some(extent);
            image
                .read_verified_bounded_dispatch_table(table_address, size)
                .ok()?
        }
        Err(_) => return None,
    };
    if bytes.len() != size {
        return None;
    }
    let mut verified = BTreeSet::new();
    if let Some(extent) = &frozen_extent {
        verify_local_target(image, extent, &mut verified, default_address)?;
    }
    let mut entries = Vec::with_capacity(count as usize);
    for (index, row) in bytes.chunks_exact(width).enumerate() {
        let target_address = match (row, target_base) {
            ([low], Some(base)) if signed_row => {
                base.checked_add_signed(i64::from(*low as i8) * 4)?
            }
            ([low, high], Some(base)) if signed_row => {
                base.checked_add_signed(i64::from(i16::from_le_bytes([*low, *high])) * 4)?
            }
            ([low], Some(base)) => base.checked_add(u64::from(*low) * 4)?,
            ([low, high], Some(base)) => {
                base.checked_add(u64::from(u16::from_le_bytes([*low, *high])) * 4)?
            }
            ([a, b, c, d], Some(base)) => {
                base.checked_add_signed(i64::from(i32::from_le_bytes([*a, *b, *c, *d])))?
            }
            (row, None) if row.len() == 8 => u64::from_le_bytes(row.try_into().ok()?),
            _ => return None,
        };
        if !valid_destination(target_address) {
            return None;
        }
        if let Some(extent) = &frozen_extent {
            verify_local_target(image, extent, &mut verified, target_address)?;
        }
        let row_offset = (index * width) as u64;
        entries.push(JumpTableEntry {
            index: index as u32,
            entry_address: table_address.checked_add(row_offset)?,
            file_offset: table_file_offset.checked_add(row_offset)?,
            bytes: row.iter().map(|byte| format!("{byte:02x}")).collect(),
            target_address,
        });
    }
    Some(Dispatch {
        jump_address,
        protected_start: if taken {
            dispatch_start
        } else {
            compare_address.checked_add(4)?
        },
        compare_address,
        taken_guard: taken.then_some(guard_address),
        evidence: JumpTableEvidence {
            encoding: encoding_name.to_owned(),
            selector: format!("{}{selector}", if wide { "x" } else { "w" }),
            guard_address,
            alternate_guard_address: None,
            index_remap: None,
            selector_proof: None,
            reentry_guards: Vec::new(),
            default_address: Some(default_address),
            table_address,
            table_file_offset,
            target_base,
            entries,
            assumptions: Vec::new(),
        },
    })
}

const MAX_GENERAL_ENTRIES: u32 = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum GeneralRow {
    Byte,
    Half,
    Word,
    Absolute,
}

/// Whether a write of X`register` inside a dispatch would change what the
/// dispatch still reads: the row it `loaded` (table, row, register), until
/// the target is `computed` (register, base) from it, or that target.
fn needed(
    loaded: Option<(u64, GeneralRow, usize)>,
    computed: Option<(usize, u64)>,
    register: usize,
) -> bool {
    loaded.is_some_and(|(_, _, row)| computed.is_none() && row == register)
        || computed.is_some_and(|(target, _)| target == register)
}

/// Recover the table behind one guard. Destinations may not lie between
/// `guarded_start` and the end of the dispatch sequence, and the range after
/// the instruction at `guarded_start` is the one no other transfer may enter.
fn infer_guarded(
    image: &Image,
    blocks: &BlockLookup<'_>,
    compare: &InstructionRecord,
    branch: &InstructionRecord,
    compare_address: u64,
    guarded_start: u64,
) -> Option<Dispatch> {
    // CMP Wn, #imm12 (SUBS WZR, Wn, #imm12) and B.HI.
    let compare = word(compare, compare_address)?;
    if compare & 0xffc0_001f != 0x7100_001f {
        return None;
    }
    let selector = register(compare >> 5)?;
    let count = ((compare >> 10) & 0xfff) + 1;
    if count > MAX_ENTRIES {
        return None;
    }
    let guard_address = compare_address.checked_add(4)?;
    let branch = word(branch, guard_address)?;
    if branch & 0xff00_001f != 0x5400_0008 {
        return None;
    }
    let default_address =
        guard_address.checked_add_signed(signed((branch >> 5) & 0x7ffff, 19) * 4)?;
    let fallthrough = guard_address.checked_add(4)?;
    let dispatch = blocks.at(fallthrough)?;
    let [setup @ .., add, jump] = dispatch.instructions.as_slice() else {
        return None;
    };
    if !(3..=5).contains(&setup.len()) {
        return None;
    }
    let mut address = fallthrough;
    let mut registers = [Value::Unknown; 31];
    registers[selector] = Value::Selector;
    let mut table_setup = false;
    let mut target_setup = false;
    let mut copied = false;
    let mut loaded = false;
    let mut instructions = setup.iter().peekable();
    while let Some(record) = instructions.next() {
        let instruction = word(record, address)?;
        let pc = address;
        address = address.checked_add(4)?;
        // Mach-O linker optimization hints can relax ADRP+ADD to ADR+NOP.
        // ELF LLD emits the same address calculation as NOP+ADR.
        let relaxed_macho = image.info.format == "macho"
            && instruction & 0x9f00_0000 == 0x1000_0000
            && instructions.peek().and_then(|next| word(next, address)) == Some(NOP);
        if instruction & 0x9f00_0000 == 0x9000_0000 || instruction == NOP || relaxed_macho {
            if table_setup || loaded {
                return None;
            }
            let second = word(instructions.next()?, address)?;
            let (destination, table_address) = if relaxed_macho {
                (register(instruction)?, adr(instruction, pc)?)
            } else if instruction == NOP {
                (register(second)?, adr(second, address)?)
            } else {
                let reg = register(instruction)?;
                if second & 0xffc0_0000 != 0x9100_0000
                    || register(second >> 5)? != reg
                    || register(second)? != reg
                {
                    return None;
                }
                let page = (pc & !0xfff).checked_add_signed(adr_immediate(instruction) * 4096)?;
                (reg, page.checked_add(u64::from((second >> 10) & 0xfff))?)
            };
            registers[destination] = Value::Table(table_address);
            table_setup = true;
            address = address.checked_add(4)?;
        } else if instruction & 0x9f00_0000 == 0x1000_0000 {
            if target_setup {
                return None;
            }
            registers[register(instruction)?] = Value::TargetBase(adr(instruction, pc)?);
            target_setup = true;
        } else if instruction & 0xffe0_ffe0 == 0x2a00_03e0 {
            // MOV Wd, Wn zeroes the high half of the physical register.
            if loaded || copied || registers[register(instruction >> 16)?] != Value::Selector {
                return None;
            }
            registers[register(instruction)?] = Value::ZeroExtendedSelector;
            copied = true;
        } else {
            let (encoding, uses_w) = match instruction & 0xffe0_fc00 {
                0x3860_4800 => (Encoding::Byte, true), // LDRB Wt, [Xn, Wm, UXTW]
                0x3860_6800 => (Encoding::Byte, false), // LDRB Wt, [Xn, Xm]
                0x7860_5800 => (Encoding::Half, true), // LDRH Wt, [Xn, Wm, UXTW #1]
                0x7860_7800 => (Encoding::Half, false), // LDRH Wt, [Xn, Xm, LSL #1]
                0xb8a0_7800 => (Encoding::Word, false), // LDRSW Xt, [Xn, Xm, LSL #2]
                _ => return None,
            };
            let Value::Table(table_address) = registers[register(instruction >> 5)?] else {
                return None;
            };
            let index = registers[register(instruction >> 16)?];
            let valid_index = matches!(
                (uses_w, index, copied),
                (true, Value::Selector, false) | (false, Value::ZeroExtendedSelector, true)
            );
            if loaded || !valid_index {
                return None;
            }
            registers[register(instruction)?] = Value::Row {
                table_address,
                encoding,
            };
            loaded = true;
        }
    }
    // ADD Xd, Xbase, Xrow with the row encoding's shift, followed by BR Xd.
    let add = word(add, address)?;
    let Value::TargetBase(target_base) = registers[register(add >> 5)?] else {
        return None;
    };
    let Value::Row {
        table_address,
        encoding,
    } = registers[register(add >> 16)?]
    else {
        return None;
    };
    let (width, add_opcode, encoding_name) = match encoding {
        Encoding::Byte => (1, 0x8b00_0800, "aarch64_pc_relative_u8_scaled4"),
        Encoding::Half => (2, 0x8b00_0800, "aarch64_pc_relative_u16_scaled4"),
        Encoding::Word => (4, 0x8b00_0000, "aarch64_pc_relative_i32"),
    };
    if add & 0xffe0_fc00 != add_opcode {
        return None;
    }
    let jump_address = address.checked_add(4)?;
    let jump = word(jump, jump_address)?;
    if jump & 0xffff_fc1f != 0xd61f_0000 || register(jump >> 5)? != register(add)? {
        return None;
    }
    let dispatch_end = jump_address.checked_add(4)?;
    let valid_destination = |address| {
        address % 4 == 0
            && !(guarded_start..dispatch_end).contains(&address)
            && image.is_executable_address(address)
    };
    if !valid_destination(default_address)
        || target_base % 4 != 0
        || table_address % width as u64 != 0
    {
        return None;
    }
    let (table_file_offset, bytes) = image
        .read_static_jump_table(table_address, count as usize * width)
        .ok()?;
    let mut entries = Vec::with_capacity(count as usize);
    for (index, row) in bytes.chunks_exact(width).enumerate() {
        let (offset, bytes) = match row {
            [low] => (i64::from(*low) * 4, format!("{low:02x}")),
            [low, high] => (
                i64::from(u16::from_le_bytes([*low, *high])) * 4,
                format!("{low:02x}{high:02x}"),
            ),
            [a, b, c, d] => (
                i64::from(i32::from_le_bytes([*a, *b, *c, *d])),
                format!("{a:02x}{b:02x}{c:02x}{d:02x}"),
            ),
            _ => return None,
        };
        let target_address = target_base.checked_add_signed(offset)?;
        if !valid_destination(target_address) {
            return None;
        }
        let row_offset = (index * width) as u64;
        entries.push(JumpTableEntry {
            index: index as u32,
            entry_address: table_address.checked_add(row_offset)?,
            file_offset: table_file_offset.checked_add(row_offset)?,
            bytes,
            target_address,
        });
    }

    Some(Dispatch {
        jump_address,
        protected_start: guarded_start.checked_add(4)?,
        compare_address,
        taken_guard: None,
        evidence: JumpTableEvidence {
            encoding: encoding_name.to_owned(),
            selector: format!("w{selector}"),
            guard_address,
            alternate_guard_address: None,
            index_remap: None,
            selector_proof: None,
            reentry_guards: Vec::new(),
            default_address: Some(default_address),
            table_address,
            table_file_offset,
            target_base: Some(target_base),
            entries,
            assumptions: Vec::new(),
        },
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    Unknown,
    /// The W register holds the bounded selector; the X register's upper
    /// half is unknown.
    Selector,
    /// The whole X register holds the bounded selector.
    Selector64,
    ZeroExtendedSelector,
    Table(u64),
    /// The page an ADRP computed, before the ADD of the low bits.
    Page(u64),
    TargetBase(u64),
    Row {
        table_address: u64,
        encoding: Encoding,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Byte,
    Half,
    Word,
}

fn word(record: &InstructionRecord, address: u64) -> Option<u32> {
    if record.address != address || address % 4 != 0 || record.size != 4 || record.bytes.len() != 8
    {
        return None;
    }
    Some(u32::from_str_radix(&record.bytes, 16).ok()?.swap_bytes())
}

fn register(bits: u32) -> Option<usize> {
    let reg = (bits & 31) as usize;
    (reg < 31).then_some(reg)
}

fn signed(bits: u32, width: u32) -> i64 {
    i64::from(((bits << (32 - width)) as i32) >> (32 - width))
}

fn adr_immediate(instruction: u32) -> i64 {
    signed(
        ((instruction >> 3) & 0x1f_fffc) | ((instruction >> 29) & 3),
        21,
    )
}

fn adr(instruction: u32, address: u64) -> Option<u64> {
    if instruction & 0x9f00_0000 != 0x1000_0000 {
        return None;
    }
    address.checked_add_signed(adr_immediate(instruction))
}

#[cfg(test)]
mod bounded_absolute_tests {
    use super::*;

    const ADDRESS: u64 = 0x1000_e0260;
    // Go 1.27.4, go/parser.(*resolver).Visit, arm64 Mach-O.
    const WORDS: [u32; 5] = [
        0xd346_2d4a,
        0xd000_0ae3,
        0x912b_0063,
        0xf86a_787b,
        0xd61f_0360,
    ];

    fn records(words: [u32; 5], address: u64) -> Vec<InstructionRecord> {
        words
            .into_iter()
            .enumerate()
            .map(|(index, word)| InstructionRecord {
                address: address + index as u64 * 4,
                size: 4,
                bytes: format!("{:08x}", word.swap_bytes()),
                text: String::new(),
                flow: if index == 4 {
                    "indirect_branch".to_owned()
                } else {
                    String::new()
                },
                successors: Vec::new(),
                thumb_it: None,
                jump_table: None,
                go_call: None,
                pe_import: None,
                xbe_kernel_import: None,
            })
            .collect()
    }

    #[test]
    fn accepts_observed_six_and_seven_bit_go_dispatches() {
        assert_eq!(
            bounded_absolute_suffix(&records(WORDS, ADDRESS), false),
            Some(BoundedAbsoluteSuffix {
                bounds_address: ADDRESS,
                selector: 10,
                count: 64,
                table_address: 0x1002_3eac0,
                jump_address: ADDRESS + 16,
            })
        );
        // go/printer.(*printer).expr1 uses all seven extracted selector bits.
        let address = 0x1000_f21cc;
        let words = [
            0xd34d_4ca5,
            0xb000_0a62,
            0x910d_8042,
            0xf865_785b,
            0xd61f_0360,
        ];
        assert_eq!(
            bounded_absolute_suffix(&records(words, address), false),
            Some(BoundedAbsoluteSuffix {
                bounds_address: address,
                selector: 5,
                count: 128,
                table_address: 0x1002_3f360,
                jump_address: address + 16,
            })
        );
    }

    #[test]
    fn rejects_unbounded_or_inconsistent_dispatch_inputs() {
        let reject = |index: usize, word: u32| {
            let mut words = WORDS;
            words[index] = word;
            assert_eq!(
                bounded_absolute_suffix(&records(words, ADDRESS), false),
                None
            );
        };
        reject(0, WORDS[0] & !(63 << 10) | (5 << 10)); // Wrapping UBFM.
        reject(0, WORDS[0] & !(63 << 10) | (13 << 10)); // 256 rows.
        reject(0, WORDS[0] | (31 << 5)); // The index is always zero.
        reject(0, WORDS[0] & !31 | 3); // ADRP overwrites the index.
        reject(2, WORDS[2] ^ 1); // ADD writes a different register.
        reject(3, WORDS[3] ^ (1 << 16)); // LDR uses a different index.
        reject(3, WORDS[3] ^ (1 << 12)); // Unscaled register offset.
        reject(4, WORDS[4] ^ (1 << 5)); // BR uses a different pointer.
        let mut gap = records(WORDS, ADDRESS);
        gap[2].address += 4;
        assert_eq!(bounded_absolute_suffix(&gap, false), None);
    }

    #[test]
    fn accepts_observed_low_masked_go_dispatches_under_current_profile() {
        // go/ast.(*Object).Pos and go/printer.getLastComment on arm64 Mach-O.
        let cases = [
            (
                0x1000_c72b0,
                [
                    0x9240_0cc6,
                    0xd000_0ba0,
                    0x9137_8000,
                    0xf866_781b,
                    0xd61f_0360,
                ],
                6,
                16,
                0x1002_3dde0,
            ),
            (
                0x1000_fb378,
                [
                    0x9240_0842,
                    0xd000_0a03,
                    0x9111_0063,
                    0xf862_787b,
                    0xd61f_0360,
                ],
                2,
                8,
                0x1002_3d440,
            ),
        ];
        for (address, words, selector, count, table_address) in cases {
            let records = records(words, address);
            assert_eq!(bounded_absolute_suffix(&records, false), None);
            assert_eq!(
                bounded_absolute_suffix(&records, true),
                Some(BoundedAbsoluteSuffix {
                    bounds_address: address,
                    selector,
                    count,
                    table_address,
                    jump_address: address + 16,
                })
            );
        }
    }

    #[test]
    fn rejects_masks_or_operands_without_a_bounded_low_bit_domain() {
        let address = 0x1000_c72b0;
        let words = [
            0x9240_0cc6,
            0xd000_0ba0,
            0x9137_8000,
            0xf866_781b,
            0xd61f_0360,
        ];
        let bound = words[0];
        for invalid in [
            bound | (1 << 16),               // A rotated mask includes the top bit.
            bound & !(1 << 22),              // A replicated mask sets bits in both halves.
            bound & !(1 << 31 | 1 << 22),    // AND Wd, Wn.
            bound | (1 << 29),               // ORR retains unbounded source bits.
            bound & !(63 << 10) | (7 << 10), // 256 rows.
            bound | (31 << 5),               // XZR admits only one possible index.
            bound | 31,                      // Writes SP rather than the index.
            bound ^ 1,                       // Writes a different register.
        ] {
            let mut candidate = words;
            candidate[0] = invalid;
            assert_eq!(
                bounded_absolute_suffix(&records(candidate, address), true),
                None
            );
        }
    }
}

#[cfg(test)]
mod block_lookup_tests {
    use super::*;

    fn block(start: u64, tag: u64) -> Block {
        Block {
            start,
            instructions: Vec::new(),
            successors: vec![tag],
        }
    }

    /// P2-L2: the indexed lookup returns exactly what the linear find did,
    /// first block for a repeated start included, sorted or not.
    #[test]
    fn block_lookup_matches_linear_find() {
        let sorted = vec![
            block(0x10, 0),
            block(0x20, 1),
            block(0x20, 2),
            block(0x40, 3),
        ];
        let unsorted = vec![
            block(0x40, 0),
            block(0x10, 1),
            block(0x20, 2),
            block(0x10, 3),
        ];
        for blocks in [&sorted, &unsorted] {
            let lookup = BlockLookup::new(blocks);
            for start in [0, 0x10, 0x18, 0x20, 0x40, 0x50] {
                let linear = blocks.iter().find(|block| block.start == start);
                assert_eq!(
                    lookup.at(start).map(|block| block.successors[0]),
                    linear.map(|block| block.successors[0]),
                    "start {start:#x}"
                );
            }
        }
        assert!(matches!(BlockLookup::new(&sorted), BlockLookup::Sorted(_)));
        assert!(matches!(BlockLookup::new(&unsorted), BlockLookup::Map(_)));
    }
}

#[cfg(test)]
mod hoisted_and_scheduled_tests {
    use super::*;
    use crate::analysis::{AnalysisStatus, BoundaryConfidence, Limits};

    fn arm64_elf(words: &[(u64, u32)], rodata: &[(u64, &[u8])], name: &str) -> Image {
        let mut bytes = vec![0_u8; 0x3000];
        let mut put = |at: usize, data: &[u8]| bytes[at..at + data.len()].copy_from_slice(data);
        put(0, b"\x7fELF\x02\x01\x01");
        put(16, &3_u16.to_le_bytes());
        put(18, &183_u16.to_le_bytes());
        put(20, &1_u32.to_le_bytes());
        put(24, &0x1000_u64.to_le_bytes());
        put(32, &64_u64.to_le_bytes());
        put(52, &64_u16.to_le_bytes());
        put(54, &56_u16.to_le_bytes());
        put(56, &2_u16.to_le_bytes());
        // LOAD 0: R+X code at vaddr 0..0x2000; LOAD 1: R rodata at vaddr 0x2000..0x3000.
        for (idx, (flags, vaddr, size)) in [(5_u32, 0_u64, 0x2000_u64), (4, 0x2000, 0x1000)]
            .into_iter()
            .enumerate()
        {
            let at = 64 + idx * 56;
            put(at, &1_u32.to_le_bytes());
            put(at + 4, &flags.to_le_bytes());
            for (field, val) in [vaddr, vaddr, vaddr, size, size, 0x1000]
                .into_iter()
                .enumerate()
            {
                put(at + 8 + field * 8, &val.to_le_bytes());
            }
        }
        for &(addr, word) in words {
            put(addr as usize, &word.to_le_bytes());
        }
        for &(addr, data) in rodata {
            put(addr as usize, data);
        }
        let path =
            std::env::temp_dir().join(format!("cuts-a64-jt-{}-{name}.so", std::process::id()));
        std::fs::write(&path, &bytes).unwrap();
        let image = Image::open(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        image
    }

    fn rec(addr: u64, word: u32, flow: &str, successors: Vec<u64>) -> InstructionRecord {
        InstructionRecord {
            address: addr,
            size: 4,
            bytes: format!("{:08x}", word.swap_bytes()),
            text: String::new(),
            flow: flow.to_owned(),
            successors,
            thumb_it: None,
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
        }
    }

    #[test]
    fn resolves_hoisted_adrp_table_across_dominating_block_and_rejects_clobber() {
        // Table at 0x2000: [-0x1f90, -0x1f8c] -> targets 0x70, 0x74? Relative to table 0x2000:
        // let targets = [0x1100, 0x1120], relative to 0x2000: [-0xf00, -0xee0].
        let mut table = Vec::new();
        table.extend_from_slice(&(-0xf00_i32).to_le_bytes());
        table.extend_from_slice(&(-0xee0_i32).to_le_bytes());
        // Entry at 0x1000: adrp x23, +0x2000 (immhi=1 -> page 0x2000); add x23, x23, #0; b 0x1020
        // Guard at 0x1020: ubfx x9, x8, #0, #32; cmp w8, #1; b.hi 0x1060
        // Dispatch at 0x102c: ldrsw x8, [x23, x9, lsl #2]; add x8, x8, x23; br x8
        let code_words: Vec<(u64, u32)> = vec![
            (0x1000, 0xb000_0017), // adrp x23, +0x1000 (from 0x1000 -> page 0x2000: immlo=1 -> bit 30..29 = 01 -> 0xb000_0017)
            (0x1004, 0x9100_02f7), // add x23, x23, #0
            (0x1008, 0x1400_0006), // b 0x1020
            (0x1020, 0xd340_7d09), // ubfx x9, x8, #0, #32
            (0x1024, 0x7100_051f), // cmp w8, #1
            (0x1028, 0x5400_01c8), // b.hi 0x1060
            (0x102c, 0xb8a9_7ae8), // ldrsw x8, [x23, x9, lsl #2]
            (0x1030, 0x8b17_0108), // add x8, x8, x23
            (0x1034, 0xd61f_0100), // br x8
            (0x1060, 0xd65f_03c0),
            (0x1100, 0xd65f_03c0),
            (0x1120, 0xd65f_03c0),
        ];
        // Verify adrp at 0x1000 computes 0x2000: immlo=1, immhi=0 -> page = 0x1000 + 1*4096 = 0x2000.
        let image = arm64_elf(&code_words, &[(0x2000, &table)], "hoisted");
        let graph = FunctionGraph {
            schema_version: 2,
            stage: String::new(),
            format: "elf".to_owned(),
            architecture: "aarch64".to_owned(),
            arm_mode: None,
            entry: 0x1000,
            limits: Limits {
                max_instructions: 64,
                max_blocks: 16,
            },
            status: AnalysisStatus::Partial,
            boundary_confidence: BoundaryConfidence::Verified,
            instruction_count: 9,
            blocks: vec![
                Block {
                    start: 0x1000,
                    instructions: vec![
                        rec(0x1000, 0xb000_0017, "next", vec![0x1004]),
                        rec(0x1004, 0x9100_02f7, "next", vec![0x1008]),
                        rec(0x1008, 0x1400_0006, "jump", vec![0x1020]),
                    ],
                    successors: vec![0x1020],
                },
                Block {
                    start: 0x1020,
                    instructions: vec![
                        rec(0x1020, 0xd340_7d09, "next", vec![0x1024]),
                        rec(0x1024, 0x7100_051f, "next", vec![0x1028]),
                        rec(0x1028, 0x5400_01c8, "cond_jump", vec![0x102c, 0x1060]),
                    ],
                    successors: vec![0x102c, 0x1060],
                },
                Block {
                    start: 0x102c,
                    instructions: vec![
                        rec(0x102c, 0xb8a9_7ae8, "next", vec![0x1030]),
                        rec(0x1030, 0x8b17_0108, "next", vec![0x1034]),
                        rec(0x1034, 0xd61f_0100, "indirect_branch", Vec::new()),
                    ],
                    successors: Vec::new(),
                },
            ],
            exception_cleanup: None,
            call_targets: Vec::new(),
            warnings: Vec::new(),
        };
        let dispatches = infer_all(&image, &graph, false);
        assert_eq!(dispatches.len(), 1);
        assert_eq!(
            dispatches[0]
                .evidence
                .entries
                .iter()
                .map(|entry| entry.target_address)
                .collect::<Vec<_>>(),
            vec![0x1100, 0x1120]
        );
        assert_eq!(dispatches[0].evidence.encoding, "aarch64_pc_relative_i32");

        // Clobbering x23 in an intermediate block rejects the hoisted base.
        let mut clobbered = graph;
        clobbered.blocks[0].successors = vec![0x1010];
        clobbered.blocks[0].instructions[2] = rec(0x1008, 0x1400_0002, "jump", vec![0x1010]);
        clobbered.blocks.insert(
            1,
            Block {
                start: 0x1010,
                instructions: vec![rec(0x1010, 0xd280_0017, "next", vec![0x1020])], // mov x23, #0
                successors: vec![0x1020],
            },
        );
        assert!(infer_all(&image, &clobbered, false).is_empty());
    }

    #[test]
    fn resolves_a_hoisted_table_whose_page_and_low_bits_are_separated() {
        //   0x1000: adrp x23, +0x1000 ; <between> ; add x23, x23, #0 ; b 0x1020
        //   0x1020: ubfx x9, x8, #0, #32 ; cmp w8, #1 ; b.hi 0x1060
        //   0x102c: ldrsw x8, [x23, x9, lsl #2] ; add x8, x8, x23 ; br x8
        // Rows -0xf00 and -0xee0 from the table at 0x2000: 0x1100 and 0x1120.
        let table = [-0xf00_i32, -0xee0].map(i32::to_le_bytes).concat();
        let inferred = |between: u32| {
            let blocks = vec![
                block_of(
                    0x1000,
                    &[0xb000_0017, between, 0x9100_02f7, 0x1400_0005],
                    "jump",
                    vec![0x1020],
                ),
                block_of(
                    0x1020,
                    &[0xd340_7d09, 0x7100_051f, 0x5400_01c8],
                    "cond_jump",
                    vec![0x102c, 0x1060],
                ),
                block_of(
                    0x102c,
                    &[0xb8a9_7ae8, 0x8b17_0108, 0xd61f_0100],
                    "indirect_branch",
                    Vec::new(),
                ),
            ];
            let image = image_of(&blocks, &table, "split-hoisted");
            infer_all(&image, &graph_of(0x1000, blocks), false)
        };
        // `mov x0, x1` leaves X23 to the `add`.
        let dispatches = inferred(0xaa01_03e0);
        assert_eq!(dispatches.len(), 1);
        assert_eq!(dispatches[0].evidence.table_address, 0x2000);
        assert_eq!(
            dispatches[0]
                .evidence
                .entries
                .iter()
                .map(|entry| entry.target_address)
                .collect::<Vec<_>>(),
            vec![0x1100, 0x1120]
        );
        // `mov x23, x1` gives X23 another value before the `add`.
        assert!(inferred(0xaa01_03f7).is_empty());
        // The decoding here does not know these; lifted, they leave X23
        // alone: `fadd s0, s8, s10`, `mul x0, x1, x2`, `lsl w10, w24, w8`.
        for between in [0x1e2a_2900, 0x9b02_7c20, 0x1ac8_230a] {
            assert_eq!(inferred(between).len(), 1, "{between:#x}");
        }
        // `mul x23, x1, x2` writes it.
        assert!(inferred(0x9b02_7c37).is_empty());
    }

    #[test]
    fn resolves_a_table_an_earlier_block_addresses_past_writes_the_dispatch_does_not_read() {
        //   0x1000: nop ; adr x12, 0x2000 ; b 0x1020
        //   0x1020: sub w8, w9, #1 ; cmp w8, #1 ; b.hi 0x1060
        //   0x102c: adr x10, 0x1040 ; <s0> ; ldrh w11, [x12, x8, lsl #1] ; <s1>
        //   0x103c: add x10, x10, x11, lsl #2 ; <s2> ; br x10
        // Rows 0x30 and 0x38: 0x1100 and 0x1120.
        const MOV_X20_X1: u32 = 0xaa01_03f4;
        const MOV_W8_1: u32 = 0x5280_0028;
        let inferred = |s0: u32, s1: u32, s2: u32| {
            let blocks = vec![
                block_of(
                    0x1000,
                    &[NOP, 0x1000_7fec, 0x1400_0006],
                    "jump",
                    vec![0x1020],
                ),
                block_of(
                    0x1020,
                    &[0x5100_0528, 0x7100_051f, 0x5400_01c8],
                    "cond_jump",
                    vec![0x102c, 0x1060],
                ),
                block_of(
                    0x102c,
                    &[
                        0x1000_00aa,
                        s0,
                        0x7868_798b,
                        s1,
                        0x8b0b_094a,
                        s2,
                        0xd61f_0140,
                    ],
                    "indirect_branch",
                    Vec::new(),
                ),
            ];
            let mut words: Vec<(u64, u32)> = blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .map(|record| {
                    let word = u32::from_str_radix(&record.bytes, 16).unwrap().swap_bytes();
                    (record.address, word)
                })
                .collect();
            words.extend([0x1060, 0x1100, 0x1120].map(|at| (at, RET)));
            let table = [0x30_u16, 0x38].map(u16::to_le_bytes).concat();
            let image = arm64_elf(&words, &[(0x2000, &table)], "adr-table");
            infer_all(&image, &graph_of(0x1000, blocks), false)
        };
        // The address `nop; adr` (an `adrp; add` the linker relaxed) leaves
        // in X12 is the table's.
        let dispatches = inferred(MOV_X20_X1, NOP, NOP);
        assert_eq!(dispatches.len(), 1);
        assert_eq!(dispatches[0].evidence.table_address, 0x2000);
        assert_eq!(
            dispatches[0]
                .evidence
                .entries
                .iter()
                .map(|entry| entry.target_address)
                .collect::<Vec<_>>(),
            vec![0x1100, 0x1120]
        );
        // Writes of registers the dispatch reads no more: the selector after
        // the row load (`mov w8, #1`), and others (`madd x0, x12, x9, x11`,
        // which the decoding here does not know; `mov w20, w0`).
        for slots in [
            (MOV_X20_X1, MOV_W8_1, NOP),
            (MOV_X20_X1, NOP, MOV_W8_1),
            (MOV_X20_X1, 0x9b09_2d80, NOP),
            (0x2a00_03f4, NOP, NOP),
        ] {
            assert_eq!(inferred(slots.0, slots.1, slots.2).len(), 1, "{slots:x?}");
        }
        // Writes of what it still reads: the selector before the load; the
        // row before the `add` (`madd x11, x12, x9, x11`; `mov w11, w8`;
        // `add x11, x9, #0` on the page `adrp x9` left); the target after it
        // (`madd x10, x12, x9, x11`; `mov w10, w8`; `adr x10, 0x1100`).
        for slots in [
            (MOV_W8_1, NOP, NOP),
            (MOV_X20_X1, 0x9b09_2d8b, NOP),
            (MOV_X20_X1, 0x2a08_03eb, NOP),
            (0xb000_0009, 0x9100_012b, NOP),
            (MOV_X20_X1, NOP, 0x9b09_2d8a),
            (MOV_X20_X1, NOP, 0x2a08_03ea),
            (MOV_X20_X1, NOP, 0x1000_060a),
        ] {
            assert!(inferred(slots.0, slots.1, slots.2).is_empty(), "{slots:x?}");
        }
    }

    #[test]
    fn resolves_scheduled_dispatch_block_with_interleaved_gpr_moves() {
        // Table at 0x2000: u16 scaled by 4 from base 0x1040 (addr 0x1028 + 0x18 = 0x1040):
        // entries [0x30 (0x1040 + 0xc0 = 0x1100), 0x38 (0x1040 + 0xe0 = 0x1120)].
        let mut table = Vec::new();
        table.extend_from_slice(&0x30_u16.to_le_bytes());
        table.extend_from_slice(&0x38_u16.to_le_bytes());
        // Guard at 0x1000: sub w8, w9, #1; cmp w8, #1; b.hi 0x1060
        // Dispatch at 0x100c:
        //   0x100c: adrp x9, +0x1000 (0xb000_0009 -> 0x2000)
        //   0x1010: add x9, x9, #0   (0x9100_0129)
        //   0x1014: mov x20, x1      (0xaa01_03f4)
        //   0x1018: adr x10, 0x1040  (+0x28: immhi=5, immlo=0 -> 0x1000_014a)
        //   0x101c: ldrh w11, [x9, x8, lsl #1] (0x7868_792b)
        //   0x1020: add x10, x10, x11, lsl #2  (0x8b0b_094a)
        //   0x1024: mov x19, x0      (0xaa00_03f3)
        //   0x1028: br x10           (0xd61f_0140)
        let code_words: Vec<(u64, u32)> = vec![
            (0x1000, 0x5100_0528),
            (0x1004, 0x7100_051f),
            (0x1008, 0x5400_02c8),
            (0x100c, 0xb000_0009),
            (0x1010, 0x9100_0129),
            (0x1014, 0xaa01_03f4),
            (0x1018, 0x1000_014a),
            (0x101c, 0x7868_792b),
            (0x1020, 0x8b0b_094a),
            (0x1024, 0xaa00_03f3),
            (0x1028, 0xd61f_0140),
            (0x1060, 0xd65f_03c0),
            (0x1100, 0xd65f_03c0),
            (0x1120, 0xd65f_03c0),
        ];
        let image = arm64_elf(&code_words, &[(0x2000, &table)], "scheduled");
        let graph = FunctionGraph {
            schema_version: 2,
            stage: String::new(),
            format: "elf".to_owned(),
            architecture: "aarch64".to_owned(),
            arm_mode: None,
            entry: 0x1000,
            limits: Limits {
                max_instructions: 64,
                max_blocks: 16,
            },
            status: AnalysisStatus::Partial,
            boundary_confidence: BoundaryConfidence::Verified,
            instruction_count: 11,
            blocks: vec![
                Block {
                    start: 0x1000,
                    instructions: vec![
                        rec(0x1000, 0x5100_0528, "next", vec![0x1004]),
                        rec(0x1004, 0x7100_051f, "next", vec![0x1008]),
                        rec(0x1008, 0x5400_02c8, "cond_jump", vec![0x100c, 0x1060]),
                    ],
                    successors: vec![0x100c, 0x1060],
                },
                Block {
                    start: 0x100c,
                    instructions: vec![
                        rec(0x100c, 0xb000_0009, "next", vec![0x1010]),
                        rec(0x1010, 0x9100_0129, "next", vec![0x1014]),
                        rec(0x1014, 0xaa01_03f4, "next", vec![0x1018]),
                        rec(0x1018, 0x1000_014a, "next", vec![0x101c]),
                        rec(0x101c, 0x7868_792b, "next", vec![0x1020]),
                        rec(0x1020, 0x8b0b_094a, "next", vec![0x1024]),
                        rec(0x1024, 0xaa00_03f3, "next", vec![0x1028]),
                        rec(0x1028, 0xd61f_0140, "indirect_branch", Vec::new()),
                    ],
                    successors: Vec::new(),
                },
            ],
            exception_cleanup: None,
            call_targets: Vec::new(),
            warnings: Vec::new(),
        };
        let dispatches = infer_all(&image, &graph, false);
        assert_eq!(dispatches.len(), 1);
        assert_eq!(
            dispatches[0]
                .evidence
                .entries
                .iter()
                .map(|entry| entry.target_address)
                .collect::<Vec<_>>(),
            vec![0x1100, 0x1120]
        );
        assert_eq!(
            dispatches[0].evidence.encoding,
            "aarch64_pc_relative_u16_scaled4"
        );
    }

    #[test]
    fn resolves_a_guard_whose_branch_is_separated_from_its_comparison() {
        // As the scheduled dispatch above, with the guard one word earlier
        // and an instruction between the comparison and its branch:
        //   0x0ffc: sub w8, w9, #1
        //   0x1000: cmp w8, #1
        //   0x1004: mov w0, #-1      (0x1280_0000)
        //   0x1008: b.hi 0x1060
        let mut table = Vec::new();
        table.extend_from_slice(&0x30_u16.to_le_bytes());
        table.extend_from_slice(&0x38_u16.to_le_bytes());
        let graph_with = |between: u32| {
            let code_words: Vec<(u64, u32)> = vec![
                (0x0ffc, 0x5100_0528),
                (0x1000, 0x7100_051f),
                (0x1004, between),
                (0x1008, 0x5400_02c8),
                (0x100c, 0xb000_0009),
                (0x1010, 0x9100_0129),
                (0x1014, 0xaa01_03f4),
                (0x1018, 0x1000_014a),
                (0x101c, 0x7868_792b),
                (0x1020, 0x8b0b_094a),
                (0x1024, 0xaa00_03f3),
                (0x1028, 0xd61f_0140),
                (0x1060, 0xd65f_03c0),
                (0x1100, 0xd65f_03c0),
                (0x1120, 0xd65f_03c0),
            ];
            let image = arm64_elf(&code_words, &[(0x2000, &table)], "separated");
            let graph = FunctionGraph {
                schema_version: 2,
                stage: String::new(),
                format: "elf".to_owned(),
                architecture: "aarch64".to_owned(),
                arm_mode: None,
                entry: 0x0ffc,
                limits: Limits {
                    max_instructions: 64,
                    max_blocks: 16,
                },
                status: AnalysisStatus::Partial,
                boundary_confidence: BoundaryConfidence::Verified,
                instruction_count: 12,
                blocks: vec![
                    Block {
                        start: 0x0ffc,
                        instructions: vec![
                            rec(0x0ffc, 0x5100_0528, "next", vec![0x1000]),
                            rec(0x1000, 0x7100_051f, "next", vec![0x1004]),
                            rec(0x1004, between, "next", vec![0x1008]),
                            rec(0x1008, 0x5400_02c8, "cond_jump", vec![0x100c, 0x1060]),
                        ],
                        successors: vec![0x100c, 0x1060],
                    },
                    Block {
                        start: 0x100c,
                        instructions: vec![
                            rec(0x100c, 0xb000_0009, "next", vec![0x1010]),
                            rec(0x1010, 0x9100_0129, "next", vec![0x1014]),
                            rec(0x1014, 0xaa01_03f4, "next", vec![0x1018]),
                            rec(0x1018, 0x1000_014a, "next", vec![0x101c]),
                            rec(0x101c, 0x7868_792b, "next", vec![0x1020]),
                            rec(0x1020, 0x8b0b_094a, "next", vec![0x1024]),
                            rec(0x1024, 0xaa00_03f3, "next", vec![0x1028]),
                            rec(0x1028, 0xd61f_0140, "indirect_branch", Vec::new()),
                        ],
                        successors: Vec::new(),
                    },
                ],
                exception_cleanup: None,
                call_targets: Vec::new(),
                warnings: Vec::new(),
            };
            (image, graph)
        };
        let (image, graph) = graph_with(0x1280_0000);
        let dispatches = infer_all(&image, &graph, false);
        assert_eq!(dispatches.len(), 1);
        assert_eq!(dispatches[0].compare_address, 0x1000);
        assert_eq!(dispatches[0].evidence.guard_address, 0x1008);
        assert_eq!(dispatches[0].evidence.default_address, Some(0x1060));
        assert_eq!(
            dispatches[0]
                .evidence
                .entries
                .iter()
                .map(|entry| entry.target_address)
                .collect::<Vec<_>>(),
            vec![0x1100, 0x1120]
        );
        // Instructions that the lifter shows write no flags: `lsl x12, x1,
        // #0x38`, `fmov s5, wzr`, `ldr x1, [x28, w2, sxtw #3]`, `mul w9,
        // w10, w4`.
        for between in [0xd348_1c2c, 0x1e27_03e5, 0xf862_db81, 0x1b04_7d49] {
            let (image, graph) = graph_with(between);
            let dispatches = infer_all(&image, &graph, false);
            assert_eq!(dispatches.len(), 1, "{between:#x}");
            assert_eq!(dispatches[0].compare_address, 0x1000);
        }
        // `adds w0, w0, #1` and `fcmp s0, s1` replace the flags the branch
        // reads, and `mov w8, #0` the register the comparison bounded.
        for between in [0x3100_0400, 0x1e21_2000, 0x5280_0008] {
            let (image, graph) = graph_with(between);
            assert!(infer_all(&image, &graph, false).is_empty(), "{between:#x}");
        }
    }

    #[test]
    fn resolves_an_index_that_a_lifted_write_or_a_mask_of_low_bits_zero_extends() {
        // The scheduled dispatch with the guard's first word and the
        // dispatch's third chosen per case; the row load indexes with X8:
        //   0x1000: <first>
        //   0x1004: cmp w8, #1
        //   0x1008: b.hi 0x1060
        //   0x100c: adrp x9, +0x1000; add x9, x9, #0
        //   0x1014: <third>
        //   0x1018: adr x10, 0x1040; ldrh w11, [x9, x8, lsl #1]
        //   0x1020: add x10, x10, x11, lsl #2; mov x19, x0; br x10
        let mut table = Vec::new();
        table.extend_from_slice(&0x30_u16.to_le_bytes());
        table.extend_from_slice(&0x38_u16.to_le_bytes());
        let inferred = |first: u32, third: u32| {
            let guard = [first, 0x7100_051f, 0x5400_02c8];
            let dispatch = [
                0xb000_0009,
                0x9100_0129,
                third,
                0x1000_014a,
                0x7868_792b,
                0x8b0b_094a,
                0xaa00_03f3,
                0xd61f_0140,
            ];
            let mut code_words: Vec<(u64, u32)> = guard
                .iter()
                .chain(&dispatch)
                .enumerate()
                .map(|(index, word)| (0x1000 + 4 * index as u64, *word))
                .collect();
            code_words.extend([
                (0x1060, 0xd65f_03c0),
                (0x1100, 0xd65f_03c0),
                (0x1120, 0xd65f_03c0),
            ]);
            let image = arm64_elf(
                &code_words,
                &[(0x2000, &table)],
                &format!("extended-{first:08x}-{third:08x}"),
            );
            let records = |start: u64, words: &[u32]| -> Vec<InstructionRecord> {
                words
                    .iter()
                    .enumerate()
                    .map(|(index, &word)| {
                        let address = start + 4 * index as u64;
                        let (flow, successors) = match word {
                            0x5400_02c8 => ("cond_jump", vec![0x100c, 0x1060]),
                            0xd61f_0140 => ("indirect_branch", Vec::new()),
                            _ => ("next", vec![address + 4]),
                        };
                        rec(address, word, flow, successors)
                    })
                    .collect()
            };
            let graph = FunctionGraph {
                schema_version: 2,
                stage: String::new(),
                format: "elf".to_owned(),
                architecture: "aarch64".to_owned(),
                arm_mode: None,
                entry: 0x1000,
                limits: Limits {
                    max_instructions: 64,
                    max_blocks: 16,
                },
                status: AnalysisStatus::Partial,
                boundary_confidence: BoundaryConfidence::Verified,
                instruction_count: 11,
                blocks: vec![
                    Block {
                        start: 0x1000,
                        instructions: records(0x1000, &guard),
                        successors: vec![0x100c, 0x1060],
                    },
                    Block {
                        start: 0x100c,
                        instructions: records(0x100c, &dispatch),
                        successors: Vec::new(),
                    },
                ],
                exception_cleanup: None,
                call_targets: Vec::new(),
                warnings: Vec::new(),
            };
            infer_all(&image, &graph, false)
                .iter()
                .map(|dispatch| {
                    dispatch
                        .evidence
                        .entries
                        .iter()
                        .map(|entry| entry.target_address)
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        const MOV_X20_X1: u32 = 0xaa01_03f4;
        const MOV_X8_X2: u32 = 0xaa02_03e8;
        let resolved = vec![vec![0x1100, 0x1120]];
        // `ror w8, w9, #1` writes W8, which clears the upper half of X8.
        assert_eq!(inferred(0x1389_0528, MOV_X20_X1), resolved);
        // `and x8, x8, #0xffffffff` and `and x8, x8, #0xffff` keep every
        // value up to the limit of a selector whose upper half is unknown.
        for third in [0x9240_7d08, 0x9240_3d08] {
            assert_eq!(inferred(MOV_X8_X2, third), resolved, "{third:#x}");
        }
        // `and w8, w2, #0xff` makes the selector, and `and x8, x2, #0xff`
        // makes it again.
        assert_eq!(inferred(0x1200_1c48, 0x9240_1c48), resolved);
        // Not shown: `ror x8, x9, #1` leaves the upper half; the selector's
        // upper half unknown, as is the result of `and x8, x8,
        // #0x1fffffffff`; `and x8, x2, #0xff` after `and w8, w2, #0x7f`;
        // `mov x8, x2` and no mask at all.
        for (first, third) in [
            (0x93c9_0528, MOV_X20_X1),
            (MOV_X8_X2, MOV_X20_X1),
            (MOV_X8_X2, 0x9240_9108),
            (0x1200_1848, 0x9240_1c48),
        ] {
            assert!(inferred(first, third).is_empty(), "{first:#x} {third:#x}");
        }
    }

    #[test]
    fn resolves_a_table_whose_page_an_earlier_instruction_or_block_sets() {
        // The page of the table in X23 before the guard's ADD completes it:
        //   0x1000: adrp x23, +0x1000; <second>      (one block), or
        //   0x1000: adrp x23, +0x1000; b 0x1008      (a block of its own)
        //   0x1008: add x23, x23, #0x10; sub w8, w8, #0x21
        //   0x1010: cmp w8, #1; b.hi 0x1060
        //   0x1018: adr x9, 0x1028; ldrb w10, [x23, x8]
        //   0x1020: add x9, x9, x10, lsl #2; br x9
        //   0x1060: ret, or a `b` back
        let inferred = |second: u32, back: Option<(u32, u64)>| {
            let words = [
                0xb000_0017_u32,
                second,
                0x9100_42f7,
                0x5100_8508,
                0x7100_051f,
                0x5400_0268,
                0x1000_0089,
                0x3868_6aea,
                0x8b0a_0929,
                0xd61f_0120,
            ];
            let mut code_words: Vec<(u64, u32)> = words
                .iter()
                .enumerate()
                .map(|(index, word)| (0x1000 + 4 * index as u64, *word))
                .collect();
            let back_word = back.map_or(0xd65f_03c0, |(word, _)| word);
            code_words.extend([
                (0x1060, back_word),
                (0x1100, 0xd65f_03c0),
                (0x1120, 0xd65f_03c0),
            ]);
            let image = arm64_elf(
                &code_words,
                &[(0x2010, &[0x36, 0x3e])],
                &format!("page-{second:08x}-{back_word:08x}"),
            );
            let record = |index: usize| {
                let address = 0x1000 + 4 * index as u64;
                let (flow, successors) = match words[index] {
                    0x1400_0001 => ("jump", vec![0x1008]),
                    0x5400_0268 => ("cond_jump", vec![0x1018, 0x1060]),
                    0xd61f_0120 => ("indirect_branch", Vec::new()),
                    _ => ("next", vec![address + 4]),
                };
                rec(address, words[index], flow, successors)
            };
            let guard_and_dispatch = |guard_start: usize| {
                vec![
                    Block {
                        start: 0x1000 + 4 * guard_start as u64,
                        instructions: (guard_start..6).map(record).collect(),
                        successors: vec![0x1018, 0x1060],
                    },
                    Block {
                        start: 0x1018,
                        instructions: (6..10).map(record).collect(),
                        successors: Vec::new(),
                    },
                ]
            };
            let mut blocks = if second == 0x1400_0001 {
                let mut blocks = vec![Block {
                    start: 0x1000,
                    instructions: (0..2).map(record).collect(),
                    successors: vec![0x1008],
                }];
                blocks.extend(guard_and_dispatch(2));
                blocks
            } else {
                guard_and_dispatch(0)
            };
            if let Some((word, target)) = back {
                blocks.push(Block {
                    start: 0x1060,
                    instructions: vec![rec(0x1060, word, "jump", vec![target])],
                    successors: vec![target],
                });
            }
            let graph = FunctionGraph {
                schema_version: 2,
                stage: String::new(),
                format: "elf".to_owned(),
                architecture: "aarch64".to_owned(),
                arm_mode: None,
                entry: 0x1000,
                limits: Limits {
                    max_instructions: 64,
                    max_blocks: 16,
                },
                status: AnalysisStatus::Partial,
                boundary_confidence: BoundaryConfidence::Verified,
                instruction_count: 10,
                blocks,
                exception_cleanup: None,
                call_targets: Vec::new(),
                warnings: Vec::new(),
            };
            infer_all(&image, &graph, false)
                .iter()
                .map(|dispatch| {
                    (
                        dispatch.evidence.table_address,
                        dispatch
                            .evidence
                            .entries
                            .iter()
                            .map(|entry| entry.target_address)
                            .collect::<Vec<_>>(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let resolved = vec![(0x2010, vec![0x1100, 0x1120])];
        // `mov x22, x1` in the same block, or `b 0x1008` ending the block.
        for second in [0xaa01_03f6, 0x1400_0001] {
            assert_eq!(inferred(second, None), resolved, "{second:#x}");
        }
        // `mov x23, x1` replaces the page.
        assert!(inferred(0xaa01_03f7, None).is_empty());
        // A path back to the guard block through the block of the ADRP (`b
        // 0x1000`) sets the page again; one around it (`b 0x1008`) enters
        // the guard block with the address its ADD completed, and the ADD
        // would add again.
        const B_0X1000: (u32, u64) = (0x17ff_ffe8, 0x1000);
        const B_0X1008: (u32, u64) = (0x17ff_ffea, 0x1008);
        assert_eq!(inferred(0x1400_0001, Some(B_0X1000)), resolved);
        assert!(inferred(0x1400_0001, Some(B_0X1008)).is_empty());
    }

    #[test]
    fn resolves_a_table_whose_page_and_low_bits_are_separated() {
        // The scheduled dispatch above with an instruction between the ADRP
        // and its ADD:
        //   0x100c: adrp x9, +0x1000
        //   0x1010: mov x20, x1      (or `mov x9, x1`, which loses the page)
        //   0x1014: add x9, x9, #0
        let mut table = Vec::new();
        table.extend_from_slice(&0x30_u16.to_le_bytes());
        table.extend_from_slice(&0x38_u16.to_le_bytes());
        let inferred = |between: u32| {
            let words = [
                0x5100_0528_u32,
                0x7100_051f,
                0x5400_02c8,
                0xb000_0009,
                between,
                0x9100_0129,
                0x1000_014a,
                0x7868_792b,
                0x8b0b_094a,
                0xaa00_03f3,
                0xd61f_0140,
            ];
            let mut code_words: Vec<(u64, u32)> = words
                .iter()
                .enumerate()
                .map(|(index, word)| (0x1000 + 4 * index as u64, *word))
                .collect();
            code_words.extend([
                (0x1060, 0xd65f_03c0),
                (0x1100, 0xd65f_03c0),
                (0x1120, 0xd65f_03c0),
            ]);
            let image = arm64_elf(&code_words, &[(0x2000, &table)], "separated-page");
            let record = |index: usize| {
                let address = 0x1000 + 4 * index as u64;
                match index {
                    2 => rec(address, words[index], "cond_jump", vec![0x100c, 0x1060]),
                    10 => rec(address, words[index], "indirect_branch", Vec::new()),
                    _ => rec(address, words[index], "next", vec![address + 4]),
                }
            };
            let graph = FunctionGraph {
                schema_version: 2,
                stage: String::new(),
                format: "elf".to_owned(),
                architecture: "aarch64".to_owned(),
                arm_mode: None,
                entry: 0x1000,
                limits: Limits {
                    max_instructions: 64,
                    max_blocks: 16,
                },
                status: AnalysisStatus::Partial,
                boundary_confidence: BoundaryConfidence::Verified,
                instruction_count: 11,
                blocks: vec![
                    Block {
                        start: 0x1000,
                        instructions: (0..3).map(record).collect(),
                        successors: vec![0x100c, 0x1060],
                    },
                    Block {
                        start: 0x100c,
                        instructions: (3..11).map(record).collect(),
                        successors: Vec::new(),
                    },
                ],
                exception_cleanup: None,
                call_targets: Vec::new(),
                warnings: Vec::new(),
            };
            infer_all(&image, &graph, false)
        };
        let dispatches = inferred(0xaa01_03f4);
        assert_eq!(dispatches.len(), 1);
        assert_eq!(dispatches[0].evidence.table_address, 0x2000);
        assert_eq!(
            dispatches[0]
                .evidence
                .entries
                .iter()
                .map(|entry| entry.target_address)
                .collect::<Vec<_>>(),
            vec![0x1100, 0x1120]
        );
        assert!(inferred(0xaa01_03e9).is_empty());
    }

    /// A block of consecutive words; the last one has `flow` and
    /// `successors`, which are the block's too.
    fn block_of(start: u64, words: &[u32], flow: &str, successors: Vec<u64>) -> Block {
        let last = words.len() - 1;
        Block {
            start,
            instructions: words
                .iter()
                .enumerate()
                .map(|(index, word)| {
                    let address = start + 4 * index as u64;
                    if index == last {
                        rec(address, *word, flow, successors.clone())
                    } else {
                        rec(address, *word, "next", vec![address + 4])
                    }
                })
                .collect(),
            successors,
        }
    }

    fn graph_of(entry: u64, blocks: Vec<Block>) -> FunctionGraph {
        FunctionGraph {
            schema_version: 2,
            stage: String::new(),
            format: "elf".to_owned(),
            architecture: "aarch64".to_owned(),
            arm_mode: None,
            entry,
            limits: Limits {
                max_instructions: 64,
                max_blocks: 16,
            },
            status: AnalysisStatus::Partial,
            boundary_confidence: BoundaryConfidence::Verified,
            instruction_count: blocks.iter().map(|block| block.instructions.len()).sum(),
            blocks,
            exception_cleanup: None,
            call_targets: Vec::new(),
            warnings: Vec::new(),
        }
    }

    fn image_of(blocks: &[Block], table: &[u8], name: &str) -> Image {
        let mut code_words: Vec<(u64, u32)> = blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .map(|record| {
                let word = u32::from_str_radix(&record.bytes, 16).unwrap().swap_bytes();
                (record.address, word)
            })
            .collect();
        code_words.extend([0x0fdc, 0x0fe4, 0x1060, 0x1100, 0x13e4].map(|at| (at, 0xd65f_03c0)));
        arm64_elf(&code_words, &[(0x2000, table)], name)
    }

    #[test]
    fn resolves_rows_a_gcc_dispatch_extends_in_its_add() {
        //   0x1000: add w1, w1, #0x15
        //   0x1004: cmp w1, #1
        //   0x1008: b.hi 0x1060
        //   0x100c: adrp x4, +0x1000 ; add x4, x4, #0
        //   0x1014: ldrb w1, [x4, w1, uxtw]
        //   0x1018: adr x3, 0x1024
        //   0x101c: add x1, x3, w1, sxtb #2   (or uxtb #2)
        //   0x1020: br x1
        // Rows 0x37 and 0xf0: 55 and -16 instructions from 0x1024 when
        // signed, 55 and 240 when not.
        let inferred = |add: u32| {
            let blocks = vec![
                block_of(
                    0x1000,
                    &[0x1100_5421, 0x7100_043f, 0x5400_02c8],
                    "cond_jump",
                    vec![0x100c, 0x1060],
                ),
                block_of(
                    0x100c,
                    &[
                        0xb000_0004,
                        0x9100_0084,
                        0x3861_4881,
                        0x1000_0063,
                        add,
                        0xd61f_0020,
                    ],
                    "indirect_branch",
                    Vec::new(),
                ),
            ];
            let image = image_of(&blocks, &[0x37, 0xf0], "gcc-rows");
            infer_all(&image, &graph_of(0x1000, blocks), false)
        };
        let targets = |dispatch: &Dispatch| -> Vec<u64> {
            dispatch
                .evidence
                .entries
                .iter()
                .map(|entry| entry.target_address)
                .collect()
        };
        let signed = inferred(0x8b21_8861);
        assert_eq!(signed.len(), 1);
        assert_eq!(
            signed[0].evidence.encoding,
            "aarch64_pc_relative_i8_scaled4"
        );
        assert_eq!(signed[0].evidence.target_base, Some(0x1024));
        assert_eq!(targets(&signed[0]), vec![0x1100, 0x0fe4]);
        let unsigned = inferred(0x8b21_0861);
        assert_eq!(unsigned.len(), 1);
        assert_eq!(
            unsigned[0].evidence.encoding,
            "aarch64_pc_relative_u8_scaled4"
        );
        assert_eq!(targets(&unsigned[0]), vec![0x1100, 0x13e4]);
        // SXTH reads sixteen bits of a row that has eight.
        assert!(inferred(0x8b21_a861).is_empty());
    }

    #[test]
    fn resolves_an_index_that_is_a_copy_of_the_bounded_register() {
        //   0x0ff0: mov x20, x0 ; cmp w3, #5 ; b.hi 0x1060
        //   0x0ffc: cmp w0, #1 ; b.hi 0x1060
        //   0x1004: adrp x0, +0x1000 ; add x0, x0, #0
        //   0x100c: ldrb w0, [x0, w20, uxtw]
        //   0x1010: adr x2, 0x101c
        //   0x1014: add x0, x2, w0, sxtb #2
        //   0x1018: br x0
        let inferred = |first: u32, second: u32, entry: u64| {
            let blocks = vec![
                block_of(
                    0x0ff0,
                    &[first, second, 0x5400_0348],
                    "cond_jump",
                    vec![0x0ffc, 0x1060],
                ),
                block_of(
                    0x0ffc,
                    &[0x7100_041f, 0x5400_0308],
                    "cond_jump",
                    vec![0x1004, 0x1060],
                ),
                block_of(
                    0x1004,
                    &[
                        0xb000_0000,
                        0x9100_0000,
                        0x3874_4800,
                        0x1000_0062,
                        0x8b20_8840,
                        0xd61f_0000,
                    ],
                    "indirect_branch",
                    Vec::new(),
                ),
            ];
            let image = image_of(&blocks, &[0x39, 0xf0], &format!("gcc-copy-{entry:x}"));
            infer_all(&image, &graph_of(entry, blocks), false)
        };
        let dispatches = inferred(0xaa00_03f4, 0x7100_147f, 0x0ff0);
        assert_eq!(dispatches.len(), 1);
        assert_eq!(dispatches[0].evidence.table_address, 0x2000);
        assert_eq!(
            dispatches[0]
                .evidence
                .entries
                .iter()
                .map(|entry| entry.target_address)
                .collect::<Vec<_>>(),
            vec![0x1100, 0x0fdc]
        );
        // `mov x20, x1` copies another register, and `mov w0, w3` after the
        // copy gives the bounded register another value.
        assert!(inferred(0xaa01_03f4, 0x7100_147f, 0x0ff0).is_empty());
        assert!(inferred(0xaa00_03f4, 0x2a03_03e0, 0x0ff0).is_empty());
        // When the function starts at the guard block, its caller enters it
        // too, with any X20.
        assert!(inferred(0xaa00_03f4, 0x7100_147f, 0x0ffc).is_empty());
    }

    #[test]
    fn a_selector_the_entry_block_receives_is_not_what_a_predecessor_wrote() {
        //   0x0ff8: mov w8, w1 ; b 0x1000
        //   0x1000: cmp w8, #1 ; b.hi 0x1060
        //   0x1008: adrp x9, +0x1000 ; add x9, x9, #0
        //   0x1010: adr x10, 0x1040
        //   0x1014: ldrh w11, [x9, x8, lsl #1]
        //   0x1018: add x10, x10, x11, lsl #2
        //   0x101c: br x10
        // The row is read with all of X8, whose upper half `mov w8, w1`
        // clears. When the function starts at 0x1000, its caller enters
        // there too, with any X8.
        let inferred = |entry: u64| {
            let blocks = vec![
                block_of(0x0ff8, &[0x2a01_03e8, 0x1400_0001], "jump", vec![0x1000]),
                block_of(
                    0x1000,
                    &[0x7100_051f, 0x5400_02e8],
                    "cond_jump",
                    vec![0x1008, 0x1060],
                ),
                block_of(
                    0x1008,
                    &[
                        0xb000_0009,
                        0x9100_0129,
                        0x1000_018a,
                        0x7868_792b,
                        0x8b0b_094a,
                        0xd61f_0140,
                    ],
                    "indirect_branch",
                    Vec::new(),
                ),
            ];
            let mut words: Vec<(u64, u32)> = blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .map(|record| {
                    let word = u32::from_str_radix(&record.bytes, 16).unwrap().swap_bytes();
                    (record.address, word)
                })
                .collect();
            words.extend([0x1060, 0x1100, 0x1120].map(|at| (at, RET)));
            let table = [0x30_u16, 0x38].map(u16::to_le_bytes).concat();
            let image = arm64_elf(&words, &[(0x2000, &table)], &format!("entry-{entry:x}"));
            infer_all(&image, &graph_of(entry, blocks), false)
                .iter()
                .map(|dispatch| {
                    dispatch
                        .evidence
                        .entries
                        .iter()
                        .map(|row| row.target_address)
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(inferred(0x0ff8), vec![vec![0x1100, 0x1120]]);
        assert!(inferred(0x1000).is_empty());
    }

    #[test]
    fn resolves_a_dispatch_whose_bounds_comparison_is_in_an_outlined_routine() {
        //   0x1000: bl 0x1800
        //   0x1004: b.hi 0x1060
        //   0x1008: adrp x9, +0x1000 ; add x9, x9, #0
        //   0x1010: adr x10, 0x1040
        //   0x1014: ldrh w11, [x9, x8, lsl #1]
        //   0x1018: add x10, x10, x11, lsl #2
        //   0x101c: br x10
        //   0x1800: sub w8, w9, #1 ; cmp w8, #1 ; ret
        // Rows 0x30 and 0x38: 0x1100 and 0x1120.
        const SUB_W8: u32 = 0x5100_0528;
        const CMP_W8: u32 = 0x7100_051f;
        let inferred = |routine: &[u32], call_successors: Vec<u64>| {
            let blocks = vec![
                Block {
                    start: 0x1000,
                    instructions: vec![
                        rec(0x1000, 0x9400_0200, "call", call_successors),
                        rec(0x1004, 0x5400_02e8, "cond_jump", vec![0x1008, 0x1060]),
                    ],
                    successors: vec![0x1008, 0x1060],
                },
                block_of(
                    0x1008,
                    &[
                        0xb000_0009,
                        0x9100_0129,
                        0x1000_018a,
                        0x7868_792b,
                        0x8b0b_094a,
                        0xd61f_0140,
                    ],
                    "indirect_branch",
                    Vec::new(),
                ),
            ];
            let mut words: Vec<(u64, u32)> = blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .map(|record| {
                    let word = u32::from_str_radix(&record.bytes, 16).unwrap().swap_bytes();
                    (record.address, word)
                })
                .collect();
            words.extend(
                routine
                    .iter()
                    .enumerate()
                    .map(|(index, &word)| (0x1800 + 4 * index as u64, word)),
            );
            words.extend([0x1060, 0x1100, 0x1120].map(|at| (at, RET)));
            let table = [0x30_u16, 0x38].map(u16::to_le_bytes).concat();
            let image = arm64_elf(&words, &[(0x2000, &table)], "outlined-compare");
            infer_all(&image, &graph_of(0x1000, blocks), false)
        };
        let dispatches = inferred(&[SUB_W8, CMP_W8, RET], vec![0x1004]);
        assert_eq!(dispatches.len(), 1);
        let dispatch = &dispatches[0];
        // The comparison stands at the `bl`: only its return may enter the
        // range the guard protects.
        assert_eq!(dispatch.compare_address, 0x1000);
        assert_eq!(dispatch.protected_start, 0x1004);
        assert_eq!(dispatch.jump_address, 0x101c);
        assert_eq!(dispatch.evidence.guard_address, 0x1004);
        assert_eq!(dispatch.evidence.default_address, Some(0x1060));
        assert_eq!(dispatch.evidence.selector, "w8");
        assert_eq!(
            dispatch.evidence.encoding,
            "aarch64_pc_relative_u16_scaled4"
        );
        assert_eq!(
            dispatch
                .evidence
                .entries
                .iter()
                .map(|entry| entry.target_address)
                .collect::<Vec<_>>(),
            vec![0x1100, 0x1120]
        );
        // Sixteen instructions before the `ret` are read, not seventeen.
        let padded = |nops: usize| [vec![SUB_W8], vec![NOP; nops], vec![CMP_W8, RET]].concat();
        assert_eq!(inferred(&padded(14), vec![0x1004]).len(), 1);
        assert!(inferred(&padded(15), vec![0x1004]).is_empty());
        // The comparison is not the last instruction; the routine writes
        // X30 (`mov x30, x9`), so its `ret` may continue elsewhere; it
        // branches (`b 0x1808`); it compares W7, not the W8 that indexes the
        // table (`sub w7, w9, #1; cmp w7, #1`).
        for routine in [
            &[CMP_W8, SUB_W8, RET][..],
            &[SUB_W8, 0xaa09_03fe, CMP_W8, RET],
            &[SUB_W8, 0x1400_0001, CMP_W8, RET],
            &[0x5100_0527, 0x7100_04ff, RET],
        ] {
            assert!(inferred(routine, vec![0x1004]).is_empty(), "{routine:x?}");
        }
        // A call that does not return reaches no branch after it.
        assert!(inferred(&[SUB_W8, CMP_W8, RET], Vec::new()).is_empty());
    }

    #[test]
    fn resolves_a_dispatch_its_guard_branches_to() {
        //   0x1000: sub w8, w9, #1 ; cmp w8, #1 ; <guard>
        //   0x100c: mov w0, #0 ; ret
        //   0x1020: adrp x9, +0x1000 ; add x9, x9, #0
        //   0x1028: adr x10, 0x1040
        //   0x102c: ldrh w11, [x9, x8, lsl #1]
        //   0x1030: add x10, x10, x11, lsl #2
        //   0x1034: br x10
        // Rows 0x30 and 0x38: 0x1100 and 0x1120.
        let inferred = |guard: u32| {
            let blocks = vec![
                block_of(
                    0x1000,
                    &[0x5100_0528, 0x7100_051f, guard],
                    "cond_jump",
                    vec![0x100c, 0x1020],
                ),
                block_of(0x100c, &[0x5280_0000, RET], "return", Vec::new()),
                block_of(
                    0x1020,
                    &[
                        0xb000_0009,
                        0x9100_0129,
                        0x1000_00ca,
                        0x7868_792b,
                        0x8b0b_094a,
                        0xd61f_0140,
                    ],
                    "indirect_branch",
                    Vec::new(),
                ),
            ];
            let mut words: Vec<(u64, u32)> = blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .map(|record| {
                    let word = u32::from_str_radix(&record.bytes, 16).unwrap().swap_bytes();
                    (record.address, word)
                })
                .collect();
            words.extend([0x1100, 0x1120].map(|at| (at, RET)));
            let table = [0x30_u16, 0x38].map(u16::to_le_bytes).concat();
            let image = arm64_elf(&words, &[(0x2000, &table)], "taken-guard");
            infer_all(&image, &graph_of(0x1000, blocks), false)
        };
        // b.ls 0x1020: the dispatch when W8 is at most 1, the default after.
        let dispatches = inferred(0x5400_00c9);
        assert_eq!(dispatches.len(), 1);
        let dispatch = &dispatches[0];
        assert_eq!(dispatch.compare_address, 0x1004);
        assert_eq!(dispatch.taken_guard, Some(0x1008));
        assert_eq!(dispatch.protected_start, 0x1020);
        assert_eq!(dispatch.jump_address, 0x1034);
        assert_eq!(dispatch.evidence.guard_address, 0x1008);
        assert_eq!(dispatch.evidence.default_address, Some(0x100c));
        assert_eq!(
            dispatch
                .evidence
                .entries
                .iter()
                .map(|entry| entry.target_address)
                .collect::<Vec<_>>(),
            vec![0x1100, 0x1120]
        );
        // b.lo 0x1020 admits one value less, b.hs 0x1020 the values above:
        // neither is read.
        assert!(inferred(0x5400_00c3).is_empty());
        assert!(inferred(0x5400_00c2).is_empty());
    }

    #[test]
    fn reads_a_routine_called_before_the_comparison_in_place() {
        //   0x1000: sub w8, w1, #1
        //   0x1004: bl 0x1800
        //   0x1008: cmp w8, #1
        //   0x100c: b.hi 0x1060
        //   0x1010: adrp x9, +0x1000 ; add x9, x9, #0
        //   0x1018: adr x10, 0x1040
        //   0x101c: ldrh w11, [x9, x8, lsl #1]
        //   0x1020: add x10, x10, x11, lsl #2
        //   0x1024: br x10
        // The table indexes with all of X8: the upper half the 32-bit `sub`
        // cleared must still be clear after the call.
        let inferred = |routine: &[u32]| {
            let blocks = vec![
                Block {
                    start: 0x1000,
                    instructions: vec![
                        rec(0x1000, 0x5100_0428, "next", vec![0x1004]),
                        rec(0x1004, 0x9400_01ff, "call", vec![0x1008]),
                        rec(0x1008, 0x7100_051f, "next", vec![0x100c]),
                        rec(0x100c, 0x5400_02a8, "cond_jump", vec![0x1010, 0x1060]),
                    ],
                    successors: vec![0x1010, 0x1060],
                },
                block_of(
                    0x1010,
                    &[
                        0xb000_0009,
                        0x9100_0129,
                        0x1000_014a,
                        0x7868_792b,
                        0x8b0b_094a,
                        0xd61f_0140,
                    ],
                    "indirect_branch",
                    Vec::new(),
                ),
            ];
            let mut words: Vec<(u64, u32)> = blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .map(|record| {
                    let word = u32::from_str_radix(&record.bytes, 16).unwrap().swap_bytes();
                    (record.address, word)
                })
                .collect();
            words.extend(
                routine
                    .iter()
                    .enumerate()
                    .map(|(index, &word)| (0x1800 + 4 * index as u64, word)),
            );
            words.extend([0x1060, 0x1100, 0x1120].map(|at| (at, RET)));
            let table = [0x30_u16, 0x38].map(u16::to_le_bytes).concat();
            let image = arm64_elf(&words, &[(0x2000, &table)], "straight-call");
            infer_all(&image, &graph_of(0x1000, blocks), false)
        };
        // `mov x21, x3; mov x22, x2; ret`: it writes no X8 and keeps X30.
        let dispatches = inferred(&[0xaa03_03f5, 0xaa02_03f6, RET]);
        assert_eq!(dispatches.len(), 1);
        assert_eq!(dispatches[0].compare_address, 0x1008);
        assert_eq!(
            dispatches[0]
                .evidence
                .entries
                .iter()
                .map(|entry| entry.target_address)
                .collect::<Vec<_>>(),
            vec![0x1100, 0x1120]
        );
        // Read as a call of the convention, X8 is not kept over it; nor is it
        // when the routine writes all of it (`mov x8, x3`), when it branches
        // (`b 0x1804`), or when it does not return (`brk #1`).
        for routine in [
            &[0xaa03_03e8, RET][..],
            &[0x1400_0001, RET],
            &[0xd420_0020, RET],
        ] {
            assert!(inferred(routine).is_empty(), "{routine:x?}");
        }
    }

    #[test]
    fn resolves_large_tables_over_512_and_scheduled_adrp_after_target() {
        // 600 u16 entries (> 512) at 0x2000, scaled by 4 from base 0x1040.
        let mut table = Vec::with_capacity(600 * 2);
        for _ in 0..600 {
            table.extend_from_slice(&0x30_u16.to_le_bytes()); // 0x1040 + 0xc0 = 0x1100
        }
        // Guard in pred block 0x0ff8: ldr w8, [x0]; b 0x1000
        // Guard block 0x1000: adrp x20, +0x1000 (preserves w8); cmp w8, #599; b.hi 0x1060
        // Dispatch block 0x100c:
        //   0x100c: adrp x9, +0x1000 -> 0x2000
        //   0x1010: add x9, x9, #0
        //   0x1014: adr x10, 0x1040 (+0x2c)
        //   0x1018: ldrh w11, [x9, x8, lsl #1]
        //   0x101c: add x10, x10, x11, lsl #2
        //   0x1020: adrp x12, +0x1000 (scheduled unrelated setup after target compute)
        //   0x1024: add x12, x12, #8
        //   0x1028: br x10
        let code_words: Vec<(u64, u32)> = vec![
            (0x0ff8, 0xb940_0008),
            (0x0ffc, 0x1400_0001),
            (0x1000, 0xb000_0014),
            (0x1004, 0x7109_5d1f), // cmp w8, #599 (0x257 << 10)
            (0x1008, 0x5400_02c8),
            (0x100c, 0xb000_0009),
            (0x1010, 0x9100_0129),
            (0x1014, 0x1000_016a),
            (0x1018, 0x7868_792b),
            (0x101c, 0x8b0b_094a),
            (0x1020, 0xb000_000c),
            (0x1024, 0x9100_218c),
            (0x1028, 0xd61f_0140),
            (0x1060, 0xd65f_03c0),
            (0x1100, 0xd65f_03c0),
        ];
        let image = arm64_elf(&code_words, &[(0x2000, &table)], "large-scheduled");
        let graph = FunctionGraph {
            schema_version: 2,
            stage: String::new(),
            format: "elf".to_owned(),
            architecture: "aarch64".to_owned(),
            arm_mode: None,
            entry: 0x0ff8,
            limits: Limits {
                max_instructions: 64,
                max_blocks: 16,
            },
            status: AnalysisStatus::Partial,
            boundary_confidence: BoundaryConfidence::Verified,
            instruction_count: 13,
            blocks: vec![
                Block {
                    start: 0x0ff8,
                    instructions: vec![
                        rec(0x0ff8, 0xb940_0008, "next", vec![0x0ffc]),
                        rec(0x0ffc, 0x1400_0001, "jump", vec![0x1000]),
                    ],
                    successors: vec![0x1000],
                },
                Block {
                    start: 0x1000,
                    instructions: vec![
                        rec(0x1000, 0xb000_0014, "next", vec![0x1004]),
                        rec(0x1004, 0x7109_5d1f, "next", vec![0x1008]),
                        rec(0x1008, 0x5400_02c8, "cond_jump", vec![0x100c, 0x1060]),
                    ],
                    successors: vec![0x100c, 0x1060],
                },
                Block {
                    start: 0x100c,
                    instructions: vec![
                        rec(0x100c, 0xb000_0009, "next", vec![0x1010]),
                        rec(0x1010, 0x9100_0129, "next", vec![0x1014]),
                        rec(0x1014, 0x1000_016a, "next", vec![0x1018]),
                        rec(0x1018, 0x7868_792b, "next", vec![0x101c]),
                        rec(0x101c, 0x8b0b_094a, "next", vec![0x1020]),
                        rec(0x1020, 0xb000_000c, "next", vec![0x1024]),
                        rec(0x1024, 0x9100_218c, "next", vec![0x1028]),
                        rec(0x1028, 0xd61f_0140, "indirect_branch", Vec::new()),
                    ],
                    successors: Vec::new(),
                },
            ],
            exception_cleanup: None,
            call_targets: Vec::new(),
            warnings: Vec::new(),
        };
        let dispatches = infer_all(&image, &graph, false);
        assert_eq!(dispatches.len(), 1);
        assert_eq!(dispatches[0].evidence.entries.len(), 600);
        assert_eq!(dispatches[0].evidence.entries[0].target_address, 0x1100);
    }
}

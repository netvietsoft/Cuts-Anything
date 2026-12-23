//! The return-types layer (`PassSet::RETURN_TYPES`, docs/pseudocode-semantics.md
//! "Return types"): a function whose every caller in the image ignores what
//! it leaves in the return registers is declared `void`.
//!
//! The value an x86-64 function leaves in RAX at a return is often no result
//! at all: the last store's source, a callee's result the function never
//! meant to pass on. Whether it is a result is decided at the callers, not in
//! the body, so the layer reads the callers' own instructions.
//!
//! The evidence is image-wide and observed ([`CallerIndex`]):
//!
//! - every direct call (`call rel32`) to the function's entry, found by
//!   scanning every executable byte of the image; a byte sequence that only
//!   looks like a call adds a call site to check, never removes one;
//! - every direct jump (`jmp`/`jcc` with an 8- or 32-bit displacement) to
//!   the entry: control reaching the entry by a jump returns to whoever
//!   called the jumping code, so each jump must be one of the function's own
//!   instructions (a loop back to its entry or its own tail recursion);
//! - every place that may take the entry's address: a RIP-relative `lea`, a
//!   64-bit immediate (`movabs`), a 32-bit immediate when the image's code
//!   lies below 4 GiB at a fixed address, any 64-bit value of the image's
//!   data segments, a PE relative virtual address in its data (exports,
//!   unwind handlers, exception tables) other than the exception directory's
//!   own function rows, the Control Flow Guard function table, an ELF
//!   relative relocation's addend, and the image's entry point. A function
//!   whose address may be taken has callers the image does not show (a
//!   callback, a virtual method, an export), so it gets no answer.
//!
//! At each call site the instructions after the call are followed on every
//! path (both arms of a branch, direct jumps, at most [`MAX_STEPS`]
//! instructions in all) until each of the registers a result may be returned
//! in (RAX, RDX, XMM0, XMM1, ST0) is overwritten or a call clobbers them. A
//! read of one of them before that is a use of the result; so is anything
//! the walk cannot follow: a return (the caller hands the value on), an
//! indirect jump, an undecodable byte, the end of the code, or the bound.
//! Only a function with at least one call site, no use at any of them and
//! no other way in is answered: its result is unread.
//!
//! Every `void` the layer prints is inferred and listed in the reply's
//! `library_types` metadata with the call sites it rests on (source
//! `callers`). A function the image's own name tables give a documented
//! prototype keeps it.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic,
    OpAccess, OpKind, Register,
};
use serde::{Deserialize, Serialize};

use crate::image::Image;

use super::calls::{Callee, CalleeSource};
use super::hir::{Function, RetLoc, Terminator};
use crate::ir::{Effect, FunctionIr, LiftStatus, lift_aarch64_word};
use crate::ssa::Variable;

/// Executable bytes one index reads.
const MAX_CODE_BYTES: u64 = 256 << 20;
/// Data bytes one index reads.
const MAX_DATA_BYTES: u64 = 512 << 20;
/// ELF relative relocations one index reads; more leave no index.
const MAX_RELOCATIONS: usize = 1 << 24;
/// Rows of a PE Control Flow Guard function table one index reads.
const MAX_GUARD_ROWS: usize = 1 << 22;
/// Call sites one answer checks: a function called from more places gets
/// none.
pub const MAX_CALL_SITES: usize = 64;
/// Jumps to the entry one answer lists.
pub const MAX_JUMPS: usize = 16;
/// Instructions followed after one call site, on all paths together.
pub const MAX_STEPS: usize = 512;

/// Why a function's result is unread: the call sites the image holds, every
/// one of which overwrites the result registers before reading them, and the
/// jumps to its entry, which must be the function's own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadResult {
    /// The addresses of the `call` instructions, ascending.
    pub calls: Vec<u64>,
    /// The addresses of the jumps to the entry, ascending.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jumps: Vec<u64>,
    /// Some caller returns while XMM0 or ST0 may still hold what the
    /// function left there (`Outcome::float_handed_on`): the function is
    /// answered only if it never writes those registers itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub float_handed_on: bool,
}

/// The direct calls, direct jumps and possible address references of one
/// x86-64 image, read once from its bytes (see the module documentation).
#[derive(Debug, Default)]
pub struct CallerIndex {
    /// The executable segments' bytes, by start address, ascending.
    code: Vec<(u64, Vec<u8>)>,
    /// `(target, return address)` of every direct call, sorted.
    calls: Vec<(u64, u64)>,
    /// `(target, jump address)` of every direct jump, sorted.
    jumps: Vec<(u64, u64)>,
    /// Addresses some instruction or datum may take, sorted.
    taken: Vec<u64>,
    /// Whether this index scans AArch64 instructions rather than x86-64.
    aarch64: bool,
    /// Sorted `(address, proven_non_float_return)` of AArch64 `.plt` stubs
    /// and defined symbols proven to take 0 floating-point arguments.
    no_float_arg_callees: Vec<(u64, bool)>,
    /// Sorted disjoint code ranges of defined AArch64 ELF callers whose
    /// declared signature never returns a floating-point value.
    non_float_return_callers: Vec<Range<u64>>,
    /// Sorted disjoint `[entry, end)` ranges of AArch64 functions known from
    /// `.eh_frame` FDEs or non-overlapping function symbols, used to resolve
    /// enclosing callers transitively when `v0` passes through untouched.
    aarch64_function_ranges: Vec<Range<u64>>,
}

/// The facts of a PE32+ image the index needs: its base, and the exception
/// directory, whose rows name every function without taking its address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeLayout {
    pub image_base: u64,
    pub exception_directory: Option<Range<u64>>,
}

impl CallerIndex {
    /// The index of an x86-64 PE or ELF image; `None` for any other image,
    /// or when a bound is reached or a read fails (no answer is then
    /// better than one that missed a caller).
    pub fn build(image: &Image) -> Option<Self> {
        let aarch64 = match image.info.architecture.as_str() {
            "x86_64" => false,
            "aarch64" => true,
            _ => return None,
        };
        let pe = match image.info.format.as_str() {
            "pe" => Some(image.pe64_layout()?),
            "elf" => None,
            _ => return None,
        };
        if aarch64 && pe.is_none() && !image.elf_metadata_linked() {
            return None;
        }
        let mut code: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut data: Vec<(u64, Vec<u8>)> = Vec::new();
        let (mut code_bytes, mut data_bytes) = (0u64, 0u64);
        for (index, segment) in image.info.segments.iter().enumerate() {
            let backed = segment.file_size.min(segment.memory_size);
            if backed == 0 {
                continue;
            }
            if segment.executable {
                code_bytes = code_bytes.checked_add(backed)?;
                if code_bytes > MAX_CODE_BYTES {
                    return None;
                }
                let mut bytes = Vec::with_capacity(backed as usize);
                while (bytes.len() as u64) < backed {
                    let at = segment.address.checked_add(bytes.len() as u64)?;
                    let want = (backed - bytes.len() as u64).min(64 * 1024) as usize;
                    let chunk = image.read_code(at, want).ok()?;
                    if chunk.is_empty() {
                        break;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                code.push((segment.address, bytes));
            } else if segment.readable {
                data_bytes = data_bytes.checked_add(backed)?;
                if data_bytes > MAX_DATA_BYTES {
                    return None;
                }
                let mut bytes = Vec::with_capacity(backed as usize);
                while (bytes.len() as u64) < backed {
                    let want = (backed - bytes.len() as u64).min(64 * 1024) as usize;
                    let chunk = image
                        .read_data_chunk(index, bytes.len() as u64, want)
                        .ok()?;
                    if chunk.is_empty() {
                        break;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                data.push((segment.address, bytes));
            }
        }
        if code.is_empty() {
            return None;
        }
        code.sort_by_key(|(start, _)| *start);
        let lowest = image
            .info
            .segments
            .iter()
            .filter(|segment| segment.memory_size != 0)
            .map(|segment| segment.address)
            .min()
            .unwrap_or(0);
        let mut index = if aarch64 {
            Self::scan_aarch64(code, &data, pe.as_ref())
        } else {
            Self::scan(code, &data, pe.as_ref(), lowest)
        };
        if let Some(entry) = image.info.entry {
            index.taken.push(entry);
        }
        if pe.is_some() {
            let (rows, more) = image.pe_guard_cf_functions(MAX_GUARD_ROWS).ok()?;
            if more {
                return None;
            }
            index
                .taken
                .extend(rows.into_iter().map(|(address, _)| address));
        } else {
            let (relocations, more) = image.elf_relative_relocations(MAX_RELOCATIONS).ok()?;
            if more {
                return None;
            }
            index
                .taken
                .extend(relocations.into_iter().map(|(_, addend)| addend));
            if aarch64 {
                let (dynsym, more) = image.elf_defined_dynamic_symbol_addresses(250_000).ok()?;
                if more {
                    return None;
                }
                index.taken.extend(dynsym);
                index.populate_aarch64_elf_callees(image);
            }
        }
        index.taken.sort_unstable();
        index.taken.dedup();
        Some(index)
    }

    /// The index of the given executable and data bytes (see
    /// [`build`](Self::build)); `lowest` is the lowest mapped address.
    pub fn scan(
        code: Vec<(u64, Vec<u8>)>,
        data: &[(u64, Vec<u8>)],
        pe: Option<&PeLayout>,
        lowest: u64,
    ) -> Self {
        let ranges: Vec<Range<u64>> = code
            .iter()
            .map(|(start, bytes)| *start..start.saturating_add(bytes.len() as u64))
            .collect();
        let executable = |address: u64| ranges.iter().any(|range| range.contains(&address));
        let highest = ranges.iter().map(|range| range.end).max().unwrap_or(0);
        // Code at a fixed address below 4 GiB may name an address in a
        // 32-bit immediate (`mov edi, offset f`, `push offset f`).
        let absolute32 = lowest >= 0x10000 && highest <= u64::from(u32::MAX);
        let mut calls = Vec::new();
        let mut jumps = Vec::new();
        let mut taken = Vec::new();
        for (start, bytes) in &code {
            let at = |offset: usize| start.wrapping_add(offset as u64);
            let rel32 = |offset: usize| -> Option<i64> {
                Some(i64::from(i32::from_le_bytes(
                    bytes.get(offset..offset + 4)?.try_into().ok()?,
                )))
            };
            for offset in 0..bytes.len() {
                let byte = bytes[offset];
                match byte {
                    0xe8 | 0xe9 => {
                        if let Some(displacement) = rel32(offset + 1) {
                            let next = at(offset + 5);
                            let target = next.wrapping_add_signed(displacement);
                            if executable(target) {
                                if byte == 0xe8 {
                                    calls.push((target, next));
                                } else {
                                    jumps.push((target, at(offset)));
                                }
                            }
                        }
                    }
                    0xeb | 0x70..=0x7f => {
                        if let Some(&displacement) = bytes.get(offset + 1) {
                            let target =
                                at(offset + 2).wrapping_add_signed(i64::from(displacement as i8));
                            if executable(target) {
                                jumps.push((target, at(offset)));
                            }
                        }
                    }
                    0x0f => {
                        if let Some(0x80..=0x8f) = bytes.get(offset + 1)
                            && let Some(displacement) = rel32(offset + 2)
                        {
                            let target = at(offset + 6).wrapping_add_signed(displacement);
                            if executable(target) {
                                jumps.push((target, at(offset)));
                            }
                        }
                    }
                    // `lea r, [rip + disp32]`: the only way x86-64 code
                    // computes a code address relative to itself.
                    0x8d => {
                        if let Some(modrm) = bytes.get(offset + 1)
                            && modrm & 0xc7 == 0x05
                            && let Some(displacement) = rel32(offset + 2)
                        {
                            let target = at(offset + 6).wrapping_add_signed(displacement);
                            if executable(target) {
                                taken.push(target);
                            }
                        }
                    }
                    // `movabs r64, imm64`.
                    0x48..=0x4f => {
                        if let Some(0xb8..=0xbf) = bytes.get(offset + 1)
                            && let Some(value) = bytes.get(offset + 2..offset + 10)
                        {
                            let value = u64::from_le_bytes(value.try_into().expect("eight bytes"));
                            if executable(value) {
                                taken.push(value);
                            }
                        }
                    }
                    _ => {}
                }
                if absolute32 && let Some(value) = bytes.get(offset..offset + 4) {
                    let value =
                        u64::from(u32::from_le_bytes(value.try_into().expect("four bytes")));
                    if executable(value) {
                        taken.push(value);
                    }
                }
            }
        }
        for (start, bytes) in data {
            let mut offset = 0usize;
            while offset + 4 <= bytes.len() {
                let address = start.wrapping_add(offset as u64);
                if let Some(value) = bytes.get(offset..offset + 8) {
                    let value = u64::from_le_bytes(value.try_into().expect("eight bytes"));
                    if executable(value) {
                        taken.push(value);
                    }
                }
                if let Some(pe) = pe
                    && !pe
                        .exception_directory
                        .as_ref()
                        .is_some_and(|directory| directory.contains(&address))
                {
                    let rva = u32::from_le_bytes(
                        bytes[offset..offset + 4].try_into().expect("four bytes"),
                    );
                    let value = pe.image_base.wrapping_add(u64::from(rva));
                    if executable(value) {
                        taken.push(value);
                    }
                }
                offset += 4;
            }
        }
        calls.sort_unstable();
        jumps.sort_unstable();
        taken.sort_unstable();
        taken.dedup();
        Self {
            code,
            calls,
            jumps,
            taken,
            aarch64: false,
            no_float_arg_callees: Vec::new(),
            non_float_return_callers: Vec::new(),
            aarch64_function_ranges: Vec::new(),
        }
    }

    /// Scan 4-byte aligned AArch64 executable segments and data segments for
    /// direct calls, direct jumps, and candidate address references.
    pub fn scan_aarch64(
        code: Vec<(u64, Vec<u8>)>,
        data: &[(u64, Vec<u8>)],
        pe: Option<&PeLayout>,
    ) -> Self {
        let ranges: Vec<Range<u64>> = code
            .iter()
            .map(|(start, bytes)| *start..start.saturating_add(bytes.len() as u64))
            .collect();
        let executable = |address: u64| ranges.iter().any(|range| range.contains(&address));
        let sign_extend = |val: u32, bits: u8| -> i64 {
            let shift = 64 - bits;
            ((val as i64) << shift) >> shift
        };
        let mut calls = Vec::new();
        let mut jumps = Vec::new();
        let mut taken = Vec::new();
        for (start, bytes) in &code {
            let mut adrp_pages: [[Option<u64>; 4]; 32] = [[None; 4]; 32];
            let mut adrp_cursor = [0usize; 32];
            for offset in (0..bytes.len() & !3).step_by(4) {
                let pc = start.wrapping_add(offset as u64);
                let word =
                    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("four bytes"));
                if word & 0xfc00_0000 == 0x9400_0000 {
                    // BL imm26
                    let target = pc.wrapping_add_signed(sign_extend(word & 0x03ff_ffff, 26) << 2);
                    if executable(target) {
                        calls.push((target, pc.wrapping_add(4)));
                    }
                } else if word & 0xfc00_0000 == 0x1400_0000 {
                    // B imm26
                    let target = pc.wrapping_add_signed(sign_extend(word & 0x03ff_ffff, 26) << 2);
                    if executable(target) {
                        jumps.push((target, pc));
                    }
                } else if word & 0xff00_0010 == 0x5400_0000 {
                    // B.cond imm19
                    let target =
                        pc.wrapping_add_signed(sign_extend((word >> 5) & 0x0007_ffff, 19) << 2);
                    if executable(target) {
                        jumps.push((target, pc));
                    }
                } else if word & 0x7e00_0000 == 0x3400_0000 {
                    // CBZ / CBNZ imm19
                    let target =
                        pc.wrapping_add_signed(sign_extend((word >> 5) & 0x0007_ffff, 19) << 2);
                    if executable(target) {
                        jumps.push((target, pc));
                    }
                } else if word & 0x7e00_0000 == 0x3600_0000 {
                    // TBZ / TBNZ imm14
                    let target = pc.wrapping_add_signed(sign_extend((word >> 5) & 0x3fff, 14) << 2);
                    if executable(target) {
                        jumps.push((target, pc));
                    }
                } else if word & 0x9f00_0000 == 0x1000_0000 {
                    // ADR
                    let imm21 = (((word >> 5) & 0x0007_ffff) << 2) | ((word >> 29) & 3);
                    let target = pc.wrapping_add_signed(sign_extend(imm21, 21));
                    if executable(target) {
                        taken.push(target);
                    }
                } else if word & 0x9f00_0000 == 0x9000_0000 {
                    // ADRP
                    let imm21 = (((word >> 5) & 0x0007_ffff) << 2) | ((word >> 29) & 3);
                    let page = (pc & !0xfff).wrapping_add_signed(sign_extend(imm21, 21) << 12);
                    if executable(page) {
                        taken.push(page);
                    }
                    let rd = (word & 31) as usize;
                    let slot = adrp_cursor[rd];
                    adrp_pages[rd][slot] = Some(page);
                    adrp_cursor[rd] = (slot + 1) & 3;
                } else if word & 0xff80_0000 == 0x9100_0000 {
                    // ADD Xd, Xn, #imm12{, LSL #12}
                    let rn = ((word >> 5) & 31) as usize;
                    if rn < 31 {
                        let shift = if (word >> 22) & 1 != 0 { 12 } else { 0 };
                        let imm12 = u64::from((word >> 10) & 0xfff) << shift;
                        for page in adrp_pages[rn].into_iter().flatten() {
                            let target = page.wrapping_add(imm12);
                            if executable(target) {
                                taken.push(target);
                            }
                        }
                    }
                }
            }
        }
        for (start, bytes) in data {
            let mut offset = 0usize;
            while offset + 4 <= bytes.len() {
                let address = start.wrapping_add(offset as u64);
                if let Some(value) = bytes.get(offset..offset + 8) {
                    let value = u64::from_le_bytes(value.try_into().expect("eight bytes"));
                    if executable(value) {
                        taken.push(value);
                    }
                }
                if let Some(pe) = pe
                    && !pe
                        .exception_directory
                        .as_ref()
                        .is_some_and(|directory| directory.contains(&address))
                {
                    let rva = u32::from_le_bytes(
                        bytes[offset..offset + 4].try_into().expect("four bytes"),
                    );
                    let value = pe.image_base.wrapping_add(u64::from(rva));
                    if executable(value) {
                        taken.push(value);
                    }
                }
                offset += 4;
            }
        }
        calls.sort_unstable();
        jumps.sort_unstable();
        taken.sort_unstable();
        taken.dedup();
        Self {
            code,
            calls,
            jumps,
            taken,
            aarch64: true,
            no_float_arg_callees: Vec::new(),
            non_float_return_callers: Vec::new(),
            aarch64_function_ranges: Vec::new(),
        }
    }

    fn populate_aarch64_elf_callees(&mut self, image: &Image) {
        let slots = image.import_slots();
        for (start, bytes) in &self.code {
            for (stub_addr, slot_addr) in super::callees::aarch64_stub_entries(*start, bytes) {
                if let Some((name, _)) = slots.get(&slot_addr).and_then(|s| s.name.as_ref()) {
                    let (fbound, non_float_ret) = super::xmm_results::symbol_float_info(name);
                    if fbound == Some(0) {
                        self.no_float_arg_callees.push((stub_addr, non_float_ret));
                    }
                }
            }
        }
        let mut fn_ranges: Vec<Range<u64>> = Vec::new();
        if let Some(fde_ranges) = &image.unwind_facts().ranges {
            for &(start, end) in fde_ranges {
                if end > start {
                    fn_ranges.push(start..end);
                }
            }
        }
        if let Ok(syms) = image.function_symbols(250_000)
            && !syms.truncated
        {
            for (addr, sym) in syms.entries {
                if let Some(size) = sym.size.filter(|&s| s > 0)
                    && let Some(end) = addr.checked_add(size)
                {
                    fn_ranges.push(addr..end);
                }
                if let Some(name) = sym.name.as_deref() {
                    let (fbound, non_float_ret) = super::xmm_results::symbol_float_info(name);
                    if fbound == Some(0) {
                        self.no_float_arg_callees.push((addr, non_float_ret));
                    }
                    if non_float_ret
                        && let Some(size) = sym.size.filter(|&s| s > 0)
                        && let Some(end) = addr.checked_add(size)
                    {
                        self.non_float_return_callers.push(addr..end);
                    }
                }
            }
        }
        fn_ranges.sort_unstable_by_key(|r| (r.start, r.end));
        fn_ranges.dedup();
        let mut disjoint_fns: Vec<Range<u64>> = Vec::with_capacity(fn_ranges.len());
        let mut conflict = false;
        for range in fn_ranges {
            if let Some(prev) = disjoint_fns.last_mut() {
                if range.start == prev.start {
                    // Same entry from FDE and symbol: keep the tighter non-empty extent if equal, else drop ambiguous.
                    if range.end != prev.end {
                        conflict = true;
                        disjoint_fns.pop();
                    }
                    continue;
                }
                if range.start < prev.end {
                    // Overlapping distinct entries: drop the ambiguous pair conservatively.
                    disjoint_fns.pop();
                    conflict = true;
                    continue;
                }
            }
            let _ = conflict;
            disjoint_fns.push(range);
        }
        self.aarch64_function_ranges = disjoint_fns;
        // Keep `false` before `true` on duplicate addresses so conflicting aliases stay conservative.
        self.no_float_arg_callees.sort_unstable();
        self.no_float_arg_callees.dedup_by_key(|(addr, _)| *addr);
        self.non_float_return_callers
            .sort_unstable_by_key(|r| (r.start, r.end));
        let mut merged: Vec<Range<u64>> = Vec::with_capacity(self.non_float_return_callers.len());
        for range in self.non_float_return_callers.drain(..) {
            if let Some(prev) = merged.last_mut()
                && range.start <= prev.end
            {
                prev.end = prev.end.max(range.end);
            } else {
                merged.push(range);
            }
        }
        self.non_float_return_callers = merged;
    }

    fn no_float_arg_callee(&self, addr: u64) -> Option<bool> {
        let idx = self
            .no_float_arg_callees
            .binary_search_by_key(&addr, |&(a, _)| a)
            .ok()?;
        Some(self.no_float_arg_callees[idx].1)
    }

    fn caller_never_returns_float(&self, site: u64) -> bool {
        let idx = self
            .non_float_return_callers
            .partition_point(|r| r.start <= site);
        idx.checked_sub(1)
            .is_some_and(|i| self.non_float_return_callers[i].contains(&site))
    }

    #[cfg(test)]
    fn set_known_callees_for_test(
        &mut self,
        no_float_arg_callees: Vec<(u64, bool)>,
        non_float_return_callers: Vec<Range<u64>>,
    ) {
        self.no_float_arg_callees = no_float_arg_callees;
        self.non_float_return_callers = non_float_return_callers;
    }

    /// Whether the entry's result is unread (see the module documentation):
    /// the call sites and the jumps to the entry when it is, `None` when it
    /// may be read or the evidence does not say.
    pub fn unread_result(&self, entry: u64) -> Option<UnreadResult> {
        if self.taken.binary_search(&entry).is_ok() {
            return None;
        }
        let sites = targeted(&self.calls, entry);
        if sites.is_empty() || sites.len() > MAX_CALL_SITES {
            return None;
        }
        let jumps = targeted(&self.jumps, entry);
        if jumps.len() > MAX_JUMPS {
            return None;
        }
        let mut calls = Vec::with_capacity(sites.len());
        let mut float_handed_on = false;
        for &(_, next) in sites {
            let outcome = if self.aarch64 {
                self.after_call_aarch64(next)?
            } else {
                self.after_call(next)?
            };
            float_handed_on |= outcome.float_handed_on;
            calls.push(if self.aarch64 { next - 4 } else { next - 5 });
        }
        calls.sort_unstable();
        calls.dedup();
        let mut jumps: Vec<u64> = jumps.iter().map(|&(_, jump)| jump).collect();
        jumps.sort_unstable();
        jumps.dedup();
        Some(UnreadResult {
            calls,
            jumps,
            float_handed_on,
        })
    }

    fn enclosing_aarch64_function(&self, addr: u64) -> Option<Range<u64>> {
        let idx = self
            .aarch64_function_ranges
            .partition_point(|r| r.start <= addr);
        let range = self.aarch64_function_ranges.get(idx.checked_sub(1)?)?;
        range.contains(&addr).then(|| range.clone())
    }

    /// Whether this AArch64 image has 1..=4096 direct `bl` calls to `entry`
    /// (with no direct jumps to `entry` and `entry`'s address not taken in code
    /// or data), and every caller ignores or overwrites `v0..v3` without reading
    /// them (including transitively when an enclosing caller returns `v0`
    /// untouched to callers that all ignore `v0..v3`).
    pub fn aarch64_callers_ignore_float(&self, entry: u64) -> bool {
        if !self.aarch64 {
            return false;
        }
        let mut callees: HashMap<(u64, u8), Option<CalleeKept>> = HashMap::new();
        let mut visiting: HashSet<u64> = HashSet::new();
        let mut memo: HashMap<u64, bool> = HashMap::new();
        self.aarch64_callers_ignore_float_rec(entry, 0, &mut visiting, &mut memo, &mut callees)
    }

    fn aarch64_callers_ignore_float_rec(
        &self,
        entry: u64,
        depth: usize,
        visiting: &mut HashSet<u64>,
        memo: &mut HashMap<u64, bool>,
        callees: &mut HashMap<(u64, u8), Option<CalleeKept>>,
    ) -> bool {
        const MAX_TRANSITIVE_CALLER_DEPTH: usize = 6;
        if let Some(&cached) = memo.get(&entry) {
            return cached;
        }
        if visiting.contains(&entry) {
            // Coinductive hypothesis for closed direct-call cycles: no cycle
            // member reads v0..v3 unless an external caller does.
            return true;
        }
        if depth > MAX_TRANSITIVE_CALLER_DEPTH || self.taken.binary_search(&entry).is_ok() {
            return false;
        }
        // Only intra-function loop jumps back to `entry` (when `entry`'s full
        // extent is known) are allowed; any external jump to `entry` is rejected.
        let jumps = targeted(&self.jumps, entry);
        if !jumps.is_empty() {
            let Some(own_range) = self.enclosing_aarch64_function(entry) else {
                return false;
            };
            if own_range.start != entry || !jumps.iter().all(|&(_, j)| own_range.contains(&j)) {
                return false;
            }
        }
        let sites = targeted(&self.calls, entry);
        if !(1..=4096).contains(&sites.len()) {
            return false;
        }
        visiting.insert(entry);
        let mut pending_parents: Vec<u64> = Vec::new();
        let direct_ok = sites.iter().all(|&(_, next)| {
            let Some(res) =
                self.walk_aarch64_with_bounds(next, A64_LIVE_FLOAT, Mode::Caller, 0, callees)
            else {
                return false;
            };
            if !res.0.float_handed_on {
                return true;
            }
            // If `float_handed_on` came solely from `Return` inside a known
            // enclosing caller function (no external/unknown callee handed v0 on),
            // check that enclosing caller transitively.
            if res.0.external_float_handed_on {
                return false;
            }
            let Some(parent_range) = self.enclosing_aarch64_function(next.saturating_sub(4)) else {
                return false;
            };
            if !res.1 || !parent_range.contains(&next) {
                return false;
            }
            if parent_range.start != entry && !pending_parents.contains(&parent_range.start) {
                pending_parents.push(parent_range.start);
            }
            true
        });
        let all_ok = direct_ok
            && pending_parents.into_iter().all(|parent| {
                self.aarch64_callers_ignore_float_rec(parent, depth + 1, visiting, memo, callees)
            });
        visiting.remove(&entry);
        if visiting.is_empty() {
            memo.insert(entry, all_ok);
        }
        all_ok
    }

    /// The bytes from `address` to the end of its executable segment.
    fn code_at(&self, address: u64) -> Option<&[u8]> {
        let at = self.code.partition_point(|(start, _)| *start <= address);
        let (start, bytes) = self.code.get(at.checked_sub(1)?)?;
        bytes.get(usize::try_from(address - start).ok()?..)
    }

    /// What the code after a call that returns to `next` does with the
    /// result registers (see the module documentation): `None` when it may
    /// read one, the walk's outcome otherwise. Whatever the walk cannot
    /// follow is a read.
    pub fn after_call(&self, next: u64) -> Option<Outcome> {
        let mut factory = InstructionInfoFactory::new();
        let mut callees = HashMap::new();
        self.walk(next, LIVE_ALL, Mode::Caller, 0, &mut factory, &mut callees)
    }

    /// Follow every path from `start` with `live` result registers.
    ///
    /// In `Mode::Caller` a return with RAX live hands the result on: a
    /// read. In `Mode::Callee` (the body of a function the walk calls, with
    /// RAX alone live) a return with RAX live means the callee may leave
    /// RAX as it found it (`keeps`): compilers do call helpers that keep
    /// every register (`__security_check_cookie`) between a call and the
    /// return that hands its result on.
    fn walk(
        &self,
        start: u64,
        live: u8,
        mode: Mode,
        depth: usize,
        factory: &mut InstructionInfoFactory,
        callees: &mut HashMap<u64, Option<bool>>,
    ) -> Option<Outcome> {
        let mut outcome = Outcome::default();
        let mut seen: HashSet<(u64, u8)> = HashSet::new();
        let mut work: Vec<(u64, u8)> = vec![(start, live)];
        let mut steps = 0usize;
        while let Some((mut address, mut live)) = work.pop() {
            loop {
                if live == 0 || !seen.insert((address, live)) {
                    break;
                }
                steps += 1;
                if steps > MAX_STEPS {
                    // A callee too long to follow may keep RAX.
                    return match mode {
                        Mode::Caller => None,
                        Mode::Callee => {
                            outcome.keeps = true;
                            Some(outcome)
                        }
                    };
                }
                let bytes = self.code_at(address)?;
                let window = &bytes[..bytes.len().min(16)];
                let mut decoder = Decoder::with_ip(64, window, address, DecoderOptions::NONE);
                let instruction = decoder.decode();
                if instruction.code() == Code::INVALID {
                    return None;
                }
                live = step(factory, &instruction, live)?;
                match instruction.flow_control() {
                    FlowControl::Next => address = instruction.next_ip(),
                    FlowControl::ConditionalBranch => {
                        work.push((near_target(&instruction)?, live));
                        address = instruction.next_ip();
                    }
                    FlowControl::UnconditionalBranch => address = near_target(&instruction)?,
                    // A trap ends the path; ud2 and int3 have no
                    // continuation.
                    FlowControl::Exception => break,
                    FlowControl::Interrupt if instruction.mnemonic() == Mnemonic::Int3 => break,
                    FlowControl::Call | FlowControl::IndirectCall => {
                        // The convention lets every callee overwrite the
                        // result registers. A direct call of the image's
                        // own code is followed: it may keep RAX.
                        let keeps = live & RAX != 0
                            && match near_target(&instruction)
                                .filter(|target| self.code_at(*target).is_some())
                            {
                                Some(target) if depth < MAX_CALL_DEPTH => {
                                    let known = callees.get(&target).copied();
                                    let found = match known {
                                        Some(found) => found,
                                        None => {
                                            let found = self
                                                .walk(
                                                    target,
                                                    RAX,
                                                    Mode::Callee,
                                                    depth + 1,
                                                    factory,
                                                    callees,
                                                )
                                                .map(|inner| inner.keeps);
                                            callees.insert(target, found);
                                            found
                                        }
                                    };
                                    found?
                                }
                                // Too deep to follow: it may keep RAX.
                                Some(_) => true,
                                None => false,
                            };
                        live = if keeps { RAX } else { 0 };
                        address = instruction.next_ip();
                    }
                    FlowControl::Return => {
                        match mode {
                            Mode::Caller => {
                                if live & RAX != 0 {
                                    return None;
                                }
                                if live & (XMM0 | ST0) != 0 {
                                    outcome.float_handed_on = true;
                                }
                            }
                            Mode::Callee => outcome.keeps |= live & RAX != 0,
                        }
                        break;
                    }
                    // A callee's jump through an import slot is a call of
                    // the import, under the convention; any other indirect
                    // jump (a switch) may keep RAX.
                    FlowControl::IndirectBranch if mode == Mode::Callee => {
                        if !(instruction.op0_kind() == OpKind::Memory
                            && instruction.memory_base() == Register::RIP)
                        {
                            outcome.keeps = true;
                        }
                        break;
                    }
                    FlowControl::IndirectBranch
                    | FlowControl::Interrupt
                    | FlowControl::XbeginXabortXend => return None,
                }
            }
        }
        Some(outcome)
    }

    pub fn after_call_aarch64(&self, next: u64) -> Option<Outcome> {
        let mut callees: HashMap<(u64, u8), Option<CalleeKept>> = HashMap::new();
        self.walk_aarch64(next, A64_LIVE_ALL, Mode::Caller, 0, &mut callees)
            .map(|res| Outcome {
                keeps: res.kept != 0,
                float_handed_on: res.float_handed_on,
            })
    }

    fn walk_aarch64(
        &self,
        start: u64,
        live: u8,
        mode: Mode,
        depth: usize,
        callees: &mut HashMap<(u64, u8), Option<CalleeKept>>,
    ) -> Option<CalleeKept> {
        self.walk_aarch64_with_bounds(start, live, mode, depth, callees)
            .map(|(kept, _)| kept)
    }

    fn walk_aarch64_with_bounds(
        &self,
        start: u64,
        live: u8,
        mode: Mode,
        depth: usize,
        callees: &mut HashMap<(u64, u8), Option<CalleeKept>>,
    ) -> Option<(CalleeKept, bool)> {
        let caller_no_float_ret = mode == Mode::Caller && self.caller_never_returns_float(start);
        let enclosing = (mode == Mode::Caller)
            .then(|| self.enclosing_aarch64_function(start.saturating_sub(4)))
            .flatten();
        let mut stayed_in_enclosing = enclosing.is_some();
        let mut outcome = CalleeKept::default();
        let mut seen: HashSet<(u64, u8)> = HashSet::new();
        let mut work: Vec<(u64, u8)> = vec![(start, live)];
        let mut steps = 0usize;
        while let Some((mut address, mut live)) = work.pop() {
            loop {
                if live == 0 || !seen.insert((address, live)) {
                    break;
                }
                if stayed_in_enclosing
                    && !enclosing.as_ref().is_some_and(|r| r.contains(&address))
                {
                    stayed_in_enclosing = false;
                }
                steps += 1;
                if steps > MAX_STEPS {
                    return match mode {
                        Mode::Caller => None,
                        Mode::Callee => {
                            outcome.kept |= live;
                            Some((outcome, stayed_in_enclosing))
                        }
                    };
                }
                let bytes = self.code_at(address)?;
                let raw: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
                let word = u32::from_le_bytes(raw);
                let instruction = crate::aarch64::decode(&raw).ok()?;
                let flow = crate::aarch64::flow(&instruction)?;
                match flow {
                    FlowControl::Next => {
                        live = step_aarch64(word, address, live)?;
                        address = address.wrapping_add(4);
                    }
                    FlowControl::ConditionalBranch => {
                        let tested = match instruction.opcode {
                            yaxpeax_arm::armv8::a64::Opcode::CBZ
                            | yaxpeax_arm::armv8::a64::Opcode::CBNZ
                            | yaxpeax_arm::armv8::a64::Opcode::TBZ
                            | yaxpeax_arm::armv8::a64::Opcode::TBNZ => a64_gpr_bit(word & 31),
                            _ => 0,
                        };
                        if tested & live != 0 {
                            return None;
                        }
                        let target = crate::aarch64::direct_target(address, &instruction)?;
                        work.push((target, live));
                        address = address.wrapping_add(4);
                    }
                    FlowControl::UnconditionalBranch => {
                        let next_addr = crate::aarch64::direct_target(address, &instruction)?;
                        if let Some(non_float_ret) = self.no_float_arg_callee(next_addr)
                            && (mode == Mode::Callee || non_float_ret)
                        {
                            if live & A64_X0 != 0 {
                                return None;
                            }
                            break;
                        }
                        address = next_addr;
                    }
                    FlowControl::Exception => {
                        use yaxpeax_arm::armv8::a64::Opcode::*;
                        match instruction.opcode {
                            BRK | HLT | UDF | DCPS1 | DCPS2 | DCPS3 => break,
                            _ => return None,
                        }
                    }
                    FlowControl::Call | FlowControl::IndirectCall => {
                        if matches!(
                            instruction.opcode,
                            yaxpeax_arm::armv8::a64::Opcode::BLR
                                | yaxpeax_arm::armv8::a64::Opcode::BLRAA
                                | yaxpeax_arm::armv8::a64::Opcode::BLRAB
                        ) {
                            let rn = (word >> 5) & 31;
                            if a64_gpr_bit(rn) & live != 0 {
                                return None;
                            }
                        }
                        // On AAPCS64 `x0`/`x1` and `v0..v3` are both argument and
                        // return registers. External/indirect calls may read them.
                        let direct_target = (flow == FlowControl::Call)
                            .then(|| crate::aarch64::direct_target(address, &instruction))
                            .flatten();
                        if direct_target.is_some_and(|t| self.no_float_arg_callee(t).is_some()) {
                            if live & A64_X0 != 0 {
                                return None;
                            }
                            live = 0;
                        } else {
                            let target =
                                direct_target.filter(|target| self.code_at(*target).is_some());
                            match target {
                                Some(target) if depth < MAX_AARCH64_CALL_DEPTH => {
                                    // Follow internal bodies up to `MAX_AARCH64_CALL_DEPTH`; unknown
                                    // or `.plt` stubs not in `no_float_arg_callees` stay conservative.
                                    let res = match callees.get(&(target, live)).copied() {
                                        Some(known) => known?,
                                        None => {
                                            // Guard direct self-recursion conservatively via temporary None.
                                            callees.insert((target, live), None);
                                            let computed = self.walk_aarch64(
                                                target,
                                                live,
                                                Mode::Callee,
                                                depth + 1,
                                                callees,
                                            );
                                            callees.insert((target, live), computed);
                                            computed?
                                        }
                                    };
                                    outcome.float_handed_on |= res.float_handed_on;
                                    outcome.external_float_handed_on |= res.float_handed_on;
                                    live = res.kept;
                                }
                                _ => {
                                    if live & A64_X0 != 0 {
                                        return None;
                                    }
                                    if live & A64_LIVE_FLOAT != 0 {
                                        outcome.float_handed_on = true;
                                        outcome.external_float_handed_on = true;
                                    }
                                    live = 0;
                                }
                            }
                        }
                        address = address.wrapping_add(4);
                    }
                    FlowControl::Return => {
                        if matches!(
                            instruction.opcode,
                            yaxpeax_arm::armv8::a64::Opcode::RET
                                | yaxpeax_arm::armv8::a64::Opcode::RETAA
                                | yaxpeax_arm::armv8::a64::Opcode::RETAB
                        ) {
                            let rn = match instruction.opcode {
                                yaxpeax_arm::armv8::a64::Opcode::RET => (word >> 5) & 31,
                                _ => 30,
                            };
                            if a64_gpr_bit(rn) & live != 0 {
                                return None;
                            }
                        }
                        match mode {
                            Mode::Caller => {
                                if live & A64_X0 != 0 {
                                    return None;
                                }
                                if live & A64_V0 != 0 && !caller_no_float_ret {
                                    outcome.float_handed_on = true;
                                }
                            }
                            Mode::Callee => outcome.kept |= live,
                        }
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        if instruction.opcode == yaxpeax_arm::armv8::a64::Opcode::ERET
                            || instruction.opcode == yaxpeax_arm::armv8::a64::Opcode::ERETAA
                            || instruction.opcode == yaxpeax_arm::armv8::a64::Opcode::ERETAB
                            || instruction.opcode == yaxpeax_arm::armv8::a64::Opcode::DRPS
                        {
                            return None;
                        }
                        let rn = (word >> 5) & 31;
                        if a64_gpr_bit(rn) & live != 0 {
                            return None;
                        }
                        match mode {
                            Mode::Caller => return None,
                            Mode::Callee => {
                                // `br` inside a `.plt` stub or tail-dispatch may call an external
                                // function taking `x0` / `v0..v3`.
                                if live & A64_X0 != 0 {
                                    return None;
                                }
                                if live & A64_LIVE_FLOAT != 0 {
                                    outcome.float_handed_on = true;
                                    outcome.external_float_handed_on = true;
                                }
                                break;
                            }
                        }
                    }
                    FlowControl::Interrupt | FlowControl::XbeginXabortXend => return None,
                }
            }
        }
        Some((outcome, stayed_in_enclosing))
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct CalleeKept {
    kept: u8,
    float_handed_on: bool,
    external_float_handed_on: bool,
}

const A64_X0: u8 = 1;
const A64_X1: u8 = 2;
const A64_V0: u8 = 4;
const A64_V1: u8 = 8;
const A64_V2: u8 = 16;
const A64_V3: u8 = 32;
const A64_LIVE_INT: u8 = A64_X0 | A64_X1;
const A64_LIVE_FLOAT: u8 = A64_V0 | A64_V1 | A64_V2 | A64_V3;
const A64_LIVE_ALL: u8 = A64_LIVE_INT | A64_LIVE_FLOAT;

fn a64_gpr_bit(reg: u32) -> u8 {
    match reg {
        0 => A64_X0,
        1 => A64_X1,
        _ => 0,
    }
}

fn a64_var_bit(var: &Variable) -> u8 {
    let Variable::Register { root } = var else {
        return 0;
    };
    match root.as_str() {
        "x0" => A64_X0,
        "x1" => A64_X1,
        "v0" => A64_V0,
        "v1" => A64_V1,
        "v2" => A64_V2,
        "v3" => A64_V3,
        _ => 0,
    }
}

fn step_aarch64(word: u32, address: u64, mut live: u8) -> Option<u8> {
    let lifted = lift_aarch64_word(word, address);
    if lifted.status != LiftStatus::Exact {
        return None;
    }
    let mut cleared = 0u8;
    for effect in &lifted.effects {
        match effect {
            Effect::Nop | Effect::Aarch64Bti { .. } => continue,
            _ => {}
        }
        let (reads, writes) = super::ssa_build::effect_access_vars(effect, true)?;
        for variable in &reads {
            if a64_var_bit(variable) & live != 0 {
                return None;
            }
        }
        let full_overwrite = match effect {
            Effect::Write {
                destination: crate::ir::Location::Register { slice },
                zero_extend_upper,
                ..
            } => {
                if slice.low_bit == 0 && matches!(slice.root.as_str(), "x0" | "x1") {
                    slice.bits == 64 || (slice.bits == 32 && *zero_extend_upper)
                } else if slice.low_bit == 0
                    && matches!(slice.root.as_str(), "v0" | "v1" | "v2" | "v3")
                {
                    slice.bits == 128
                } else {
                    false
                }
            }
            Effect::Aarch64Float {
                op,
                destination: Some(slice),
                ..
            } => !op.is_comparison() && slice.low_bit == 0 && slice.bits == 128,
            Effect::Aarch64FloatFixed {
                destination: Some(slice),
                ..
            } => slice.low_bit == 0 && slice.bits == 128,
            Effect::Aarch64VectorFloat { destination, .. } => {
                destination.low_bit == 0 && destination.bits == 128
            }
            Effect::Aarch64Divide { destination, .. } => {
                destination.low_bit == 0 && matches!(destination.bits, 32 | 64)
            }
            Effect::Aarch64PointerAuth {
                destination: Some(destination),
                ..
            } => destination.low_bit == 0 && destination.bits == 64,
            _ => false,
        };
        if full_overwrite {
            for variable in &writes {
                cleared |= a64_var_bit(variable);
            }
        }
    }
    live &= !cleared;
    Some(live)
}

/// How deep the walk follows direct calls of the image's own code.
const MAX_CALL_DEPTH: usize = 2;
/// How deep the AArch64 walk follows direct internal calls.
const MAX_AARCH64_CALL_DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The code after a call of the function.
    Caller,
    /// The body of a function that code calls.
    Callee,
}

/// What a walk found, when it found no read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Outcome {
    /// A path of a callee's body returns with RAX as it found it.
    pub keeps: bool,
    /// A path of a caller returns, with RAX overwritten, while XMM0 or ST0
    /// may still hold what the function left there: a caller returning a
    /// floating-point value would hand the function's on.
    pub float_handed_on: bool,
}

/// The rows of a sorted `(target, site)` list whose target is `entry`.
fn targeted(rows: &[(u64, u64)], entry: u64) -> &[(u64, u64)] {
    let from = rows.partition_point(|&(target, _)| target < entry);
    let to = rows.partition_point(|&(target, _)| target <= entry);
    &rows[from..to]
}

fn near_target(instruction: &Instruction) -> Option<u64> {
    matches!(
        instruction.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    )
    .then(|| instruction.near_branch_target())
}

/// The registers a result may be returned in, as bits of the walk's live
/// set: RAX, RDX (the high half of a 128-bit result), XMM0 and XMM1 (a
/// floating-point or vector result), and ST0 (a `long double`).
const RAX: u8 = 1;
const RDX: u8 = 2;
const XMM0: u8 = 4;
const XMM1: u8 = 8;
const ST0: u8 = 16;
const LIVE_ALL: u8 = RAX | RDX | XMM0 | XMM1 | ST0;

/// The bit of a register the walk follows.
fn result_bit(register: Register) -> u8 {
    if register.is_st() {
        return ST0;
    }
    match register.full_register() {
        Register::RAX => RAX,
        Register::RDX => RDX,
        Register::ZMM0 => XMM0,
        Register::ZMM1 => XMM1,
        _ => 0,
    }
}

/// The bit a write of `register` clears: a write of the whole register, or
/// of its low 32 bits (which zero the rest), or of a whole vector register.
fn overwritten_bit(register: Register) -> u8 {
    match register {
        Register::RAX | Register::EAX => RAX,
        Register::RDX | Register::EDX => RDX,
        Register::XMM0 | Register::YMM0 | Register::ZMM0 => XMM0,
        Register::XMM1 | Register::YMM1 | Register::ZMM1 => XMM1,
        _ => 0,
    }
}

/// The result registers still live after one instruction; `None` when it
/// reads one of them, or may.
fn step(factory: &mut InstructionInfoFactory, instruction: &Instruction, live: u8) -> Option<u8> {
    let mnemonic = instruction.mnemonic();
    // A `nop` with a memory operand accesses nothing.
    if matches!(mnemonic, Mnemonic::Nop) {
        return Some(live);
    }
    // The system call number is in RAX; whatever `syscall` reads, it is a
    // use.
    if matches!(
        mnemonic,
        Mnemonic::Syscall | Mnemonic::Sysenter | Mnemonic::Int | Mnemonic::Into
    ) {
        return None;
    }
    let info = factory.info(instruction);
    let mut after = live;
    for used in info.used_registers() {
        if result_bit(used.register()) & live == 0 {
            continue;
        }
        match used.access() {
            OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                return None;
            }
            OpAccess::Write => after &= !overwritten_bit(used.register()),
            _ => {}
        }
    }
    Some(after)
}

/// The layer's change to a built function, before it is summarised:
/// when every caller in the image ignores the function's result
/// (`CalleeSource::unread_result`), its returns show no value. Returns the
/// evidence when it applied; nothing changes otherwise.
///
/// A function some return of which shows no value already, and whose tail
/// calls (if any) are its only other exits, is left to the layers before.
/// So is a function whose own prototype the image documents.
pub(crate) fn forget_unread_result_arch(
    ir: &FunctionIr,
    function: &mut Function,
    callees: &dyn CalleeSource,
    aarch64: bool,
) -> Option<UnreadResult> {
    let mut shows = false;
    for block in &function.blocks {
        match &block.term {
            Terminator::Return { values, .. } => {
                shows |= super::emit::returned(function, values).is_some();
            }
            Terminator::TailCall { .. } => shows = true,
            // An exit the function does not recover may return anything.
            Terminator::Unrecovered { .. } => return None,
            Terminator::IndirectJump { targets, .. } if targets.is_empty() => return None,
            _ => {}
        }
    }
    if !shows
        || callees
            .prototype(&Callee::Address(function.entry))
            .is_some()
    {
        return None;
    }
    let unread = callees.unread_result(function.entry)?;
    // A caller that returns while XMM0 / ST0 / V0..V3 still hold what the
    // function left there would hand on a floating-point result the function
    // made.
    if unread.float_handed_on && writes_float_result_arch(ir, aarch64) {
        return None;
    }
    // A jump to the entry must be the function's own.
    let own: HashSet<u64> = function.insns.iter().map(|insn| insn.address).collect();
    if !unread.jumps.iter().all(|jump| own.contains(jump)) {
        return None;
    }
    for block in &mut function.blocks {
        if let Terminator::Return { values, .. } = &mut block.term {
            values.retain(|(loc, _)| !matches!(loc, RetLoc::Integer(_) | RetLoc::Vector(_)));
        }
    }
    function.recount();
    Some(UnreadResult::clone(&unread))
}

/// Whether an instruction of the function writes XMM0 (or YMM0, ZMM0),
/// an x87 register, or AArch64 `v0`: where a floating-point result is
/// returned. An instruction whose bytes do not decode counts.
pub(crate) fn writes_float_result_arch(ir: &FunctionIr, aarch64: bool) -> bool {
    if !aarch64 {
        return ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(|insn| match crate::ir::decode_hex(insn.bytes.as_str()) {
                Some(bytes) => bytes_write_float(insn.address, &bytes),
                None => true,
            });
    }
    ir.blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .any(|insn| {
            insn.effects.iter().any(|effect| match effect {
                Effect::Call { .. } | Effect::AbiCall { .. } | Effect::Opaque { .. } => true,
                Effect::BoundedOpaque { registers, .. } => {
                    registers.iter().any(|root| root == "v0")
                }
                _ => {
                    super::ssa_build::effect_access_vars(effect, true).is_none_or(|(_, writes)| {
                        writes
                            .iter()
                            .any(|var| matches!(var, Variable::Register { root } if root == "v0"))
                    })
                }
            })
        })
}

/// Whether the instruction `bytes` at `address` decode to writes XMM0 (or
/// YMM0, ZMM0) or an x87 register, or push or pop the x87 stack; bytes
/// that do not decode count.
pub(crate) fn bytes_write_float(address: u64, bytes: &[u8]) -> bool {
    let mut decoder = Decoder::with_ip(64, bytes, address, DecoderOptions::NONE);
    let instruction = decoder.decode();
    if instruction.code() == Code::INVALID {
        return true;
    }
    // A push or pop of the x87 stack changes ST0 without naming it.
    if instruction.fpu_stack_increment_info().increment() != 0 {
        return true;
    }
    let mut factory = InstructionInfoFactory::new();
    factory
        .info(&instruction)
        .used_registers()
        .iter()
        .any(|used| {
            let register = used.register();
            (register.is_st() || register.full_register() == Register::ZMM0)
                && matches!(
                    used.access(),
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                )
        })
}

#[cfg(test)]
#[path = "return_uses_tests.rs"]
mod tests;

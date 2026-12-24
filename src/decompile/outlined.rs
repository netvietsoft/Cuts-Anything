//! Calls to code the compiler moved out of its functions (AArch64).
//!
//! LLVM's machine outliner finds an instruction sequence that repeats in a
//! program, moves it into a routine of its own and puts a `bl` to that
//! routine wherever the sequence stood. Such a routine is no function of
//! the calling convention. It runs in its caller's frame; it reads and
//! writes whatever registers, flags and stack slots the moved instructions
//! did, the registers the convention preserves among them; and its caller
//! goes on to read registers and flags that a call under the convention
//! leaves undefined. Read as a call it leaves those reads unknown, and what
//! it does to the caller's frame and preserved registers is not seen.
//!
//! A routine that is one run of instructions without a branch, a call or a
//! trap up to its `ret`, and that names the link register nowhere, does in
//! its caller exactly what its instructions would do standing in place of
//! the `bl`: the `bl` leaves the address after it in X30, the instructions
//! run, and `ret` continues at that address. Nothing is assumed, so
//! [`inline`] replaces such a call by the write of X30 and the instructions
//! the call runs, each lifted at its own address. That holds as well for a
//! run that moves the stack pointer (neither the `bl` nor the `ret` reads
//! or writes it): a prologue shared between functions that saves the
//! registers the convention preserves below the stack pointer and leaves it
//! there for the caller's frame, or the epilogue that restores them and
//! gives the frame back.
//!
//! The outliner also moves a sequence that ends in a call: the routine then
//! ends in a `b` to that call's function. Its run of instructions does in
//! the caller what it would do in place of the `bl`, as above, and the `b`
//! enters the function with the link the `bl` wrote and the stack pointer
//! the run left: what a `bl` to that function standing after the run does.
//! [`inline`] puts the routine's instructions before the call and has the
//! call go to that function. The call is the assumption any `bl` is; what
//! the routine does before it is no longer part of it. The function a
//! routine goes on in may be another routine, read the same way.
//!
//! A moved sequence with a call in its middle needs the link register over
//! that call, and the outliner gives the routine a frame for it: `str x30,
//! [sp, #-0x10]!` first, the sequence with its `bl`s, `ldr x30, [sp], #0x10`
//! last, then the `ret` or the `b`. The push and the pop do in the caller
//! what they do in the routine, and each `bl` between them is the call it
//! would be standing in the caller, sixteen bytes further down the stack.
//! What is assumed is what is assumed of any function that keeps its link
//! on the stack: that the pop finds what the push left. The instructions
//! between them are held to it: they name the stack pointer only as the
//! base of an operand sixteen bytes or more above it, or to take the
//! address of such a slot (a slot of the caller's frame), and a `bl` leaves
//! the routine for code that evidence does not say never returns. [`inline`]
//! reads such a routine like the others, with its calls as calls; a `b` it
//! ends in is read at its own address as the call of its function that
//! returns to the caller.
//!
//! The pipeline names a call by the address of its instruction (which
//! registers the call passes, what it hands back). A routine with a call of
//! its own is therefore read in place only in a function that reaches it
//! once: each of its calls then still stands once in the function. Where a
//! function reaches the routine more often, each of its calls stays a call.
//! (A store is named by its address only as one of a variadic function's
//! register saves, and that analysis takes no store whose address stands
//! twice: `xmm_results::aarch64_va_segments`.)
//!
//! A call that stays one shows nothing of what the routine does to its
//! caller. Where the routine's own code, or that of a routine it calls or
//! goes on in, writes memory or a register the convention preserves, what
//! the text shows after the call may be what the routine overwrote: the
//! function is partial for that call ([`unseen_writers`], [`report_kept`]).
//!
//! A leaf function that keeps the convention (a getter, a setter, a wrapper
//! that sets an argument and jumps on) has the same shape, and stays a
//! call: the call says more about the program than its body does. The
//! analysis records a routine ([`survey`]) only when its own code shows
//! that it is no such function, in one of four ways:
//!
//! - it returns, or jumps on, with the stack pointer moved, or set to what
//!   the instructions do not show to be the one it was entered with;
//! - it reads, before it writes it, a general register in which the
//!   convention passes nothing (X9 to X17, X19 to X29) or the flags: what it
//!   reads there is its caller's own state. After a call of its own, which
//!   leaves the others undefined, that is X19 to X29;
//! - it writes a register the convention has it preserve (X19 to X29, V8 to
//!   V15), and it has no frame to restore it from;
//! - it leaves, without reading it again, a value in a register or in the
//!   flags where the convention returns nothing (X4 to X17, V4 to V7, V16 to
//!   V31, NZCV): a function has no use for such a value, and only a caller
//!   that reads it there has. Before a `b` the registers that pass arguments
//!   are a function's to set, and X16 and X17 a veneer's: there the value is
//!   one left in X9 to X15, V16 to V31 or the flags. What the routine wrote
//!   before a call of its own was that call's to read.
//!
//! The record is evidence, not a gap: it marks nothing partial. A routine
//! that is recorded and whose instructions do not all lift exactly at the
//! decompiling profile's schema keeps its call.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use iced_x86::FlowControl;

use super::hir::{Function, Issue, IssueKind, MAX_ISSUES};
use crate::analysis::{AnalysisStatus, FunctionGraph, InstructionRecord};
use crate::image::Image;
use crate::ir::{
    BinaryOp, CallConvention, ControlTarget, Effect, FunctionIr, InstructionIr, LiftStatus,
    Location, RegisterSlice, Value,
};
use crate::ssa::Variable;

/// Prefix of the graph warning that lists, per callee that is an outlined
/// routine, the bytes of its instructions: those before its `ret`, or those
/// up to and with the `b` it ends in.
pub const OUTLINED_CALLEE_WARNING_PREFIX: &str = "outlined callee: ";

/// Instructions of one routine before its `ret` or `b`. The outliner's
/// routines are short (two instructions are the most common); the bound
/// keeps one routine within one warning
/// (`callee_effects::MAX_SUMMARY_WARNING_BYTES`).
pub(crate) const MAX_BODY_INSTRUCTIONS: usize = 48;

/// Distinct callees examined per function: the direct ones in address
/// order, then the functions the recorded routines call or go on in.
const MAX_CALLEES: usize = 256;

/// Routines read one after another at one call: each goes on in the next.
const MAX_CHAIN: usize = 8;

/// `ret` through X30.
const RET: u32 = 0xd65f_03c0;

/// `str x30, [sp, #-0x10]!`: the first instruction of a routine with calls
/// of its own.
const PUSH_LINK: u32 = 0xf81f_0ffe;

/// `ldr x30, [sp], #0x10`: the last instruction of such a routine before
/// its `ret` or `b`.
const POP_LINK: u32 = 0xf841_07fe;

/// Bytes [`PUSH_LINK`] takes from the stack pointer.
const FRAME_BYTES: u64 = 16;

/// Whether the analysis records `word` as an instruction that continues at
/// the next one and nowhere else: the decoder knows it, and it is no branch,
/// call, return or trap.
fn falls_through(word: u32) -> bool {
    crate::aarch64::decode(&word.to_le_bytes())
        .is_ok_and(|instruction| crate::aarch64::flow(&instruction) == Some(FlowControl::Next))
}

/// The destination of `word` at `address`, when it is `b`.
fn jump_destination(address: u64, word: u32) -> Option<u64> {
    if word & 0xfc00_0000 != 0x1400_0000 {
        return None;
    }
    let displacement = i64::from((word << 6) as i32 >> 4);
    Some(address.wrapping_add_signed(displacement))
}

/// The destination of `word` at `address`, when it is `bl`.
fn call_destination(address: u64, word: u32) -> Option<u64> {
    if word & 0xfc00_0000 != 0x9400_0000 {
        return None;
    }
    let displacement = i64::from((word << 6) as i32 >> 4);
    Some(address.wrapping_add_signed(displacement))
}

/// A record's words as the routine at `target` runs them: the instructions
/// that run in place, and the function it goes on in when the last word is
/// a `b`.
fn parts(target: u64, words: &[u32]) -> Option<(&[u32], Option<u64>)> {
    let (&last, run) = words.split_last()?;
    let address = target.checked_add(4 * run.len() as u64)?;
    Some(match jump_destination(address, last) {
        Some(destination) => (run, Some(destination)),
        None => (words, None),
    })
}

/// Recognises a short straight-line AArch64 Get-PC thunk (ending in `ret` or
/// passed as the words before `ret`) that returns its incoming link register
/// `X30` in general register `Xd` (`d < 18`), while leaving `SP`, `X29`, `X30`,
/// `NZCV` and every other general/vector register unchanged. Covers both
/// `mov xD, x30; ret` and balanced negative-stack frame save/reload thunks
/// (`sub sp, sp, #0x10; stp x29, x30, [sp]; ldr x0, [sp, #0x8]; ldp x29, x30,
/// [sp]; add sp, sp, #0x10; ret`).
pub(crate) fn aarch64_get_pc_thunk_dest(words_before_ret: &[u32]) -> Option<usize> {
    aarch64_get_pc_thunk_dest_impl(words_before_ret, false)
}

pub(crate) fn aarch64_framed_get_pc_thunk_dest(words_before_ret: &[u32]) -> Option<usize> {
    aarch64_get_pc_thunk_dest_impl(words_before_ret, true)
}

fn aarch64_get_pc_thunk_dest_impl(
    words_before_ret: &[u32],
    require_stack_frame: bool,
) -> Option<usize> {
    if words_before_ret.is_empty() || words_before_ret.len() > 8 {
        return None;
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SlotVal {
        Link,
        OrigX29,
    }
    let sign_extend = |val: u32, bits: u8| -> i64 {
        let shift = 64 - bits;
        ((val as i64) << shift) >> shift
    };
    let mut sp_delta: i64 = 0;
    let mut reg_is_link = [false; 31];
    reg_is_link[30] = true;
    let mut x29_is_orig = true;
    let mut clobbered: u32 = 0;
    let mut slots: BTreeMap<i64, SlotVal> = BTreeMap::new();

    let record_reg = |reg: usize,
                      is_link: bool,
                      is_x29: bool,
                      reg_is_link: &mut [bool; 31],
                      x29_is_orig: &mut bool,
                      clobbered: &mut u32|
     -> bool {
        if reg >= 31 {
            return false;
        }
        reg_is_link[reg] = is_link;
        if reg == 29 {
            *x29_is_orig = is_x29;
        } else if reg != 30 {
            *clobbered |= 1 << reg;
        }
        true
    };

    for &word in words_before_ret {
        // SUB sp, sp, #imm12 (unshifted)
        if (word & 0xffc0_03ff) == 0xd100_03ff {
            let imm = i64::from((word >> 10) & 0xfff);
            sp_delta = sp_delta.checked_sub(imm)?;
            if !(-256..=0).contains(&sp_delta) {
                return None;
            }
            continue;
        }
        // ADD sp, sp, #imm12 (unshifted)
        if (word & 0xffc0_03ff) == 0x9100_03ff {
            let imm = i64::from((word >> 10) & 0xfff);
            sp_delta = sp_delta.checked_add(imm)?;
            if !(-256..=0).contains(&sp_delta) {
                return None;
            }
            continue;
        }
        // MOV Xd, Xm (`ORR Xd, XZR, Xm`)
        if (word & 0xffe0_ffe0) == 0xaa00_03e0 {
            let rd = (word & 0x1f) as usize;
            let rm = ((word >> 16) & 0x1f) as usize;
            if rd >= 31 || rm >= 31 {
                return None;
            }
            let link = reg_is_link[rm];
            let orig29 = rm == 29 && x29_is_orig;
            if !record_reg(
                rd,
                link,
                orig29,
                &mut reg_is_link,
                &mut x29_is_orig,
                &mut clobbered,
            ) {
                return None;
            }
            continue;
        }
        // 64-bit STP Xt1, Xt2, [sp, #imm7*8] (signed offset `0xa900_03e0` or pre-index `0xa980_03e0`)
        if (word & 0xff40_03e0) == 0xa900_03e0 && ((word >> 5) & 0x1f) == 31 {
            let pre = (word & 0x0080_0000) != 0;
            let off = sign_extend((word >> 15) & 0x7f, 7) * 8;
            if pre {
                sp_delta = sp_delta.checked_add(off)?;
                if !(-256..=0).contains(&sp_delta) {
                    return None;
                }
            }
            let addr = if pre {
                sp_delta
            } else {
                sp_delta.checked_add(off)?
            };
            if addr >= 0 || addr + 8 >= 0 {
                return None;
            }
            let rt1 = (word & 0x1f) as usize;
            let rt2 = ((word >> 10) & 0x1f) as usize;
            for (t, slot_addr) in [(rt1, addr), (rt2, addr + 8)] {
                if t < 31 && reg_is_link[t] {
                    slots.insert(slot_addr, SlotVal::Link);
                } else if t == 29 && x29_is_orig {
                    slots.insert(slot_addr, SlotVal::OrigX29);
                } else {
                    return None;
                }
            }
            continue;
        }
        // 64-bit LDP Xt1, Xt2, [sp, #imm7*8] (signed offset `0xa940_03e0` or post-index `0xa8c0_03e0`)
        if ((word & 0xffc0_03e0) == 0xa940_03e0 || (word & 0xffc0_03e0) == 0xa8c0_03e0)
            && ((word >> 5) & 0x1f) == 31
        {
            let post = (word & 0xffc0_03e0) == 0xa8c0_03e0;
            let off = sign_extend((word >> 15) & 0x7f, 7) * 8;
            let addr = if post {
                sp_delta
            } else {
                sp_delta.checked_add(off)?
            };
            let rt1 = (word & 0x1f) as usize;
            let rt2 = ((word >> 10) & 0x1f) as usize;
            if rt1 == rt2 || rt1 >= 31 || rt2 >= 31 {
                return None;
            }
            for (t, slot_addr) in [(rt1, addr), (rt2, addr + 8)] {
                let sv = *slots.get(&slot_addr)?;
                if !record_reg(
                    t,
                    sv == SlotVal::Link,
                    sv == SlotVal::OrigX29,
                    &mut reg_is_link,
                    &mut x29_is_orig,
                    &mut clobbered,
                ) {
                    return None;
                }
            }
            if post {
                sp_delta = sp_delta.checked_add(off)?;
                if !(-256..=0).contains(&sp_delta) {
                    return None;
                }
            }
            continue;
        }
        // 64-bit STR Xt, [sp, #uimm12*8] (`0xf900_03e0`) or pre-index `STR Xt, [sp, #simm9]!` (`0xf800_0fe0`)
        if ((word & 0xffc0_03e0) == 0xf900_03e0 || (word & 0xffe0_0fe0) == 0xf800_0fe0)
            && ((word >> 5) & 0x1f) == 31
        {
            let pre = (word & 0xffe0_0fe0) == 0xf800_0fe0;
            let addr = if pre {
                let off = sign_extend((word >> 12) & 0x1ff, 9);
                sp_delta = sp_delta.checked_add(off)?;
                if !(-256..=0).contains(&sp_delta) {
                    return None;
                }
                sp_delta
            } else {
                let off = i64::from((word >> 10) & 0xfff) * 8;
                sp_delta.checked_add(off)?
            };
            if addr >= 0 {
                return None;
            }
            let rt = (word & 0x1f) as usize;
            if rt < 31 && reg_is_link[rt] {
                slots.insert(addr, SlotVal::Link);
            } else if rt == 29 && x29_is_orig {
                slots.insert(addr, SlotVal::OrigX29);
            } else {
                return None;
            }
            continue;
        }
        // 64-bit LDR Xt, [sp, #uimm12*8] (`0xf940_03e0`) or post-index `LDR Xt, [sp], #simm9` (`0xf840_07e0`)
        if ((word & 0xffc0_03e0) == 0xf940_03e0 || (word & 0xffe0_0fe0) == 0xf840_07e0)
            && ((word >> 5) & 0x1f) == 31
        {
            let post = (word & 0xffe0_0fe0) == 0xf840_07e0;
            let addr = if post {
                sp_delta
            } else {
                let off = i64::from((word >> 10) & 0xfff) * 8;
                sp_delta.checked_add(off)?
            };
            let rt = (word & 0x1f) as usize;
            let sv = *slots.get(&addr)?;
            if !record_reg(
                rt,
                sv == SlotVal::Link,
                sv == SlotVal::OrigX29,
                &mut reg_is_link,
                &mut x29_is_orig,
                &mut clobbered,
            ) {
                return None;
            }
            if post {
                let off = sign_extend((word >> 12) & 0x1ff, 9);
                sp_delta = sp_delta.checked_add(off)?;
                if !(-256..=0).contains(&sp_delta) {
                    return None;
                }
            }
            continue;
        }
        return None;
    }

    if sp_delta != 0
        || !reg_is_link[30]
        || !x29_is_orig
        || clobbered.count_ones() != 1
        || (require_stack_frame && slots.is_empty())
    {
        return None;
    }
    let rd = clobbered.trailing_zeros() as usize;
    (rd < 18 && reg_is_link[rd]).then_some(rd)
}
/// The words that record the routine at `target`: the instructions up to a
/// `ret`, or up to and with a `b` that leaves them for code of the image,
/// when each instruction before that [`falls_through`] and they are at
/// least one and at most [`MAX_BODY_INSTRUCTIONS`]. A routine that starts
/// with [`PUSH_LINK`] may also hold `bl`s to code of the image, up to the
/// [`POP_LINK`] that comes before its `ret` or `b`.
fn read(image: &Image, target: u64) -> Option<Vec<u32>> {
    if !target.is_multiple_of(4) {
        return None;
    }
    let bytes = image
        .read_code(target, 4 * (MAX_BODY_INSTRUCTIONS + 1))
        .ok()?;
    let mut words: Vec<u32> = Vec::new();
    for chunk in bytes.as_chunks::<4>().0 {
        let word = u32::from_le_bytes(*chunk);
        // The link register is on the stack from the push to the pop, and
        // the routine ends right after the pop.
        let pushed = words.first() == Some(&PUSH_LINK);
        let popped = pushed && words.len() > 1 && words.last() == Some(&POP_LINK);
        if word == RET {
            return (!words.is_empty() && pushed == popped).then_some(words);
        }
        let address = target.checked_add(4 * words.len() as u64)?;
        if let Some(destination) = jump_destination(address, word) {
            // A jump back into the run never leaves it.
            let leaves = destination < target || destination > address;
            if words.is_empty()
                || pushed != popped
                || !leaves
                || !image.is_executable_address(destination)
            {
                return None;
            }
            words.push(word);
            return Some(words);
        }
        if popped {
            return None;
        }
        match call_destination(address, word) {
            Some(callee) if pushed && image.is_executable_address(callee) => {}
            _ if falls_through(word) => {}
            _ => return None,
        }
        words.push(word);
    }
    None
}

fn is_register(variable: &Variable, name: &str) -> bool {
    matches!(variable, Variable::Register { root } if root == name)
}

/// The variables the instruction reads and those it writes, when every
/// effect is one whose whole meaning is in the state it reads and writes.
fn accesses(instruction: &InstructionIr) -> Option<(BTreeSet<Variable>, BTreeSet<Variable>)> {
    let mut reads = BTreeSet::new();
    let mut writes = BTreeSet::new();
    for effect in &instruction.effects {
        if !matches!(
            effect,
            Effect::Write { .. }
                | Effect::StorePair { .. }
                | Effect::StoreMemoryLanes { .. }
                | Effect::DiscardLoad { .. }
                | Effect::Aarch64Float { .. }
                | Effect::Aarch64VectorFloat { .. }
                | Effect::Aarch64FloatFixed { .. }
                | Effect::Aarch64Bti { .. }
                | Effect::Flags { .. }
                | Effect::Nop
                | Effect::Aarch64Divide { .. }
                | Effect::Aarch64ConditionalCompare { .. }
                | Effect::Aarch64CompareAndSwap { .. }
                | Effect::Aarch64StoreExclusive { .. }
                | Effect::Aarch64ReverseBits { .. }
        ) && !matches!(effect, Effect::Aarch64System { op, .. } if !op.is_call())
        {
            return None;
        }
        // A scalar floating-point write does not count as a read of the
        // register it merges into. A write of an Advanced SIMD intrinsic
        // has no answer by those rules, and one by the builder's own.
        let (read, written) = super::ssa_build::effect_access_vars(effect, true)
            .or_else(|| super::ssa_build::write_access_vars(effect))?;
        reads.extend(read);
        writes.extend(written);
    }
    Some((reads, writes))
}

/// Whether the instruction, lifted exactly, does in a caller what it does
/// in the routine: it continues at the next instruction and names the link
/// register nowhere. A write of the stack pointer is one of the caller's:
/// neither the `bl` nor the `ret` reads or writes it.
fn runs_in_place(instruction: &InstructionIr) -> Option<(BTreeSet<Variable>, BTreeSet<Variable>)> {
    if instruction.status != LiftStatus::Exact {
        return None;
    }
    let (reads, writes) = accesses(instruction)?;
    let link = reads
        .iter()
        .chain(&writes)
        .any(|variable| is_register(variable, "x30"));
    (!link).then_some((reads, writes))
}

/// Whether `value` reads the whole stack pointer.
fn reads_stack_pointer(value: &Value) -> bool {
    matches!(value, Value::Read { location } if matches!(
        location.as_ref(),
        Location::Register { slice }
            if slice.root.as_str() == "sp" && slice.low_bit == 0 && slice.bits == 64
    ))
}

/// What a write of `value` to the stack pointer adds to it, when it adds a
/// constant: a writeback of an address on the stack pointer (`stp x28, x27,
/// [sp, #-0x60]!`), or `add`/`sub sp, sp, #imm`.
fn stack_step(value: &Value) -> Option<i64> {
    match value {
        Value::Address { address, bits: 64 }
            if address.segment.is_none()
                && address.linear_bits.is_none()
                && address.index.is_none()
                && address.absolute.is_none()
                && address.address_bits == 64
                && address.base.as_ref().is_some_and(|base| {
                    base.root.as_str() == "sp" && base.low_bit == 0 && base.bits == 64
                }) =>
        {
            Some(address.displacement)
        }
        Value::Binary {
            op: op @ (BinaryOp::Add | BinaryOp::Subtract),
            left,
            right,
            bits: 64,
        } if reads_stack_pointer(left) => {
            let Value::Constant { value, bits: 64 } = right.as_ref() else {
                return None;
            };
            let amount = i64::try_from(*value).ok()?;
            Some(if matches!(op, BinaryOp::Add) {
                amount
            } else {
                -amount
            })
        }
        _ => None,
    }
}

/// What the instructions add to the stack pointer, when every write of it
/// adds a constant ([`stack_step`]); none when one sets it otherwise. A call
/// among them leaves it as it found it, as any call is taken to.
fn stack_change(lifted: &[Step]) -> Option<i64> {
    let mut change: i64 = 0;
    for (instruction, _, writes) in lifted {
        if !writes.iter().any(|variable| is_register(variable, "sp")) {
            continue;
        }
        for effect in &instruction.effects {
            let Effect::Write {
                destination: Location::Register { slice },
                value,
                ..
            } = effect
            else {
                continue;
            };
            if slice.root.as_str() != "sp" {
                continue;
            }
            if slice.low_bit != 0 || slice.bits != 64 {
                return None;
            }
            change = change.checked_add(stack_step(value)?)?;
        }
    }
    Some(change)
}

fn record(address: u64, word: u32) -> InstructionRecord {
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
        successors: Vec::new(),
        thumb_it: None,
        jump_table: None,
        go_call: None,
        pe_import: None,
        xbe_kernel_import: None,
    }
}

/// The `bl` or `b` of a routine at `address`, read as the call of `callee`
/// that leaves `link` in X30: what a `bl` is in a function of the
/// convention (`ir::lift_function_for_schema`).
fn call(address: u64, word: u32, callee: u64, link: u64) -> InstructionIr {
    InstructionIr {
        address,
        size: 4,
        bytes: record(address, word).bytes.as_str().into(),
        status: LiftStatus::Partial,
        effects: vec![Effect::AbiCall {
            target: ControlTarget::Direct { address: callee },
            convention: CallConvention::Aapcs64,
            link_address: Some(link),
            go_evidence: None,
        }],
        pe_import: None,
    }
}

/// The function a routine's instruction calls, when it is a call of the
/// routine's own ([`call`]).
fn callee(instruction: &InstructionIr) -> Option<u64> {
    match instruction.effects.as_slice() {
        [
            Effect::AbiCall {
                target: ControlTarget::Direct { address },
                ..
            },
        ] => Some(*address),
        _ => None,
    }
}

/// Counts, in the serialized form of an instruction's effects, the register
/// slices that name the stack pointer (`named`) and, of those, the bases of
/// operands [`FRAME_BYTES`] or more above it without an index (`above`).
fn count_stack_names(value: &serde_json::Value, named: &mut usize, above: &mut usize) {
    match value {
        serde_json::Value::Object(map) => {
            if map.get("root").and_then(serde_json::Value::as_str) == Some("sp") {
                *named += 1;
            }
            if let (Some(base), Some(displacement)) = (
                map.get("base"),
                map.get("displacement").and_then(serde_json::Value::as_i64),
            ) {
                let on_stack = base.get("root").and_then(serde_json::Value::as_str) == Some("sp");
                let indexed = map.get("index").is_some_and(|index| !index.is_null());
                if on_stack && !indexed && displacement >= FRAME_BYTES as i64 {
                    *above += 1;
                }
            }
            for value in map.values() {
                count_stack_names(value, named, above);
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                count_stack_names(value, named, above);
            }
        }
        _ => {}
    }
}

/// `add xN, sp, #imm` with [`FRAME_BYTES`] or more: the address of a slot
/// of the caller's frame.
fn takes_caller_slot(instruction: &InstructionIr) -> bool {
    let [
        Effect::Write {
            destination: Location::Register { .. },
            value:
                Value::Binary {
                    op: BinaryOp::Add,
                    left,
                    right,
                    ..
                },
            ..
        },
    ] = instruction.effects.as_slice()
    else {
        return false;
    };
    let stack_pointer = matches!(
        left.as_ref(),
        Value::Read { location } if matches!(
            location.as_ref(),
            Location::Register { slice }
                if slice.root.as_str() == "sp" && slice.low_bit == 0 && slice.bits == 64
        )
    );
    stack_pointer
        && matches!(
            right.as_ref(),
            Value::Constant { value, .. } if (FRAME_BYTES..1 << 63).contains(value)
        )
}

/// Whether an instruction between the push and the pop, which reads
/// `reads`, keeps away from the bytes the push took: it names the stack
/// pointer only as the base of an operand [`FRAME_BYTES`] or more above it,
/// or to take the address of such a slot.
fn spares_frame(instruction: &InstructionIr, reads: &BTreeSet<Variable>) -> bool {
    let Ok(effects) = serde_json::to_value(&instruction.effects) else {
        return false;
    };
    let (mut named, mut above) = (0, 0);
    count_stack_names(&effects, &mut named, &mut above);
    if named == 0 {
        // No effect spells the stack pointer: none may read it unspelled.
        return !reads.iter().any(|variable| is_register(variable, "sp"));
    }
    named == above || (named == 1 && takes_caller_slot(instruction))
}

/// An instruction of a routine, lifted at its own address, with the
/// variables it reads and those it writes.
type Step = (InstructionIr, BTreeSet<Variable>, BTreeSet<Variable>);

/// The instructions of the routine at `target`, each lifted at its own
/// address as an instruction of `graph` is at `schema_version`, with what
/// each reads and writes; none when one of them does not [`runs_in_place`].
///
/// In a routine that starts with [`PUSH_LINK`] and ends with [`POP_LINK`]
/// those two are lifted as they stand, a `bl` between them to code outside
/// the routine is the [`call`] it makes (with nothing read or written
/// here), and every other instruction between them also [`spares_frame`].
fn lift(
    graph: &FunctionGraph,
    target: u64,
    words: &[u32],
    schema_version: u32,
) -> Option<Vec<Step>> {
    if words.is_empty() || words.len() > MAX_BODY_INSTRUCTIONS {
        return None;
    }
    if let Some(rd) = aarch64_framed_get_pc_thunk_dest(words) {
        let mov_word = 0xaa1e_03e0 | (rd as u32);
        let lifted =
            crate::ir::lift_aarch64_record(graph, &record(target, mov_word), schema_version);
        if lifted.status != LiftStatus::Exact {
            return None;
        }
        let (reads, writes) = accesses(&lifted)?;
        return Some(vec![(lifted, reads, writes)]);
    }
    let end = target.checked_add(4 * words.len() as u64)?;
    let framed = words[0] == PUSH_LINK;
    if framed && (words.len() < 3 || words[words.len() - 1] != POP_LINK) {
        return None;
    }
    words
        .iter()
        .enumerate()
        .map(|(index, &word)| {
            let address = target.checked_add(4 * index as u64)?;
            let between = framed && index > 0 && index + 1 < words.len();
            if between && let Some(callee) = call_destination(address, word) {
                // A `bl` to the next instruction reads the program counter,
                // and one into the routine does not leave it.
                return (callee < target || callee > end).then(|| {
                    (
                        call(address, word, callee, address + 4),
                        BTreeSet::new(),
                        BTreeSet::new(),
                    )
                });
            }
            // The record below says what the analysis says of an
            // instruction that does.
            if !falls_through(word) {
                return None;
            }
            let lifted =
                crate::ir::lift_aarch64_record(graph, &record(address, word), schema_version);
            if framed && !between {
                if lifted.status != LiftStatus::Exact {
                    return None;
                }
                let (reads, writes) = accesses(&lifted)?;
                return Some((lifted, reads, writes));
            }
            let (reads, writes) = runs_in_place(&lifted)?;
            if between && !spares_frame(&lifted, &reads) {
                return None;
            }
            Some((lifted, reads, writes))
        })
        .collect()
}

/// A general register by number, from its root.
fn general(root: &str) -> Option<u8> {
    root.strip_prefix('x')?
        .parse::<u8>()
        .ok()
        .filter(|number| *number < 31)
}

/// What an A64 instruction that continues at the next one writes, as
/// [`written`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Written {
    /// The general registers X0 to X30 it writes, one bit each.
    pub general: u32,
    /// Those of them that every write leaves with bits 63:32 clear: a write
    /// of the W register (which clears them), or of a value whose upper
    /// half is clear (`and x9, x8, #0x7`, `mov x8, #0x5`).
    pub upper_clear: u32,
    /// Whether it writes NZCV.
    pub flags: bool,
}

/// What the A64 instruction `word` at `address` writes: what [`accesses`]
/// finds in it lifted exactly, for an instruction that continues at the
/// next one. `None` for any other: a branch, a call, or an instruction
/// lifted in part. The jump-table analysis asks it of the instructions its
/// own decoding does not know.
pub(crate) fn written(word: u32, address: u64) -> Option<Written> {
    if !falls_through(word) {
        return None;
    }
    let lifted = crate::ir::lift_aarch64_word(word, address);
    if lifted.status != LiftStatus::Exact {
        return None;
    }
    let (_, writes) = accesses(&lifted)?;
    let mut result = Written {
        general: 0,
        upper_clear: 0,
        flags: false,
    };
    for variable in &writes {
        match variable {
            Variable::Register { root } => {
                if let Some(number) = general(root) {
                    result.general |= 1 << number;
                }
            }
            Variable::Nzcv | Variable::Flags => result.flags = true,
            _ => {}
        }
    }
    result.upper_clear = result.general;
    for effect in &lifted.effects {
        let (_, written) = super::ssa_build::effect_access_vars(effect, true)
            .or_else(|| super::ssa_build::write_access_vars(effect))?;
        for variable in &written {
            if let Variable::Register { root } = variable
                && let Some(number) = general(root)
                && !clears_upper(effect, root)
            {
                result.upper_clear &= !(1 << number);
            }
        }
    }
    Some(result)
}

/// Whether `effect`, which writes the general register `root`, leaves its
/// bits 63:32 clear.
fn clears_upper(effect: &Effect, root: &str) -> bool {
    match effect {
        Effect::Write {
            destination: Location::Register { slice },
            value,
            zero_extend_upper,
        } if slice.root.as_str() == root && slice.low_bit == 0 => {
            (slice.bits == 32 && *zero_extend_upper)
                || (slice.bits == 64 && upper_half_clear(value))
        }
        // A 32-bit division writes the W register.
        Effect::Aarch64Divide { destination, .. } if destination.root.as_str() == root => {
            destination.low_bit == 0 && destination.bits == 32
        }
        _ => false,
    }
}

/// Whether bits 63:32 of `value` are clear on every run.
fn upper_half_clear(value: &Value) -> bool {
    match value {
        Value::Constant { value, .. } => value >> 32 == 0,
        Value::Binary {
            op: BinaryOp::And,
            left,
            right,
            ..
        } => upper_half_clear(left) || upper_half_clear(right),
        _ => false,
    }
}

/// Whether the convention passes nothing in the variable: a read of it
/// before the routine writes it reads the caller's own state. The vector
/// registers are left out: a write of part of one counts as a read of it.
fn passes_nothing(variable: &Variable) -> bool {
    match variable {
        Variable::Nzcv => true,
        Variable::Register { root } => {
            general(root).is_some_and(|number| matches!(number, 9..=17 | 19..=29))
        }
        _ => false,
    }
}

/// Whether the convention has a function hand the variable back as it
/// received it.
fn preserved(variable: &Variable) -> bool {
    matches!(variable, Variable::Register { root }
        if general(root).is_some_and(|number| matches!(number, 19..=29))
            || crate::ir::aarch64_vector_index(root).is_some_and(|number| matches!(number, 8..=15)))
}

/// Whether the convention returns nothing in the variable. X0 to X3 and V0
/// to V3 may hold a result (AAPCS64 returns in X0 and X1 and in V0 to V3;
/// Swift's convention also in X2 and X3). X8 passes the address of a
/// result to a function, and returns nothing from it.
fn returns_nothing(variable: &Variable) -> bool {
    match variable {
        Variable::Nzcv => true,
        Variable::Register { root } => {
            general(root).is_some_and(|number| matches!(number, 4..=17))
                || crate::ir::aarch64_vector_index(root)
                    .is_some_and(|number| matches!(number, 4..=7 | 16..=31))
        }
        _ => false,
    }
}

/// Whether the convention neither passes nor returns anything in the
/// variable, and no veneer on the way to a function uses it: X9 to X15, V16
/// to V31 and the flags. A value a routine leaves there before it jumps on
/// is of no use to the function it jumps to.
fn carries_nothing(variable: &Variable) -> bool {
    match variable {
        Variable::Nzcv => true,
        Variable::Register { root } => {
            general(root).is_some_and(|number| matches!(number, 9..=15))
                || crate::ir::aarch64_vector_index(root)
                    .is_some_and(|number| matches!(number, 16..=31))
        }
        _ => false,
    }
}

/// Whether the routine's own code shows that it is no function of the
/// calling convention (see the module documentation). `continues` says
/// that it ends in a `b` to a function, not in a `ret`.
fn breaks_convention(lifted: &[Step], continues: bool) -> bool {
    // A function returns, and jumps on, with the stack pointer it was
    // entered with.
    if stack_change(lifted) != Some(0) {
        return true;
    }
    // By variable the routine wrote: whether an instruction after the last
    // write read it.
    let mut written: BTreeMap<&Variable, bool> = BTreeMap::new();
    // Whether a call of the routine's own came before. It leaves every
    // register the convention does not preserve undefined: what the
    // routine reads of its caller's after it is in X19 to X29.
    let mut called = false;
    for (instruction, reads, writes) in lifted {
        if callee(instruction).is_some() {
            // What the routine wrote before the call was the call's to read.
            written.clear();
            called = true;
            continue;
        }
        for variable in reads {
            match written.get_mut(variable) {
                Some(read) => *read = true,
                None if called => {
                    if matches!(variable, Variable::Register { root }
                        if general(root).is_some_and(|number| matches!(number, 19..=29)))
                    {
                        return true;
                    }
                }
                None if passes_nothing(variable) => return true,
                None => {}
            }
        }
        for variable in writes {
            if preserved(variable) {
                return true;
            }
            written.insert(variable, false);
        }
    }
    written.iter().any(|(variable, read)| {
        !read
            && if continues {
                carries_nothing(variable)
            } else {
                returns_nothing(variable)
            }
    })
}

/// The target of `bl`, from a record of four bytes.
fn bl_target(record: &InstructionRecord) -> Option<u64> {
    let mut bytes = [0u8; 4];
    if record.size != 4 || crate::ir::decode_hex_into(&record.bytes, &mut bytes) != Some(4) {
        return None;
    }
    call_destination(record.address, u32::from_le_bytes(bytes))
}

/// The outlined routines the calls of one function reach.
#[derive(Debug, Clone, Default)]
pub(crate) struct Survey {
    /// The record of each routine, by address.
    routines: BTreeMap<u64, Vec<String>>,
    /// The functions the recorded routines call, and those the routines
    /// that end in a `b` go on in: where their instructions are read in
    /// place, the function calls these.
    pub(crate) continuations: BTreeSet<u64>,
    /// The general registers X0 to X28 the recorded routines' instructions
    /// read or write, a bit each: where their instructions are read in
    /// place, the function names these.
    pub(crate) named: u32,
}

impl Survey {
    /// The warnings that record the routines.
    pub(crate) fn warnings(&self) -> Vec<String> {
        crate::callee_effects::warnings(OUTLINED_CALLEE_WARNING_PREFIX, &self.routines)
    }
}

/// The outlined routines among the direct callees of an AArch64 `graph`,
/// the functions those call and the functions they go on in (see the
/// module documentation), each with the bytes of its instructions. `graph`
/// must carry its format and schema. `never_returns` says of a function
/// that evidence shows a call of it does not return: a routine that calls
/// one is not recorded.
pub(crate) fn survey(
    image: &Image,
    graph: &FunctionGraph,
    never_returns: &dyn Fn(u64) -> bool,
) -> Survey {
    let mut survey = Survey::default();
    if !crate::aarch64::is_aarch64(&graph.architecture) {
        return survey;
    }
    let targets: BTreeSet<u64> = graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .filter(|record| record.flow == "call" && !record.successors.is_empty())
        .filter_map(bl_target)
        .filter(|target| image.is_executable_address(*target))
        .collect();
    let mut pending: VecDeque<u64> = targets.into_iter().collect();
    let mut examined = BTreeSet::new();
    while let Some(target) = pending.pop_front() {
        if examined.len() >= MAX_CALLEES {
            break;
        }
        if !examined.insert(target) {
            continue;
        }
        let Some(words) = read(image, target) else {
            continue;
        };
        let Some((run, continuation)) = parts(target, &words) else {
            continue;
        };
        // The schema the evidence is read at is the newest: a routine the
        // decompiling profile's schema lifts less of keeps its call.
        let Some(lifted) = lift(
            graph,
            target,
            run,
            crate::ir::AARCH64_PE_GAPS_IR_SCHEMA_VERSION,
        ) else {
            continue;
        };
        let is_get_pc_thunk =
            continuation.is_none() && aarch64_framed_get_pc_thunk_dest(run).is_some();
        if !is_get_pc_thunk && !breaks_convention(&lifted, continuation.is_some()) {
            continue;
        }
        let callees: Vec<u64> = lifted
            .iter()
            .filter_map(|(instruction, _, _)| callee(instruction))
            .collect();
        if callees.iter().any(|callee| never_returns(*callee)) {
            continue;
        }
        for (_, reads, writes) in &lifted {
            for variable in reads.iter().chain(writes) {
                if let Variable::Register { root } = variable
                    && let Some(number) = general(root).filter(|number| *number < 29)
                {
                    survey.named |= 1 << number;
                }
            }
        }
        survey.routines.insert(
            target,
            vec![
                words
                    .iter()
                    .flat_map(|word| word.to_le_bytes())
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
            ],
        );
        for destination in callees.into_iter().chain(continuation) {
            survey.continuations.insert(destination);
            pending.push_back(destination);
        }
    }
    survey
}

/// The routines a graph's warnings record, by address.
fn recorded(graph: &FunctionGraph) -> HashMap<u64, Vec<u32>> {
    graph
        .warnings
        .iter()
        .flat_map(|warning| {
            crate::callee_effects::parse_warning(OUTLINED_CALLEE_WARNING_PREFIX, warning)
        })
        .filter_map(|(target, words)| {
            let [hex] = words.as_slice() else {
                return None;
            };
            let bytes = crate::ir::decode_hex(hex)?;
            if bytes.is_empty() || bytes.len() % 4 != 0 {
                return None;
            }
            let words = bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|chunk| u32::from_le_bytes(*chunk))
                .collect();
            Some((target, words))
        })
        .collect()
}

/// A recorded routine as [`inline`] reads it in place of a call.
struct Routine {
    /// Its instructions before its `ret` or `b`, each lifted at its own
    /// address.
    instructions: Vec<InstructionIr>,
    /// How many of them are calls of its own.
    calls: usize,
    /// The function it goes on in, with the address and the word of the
    /// `b` that takes it there.
    continuation: Option<(u64, u64, u32)>,
    /// Whether it starts with [`PUSH_LINK`].
    framed: bool,
    /// Whether one of its instructions is a call: the pipeline names a call
    /// by its address, and it stands once in a function.
    once: bool,
}

/// The routine `words` record at `target`, lifted as an IR of
/// `schema_version` is. None when its instructions do not run in place, or
/// when it is [`Routine::once`] and lies where the function's `own`
/// instructions do: a call of it would stand a second time.
fn routine(
    graph: &FunctionGraph,
    target: u64,
    words: &[u32],
    schema_version: u32,
    own: &HashSet<u64>,
) -> Option<Routine> {
    let (run, continuation) = parts(target, words)?;
    let lifted = lift(graph, target, run, schema_version)?;
    let end = target.checked_add(4 * run.len() as u64)?;
    let calls = lifted
        .iter()
        .filter(|(instruction, _, _)| callee(instruction).is_some())
        .count();
    let once = calls > 0;
    if once
        && (target..=end)
            .step_by(4)
            .any(|address| own.contains(&address))
    {
        return None;
    }
    Some(Routine {
        instructions: lifted
            .into_iter()
            .map(|(instruction, _, _)| instruction)
            .collect(),
        calls,
        continuation: continuation.map(|destination| (destination, end, words[words.len() - 1])),
        framed: run[0] == PUSH_LINK,
        once,
    })
}

/// Read the routines `graph` records in place of the returning `bl`s of
/// `ir` that reach them, lifted as `ir` was. A `bl` to a routine that ends
/// in `ret` becomes the write of X30 the `bl` makes, with the routine's
/// instructions after it; a routine with calls of its own that ends in `b`
/// is read the same way, with that `b` last as the call of the function it
/// goes on in. A `bl` to a routine without calls that ends in `b` gets the
/// routine's instructions before it and calls the function the routine
/// goes on in, which is read the same way when it is a recorded routine
/// (at most [`MAX_CHAIN`] one after another). The calls of a routine read
/// in place are read in turn.
///
/// A routine with a call of its own is read in place only when the function
/// reaches it once (see the module documentation): where it reaches the
/// routine again, none of its calls is replaced. Returns how many times a
/// routine was read in place.
pub(crate) fn inline(graph: &FunctionGraph, ir: &mut FunctionIr) -> usize {
    if !crate::aarch64::is_aarch64(&graph.architecture) {
        return 0;
    }
    let routines = recorded(graph);
    if routines.is_empty() {
        return 0;
    }
    let own: HashSet<u64> = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .map(|instruction| instruction.address)
        .collect();
    let mut lifted = HashMap::new();
    // The routines whose calls stay. A reading that does not stand adds one
    // at least, and each is a recorded routine: the readings end.
    let mut kept = BTreeSet::new();
    loop {
        let mut read = ir.clone();
        let (count, repeated) =
            read_in_place(graph, &mut read, &routines, &own, &mut lifted, &kept);
        if repeated.is_empty() {
            if count > 0 {
                *ir = read;
            }
            return count;
        }
        kept.extend(repeated);
    }
}

/// One reading of [`inline`], which leaves the calls of the routines in
/// `kept`. Returns how many times a routine was read in place, and the
/// routines that are [`Routine::once`] and that the function reached again
/// after it read them in place: while there is one, the reading does not
/// stand.
fn read_in_place(
    graph: &FunctionGraph,
    ir: &mut FunctionIr,
    routines: &HashMap<u64, Vec<u32>>,
    own: &HashSet<u64>,
    lifted: &mut HashMap<u64, Option<Routine>>,
    kept: &BTreeSet<u64>,
) -> (usize, BTreeSet<u64>) {
    let schema_version = ir.schema_version;
    let mut replaced = 0;
    let mut continued = 0;
    // The instructions added that lift exactly, and the calls added.
    let mut exact = 0;
    let mut partial = 0;
    // The routines read in place so far that are read once at most.
    let mut read = BTreeSet::new();
    let mut repeated = BTreeSet::new();
    // What the builder bounds (`limits`): a function within its bounds
    // stays within them, and the calls that would take it past keep their
    // place.
    let mut instructions: usize = ir.blocks.iter().map(|block| block.instructions.len()).sum();
    let mut effects: usize = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .map(|instruction| instruction.effects.len())
        .sum();
    for block in &mut ir.blocks {
        let mut index = 0;
        // Routines read in place at the call at `index` so far.
        let mut chain = 0;
        while index < block.instructions.len() {
            let instruction = &block.instructions[index];
            let next = instruction
                .address
                .wrapping_add(u64::from(instruction.size));
            // A call the graph records without a successor does not return.
            let returns = index + 1 < block.instructions.len() || block.successors == [next];
            let target = match instruction.effects.as_slice() {
                [
                    Effect::AbiCall {
                        target: ControlTarget::Direct { address },
                        convention: CallConvention::Aapcs64,
                        link_address: Some(link),
                        go_evidence: None,
                    },
                ] if returns
                    && instruction.status == LiftStatus::Partial
                    && instruction.size == 4
                    && *link == next =>
                {
                    *address
                }
                _ => {
                    index += 1;
                    chain = 0;
                    continue;
                }
            };
            let routine = lifted.entry(target).or_insert_with(|| {
                routine(graph, target, routines.get(&target)?, schema_version, own)
            });
            let Some(routine) = routine.as_ref().filter(|_| !kept.contains(&target)) else {
                index += 1;
                chain = 0;
                continue;
            };
            // The `b` a routine with calls of its own ends in is one more
            // instruction, read as a call.
            let jump = routine.continuation.filter(|_| routine.framed);
            let count = routine.instructions.len() + usize::from(jump.is_some());
            let routine_effects = routine
                .instructions
                .iter()
                .map(|instruction| instruction.effects.len())
                .sum::<usize>()
                + usize::from(jump.is_some());
            if chain >= MAX_CHAIN
                || instructions + count > super::limits::MAX_INSTRUCTIONS
                || effects + routine_effects > super::limits::MAX_EFFECTS
            {
                index += 1;
                chain = 0;
                continue;
            }
            if routine.once && !read.insert(target) {
                repeated.insert(target);
                index += 1;
                chain = 0;
                continue;
            }
            instructions += count;
            effects += routine_effects;
            exact += routine.instructions.len() - routine.calls;
            partial += routine.calls + usize::from(jump.is_some());
            match routine.continuation {
                Some((destination, _, _)) if !routine.framed => {
                    // The call keeps its address and its link, and enters
                    // the function the routine jumps to.
                    block.instructions[index].effects = vec![Effect::AbiCall {
                        target: ControlTarget::Direct {
                            address: destination,
                        },
                        convention: CallConvention::Aapcs64,
                        link_address: Some(next),
                        go_evidence: None,
                    }];
                    block
                        .instructions
                        .splice(index..index, routine.instructions.iter().cloned());
                    // At the call again: its function may be a routine.
                    index += count;
                    chain += 1;
                    continued += 1;
                }
                _ => {
                    let site = &mut block.instructions[index];
                    site.status = LiftStatus::Exact;
                    site.effects = vec![Effect::Write {
                        destination: Location::Register {
                            slice: RegisterSlice {
                                root: "x30".into(),
                                low_bit: 0,
                                bits: 64,
                            },
                        },
                        value: Value::Constant {
                            value: next,
                            bits: 64,
                        },
                        zero_extend_upper: false,
                    }];
                    // The `b` enters its function with the link the `bl`
                    // wrote, which the pop restored.
                    let jump = jump
                        .map(|(destination, address, word)| call(address, word, destination, next));
                    block.instructions.splice(
                        index + 1..index + 1,
                        routine.instructions.iter().cloned().chain(jump),
                    );
                    // Past the write, and past the instructions of a routine
                    // that calls nothing; the calls of one that does are
                    // read in turn.
                    index += if routine.calls > 0 { 1 } else { 1 + count };
                    chain = 0;
                    replaced += 1;
                }
            }
        }
    }
    if replaced + continued > 0 {
        ir.exact_count += replaced + exact;
        ir.partial_count = (ir.partial_count + partial).saturating_sub(replaced);
        ir.status = if graph.status == AnalysisStatus::Complete
            && ir.partial_count == 0
            && ir.opaque_count == 0
        {
            AnalysisStatus::Complete
        } else {
            AnalysisStatus::Partial
        };
    }
    (replaced + continued, repeated)
}

/// The routines `graph` records whose call, where it stays a call, hides a
/// write from the function: one whose own instructions, lifted as an IR of
/// `schema_version` is, store to memory, write a register the convention
/// preserves (X19 to X29, V8 to V15) or leave the stack pointer moved
/// ([`stack_change`]), and one that calls or goes on in such a routine. A
/// call under the convention leaves those registers, the stack pointer and
/// the function's own frame as they were. The push of a routine with calls
/// of its own is no such store: it writes below the function's frame. A
/// routine that does not lift is counted: nothing says what it writes.
/// Sorted by address.
pub(crate) fn unseen_writers(graph: &FunctionGraph, schema_version: u32) -> Vec<u64> {
    if !crate::aarch64::is_aarch64(&graph.architecture) {
        return Vec::new();
    }
    let routines = recorded(graph);
    // By routine: whether it writes, and the recorded routines it calls or
    // goes on in.
    let mut writes: BTreeMap<u64, bool> = BTreeMap::new();
    let mut reaches: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for (&target, words) in &routines {
        let read = parts(target, words).and_then(|(run, continuation)| {
            Some((lift(graph, target, run, schema_version)?, continuation))
        });
        let Some((lifted, continuation)) = read else {
            writes.insert(target, true);
            continue;
        };
        let framed = words.first() == Some(&PUSH_LINK);
        let last = lifted.len() - 1;
        let own = lifted
            .iter()
            .enumerate()
            .filter(|(index, _)| !(framed && (*index == 0 || *index == last)))
            .any(|(_, (_, _, written))| {
                written
                    .iter()
                    .any(|variable| *variable == Variable::Memory || preserved(variable))
            });
        // A call under the convention also leaves the stack pointer as it
        // was, and what the function addresses on it after the call.
        let moves = stack_change(&lifted) != Some(0);
        writes.insert(target, own || moves);
        reaches.insert(
            target,
            lifted
                .iter()
                .filter_map(|(instruction, _, _)| callee(instruction))
                .chain(continuation)
                .filter(|next| routines.contains_key(next))
                .collect(),
        );
    }
    // What a routine reaches writes for it too. Each pass marks one more
    // routine at least, or is the last.
    loop {
        let more: Vec<u64> = reaches
            .iter()
            .filter(|(target, next)| {
                !writes[*target] && next.iter().any(|next| writes.get(next) == Some(&true))
            })
            .map(|(target, _)| *target)
            .collect();
        if more.is_empty() {
            break;
        }
        for target in more {
            writes.insert(target, true);
        }
    }
    writes
        .into_iter()
        .filter_map(|(target, writes)| writes.then_some(target))
        .collect()
}

/// Add to `function`, built from `ir`, an issue for each call of `ir` that
/// reaches one of `writers` ([`unseen_writers`], sorted) and after which the
/// function goes on.
pub(crate) fn report_kept(ir: &FunctionIr, writers: &[u64], function: &mut Function) {
    let mut added = false;
    for block in &ir.blocks {
        for (index, instruction) in block.instructions.iter().enumerate() {
            let Some(target) = callee(instruction) else {
                continue;
            };
            // After a call the graph records without a successor the
            // function reads nothing.
            let goes_on = index + 1 < block.instructions.len() || !block.successors.is_empty();
            if !goes_on || writers.binary_search(&target).is_err() {
                continue;
            }
            let issue = Issue {
                kind: IssueKind::OutlinedCallKept,
                address: Some(instruction.address),
            };
            if function.issues.contains(&issue) {
                continue;
            }
            if function.issues.len() < MAX_ISSUES {
                function.issues.push(issue);
                added = true;
            } else {
                function.omitted_issues += 1;
            }
        }
    }
    if added {
        function
            .issues
            .sort_by_key(|issue| (issue.kind, issue.address));
    }
}

#[cfg(test)]
#[path = "outlined_tests.rs"]
mod tests;

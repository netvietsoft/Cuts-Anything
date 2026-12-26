//! Stack canary checks of x86-64 code built with a stack protector.
//!
//! GCC and Clang (`-fstack-protector`) protect a frame on x86-64 System V
//! by copying the thread's guard word, which the ABI keeps at `fs:0x28`,
//! into a slot of the frame in the prologue, and comparing the slot with
//! the guard again before each return; a difference calls
//! `__stack_chk_fail`, which does not return. The comparison is a `cmp` or
//! `sub` (`xor` in older compilers) of the reloaded slot with a fresh load
//! of `fs:0x28`, whose result decides the branch and, after `sub` or
//! `xor`, stays in the register.
//!
//! The pass recognises that pairing and nothing else: one 64-bit store of
//! the 64-bit load of `fs_base + 0x28` into a frame slot that no other
//! store overlaps and whose address no value uses, and a comparison
//! (equality), subtraction or exclusive or of a 64-bit reload of exactly
//! that slot, in a block the store's block dominates (after the store in
//! its own block), with a load of `fs_base + 0x28`. Under one stated
//! assumption, that the canary is intact when it is checked (the frame
//! slot still holds what the prologue stored and the guard word did not
//! change), the comparison is known: equal. The pass replaces the
//! comparison by its constant and the subtraction or exclusive or by zero,
//! with an assumed basis; simplification then folds the branch to
//! `__stack_chk_fail` away and drops the loads nothing reads any more.
//! Nothing else changes: the store into the frame stays in the function
//! (the printer leaves it out of the text and says so, see `condense`),
//! and the IR and the SSA keep the check whole.
//!
//! A run in which the assumption fails (a write past a buffer of the
//! frame) is the run the protector stops; the text describes the others.
//! The native replay of the gate compares exactly those: a run whose
//! canary changed never completes in the original.
//!
//! Darwin keeps the guard in a variable of libSystem, `___stack_chk_guard`,
//! which code reaches through its `__got` entry: the guard is the 64-bit
//! load at the address the entry holds, and the frame slot is relative to
//! `sp` on AArch64. The use-types layer (`PassSet::USE_TYPES`) recognises
//! that form too, by the entry's binding (`LiteralSource::import_pointer`:
//! an unauthenticated bind of the slot to `___stack_chk_guard` of
//! `/usr/lib/libSystem.B.dylib`), under the same assumption and with the
//! same all-or-nothing rule, except that a read of the reloaded copy in a
//! block only the failing arm of a folded check reaches is no read: AArch64
//! keeps the copy in a register up to the call of `__stack_chk_fail`, whose
//! candidate arguments read it, and that block does not run under the
//! assumption. Earlier profiles keep the check in the text.
//!
//! Android (Bionic) keeps the guard in the thread's TLS block, at slot 5
//! (`TLS_SLOT_STACK_GUARD`): 0x28 past the thread pointer `tpidr_el0`,
//! which the code reads with `mrs` before each load. Elsewhere that word
//! may be a thread-local variable, so the use-types layer takes it for the
//! guard only where the check says so: every folded comparison decides a
//! branch whose other arm calls `__stack_chk_fail`, directly or after
//! jumps (`run_tls`). The assumption and the all-or-nothing rule are the
//! ones above, with Darwin's rule for readers where the check fails.

use super::calls::{Frame, entry_stack_offset};
use super::hir::{BlockId, Function, IntrinsicDef, Op, Pred, Target, Terminator, ValueId, VarId};
use super::literals::LiteralSource;
use super::origin::Basis;
use super::simplify;
use crate::ir::{Aarch64SystemOp, BinaryOp, Effect};
use crate::ssa::Variable;

/// The ABI's offset of the stack guard in the thread control block.
const GUARD_OFFSET: u128 = 0x28;
/// Copies of the guard into the frame a function may make for the pass to
/// look at it: a protected frame has one. With more, nothing is folded, so
/// that the work stays linear in the size of the function.
const MAX_GUARD_COPIES: usize = 4;
/// The AArch64 thread pointer, read by `mrs`, whose TLS block holds
/// Bionic's stack guard at `GUARD_OFFSET`.
const THREAD_POINTER: &str = "tpidr_el0";
/// Jumps followed from the failing arm of a check to the block that calls
/// `__stack_chk_fail`.
const MAX_FAILURE_JUMPS: usize = 4;

fn var_of(function: &Function, wanted: impl Fn(&Variable) -> bool) -> Option<VarId> {
    function
        .vars
        .iter()
        .position(|var| wanted(&var.variable))
        .and_then(|index| VarId::try_from(index).ok())
}

/// The variable of the `fs` segment base, when the function reads it.
fn fs_base(function: &Function) -> Option<VarId> {
    var_of(
        function,
        |variable| matches!(variable, Variable::SegmentBase { segment } if segment == "fs"),
    )
}

fn rsp(function: &Function) -> Option<VarId> {
    var_of(
        function,
        |variable| matches!(variable, Variable::Register { root } if root == "rsp"),
    )
}

/// The stack pointer of a function that reads Darwin's guard: `rsp`, or
/// AArch64's `sp`.
pub fn darwin_stack_pointer(function: &Function) -> Option<VarId> {
    rsp(function).or_else(|| aarch64_sp(function))
}

/// AArch64's stack pointer.
fn aarch64_sp(function: &Function) -> Option<VarId> {
    var_of(
        function,
        |variable| matches!(variable, Variable::Register { root } if root == "sp"),
    )
}

/// The AArch64 stack pointer `sp`, when the function names it.
pub fn aarch64_stack_pointer(function: &Function) -> Option<VarId> {
    var_of(
        function,
        |variable| matches!(variable, Variable::Register { root } if root == "sp"),
    )
}

/// Whether `id` is the result of `mrs xN, tpidr_el0` (`Aarch64SystemOp::ReadRegister`).
pub fn tpidr_el0_intrinsic(function: &Function, id: ValueId) -> Option<ValueId> {
    let value = function.values.get(id as usize)?;
    let Op::Result { of, index: 0 } = value.op else {
        return None;
    };
    let Op::Intrinsic { name, .. } = function.values.get(of as usize)?.op else {
        return None;
    };
    let IntrinsicDef::Effect { effect, .. } = function.intrinsics.get(name as usize)? else {
        return None;
    };
    matches!(
        effect.as_ref(),
        Effect::Aarch64System {
            op: Aarch64SystemOp::ReadRegister,
            name,
            ..
        } if name == "tpidr_el0"
    )
    .then_some(of)
}

/// Whether the function reads `tpidr_el0` anywhere (Android/Linux AArch64 TLS guard).
fn has_tpidr_el0(function: &Function) -> bool {
    function.intrinsics.iter().any(|def| {
        matches!(
            def,
            IntrinsicDef::Effect { effect, .. }
                if matches!(
                    effect.as_ref(),
                    Effect::Aarch64System {
                        op: Aarch64SystemOp::ReadRegister,
                        name,
                        ..
                    } if name == "tpidr_el0"
                )
        )
    })
}

/// Whether `id` is the 64-bit load of the Android/Linux AArch64 stack guard
/// at `*(uint64_t*)(tpidr_el0 + 0x28)`.
pub fn is_tpidr_el0_guard_load(function: &Function, id: ValueId) -> bool {
    tpidr_el0_guard_intrinsic(function, id).is_some()
}

/// If `id` is `*(uint64_t*)(__mrs_tpidr_el0() + 0x28)` (including when the
/// `tpidr_el0` base was spilled to a frame slot and reloaded, as Clang does in
/// larger functions), return the `Op::Intrinsic` value id of `mrs tpidr_el0`.
pub fn tpidr_el0_guard_intrinsic(function: &Function, id: ValueId) -> Option<ValueId> {
    let value = function.values.get(id as usize)?;
    let Op::Load { addr, .. } = value.op else {
        return None;
    };
    if value.bits != 64 {
        return None;
    }
    let Op::Bin(BinaryOp::Add, a, b) = function.value(addr).op else {
        return None;
    };
    let is_offset =
        |vid: ValueId| matches!(function.value(vid).op, Op::Const(c) if c == GUARD_OFFSET);
    if is_offset(b) {
        tpidr_el0_base(function, a, 0)
    } else if is_offset(a) {
        tpidr_el0_base(function, b, 0)
    } else {
        None
    }
}

/// Resolve a value that holds `tpidr_el0` directly or through a phi / spill slot.
fn tpidr_el0_base(function: &Function, id: ValueId, depth: u8) -> Option<ValueId> {
    if depth > 4 {
        return None;
    }
    if let Some(intr) = tpidr_el0_intrinsic(function, id) {
        return Some(intr);
    }
    match &function.values.get(id as usize)?.op {
        Op::Phi { inputs, .. } if !inputs.is_empty() && inputs.len() <= 8 => {
            let mut found = None;
            for &(_, input) in inputs.iter() {
                if input == id {
                    continue;
                }
                let intr = tpidr_el0_base(function, input, depth + 1)?;
                found = Some(intr);
            }
            found
        }
        Op::Load { addr, .. } => {
            // Clang sometimes spills `tpidr_el0` to a frame slot (`local_88 = v1`)
            // and reloads it before checking `*(local_88 + 0x28)`.
            let sp = aarch64_stack_pointer(function)?;
            let off = entry_stack_offset(function, *addr, sp)?;
            let mut store_intr = None;
            let mut count = 0usize;
            for v in &function.values {
                if let Op::Store {
                    addr: s_addr,
                    v: s_val,
                    ..
                } = v.op
                    && entry_stack_offset(function, s_addr, sp) == Some(off)
                {
                    count += 1;
                    store_intr = tpidr_el0_base(function, s_val, depth + 1);
                }
            }
            (count == 1).then_some(store_intr).flatten()
        }
        _ => None,
    }
}

/// Where a function finds the stack guard.
#[derive(Clone, Copy)]
enum Guard<'a> {
    /// At `fs_base + 0x28` (x86-64 System V).
    Fs(VarId),
    /// At `tpidr_el0 + 0x28` (Android Bionic / Linux glibc AArch64, Wave 9).
    TpidrEl0,
    /// At the address a `__got` entry bound to `___stack_chk_guard` holds
    /// (Darwin, the use-types layer).
    Darwin(&'a dyn LiteralSource),
    /// At `tpidr_el0 + 0x28` (Android, the use-types layer).
    Tls,
}

impl Guard<'_> {
    /// Whether `id` is the 64-bit load of the stack guard.
    fn loads(self, function: &Function, id: ValueId) -> bool {
        match self {
            Guard::Fs(fs) => guard_load(function, fs, id),
            Guard::TpidrEl0 => is_tpidr_el0_guard_load(function, id),
            Guard::Darwin(source) => darwin_guard_load(function, source, id),
            Guard::Tls => tls_guard_load(function, id),
        }
    }
}

/// Whether `id` is the 64-bit load at 0x28 past the thread pointer an
/// `mrs` of `tpidr_el0` read.
pub fn tls_guard_load(function: &Function, id: ValueId) -> bool {
    let Some(value) = function.values.get(id as usize) else {
        return false;
    };
    let Op::Load { addr, .. } = value.op else {
        return false;
    };
    if value.bits != 64 {
        return false;
    }
    let Op::Bin(BinaryOp::Add, a, b) = function.value(addr).op else {
        return false;
    };
    let is_offset =
        |id: ValueId| matches!(function.value(id).op, Op::Const(c) if c == GUARD_OFFSET);
    (thread_pointer(function, a) && is_offset(b)) || (is_offset(a) && thread_pointer(function, b))
}

/// Whether `id` is the value an `mrs` of `tpidr_el0` read.
pub fn thread_pointer(function: &Function, id: ValueId) -> bool {
    let Op::Result { of, index: 0 } = function.value(id).op else {
        return false;
    };
    let Op::Intrinsic {
        name: intrinsic, ..
    } = function.value(of).op
    else {
        return false;
    };
    matches!(
        function.intrinsics.get(intrinsic as usize),
        Some(IntrinsicDef::Effect { effect, .. }) if matches!(
            effect.as_ref(),
            Effect::Aarch64System { op: Aarch64SystemOp::ReadRegister, name, .. }
                if name == THREAD_POINTER
        )
    )
}

/// The TLS guard of an AArch64 function and its stack pointer, when the
/// function reads the thread pointer.
fn tls_guard_of(function: &Function) -> Option<(Guard<'static>, VarId)> {
    let sp = aarch64_sp(function)?;
    (0..function.values.len())
        .any(|id| thread_pointer(function, id as ValueId))
        .then_some((Guard::Tls, sp))
}

/// The guard source of `function` and its stack pointer: the `fs` form
/// when the function reads `fs`, else Android/Linux AArch64 `tpidr_el0`
/// under Wave 9, else Darwin's when `source` is given.
fn guard_of<'a>(
    function: &Function,
    source: Option<&'a dyn LiteralSource>,
) -> Option<(Guard<'a>, VarId)> {
    if let (Some(fs), Some(sp)) = (fs_base(function), rsp(function)) {
        return Some((Guard::Fs(fs), sp));
    }
    if function.wave9_native
        && has_tpidr_el0(function)
        && let Some(sp) = aarch64_stack_pointer(function)
    {
        return Some((Guard::TpidrEl0, sp));
    }
    Some((Guard::Darwin(source?), darwin_stack_pointer(function)?))
}

/// Whether `id` is the 64-bit load of the stack guard at `fs_base + 0x28`.
pub fn is_guard_load(function: &Function, id: ValueId) -> bool {
    let Some(fs) = fs_base(function) else {
        return false;
    };
    guard_load(function, fs, id)
}

/// Whether `id` is the 64-bit load of Darwin's stack guard: a load at the
/// address a 64-bit load of a constant slot gives, the slot a `__got` entry
/// the loader binds to `___stack_chk_guard` of libSystem.
pub fn darwin_guard_load(function: &Function, source: &dyn LiteralSource, id: ValueId) -> bool {
    let Some(value) = function.values.get(id as usize) else {
        return false;
    };
    let Op::Load { addr, .. } = value.op else {
        return false;
    };
    let pointer = function.value(addr);
    let Op::Load { addr: slot, .. } = pointer.op else {
        return false;
    };
    if value.bits != 64 || pointer.bits != 64 {
        return false;
    }
    let Op::Const(slot) = function.value(slot).op else {
        return false;
    };
    u64::try_from(slot.get())
        .ok()
        .and_then(|slot| source.import_pointer(slot))
        .is_some_and(|import| {
            import.raw == super::literals::DARWIN_STACK_GUARD
                && import.library.as_deref() == Some(super::darwin_stack_check::LIBSYSTEM)
        })
}

fn guard_load(function: &Function, fs: VarId, id: ValueId) -> bool {
    let Some(value) = function.values.get(id as usize) else {
        return false;
    };
    let Op::Load { addr, .. } = value.op else {
        return false;
    };
    if value.bits != 64 {
        return false;
    }
    let Op::Bin(BinaryOp::Add, a, b) = function.value(addr).op else {
        return false;
    };
    let is_fs = |id: ValueId| matches!(function.value(id).op, Op::LiveIn(var) if var == fs);
    let is_offset =
        |id: ValueId| matches!(function.value(id).op, Op::Const(c) if c == GUARD_OFFSET);
    (is_fs(a) && is_offset(b)) || (is_offset(a) && is_fs(b))
}

/// Frame slots, by entry-relative offset, that hold the stack guard: one
/// store of the guard there, no other store overlapping the slot, and no
/// value using an address in it.
pub fn guard_slots(function: &Function) -> Vec<(ValueId, i64)> {
    guard_slots_from(function, None)
}

/// As `guard_slots`; with `source` (the use-types layer) Darwin's guard is
/// one too.
pub fn guard_slots_from(
    function: &Function,
    source: Option<&dyn LiteralSource>,
) -> Vec<(ValueId, i64)> {
    let Some((guard, sp)) = guard_of(function, source) else {
        return Vec::new();
    };
    slots_of(function, guard, sp)
}

/// As `guard_slots`, for Bionic's guard at `tpidr_el0 + 0x28` (the
/// use-types layer), with the stack pointer the offsets are from.
pub fn tls_guard_slots(function: &Function) -> Option<(Vec<(ValueId, i64)>, VarId)> {
    let (guard, sp) = tls_guard_of(function)?;
    Some((slots_of(function, guard, sp), sp))
}

fn slots_of(function: &Function, guard: Guard<'_>, sp: VarId) -> Vec<(ValueId, i64)> {
    let mut slots: Vec<(ValueId, i64)> = Vec::new();
    for block in &function.blocks {
        for &id in &block.body {
            if let Op::Store { addr, v, .. } = function.value(id).op
                && guard.loads(function, v)
                && let Some(offset) = entry_stack_offset(function, addr, sp)
            {
                slots.push((id, offset));
            }
        }
    }
    if slots.is_empty() || slots.len() > MAX_GUARD_COPIES {
        return Vec::new();
    }
    let frame = Frame::new(function, sp);
    let overlaps =
        |a: i64, a_bytes: i64, b: i64| a < b.saturating_add(8) && b < a.saturating_add(a_bytes);
    slots.retain(|&(store, offset)| {
        !frame.escapes(offset)
            && function.values.iter().enumerate().all(|(id, value)| {
                let Op::Store { addr, v, .. } = value.op else {
                    return true;
                };
                id as ValueId == store
                    || entry_stack_offset(function, addr, sp).is_none_or(|other| {
                        !overlaps(other, i64::from(function.value(v).bits.div_ceil(8)), offset)
                    })
            })
    });
    // A slot stored twice is not one guard copy.
    let offsets: Vec<i64> = slots.iter().map(|&(_, offset)| offset).collect();
    slots.retain(|&(_, offset)| offsets.iter().filter(|&&o| o == offset).count() == 1);
    slots
}

/// Fold the canary checks of the function under the assumption that the
/// canary is intact. Returns whether anything changed.
pub fn run(function: &mut Function) -> bool {
    run_from(function, None)
}

/// The Wave 9 layer: fold Android/Linux AArch64 `tpidr_el0 + 0x28` stack
/// canary checks and allow dead `mrs tpidr_el0` intrinsics whose only uses
/// were canary loads to be eliminated by DCE/condense.
pub fn run_tpidr_el0(function: &mut Function) -> bool {
    if !function.wave9_native || !has_tpidr_el0(function) {
        return false;
    }
    let changed = run_from(function, None);
    if changed {
        // Clear `side_effect` on `tpidr_el0` system reads so once the folded
        // checks and quiet prologue store no longer use them, DCE drops the
        // `__mrs_tpidr_el0()` call cleanly.
        for def in &mut function.intrinsics {
            if let IntrinsicDef::Effect {
                effect,
                side_effect,
                ..
            } = def
                && matches!(
                    effect.as_ref(),
                    Effect::Aarch64System {
                        op: Aarch64SystemOp::ReadRegister,
                        name,
                        ..
                    } if name == "tpidr_el0"
                )
            {
                *side_effect = false;
            }
        }
    }
    changed
}
pub fn run_darwin(function: &mut Function, source: &dyn LiteralSource) -> bool {
    // A function that reads `fs` on x86-64 has the other guard, which
    // `run` folds where it always has.
    !(fs_base(function).is_some() && rsp(function).is_some()) && run_from(function, Some(source))
}

/// As `run`; with `source` (the use-types layer) the checks of Darwin's
/// guard are folded too.
pub fn run_from(function: &mut Function, source: Option<&dyn LiteralSource>) -> bool {
    let Some((guard, sp)) = guard_of(function, source) else {
        return false;
    };
    fold(function, guard, sp, None)
}

/// The use-types layer: fold the checks of Bionic's guard at
/// `tpidr_el0 + 0x28` in an AArch64 function that reads no other guard,
/// when each check fails into a call of `__stack_chk_fail` (`fails`: the
/// direct call target is that function). A fold sets
/// `Function::tls_canary`, without which the text keeps the guard's
/// stores: elsewhere that word may be a thread-local variable.
pub fn run_tls(function: &mut Function, fails: &dyn Fn(u64) -> bool) -> bool {
    if fs_base(function).is_some() {
        return false;
    }
    let Some((guard, sp)) = tls_guard_of(function) else {
        return false;
    };
    let folded = fold(function, guard, sp, Some(fails));
    if folded {
        function.tls_canary = true;
        free_thread_pointer_reads(function);
    }
    folded
}

/// Take the reads of the thread pointer for what they are, reads of a
/// register software keeps the thread's pointer in: one changes nothing,
/// and the simplification after the fold drops a read that the folded
/// checks alone used. An `mrs` of another system register may have an
/// effect and stays one, and so does every read in a function that writes
/// `tpidr_el0`.
fn free_thread_pointer_reads(function: &mut Function) {
    let thread_pointer = |effect: &Effect, wanted: fn(Aarch64SystemOp) -> bool| {
        matches!(effect, Effect::Aarch64System { op, name, .. }
            if wanted(*op) && name == THREAD_POINTER)
    };
    let written = function.intrinsics.iter().any(|def| {
        matches!(def, IntrinsicDef::Effect { effect, .. }
            if thread_pointer(effect, |op| op != Aarch64SystemOp::ReadRegister))
    });
    if written {
        return;
    }
    for def in &mut function.intrinsics {
        if let IntrinsicDef::Effect {
            effect,
            side_effect,
            ..
        } = def
            && thread_pointer(effect, |op| op == Aarch64SystemOp::ReadRegister)
        {
            *side_effect = false;
        }
    }
}

/// Fold the checks of `guard`, copied to frame slots relative to `sp`.
/// With `fails`, each check must fail into a call it accepts.
fn fold(
    function: &mut Function,
    guard: Guard<'_>,
    sp: VarId,
    fails: Option<&dyn Fn(u64) -> bool>,
) -> bool {
    let slots = slots_of(function, guard, sp);
    if slots.is_empty() {
        return false;
    }
    // Where each placed value is: block and position.
    let mut place: Vec<Option<(usize, usize)>> = vec![None; function.values.len()];
    for (index, block) in function.blocks.iter().enumerate() {
        for (position, &id) in block.body.iter().enumerate() {
            if let Some(slot) = place.get_mut(id as usize) {
                *slot = Some((index, position));
            }
        }
    }
    // The blocks each slot's store block dominates, along the immediate
    // dominators: each block is decided once per slot.
    let dominated: Vec<Vec<bool>> = slots
        .iter()
        .map(|&(store, _)| match place[store as usize] {
            Some((stored, _)) => dominated_by(function, stored),
            None => vec![false; function.blocks.len()],
        })
        .collect();
    // The reloads of a guard slot that the guard's store comes before on
    // every path, by value.
    let mut reloads = vec![false; function.values.len()];
    for (id, value) in function.values.iter().enumerate() {
        let Op::Load { addr, .. } = value.op else {
            continue;
        };
        reloads[id] = value.bits == 64
            && entry_stack_offset(function, addr, sp).is_some_and(|offset| {
                slots
                    .iter()
                    .zip(&dominated)
                    .any(|(&(store, at), dominated)| {
                        at == offset
                            && match (place[store as usize], place[id]) {
                                (Some((stored, before)), Some((loaded, after))) => {
                                    if stored == loaded {
                                        before < after
                                    } else {
                                        dominated[loaded]
                                    }
                                }
                                _ => false,
                            }
                    })
            });
    }
    let reload = |id: ValueId| reloads.get(id as usize).copied().unwrap_or(false);
    let pair = |a: ValueId, b: ValueId| {
        (reload(a) && guard.loads(function, b)) || (reload(b) && guard.loads(function, a))
    };
    let mut folded: Vec<(ValueId, u128)> = Vec::new();
    for block in &function.blocks {
        for &id in &block.body {
            match function.value(id).op {
                Op::Cmp {
                    pred: Pred::Eq,
                    a,
                    b,
                } if pair(a, b) => folded.push((id, 1)),
                Op::Cmp {
                    pred: Pred::Ne,
                    a,
                    b,
                } if pair(a, b) => folded.push((id, 0)),
                Op::Bin(BinaryOp::Subtract | BinaryOp::Xor, a, b) if pair(a, b) => {
                    folded.push((id, 0))
                }
                _ => {}
            }
        }
    }
    // All or nothing: a reload read by anything but a folded check keeps
    // every check, so that the text either shows the canary or says that
    // it rests on it.
    let mut reads_reload = false;
    let mut is_folded_value = vec![false; function.values.len()];
    for &(id, _) in &folded {
        is_folded_value[id as usize] = true;
    }
    let is_folded = |id: ValueId| is_folded_value[id as usize];
    // Darwin & Android AArch64 forms: a reader in a block that only the
    // failing arm of a folded check reaches is no reader, since the block
    // does not run under the assumption (AArch64 keeps the reload in a
    // register up to the call of `__stack_chk_fail`, whose candidate
    // arguments read it).
    let runs = match guard {
        Guard::Fs(_) => vec![true; function.blocks.len()],
        Guard::Darwin(_) | Guard::TpidrEl0 | Guard::Tls => blocks_that_run(function, &folded),
    };
    if let Some(fails) = fails
        && !checks_fail_into(function, &folded, fails)
    {
        return false;
    }
    for (index, block) in function.blocks.iter().enumerate() {
        if !runs[index] {
            continue;
        }
        for &id in block.phis.iter().chain(&block.body) {
            if is_folded(id) {
                continue;
            }
            function
                .value(id)
                .op
                .for_each_operand(|operand| reads_reload |= reload(operand));
        }
        block
            .term
            .for_each_operand(|operand| reads_reload |= reload(operand));
    }
    if folded.is_empty() || reads_reload {
        return false;
    }
    for &(id, constant) in &folded {
        let value = &mut function.values[id as usize];
        value.op = Op::constant(constant);
        value.basis = Basis::Assumed;
    }
    // A constant is a leaf: it leaves its block.
    for block in &mut function.blocks {
        block
            .body
            .retain(|&placed| !is_folded_value[placed as usize]);
    }
    function.recount();
    true
}

/// Whether each folded check (`folded`: the comparison and its constant)
/// decides a branch, and the arm of every branch on one that its constant
/// does not select calls a function `fails` accepts.
fn checks_fail_into(
    function: &Function,
    folded: &[(ValueId, u128)],
    fails: &dyn Fn(u64) -> bool,
) -> bool {
    let mut decided = vec![false; folded.len()];
    for block in &function.blocks {
        let Terminator::Branch { cond, then_, else_ } = &block.term else {
            continue;
        };
        let Some(index) = folded.iter().position(|(id, _)| id == cond) else {
            continue;
        };
        let failing = if folded[index].1 == 1 { *else_ } else { *then_ };
        if !calls_failure(function, failing, fails) {
            return false;
        }
        decided[index] = true;
    }
    decided.iter().all(|&decided| decided)
}

/// Whether `block`, or a block it reaches by jumps alone, calls a function
/// `fails` accepts, or tail-calls one.
fn calls_failure(function: &Function, mut block: BlockId, fails: &dyn Fn(u64) -> bool) -> bool {
    let accepted =
        |target: &Target| matches!(*target, Target::Direct { address } if fails(address));
    for _ in 0..=MAX_FAILURE_JUMPS {
        let Some(at) = function.blocks.get(block as usize) else {
            return false;
        };
        if at
            .body
            .iter()
            .any(|&id| matches!(&function.value(id).op, Op::Call(site) if accepted(&site.target)))
        {
            return true;
        }
        match &at.term {
            Terminator::TailCall { site, .. } => return accepted(&site.target),
            Terminator::Jump(next) => block = *next,
            _ => return false,
        }
    }
    false
}

/// The blocks some path from the entry reaches when each branch on a
/// folded check (`folded`: the comparison and its constant) takes the arm
/// its constant selects, as constant propagation will make it.
fn blocks_that_run(function: &Function, folded: &[(ValueId, u128)]) -> Vec<bool> {
    let mut runs = vec![false; function.blocks.len()];
    let mut pending = vec![0_usize];
    while let Some(index) = pending.pop() {
        let Some(block) = function.blocks.get(index) else {
            continue;
        };
        if std::mem::replace(&mut runs[index], true) {
            continue;
        }
        if let Terminator::Branch { cond, then_, else_ } = &block.term
            && let Some(&(_, constant)) = folded.iter().find(|(id, _)| id == cond)
        {
            pending.push(if constant == 1 { *then_ } else { *else_ } as usize);
            continue;
        }
        pending.extend(block.succs.iter().map(|&next| next as usize));
    }
    runs
}

/// Whether `root` dominates each block, following the immediate dominators
/// with each block decided once.
fn dominated_by(function: &Function, root: usize) -> Vec<bool> {
    let count = function.blocks.len();
    // `None` while undecided.
    let mut known: Vec<Option<bool>> = vec![None; count];
    if let Some(slot) = known.get_mut(root) {
        *slot = Some(true);
    }
    let mut path = Vec::new();
    for start in 0..count {
        let mut at = start;
        let answer = loop {
            if let Some(answer) = known[at] {
                break answer;
            }
            path.push(at);
            let up = function.blocks[at].idom as usize;
            // The entry (its own dominator), an unreachable block, or a
            // cycle in a malformed tree: not dominated.
            if up == at || up >= count || path.len() > count {
                break false;
            }
            at = up;
        };
        for block in path.drain(..) {
            known[block] = Some(answer);
        }
    }
    known
        .into_iter()
        .map(|answer| answer == Some(true))
        .collect()
}

/// Rounds of dead status removal and simplification at most.
const MAX_STATUS_ROUNDS: usize = 4;

/// `run` and the removal of dead floating-point status updates, then
/// simplification again when either changed something. `pending` asks for
/// the simplification anyway: the caller made constants nothing has
/// propagated yet (`run_darwin`, `sccp::fold_read_only`).
pub fn run_and_simplify(
    function: &mut Function,
    options: &simplify::Options,
    mut stats: simplify::Stats,
    pending: bool,
) -> simplify::Stats {
    if stats.limit.is_some() {
        return stats;
    }
    let canary = run(function);
    let mut status = super::condense_status::run(function) | super::condense_demand::run(function);
    if !(canary || status || pending) {
        return stats;
    }
    // Dropping a dead status update can leave the update before it dead
    // once simplification removed what only the first fed (a join of the
    // flags around a loop): a few rounds of both.
    for round in 0..MAX_STATUS_ROUNDS {
        if round > 0 {
            status = super::condense_status::run(function) | super::condense_demand::run(function);
            if !status {
                break;
            }
        }
        let again = simplify::run(
            function,
            &simplify::Options {
                work_budget: options.work_budget.saturating_sub(stats.work),
                ..options.clone()
            },
        );
        stats.values_after = again.values_after;
        stats.placed_after = again.placed_after;
        stats.rounds += again.rounds;
        stats.rewrites += again.rewrites;
        stats.forwards += again.forwards;
        stats.merged += again.merged;
        stats.constants += again.constants;
        stats.folded_branches += again.folded_branches;
        stats.removed_blocks += again.removed_blocks;
        stats.dead_values += again.dead_values;
        stats.eliminated_dead += again.eliminated_dead;
        stats.eliminated_forwarded += again.eliminated_forwarded;
        stats.eliminated_never_executed += again.eliminated_never_executed;
        if stats.fired.len() < again.fired.len() {
            stats.fired.resize(again.fired.len(), 0);
        }
        for (total, count) in stats.fired.iter_mut().zip(&again.fired) {
            *total += count;
        }
        stats.limit = again.limit;
        stats.work += again.work;
        if stats.limit.is_some() || !status {
            break;
        }
    }
    stats
}

#[cfg(test)]
#[path = "condense_canary_tests.rs"]
mod tests;

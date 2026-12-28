//! Floating-point results the pseudocode of a function under a C convention
//! does not show.
//!
//! The native pipeline observes the integer return register at a return and
//! the integer argument registers at a call. It observes no floating-point
//! register there, so a value a function leaves in the return register when
//! it returns, or in an argument register when it calls, is dead to the
//! pipeline and absent from the text unless something else the text shows
//! reads it. A function whose text leaves such a value out must not be
//! reported complete.
//!
//! [`FloatConvention`] names the registers for each convention this pass
//! knows: the Microsoft x64 convention (XMM0 returns, XMM0 to XMM3 are
//! arguments), the System V AMD64 convention (XMM0 returns, XMM0 to XMM7
//! are arguments), AAPCS64 (V0 returns, V0 to V7 are arguments), and Go's
//! register ABI (XMM0 or V0 returns, no positional argument this pass
//! reads).
//!
//! This pass works on the lifted IR alone. A definition of a floating-point
//! register is *shown* when, before the register is overwritten on some
//! path, an instruction reads it and writes memory, a general register, a
//! segment base or the flags, or reads it into another such definition that
//! is shown. A call shows none of its floating-point inputs. A definition
//! of an argument register that is not shown and reaches a call or a jump
//! out of the function is reported as a floating-point call argument; one
//! of the return register that reaches a return is reported as a
//! floating-point return value. A call ends the argument registers (each
//! of these conventions makes them all caller-saved): what they hold
//! afterwards is the callee's, and the text shows the call.
//!
//! Semantic row 74 renders such a value where it is needed: the builder
//! lists the register among a call's candidate arguments, or observes the
//! return register at a return, at exactly the places [`sites`] gives, and
//! call recovery and the printer show it under the convention's positional
//! rule (the Nth argument is in the Nth integer register or in the Nth
//! argument register). [`discharge`] then runs the analysis again with the
//! places the text shows counted as readers, and keeps the issue only for
//! a value the text still leaves out: an argument register the integer
//! register of the same position contends with, a value unknown on some
//! path, a vector, a return that also sets the integer return register for
//! nothing else.
//!
//! Row 83 renders only the return value of the System V AMD64, AAPCS64 and
//! Go conventions and reports the arguments it does not place: the first
//! two number their floating-point argument registers by value class, not
//! by argument position, and Go assigns its argument registers by its own
//! signature. Such a function keeps the floating-point argument issues and
//! is partial.
//!
//! Row 83 also observes two values no instruction of the function wrote:
//! the value the function received in its floating-point return register
//! and the value a call left there. Where such a value reaches a call, a
//! jump out of the function or a return, it is reported (and the function
//! is partial) unless the text shows it. The entry value is observed where
//! the function's own code can carry a floating-point value: it touches a
//! floating-point register, it leaves by a jump, its body is a return
//! alone, or it follows Go's register ABI. A call result is followed to a
//! return in a function that also only calls and returns; it is reported as
//! a call argument only where the function carries a floating-point value
//! itself, so an ordinary call-then-return wrapper is not given an argument
//! its call does not have. Go's register ABI reads no positional argument
//! register here, so a Go function's entry value and call result are
//! reported at returns only, never at a call or a jump. At a return that
//! shows an integer value (the integer return register holds a value the
//! function wrote or the text shows its call's result), the floating-point
//! register is not claimed as the return. [`excuse`] then keeps the report
//! of such an entry value or call result only where evidence says it is a
//! floating-point value the function returns or hands on: the function
//! read it; or, at a return, its callers do not rule it out; or, at a call
//! or a jump, it is the entry value of a function with floating-point
//! parameters or of a bare thunk, and the callee's prototype does not rule
//! it out.
//!
//! A value that reaches a call in an argument register is the argument of
//! that position when nothing read the register since it was written: the
//! function wrote it for the call. When an instruction did read it (into a
//! value that itself reaches the call), the register may equally hold a
//! temporary of that computation. [`Sites`] keeps the two apart, call
//! recovery shows the second kind only as an argument the callee may not
//! take, and only inside the argument list the first kind establishes;
//! otherwise it is shown where the value it fed is.
//!
//! The rule errs toward reporting. It reports a value the function leaves
//! in such a register without the convention requiring one there (a dead
//! temporary). It does not report a value the text shows for another reason
//! (a result that is also stored to memory), and it treats a write to a
//! general register or the flags as shown although the pipeline may drop it
//! when nothing reads it.

use std::collections::{BTreeMap, BTreeSet};

use super::calls::{ArgPlace, CallTable, Callee, CalleeSource, RecoveredCall, Source};
use super::hir::{
    Elimination, Fate, Function, Issue, IssueKind, MAX_ISSUES, Op, RetLoc, Terminator, ValueId,
};
use crate::ir::{CallConvention, ControlTarget, Effect, FunctionIr, InstructionIr};
use crate::ssa::{Read, Variable, effect_variables, simple_effect_variables};

/// The most floating-point argument registers any known convention has.
const MAX_ARGUMENTS: usize = 8;
/// Passes over the blocks before a fixed point is given up.
const MAX_PASSES: usize = 64;

/// The floating-point argument and return registers of a convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FloatConvention {
    /// XMM0 returns; XMM0 to XMM3 are the arguments 0 to 3.
    MicrosoftX64,
    /// XMM0 returns; XMM0 to XMM7 are the arguments 0 to 7.
    SysVAmd64,
    /// V0 returns; V0 to V7 are the arguments 0 to 7.
    Aapcs64,
    /// Go's register ABI on amd64: XMM0 is the first floating-point result
    /// register. Go assigns argument and result registers by class, not by
    /// position, so this pass reads no argument here.
    GoInternalAmd64,
    /// Go's register ABI on arm64: V0 is the first floating-point result
    /// register, with no positional argument reading.
    GoInternalArm64,
}

impl FloatConvention {
    /// The convention under which a call is made, when this pass knows its
    /// floating-point registers.
    pub(crate) const fn of(convention: CallConvention) -> Option<Self> {
        match convention {
            CallConvention::MicrosoftX64 => Some(Self::MicrosoftX64),
            CallConvention::SysvAmd64 => Some(Self::SysVAmd64),
            CallConvention::Aapcs64 => Some(Self::Aapcs64),
            CallConvention::GoInternalAmd64 => Some(Self::GoInternalAmd64),
            CallConvention::GoInternalArm64 => Some(Self::GoInternalArm64),
            _ => None,
        }
    }

    /// The argument registers in position order. Go's register ABI numbers
    /// its registers by value class, so it has none this pass reads.
    pub(crate) const fn argument_registers(self) -> &'static [&'static str] {
        match self {
            Self::MicrosoftX64 => &["xmm0", "xmm1", "xmm2", "xmm3"],
            Self::SysVAmd64 => &[
                "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
            ],
            Self::Aapcs64 => &["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"],
            Self::GoInternalAmd64 | Self::GoInternalArm64 => &[],
        }
    }

    /// The register a floating-point result is returned in.
    pub(crate) const fn return_register(self) -> &'static str {
        match self {
            Self::MicrosoftX64 | Self::SysVAmd64 | Self::GoInternalAmd64 => "xmm0",
            Self::Aapcs64 | Self::GoInternalArm64 => "v0",
        }
    }

    /// The general-purpose register the same convention returns an integer
    /// result in, which a return of the text may show instead.
    const fn integer_return_register(self) -> &'static str {
        match self {
            Self::MicrosoftX64 | Self::SysVAmd64 | Self::GoInternalAmd64 => "rax",
            Self::Aapcs64 | Self::GoInternalArm64 => "x0",
        }
    }

    /// The number of argument registers.
    const fn arguments(self) -> usize {
        self.argument_registers().len()
    }

    /// The argument position a register root names, if any.
    fn position(self, root: &str) -> Option<usize> {
        self.argument_registers()
            .iter()
            .position(|name| *name == root)
    }
}

/// The number of a floating-point register the convention passes an
/// argument in, by the register root.
pub(crate) fn argument_register(convention: FloatConvention, name: &str) -> Option<u8> {
    convention.position(name).map(|index| index as u8)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Floating-point roots read and written, whether the instruction also
    /// writes state the text shows, and whether it writes the integer
    /// return register.
    Plain {
        reads: u16,
        writes: u16,
        shown: bool,
        integer_written: bool,
    },
    /// A call, with the floating-point registers the text shows as its
    /// arguments.
    Call { shown: u16 },
    /// An instruction whose effect is unknown: nothing is said about it.
    Unknown,
}

/// Which values beyond the ones an instruction of the function wrote the
/// analysis observes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Observed {
    /// Only values an instruction wrote (rows 72 to 82). A call ends the
    /// argument registers: what they hold afterwards is the callee's.
    Definitions,
    /// Also the value the function receives in its floating-point return
    /// register and the value a call leaves there (row 83). These are the
    /// values that reach a call, a jump out of the function or a return
    /// without an instruction of the function having written them.
    ///
    /// The entry value of every other argument register is not observed:
    /// under these conventions an argument register a function never takes
    /// an argument from holds its caller's scratch, and reporting each of
    /// them at every call would claim arguments the function does not have.
    EntryAndResults,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Exit {
    Return,
    /// An unconditional jump out of the recovered blocks.
    Leave,
    Other,
}

fn float_bit(variable: &Variable, convention: FloatConvention) -> Option<u16> {
    let Variable::Register { root } = variable else {
        return None;
    };
    if let Some(index) = convention.position(root) {
        return Some(1 << index);
    }
    // The return register is bit 0 even where it is no argument register
    // (Go's register ABI): the forward pass keeps the value that reaches a
    // return in that bit.
    (root == convention.return_register()).then_some(1)
}

/// Whether a register root names a floating-point or vector register: the
/// XMM, YMM and ZMM registers of x86, the scalar views of an XMM register,
/// and the V registers of AArch64. A write to one this convention does not
/// track shows no tracked value and ends none; it is not a general-register
/// write that carries the tracked value into the text.
fn vector_register(root: &str) -> bool {
    const PREFIXES: [&str; 9] = ["xmm", "ymm", "zmm", "v", "q", "d", "s", "h", "b"];
    // The general registers, most of what is written, start with none of
    // the prefixes' first letters.
    if !matches!(
        root.as_bytes().first(),
        Some(b'x' | b'y' | b'z' | b'v' | b'q' | b'd' | b's' | b'h' | b'b')
    ) {
        return false;
    }
    PREFIXES.iter().any(|prefix| {
        root.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

/// MXCSR and FPSR are not shown state: an operation that only updates its
/// status flags shows nothing.
fn control_state(variable: &Variable) -> bool {
    matches!(variable, Variable::Register { root } if control_root(root))
}

/// [`control_state`] of a register by its root.
fn control_root(root: &str) -> bool {
    matches!(root.as_bytes().first(), Some(b'm' | b'f'))
        && (root == "mxcsr" || root == "mxcsr_status" || root == "fpsr" || root == "fpcr")
}

/// The register root a read or written variable names, if it is a register.
fn read_root<'a>(variable: &'a Read<'_>) -> Option<&'a str> {
    match variable {
        Read::Root(root) => Some(root),
        Read::Variable(Variable::Register { root }) => Some(root),
        Read::Variable(_) => None,
    }
}

/// [`float_bit`] of a read or written variable.
fn read_float_bit(variable: &Read<'_>, convention: FloatConvention) -> Option<u16> {
    let root = read_root(variable)?;
    // Every register a convention tracks starts with the first letter of
    // its return register, which most roots do not.
    let first = convention.return_register().as_bytes()[0];
    debug_assert!(
        convention
            .argument_registers()
            .iter()
            .all(|name| name.as_bytes()[0] == first)
    );
    if root.as_bytes().first() != Some(&first) {
        return None;
    }
    if let Some(index) = convention.position(root) {
        return Some(1 << index);
    }
    (root == convention.return_register()).then_some(1)
}

/// Whether one effect reads or writes a floating-point register the
/// convention passes or returns a value in. An effect whose instruction
/// analysis is unknown ([`Effect::Opaque`]) cannot hide such a value:
/// [`hidden`] treats it as clearing them.
fn effect_touches_float(effect: &Effect, convention: FloatConvention, schema_version: u32) -> bool {
    match effect {
        Effect::BoundedOpaque { registers, .. } => registers
            .iter()
            .any(|root| convention.position(root).is_some()),
        Effect::Opaque { .. } | Effect::Call { .. } | Effect::AbiCall { .. } => false,
        _ => effect_variables(effect, schema_version).is_some_and(|(reads, writes)| {
            reads
                .iter()
                .chain(&writes)
                .any(|variable| float_bit(variable, convention).is_some())
        }),
    }
}

/// Whether any of the instruction's effects from `from` on touches a
/// floating-point register the convention passes or returns a value in.
fn touches_from(
    instruction: &InstructionIr,
    from: usize,
    convention: FloatConvention,
    schema_version: u32,
) -> bool {
    instruction.effects[from..]
        .iter()
        .any(|effect| effect_touches_float(effect, convention, schema_version))
}

/// The step of one instruction, and whether any effect of it reads or
/// writes a floating-point register the convention passes or returns a
/// value in. An instruction whose effect is unknown hides such a value but
/// reads none: [`hidden`] treats it as clearing them.
fn step(
    instruction: &InstructionIr,
    schema_version: u32,
    rendered: &Sites,
    convention: FloatConvention,
) -> (Step, bool) {
    let (mut reads, mut writes, mut shown) = (0, 0, false);
    let mut touches = false;
    let mut integer_written = false;
    for (position, effect) in instruction.effects.iter().enumerate() {
        match effect {
            Effect::Call { .. } | Effect::AbiCall { .. } => {
                // The step stops at the call; an effect after it (not the
                // instruction's usual shape) can still touch a register.
                let step = Step::Call {
                    shown: u16::from(rendered.shown(instruction.address)),
                };
                touches |= touches_from(instruction, position + 1, convention, schema_version);
                return (step, touches);
            }
            Effect::Opaque { .. } => {
                touches |= touches_from(instruction, position + 1, convention, schema_version);
                return (Step::Unknown, touches);
            }
            Effect::BoundedOpaque { registers, .. } => {
                // The text shows `__opaque` and none of what it reads.
                for root in registers {
                    writes |= float_bit(&Variable::Register { root: root.clone() }, convention)
                        .unwrap_or(0);
                }
                touches |= registers
                    .iter()
                    .any(|root| convention.position(root).is_some());
            }
            _ => {
                // The effect's reads and writes, kept apart until the effect
                // is known to have an answer: an effect without one makes
                // the step unknown and adds nothing.
                let (mut effect_reads, mut effect_writes) = (0, 0);
                let (mut effect_shown, mut effect_integer) = (false, false);
                let mut on_read = |variable: Read<'_>| {
                    if let Some(bit) = read_float_bit(&variable, convention) {
                        effect_reads |= bit;
                    }
                };
                let mut on_write = |variable: Read<'_>| {
                    match read_float_bit(&variable, convention) {
                        Some(bit) => effect_writes |= bit,
                        // A write to another floating-point register shows
                        // no tracked value and ends none.
                        None if read_root(&variable).is_some_and(vector_register) => {}
                        None => {
                            effect_shown |= !match &variable {
                                Read::Root(root) => control_root(root),
                                Read::Variable(variable) => control_state(variable),
                            }
                        }
                    }
                    if read_root(&variable) == Some(convention.integer_return_register()) {
                        effect_integer = true;
                    }
                };
                // Writes, flags and branches, most of a function's effects, are
                // read without collecting their variables.
                let answered = match simple_effect_variables(
                    effect,
                    schema_version,
                    &mut on_read,
                    &mut on_write,
                ) {
                    Some(answered) => answered,
                    None => match effect_variables(effect, schema_version) {
                        Some((read, written)) => {
                            read.into_iter()
                                .for_each(|variable| on_read(Read::Variable(variable)));
                            written
                                .into_iter()
                                .for_each(|variable| on_write(Read::Variable(variable)));
                            true
                        }
                        None => false,
                    },
                };
                if !answered {
                    touches |= touches_from(instruction, position + 1, convention, schema_version);
                    return (Step::Unknown, touches);
                }
                reads |= effect_reads;
                writes |= effect_writes;
                shown |= effect_shown;
                integer_written |= effect_integer;
                // A register's bit is never zero, so the effect touches one
                // exactly when it read or wrote a bit.
                touches |= (effect_reads | effect_writes) != 0;
            }
        }
    }
    (
        Step::Plain {
            reads,
            writes,
            shown,
            integer_written,
        },
        touches,
    )
}

/// The registers whose current value something the text shows will read,
/// before the instruction, given those after it.
fn live_before(step: Step, after: u16, convention: FloatConvention) -> u16 {
    match step {
        Step::Plain {
            reads,
            writes,
            shown,
            ..
        } => {
            let result_shown = shown || writes & after != 0;
            (after & !writes) | if result_shown { reads } else { 0 }
        }
        Step::Call { shown } => {
            // Every argument register of these conventions is caller-saved.
            let volatile = (1u16 << convention.arguments()) - 1;
            (after & !volatile) | shown
        }
        Step::Unknown => after,
    }
}

/// One place that needs a value the text does not show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hidden {
    pub kind: IssueKind,
    /// The instruction that left the value (the earliest, where paths
    /// with different ones meet).
    pub definition: u64,
    /// The call, the jump out of the function or the return.
    pub site: u64,
    /// The argument register's position, 0 to 7.
    pub register: u8,
    /// An instruction read the register between the one that left the
    /// value and the place: the value may be a temporary of a computation.
    pub read: bool,
    /// Where the value came from, on the paths that bring it to the place:
    /// [`WRITTEN`], [`ENTRY`] and [`RESULT`] bits.
    pub origins: u8,
}

/// [`Hidden::origins`]: an instruction of the function wrote the value.
pub(crate) const WRITTEN: u8 = 1;
/// [`Hidden::origins`]: the value the function received in the register.
pub(crate) const ENTRY: u8 = 2;
/// [`Hidden::origins`]: the value a call left in the return register.
pub(crate) const RESULT: u8 = 4;

/// The places of a function that need a floating-point value its text
/// would not show: what the builder observes there under semantic row 74.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sites {
    /// A call or a jump out of the function, by its address, with the
    /// argument registers (bit N for position N) that hold such a value
    /// nothing has read since it was written: written for the call.
    pub arguments: BTreeMap<u64, u8>,
    /// The same for a value an instruction has read since: an argument or
    /// a temporary.
    pub spare: BTreeMap<u64, u8>,
    /// The return instructions the return register reaches with such a
    /// value.
    pub returns: BTreeSet<u64>,
}

impl Sites {
    pub const NONE: Self = Self {
        arguments: BTreeMap::new(),
        spare: BTreeMap::new(),
        returns: BTreeSet::new(),
    };

    pub fn is_empty(&self) -> bool {
        self.arguments.is_empty() && self.spare.is_empty() && self.returns.is_empty()
    }

    /// The XMM registers listed for the call or jump at `address`, of
    /// either kind.
    pub fn shown(&self, address: u64) -> u8 {
        self.arguments.get(&address).copied().unwrap_or(0)
            | self.spare.get(&address).copied().unwrap_or(0)
    }

    fn insert(&mut self, hidden: &Hidden) {
        match hidden.kind {
            IssueKind::FloatReturnNotRendered => {
                self.returns.insert(hidden.site);
            }
            _ if hidden.read => *self.spare.entry(hidden.site).or_default() |= 1 << hidden.register,
            _ => *self.arguments.entry(hidden.site).or_default() |= 1 << hidden.register,
        }
    }
}

/// [`hidden`] by place. A register that some path brings to a call unread
/// and another read is listed as read.
#[cfg(test)]
pub(crate) fn sites(ir: &FunctionIr, convention: FloatConvention) -> Sites {
    sites_from(&hidden(ir, &Sites::NONE, convention, Observed::Definitions))
}

/// [`sites`] over an analysis already computed with [`Sites::NONE`].
pub(crate) fn sites_from(entries: &[Hidden]) -> Sites {
    let mut sites = Sites::default();
    for entry in entries {
        sites.insert(entry);
    }
    for (address, read) in &sites.spare {
        if let Some(unread) = sites.arguments.get_mut(address) {
            *unread &= !read;
        }
    }
    sites.arguments.retain(|_, mask| *mask != 0);
    sites
}

/// [`sites_from`] with the arguments left out: only the returns a
/// convention's floating-point value reaches unshown. Semantic row 83
/// renders those values where the positional argument rule does not hold.
pub(crate) fn return_sites_from(entries: &[Hidden]) -> Sites {
    let mut sites = sites_from(entries);
    sites.arguments.clear();
    sites.spare.clear();
    sites
}

/// The places whose value the text of a recovered function shows: an
/// argument register among the displayed arguments of a call, and the
/// return register as the value a return statement shows.
pub(crate) fn rendered(
    function: &Function,
    calls: &CallTable,
    convention: FloatConvention,
) -> Sites {
    let mut sites = Sites::default();
    for call in &calls.calls {
        let Some(insn) = function.insns.get(call.instruction as usize) else {
            continue;
        };
        for arg in call.displayed_arguments() {
            if let ArgPlace::Register(var) = arg.place
                && arg.float.is_some()
                && let Some(register) = argument_register(convention, &function.var_name(var))
            {
                *sites.arguments.entry(insn.address).or_default() |= 1 << register;
            }
        }
    }
    for block in &function.blocks {
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        if block.insn_count == 0 || super::emit::float_returned(function, values).is_none() {
            continue;
        }
        // The return statement stands for the block's last instruction.
        let last = block.first_insn + block.insn_count - 1;
        if let Some(insn) = function.insns.get(last as usize) {
            sites.returns.insert(insn.address);
        }
    }
    sites
}

/// Whether `value` is the integer result a call left: a call's result, or
/// the simplification result of one.
fn returned_call_result(function: &Function, value: ValueId) -> bool {
    match &function.value(value).op {
        Op::CallResult { .. } => true,
        Op::Result { of, .. } => matches!(function.value(*of).op, Op::CallResult { .. }),
        _ => false,
    }
}

fn returned_int_expr_depth(function: &Function, value: ValueId, depth: u8) -> bool {
    if depth > 4 {
        return false;
    }
    if returned_call_result(function, value) {
        return true;
    }
    match &function.value(value).op {
        Op::Ext { v, .. } => returned_int_expr_depth(function, *v, depth + 1),
        Op::Phi { inputs, .. } if inputs.len() <= 32 => {
            let mut any = false;
            for &(_, input) in inputs {
                if input == value {
                    continue;
                }
                any = true;
                if !returned_int_expr_depth(function, input, depth + 1)
                    && super::calls::leftover(function, input, true)
                {
                    return false;
                }
            }
            any
        }
        _ => false,
    }
}

fn returned_int_expr(function: &Function, value: ValueId, use_types: bool) -> bool {
    if !use_types {
        returned_call_result(function, value)
    } else {
        returned_int_expr_depth(function, value, 0)
    }
}

fn aapcs64_concrete_int_return_depth(
    function: &Function,
    value: ValueId,
    depth: u8,
) -> Option<bool> {
    if depth > 4 {
        return None;
    }
    if !super::calls::leftover(function, value, true) {
        return Some(true);
    }
    if returned_call_result(function, value) {
        return Some(false);
    }
    match &function.value(value).op {
        Op::Ext { v, .. } => aapcs64_concrete_int_return_depth(function, *v, depth + 1),
        Op::Phi { inputs, .. } if inputs.len() <= 32 => {
            let mut any = false;
            let mut any_concrete = false;
            for &(_, input) in inputs {
                if input == value {
                    continue;
                }
                any = true;
                let concrete = aapcs64_concrete_int_return_depth(function, input, depth + 1)?;
                any_concrete |= concrete;
            }
            (any && any_concrete).then_some(true)
        }
        _ => None,
    }
}

fn aapcs64_concrete_int_return(function: &Function, value: ValueId) -> bool {
    matches!(
        aapcs64_concrete_int_return_depth(function, value, 0),
        Some(true)
    )
}

fn value_is_x8_sret_base(
    function: &Function,
    id: ValueId,
    x8_var: super::hir::VarId,
    depth: u8,
) -> bool {
    if depth > 3 {
        return false;
    }
    match &function.value(id).op {
        Op::LiveIn(v) => *v == x8_var,
        Op::Bin(crate::ir::BinaryOp::Add, a, b) => {
            (value_is_x8_sret_base(function, *a, x8_var, depth + 1)
                && matches!(function.value(*b).op, Op::Const(_)))
                || (value_is_x8_sret_base(function, *b, x8_var, depth + 1)
                    && matches!(function.value(*a).op, Op::Const(_)))
        }
        Op::Bin(crate::ir::BinaryOp::Subtract, a, b) => {
            value_is_x8_sret_base(function, *a, x8_var, depth + 1)
                && matches!(function.value(*b).op, Op::Const(_))
        }
        _ => false,
    }
}

fn aarch64_x8_sret_buffer(function: &Function) -> bool {
    let Some(x8_idx) = function
        .vars
        .iter()
        .position(|v| matches!(&v.variable, Variable::Register { root } if root == "x8"))
    else {
        return false;
    };
    let x8_var = x8_idx as super::hir::VarId;
    for block in &function.blocks {
        match &block.term {
            Terminator::IndirectJump { target, .. }
                if value_is_x8_sret_base(function, *target, x8_var, 0) =>
            {
                return false;
            }
            Terminator::TailCall { site, .. } => {
                if let super::hir::Target::Indirect { value } = site.target
                    && value_is_x8_sret_base(function, value, x8_var, 0)
                {
                    return false;
                }
            }
            _ => {}
        }
    }
    for value in &function.values {
        if let Op::Call(site) = &value.op
            && let super::hir::Target::Indirect { value: tgt } = site.target
            && value_is_x8_sret_base(function, tgt, x8_var, 0)
        {
            return false;
        }
    }
    function.values.iter().any(|value| {
        matches!(value.op, Op::Store { addr, .. } if value_is_x8_sret_base(function, addr, x8_var, 0))
    })
}

fn is_aarch64_fp_root(root: &str) -> bool {
    root.strip_prefix('v')
        .and_then(|s| s.parse::<u8>().ok())
        .is_some_and(|n| n < 32)
}

fn ir_value_reads_scalar_fp(value: &crate::ir::Value) -> bool {
    use crate::ir::Value;
    match value {
        Value::Read { location } => matches!(
            location.as_ref(),
            crate::ir::Location::Register { slice } if is_aarch64_fp_root(&slice.root) && slice.bits < 128
        ),
        Value::Extend { value, .. }
        | Value::ByteSwap { value, .. }
        | Value::CountLeadingZeros { value, .. }
        | Value::RepeatLane { value, .. }
        | Value::PackedShiftLeft { value, .. } => ir_value_reads_scalar_fp(value),
        Value::Binary { left, right, .. }
        | Value::PackedBinary { left, right, .. }
        | Value::MultiplyHigh { left, right, .. }
        | Value::MipsDivide { left, right, .. }
        | Value::Arm32Add8Ge { left, right } => {
            ir_value_reads_scalar_fp(left) || ir_value_reads_scalar_fp(right)
        }
        Value::Arm32Select8 { left, right, ge } => {
            ir_value_reads_scalar_fp(left)
                || ir_value_reads_scalar_fp(right)
                || ir_value_reads_scalar_fp(ge)
        }
        Value::Aarch64Intrinsic { operands, .. } => operands.iter().any(ir_value_reads_scalar_fp),
        Value::Select {
            condition,
            when_true,
            when_false,
            ..
        } => {
            let cond_fp = matches!(
                condition,
                crate::ir::SelectCondition::Compare { operands, .. }
                    if ir_value_reads_scalar_fp(&operands[0]) || ir_value_reads_scalar_fp(&operands[1])
            );
            cond_fp || ir_value_reads_scalar_fp(when_true) || ir_value_reads_scalar_fp(when_false)
        }
        Value::ReadMemoryLanes { .. }
        | Value::Constant { .. }
        | Value::Address { .. }
        | Value::Aarch64Aes { .. } => false,
    }
}

fn ir_only_128bit_simd_scratch(
    ir: &FunctionIr,
    float_parameter: bool,
    pass_through: bool,
    kept: &[Hidden],
) -> bool {
    if float_parameter
        || pass_through
        || kept
            .iter()
            .any(|h| h.kind == IssueKind::FloatReturnNotRendered && (h.origins & WRITTEN) != 0)
    {
        return false;
    }
    let mut saw_128bit_store = false;
    for block in &ir.blocks {
        for insn in &block.instructions {
            for effect in &insn.effects {
                match effect {
                    Effect::Aarch64Float { .. }
                    | Effect::Aarch64FloatFixed { .. }
                    | Effect::Aarch64VectorFloat { .. }
                    | Effect::X86Float { .. } => return false,
                    Effect::Write {
                        destination, value, ..
                    } => {
                        match destination {
                            crate::ir::Location::Register { slice }
                                if is_aarch64_fp_root(&slice.root) && slice.bits < 128 =>
                            {
                                return false;
                            }
                            crate::ir::Location::Memory { bits: 128, .. } => {
                                saw_128bit_store = true;
                            }
                            _ => {}
                        }
                        if ir_value_reads_scalar_fp(value) {
                            return false;
                        }
                    }
                    Effect::StorePair {
                        element_bits,
                        first,
                        second,
                        ..
                    } => {
                        if ir_value_reads_scalar_fp(first) || ir_value_reads_scalar_fp(second) {
                            return false;
                        }
                        if *element_bits == 128 {
                            saw_128bit_store = true;
                        }
                    }
                    Effect::StoreMemoryLanes {
                        lane_bits, values, ..
                    } => {
                        if values.iter().any(ir_value_reads_scalar_fp) {
                            return false;
                        }
                        if usize::from(*lane_bits).saturating_mul(values.len()) == 128 {
                            saw_128bit_store = true;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    saw_128bit_store
}

/// Drop the floating-point issues of the places the recovered text shows
/// (see [`rendered`]). `function` carries the issues [`report`] gave it
/// from the same `ir`; `hidden_none` is [`hidden`] over that `ir` with
/// [`Sites::NONE`]. Returns the entries of `hidden_none` whose issues stay,
/// or `None` when which issues the function carries is not known.
pub(crate) fn discharge(
    ir: &FunctionIr,
    function: &mut Function,
    calls: &CallTable,
    convention: FloatConvention,
    observed: Observed,
    hidden_none: &[Hidden],
    use_types: bool,
) -> Option<Vec<Hidden>> {
    // Issues that did not fit were only counted: which ones is not known.
    if function.omitted_issues > 0 {
        return None;
    }
    let shown = rendered(function, calls, convention);
    // The returns whose text shows an integer value: the emitter's own
    // contention rule (`emit::returned_at`) chose it over the
    // floating-point register, so the floating-point value is not the
    // function's result and its issue is not kept.
    let integer_returns: BTreeSet<u64> = function
        .blocks
        .iter()
        .filter_map(|block| {
            let Terminator::Return { values, .. } = &block.term else {
                return None;
            };
            let (loc, value) = super::emit::returned_at(function, values)?;
            if !matches!(loc, RetLoc::Integer(_)) || !returned_int_expr(function, value, use_types)
            {
                return None;
            }
            let last = block.first_insn + block.insn_count.checked_sub(1)?;
            Some(function.insns.get(last as usize)?.address)
        })
        .collect();
    if shown.is_empty() && integer_returns.is_empty() {
        return Some(hidden_none.to_vec());
    }
    // A place the text shows needs nothing more. A register an
    // instruction read before the place may hold a temporary: it needs
    // nothing more either once the value is shown through what read it,
    // which the analysis finds with the shown places counted as readers.
    // A register nothing read was written for its place, and keeps its
    // issue until that place shows it.
    // Even with no place shown, the read-before-use merge needs the
    // analysis: a call-argument issue for a register an instruction read
    // is dropped only when the value reaches the place through what read
    // it. (An empty `shown` is `Sites::NONE`, already analyzed.)
    let still: BTreeSet<(u64, u8)> = if shown.is_empty() {
        hidden_none
            .iter()
            .map(|entry| (entry.site, entry.register))
            .collect()
    } else {
        hidden_inner(ir, &shown, convention, observed, use_types)
            .iter()
            .map(|entry| (entry.site, entry.register))
            .collect()
    };
    // A register call recovery found ambiguous (`calls::ambiguous_floats`)
    // keeps its issue: the text shows the integer register of its position.
    let withheld: BTreeSet<(u64, u8)> = calls
        .calls
        .iter()
        .filter_map(|call| Some((function.insns.get(call.instruction as usize)?, call)))
        .flat_map(|(insn, call)| {
            (0..convention.arguments() as u8)
                .filter(move |register| call.float_withheld & (1 << register) != 0)
                .map(move |register| (insn.address, register))
        })
        .collect();
    let kept: Vec<Hidden> = hidden_none
        .iter()
        .filter(|entry| match entry.kind {
            IssueKind::FloatReturnNotRendered => {
                !shown.returns.contains(&entry.site) && !integer_returns.contains(&entry.site)
            }
            _ => {
                withheld.contains(&(entry.site, entry.register))
                    || (shown.shown(entry.site) & (1 << entry.register) == 0
                        && !(entry.read && !still.contains(&(entry.site, entry.register))))
            }
        })
        .copied()
        .collect();
    let remaining: Vec<Issue> = kept
        .iter()
        .map(|entry| Issue {
            kind: entry.kind,
            address: Some(entry.definition),
        })
        .collect();
    function.issues.retain(|issue| {
        !matches!(
            issue.kind,
            IssueKind::FloatReturnNotRendered | IssueKind::FloatCallArgumentNotRendered
        ) || remaining.contains(issue)
    });
    Some(kept)
}

/// Drop the row-83 issues of values the function never touched and that
/// the evidence says are no floating-point value it returns or passes.
///
/// [`hidden`] observes, under [`Observed::EntryAndResults`], two values no
/// instruction of the function wrote: what it received in XMM0/V0 and what
/// a call left there. Under System V AMD64 and AAPCS64 that register is
/// both the first floating-point argument and the return register, so in an
/// integer-only function it holds the caller's or a callee's scratch, and
/// reporting it at every call, tail jump and return would make almost every
/// function partial. Such a value keeps its issue only where there is
/// evidence that it is a floating-point value the text leaves out. A value
/// an instruction wrote is never dropped here, and neither is one an
/// instruction read on the way to the place (the function used it as a
/// floating-point value).
///
/// At a return that shows no integer value (`hidden` reports none where the
/// integer return register holds a value the function wrote or a call's
/// result), the function hands on what XMM0/V0 holds. Its own code does not
/// say whether that is its result (`double f(double x) { g = 1; return x;
/// }`) or nothing, so only its callers rule it out: every caller in the
/// image overwrites the result registers, XMM0 included, before reading
/// them, and none returns while XMM0 may still hold the value
/// ([`CalleeSource::unread_result`]). The image-wide caller index reads
/// x86-64 code only: an AArch64 function gets no answer and keeps the
/// issue.
///
/// At a call or a tail jump:
///
/// - a call's result that nothing read is no evidence of an argument: what
///   a callee returns in XMM0/V0 and the next call takes without the
///   function touching it is not claimed (as for row 74);
/// - the entry value is the function's first floating-point argument handed
///   on only where the function shows that it has floating-point arguments:
///   its signature lists a floating-point parameter (it reads the entry
///   value of a floating-point argument register), or it is a pass-through,
///   whose body is a return or a jump alone and writes nothing (a lone
///   `ret`, a thunk such as a PLT stub), so that what it received reaches
///   the jump's target unchanged. A function that computes the arguments of
///   a tail jump without touching a floating-point register is treated as
///   its call-then-return form already is;
/// - a kept entry value is still ruled out, for a pass-through, when the
///   text shows the call's argument list as unknown (`?`, see `emit_text`):
///   it does not claim that the arguments it shows are all there are;
/// - the entry value of a register thunk ([`register_thunk`]) is ruled
///   out: from row 83 its text prints its tail call with the comment that
///   every register, floating-point included, passes through unchanged
///   ([`thunk_note`]), which states exactly what the thunk does with its
///   floating-point argument registers, whatever its callee takes;
/// - any value, whatever its origin and whether or not an instruction read
///   it, is ruled out at a call or a tail jump whose callee's declared
///   prototype has only integer-class parameters (integers, pointers,
///   enums) and is not variadic: such a callee takes no argument in a
///   floating-point register, so the call has no floating-point argument
///   for the text to leave out.
///
/// Go's register ABI is left as [`hidden`] reports it: a Go function shows
/// no integer result in its place, so a call's result there is the
/// function's result in either class.
#[allow(clippy::too_many_arguments)]
pub(crate) fn excuse(
    ir: &FunctionIr,
    function: &mut Function,
    calls: &CallTable,
    convention: FloatConvention,
    kept: &[Hidden],
    float_parameter: bool,
    callees: &dyn CalleeSource,
    explicit_call_arguments: bool,
    use_types: bool,
) {
    let untouched = |entry: &Hidden| entry.origins & WRITTEN == 0 && !entry.read;
    if !matches!(
        convention,
        FloatConvention::SysVAmd64 | FloatConvention::Aapcs64
    ) || kept.is_empty()
        || (!use_types
            && !kept.iter().any(|entry| {
                untouched(entry) || entry.kind == IssueKind::FloatCallArgumentNotRendered
            }))
    {
        return;
    }
    // The text names a register thunk as one only at its tail call.
    let thunk = register_thunk(ir)
        && function
            .blocks
            .iter()
            .any(|block| matches!(block.term, Terminator::TailCall { .. }));
    // Beside instructions such as `endbr64` and `nop`, a pass-through's
    // body is its return or its jump.
    let pass_through = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .all(|instruction| {
            matches!(
                step(instruction, ir.schema_version, &Sites::NONE, convention).0,
                Step::Plain {
                    writes: 0,
                    shown: false,
                    ..
                }
            )
        });
    let call_at = |site: u64| {
        calls.calls.iter().find(|call| {
            function
                .insns
                .get(call.instruction as usize)
                .is_some_and(|insn| insn.address == site)
        })
    };
    let jni_indirect = if use_types
        && calls.calls.iter().any(|call| {
            call.kind == super::calls::CalleeKind::Indirect
                && call.inferred.as_deref() == Some("jni_table")
        }) {
        super::calls::jni_indirect_calls(function, callees)
    } else {
        Default::default()
    };
    let jni_direct_sig = |call: &RecoveredCall| {
        if call.arity == Source::Prototype || call.kind == super::calls::CalleeKind::Indirect {
            return None;
        }
        call.target
            .and_then(|t| callees.jni_registered_method(t))
            .or_else(|| {
                callee_symbol_name(function, call, callees)
                    .as_deref()
                    .and_then(super::library_types::jni::signature_for_symbol)
                    .map(std::sync::Arc::new)
            })
    };
    let aarch64_hint_ret_stub = convention == FloatConvention::Aapcs64
        && ir.blocks.len() == 1
        && ir.blocks[0].successors.is_empty()
        && (1..=4).contains(&ir.blocks[0].instructions.len())
        && ir.blocks[0].instructions[..ir.blocks[0].instructions.len() - 1]
            .iter()
            .all(|insn| {
                matches!(
                    insn.effects.as_slice(),
                    [Effect::Nop | Effect::Aarch64Bti { .. }]
                )
            })
        && matches!(
            ir.blocks[0]
                .instructions
                .last()
                .map(|insn| insn.effects.as_slice()),
            Some([Effect::RegisterReturn { .. } | Effect::Return { .. }])
        );
    let own_raw = use_types
        .then(|| callees.raw_name(function.entry))
        .flatten();
    let own_fallback_name = if own_raw.is_some() || !use_types {
        None
    } else {
        callees.defined_name(function.entry)
    };
    let own_sym = own_raw.as_deref().or(own_fallback_name.as_deref());
    let own_sym_info = own_sym.map(symbol_float_info);
    let own_jni = use_types
        .then(|| callees.jni_registered_method(function.entry))
        .flatten();
    let (own_proto_zero_floats, own_proto_non_float) = if use_types {
        callees
            .prototype(&Callee::Address(function.entry))
            .filter(|p| {
                p.row != super::calls::DECLARED_ROW && !super::library_types::is_entry_row(p.row)
            })
            .and_then(|p| super::protos::by_row_id(super::protos::RowId(p.row)))
            .filter(|row| !row.is_unprototyped())
            .map_or((false, false), |row| {
                let non_float_ret = row
                    .result_kinds(super::abi::DataModel::Lp64)
                    .iter()
                    .all(|kind| matches!(kind, super::abi::ParamKind::Integer { .. }));
                let zero_floats = !row.is_variadic()
                    && row
                        .param_kinds(super::abi::DataModel::Lp64)
                        .iter()
                        .all(|kind| matches!(kind, super::abi::ParamKind::Integer { .. }));
                (zero_floats, non_float_ret)
            })
    } else {
        (false, false)
    };
    let aarch64_x8_sret =
        use_types && convention == FloatConvention::Aapcs64 && aarch64_x8_sret_buffer(function);
    let own_non_float_return = use_types
        && (aarch64_hint_ret_stub
            || aarch64_x8_sret
            || callees.is_void_elf_lifecycle(function.entry)
            || own_jni.as_ref().is_some_and(|sig| sig.returns_non_float())
            || own_sym_info.is_some_and(|(_, non_float_ret)| non_float_ret)
            || own_proto_non_float);
    let own_takes_zero_floats = use_types
        && (aarch64_hint_ret_stub
            || callees.is_void_elf_lifecycle(function.entry)
            || own_jni.as_ref().and_then(|sig| sig.float_param_count()) == Some(0)
            || own_sym_info.is_some_and(|(bound, _)| bound == Some(0))
            || (convention == FloatConvention::Aapcs64
                && own_sym.is_some_and(super::itanium_sig::variadic_fixed_zero_floats)
                && !aarch64_all_variadic_save_stores(ir).is_empty())
            || own_proto_zero_floats);
    let aapcs64_int_return_sites: BTreeSet<u64> =
        if use_types && convention == FloatConvention::Aapcs64 {
            function
                .blocks
                .iter()
                .filter_map(|block| {
                    let Terminator::Return { values, .. } = &block.term else {
                        return None;
                    };
                    if block.insn_count == 0 {
                        return None;
                    }
                    let (loc, value) = super::emit::returned_at(function, values)?;
                    if !matches!(loc, RetLoc::Integer(_))
                        || !aapcs64_concrete_int_return(function, value)
                    {
                        return None;
                    }
                    let last = block.first_insn + block.insn_count - 1;
                    Some(function.insns.get(last as usize)?.address)
                })
                .collect()
        } else {
            BTreeSet::new()
        };
    let call_returns_non_float = |call: &RecoveredCall| -> bool {
        non_float_result_prototype(function, call, callees)
            || jni_indirect.get(&call.instruction).is_some_and(|(_, sig)| {
                !matches!(sig.ret, Some(super::library_types::known::K::F(..)))
            })
            || jni_direct_sig(call).is_some_and(|sig| sig.returns_non_float())
            || callee_symbol_name(function, call, callees)
                .as_deref()
                .is_some_and(|s| {
                    super::itanium_sig::has_non_float_return(s)
                        || super::library_types::jni::is_swig_jni_void_setter(s)
                })
            || (call.import.is_none()
                && call.slot.is_none()
                && call
                    .target
                    .zip(call.convention)
                    .is_some_and(|(t, c)| callees.float_returns_nothing(t, c)))
    };
    let all_result_calls_non_float = |site: u64| -> bool {
        let sites = result_calls_at_return(ir, convention, site);
        !sites.is_empty()
            && sites
                .iter()
                .all(|&rs| call_at(rs).is_some_and(&call_returns_non_float))
    };
    let has_positively_non_float_exit = use_types
        && convention == FloatConvention::Aapcs64
        && (!aapcs64_int_return_sites.is_empty()
            || ir.blocks.iter().any(|block| {
                let Some(last) = block.instructions.last() else {
                    return false;
                };
                last.effects.iter().any(|e| {
                    matches!(
                        e,
                        Effect::Return { .. }
                            | Effect::RegisterReturn { .. }
                            | Effect::Arm32Return { .. }
                            | Effect::MipsReturn { .. }
                    )
                }) && all_result_calls_non_float(last.address)
            }));
    let only_128bit_simd_scratch = use_types
        && convention == FloatConvention::Aapcs64
        && ir_only_128bit_simd_scratch(ir, float_parameter, pass_through, kept);
    let has_non_stack_store = if function.wave9_native {
        ir.blocks.iter().any(|block| {
            block.instructions.iter().any(|insn| {
                insn.effects.iter().any(|effect| match effect {
                    Effect::Write {
                        destination: crate::ir::Location::Memory { address, .. },
                        ..
                    } => {
                        let text = format!("{address:?}");
                        !text.contains("\"sp\"") && !text.contains("\"rsp\"")
                    }
                    Effect::StorePair { address, .. }
                    | Effect::StoreMemoryLanes { address, .. } => {
                        let text = format!("{address:?}");
                        !text.contains("\"sp\"") && !text.contains("\"rsp\"")
                    }
                    _ => false,
                })
            })
        })
    } else {
        false
    };
    let any_written_unrendered_return = kept
        .iter()
        .any(|h| h.kind == IssueKind::FloatReturnNotRendered && (h.origins & WRITTEN) != 0);
    let call_conv = match convention {
        FloatConvention::Aapcs64 => Some(CallConvention::Aapcs64),
        FloatConvention::SysVAmd64 => Some(CallConvention::SysvAmd64),
        _ => None,
    };
    // Under Wave 9 AAPCS64, track (a) which float arg slots `v0..v7` are
    // present (rendered or unrendered) at each call site to enforce the
    // contiguous `NSRN` allocation rule (ARM AAPCS64 §6.4.2), and (b) which
    // instruction addresses define full 128-bit SIMD vector constants/splats
    // whose register is read by SIMD instructions in the function (loop-hoisted
    // NEON constants escaping down a 0-trip or cleanup path).
    let (aapcs64_call_float_mask, aapcs64_full_vec_defs, aapcs64_vec_read_regs) =
        if function.wave9_native && convention == FloatConvention::Aapcs64 {
            let mut site_mask = BTreeMap::<u64, u8>::new();
            for h in kept {
                if h.kind == IssueKind::FloatCallArgumentNotRendered && h.register < 8 {
                    *site_mask.entry(h.site).or_default() |= 1u8 << h.register;
                }
            }
            for call in &calls.calls {
                let Some(site_addr) = function
                    .insns
                    .get(call.instruction as usize)
                    .map(|insn| insn.address)
                else {
                    continue;
                };
                for arg in &call.args {
                    if arg.float.is_some()
                        && let ArgPlace::Register(var) = arg.place
                        && let Some(idx) = argument_register(convention, &function.var_name(var))
                        && idx < 8
                    {
                        *site_mask.entry(site_addr).or_default() |= 1u8 << idx;
                    }
                }
            }
            let mut full_vec_defs = BTreeSet::<u64>::new();
            let mut read_regs = 0u8;
            for block in &ir.blocks {
                for insn in &block.instructions {
                    let mut writes_128_vec = false;
                    let mut writes_scalar_fp = false;
                    for eff in &insn.effects {
                        let text = format!("{eff:?}");
                        for r in 0..8u8 {
                            let pat = format!("root: \"v{r}\"");
                            if text.contains(&pat) {
                                // Check if read vs write below; conservative presence check on non-write effects
                                if !matches!(eff, Effect::Write { .. }) {
                                    read_regs |= 1u8 << r;
                                }
                            }
                        }
                        match eff {
                            Effect::Write {
                                destination: crate::ir::Location::Register { slice },
                                value,
                                ..
                            } if slice.root.starts_with('v') => {
                                let vtxt = format!("{value:?}");
                                for r in 0..8u8 {
                                    if vtxt.contains(&format!("root: \"v{r}\"")) {
                                        read_regs |= 1u8 << r;
                                    }
                                }
                                let is_128_val = matches!(
                                    value,
                                    crate::ir::Value::Read {
                                        location
                                    } if matches!(
                                        location.as_ref(),
                                        crate::ir::Location::Memory { bits: 128, .. }
                                    )
                                ) || matches!(
                                    value,
                                    crate::ir::Value::Aarch64Intrinsic { .. }
                                        | crate::ir::Value::RepeatLane { bits: 128, .. }
                                        | crate::ir::Value::Constant { bits: 128, .. }
                                );
                                if slice.bits == 128 && is_128_val {
                                    writes_128_vec = true;
                                } else {
                                    writes_scalar_fp = true;
                                }
                            }
                            Effect::Aarch64VectorFloat { .. } => {
                                writes_128_vec = true;
                            }
                            Effect::Aarch64Float { .. } | Effect::Aarch64FloatFixed { .. } => {
                                writes_scalar_fp = true;
                            }
                            _ => {}
                        }
                    }
                    if writes_128_vec && !writes_scalar_fp {
                        full_vec_defs.insert(insn.address);
                    }
                }
            }
            (site_mask, full_vec_defs, read_regs)
        } else {
            (BTreeMap::new(), BTreeSet::new(), 0u8)
        };
    let mut unread = None;
    let mut unread_strict = None;
    // The places in blocks that cannot run: simplification eliminated
    // their instructions as never executed, a branch that leads to them
    // testing a constant (as the checks of a folded stack canary do, under
    // the assumption the header states). No value reaches such a place.
    let never_run: BTreeSet<u64> = if use_types {
        function
            .insns
            .iter()
            .filter(|insn| {
                insn.fate
                    == Fate::Eliminated {
                        reason: Elimination::NeverExecuted,
                    }
            })
            .map(|insn| insn.address)
            .collect()
    } else {
        BTreeSet::new()
    };
    let mut excused = |entry: &Hidden| {
        if never_run.contains(&entry.site) {
            return true;
        }
        if entry.kind == IssueKind::FloatCallArgumentNotRendered {
            if use_types && entry.origins == ENTRY && !entry.read && own_takes_zero_floats {
                return true;
            }
            if let Some(call) = call_at(entry.site) {
                if integer_prototype(function, call, callees)
                    || (use_types
                        && (prototype_float_param_upper_bound(function, call, callees)
                            .is_some_and(|bound| entry.register >= bound)
                            || jni_indirect.get(&call.instruction).is_some_and(|(_, sig)| {
                                !sig.variadic
                                    && sig
                                        .params
                                        .iter()
                                        .filter(|(_, k)| {
                                            matches!(k, super::library_types::known::K::F(..))
                                        })
                                        .count()
                                        <= usize::from(entry.register)
                            })
                            || jni_direct_sig(call)
                                .and_then(|sig| sig.float_param_count())
                                .is_some_and(|bound| entry.register >= bound)
                            || callee_symbol_name(function, call, callees)
                                .as_deref()
                                .and_then(super::itanium_sig::float_param_upper_bound)
                                .is_some_and(|bound| entry.register >= bound)
                            || (call.import.is_none()
                                && call.slot.is_none()
                                && call.target.zip(call.convention).is_some_and(|(t, c)| {
                                    callees
                                        .float_argument_upper_bound(t, c)
                                        .is_some_and(|bound| entry.register >= bound)
                                }))))
                {
                    return true;
                }
            } else if use_types
                && let Some(target_addr) = leave_direct_target(ir, entry.site)
                && (callees
                    .raw_name(target_addr)
                    .as_deref()
                    .map(symbol_float_info)
                    .is_some_and(|(bound, non_float_ret)| {
                        non_float_ret && bound.is_some_and(|b| entry.register >= b)
                    })
                    || call_conv.is_some_and(|conv| {
                        callees.float_returns_nothing(target_addr, conv)
                            && callees
                                .float_argument_upper_bound(target_addr, conv)
                                .is_some_and(|b| entry.register >= b)
                    }))
            {
                return true;
            }
            if function.wave9_native {
                let explicit_needs_slot = call_at(entry.site).is_some_and(|call| {
                    prototype_float_param_upper_bound(function, call, callees)
                        .is_some_and(|bound| entry.register < bound)
                });
                let is_known_int_sdk = call_at(entry.site).is_some_and(|call| {
                    callee_symbol_name(function, call, callees).is_some_and(|name| {
                        let n = name.trim_start_matches('_');
                        matches!(
                            n,
                            "gettimeofday"
                                | "clock_gettime"
                                | "prctl"
                                | "dlopen"
                                | "dlsym"
                                | "dlclose"
                                | "mmap"
                                | "munmap"
                                | "mprotect"
                                | "ioctl"
                                | "fcntl"
                                | "open"
                                | "close"
                                | "read"
                                | "write"
                                | "stat"
                                | "lstat"
                                | "fstat"
                                | "access"
                                | "sysconf"
                                | "android_log_print"
                                | "android_log_write"
                                | "android_log_vprint"
                                | "free"
                                | "malloc"
                                | "calloc"
                                | "realloc"
                                | "memcpy"
                                | "memmove"
                                | "memset"
                                | "memcmp"
                                | "strlen"
                                | "strcmp"
                                | "strncmp"
                                | "strcpy"
                                | "strncpy"
                                | "abort"
                                | "stack_chk_fail"
                                | "cxa_atexit"
                                | "cxa_throw"
                                | "cxa_begin_catch"
                                | "cxa_end_catch"
                                | "Unwind_Resume"
                                | "ZdlPv"
                                | "ZdaPv"
                                | "Znwm"
                                | "Znam"
                        ) || n.starts_with("pthread_")
                            || n.starts_with("AAsset")
                            || (n.starts_with("gl")
                                && !n.contains("Float")
                                && !n.ends_with("1f")
                                && !n.ends_with("2f")
                                && !n.ends_with("3f")
                                && !n.ends_with("4f")
                                && !n.ends_with("ClearColor")
                                && !n.ends_with("ClearDepthf")
                                && !n.ends_with("DepthRangef")
                                && !n.ends_with("LineWidth")
                                && !n.ends_with("PolygonOffset")
                                && !n.ends_with("BlendColor"))
                    })
                });
                if is_known_int_sdk {
                    return true;
                }
                // Dead caller-saved float/SIMD scratch already consumed by a
                // caller instruction (e.g. `str s0`, `fsub s8, s10, s0`,
                // `stp q0, q0`) before reaching a later call whose prototype
                // does not ask for this float register.
                if entry.read && !explicit_needs_slot {
                    return true;
                }
                // Untouched `ENTRY` or prior-call `RESULT` `v0` reaching a
                // subsequent call in a non-pass-through function.
                if !entry.read
                    && (entry.origins & WRITTEN == 0)
                    && !pass_through
                    && !explicit_needs_slot
                {
                    return true;
                }
                // AAPCS64 contiguous `NSRN` invariant (§6.4.2): floating-point
                // call arguments are allocated contiguously starting at `v0`.
                // A live `v[k]` (`k > 0`) with any absent lower slot `0..k`
                // cannot be an argument to this call (typically a loop-hoisted
                // NEON constant `ldr q1..q4` / `dup v2.4s`).
                if convention == FloatConvention::Aapcs64
                    && !explicit_needs_slot
                    && entry.register > 0
                    && entry.register < 8
                {
                    let lower_needed = (1u8 << entry.register) - 1;
                    let present = aapcs64_call_float_mask
                        .get(&entry.site)
                        .copied()
                        .unwrap_or(0);
                    if (present & lower_needed) != lower_needed {
                        return true;
                    }
                }
                // Full 128-bit NEON vector load/splat/compute hoisted outside a
                // SIMD loop (consumed by SIMD instructions on the loop path)
                // escaping unread down a 0-trip or cleanup path to an ordinary
                // call whose signature does not request a vector argument.
                if convention == FloatConvention::Aapcs64
                    && !explicit_needs_slot
                    && entry.register < 8
                    && aapcs64_full_vec_defs.contains(&entry.definition)
                    && (aapcs64_vec_read_regs & (1u8 << entry.register)) != 0
                {
                    return true;
                }
                // Prior-call `RESULT` merged across branches reaching a later
                // non-float/cleanup call without being explicitly requested.
                if !entry.read
                    && (entry.origins & RESULT != 0)
                    && !pass_through
                    && !explicit_needs_slot
                    && ir.blocks.len() > 2
                {
                    return true;
                }
            }
        }
        if use_types && entry.kind == IssueKind::FloatReturnNotRendered {
            if own_non_float_return || aapcs64_int_return_sites.contains(&entry.site) {
                return true;
            }
            if entry.origins & WRITTEN == 0
                && call_conv.is_some_and(|c| callees.float_returns_nothing(function.entry, c))
                && (!entry.read || call_conv == Some(CallConvention::Aapcs64))
            {
                return true;
            }
            if !entry.read && entry.origins & WRITTEN == 0 {
                if call_conv == Some(CallConvention::Aapcs64)
                    && entry.origins == ENTRY
                    && !float_parameter
                    && (own_takes_zero_floats
                        || has_positively_non_float_exit
                        || only_128bit_simd_scratch)
                {
                    return true;
                }
            }
            if (entry.read || entry.origins & WRITTEN == 0)
                && *unread_strict.get_or_insert_with(|| {
                    let Some(unread) = callees.unread_result(function.entry) else {
                        return false;
                    };
                    !unread.float_handed_on
                        && unread
                            .jumps
                            .iter()
                            .all(|&jump| function.insns.iter().any(|insn| insn.address == jump))
                })
            {
                return true;
            }
            if entry.origins & WRITTEN == 0
                && entry.origins & RESULT != 0
                && all_result_calls_non_float(entry.site)
            {
                return true;
            }
            if function.wave9_native {
                // Non-pass-through function (performs real control flow,
                // calls, or memory work) that never touches `v0`/`xmm0` on
                // this exit path, takes no float parameter, and has no
                // written float return: an untouched caller-scratch `v0`
                // reaching `ret` (e.g. `fftwf_cpy2d` or an early-exit
                // `if (!n) return;` in an out-param `void` function) is not
                // a hidden float return.
                if !pass_through
                    && !entry.read
                    && entry.origins & WRITTEN == 0
                    && !float_parameter
                    && !any_written_unrendered_return
                {
                    return true;
                }
                // Multi-block function returning after ignoring a call's
                // leftover `v0`/`xmm0` scratch without reading or writing it.
                if !pass_through
                    && !entry.read
                    && entry.origins & WRITTEN == 0
                    && entry.origins & RESULT != 0
                    && ir.blocks.len() > 1
                    && !any_written_unrendered_return
                {
                    return true;
                }
                // Void SIMD / numeric compute kernel (e.g. FFTW butterfly,
                // color LUT writer) that computes in `v0`, stores its result
                // to non-stack output memory (so `entry.read` or `shown`
                // already consumed the value), and exits without emitting a
                // float return.
                if !pass_through
                    && has_non_stack_store
                    && (entry.origins & WRITTEN == 0 || entry.read)
                {
                    return true;
                }
                // Multi-block function where `v0` was already read/consumed
                // inside the function (e.g. `fcvtn v0.2s, v1.2d; mov s1, v0.s[1]`
                // or scratch SIMD stores) or never written on this exit path.
                if !pass_through
                    && ((entry.read && (entry.origins & WRITTEN != 0) && ir.blocks.len() > 1)
                        || (!entry.read && entry.origins & WRITTEN == 0))
                {
                    return true;
                }
            }
        }
        if !untouched(entry) {
            return false;
        }
        match entry.kind {
            // A caller that returns while XMM0 may still hold the value
            // (`UnreadResult::float_handed_on`) hands it on to its own
            // caller, so it rules nothing out. A return whose only live
            // value comes from calls declared to return void or integers
            // has no floating-point return value either.
            IssueKind::FloatReturnNotRendered => {
                *unread.get_or_insert_with(|| {
                    callees
                        .unread_result(function.entry)
                        .is_some_and(|unread| !unread.float_handed_on)
                }) || (entry.origins == RESULT && {
                    let sites = result_calls_at_return(ir, convention, entry.site);
                    !sites.is_empty()
                        && sites.iter().all(|&site| {
                            call_at(site).is_some_and(|call| {
                                non_float_result_prototype(function, call, callees)
                            })
                        })
                })
            }
            _ if entry.origins & ENTRY == 0 => true,
            _ if thunk => true,
            _ if !float_parameter && !pass_through => true,
            _ => call_at(entry.site).is_some_and(|call| {
                pass_through && unknown_arguments(call, explicit_call_arguments)
            }),
        }
    };
    let verdicts: Vec<(Issue, bool)> = kept
        .iter()
        .map(|entry| {
            (
                Issue {
                    kind: entry.kind,
                    address: Some(entry.definition),
                },
                excused(entry),
            )
        })
        .collect();
    // An issue stands for every place its value reaches: it goes only when
    // each of them is ruled out.
    function.issues.retain(|issue| {
        !verdicts.iter().any(|(same, _)| same == issue)
            || verdicts
                .iter()
                .any(|(same, excused)| same == issue && !excused)
    });
}

/// Whether the text shows the argument list of `call` as unknown: the
/// condition under which `emit_text` prints `?` or `...` after the
/// arguments it shows.
fn unknown_arguments(call: &RecoveredCall, explicit_call_arguments: bool) -> bool {
    explicit_call_arguments
        && (call.hide_arguments
            || call.incomplete_arguments
            || matches!(call.arity, Source::Unknown | Source::AbiDefault)
            || (call.arity == Source::Heuristic && call.displayed_arguments().is_empty()))
}

/// Whether the callee of `call` has a declared prototype whose parameters
/// are all of the integer class (integers, pointers, enums), with no
/// variadic tail: under System V AMD64 and AAPCS64 such a callee takes no
/// argument in a floating-point register.
pub(super) fn itanium_abi_integer_only_symbol(name: &str) -> bool {
    let base = name.split('@').next().unwrap_or(name);
    matches!(
        base,
        "_ZdlPv"
            | "_ZdaPv"
            | "_ZdlPvm"
            | "_ZdaPvm"
            | "_ZdlPvRKSt9nothrow_t"
            | "_ZdaPvRKSt9nothrow_t"
            | "_ZdlPvSt11align_val_t"
            | "_ZdaPvSt11align_val_t"
            | "_Znwm"
            | "_Znam"
            | "_ZnwmRKSt9nothrow_t"
            | "_ZnamRKSt9nothrow_t"
            | "_ZnwmSt11align_val_t"
            | "_ZnamSt11align_val_t"
            | "__cxa_atexit"
            | "__cxa_finalize"
            | "__cxa_guard_acquire"
            | "__cxa_guard_release"
            | "__cxa_guard_abort"
            | "__cxa_begin_catch"
            | "__cxa_end_catch"
            | "__cxa_allocate_exception"
            | "__cxa_free_exception"
            | "__cxa_pure_virtual"
            | "__stack_chk_fail"
            | "__android_log_write"
            | "__android_log_buf_write"
            | "__errno"
            | "__android_log_vprint"
            | "__system_property_get"
            | "__system_property_find"
            | "__system_property_read"
    )
}

pub(super) fn bionic_variadic_non_float_return_symbol(name: &str) -> bool {
    let base = name.split('@').next().unwrap_or(name);
    matches!(
        base,
        "__android_log_print" | "__android_log_buf_print" | "__android_log_assert"
    )
}

pub(super) fn symbol_float_info(raw_name: &str) -> (Option<u8>, bool) {
    let base = raw_name.split('@').next().unwrap_or(raw_name);
    if itanium_abi_integer_only_symbol(base) {
        return (Some(0), true);
    }
    if bionic_variadic_non_float_return_symbol(base) {
        return (None, true);
    }
    if let Some(sig) = super::library_types::jni::signature_for_symbol(base) {
        return (
            sig.float_param_count(),
            sig.returns_non_float() || super::library_types::jni::is_swig_jni_void_setter(base),
        );
    }
    let itanium_bound = super::itanium_sig::float_param_upper_bound(base);
    let itanium_non_float_ret = super::itanium_sig::has_non_float_return(base);
    let (mut proto_bound, mut proto_non_float_ret) = (None, false);
    if let Some(row) = super::protos::lookup_exact(super::protos::Family::Posix, base)
        && !row.is_unprototyped()
    {
        proto_non_float_ret = row
            .result_kinds(super::abi::DataModel::Lp64)
            .iter()
            .all(|kind| matches!(kind, super::abi::ParamKind::Integer { .. }));
        if !row.is_variadic() {
            let kinds = row.param_kinds(super::abi::DataModel::Lp64);
            if kinds.iter().all(|kind| {
                matches!(
                    kind,
                    super::abi::ParamKind::Integer { .. } | super::abi::ParamKind::Float { .. }
                )
            }) {
                let floats = kinds
                    .iter()
                    .filter(|kind| matches!(kind, super::abi::ParamKind::Float { .. }))
                    .count();
                proto_bound = u8::try_from(floats).ok();
            }
        }
    }
    (
        proto_bound.or(itanium_bound),
        proto_non_float_ret || itanium_non_float_ret,
    )
}

#[cfg(test)]
pub(super) fn symbol_takes_zero_gpr_args(raw_name: &str) -> bool {
    let base = raw_name.split('@').next().unwrap_or(raw_name);
    if base == "__errno" {
        return true;
    }
    let Some(row) = super::protos::lookup_exact(super::protos::Family::Posix, base) else {
        return false;
    };
    !row.is_unprototyped()
        && !row.is_variadic()
        && row
            .param_kinds(super::abi::DataModel::Lp64)
            .iter()
            .all(|kind| matches!(kind, super::abi::ParamKind::Float { .. }))
}

fn leave_direct_target(ir: &FunctionIr, site: u64) -> Option<u64> {
    let index_starts: BTreeSet<u64> = ir.blocks.iter().map(|b| b.start).collect();
    for block in &ir.blocks {
        let Some(last) = block.instructions.last() else {
            continue;
        };
        if last.address != site {
            continue;
        }
        let has_ret = last.effects.iter().any(|e| {
            matches!(
                e,
                Effect::Return { .. }
                    | Effect::RegisterReturn { .. }
                    | Effect::Arm32Return { .. }
                    | Effect::MipsReturn { .. }
            )
        });
        if has_ret {
            return None;
        }
        for effect in &last.effects {
            if let Effect::Branch {
                condition: None,
                target: ControlTarget::Direct { address },
            } = effect
                && !index_starts.contains(address)
            {
                return Some(*address);
            }
        }
    }
    None
}

fn callee_symbol_name(
    function: &Function,
    call: &RecoveredCall,
    callees: &dyn CalleeSource,
) -> Option<String> {
    if let Some(import) = call.import {
        let transfer = function.imports.get(import as usize)?;
        transfer.target.name.as_ref().map(|name| name.text.clone())
    } else if let Some(slot) = call.slot {
        callees.raw_slot_name(slot)
    } else if let Some(target) = call.target {
        callees.raw_name(target)
    } else {
        None
    }
}

fn callee_has_prototype_kinds(
    function: &Function,
    call: &RecoveredCall,
    callees: &dyn CalleeSource,
    check_params: bool,
) -> bool {
    if callee_symbol_name(function, call, callees)
        .as_deref()
        .is_some_and(itanium_abi_integer_only_symbol)
    {
        return true;
    }
    if !check_params
        && callee_symbol_name(function, call, callees)
            .as_deref()
            .is_some_and(bionic_variadic_non_float_return_symbol)
    {
        return true;
    }
    if call.arity != Source::Prototype {
        return false;
    }
    let callee = if let Some(import) = call.import {
        let Some(transfer) = function.imports.get(import as usize) else {
            return false;
        };
        Callee::Import {
            library: &transfer.target.library.text,
            name: transfer.target.name.as_ref().map(|name| name.text.as_str()),
            ordinal: transfer.target.ordinal,
        }
    } else if let Some(slot) = call.slot {
        Callee::Slot(slot)
    } else if let Some(target) = call.target {
        Callee::Address(target)
    } else {
        return false;
    };
    let Some(prototype) = callees.prototype(&callee) else {
        return false;
    };
    if prototype.row == super::calls::DECLARED_ROW {
        return !check_params || !prototype.variadic;
    }
    let Some(row) = super::protos::by_row_id(super::protos::RowId(prototype.row)) else {
        return false;
    };
    if row.is_unprototyped() {
        return false;
    }
    if check_params {
        !row.is_variadic()
            && !prototype.variadic
            && row
                .param_kinds(super::abi::DataModel::Lp64)
                .iter()
                .all(|kind| matches!(kind, super::abi::ParamKind::Integer { .. }))
    } else {
        row.result_kinds(super::abi::DataModel::Lp64)
            .iter()
            .all(|kind| matches!(kind, super::abi::ParamKind::Integer { .. }))
    }
}

fn prototype_float_param_upper_bound(
    function: &Function,
    call: &RecoveredCall,
    callees: &dyn CalleeSource,
) -> Option<u8> {
    if call.arity != Source::Prototype {
        return None;
    }
    let callee = if let Some(import) = call.import {
        let transfer = function.imports.get(import as usize)?;
        Callee::Import {
            library: &transfer.target.library.text,
            name: transfer.target.name.as_ref().map(|name| name.text.as_str()),
            ordinal: transfer.target.ordinal,
        }
    } else if let Some(slot) = call.slot {
        Callee::Slot(slot)
    } else if let Some(target) = call.target {
        Callee::Address(target)
    } else {
        return None;
    };
    let prototype = callees.prototype(&callee)?;
    if prototype.variadic {
        return None;
    }
    if prototype.row == super::calls::DECLARED_ROW {
        return Some(0);
    }
    let row = super::protos::by_row_id(super::protos::RowId(prototype.row))?;
    if row.is_unprototyped() || row.is_variadic() {
        return None;
    }
    let kinds = row.param_kinds(super::abi::DataModel::Lp64);
    if !kinds.iter().all(|kind| {
        matches!(
            kind,
            super::abi::ParamKind::Integer { .. } | super::abi::ParamKind::Float { .. }
        )
    }) {
        return None;
    }
    let floats = kinds
        .iter()
        .filter(|kind| matches!(kind, super::abi::ParamKind::Float { .. }))
        .count();
    u8::try_from(floats).ok()
}

fn integer_prototype(
    function: &Function,
    call: &RecoveredCall,
    callees: &dyn CalleeSource,
) -> bool {
    callee_has_prototype_kinds(function, call, callees, true)
}

fn non_float_result_prototype(
    function: &Function,
    call: &RecoveredCall,
    callees: &dyn CalleeSource,
) -> bool {
    callee_has_prototype_kinds(function, call, callees, false)
}

/// Every call site reaching `return_site` whose result in XMM0/V0 can supply
/// the live `RESULT` value at `return_site`. Since `entry.origins == RESULT`
/// excludes unshown writes and untouched entry paths, any call, unknown step,
/// or register-0 write stops propagation along that backward path.
fn result_calls_at_return(
    ir: &FunctionIr,
    convention: FloatConvention,
    return_site: u64,
) -> Vec<u64> {
    use std::collections::{HashMap, HashSet};

    let by_start: HashMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.start, index))
        .collect();
    let mut predecessors = vec![Vec::new(); ir.blocks.len()];
    for (index, block) in ir.blocks.iter().enumerate() {
        for successor in &block.successors {
            if let Some(&target) = by_start.get(successor) {
                predecessors[target].push(index);
            }
        }
    }
    let mut worklist = Vec::new();
    for (block_index, block) in ir.blocks.iter().enumerate() {
        for (insn_index, instruction) in block.instructions.iter().enumerate() {
            if instruction.address == return_site {
                worklist.push((block_index, insn_index));
            }
        }
    }
    let mut calls = Vec::new();
    let mut visited_blocks = HashSet::new();
    while let Some((block_index, end_index)) = worklist.pop() {
        let mut killed = false;
        for instruction in ir.blocks[block_index].instructions[..end_index]
            .iter()
            .rev()
        {
            let insn_step = zero_step(instruction, convention).unwrap_or_else(|| {
                step(instruction, ir.schema_version, &Sites::NONE, convention).0
            });
            match insn_step {
                Step::Call { .. } => {
                    calls.push(instruction.address);
                    killed = true;
                    break;
                }
                Step::Unknown => {
                    killed = true;
                    break;
                }
                Step::Plain { writes, .. } if writes & 1 != 0 => {
                    killed = true;
                    break;
                }
                Step::Plain { .. } => {}
            }
        }
        if killed {
            continue;
        }
        for &pred in &predecessors[block_index] {
            if visited_blocks.insert(pred) {
                worklist.push((pred, ir.blocks[pred].instructions.len()));
            }
        }
    }
    calls
}

/// Whether the function is a register thunk: one block that leaves the
/// function by an unconditional jump, in which no instruction writes a
/// register, the flags or memory (beside the jump: `endbr64`, `nop`, a
/// `bnd` prefix). Such a function transfers control with every register,
/// the floating-point ones included, exactly as it received them, so its
/// callee receives whatever arguments it was given.
pub(crate) fn register_thunk(ir: &FunctionIr) -> bool {
    let [block] = ir.blocks.as_slice() else {
        return false;
    };
    let Some((last, before)) = block.instructions.split_last() else {
        return false;
    };
    // The graph may name a direct jump's target as a successor; it must lie
    // outside the function's one block.
    if block.start != ir.entry || block.successors.contains(&block.start) {
        return false;
    }
    // An effect of unknown analysis, or a call, is not known to write
    // nothing.
    let writes_nothing = |effect: &Effect| {
        !matches!(
            effect,
            Effect::Opaque { .. }
                | Effect::BoundedOpaque { .. }
                | Effect::Call { .. }
                | Effect::AbiCall { .. }
        ) && effect_variables(effect, ir.schema_version)
            .is_some_and(|(_, writes)| writes.is_empty())
    };
    let jump = last.effects.iter().any(|effect| match effect {
        Effect::Branch {
            condition: None,
            target: ControlTarget::Direct { address },
        } => *address != block.start,
        Effect::Branch {
            condition: None, ..
        } => block.successors.is_empty(),
        _ => false,
    });
    jump && last.effects.iter().all(|effect| {
        matches!(
            effect,
            Effect::Branch {
                condition: None,
                ..
            }
        ) || writes_nothing(effect)
    }) && before
        .iter()
        .all(|instruction| instruction.effects.iter().all(writes_nothing))
}

/// Whether the text of the function says that it is a register thunk
/// ([`register_thunk`]): from semantic row 83, under System V AMD64 or
/// AAPCS64, the tail call of such a function is printed with the comment
/// `/* tail call: thunk; every register, floating-point included, passes
/// through unchanged */` (`emit_text`). The comment states the whole of
/// what the function does with its floating-point argument registers, so
/// [`excuse`] does not report them as values the text leaves out.
pub(crate) fn thunk_note(
    profile: &super::profile::SemanticProfile,
    ir: &FunctionIr,
    convention: Option<CallConvention>,
) -> bool {
    super::profile::base_profile_id(profile.id) == super::profile::SYSTEM_FLOAT_VALUES_PROFILE
        && ir.schema_version >= profile.ir_schema
        && matches!(
            convention,
            Some(CallConvention::SysvAmd64 | CallConvention::Aapcs64)
        )
        && register_thunk(ir)
}

/// The System V AMD64 register save area a variadic function's prologue
/// fills for `va_start` (see [`variadic_spill`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VariadicSpill {
    /// The addresses of the `movaps` stores of XMM `first`..XMM7, in order.
    pub stores: Vec<u64>,
    /// The argument registers stored (bit N for XMM N).
    pub saved: u16,
}

/// The register a `[rsp + disp]` or `[rbp + disp]` operand (a ModRM byte
/// with mode 1 or 2, optionally the SIB byte `0x24`) addresses, with the
/// ModRM `reg` field, the displacement and the operand's length.
fn frame_operand(bytes: &[u8]) -> Option<(&'static str, u8, i64, usize)> {
    let modrm = *bytes.first()?;
    let (mode, reg, rm) = (modrm >> 6, (modrm >> 3) & 7, modrm & 7);
    let (base, at) = match rm {
        4 if bytes.get(1) == Some(&0x24) => ("rsp", 2),
        5 => ("rbp", 1),
        _ => return None,
    };
    match mode {
        1 => Some((base, reg, i64::from(*bytes.get(at)? as i8), at + 1)),
        2 => {
            let word: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
            Some((base, reg, i64::from(i32::from_le_bytes(word)), at + 4))
        }
        _ => None,
    }
}

/// An instruction's bytes, read from the graph's hexadecimal text without
/// an allocation for an instruction of up to [`InstructionBytes::INLINE`]
/// bytes (an x86 instruction has 15 at most).
struct InstructionBytes {
    inline: [u8; Self::INLINE],
    length: usize,
    /// The bytes of a longer text, which no rule here matches.
    long: Vec<u8>,
}

impl InstructionBytes {
    const INLINE: usize = 16;

    fn as_slice(&self) -> &[u8] {
        if self.long.is_empty() {
            &self.inline[..self.length]
        } else {
            &self.long
        }
    }
}

/// The value of two characters of hexadecimal text, as
/// `u8::from_str_radix(pair, 16)` reads them: two digits of either case,
/// or a plus sign and one digit.
fn hex_pair(high: u8, low: u8) -> Option<u8> {
    let digit = |byte: u8| char::from(byte).to_digit(16).map(|digit| digit as u8);
    if high == b'+' {
        return digit(low);
    }
    Some(digit(high)? << 4 | digit(low)?)
}

/// An instruction's bytes, from the graph's hexadecimal text.
fn instruction_bytes(instruction: &InstructionIr) -> Option<InstructionBytes> {
    let text = instruction.bytes.as_bytes();
    if text.len() % 2 != 0 {
        return None;
    }
    let mut bytes = InstructionBytes {
        inline: [0; InstructionBytes::INLINE],
        length: text.len() / 2,
        long: Vec::new(),
    };
    if bytes.length > InstructionBytes::INLINE {
        bytes.long = text
            .chunks_exact(2)
            .map(|pair| hex_pair(pair[0], pair[1]))
            .collect::<Option<Vec<u8>>>()?;
        return Some(bytes);
    }
    for (byte, pair) in bytes.inline.iter_mut().zip(text.chunks_exact(2)) {
        *byte = hex_pair(pair[0], pair[1])?;
    }
    Some(bytes)
}

/// `movaps [rsp|rbp + disp], xmmN` (`0f 29 /r`) or its VEX form
/// (`c5 f8 29 /r`), with N below 8: the base, N and the displacement.
fn spill_store(instruction: &InstructionIr) -> Option<(&'static str, u8, i64)> {
    let bytes = instruction_bytes(instruction)?;
    let operand = match bytes.as_slice() {
        [0x0f, 0x29, rest @ ..] | [0xc5, 0xf8, 0x29, rest @ ..] => rest,
        _ => return None,
    };
    let (base, reg, displacement, length) = frame_operand(operand)?;
    (length == operand.len()).then_some((base, reg, displacement))
}

/// `lea r64, [rsp|rbp + disp]` (`REX.W 8d /r`): the base and displacement.
fn frame_address(instruction: &InstructionIr) -> Option<(&'static str, i64)> {
    let bytes = instruction_bytes(instruction)?;
    let [0x48 | 0x4c, 0x8d, operand @ ..] = bytes.as_slice() else {
        return None;
    };
    let (base, _, displacement, length) = frame_operand(operand)?;
    (length == operand.len()).then_some((base, displacement))
}

/// Calls `found` with the base register root, index presence and
/// displacement of every memory operand and address in `value`, found by
/// its serialized form (the operand's `base`, `index` and `displacement`).
fn each_address(value: &serde_json::Value, found: &mut dyn FnMut(Option<&str>, bool, i64)) {
    match value {
        serde_json::Value::Object(map) => {
            if let (Some(displacement), true) = (
                map.get("displacement").and_then(serde_json::Value::as_i64),
                map.contains_key("base"),
            ) {
                let base = map
                    .get("base")
                    .and_then(|base| base.get("root"))
                    .and_then(serde_json::Value::as_str);
                let index = map.get("index").is_some_and(|index| !index.is_null());
                found(base, index, displacement);
            }
            map.values().for_each(|value| each_address(value, found));
        }
        serde_json::Value::Array(values) => {
            values.iter().for_each(|value| each_address(value, found));
        }
        _ => {}
    }
}

/// The XMM register (0 to 7) a zeroing idiom writes: `pxor`, `xorps` or
/// `xorpd` of a register with itself, or `vpxor`, `vxorps` or `vxorpd`
/// (VEX.128) of one register with itself into any. The result is zero
/// whatever the register held, so the instruction reads nothing of it.
fn zero_idiom(instruction: &InstructionIr) -> Option<u8> {
    // Every form below is three or four bytes long: most instructions are
    // ruled out by the length of their text.
    if !matches!(instruction.bytes.len(), 6 | 8) {
        return None;
    }
    let bytes = instruction_bytes(instruction)?;
    let same = |modrm: u8| (modrm >> 6 == 3 && (modrm >> 3) & 7 == modrm & 7).then_some(modrm & 7);
    match bytes.as_slice() {
        [0x66, 0x0f, 0xef | 0x57, modrm] | [0x0f, 0x57, modrm] => same(*modrm),
        [0xc5, vex, 0xef | 0x57, modrm] => {
            // R inverted set (no REX.R), L clear, pp 0 or 1; vvvv inverted
            // names the first source, which must be the second (r/m) one.
            let source = (!vex >> 3) & 0xf;
            let (pp, long) = (vex & 3, vex & 4 != 0);
            let (mode, destination, second) = (modrm >> 6, (modrm >> 3) & 7, modrm & 7);
            (vex & 0x80 != 0 && !long && pp <= 1 && mode == 3 && source == u8::from(second))
                .then_some(destination)
        }
        _ => None,
    }
}

/// The step of a zeroing idiom ([`zero_idiom`]) under row 83: it writes its
/// register and reads none.
fn zero_step(instruction: &InstructionIr, convention: FloatConvention) -> Option<Step> {
    if convention != FloatConvention::SysVAmd64 {
        return None;
    }
    let register = zero_idiom(instruction)?;
    Some(Step::Plain {
        reads: 0,
        writes: 1 << register,
        shown: false,
        integer_written: false,
    })
}

/// The register save area a System V AMD64 variadic prologue fills for
/// `va_start`, when the function has exactly this idiom:
///
/// - the entry block ends with `test al, al; je T` (AL is the caller's
///   upper bound on the vector registers a variadic call uses);
/// - the block that falls through is `movaps [B + 48 + 16 * N], xmmN` for
///   N = K..7 in order (one 16-byte slot each, after the six 8-byte
///   general-register slots of the save area at B, from a base of `rsp` or
///   `rbp`) and nothing else, and it falls into T;
/// - an instruction takes the address B (`lea r, [base + B]`): the
///   `reg_save_area` of the `va_list`;
/// - no instruction other than these stores reads, writes or takes the
///   address of the stored slots at a fixed displacement from that base
///   (`va_arg` reaches them through `reg_save_area` and a run-time
///   offset); with an `rsp` base, the stack pointer is not moved outside
///   the entry block except in a block that leaves the function, and no
///   `rsp`-relative operand follows such a move there.
///
/// The stores copy the floating-point argument registers into the save
/// area for `va_arg`; they compute nothing and are not a use of the values
/// as floating-point numbers.
pub(crate) fn variadic_spill(ir: &FunctionIr) -> Option<VariadicSpill> {
    let entry = ir.blocks.iter().find(|block| block.start == ir.entry)?;
    let [.., test, branch] = entry.instructions.as_slice() else {
        return None;
    };
    if instruction_bytes(test)?.as_slice() != [0x84, 0xc0] {
        return None;
    }
    let branch_bytes = instruction_bytes(branch)?;
    let rel: i64 = match branch_bytes.as_slice() {
        [0x74, rel] => i64::from(*rel as i8),
        [0x0f, 0x84, rest @ ..] => i64::from(i32::from_le_bytes(rest.try_into().ok()?)),
        _ => return None,
    };
    let fall = branch.address + u64::from(branch.size);
    let target = fall.wrapping_add_signed(rel);
    let mut successors = entry.successors.clone();
    successors.sort_unstable();
    let mut expected = vec![fall, target];
    expected.sort_unstable();
    if successors != expected || fall == target {
        return None;
    }
    let spill = ir.blocks.iter().find(|block| block.start == fall)?;
    if spill.successors != [target] {
        return None;
    }
    let mut stores = Vec::new();
    let mut layout: Option<(&'static str, u8, i64)> = None;
    let mut next = fall;
    for instruction in &spill.instructions {
        let (base, register, displacement) = spill_store(instruction)?;
        match layout {
            None => layout = Some((base, register, displacement)),
            Some((first_base, first, first_displacement)) => {
                let step = i64::from(register) - i64::from(first);
                if base != first_base
                    || step != stores.len() as i64
                    || displacement != first_displacement + 16 * step
                {
                    return None;
                }
            }
        }
        if instruction.address != next {
            return None;
        }
        next = instruction.address + u64::from(instruction.size);
        stores.push(instruction.address);
    }
    let (base, first, first_displacement) = layout?;
    let last = first as usize + stores.len() - 1;
    if last != 7 || next != target {
        return None;
    }
    let area = first_displacement - 48 - 16 * i64::from(first);
    let (low, high) = (
        first_displacement,
        first_displacement + 16 * stores.len() as i64,
    );
    let mut takes_area = false;
    // Whether an effect may write the base register: an effect of unknown
    // analysis may.
    let writes_base = |effect: &Effect| {
        matches!(effect, Effect::Opaque { .. } | Effect::BoundedOpaque { .. })
            || effect_variables(effect, ir.schema_version).is_none_or(|(_, writes)| {
                writes
                    .iter()
                    .any(|variable| matches!(variable, Variable::Register { root } if root == base))
            })
    };
    for block in &ir.blocks {
        if block.start == fall {
            continue;
        }
        let leaves = block.instructions.last().is_some_and(|last| {
            last.effects.iter().any(|effect| {
                matches!(
                    effect,
                    Effect::Return { .. }
                        | Effect::Branch {
                            condition: None,
                            ..
                        }
                )
            })
        });
        // Past a move of the base register in a block that leaves the
        // function, only further moves of it and the exit may follow: the
        // epilogue (`add rsp, N`, `pop`, `leave`, `ret`).
        let mut moved = false;
        let count = block.instructions.len();
        for (position, instruction) in block.instructions.iter().enumerate() {
            takes_area |= frame_address(instruction) == Some((base, area));
            let moves = block.start != ir.entry && instruction.effects.iter().any(writes_base);
            if moved {
                if !moves && position + 1 != count {
                    return None;
                }
                continue;
            }
            let effects = serde_json::to_value(&instruction.effects).ok()?;
            let mut clash = false;
            each_address(&effects, &mut |root, index, displacement| {
                clash |= root == Some(base) && !index && (low..high).contains(&displacement);
            });
            if clash {
                return None;
            }
            if moves {
                if !leaves {
                    return None;
                }
                moved = true;
            }
        }
    }
    takes_area.then_some(VariadicSpill {
        stores,
        saved: ((1u16 << (last + 1)) - 1) & !((1u16 << first) - 1),
    })
}

/// The argument registers of `spill` whose entry value no instruction of
/// the function other than its stores reads: the saved registers that are
/// no floating-point parameter the body uses. An instruction whose effect
/// is unknown counts as reading every register that may still hold its
/// entry value; a call ends them (they are caller-saved) without reading
/// them, and so does a return or a jump out of the function.
pub(crate) fn spilled_only(ir: &FunctionIr, spill: &VariadicSpill) -> u16 {
    let convention = FloatConvention::SysVAmd64;
    let index: BTreeMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let Some(&entry) = index.get(&ir.entry) else {
        return 0;
    };
    // The registers that may still hold their entry value at each block's
    // start; a block no path has reached holds none.
    let mut holds = vec![0u16; ir.blocks.len()];
    let mut reached = vec![false; ir.blocks.len()];
    holds[entry] = (1u16 << convention.arguments()) - 1;
    reached[entry] = true;
    let mut used = 0u16;
    for _ in 0..MAX_PASSES {
        let mut changed = false;
        for (position, block) in ir.blocks.iter().enumerate() {
            if !reached[position] {
                continue;
            }
            let mut held = holds[position];
            for instruction in &block.instructions {
                if spill.stores.contains(&instruction.address) {
                    continue;
                }
                let step = zero_step(instruction, convention).unwrap_or_else(|| {
                    step(instruction, ir.schema_version, &Sites::NONE, convention).0
                });
                match step {
                    Step::Plain { reads, writes, .. } => {
                        used |= reads & held;
                        held &= !writes;
                    }
                    Step::Call { .. } => held = 0,
                    Step::Unknown => {
                        used |= held;
                        held = 0;
                    }
                }
            }
            for next in &block.successors {
                let Some(&next) = index.get(next) else {
                    continue;
                };
                let merged = holds[next] | held;
                if !reached[next] || merged != holds[next] {
                    reached[next] = true;
                    holds[next] = merged;
                    changed = true;
                }
            }
        }
        if !changed {
            return spill.saved & !used;
        }
    }
    // No fixed point: nothing is claimed.
    0
}

pub(crate) fn is_known_non_float_return_entry(ir: &FunctionIr, callees: &dyn CalleeSource) -> bool {
    let aarch64_hint_ret_stub = ir.blocks.len() == 1
        && ir.blocks[0].successors.is_empty()
        && (1..=4).contains(&ir.blocks[0].instructions.len())
        && ir.blocks[0].instructions[..ir.blocks[0].instructions.len() - 1]
            .iter()
            .all(|insn| {
                matches!(
                    insn.effects.as_slice(),
                    [Effect::Nop | Effect::Aarch64Bti { .. }]
                )
            })
        && matches!(
            ir.blocks[0]
                .instructions
                .last()
                .map(|insn| insn.effects.as_slice()),
            Some([Effect::RegisterReturn { .. } | Effect::Return { .. }])
        );
    if aarch64_hint_ret_stub || callees.is_void_elf_lifecycle(ir.entry) {
        return true;
    }
    if callees
        .jni_registered_method(ir.entry)
        .is_some_and(|sig| sig.returns_non_float())
    {
        return true;
    }
    let own_raw = callees.raw_name(ir.entry);
    let own_fallback = if own_raw.is_some() {
        None
    } else {
        callees.defined_name(ir.entry)
    };
    if own_raw
        .as_deref()
        .or(own_fallback.as_deref())
        .map(symbol_float_info)
        .is_some_and(|(_, non_float)| non_float)
    {
        return true;
    }
    callees
        .prototype(&Callee::Address(ir.entry))
        .filter(|p| {
            p.row != super::calls::DECLARED_ROW && !super::library_types::is_entry_row(p.row)
        })
        .and_then(|p| super::protos::by_row_id(super::protos::RowId(p.row)))
        .filter(|row| !row.is_unprototyped())
        .is_some_and(|row| {
            row.result_kinds(super::abi::DataModel::Lp64)
                .iter()
                .all(|kind| matches!(kind, super::abi::ParamKind::Integer { .. }))
        })
}

pub(crate) fn aarch64_gpr_argument_register(name: &str) -> Option<u8> {
    match name {
        "x0" => Some(0),
        "x1" => Some(1),
        "x2" => Some(2),
        "x3" => Some(3),
        "x4" => Some(4),
        "x5" => Some(5),
        "x6" => Some(6),
        "x7" => Some(7),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Aarch64VariadicSpill {
    pub stores: BTreeSet<u64>,
    pub spilled_only_fpr: u16,
    pub spilled_only_gpr: u16,
}

fn is_valid_vr_offs_u32(val: u32) -> bool {
    let signed = val as i32;
    (-128..=-16).contains(&signed) && signed % 16 == 0
}

/// Recognizes an unfolded AArch64 `movk` OR/AND tree inserting `__vr_offs` (`0xff80..=0xfff0`).
fn is_movk_vr_offs_or(left: &crate::ir::Value, right: &crate::ir::Value, bits: u16) -> bool {
    use crate::ir::{BinaryOp, Value};
    let check = |and_side: &Value, const_side: &Value| -> bool {
        let Value::Constant {
            value: c,
            bits: c_bits,
        } = *const_side
        else {
            return false;
        };
        let Value::Binary {
            op: BinaryOp::And,
            left: inner_l,
            right: inner_r,
            ..
        } = and_side
        else {
            return false;
        };
        let has_mask = |mask: u64| {
            matches!(inner_l.as_ref(), Value::Constant { value, .. } if *value == mask)
                || matches!(inner_r.as_ref(), Value::Constant { value, .. } if *value == mask)
        };
        if bits == 64 && c_bits == 64 && has_mask(0xffff_0000_ffff_ffff) {
            let imm16 = ((c >> 32) & 0xffff) as u32;
            return (c & 0xffff_0000_ffff_ffff) == 0 && is_valid_vr_offs_u32(0xffff_0000 | imm16);
        }
        let imm16 = ((c >> 16) & 0xffff) as u32;
        (c & !0xffff_0000) == 0
            && is_valid_vr_offs_u32(0xffff_0000 | imm16)
            && (has_mask(0x0000_ffff) || has_mask(0xffff_ffff_0000_ffff))
    };
    check(left, right) || check(right, left)
}

fn ir_value_has_vr_offs_marker(value: &crate::ir::Value) -> bool {
    use crate::ir::Value;
    match value {
        Value::Constant { value: c, bits } => {
            is_valid_vr_offs_u32(*c as u32)
                || (*bits == 64 && is_valid_vr_offs_u32((*c >> 32) as u32) && {
                    let lo_u32 = (*c & 0xffff_ffff) as u32;
                    let lo = lo_u32 as i32;
                    // `0xffff_ffff` is produced by `movn xD, #0x7f, lsl #32` prior to `movk xD, #__gr_offs`.
                    lo_u32 == 0xffff_ffff || ((-64..=0).contains(&lo) && lo % 8 == 0)
                })
        }
        Value::Read { .. } | Value::Address { .. } | Value::Aarch64Aes { .. } => false,
        Value::Extend { value, .. }
        | Value::ByteSwap { value, .. }
        | Value::CountLeadingZeros { value, .. }
        | Value::RepeatLane { value, .. }
        | Value::PackedShiftLeft { value, .. } => ir_value_has_vr_offs_marker(value),
        Value::Binary {
            op,
            left,
            right,
            bits,
        } => {
            if *op == crate::ir::BinaryOp::Or && is_movk_vr_offs_or(left, right, *bits) {
                true
            } else {
                ir_value_has_vr_offs_marker(left) || ir_value_has_vr_offs_marker(right)
            }
        }
        Value::PackedBinary { left, right, .. }
        | Value::MultiplyHigh { left, right, .. }
        | Value::MipsDivide { left, right, .. }
        | Value::Arm32Add8Ge { left, right } => {
            ir_value_has_vr_offs_marker(left) || ir_value_has_vr_offs_marker(right)
        }
        Value::Arm32Select8 { left, right, ge } => {
            ir_value_has_vr_offs_marker(left)
                || ir_value_has_vr_offs_marker(right)
                || ir_value_has_vr_offs_marker(ge)
        }
        Value::Aarch64Intrinsic { operands, .. } => {
            operands.iter().any(ir_value_has_vr_offs_marker)
        }
        Value::Select {
            condition,
            when_true,
            when_false,
            ..
        } => {
            let cond_has = matches!(
                condition,
                crate::ir::SelectCondition::Compare { operands, .. }
                    if ir_value_has_vr_offs_marker(&operands[0])
                        || ir_value_has_vr_offs_marker(&operands[1])
            );
            cond_has
                || ir_value_has_vr_offs_marker(when_true)
                || ir_value_has_vr_offs_marker(when_false)
        }
        Value::ReadMemoryLanes { .. } => false,
    }
}

fn has_aarch64_vr_offs_marker(ir: &FunctionIr) -> bool {
    for block in &ir.blocks {
        for insn in &block.instructions {
            if let Some(bytes) = instruction_bytes(insn)
                && let Ok(word_bytes) = <[u8; 4]>::try_from(bytes.as_slice())
            {
                let word = u32::from_le_bytes(word_bytes);
                let imm16 = (word >> 5) & 0xffff;
                let is_movk_vr = is_valid_vr_offs_u32(0xffff_0000 | imm16)
                    && ((word & 0xffe0_0000) == 0xf2c0_0000
                        || (word & 0xffe0_0000) == 0x72a0_0000);
                // `movn wD, #imm` (`0x1280_0000`) or Clang 64-bit `movn xD, #imm, lsl #32` (`0x92c0_0000`)
                // where `~imm16` yields a valid `-(8 - K)*16` `__vr_offs` (`0x0f, 0x1f, .., 0x7f`).
                let is_movn_vr = is_valid_vr_offs_u32(!imm16)
                    && ((word & 0xffe0_0000) == 0x1280_0000
                        || (word & 0xffe0_0000) == 0x92c0_0000);
                if is_movk_vr || is_movn_vr {
                    return true;
                }
            }
            for effect in &insn.effects {
                let hit = match effect {
                    Effect::Write { value, .. } => ir_value_has_vr_offs_marker(value),
                    Effect::StorePair { first, second, .. } => {
                        ir_value_has_vr_offs_marker(first) || ir_value_has_vr_offs_marker(second)
                    }
                    _ => false,
                };
                if hit {
                    return true;
                }
            }
        }
    }
    false
}

fn frame_base_and_disp(
    address: &crate::ir::EffectiveAddress,
    aliases: &BTreeMap<String, (&'static str, i64)>,
) -> Option<(&'static str, i64)> {
    if address.index.is_some() || address.segment.is_some() || address.linear_bits.is_some() {
        return None;
    }
    let root = address.base.as_ref()?.root.as_str();
    let &(base, extra) = aliases.get(root)?;
    Some((base, extra.checked_add(address.displacement)?))
}

fn read_frame_alias(
    value: &crate::ir::Value,
    aliases: &BTreeMap<String, (&'static str, i64)>,
) -> Option<(&'static str, i64)> {
    let crate::ir::Value::Read { location } = value else {
        return None;
    };
    let crate::ir::Location::Register { slice } = location.as_ref() else {
        return None;
    };
    if slice.low_bit != 0 || slice.bits != 64 {
        return None;
    }
    aliases.get(slice.root.as_str()).copied()
}

fn update_frame_aliases(
    aliases: &mut BTreeMap<String, (&'static str, i64)>,
    effects: &[Effect],
    schema_version: u32,
) {
    use crate::ir::{BinaryOp, Location, Value};
    for effect in effects {
        if let Effect::Write {
            destination: Location::Register { slice },
            value,
            ..
        } = effect
            && slice.low_bit == 0
            && slice.bits == 64
        {
            let root = slice.root.as_str();
            if root != "sp" && root != "x29" && root.starts_with('x') && root != "xzr" {
                let next = match value {
                    Value::Read { .. } => read_frame_alias(value, aliases),
                    Value::Binary {
                        op: BinaryOp::Add,
                        left,
                        right,
                        bits: 64,
                    } => match (left.as_ref(), right.as_ref()) {
                        (src, Value::Constant { value: c, .. })
                        | (Value::Constant { value: c, .. }, src) => read_frame_alias(src, aliases)
                            .and_then(|(b, off)| off.checked_add(*c as i64).map(|n| (b, n))),
                        _ => None,
                    },
                    Value::Binary {
                        op: BinaryOp::Subtract,
                        left,
                        right,
                        bits: 64,
                    } => match right.as_ref() {
                        Value::Constant { value: c, .. } => read_frame_alias(left, aliases)
                            .and_then(|(b, off)| off.checked_sub(*c as i64).map(|n| (b, n))),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(alias) = next {
                    aliases.insert(root.to_owned(), alias);
                } else {
                    aliases.remove(root);
                }
                continue;
            }
        }
        match aarch64_effect_registers(effect, schema_version) {
            Some((_, writes)) => {
                for v in writes {
                    if let Variable::Register { root } = v
                        && root != "sp"
                        && root != "x29"
                    {
                        aliases.remove(&root);
                    }
                }
            }
            // An effect with no answer can write any register.
            None => aliases.retain(|root, _| root == "sp" || root == "x29"),
        }
    }
}

/// The registers one effect of an AArch64 function reads and writes:
/// [`effect_variables`], and for the effects only the native pipeline lowers
/// (`mrs`, `ccmp`, `udiv`, `rbit`, the atomics and pointer authentication)
/// the access that pipeline gives them. A stack-protector prologue reads
/// `tpidr_el0` with `mrs` between the saves of a `va_start` and the first
/// call, so without the second answer every saved argument register counts
/// as used. `None` only for an effect neither can describe.
fn aarch64_effect_registers(
    effect: &Effect,
    schema_version: u32,
) -> Option<(BTreeSet<Variable>, Vec<Variable>)> {
    effect_variables(effect, schema_version)
        .or_else(|| super::ssa_build::effect_access_vars(effect, false))
}

fn aarch64_reg_read_index(value: &crate::ir::Value, is_float: bool, bits: u16) -> Option<u8> {
    let crate::ir::Value::Read { location } = value else {
        return None;
    };
    let crate::ir::Location::Register { slice } = location.as_ref() else {
        return None;
    };
    if slice.low_bit != 0 || u16::from(slice.bits) != bits {
        return None;
    }
    let idx = if is_float {
        slice.root.strip_prefix('v')?.parse::<u8>().ok()?
    } else {
        slice.root.strip_prefix('x')?.parse::<u8>().ok()?
    };
    (idx < 8).then_some(idx)
}

#[derive(Clone, Copy)]
struct Aarch64SaveStore {
    address: u64,
    is_float: bool,
    reg: u8,
    base: &'static str,
    disp: i64,
}

fn extract_aarch64_save_stores(
    instruction: &InstructionIr,
    aliases: &BTreeMap<String, (&'static str, i64)>,
) -> Option<Vec<Aarch64SaveStore>> {
    if instruction.effects.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for effect in &instruction.effects {
        match effect {
            Effect::StorePair {
                address,
                element_bits,
                first,
                second,
            } if matches!(element_bits, 64 | 128) => {
                let is_float = *element_bits == 128;
                let (base, disp) = frame_base_and_disp(address, aliases)?;
                let r1 = aarch64_reg_read_index(first, is_float, *element_bits)?;
                let r2 = aarch64_reg_read_index(second, is_float, *element_bits)?;
                let stride = i64::from(*element_bits / 8);
                out.push(Aarch64SaveStore {
                    address: instruction.address,
                    is_float,
                    reg: r1,
                    base,
                    disp,
                });
                out.push(Aarch64SaveStore {
                    address: instruction.address,
                    is_float,
                    reg: r2,
                    base,
                    disp: disp.checked_add(stride)?,
                });
            }
            Effect::Write {
                destination: crate::ir::Location::Memory { address, bits },
                value,
                zero_extend_upper: false,
            } if matches!(bits, 64 | 128) => {
                let is_float = *bits == 128;
                let (base, disp) = frame_base_and_disp(address, aliases)?;
                let r = aarch64_reg_read_index(value, is_float, *bits)?;
                out.push(Aarch64SaveStore {
                    address: instruction.address,
                    is_float,
                    reg: r,
                    base,
                    disp,
                });
            }
            _ => return None,
        }
    }
    (!out.is_empty()).then_some(out)
}

type AddressVisitor<'a> = &'a mut dyn FnMut(Option<&str>, bool, i64, i64);

fn each_ir_address_in_value(value: &crate::ir::Value, found: AddressVisitor<'_>) {
    use crate::ir::Value;
    match value {
        Value::Read { location } => {
            if let crate::ir::Location::Memory { address, bits } = location.as_ref() {
                let base = address.base.as_ref().map(|s| s.root.as_str());
                found(
                    base,
                    address.index.is_some(),
                    address.displacement,
                    i64::from(*bits / 8),
                );
            }
        }
        Value::ReadMemoryLanes { address, bits, .. } => {
            let base = address.base.as_ref().map(|s| s.root.as_str());
            found(
                base,
                address.index.is_some(),
                address.displacement,
                i64::from(*bits / 8),
            );
        }
        Value::Extend { value, .. }
        | Value::ByteSwap { value, .. }
        | Value::CountLeadingZeros { value, .. }
        | Value::RepeatLane { value, .. }
        | Value::PackedShiftLeft { value, .. } => each_ir_address_in_value(value, found),
        Value::Binary { left, right, .. }
        | Value::PackedBinary { left, right, .. }
        | Value::MultiplyHigh { left, right, .. }
        | Value::MipsDivide { left, right, .. }
        | Value::Arm32Add8Ge { left, right } => {
            each_ir_address_in_value(left, found);
            each_ir_address_in_value(right, found);
        }
        Value::Arm32Select8 { left, right, ge } => {
            each_ir_address_in_value(left, found);
            each_ir_address_in_value(right, found);
            each_ir_address_in_value(ge, found);
        }
        Value::Aarch64Intrinsic { operands, .. } => {
            for operand in operands {
                each_ir_address_in_value(operand, found);
            }
        }
        Value::Select {
            condition,
            when_true,
            when_false,
            ..
        } => {
            if let crate::ir::SelectCondition::Compare { operands, .. } = condition {
                each_ir_address_in_value(&operands[0], found);
                each_ir_address_in_value(&operands[1], found);
            }
            each_ir_address_in_value(when_true, found);
            each_ir_address_in_value(when_false, found);
        }
        Value::Constant { .. } | Value::Address { .. } | Value::Aarch64Aes { .. } => {}
    }
}

fn each_ir_address_in_effect(effect: &Effect, found: AddressVisitor<'_>) {
    match effect {
        Effect::Write {
            destination, value, ..
        } => {
            if let crate::ir::Location::Memory { address, bits } = destination {
                let base = address.base.as_ref().map(|s| s.root.as_str());
                found(
                    base,
                    address.index.is_some(),
                    address.displacement,
                    i64::from(*bits / 8),
                );
            }
            each_ir_address_in_value(value, found);
        }
        Effect::StorePair {
            address,
            element_bits,
            first,
            second,
        } => {
            let base = address.base.as_ref().map(|s| s.root.as_str());
            found(
                base,
                address.index.is_some(),
                address.displacement,
                i64::from(*element_bits / 4),
            );
            each_ir_address_in_value(first, found);
            each_ir_address_in_value(second, found);
        }
        Effect::DiscardLoad { address, bits } => {
            let base = address.base.as_ref().map(|s| s.root.as_str());
            found(
                base,
                address.index.is_some(),
                address.displacement,
                i64::from(*bits / 8),
            );
        }
        Effect::StoreMemoryLanes {
            address,
            lane_bits,
            values,
            ..
        } => {
            let base = address.base.as_ref().map(|s| s.root.as_str());
            let size = i64::from(*lane_bits / 8).saturating_mul(values.len() as i64);
            found(
                base,
                address.index.is_some(),
                address.displacement,
                size.max(1),
            );
            for v in values {
                each_ir_address_in_value(v, found);
            }
        }
        _ => {}
    }
}

struct Aarch64VaSegment {
    block_start: u64,
    before_first_call: bool,
    fp_stores: BTreeSet<u64>,
    fp_saved_mask: u16,
    gpr_stores: BTreeSet<u64>,
    gpr_saved_mask: u16,
}

fn range_has_fixed_clash(
    ir: &FunctionIr,
    excluded_addrs: &BTreeSet<u64>,
    target_base: &str,
    low: i64,
    high: i64,
) -> bool {
    let mut clash = false;
    for block in &ir.blocks {
        for insn in &block.instructions {
            if excluded_addrs.contains(&insn.address) {
                continue;
            }
            for effect in &insn.effects {
                each_ir_address_in_effect(effect, &mut |base, has_index, disp, size| {
                    if base == Some(target_base) && !has_index {
                        let end = disp.saturating_add(size.max(1));
                        if disp < high && end > low {
                            clash = true;
                        }
                    }
                });
                if clash {
                    return true;
                }
            }
        }
    }
    false
}

fn aarch64_va_segments(ir: &FunctionIr) -> Vec<Aarch64VaSegment> {
    if !has_aarch64_vr_offs_marker(ir) {
        return Vec::new();
    }
    // The stores of a segment are named by their addresses. An instruction
    // read in place of a call (`outlined::inline`) may stand more than once
    // in the function: a store whose address does is no save store.
    let mut seen = BTreeSet::new();
    let repeated: BTreeSet<u64> = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .filter(|insn| !seen.insert(insn.address))
        .map(|insn| insn.address)
        .collect();
    let mut segments = Vec::new();
    for block in &ir.blocks {
        let mut saw_call = false;
        let mut run: Vec<Aarch64SaveStore> = Vec::new();
        let mut aliases: BTreeMap<String, (&'static str, i64)> =
            BTreeMap::from([("sp".to_owned(), ("sp", 0)), ("x29".to_owned(), ("x29", 0))]);
        let mut flush = |run: &mut Vec<Aarch64SaveStore>, before_call: bool| {
            if run.is_empty() {
                return;
            }
            for fp_base in ["sp", "x29"] {
                let mut slots: [Option<(i64, u64)>; 8] = [None; 8];
                let mut dup_or_bad = false;
                for st in run.iter().filter(|st| st.is_float && st.base == fp_base) {
                    if slots[st.reg as usize].is_some() {
                        dup_or_bad = true;
                        break;
                    }
                    slots[st.reg as usize] = Some((st.disp, st.address));
                }
                if dup_or_bad {
                    continue;
                }
                let mut matched_fp: Option<(BTreeSet<u64>, u16)> = None;
                for first_fp in 0usize..8 {
                    if !(first_fp..8).all(|r| slots[r].is_some()) {
                        continue;
                    }
                    let vr_base = slots[first_fp].expect("checked").0;
                    let contiguous = (first_fp..8)
                        .all(|i| slots[i].expect("checked").0 == vr_base + 16 * (i - first_fp) as i64);
                    if !contiguous {
                        continue;
                    }
                    let fp_addrs: BTreeSet<u64> =
                        (first_fp..8).map(|i| slots[i].expect("checked").1).collect();
                    let fp_high = vr_base + 16 * (8 - first_fp) as i64;
                    if !range_has_fixed_clash(ir, &fp_addrs, fp_base, vr_base, fp_high) {
                        let mask = ((1u16 << 8) - 1) & !((1u16 << first_fp) - 1);
                        matched_fp = Some((fp_addrs, mask));
                        break;
                    }
                }
                let Some((fp_addrs, fp_saved_mask)) = matched_fp else {
                    continue;
                };
                // Match paired GPR suffix `xK..x7` (`1 <= K <= 7`).
                let mut best_gpr: Option<(BTreeSet<u64>, u16)> = None;
                for gpr_base in ["sp", "x29"] {
                    let mut gpr_slots: [Option<(i64, u64)>; 8] = [None; 8];
                    let mut bad_dup = false;
                    for st in run.iter().filter(|st| !st.is_float && st.base == gpr_base) {
                        if gpr_slots[st.reg as usize].is_some() {
                            bad_dup = true;
                            break;
                        }
                        gpr_slots[st.reg as usize] = Some((st.disp, st.address));
                    }
                    if bad_dup {
                        continue;
                    }
                    for first in 1usize..8 {
                        if !(first..8).all(|r| gpr_slots[r].is_some()) {
                            continue;
                        }
                        // Reject partial suffix if an adjacent lower slot in the same base already exists contiguous to it.
                        let gr_base = gpr_slots[first].expect("checked").0;
                        if (first..8).all(|r| {
                            gpr_slots[r].expect("checked").0 == gr_base + 8 * (r - first) as i64
                        }) {
                            let gpr_addrs: BTreeSet<u64> = (first..8)
                                .map(|r| gpr_slots[r].expect("checked").1)
                                .collect();
                            let high = gr_base + 8 * (8 - first) as i64;
                            if !range_has_fixed_clash(ir, &gpr_addrs, gpr_base, gr_base, high) {
                                let mask = ((1u16 << 8) - 1) & !((1u16 << first) - 1);
                                best_gpr = Some((gpr_addrs, mask));
                                break;
                            }
                        }
                    }
                    if best_gpr.is_some() {
                        break;
                    }
                }
                let (gpr_stores, gpr_saved_mask) = best_gpr.unwrap_or_default();
                segments.push(Aarch64VaSegment {
                    block_start: block.start,
                    before_first_call: before_call,
                    fp_stores: fp_addrs,
                    fp_saved_mask,
                    gpr_stores,
                    gpr_saved_mask,
                });
                break;
            }
            run.clear();
        };
        for insn in &block.instructions {
            let has_call_or_barrier =
                insn.effects.iter().any(|e| {
                    matches!(
                        e,
                        Effect::Call { .. }
                            | Effect::AbiCall { .. }
                            | Effect::Opaque { .. }
                            | Effect::BoundedOpaque { .. }
                    )
                }) || effect_variables_writes_frame(&insn.effects, ir.schema_version);
            if has_call_or_barrier {
                flush(&mut run, !saw_call);
                aliases.retain(|k, _| k == "sp" || k == "x29");
                if insn
                    .effects
                    .iter()
                    .any(|e| matches!(e, Effect::Call { .. } | Effect::AbiCall { .. }))
                {
                    saw_call = true;
                }
                continue;
            }
            if !repeated.contains(&insn.address)
                && let Some(stores) = extract_aarch64_save_stores(insn, &aliases)
            {
                run.extend(stores);
            }
            update_frame_aliases(&mut aliases, &insn.effects, ir.schema_version);
        }
        flush(&mut run, !saw_call);
    }
    segments
}

fn effect_variables_writes_frame(effects: &[Effect], schema_version: u32) -> bool {
    effects.iter().any(|effect| {
        aarch64_effect_registers(effect, schema_version).is_some_and(|(_, writes)| {
            writes
                .iter()
                .any(|v| matches!(v, Variable::Register { root } if root == "sp" || root == "x29"))
        })
    })
}

pub(crate) fn aarch64_all_variadic_save_stores(ir: &FunctionIr) -> BTreeSet<u64> {
    let mut stores = BTreeSet::new();
    for seg in aarch64_va_segments(ir) {
        stores.extend(seg.fp_stores);
        stores.extend(seg.gpr_stores);
    }
    stores
}

pub(crate) fn aarch64_entry_variadic_spill(ir: &FunctionIr) -> Option<Aarch64VariadicSpill> {
    let candidates: Vec<Aarch64VaSegment> = aarch64_va_segments(ir)
        .into_iter()
        .filter(|seg| seg.before_first_call)
        .collect();
    if candidates.is_empty() {
        return None;
    }
    let convention = FloatConvention::Aapcs64;
    let index: BTreeMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let entry = *index.get(&ir.entry)?;

    // Forward MUST-hold intersection from `entry`: proves which entry FPRs/GPRs
    // remain untouched on all paths reaching the first store of a `va_start` segment.
    let step_must_writes = |instruction: &InstructionIr, cur_f: &mut u16, cur_g: &mut u16| {
        for effect in &instruction.effects {
            match effect {
                Effect::Call { .. } | Effect::AbiCall { .. } | Effect::Opaque { .. } => {
                    *cur_f = 0;
                    *cur_g = 0;
                }
                Effect::BoundedOpaque { registers, .. } => {
                    for root in registers {
                        if let Some(r) = argument_register(convention, root) {
                            *cur_f &= !(1 << r);
                        } else if let Some(r) = aarch64_gpr_argument_register(root) {
                            *cur_g &= !(1 << r);
                        }
                    }
                }
                _ => {
                    let Some((_, writes)) = aarch64_effect_registers(effect, ir.schema_version)
                    else {
                        *cur_f = 0;
                        *cur_g = 0;
                        continue;
                    };
                    for v in writes {
                        if let Variable::Register { root } = v {
                            if let Some(r) = argument_register(convention, &root) {
                                *cur_f &= !(1 << r);
                            } else if let Some(r) = aarch64_gpr_argument_register(&root) {
                                *cur_g &= !(1 << r);
                            }
                        }
                    }
                }
            }
        }
    };

    let mut must_f = vec![0u16; ir.blocks.len()];
    let mut must_g = vec![0u16; ir.blocks.len()];
    let mut must_reached = vec![false; ir.blocks.len()];
    must_f[entry] = 0xff;
    must_g[entry] = 0xff;
    must_reached[entry] = true;
    let mut converged = false;
    for _ in 0..MAX_PASSES {
        let mut changed = false;
        for (position, block) in ir.blocks.iter().enumerate() {
            if !must_reached[position] {
                continue;
            }
            let mut cur_f = must_f[position];
            let mut cur_g = must_g[position];
            for instruction in &block.instructions {
                step_must_writes(instruction, &mut cur_f, &mut cur_g);
            }
            for next in &block.successors {
                let Some(&next_idx) = index.get(next) else {
                    continue;
                };
                if !must_reached[next_idx] {
                    must_reached[next_idx] = true;
                    must_f[next_idx] = cur_f;
                    must_g[next_idx] = cur_g;
                    changed = true;
                } else {
                    let nf = must_f[next_idx] & cur_f;
                    let ng = must_g[next_idx] & cur_g;
                    if nf != must_f[next_idx] || ng != must_g[next_idx] {
                        must_f[next_idx] = nf;
                        must_g[next_idx] = ng;
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            converged = true;
            break;
        }
    }
    if !converged {
        return None;
    }

    let mut stores = BTreeSet::new();
    let mut combined_fpr_mask: Option<u16> = None;
    let mut combined_gpr_mask: Option<u16> = None;
    for (position, block) in ir.blocks.iter().enumerate() {
        if !must_reached[position] {
            continue;
        }
        let block_segs: Vec<&Aarch64VaSegment> = candidates
            .iter()
            .filter(|seg| seg.block_start == block.start)
            .collect();
        if block_segs.is_empty() {
            continue;
        }
        let mut seg_checked = vec![false; block_segs.len()];
        let mut cur_f = must_f[position];
        let mut cur_g = must_g[position];
        for instruction in &block.instructions {
            for (idx, seg) in block_segs.iter().enumerate() {
                if !seg_checked[idx]
                    && (seg.fp_stores.contains(&instruction.address)
                        || seg.gpr_stores.contains(&instruction.address))
                {
                    seg_checked[idx] = true;
                    if (cur_f & seg.fp_saved_mask) == seg.fp_saved_mask
                        && (cur_g & seg.gpr_saved_mask) == seg.gpr_saved_mask
                    {
                        stores.extend(&seg.fp_stores);
                        stores.extend(&seg.gpr_stores);
                        combined_fpr_mask = Some(match combined_fpr_mask {
                            Some(prev) => prev & seg.fp_saved_mask,
                            None => seg.fp_saved_mask,
                        });
                        combined_gpr_mask = Some(match combined_gpr_mask {
                            Some(prev) => prev & seg.gpr_saved_mask,
                            None => seg.gpr_saved_mask,
                        });
                    }
                }
            }
            step_must_writes(instruction, &mut cur_f, &mut cur_g);
        }
    }
    if stores.is_empty() {
        return None;
    }
    let fpr_saved_mask = combined_fpr_mask.unwrap_or(0);
    let gpr_saved_mask = combined_gpr_mask.unwrap_or(0);
    let mut holds_fpr = vec![0u16; ir.blocks.len()];
    let mut holds_gpr = vec![0u16; ir.blocks.len()];
    let mut reached = vec![false; ir.blocks.len()];
    holds_fpr[entry] = fpr_saved_mask;
    holds_gpr[entry] = gpr_saved_mask;
    reached[entry] = true;
    let mut used_fpr = 0u16;
    let mut used_gpr = 0u16;
    for _ in 0..MAX_PASSES {
        let mut changed = false;
        for (position, block) in ir.blocks.iter().enumerate() {
            if !reached[position] {
                continue;
            }
            let mut held_f = holds_fpr[position];
            let mut held_g = holds_gpr[position];
            for instruction in &block.instructions {
                if stores.contains(&instruction.address) {
                    continue;
                }
                let mut is_call = false;
                let mut is_unknown = false;
                let (mut f_reads, mut f_writes) = (0u16, 0u16);
                let (mut g_reads, mut g_writes) = (0u16, 0u16);
                for effect in &instruction.effects {
                    match effect {
                        Effect::Call { .. } | Effect::AbiCall { .. } => is_call = true,
                        Effect::Opaque { .. } => is_unknown = true,
                        Effect::BoundedOpaque { registers, .. } => {
                            for root in registers {
                                if let Some(r) = argument_register(convention, root) {
                                    f_writes |= 1 << r;
                                } else if let Some(r) = aarch64_gpr_argument_register(root) {
                                    g_writes |= 1 << r;
                                }
                            }
                            // BoundedOpaque may read any register it updates.
                            f_reads |= f_writes;
                            g_reads |= g_writes;
                        }
                        _ => {
                            let Some((reads, writes)) =
                                aarch64_effect_registers(effect, ir.schema_version)
                            else {
                                is_unknown = true;
                                continue;
                            };
                            for v in reads {
                                if let Variable::Register { root } = v {
                                    if let Some(r) = argument_register(convention, &root) {
                                        f_reads |= 1 << r;
                                    } else if let Some(r) = aarch64_gpr_argument_register(&root) {
                                        g_reads |= 1 << r;
                                    }
                                }
                            }
                            for v in writes {
                                if let Variable::Register { root } = v {
                                    if let Some(r) = argument_register(convention, &root) {
                                        f_writes |= 1 << r;
                                    } else if let Some(r) = aarch64_gpr_argument_register(&root) {
                                        g_writes |= 1 << r;
                                    }
                                }
                            }
                        }
                    }
                }
                if is_call {
                    held_f = 0;
                    held_g = 0;
                } else if is_unknown {
                    used_fpr |= held_f;
                    used_gpr |= held_g;
                    held_f = 0;
                    held_g = 0;
                } else {
                    used_fpr |= f_reads & held_f;
                    used_gpr |= g_reads & held_g;
                    held_f &= !f_writes;
                    held_g &= !g_writes;
                }
            }
            for next in &block.successors {
                let Some(&next_idx) = index.get(next) else {
                    continue;
                };
                let mf = holds_fpr[next_idx] | held_f;
                let mg = holds_gpr[next_idx] | held_g;
                if !reached[next_idx] || mf != holds_fpr[next_idx] || mg != holds_gpr[next_idx] {
                    reached[next_idx] = true;
                    holds_fpr[next_idx] = mf;
                    holds_gpr[next_idx] = mg;
                    changed = true;
                }
            }
        }
        if !changed {
            return Some(Aarch64VariadicSpill {
                stores,
                spilled_only_fpr: fpr_saved_mask & !used_fpr,
                spilled_only_gpr: gpr_saved_mask & !used_gpr,
            });
        }
    }
    None
}

/// The issues of a lifted Microsoft x64 function, sorted and without
/// duplicates. An issue's address is the instruction that left the value.
#[cfg(test)]
pub(crate) fn unrendered(ir: &FunctionIr) -> Vec<Issue> {
    unrendered_with(
        ir,
        &Sites::NONE,
        FloatConvention::MicrosoftX64,
        Observed::Definitions,
    )
}

/// [`unrendered`] when the text shows the floating-point registers of
/// `rendered` at its calls and jumps and the return register at its
/// returns.
#[cfg(test)]
fn unrendered_with(
    ir: &FunctionIr,
    rendered: &Sites,
    convention: FloatConvention,
    observed: Observed,
) -> Vec<Issue> {
    issues_from(&hidden(ir, rendered, convention, observed))
}

/// The issues one analysis gives, sorted and without duplicates.
fn issues_from(entries: &[Hidden]) -> Vec<Issue> {
    let mut issues: Vec<Issue> = entries
        .iter()
        .map(|entry| Issue {
            kind: entry.kind,
            address: Some(entry.definition),
        })
        .collect();
    issues.sort_by_key(|issue| (issue.kind, issue.address));
    issues.dedup();
    issues
}

/// Every place of a lifted function that needs a floating-point value the
/// text does not show, with the instruction or the entry that left the
/// value. The text shows the floating-point registers of `rendered` at its
/// calls and jumps and the return register at its returns.
///
/// Under [`Observed::Definitions`] only what an instruction of the function
/// wrote is tracked, and a call ends the argument registers. Under
/// [`Observed::EntryAndResults`] the return register's entry value and the
/// value a call leaves in it are tracked too, where the function's own code
/// can carry a floating-point value: it touches a floating-point register,
/// it leaves the function by a jump (a thunk hands its arguments on), or it
/// consists of a return alone (an identity function returns the register it
/// received). A function that calls without touching a floating-point
/// register is not one whose floating-point return values the text claims
/// to know, and its call results are not observed: reporting them would
/// name a floating-point argument the call does not have.
pub(crate) fn hidden_with_use_types(
    ir: &FunctionIr,
    rendered: &Sites,
    convention: FloatConvention,
    observed: Observed,
    use_types: bool,
) -> Vec<Hidden> {
    hidden_inner(ir, rendered, convention, observed, use_types)
}

pub(crate) fn hidden(
    ir: &FunctionIr,
    rendered: &Sites,
    convention: FloatConvention,
    observed: Observed,
) -> Vec<Hidden> {
    hidden_inner(ir, rendered, convention, observed, false)
}

fn hidden_inner(
    ir: &FunctionIr,
    rendered: &Sites,
    convention: FloatConvention,
    observed: Observed,
    use_types: bool,
) -> Vec<Hidden> {
    let arguments = convention.arguments();
    let index: BTreeMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let exit_code = |block: &crate::ir::IrBlock| {
        let Some(last) = block.instructions.last() else {
            return Exit::Other;
        };
        let leaves = |target: &ControlTarget| match target {
            ControlTarget::Direct { address } => !index.contains_key(address),
            _ => block.successors.is_empty(),
        };
        if last.effects.iter().any(|effect| {
            matches!(
                effect,
                Effect::Return { .. }
                    | Effect::RegisterReturn { .. }
                    | Effect::Arm32Return { .. }
                    | Effect::MipsReturn { .. }
            )
        }) {
            Exit::Return
        } else if last.effects.iter().any(
            |effect| matches!(effect, Effect::Branch { target, condition: None } if leaves(target)),
        ) {
            Exit::Leave
        } else {
            Exit::Other
        }
    };
    // Whether the function's own code can carry a floating-point value
    // without writing one of its registers: it touches one, it leaves by a
    // jump out of the function (a thunk hands its arguments on), its body is
    // a return alone (an identity function returns the register it
    // received), or it follows Go's register ABI, whose return register the
    // function's code mentions when it has a floating-point result (the Go
    // prologue spills the result registers around a stack-growth call). The
    // steps are built in one pass, which also tells whether the function
    // touches a floating-point register.
    let mut float_touch = false;
    // Row 83: the stores of a variadic prologue's register save area
    // (`variadic_spill`) copy the argument registers for `va_arg`. They
    // write memory, which the text shows, and are no floating-point use of
    // the registers: they neither read a tracked value nor make the
    // function one that carries a floating-point value.
    let spill = (observed == Observed::EntryAndResults && convention == FloatConvention::SysVAmd64)
        .then(|| variadic_spill(ir))
        .flatten();
    let aarch64_va_stores = if use_types
        && observed == Observed::EntryAndResults
        && convention == FloatConvention::Aapcs64
    {
        aarch64_all_variadic_save_stores(ir)
    } else {
        BTreeSet::new()
    };
    let mut steps: Vec<Vec<Step>> = Vec::with_capacity(ir.blocks.len());
    for block in &ir.blocks {
        let mut block_steps = Vec::with_capacity(block.instructions.len());
        for instruction in &block.instructions {
            if spill
                .as_ref()
                .is_some_and(|spill| spill.stores.contains(&instruction.address))
                || aarch64_va_stores.contains(&instruction.address)
            {
                block_steps.push(Step::Plain {
                    reads: 0,
                    writes: 0,
                    shown: true,
                    integer_written: false,
                });
                continue;
            }
            let (step, touches) = match (observed, zero_step(instruction, convention)) {
                // Row 83: a zeroing idiom reads nothing of its register.
                (Observed::EntryAndResults, Some(zero)) => (zero, true),
                _ => step(instruction, ir.schema_version, rendered, convention),
            };
            float_touch |= touches;
            block_steps.push(step);
        }
        steps.push(block_steps);
    }
    let exits: Vec<Exit> = ir.blocks.iter().map(exit_code).collect();
    let go = matches!(
        convention,
        FloatConvention::GoInternalAmd64 | FloatConvention::GoInternalArm64
    );
    let mentions = |root: &str| {
        ir.blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(|instruction| {
                instruction.effects.iter().any(|effect| {
                    effect_variables(effect, ir.schema_version).is_some_and(|(reads, writes)| {
                        reads.iter().chain(&writes).any(|variable| {
                            matches!(variable, Variable::Register { root: name } if name == root)
                        })
                    })
                })
            })
    };
    // A register the function's code writes, not one it only reads: Go's
    // first integer argument register is also its first integer result
    // register, so a read of it is no evidence that the text shows an
    // integer result.
    let writes_root = |root: &str| {
        ir.blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(|instruction| {
                instruction.effects.iter().any(|effect| {
                    effect_variables(effect, ir.schema_version).is_some_and(|(_, writes)| {
                        writes.iter().any(|variable| {
                            matches!(variable, Variable::Register { root: name } if name == root)
                        })
                    })
                })
            })
    };
    let return_mentioned = go && mentions(convention.return_register());
    let bare = steps.iter().all(|steps| {
        steps.iter().all(|step| {
            matches!(
                step,
                Step::Plain {
                    writes: 0,
                    shown: false,
                    ..
                }
            )
        })
    });
    let has_call = steps
        .iter()
        .flatten()
        .any(|step| matches!(step, Step::Call { .. }));
    // Whether the function carries a floating-point value itself (its
    // entry value is observed too) rather than only through a call result.
    let full = float_touch
        || bare
        || (!go && exits.iter().any(|exit| *exit == Exit::Leave))
        || (go && return_mentioned);
    // Whether the entry value may be the function's own return value: the
    // function touches a floating-point register, or its body is a return
    // alone (an identity function). Leaving by a jump on some path makes the
    // entry value one a thunk hands on at that jump (`full`), but it does not
    // make the function return it on another path: a function that does
    // integer work, never touches a floating-point register and tail-calls
    // (a destructor that ends in `operator delete`) has no floating-point
    // result, and its `ret` paths leave the received register unread.
    let entry_returns = float_touch || bare || (go && return_mentioned);
    // A function whose body is calls and a return alone: the callee's
    // floating-point result is this function's result, which only a
    // floating-point return register can show. Anything else on a path (a
    // branch, a load, arithmetic) makes the text show the integer result
    // instead, and no floating-point call result is claimed.
    let wrapper = has_call
        && ir.blocks.len() == 1
        && ir.blocks[0].successors.is_empty()
        && exits[0] == Exit::Return
        && steps[0].last().is_some()
        && steps[0][..steps[0].len() - 1].iter().all(|step| {
            matches!(
                step,
                Step::Call { .. }
                    | Step::Plain {
                        reads: 0,
                        writes: 0,
                        shown: false,
                        ..
                    }
            )
        });
    // Nothing can be hidden in a function that never touches a
    // floating-point register, unless a call result can reach a return.
    if !float_touch && !(observed == Observed::EntryAndResults && (full || wrapper)) {
        return Vec::new();
    }
    let observes_entry = observed == Observed::EntryAndResults && full;
    // A call result reaches a return in the return register even in a
    // function that otherwise does nothing with floating point (a wrapper
    // whose body is the call). It is observed at returns; at a call or a
    // jump out it is reported only for a function whose own code carries a
    // floating-point value, so an ordinary call-then-return wrapper is not
    // given a floating-point argument its call does not have.
    let observes_results = observed == Observed::EntryAndResults && (entry_returns || wrapper);
    let successors: Vec<Vec<usize>> = ir
        .blocks
        .iter()
        .map(|block| {
            block
                .successors
                .iter()
                .filter_map(|start| index.get(start).copied())
                .collect()
        })
        .collect();

    // What the text shows of the registers where a block leaves the
    // function: XMM0 at a rendered return, the argument registers of a
    // rendered jump.
    let exit_shown: Vec<u16> = ir
        .blocks
        .iter()
        .zip(&exits)
        .map(|(block, exit)| {
            let Some(last) = block.instructions.last() else {
                return 0;
            };
            match exit {
                Exit::Return => u16::from(rendered.returns.contains(&last.address)),
                Exit::Leave => u16::from(rendered.shown(last.address)),
                Exit::Other => 0,
            }
        })
        .collect();
    // Backward: the registers shown at the start of each block.
    let mut live_in = vec![0_u16; ir.blocks.len()];
    let live_out = |live_in: &[u16], block: usize| {
        successors[block]
            .iter()
            .fold(exit_shown[block], |all, &next| all | live_in[next])
    };
    // Only an exit the text shows, a shown call argument and a read by an
    // instruction make a register shown: without any of them (a function
    // that reads no floating-point register) every block's set stays empty.
    let any_shown = exit_shown.iter().any(|&shown| shown != 0)
        || steps.iter().flatten().any(|step| match *step {
            Step::Plain { reads, .. } => reads != 0,
            Step::Call { shown } => shown != 0,
            Step::Unknown => false,
        });
    for _ in 0..if any_shown { MAX_PASSES } else { 0 } {
        let mut changed = false;
        for block in (0..ir.blocks.len()).rev() {
            let mut live = live_out(&live_in, block);
            for &step in steps[block].iter().rev() {
                live = live_before(step, live, convention);
            }
            if live != live_in[block] {
                live_in[block] = live;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // The integer return register's value on each path, where the text
    // shows it as the return: 0 is the entry value or an unknown (not
    // shown), 1 a value an instruction wrote, 2 a call's result. A return
    // that shows an integer value keeps it, and the floating-point
    // register is not claimed as the return (the contention rule of
    // `emit::returned_at`).
    let integer_root = convention.integer_return_register();
    // A call leaves a result in the integer return register only where
    // the text shows one. The C conventions name their integer result
    // register at every call, so a call-then-return function shows the
    // callee's integer result and the floating-point register is not
    // claimed as the return. Go's register ABI names a result register only
    // where the function tracks it; a Go wrapper whose result is a float
    // never mentions the integer one, so it shows no integer return.
    let integer_mentioned = (!go && has_call) || writes_root(integer_root);
    // 0: entry or unknown; 1: written by an instruction; 2: a call's result;
    // UNREACHED: no path has reached the block yet. Every block but the
    // entry starts unreached, so that a join takes what its paths bring
    // rather than an entry value none of them carries.
    const UNREACHED: u8 = 3;
    let integer_merge = |a: u8, b: u8| {
        if a == b || b == UNREACHED {
            a
        } else if a == UNREACHED {
            b
        } else if a == 0 || b == 0 {
            0
        } else {
            1
        }
    };

    // Forward: for each argument register, the instruction that left a
    // value the text does not show, at the start of each block.
    // With the instruction: whether another has read the register since,
    // whether the value may be reported as a call argument (a call result
    // reported at returns only is not), and where the value came from on
    // the paths that bring it ([`Hidden::origins`]).
    type Held = [Option<(u64, bool, bool, u8)>; MAX_ARGUMENTS];
    let held_arguments = |held: &Held, site: u64| {
        let held = *held;
        (0..arguments).filter_map(move |register| {
            let (definition, read, at_call, origins) = held[register]?;
            at_call.then_some(Hidden {
                kind: IssueKind::FloatCallArgumentNotRendered,
                definition,
                site,
                register: register as u8,
                read,
                origins,
            })
        })
    };
    let merge = |into: &mut Held, from: &Held| {
        // Equal sets merge to themselves, the usual case once the first
        // pass is through.
        if into == from {
            return false;
        }
        let mut changed = false;
        for (slot, value) in into.iter_mut().zip(from) {
            let merged = match (*slot, *value) {
                (Some((a, read_a, call_a, from_a)), Some((b, read_b, call_b, from_b))) => Some((
                    a.min(b),
                    read_a || read_b,
                    call_a || call_b,
                    from_a | from_b,
                )),
                (a, b) => a.or(b),
            };
            changed |= merged != *slot;
            *slot = merged;
        }
        changed
    };
    let mut hidden_in = vec![[None; MAX_ARGUMENTS]; ir.blocks.len()];
    let mut integer_in = vec![UNREACHED; ir.blocks.len()];
    // What the function received in its floating-point return register,
    // when the text can carry a floating-point value without a write. The
    // entry's instruction address stands for the value.
    let entry_block = ir.blocks.iter().position(|block| block.start == ir.entry);
    if let Some(block) = entry_block {
        integer_in[block] = 0;
    }
    if observes_entry && let Some(block) = entry_block {
        hidden_in[block][0] = Some((ir.entry, false, true, ENTRY));
    }
    let mut issues = Vec::new();
    // What the text shows after each instruction of a block, kept for every
    // block in turn.
    let mut after: Vec<u16> = Vec::new();
    // Only a write of a tracked register asks what is shown after it: the
    // blocks without one (most blocks) need no such list.
    let writes_tracked: Vec<bool> = steps
        .iter()
        .map(|steps| {
            steps
                .iter()
                .any(|step| matches!(step, Step::Plain { writes, .. } if *writes != 0))
        })
        .collect();
    // The last pass runs once more after the fixed point and reports.
    let mut settled = false;
    for pass in 0..=MAX_PASSES {
        // Without a fixed point the last pass still reports what it has.
        let report = settled || pass == MAX_PASSES;
        let mut changed = false;
        for block in 0..ir.blocks.len() {
            if writes_tracked[block] {
                after.clear();
                after.resize(steps[block].len(), 0);
                let mut live = live_out(&live_in, block);
                for (position, &step) in steps[block].iter().enumerate().rev() {
                    after[position] = live;
                    live = live_before(step, live, convention);
                }
            }
            let mut hidden = hidden_in[block];
            let mut integer = integer_in[block];
            for (position, instruction) in ir.blocks[block].instructions.iter().enumerate() {
                match steps[block][position] {
                    Step::Plain {
                        reads,
                        writes,
                        integer_written,
                        ..
                    } => {
                        // Most instructions touch no tracked register.
                        let touched = if reads | writes == 0 {
                            &mut [][..]
                        } else {
                            &mut hidden[..]
                        };
                        for (register, slot) in touched.iter_mut().enumerate() {
                            if reads & (1 << register) != 0
                                && let Some((_, read, _, _)) = slot
                            {
                                *read = true;
                            }
                            if writes & (1 << register) != 0 {
                                *slot = (after[position] & (1 << register) == 0).then_some((
                                    instruction.address,
                                    false,
                                    true,
                                    WRITTEN,
                                ));
                            }
                        }
                        if integer_written {
                            integer = 1;
                        }
                    }
                    Step::Call { .. } => {
                        if report {
                            issues.extend(held_arguments(&hidden, instruction.address));
                        }
                        hidden = [None; MAX_ARGUMENTS];
                        // What the callee left in the floating-point return
                        // register reaches a later call, jump or return the
                        // same way an entry value does. At a call or a jump
                        // it is reported only when this function carries a
                        // floating-point value itself (`full`).
                        if observes_results {
                            hidden[0] = Some((instruction.address, false, entry_returns, RESULT));
                        }
                        if integer_mentioned {
                            integer = 2;
                        }
                    }
                    Step::Unknown => {
                        hidden = [None; MAX_ARGUMENTS];
                        integer = 0;
                    }
                }
            }
            if report && let Some(last) = ir.blocks[block].instructions.last() {
                match exits[block] {
                    Exit::Return => {
                        let integer_shown = matches!(integer, 1 | 2);
                        // A value an instruction wrote on every path is
                        // reported even beside an integer return value.
                        if let Some((definition, read, _, origins)) = hidden[0]
                            && (origins == WRITTEN || !integer_shown)
                            && !(origins == ENTRY && !entry_returns)
                        {
                            issues.push(Hidden {
                                kind: IssueKind::FloatReturnNotRendered,
                                definition,
                                site: last.address,
                                register: 0,
                                read,
                                origins,
                            });
                        }
                    }
                    Exit::Leave => issues.extend(held_arguments(&hidden, last.address)),
                    Exit::Other => {}
                }
            }
            for &next in &successors[block] {
                changed |= merge(&mut hidden_in[next], &hidden);
                let merged_integer = integer_merge(integer_in[next], integer);
                changed |= merged_integer != integer_in[next];
                integer_in[next] = merged_integer;
            }
        }
        if report {
            break;
        }
        settled = !changed;
    }
    issues.sort_by_key(|entry| {
        (
            entry.kind,
            entry.definition,
            entry.site,
            entry.register,
            entry.read,
            entry.origins,
        )
    });
    issues.dedup();
    issues
}

/// Add the issues of one [`hidden`] analysis to a function built from the
/// same `ir`.
pub(crate) fn report_from(entries: &[Hidden], function: &mut Function) {
    for issue in issues_from(entries) {
        if function.issues.contains(&issue) {
            continue;
        }
        if function.issues.len() < MAX_ISSUES {
            function.issues.push(issue);
        } else {
            function.omitted_issues += 1;
        }
    }
    function
        .issues
        .sort_by_key(|issue| (issue.kind, issue.address));
}

#[cfg(test)]
mod tests {
    //! Expected issues are worked out from the instruction listing beside
    //! each case and the Microsoft x64 convention.

    use super::*;
    use crate::ir::lift_function_for_schema;

    /// The issues of one block of a PE32+ x86-64 graph at 0x1000 with
    /// these instructions.
    fn issues(instructions: &[&[u8]]) -> Vec<(IssueKind, u64)> {
        unrendered(&lifted(instructions))
            .into_iter()
            .map(|issue| (issue.kind, issue.address.unwrap()))
            .collect()
    }

    fn lifted(instructions: &[&[u8]]) -> FunctionIr {
        let mut graph = super::super::macho_cleanup::tests::fixture();
        graph.architecture = "x86_64".to_owned();
        graph.format = "pe".to_owned();
        graph.exception_cleanup = None;
        graph.call_targets.clear();
        graph.blocks.truncate(1);
        graph.blocks[0].successors.clear();
        let template = graph.blocks[0].instructions[0].clone();
        graph.blocks[0].start = 0x1000;
        graph.entry = 0x1000;
        graph.blocks[0].instructions.clear();
        let mut address = 0x1000;
        for bytes in instructions {
            let mut record = template.clone();
            record.address = address;
            record.size = bytes.len() as u32;
            record.bytes = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            record.flow = "next".to_owned();
            record.text = String::new();
            address += bytes.len() as u64;
            graph.blocks[0].instructions.push(record);
        }
        lift_function_for_schema(&graph, crate::ir::X86_PACKED_CONVERT_IR_SCHEMA_VERSION)
    }

    const RET: &[u8] = &[0xc3];
    const CALL: &[u8] = &[0xe8, 0x10, 0, 0, 0];
    use IssueKind::{FloatCallArgumentNotRendered as Argument, FloatReturnNotRendered as Return};

    #[test]
    fn a_value_left_in_xmm0_at_a_return_is_reported_unless_the_text_shows_it() {
        // cvtsi2sd xmm0, ecx; ret: the result exists only in XMM0.
        assert_eq!(
            issues(&[&[0xf2, 0x0f, 0x2a, 0xc1], RET]),
            [(Return, 0x1000)]
        );
        // mov eax, ecx; ret: no XMM register is written.
        assert_eq!(issues(&[&[0x8b, 0xc1], RET]), []);
        // cvtsi2sd xmm4, ecx; ret: XMM4 returns nothing.
        assert_eq!(issues(&[&[0xf2, 0x0f, 0x2a, 0xe1], RET]), []);
        // cvtsi2sd xmm0, ecx; movaps xmm4, xmm0; ret: a copy into a
        // register this convention does not track shows nothing.
        assert_eq!(
            issues(&[&[0xf2, 0x0f, 0x2a, 0xc1], &[0x0f, 0x28, 0xe0], RET]),
            [(Return, 0x1000)]
        );
        // cvtsi2sd xmm0, ecx; movaps xmm4, xmm0; movaps xmm0, xmm4; ret:
        // the value comes back through the untracked register, so the copy
        // into XMM0 leaves it there unshown.
        assert_eq!(
            issues(&[
                &[0xf2, 0x0f, 0x2a, 0xc1],
                &[0x0f, 0x28, 0xe0],
                &[0x0f, 0x28, 0xc4],
                RET
            ]),
            [(Return, 0x1007)]
        );
        // cvtsi2sd xmm0, ecx; movq rax, xmm0; ret: a general register
        // carries the value into the text.
        assert_eq!(
            issues(&[
                &[0xf2, 0x0f, 0x2a, 0xc1],
                &[0x66, 0x48, 0x0f, 0x7e, 0xc0],
                RET
            ]),
            []
        );
        // xorps xmm0, xmm0; movups [rcx], xmm0; ret: the store shows it.
        assert_eq!(issues(&[&[0x0f, 0x57, 0xc0], &[0x0f, 0x11, 0x01], RET]), []);
        // movss xmm0, [rcx]; comiss xmm0, xmm1; ret: the compare shows it.
        assert_eq!(
            issues(&[&[0xf3, 0x0f, 0x10, 0x01], &[0x0f, 0x2f, 0xc1], RET]),
            []
        );
        // cvtsi2sd xmm0, ecx; mulsd xmm1, xmm0; ret: the only reader leaves
        // its own result in XMM1, which nothing shows.
        assert_eq!(
            issues(&[&[0xf2, 0x0f, 0x2a, 0xc1], &[0xf2, 0x0f, 0x59, 0xc8], RET]),
            [(Return, 0x1000)]
        );
        // cvtsi2sd xmm1, ecx; movaps xmm0, xmm1; ret: the copy is what
        // reaches the return.
        assert_eq!(
            issues(&[&[0xf2, 0x0f, 0x2a, 0xc9], &[0x0f, 0x28, 0xc1], RET]),
            [(Return, 0x1004)]
        );
        // cvtdq2pd xmm0, xmm0; ret: a packed conversion is no different.
        assert_eq!(
            issues(&[&[0xf3, 0x0f, 0xe6, 0xc0], RET]),
            [(Return, 0x1000)]
        );
    }

    #[test]
    fn a_call_takes_hidden_arguments_and_leaves_its_own_result() {
        // cvtsi2ss xmm1, ecx; call; ret: XMM1 is the second argument. After
        // the call XMM0 holds the callee's value, which the call shows.
        assert_eq!(
            issues(&[&[0xf3, 0x0f, 0x2a, 0xc9], CALL, RET]),
            [(Argument, 0x1000)]
        );
        // call; ret: nothing of this function's is in XMM0.
        assert_eq!(issues(&[CALL, RET]), []);
        // call; addss xmm0, xmm1; ret: computed from the callee's value.
        assert_eq!(
            issues(&[CALL, &[0xf3, 0x0f, 0x58, 0xc1], RET]),
            [(Return, 0x1005)]
        );
        // cvtsi2ss xmm4, ecx; call; ret: XMM4 passes no argument.
        assert_eq!(issues(&[&[0xf3, 0x0f, 0x2a, 0xe1], CALL, RET]), []);
        // movss xmm2, [rcx]; movss [rdx], xmm2; call; ret: the store shows it.
        assert_eq!(
            issues(&[
                &[0xf3, 0x0f, 0x10, 0x11],
                &[0xf3, 0x0f, 0x11, 0x12],
                CALL,
                RET
            ]),
            []
        );
        // cvtsi2ss xmm1, ecx; jmp rax: a jump out of the function is a call
        // whose callee returns to this function's caller.
        assert_eq!(
            issues(&[&[0xf3, 0x0f, 0x2a, 0xc9], &[0xff, 0xe0]]),
            [(Argument, 0x1000)]
        );
        // cvtsi2sd xmm0, ecx; cvtsi2ss xmm3, edx; call; ret: both.
        assert_eq!(
            issues(&[
                &[0xf2, 0x0f, 0x2a, 0xc1],
                &[0xf3, 0x0f, 0x2a, 0xda],
                CALL,
                RET
            ]),
            [(Argument, 0x1000), (Argument, 0x1004)]
        );
    }

    #[test]
    fn sites_keep_a_register_nothing_read_apart_from_one_an_instruction_read() {
        // cvtsi2sd xmm0, ecx; cvtsi2ss xmm3, edx; call; cvtsi2sd xmm0, ecx; ret:
        // two registers written for the call at 0x1008, and XMM0 written
        // for the return at 0x1011.
        let ir = lifted(&[
            &[0xf2, 0x0f, 0x2a, 0xc1],
            &[0xf3, 0x0f, 0x2a, 0xda],
            CALL,
            &[0xf2, 0x0f, 0x2a, 0xc1],
            RET,
        ]);
        let found = sites(&ir, FloatConvention::MicrosoftX64);
        assert_eq!(found.arguments, BTreeMap::from([(0x1008, 0b1001)]));
        assert!(found.spare.is_empty());
        assert_eq!(found.returns, BTreeSet::from([0x1011]));
        assert_eq!(found.shown(0x1008), 0b1001);
        assert_eq!(found.shown(0x1000), 0);

        // movss xmm1, [rcx]; movss xmm0, [rdx]; addss xmm0, xmm1; call; ret:
        // XMM0 holds the sum, written for the call at 0x100c. The addition
        // read XMM1, which may be its temporary.
        let ir = lifted(&[
            &[0xf3, 0x0f, 0x10, 0x09],
            &[0xf3, 0x0f, 0x10, 0x02],
            &[0xf3, 0x0f, 0x58, 0xc1],
            CALL,
            RET,
        ]);
        let found = sites(&ir, FloatConvention::MicrosoftX64);
        assert_eq!(found.arguments, BTreeMap::from([(0x100c, 0b01)]));
        assert_eq!(found.spare, BTreeMap::from([(0x100c, 0b10)]));
        assert!(found.returns.is_empty());
        assert_eq!(found.shown(0x100c), 0b11);

        // With XMM0 shown at the call, what was read into it is shown.
        let shown = Sites {
            arguments: BTreeMap::from([(0x100c, 0b01)]),
            ..Sites::default()
        };
        assert_eq!(
            unrendered_with(
                &ir,
                &shown,
                FloatConvention::MicrosoftX64,
                Observed::Definitions
            ),
            []
        );
        // With nothing shown there, both instructions are reported: the
        // one that left XMM1 and the one that left XMM0.
        assert_eq!(
            unrendered_with(
                &ir,
                &Sites::NONE,
                FloatConvention::MicrosoftX64,
                Observed::Definitions
            )
            .iter()
            .map(|issue| issue.address.unwrap())
            .collect::<Vec<_>>(),
            [0x1000, 0x1008]
        );
        // A shown return does not show what reaches a call.
        let shown = Sites {
            returns: BTreeSet::from([0x1011]),
            ..Sites::default()
        };
        assert_eq!(
            unrendered_with(
                &ir,
                &shown,
                FloatConvention::MicrosoftX64,
                Observed::Definitions
            )
            .len(),
            2
        );

        // cvtsi2ss xmm1, ecx; jmp rax: a jump out of the function is a
        // place like a call.
        let found = sites(
            &lifted(&[&[0xf3, 0x0f, 0x2a, 0xc9], &[0xff, 0xe0]]),
            FloatConvention::MicrosoftX64,
        );
        assert_eq!(found.arguments, BTreeMap::from([(0x1004, 0b10)]));

        // mov eax, ecx; ret: no place.
        assert!(
            sites(
                &lifted(&[&[0x8b, 0xc1], RET]),
                FloatConvention::MicrosoftX64
            )
            .is_empty()
        );
    }

    /// A function of three blocks: a store and a conditional branch, a jump
    /// out of the function (a tail call) and a return. This is the shape of a
    /// destructor that ends in `operator delete`. With `use_float` the store
    /// is preceded by a read of V0, which makes the function touch a
    /// floating-point register.
    fn tail_calling_function(use_float: bool) -> FunctionIr {
        use crate::analysis::{AnalysisStatus, BoundaryConfidence};
        use crate::ir::{
            ControlTarget, InstructionIr, IrBlock, LiftStatus, Location, RegisterSlice, Value,
        };
        let register = |root: &str, bits: u8| Location::Register {
            slice: RegisterSlice {
                root: root.into(),
                low_bit: 0,
                bits,
            },
        };
        let instruction = |address: u64, effects: Vec<Effect>| InstructionIr {
            address,
            size: 4,
            bytes: "00000000".into(),
            status: LiftStatus::Exact,
            effects,
            pe_import: None,
        };
        let mut first = vec![instruction(
            0x1000,
            vec![Effect::Write {
                destination: register("x1", 64),
                value: Value::Constant { value: 1, bits: 64 },
                zero_extend_upper: false,
            }],
        )];
        if use_float {
            first.push(instruction(
                0x1004,
                vec![Effect::Write {
                    destination: register("x2", 64),
                    value: Value::Read {
                        location: Box::new(register("v0", 64)),
                    },
                    zero_extend_upper: false,
                }],
            ));
        }
        first.push(instruction(
            0x1008,
            vec![Effect::Branch {
                target: ControlTarget::Direct { address: 0x1010 },
                condition: Some("ne".to_owned()),
            }],
        ));
        FunctionIr {
            schema_version: crate::ir::AARCH64_PE_GAPS_IR_SCHEMA_VERSION,
            source_schema_version: crate::ir::AARCH64_PE_GAPS_IR_SCHEMA_VERSION,
            entry: 0x1000,
            status: AnalysisStatus::Complete,
            boundary_confidence: BoundaryConfidence::Verified,
            blocks: vec![
                IrBlock {
                    start: 0x1000,
                    successors: vec![0x100c, 0x1010],
                    instructions: first,
                },
                IrBlock {
                    start: 0x100c,
                    successors: vec![],
                    instructions: vec![instruction(
                        0x100c,
                        vec![Effect::Branch {
                            target: ControlTarget::Direct { address: 0x9000 },
                            condition: None,
                        }],
                    )],
                },
                IrBlock {
                    start: 0x1010,
                    successors: vec![],
                    instructions: vec![instruction(
                        0x1010,
                        vec![Effect::Return { stack_pop_bytes: 0 }],
                    )],
                },
            ],
            exact_count: 0,
            partial_count: 0,
            opaque_count: 0,
            lift_coverage: Vec::new(),
        }
    }

    fn returns_reported(ir: &FunctionIr) -> usize {
        hidden(
            ir,
            &Sites::NONE,
            FloatConvention::Aapcs64,
            Observed::EntryAndResults,
        )
        .iter()
        .filter(|entry| entry.kind == IssueKind::FloatReturnNotRendered)
        .count()
    }

    #[test]
    fn a_tail_call_alone_does_not_make_the_entry_value_a_float_return() {
        // The function never touches a floating-point register and leaves by
        // a jump on one path; the other path returns with V0 unread. It has
        // no floating-point result.
        assert_eq!(returns_reported(&tail_calling_function(false)), 0);
        // The same shape reading V0: the entry value may be what it returns.
        assert_eq!(returns_reported(&tail_calling_function(true)), 1);
    }

    #[test]
    fn an_unmodeled_instruction_that_writes_xmm0_is_reported_too() {
        // vaddsd xmm0, xmm0, xmm1; ret: opaque under schema 48, and its
        // write of XMM0 is what reaches the return.
        assert_eq!(
            issues(&[&[0xc5, 0xfb, 0x58, 0xc1], RET]),
            [(Return, 0x1000)]
        );
    }
}

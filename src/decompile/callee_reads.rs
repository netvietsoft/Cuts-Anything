//! Which argument registers a function of the image reads before it writes
//! them: what call recovery may show at a call whose caller hands the
//! callee registers it never set itself (a wrapper that forwards its own
//! arguments, a tail jump).
//!
//! The answer is read from the callee's own instructions. The function at
//! the address is traversed and lifted as any other, and its pruned SSA
//! built without simplification. An argument register counts as read when
//! its entry value is an operand of something the body computes, stores,
//! compares or jumps through; a join of it counts when the join does. A
//! register the body only hands on to another function of the image (as
//! the same argument register of a call under the same convention, or
//! still in place at a direct tail jump) counts when that function reads
//! it, followed a bounded number of steps. Nothing else counts: a register
//! merely observed at a return, a register handed to an import, or a
//! register the body never mentions.
//!
//! All of it is a lower bound. A traversal or a build stopped by a limit
//! reports what it saw; a callee that cannot be analysed has no answer. A
//! register reported read is read on some path of the callee's own code,
//! so an argument shown from it is never one the callee ignores. Partial
//! register writes (`Insert`) carry the old value only when something
//! reads the merged value.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::mem::Discriminant;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use crate::analysis::{AnalysisStatus, Limits};
use crate::image::{Image, OwnedSnapshot};
use crate::ir::{
    AARCH64_PE_GAPS_IR_SCHEMA_VERSION, BinaryOp, CallConvention, ControlTarget, Effect, FunctionIr,
    IR_SCHEMA_VERSION, LiftStatus, lift_function_for_schema,
};
use crate::ssa::Variable;

use super::calls::argument_registers;
use super::hir::{ArgLoc, Function, IssueKind, Op, Target, Terminator, ValueId};
use super::library_types::{BodyReturn, BodySignature};
use super::profile::ProfileId;
use super::return_uses::{CallerIndex, UnreadResult};
use super::ssa_build::{self, BuildOptions};

/// Bounds of one callee's traversal: wrappers and argument checks are
/// short, and a lower bound is all that is promised.
const LIMITS: Limits = Limits {
    max_instructions: 512,
    max_blocks: 64,
};
/// Construction work for one callee.
const WORK_BUDGET: u64 = 500_000;
/// Functions a chain of forwarding wrappers is followed through.
pub const MAX_DEPTH: usize = 3;
/// Function bodies one answer looks at, the queried one included: each
/// body may forward to many functions, so the depth alone does not bound
/// the work of one query.
pub const MAX_BODIES: usize = 64;
/// Depth and body limits for float signature and pure-float arity propagation.
const MAX_FLOAT_DEPTH: usize = 8;
const MAX_FLOAT_BODIES: usize = 128;
/// Answers one process keeps per image.
const MAX_CACHED: usize = 1 << 18;

/// What one function's body does with its argument registers, as masks
/// over [`argument_registers`] of the convention (bit `i` for the `i`th
/// register).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BodyReads {
    /// Registers whose entry value the body itself reads.
    pub direct: u32,
    /// Registers handed unchanged to another function of the image, by its
    /// address: the same register of a direct call under the convention,
    /// or the register still in place at a direct jump out of the body.
    pub forwarded: Vec<(u64, u32)>,
}

impl BodyReads {
    /// The registers the body reads, with each forwarded register counted
    /// when `reads` says its destination reads it.
    pub fn resolve(&self, mut reads: impl FnMut(u64) -> Option<u32>) -> u32 {
        let mut mask = self.direct;
        for &(destination, handed) in &self.forwarded {
            if handed & !mask == 0 {
                continue;
            }
            if let Some(read) = reads(destination) {
                mask |= handed & read;
            }
        }
        mask
    }
}

/// The argument registers of `convention` that a built (unsimplified)
/// function reads, and those it hands on. See the module documentation.
///
/// `tail_jumps` are the addresses of the jumps the graph names as jumps to
/// another function's start (`GraphSideInfo::tail_jumps`): only through
/// those is a register handed on. Any other exit of the blocks (an edge a
/// traversal limit cut) leads into the same function.
pub fn body_reads(
    function: &Function,
    convention: CallConvention,
    tail_jumps: &[u64],
) -> BodyReads {
    let registers = argument_registers(convention);
    let var_of = |root: &str| {
        function.vars.iter().position(
            |var| matches!(&var.variable, Variable::Register { root: name } if name == root),
        )
    };
    // Bit of each variable that is an argument register.
    let mut bit_of: HashMap<usize, u32> = HashMap::new();
    // Argument registers the body never names: they reach every exit as
    // they came.
    let mut unnamed = 0u32;
    for (index, root) in registers.iter().enumerate().take(32) {
        match var_of(root) {
            Some(var) => {
                bit_of.insert(var, 1 << index);
            }
            None => unnamed |= 1 << index,
        }
    }
    let mut result = BodyReads::default();
    let count = function.values.len();
    let mut used = vec![false; count];
    let mut work: Vec<ValueId> = Vec::new();
    let mark = |id: ValueId, used: &mut Vec<bool>, work: &mut Vec<ValueId>| {
        if let Some(slot) = used.get_mut(id as usize)
            && !std::mem::replace(slot, true)
        {
            work.push(id);
        }
    };
    // The entry value of an argument register, when `id` is one.
    let entry_bit = |id: ValueId| -> u32 {
        match function.values.get(id as usize).map(|value| &value.op) {
            Some(Op::LiveIn(var)) => bit_of.get(&usize::from(*var)).copied().unwrap_or(0),
            _ => 0,
        }
    };
    let mut forwarded: Vec<(u64, u32)> = Vec::new();
    let forward = |destination: u64, bit: u32, forwarded: &mut Vec<(u64, u32)>| {
        if bit == 0 {
            return;
        }
        match forwarded
            .iter_mut()
            .find(|(known, _)| *known == destination)
        {
            Some((_, mask)) => *mask |= bit,
            None => forwarded.push((destination, bit)),
        }
    };
    // The argument a call or jump hands on in register `var`, when it is
    // that register's own entry value.
    let handed_bit = |var: usize, value: ValueId| -> u32 {
        let bit = bit_of.get(&var).copied().unwrap_or(0);
        if bit != 0 && entry_bit(value) == bit {
            bit
        } else {
            0
        }
    };
    let mut operands: Vec<ValueId> = Vec::new();
    // Values the body only stores, decided below.
    let mut stored: Vec<ValueId> = Vec::new();
    for (index, block) in function.blocks.iter().enumerate() {
        for &id in &block.body {
            let Some(value) = function.values.get(id as usize) else {
                continue;
            };
            operands.clear();
            match &value.op {
                Op::Call(site) => {
                    if let Target::Indirect { value } = site.target {
                        operands.push(value);
                    }
                    if let (Target::Direct { address }, Some(same)) = (site.target, site.convention)
                        && same == convention
                    {
                        for arg in &site.args {
                            let ArgLoc::Register(var) = arg.loc;
                            forward(
                                address,
                                handed_bit(usize::from(var), arg.value),
                                &mut forwarded,
                            );
                        }
                    }
                }
                // The old value of a partial write is read only when the
                // merged value is.
                Op::Insert { v, .. } => operands.push(*v),
                // A join is read only when something reads it.
                Op::Phi { .. } => {}
                // `xor r, r` and `sub r, r` zero a register whatever it
                // held: the idiom reads nothing.
                Op::Bin(BinaryOp::Xor | BinaryOp::Subtract, a, b)
                    if same_bits(function, *a, *b) => {}
                Op::Flags {
                    op: BinaryOp::Xor | BinaryOp::Subtract,
                    a,
                    b,
                    prev,
                    ..
                } if same_bits(function, *a, *b) => operands.extend(*prev),
                Op::Store { mem_in, addr, v } => {
                    operands.push(*mem_in);
                    operands.push(*addr);
                    stored.push(*v);
                }
                op => op.for_each_operand(|operand| operands.push(operand)),
            }
            for &operand in &operands {
                mark(operand, &mut used, &mut work);
            }
        }
        operands.clear();
        match &block.term {
            Terminator::Branch { cond, .. } => operands.push(*cond),
            Terminator::Switch { sel, .. } => operands.push(*sel),
            Terminator::IndirectJump { target, .. } => operands.push(*target),
            Terminator::Unrecovered {
                target: Some(destination),
                targets,
                values,
            } if targets.is_empty()
                && block
                    .insn_count
                    .checked_sub(1)
                    .and_then(|last| function.insns.get((block.first_insn + last) as usize))
                    .is_some_and(|insn| tail_jumps.contains(&insn.address)) =>
            {
                // A register the body never names still holds its entry
                // value at the jump unless a call or an unmodeled
                // instruction on the way may have changed it.
                if !super::calls::unnamed_may_change(function, index) {
                    forward(*destination, unnamed, &mut forwarded);
                }
                for &(loc, value) in values {
                    forward(
                        *destination,
                        handed_bit(usize::from(loc.var()), value),
                        &mut forwarded,
                    );
                }
            }
            // A return's observed state and the return address are not
            // reads of an argument.
            _ => {}
        }
        for &operand in &operands {
            mark(operand, &mut used, &mut work);
        }
    }
    // A System V function that reads AL at entry is variadic: AL holds the
    // number of vector registers its caller used, and the prologue stores
    // every argument register into its register save area for `va_arg`,
    // whether or not the call passed one. Those stores are no evidence of
    // a parameter; every other use still is. Elsewhere a store of a
    // register (MSVC's home-space spill of a parameter) is a read.
    let variadic = convention == CallConvention::SysvAmd64
        && var_of("rax").is_some_and(|rax| {
            function.values.iter().enumerate().any(|(id, value)| {
                matches!(value.op, Op::LiveIn(var) if usize::from(var) == rax) && used[id]
            })
        });
    if !variadic {
        for &value in &stored {
            mark(value, &mut used, &mut work);
        }
    }
    while let Some(id) = work.pop() {
        match &function.value(id).op {
            Op::Phi { inputs, .. } => {
                for &(_, input) in inputs.iter() {
                    mark(input, &mut used, &mut work);
                }
            }
            Op::Insert { into, .. } => mark(*into, &mut used, &mut work),
            _ => {}
        }
    }
    for (id, used) in used.iter().enumerate() {
        if *used {
            result.direct |= entry_bit(id as ValueId);
        }
    }
    forwarded.sort_unstable();
    result.forwarded = forwarded;
    result
}

/// Whether two values are the same bits of one value: the same value, or
/// the same low-aligned slice of it (`xor ecx, ecx` reads ECX twice).
fn same_bits(function: &Function, a: ValueId, b: ValueId) -> bool {
    let slice = |mut id: ValueId| {
        let mut lo = 0u32;
        for _ in 0..8 {
            match function.values.get(id as usize).map(|value| &value.op) {
                Some(Op::Extract { lo: low, v }) => {
                    lo += u32::from(*low);
                    id = *v;
                }
                _ => break,
            }
        }
        (id, lo)
    };
    let bits = |id: ValueId| function.values.get(id as usize).map(|value| value.bits);
    a == b || (bits(a) == bits(b) && slice(a) == slice(b))
}

/// The analyzer a callee's graph is read with. Callee answers are recorded
/// in the artifacts of every sweep profile: a PE ARM64 image keeps the
/// graphs of the analyzer before sweep v121 (no literal loads), except an
/// ARM64X image, whose x64 ranges need the code map. Every other image
/// keeps the analyzer of sweeps v112 to v123, which reads PE x64 unwind
/// records only from read-only data (`PrePeUnwindInCode` is `Current`
/// without reading them from code).
fn pinned_analysis_profile(image: &Image) -> crate::analysis::AnalysisProfile {
    if image.info.format == "pe"
        && image.info.architecture == "aarch64"
        && image.pe_hybrid().is_none()
    {
        crate::analysis::AnalysisProfile::PreXbeKernelImports
    } else {
        crate::analysis::AnalysisProfile::PrePeUnwindInCode
    }
}

/// Bounds of the graph of a callee whose own signature the callee-types
/// layer reads: larger than a wrapper's, so most callees are read whole;
/// a callee past them has no signature.
const SIGNATURE_LIMITS: Limits = Limits {
    max_instructions: 4096,
    max_blocks: 512,
};

/// The signature the text of the function at `entry` gives itself when it
/// is decompiled on its own under `profile` (the callee-types layer, see
/// `library_types::BodySignature`). Only a whole graph whose text is
/// complete answers (or, from row 83, partial only because a floating-point
/// value is not shown; see [`signature_of_output`]): a text with a part
/// left out may type what it shows otherwise than the whole function
/// would. `None` when there is no answer or it says nothing.
pub fn body_signature(
    image: &Image,
    entry: u64,
    profile: &'static super::profile::SemanticProfile,
    callees: &dyn super::calls::CalleeSource,
) -> Option<BodySignature> {
    let graph = crate::analysis::analyze_function_with_profile(
        image,
        entry,
        SIGNATURE_LIMITS,
        pinned_analysis_profile(image),
        None,
    )
    .ok()?;
    if graph.status != crate::analysis::AnalysisStatus::Complete {
        return None;
    }
    let format = graph.format.clone();
    let architecture = graph.architecture.clone();
    let output = super::pipeline::run_owned_with(
        graph,
        &super::pipeline::Context::for_profile(profile),
        callees,
    );
    signature_of_output(&output, entry, &format, &architecture)
}

/// What the complete text `output` of the function at `entry` (or, from row
/// 83, one partial only for a floating-point value not shown) says of its
/// own signature (see [`body_signature`]).
pub(crate) fn signature_of_output(
    output: &super::pipeline::Output,
    entry: u64,
    format: &str,
    architecture: &str,
) -> Option<BodySignature> {
    // From row 83 a text that is partial only because a floating-point
    // value is not shown (`xmm_results`) still answers for its integer
    // parameters: that reason names an XMM0/V0 value the text leaves out at
    // a call or a return, and says nothing of what the body does with its
    // integer argument registers. Its result is not answered when the value
    // left out may be the result.
    let float_reason = |unknown: &crate::decompile::Unknown, kind| {
        unknown.reason == super::listing::issue_reason(kind)
    };
    let float_only = output.decompilation.status == crate::decompile::DecompilationStatus::Partial
        && super::profile::base_profile_id(output.profile.id)
            >= super::profile::SYSTEM_FLOAT_VALUES_PROFILE
        && output.decompilation.omitted_unknowns == 0
        && output.decompilation.unknowns.iter().all(|unknown| {
            float_reason(unknown, IssueKind::FloatReturnNotRendered)
                || float_reason(unknown, IssueKind::FloatCallArgumentNotRendered)
        });
    if output.decompilation.status != crate::decompile::DecompilationStatus::Complete && !float_only
    {
        return None;
    }
    let float_result = float_only
        && output
            .decompilation
            .unknowns
            .iter()
            .any(|unknown| float_reason(unknown, IssueKind::FloatReturnNotRendered));
    let emitted = output.emitted.as_ref()?;
    let typing = emitted.types.as_ref()?;
    let function = output.ssa.hir()?;
    let convention = super::calls::convention_for_image(format, architecture)?;
    let (params, typed) = typing.body_types(function, convention);
    let void = matches!(emitted.summary.returns, super::summary::Returns::Nothing)
        || output
            .decompilation
            .library_types
            .as_ref()
            .and_then(|types| types.returns.as_ref())
            .is_some_and(|returns| returns.ty == "void");
    let returns = match typed {
        _ if float_result => BodyReturn::Unknown,
        Some(ty) if !void => BodyReturn::Typed(ty),
        None if void => BodyReturn::Void,
        _ => BodyReturn::Unknown,
    };
    let name = emitted
        .summary
        .name
        .clone()
        .unwrap_or_else(|| format!("sub_{entry:x}"));
    let signature = BodySignature {
        name,
        params,
        returns,
    };
    (!signature.is_empty()).then_some(signature)
}

/// The argument reads of the function at `entry` of `image`, under
/// `convention`, without following what it forwards. `None` when the
/// function cannot be traversed, lifted or built.
pub fn analyze(image: &Image, entry: u64, convention: CallConvention) -> Option<BodyReads> {
    let profile = super::profile::profile(super::profile::NATIVE_HIR_PROFILE)?;
    let graph = crate::analysis::analyze_function_with_profile(
        image,
        entry,
        LIMITS,
        pinned_analysis_profile(image),
        None,
    )
    .ok()?;
    let ir = lift_function_for_schema(&graph, profile.ir_schema);
    let tail_jumps = super::pipeline::GraphSideInfo::from_graph(&graph).tail_jumps;
    drop(graph);
    let options = BuildOptions {
        work_budget: WORK_BUDGET,
        call_results: true,
        ..BuildOptions::default()
    };
    let build = ssa_build::build(&ir, &options).ok()?;
    Some(body_reads(&build.function, convention, &tail_jumps))
}

/// The argument registers the functions of one stored binary read, opened
/// lazily from the store and remembered for the process.
pub struct StoredReads {
    root: PathBuf,
    binary_id: String,
    snapshot: Option<OwnedSnapshot>,
    image: OnceLock<Option<Box<Image>>>,
    bodies: Mutex<HashMap<(u64, Discriminant<CallConvention>), Option<BodyReads>>>,
    /// Callee signatures (the callee-types layer), by entry and profile.
    signatures: Mutex<HashMap<(u64, ProfileId), Option<Arc<BodySignature>>>>,
    /// The image's caller index (the return-types layer), built on first
    /// use; `Some(None)` when the image has none.
    callers: Mutex<Option<Option<Arc<CallerIndex>>>>,
    /// Unread-result answers (the return-types layer), by entry.
    unread: Mutex<HashMap<u64, Option<Arc<UnreadResult>>>>,
    /// Intra-module callee float argument register upper bounds (number of
    /// float arg registers `0..=8` that may be read; `None` if unknown).
    float_bounds: Mutex<HashMap<(u64, Discriminant<CallConvention>), Option<u8>>>,
    /// Intra-module callees proven never to return a floating-point value.
    float_voids: Mutex<HashMap<(u64, Discriminant<CallConvention>), bool>>,
    /// Android `JNINativeMethod` `(name, signature, fnPtr)` registrations found
    /// in readable data segments of 64-bit ELF images.
    jni_methods: OnceLock<HashMap<u64, Arc<super::library_types::jni::JniFunctionSig>>>,
    /// ELF `.plt` stub and defined function symbol names, keyed by address.
    callee_symbols: OnceLock<HashMap<u64, String>>,
    /// ELF `.init`/`.fini`/`.init_array`/`.fini_array`/`.preinit_array` entry points.
    lifecycle_entries: OnceLock<HashSet<u64>>,
    /// Exact pure-float argument counts (`1..=8`) for callees proven to take 0
    /// GPR arguments and 0 stack arguments.
    pure_float_arities: Mutex<HashMap<(u64, Discriminant<CallConvention>), Option<u8>>>,
}

impl fmt::Debug for StoredReads {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredReads")
            .field("binary_id", &self.binary_id)
            .finish_non_exhaustive()
    }
}

impl StoredReads {
    pub fn new(root: PathBuf, binary_id: String) -> Self {
        Self {
            root,
            binary_id,
            snapshot: None,
            image: OnceLock::new(),
            bodies: Mutex::new(HashMap::new()),
            signatures: Mutex::new(HashMap::new()),
            callers: Mutex::new(None),
            unread: Mutex::new(HashMap::new()),
            float_bounds: Mutex::new(HashMap::new()),
            float_voids: Mutex::new(HashMap::new()),
            jni_methods: OnceLock::new(),
            callee_symbols: OnceLock::new(),
            lifecycle_entries: OnceLock::new(),
            pure_float_arities: Mutex::new(HashMap::new()),
        }
    }

    /// Set the input before publishing this private reader to sweep workers.
    pub(super) fn use_owned_snapshot(&mut self, snapshot: OwnedSnapshot) {
        self.snapshot = Some(snapshot);
    }

    fn image(&self) -> Option<&Image> {
        self.image
            .get_or_init(|| {
                if let Some(snapshot) = &self.snapshot {
                    return snapshot.open().ok().map(Box::new);
                }
                match crate::lookup::open_image_in_store(&self.root, &self.binary_id) {
                    Ok(crate::lookup::OpenedImage::Image(image)) => Some(image),
                    _ => None,
                }
            })
            .as_deref()
    }

    pub fn jni_registered_method(
        &self,
        address: u64,
    ) -> Option<Arc<super::library_types::jni::JniFunctionSig>> {
        let map = self
            .jni_methods
            .get_or_init(|| self.image().map(scan_elf_jni_methods).unwrap_or_default());
        map.get(&address).cloned()
    }

    pub fn is_void_elf_lifecycle(&self, address: u64) -> bool {
        self.lifecycle_entries
            .get_or_init(|| {
                self.image()
                    .and_then(|img| img.elf_lifecycle_starts().ok())
                    .map(|starts| starts.entries.into_iter().map(|e| e.address).collect())
                    .unwrap_or_default()
            })
            .contains(&address)
    }

    fn callee_symbol(&self, entry: u64) -> Option<&str> {
        self.callee_symbols
            .get_or_init(|| self.image().map(build_callee_symbols).unwrap_or_default())
            .get(&entry)
            .map(String::as_str)
    }

    fn known_callee_float_info(&self, entry: u64) -> Option<(Option<u8>, bool)> {
        if self.is_void_elf_lifecycle(entry) {
            return Some((Some(0), true));
        }
        if let Some(sig) = self.jni_registered_method(entry) {
            return Some((sig.float_param_count(), sig.returns_non_float()));
        }
        self.callee_symbol(entry)
            .map(super::xmm_results::symbol_float_info)
    }

    fn body(&self, entry: u64, convention: CallConvention) -> Option<BodyReads> {
        let key = (entry, std::mem::discriminant(&convention));
        if let Some(known) = self
            .bodies
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&key)
        {
            return known.clone();
        }
        let image = self.image()?;
        let found = analyze(image, entry, convention);
        if image.capture_failure().is_some() {
            // `found` may be "no answer" only because a read of the verified
            // capture failed. It is not remembered, and the sweep records
            // nothing computed after that read.
            return found;
        }
        let mut bodies = self
            .bodies
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if bodies.len() < MAX_CACHED {
            bodies.insert(key, found.clone());
        }
        found
    }

    /// The signature the text of the function at `entry` gives itself under
    /// `profile` (see [`body_signature`]), read once per process. `callees`
    /// are the names this reader belongs to.
    pub fn body_signature(
        &self,
        entry: u64,
        profile: &'static super::profile::SemanticProfile,
        callees: &dyn super::calls::CalleeSource,
    ) -> Option<Arc<BodySignature>> {
        let key = (entry, profile.id);
        if let Some(known) = self
            .signatures
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&key)
        {
            return known.clone();
        }
        let image = self.image()?;
        // Not held while the callee is decompiled: that may ask this
        // reader again.
        let found = body_signature(image, entry, profile, callees).map(Arc::new);
        if image.capture_failure().is_some() || super::cancel::requested() {
            // An answer cut short by a failed read of the verified capture
            // or by cancellation is not remembered; the output it went
            // into is not kept either.
            return found;
        }
        let mut signatures = self
            .signatures
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if signatures.len() < MAX_CACHED {
            signatures.insert(key, found.clone());
        }
        found
    }

    /// Whether every caller in the image ignores the result of the function
    /// at `entry` (the return-types layer, see `return_uses`), read once per
    /// process from the image's caller index, itself built once.
    pub fn unread_result(&self, entry: u64) -> Option<Arc<UnreadResult>> {
        if let Some(known) = self
            .unread
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&entry)
        {
            return known.clone();
        }
        let index = self.caller_index()?;
        let found = index.unread_result(entry).map(Arc::new);
        let mut unread = self
            .unread
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if unread.len() < MAX_CACHED {
            unread.insert(entry, found.clone());
        }
        found
    }

    fn caller_index(&self) -> Option<Arc<CallerIndex>> {
        let mut callers = self
            .callers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(known) = &*callers {
            return known.clone();
        }
        let image = self.image()?;
        let built = CallerIndex::build(image).map(Arc::new);
        if image.capture_failure().is_some() {
            // An index cut short by a failed read of the verified capture
            // is not kept, and the sweep keeps nothing computed after it.
            return None;
        }
        *callers = Some(built.clone());
        built
    }

    /// The argument registers of `convention` that the function at `entry`
    /// reads, as a mask over [`argument_registers`]; see
    /// [`resolve_reads`].
    pub fn argument_reads(&self, entry: u64, convention: CallConvention) -> Option<u32> {
        resolve_reads(entry, |address| self.body(address, convention))
    }

    /// Strict upper bound on floating-point argument register indices (`0..=8`)
    /// that the function at `entry` (and its internal callees up to
    /// `MAX_DEPTH`) may read before overwriting. `Some(0)` means the callee
    /// and its reachable internal callees never read any floating-point
    /// argument register.
    pub fn float_argument_upper_bound(&self, entry: u64, convention: CallConvention) -> Option<u8> {
        if !matches!(
            convention,
            CallConvention::Aapcs64 | CallConvention::SysvAmd64
        ) {
            return None;
        }
        let key = (entry, std::mem::discriminant(&convention));
        if let Some(known) = self
            .float_bounds
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&key)
        {
            return *known;
        }
        let image = self.image()?;
        let found = self.compute_float_upper_bound(image, entry, convention);
        if image.capture_failure().is_some() || super::cancel::requested() {
            return found;
        }
        let mut cache = self
            .float_bounds
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if cache.len() < MAX_CACHED {
            cache.insert(key, found);
        }
        found
    }

    /// Whether the intra-module callee at `entry` is proven never to return a
    /// floating-point value in `v0`/`xmm0`.
    pub fn float_returns_nothing(&self, entry: u64, convention: CallConvention) -> bool {
        if !matches!(
            convention,
            CallConvention::Aapcs64 | CallConvention::SysvAmd64
        ) {
            return false;
        }
        let key = (entry, std::mem::discriminant(&convention));
        if let Some(known) = self
            .float_voids
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&key)
        {
            return *known;
        }
        let Some(image) = self.image() else {
            return false;
        };
        let found = self.compute_float_returns_nothing(image, entry, convention);
        if image.capture_failure().is_some() || super::cancel::requested() {
            return found;
        }
        let mut cache = self
            .float_voids
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if cache.len() < MAX_CACHED {
            cache.insert(key, found);
        }
        found
    }

    /// Exact contiguous pure-float arity (`1..=8`) for an intra-module callee
    /// proven to read 0 general-purpose registers, 0 incoming stack slots, and
    /// floating-point registers `0..arity` cleanly across its reachable
    /// callees.
    pub fn exact_pure_float_arity(&self, entry: u64, convention: CallConvention) -> Option<u8> {
        if !matches!(
            convention,
            CallConvention::Aapcs64 | CallConvention::SysvAmd64
        ) {
            return None;
        }
        let key = (entry, std::mem::discriminant(&convention));
        if let Some(known) = self
            .pure_float_arities
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&key)
        {
            return *known;
        }
        let image = self.image()?;
        let found = self.compute_exact_pure_float_arity(image, entry, convention);
        if image.capture_failure().is_some() || super::cancel::requested() {
            return found;
        }
        let mut cache = self
            .pure_float_arities
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if cache.len() < MAX_CACHED {
            cache.insert(key, found);
        }
        found
    }

    fn compute_exact_pure_float_arity(
        &self,
        image: &Image,
        entry: u64,
        convention: CallConvention,
    ) -> Option<u8> {
        let mut bodies: HashMap<u64, Option<PureFloatBody>> = HashMap::new();
        let mut chain = Vec::new();
        let mut budget = MAX_FLOAT_BODIES;
        fn visit(
            this: &StoredReads,
            image: &Image,
            entry: u64,
            convention: CallConvention,
            chain: &mut Vec<u64>,
            budget: &mut usize,
            bodies: &mut HashMap<u64, Option<PureFloatBody>>,
        ) -> Option<(u32, u8)> {
            if chain.contains(&entry) {
                return Some((0, 0));
            }
            if chain.len() > MAX_FLOAT_DEPTH {
                return None;
            }
            if let Some(sym) = this.callee_symbol(entry)
                && let Some(masks) = known_symbol_masks(sym)
            {
                return Some(masks);
            }
            let body = match bodies.get(&entry) {
                Some(known) => known.as_ref()?.clone(),
                None => {
                    *budget = budget.checked_sub(1)?;
                    let computed = summarize_pure_float_body(image, entry, convention);
                    bodies.insert(entry, computed.clone());
                    computed?
                }
            };
            let mut gpr_mask = body.direct_gpr_reads;
            let mut float_mask = body.float_summary.direct_float_reads;
            chain.push(entry);
            for &dest in &body.direct_targets {
                let Some((dest_gpr, dest_float)) =
                    visit(this, image, dest, convention, chain, budget, bodies)
                else {
                    chain.pop();
                    return None;
                };
                if let Some(&(_, handed_gpr)) =
                    body.forwarded_gpr.iter().find(|&&(addr, _)| addr == dest)
                {
                    gpr_mask |= handed_gpr & dest_gpr;
                }
                if let Some(&(_, handed_float)) = body
                    .float_summary
                    .forwarded_float
                    .iter()
                    .find(|&&(addr, _)| addr == dest)
                {
                    float_mask |= handed_float & dest_float;
                }
            }
            chain.pop();
            Some((gpr_mask, float_mask))
        }
        let (gpr_mask, float_mask) = visit(
            self,
            image,
            entry,
            convention,
            &mut chain,
            &mut budget,
            &mut bodies,
        )?;
        if gpr_mask == 0 && float_mask != 0 && (float_mask & float_mask.wrapping_add(1)) == 0 {
            Some(float_mask.trailing_ones() as u8)
        } else {
            None
        }
    }

    fn compute_float_upper_bound(
        &self,
        image: &Image,
        entry: u64,
        convention: CallConvention,
    ) -> Option<u8> {
        let mut summaries: HashMap<u64, Option<CalleeFloatSummary>> = HashMap::new();
        let mut chain = Vec::new();
        let mut budget = MAX_FLOAT_BODIES;
        fn visit(
            this: &StoredReads,
            image: &Image,
            entry: u64,
            convention: CallConvention,
            chain: &mut Vec<u64>,
            budget: &mut usize,
            summaries: &mut HashMap<u64, Option<CalleeFloatSummary>>,
        ) -> Option<u8> {
            if chain.contains(&entry) {
                return Some(0);
            }
            if chain.len() > MAX_FLOAT_DEPTH {
                return None;
            }
            if let Some((Some(bound), _)) = this.known_callee_float_info(entry) {
                return Some(bound);
            }
            let summary = match summaries.get(&entry) {
                Some(known) => known.as_ref()?.clone(),
                None => {
                    *budget = budget.checked_sub(1)?;
                    let computed = summarize_callee_float(image, entry, convention);
                    summaries.insert(entry, computed.clone());
                    computed?
                }
            };
            let mut read_mask = summary.direct_float_reads | summary.may_forward_to_unknown;
            if read_mask == 0xff {
                return Some(8);
            }
            chain.push(entry);
            for &(target, handed) in &summary.forwarded_float {
                if handed & !read_mask == 0 {
                    continue;
                }
                let Some(callee_bound) =
                    visit(this, image, target, convention, chain, budget, summaries)
                else {
                    read_mask |= handed;
                    continue;
                };
                let callee_mask = if callee_bound >= 8 {
                    0xff_u8
                } else {
                    (1u8 << callee_bound) - 1
                };
                read_mask |= handed & callee_mask;
            }
            chain.pop();
            let bound = (8 - read_mask.leading_zeros() as u8).min(8);
            Some(bound)
        }
        visit(
            self,
            image,
            entry,
            convention,
            &mut chain,
            &mut budget,
            &mut summaries,
        )
    }

    fn compute_float_returns_nothing(
        &self,
        image: &Image,
        entry: u64,
        convention: CallConvention,
    ) -> bool {
        let mut summaries: HashMap<u64, Option<CalleeFloatSummary>> = HashMap::new();
        let mut chain = Vec::new();
        let mut budget = MAX_FLOAT_BODIES;
        let callers = self.caller_index();
        fn visit(
            this: &StoredReads,
            image: &Image,
            entry: u64,
            convention: CallConvention,
            callers: Option<&CallerIndex>,
            chain: &mut Vec<u64>,
            budget: &mut usize,
            summaries: &mut HashMap<u64, Option<CalleeFloatSummary>>,
        ) -> bool {
            if chain.contains(&entry) {
                return true;
            }
            if chain.len() > MAX_FLOAT_DEPTH {
                return false;
            }
            if let Some((_, true)) = this.known_callee_float_info(entry) {
                return true;
            }
            let summary = match summaries.get(&entry) {
                Some(known) => match known.as_ref() {
                    Some(s) => s.clone(),
                    None => return false,
                },
                None => {
                    let Some(rem) = budget.checked_sub(1) else {
                        return false;
                    };
                    *budget = rem;
                    let computed = summarize_callee_float(image, entry, convention);
                    summaries.insert(entry, computed.clone());
                    match computed {
                        Some(s) => s,
                        None => return false,
                    }
                }
            };
            if summary.writes_float_return || summary.returns_may_be_float {
                return false;
            }
            if !summary.integer_return_on_every_return {
                if convention == CallConvention::Aapcs64
                    && summary.is_nop_ret_stub
                    && !summary.touches_float
                    && !summary.writes_float_return
                    && summary.forwarded_return_callees.is_empty()
                    && !summary.returns_may_be_float
                {
                    return true;
                }
                let Some(index) = callers else {
                    return false;
                };
                let callers_ignore_float = index.aarch64_callers_ignore_float(entry);
                let unread_ok = callers_ignore_float
                    || (!summary.touches_float
                        && index
                            .unread_result(entry)
                            .is_some_and(|u| !u.float_handed_on));
                if !unread_ok {
                    return false;
                }
            }
            chain.push(entry);
            let ok = summary.forwarded_return_callees.iter().all(|&target| {
                visit(
                    this, image, target, convention, callers, chain, budget, summaries,
                )
            });
            chain.pop();
            ok
        }
        visit(
            self,
            image,
            entry,
            convention,
            callers.as_deref(),
            &mut chain,
            &mut budget,
            &mut summaries,
        )
    }
}

#[derive(Debug, Clone)]
struct PureFloatBody {
    direct_gpr_reads: u32,
    forwarded_gpr: Vec<(u64, u32)>,
    direct_targets: Vec<u64>,
    float_summary: CalleeFloatSummary,
}

fn known_symbol_masks(raw_name: &str) -> Option<(u32, u8)> {
    let base = raw_name.split('@').next().unwrap_or(raw_name);
    let gpr_mask = |count: usize| -> Option<u32> {
        match count {
            0 => Some(0),
            1..=8 => Some((1u32 << count) - 1),
            _ => None,
        }
    };
    let float_mask = |count: usize| -> Option<u8> {
        match count {
            0 => Some(0),
            1..=8 => Some((1u8 << count) - 1),
            _ => None,
        }
    };
    match base {
        "__errno" | "__cxa_end_catch" | "__cxa_pure_virtual" | "__stack_chk_fail" => {
            return Some((0, 0));
        }
        "_ZdlPv"
        | "_ZdaPv"
        | "_Znwm"
        | "_Znam"
        | "__cxa_guard_acquire"
        | "__cxa_guard_release"
        | "__cxa_guard_abort"
        | "__cxa_begin_catch"
        | "__cxa_allocate_exception"
        | "__cxa_free_exception"
        | "__cxa_finalize"
        | "__system_property_find" => return Some((0b1, 0)),
        "_ZdlPvm"
        | "_ZdaPvm"
        | "_ZdlPvRKSt9nothrow_t"
        | "_ZdaPvRKSt9nothrow_t"
        | "_ZdlPvSt11align_val_t"
        | "_ZdaPvSt11align_val_t"
        | "_ZnwmRKSt9nothrow_t"
        | "_ZnamRKSt9nothrow_t"
        | "_ZnwmSt11align_val_t"
        | "_ZnamSt11align_val_t"
        | "__system_property_get" => return Some((0b11, 0)),
        "__cxa_atexit" | "__android_log_write" | "__system_property_read" => {
            return Some((0b111, 0));
        }
        "__android_log_buf_write" | "__android_log_vprint" => return Some((0b1111, 0)),
        _ => {}
    }
    let row = super::protos::lookup_exact(super::protos::Family::Posix, base)?;
    if row.is_unprototyped() || row.is_variadic() {
        return None;
    }
    let kinds = row.param_kinds(super::abi::DataModel::Lp64);
    let mut g = 0usize;
    let mut f = 0usize;
    for kind in kinds {
        match kind {
            super::abi::ParamKind::Integer { .. } => g += 1,
            super::abi::ParamKind::Float { .. } => f += 1,
            _ => return None,
        }
    }
    Some((gpr_mask(g)?, float_mask(f)?))
}

fn body_uses_livein_rax(function: &Function) -> bool {
    let Some(rax) = function
        .vars
        .iter()
        .position(|v| matches!(&v.variable, Variable::Register { root } if root == "rax"))
    else {
        return false;
    };
    let mut is_rax_in = vec![false; function.values.len()];
    for (id, value) in function.values.iter().enumerate() {
        if matches!(value.op, Op::LiveIn(v) if usize::from(v) == rax) {
            is_rax_in[id] = true;
        }
    }
    for value in &function.values {
        let mut uses = false;
        value.op.for_each_operand(|op| {
            uses |= is_rax_in.get(op as usize).copied().unwrap_or(false);
        });
        if uses {
            return true;
        }
    }
    false
}

fn reads_incoming_stack_or_unknown(function: &Function, convention: CallConvention) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SpState {
        Untouched,
        KnownOffset(i64),
        TaintedUnknown,
    }
    let Some(sp_root) = super::calls::stack_pointer(convention) else {
        return true;
    };
    let Some(sp_var) = function
        .vars
        .iter()
        .position(|var| matches!(&var.variable, Variable::Register { root } if root == sp_root))
    else {
        return false;
    };
    let incoming_base = super::calls::incoming_stack_base(convention).unwrap_or(0);
    let const_i64 = |id: ValueId| -> Option<i64> {
        let val = function.values.get(id as usize)?;
        let Op::Const(c) = &val.op else {
            return None;
        };
        match val.bits {
            64 => Some(c.get() as u64 as i64),
            32 => Some(i64::from(c.get() as u32 as i32)),
            _ => None,
        }
    };
    let join = |a: SpState, b: SpState| match (a, b) {
        (SpState::Untouched, x) | (x, SpState::Untouched) => x,
        (SpState::KnownOffset(x), SpState::KnownOffset(y)) if x == y => SpState::KnownOffset(x),
        _ => SpState::TaintedUnknown,
    };
    let mut states = vec![SpState::Untouched; function.values.len()];
    for _ in 0..16 {
        let mut changed = false;
        for (id, val) in function.values.iter().enumerate() {
            let next = match &val.op {
                Op::LiveIn(v) if usize::from(*v) == sp_var => SpState::KnownOffset(0),
                Op::Bin(BinaryOp::Add, a, b) => {
                    let sa = states
                        .get(*a as usize)
                        .copied()
                        .unwrap_or(SpState::Untouched);
                    let sb = states
                        .get(*b as usize)
                        .copied()
                        .unwrap_or(SpState::Untouched);
                    match (sa, sb, const_i64(*a), const_i64(*b)) {
                        (SpState::KnownOffset(off), SpState::Untouched, _, Some(c)) => {
                            SpState::KnownOffset(off.wrapping_add(c))
                        }
                        (SpState::Untouched, SpState::KnownOffset(off), Some(c), _) => {
                            SpState::KnownOffset(off.wrapping_add(c))
                        }
                        (SpState::Untouched, SpState::Untouched, _, _) => SpState::Untouched,
                        _ => SpState::TaintedUnknown,
                    }
                }
                Op::Bin(BinaryOp::Subtract, a, b) => {
                    let sa = states
                        .get(*a as usize)
                        .copied()
                        .unwrap_or(SpState::Untouched);
                    let sb = states
                        .get(*b as usize)
                        .copied()
                        .unwrap_or(SpState::Untouched);
                    match (sa, sb, const_i64(*b)) {
                        (SpState::KnownOffset(off), SpState::Untouched, Some(c)) => {
                            SpState::KnownOffset(off.wrapping_sub(c))
                        }
                        (SpState::Untouched, SpState::Untouched, _) => SpState::Untouched,
                        _ => SpState::TaintedUnknown,
                    }
                }
                Op::Phi { inputs, .. } => {
                    let mut merged = SpState::Untouched;
                    for &(_, inp) in inputs.iter() {
                        merged = join(
                            merged,
                            states
                                .get(inp as usize)
                                .copied()
                                .unwrap_or(SpState::Untouched),
                        );
                    }
                    merged
                }
                op => {
                    let mut any = false;
                    op.for_each_operand(|operand| {
                        any |= states
                            .get(operand as usize)
                            .copied()
                            .is_some_and(|s| s != SpState::Untouched);
                    });
                    if any {
                        SpState::TaintedUnknown
                    } else {
                        SpState::Untouched
                    }
                }
            };
            if next != states[id] {
                states[id] = next;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let state_of = |id: ValueId| {
        states
            .get(id as usize)
            .copied()
            .unwrap_or(SpState::Untouched)
    };
    for val in &function.values {
        match &val.op {
            Op::Load { addr, .. } => match state_of(*addr) {
                SpState::KnownOffset(off) if off >= incoming_base => return true,
                SpState::TaintedUnknown => return true,
                _ => {}
            },
            Op::Store { v, addr, .. } => {
                if state_of(*v) != SpState::Untouched || state_of(*addr) == SpState::TaintedUnknown
                {
                    return true;
                }
            }
            Op::Call(site) => {
                for arg in &site.args {
                    let ArgLoc::Register(var) = arg.loc;
                    if usize::from(var) == sp_var {
                        if !matches!(state_of(arg.value), SpState::KnownOffset(off) if off <= incoming_base)
                        {
                            return true;
                        }
                    } else if state_of(arg.value) != SpState::Untouched {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn summarize_pure_float_body(
    image: &Image,
    entry: u64,
    convention: CallConvention,
) -> Option<PureFloatBody> {
    let graph = crate::analysis::analyze_function_with_profile(
        image,
        entry,
        SIGNATURE_LIMITS,
        pinned_analysis_profile(image),
        None,
    )
    .ok()?;
    if graph.status != AnalysisStatus::Complete || graph.blocks.is_empty() {
        return None;
    }
    let ir = lift_function_for_schema(&graph, AARCH64_PE_GAPS_IR_SCHEMA_VERSION);
    let tail_jumps = super::pipeline::GraphSideInfo::from_graph(&graph).tail_jumps;
    drop(graph);
    let all_clean = ir.blocks.iter().flat_map(|b| &b.instructions).all(|insn| {
        !insn
            .effects
            .iter()
            .any(|e| matches!(e, Effect::Opaque { .. } | Effect::BoundedOpaque { .. }))
            && (insn.status == LiftStatus::Exact
                || insn
                    .effects
                    .iter()
                    .all(|e| matches!(e, Effect::Call { .. } | Effect::AbiCall { .. })))
    });
    if !all_clean {
        return None;
    }
    let options = BuildOptions {
        work_budget: WORK_BUDGET,
        call_results: true,
        ..BuildOptions::default()
    };
    let build = ssa_build::build(&ir, &options).ok()?;
    let has_blocking_issue = build.function.issues.iter().any(|issue| {
        !matches!(
            issue.kind,
            IssueKind::SourcePartial
                | IssueKind::InferredCallAbi
                | IssueKind::FloatReturnNotRendered
                | IssueKind::FloatCallArgumentNotRendered
        )
    });
    if has_blocking_issue || build.function.omitted_issues != 0 {
        return None;
    }
    if convention == CallConvention::SysvAmd64 && body_uses_livein_rax(&build.function) {
        return None;
    }
    if reads_incoming_stack_or_unknown(&build.function, convention) {
        return None;
    }
    let mut direct_targets = Vec::new();
    for val in &build.function.values {
        if let Op::Call(site) = &val.op {
            if site.convention != Some(convention) {
                return None;
            }
            match site.target {
                Target::Direct { address } => {
                    if !direct_targets.contains(&address) {
                        direct_targets.push(address);
                    }
                }
                Target::Indirect { .. } => return None,
            }
        }
    }
    for (index, block) in build.function.blocks.iter().enumerate() {
        match &block.term {
            Terminator::TailCall { site, .. } => {
                if site.convention != Some(convention) {
                    return None;
                }
                match site.target {
                    Target::Direct { address } => {
                        if !direct_targets.contains(&address) {
                            direct_targets.push(address);
                        }
                    }
                    Target::Indirect { .. } => return None,
                }
            }
            Terminator::IndirectJump { targets, .. } if targets.is_empty() => return None,
            Terminator::Unrecovered {
                target: Some(dest),
                targets,
                ..
            } if targets.is_empty()
                && block
                    .insn_count
                    .checked_sub(1)
                    .and_then(|last| build.function.insns.get((block.first_insn + last) as usize))
                    .is_some_and(|insn| tail_jumps.contains(&insn.address)) =>
            {
                if !direct_targets.contains(dest) {
                    direct_targets.push(*dest);
                }
            }
            Terminator::Unrecovered { .. } => return None,
            _ => {}
        }
        let _ = index;
    }
    let reads = body_reads(&build.function, convention, &tail_jumps);
    let float_summary = summarize_callee_float_from_ir(&ir, convention)?;
    if float_summary.may_forward_to_unknown != 0 {
        return None;
    }
    Some(PureFloatBody {
        direct_gpr_reads: reads.direct,
        forwarded_gpr: reads.forwarded,
        direct_targets,
        float_summary,
    })
}

fn build_callee_symbols(image: &Image) -> HashMap<u64, String> {
    if image.info.format != "elf" {
        return HashMap::new();
    }
    let aarch64 = match image.info.architecture.as_str() {
        "aarch64" => true,
        "x86_64" => false,
        _ => return HashMap::new(),
    };
    let mut map = HashMap::new();
    let slots = image.import_slots();
    let mut total_code = 0u64;
    for segment in &image.info.segments {
        let backed = segment.file_size.min(segment.memory_size);
        if !segment.executable || backed == 0 {
            continue;
        }
        let Some(next_total) = total_code.checked_add(backed) else {
            break;
        };
        if next_total > 256 << 20 {
            continue;
        }
        total_code = next_total;
        let mut bytes = Vec::with_capacity(backed as usize);
        while (bytes.len() as u64) < backed {
            let at = segment.address.wrapping_add(bytes.len() as u64);
            let want = (backed - bytes.len() as u64).min(64 * 1024) as usize;
            let Ok(chunk) = image.read_code(at, want) else {
                bytes.clear();
                break;
            };
            if chunk.is_empty() {
                break;
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.is_empty() {
            continue;
        }
        let entries = if aarch64 {
            super::callees::aarch64_stub_entries(segment.address, &bytes)
        } else {
            super::callees::x86_stub_entries(segment.address, &bytes)
        };
        for (stub_addr, slot_addr) in entries {
            if let Some((name, _)) = slots.get(&slot_addr).and_then(|s| s.name.as_ref()) {
                map.insert(stub_addr, name.clone());
            }
        }
    }
    if image.elf_metadata_linked()
        && let Ok(syms) = image.function_symbols(250_000)
        && !syms.truncated
    {
        for (addr, sym) in syms.entries {
            if let Some(name) = sym.name {
                map.insert(addr, name);
            }
        }
    }
    map
}

#[derive(Debug, Clone)]
struct CalleeFloatSummary {
    direct_float_reads: u8,
    forwarded_float: Vec<(u64, u8)>,
    may_forward_to_unknown: u8,
    writes_float_return: bool,
    touches_float: bool,
    integer_return_on_every_return: bool,
    returns_may_be_float: bool,
    forwarded_return_callees: Vec<u64>,
    is_nop_ret_stub: bool,
}

fn summarize_callee_float(
    image: &Image,
    entry: u64,
    convention: CallConvention,
) -> Option<CalleeFloatSummary> {
    let graph = crate::analysis::analyze_function_with_profile(
        image,
        entry,
        SIGNATURE_LIMITS,
        pinned_analysis_profile(image),
        None,
    )
    .ok()?;
    if !matches!(
        graph.status,
        AnalysisStatus::Complete | AnalysisStatus::Partial
    ) || graph.blocks.is_empty()
    {
        return None;
    }
    let ir: FunctionIr = lift_function_for_schema(&graph, IR_SCHEMA_VERSION);
    summarize_callee_float_from_ir(&ir, convention)
}

fn float_reg_bit(root: &str, float_roots: &[&str]) -> u8 {
    float_roots
        .iter()
        .position(|&name| name == root)
        .map_or(0, |idx| 1u8 << idx)
}

fn is_128bit_copy_or_zero_write(effect: &Effect, float_roots: &[&str]) -> Option<u8> {
    let Effect::Write {
        destination: crate::ir::Location::Register { slice },
        value,
        ..
    } = effect
    else {
        return None;
    };
    if slice.low_bit != 0 || slice.bits != 128 {
        return None;
    }
    let bit = float_reg_bit(&slice.root, float_roots);
    if bit == 0 {
        return None;
    }
    let is_copy_or_zero = match value {
        crate::ir::Value::Constant {
            value: 0,
            bits: 128,
        } => true,
        crate::ir::Value::Read { location } => matches!(
            location.as_ref(),
            crate::ir::Location::Memory { bits: 128, .. }
        ),
        _ => false,
    };
    is_copy_or_zero.then_some(bit)
}

fn is_128bit_mem_store_mask(effect: &Effect, float_roots: &[&str]) -> Option<u8> {
    let full_fp_read_bit = |v: &crate::ir::Value| -> Option<u8> {
        match v {
            crate::ir::Value::Constant {
                value: 0,
                bits: 128,
            } => Some(0),
            crate::ir::Value::Read { location } => {
                let crate::ir::Location::Register { slice } = location.as_ref() else {
                    return None;
                };
                if slice.low_bit != 0 || slice.bits != 128 {
                    return None;
                }
                Some(float_reg_bit(&slice.root, float_roots))
            }
            _ => None,
        }
    };
    let (reads, _) = super::ssa_build::effect_access_vars(effect, true)?;
    let total_fp_reads = reads.iter().fold(0u8, |acc, var| {
        if let Variable::Register { root } = var {
            acc | float_reg_bit(root, float_roots)
        } else {
            acc
        }
    });
    let value_mask = match effect {
        Effect::Write {
            destination: crate::ir::Location::Memory { bits: 128, .. },
            value,
            ..
        } => full_fp_read_bit(value)?,
        Effect::StorePair {
            element_bits: 128,
            first,
            second,
            ..
        } => full_fp_read_bit(first)? | full_fp_read_bit(second)?,
        _ => return None,
    };
    (value_mask == total_fp_reads).then_some(value_mask)
}

struct FloatBlockState<'a> {
    live: u8,
    int_ret: bool,
    ret_unknown: bool,
    ret_calls: &'a mut Vec<u64>,
    copy_held: u8,
    unconsumed_v0: bool,
    last_saw_call: bool,
}

#[derive(Default)]
struct FloatSummaryAcc {
    direct_float_reads: u8,
    forwarded_float: Vec<(u64, u8)>,
    may_forward_to_unknown: u8,
    writes_float_return: bool,
    touches_float: bool,
    integer_return_on_every_return: bool,
    returns_may_be_float: bool,
    forwarded_return_callees: Vec<u64>,
}

struct FloatBlockCtx<'a> {
    convention: CallConvention,
    float_roots: &'a [&'a str],
    float_ret_root: &'a str,
    int_ret_root: &'a str,
    index_by_start: &'a HashMap<u64, usize>,
}

fn step_callee_float_block(
    block: &crate::ir::IrBlock,
    ctx: &FloatBlockCtx<'_>,
    state: &mut FloatBlockState<'_>,
    mut acc: Option<&mut FloatSummaryAcc>,
) -> Option<()> {
    let is_ret_insn = |effects: &[Effect]| {
        effects
            .iter()
            .any(|e| matches!(e, Effect::Return { .. } | Effect::RegisterReturn { .. }))
    };
    let is_trap_insn = |effects: &[Effect]| {
        effects
            .iter()
            .any(|e| matches!(e, Effect::Aarch64Trap { .. }))
    };
    let last_idx = block.instructions.len().checked_sub(1)?;
    state.last_saw_call = false;
    for (ii, insn) in block.instructions.iter().enumerate() {
        if insn
            .effects
            .iter()
            .any(|e| matches!(e, Effect::Opaque { .. }))
        {
            return None;
        }
        let ext_tail_jump = ii == last_idx
            && block.successors.is_empty()
            && !is_ret_insn(&insn.effects)
            && !is_trap_insn(&insn.effects);
        let mut saw_call: Option<(Option<CallConvention>, &ControlTarget)> = None;
        for effect in &insn.effects {
            match effect {
                Effect::Call { target } => {
                    saw_call = Some((None, target));
                }
                Effect::AbiCall {
                    convention, target, ..
                } => {
                    saw_call = Some((Some(*convention), target));
                }
                Effect::Branch {
                    target: target @ ControlTarget::Direct { address },
                    condition: None,
                } if ext_tail_jump && !ctx.index_by_start.contains_key(address) => {
                    saw_call = Some((Some(ctx.convention), target));
                }
                Effect::BoundedOpaque { registers, .. } => {
                    for r in registers {
                        let b = float_reg_bit(r, ctx.float_roots);
                        if b != 0 {
                            if let Some(a) = acc.as_deref_mut() {
                                a.touches_float = true;
                                a.direct_float_reads |= b & state.live;
                            }
                            state.live &= !b;
                            state.copy_held &= !b;
                        }
                        if r == ctx.float_ret_root {
                            if let Some(a) = acc.as_deref_mut() {
                                a.writes_float_return = true;
                            }
                            state.ret_unknown = true;
                            state.ret_calls.clear();
                            state.unconsumed_v0 = false;
                        }
                        if r == ctx.int_ret_root {
                            state.int_ret = true;
                        }
                    }
                }
                _ => {
                    let (reads, writes) = super::ssa_build::effect_access_vars(effect, true)?;
                    let mut effect_reads = 0u8;
                    for v in &reads {
                        if let Variable::Register { root } = v {
                            effect_reads |= float_reg_bit(root, ctx.float_roots);
                        }
                    }
                    if let Some(copy_bit) = is_128bit_copy_or_zero_write(effect, ctx.float_roots)
                        && effect_reads == 0
                    {
                        state.live &= !copy_bit;
                        state.copy_held |= copy_bit;
                        if copy_bit & 1 != 0 {
                            state.unconsumed_v0 = true;
                            state.ret_unknown = false;
                            state.ret_calls.clear();
                        }
                        continue;
                    }
                    if let Some(store_mask) = is_128bit_mem_store_mask(effect, ctx.float_roots)
                        && (state.live & store_mask) == 0
                        && (state.copy_held & store_mask) == store_mask
                    {
                        if store_mask & 1 != 0 {
                            state.unconsumed_v0 = false;
                        }
                        continue;
                    }
                    if let Some(a) = acc.as_deref_mut() {
                        if effect_reads != 0 {
                            a.touches_float = true;
                        }
                        a.direct_float_reads |= effect_reads & state.live;
                    }
                    let full_fp_write = match effect {
                        Effect::Write {
                            destination: crate::ir::Location::Register { slice },
                            ..
                        } => {
                            slice.low_bit == 0
                                && slice.bits == 128
                                && float_reg_bit(&slice.root, ctx.float_roots) != 0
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
                        Effect::X86Float { op, register, .. } => {
                            !op.to_integer()
                                && !op.is_comparison()
                                && float_reg_bit(&register.root, ctx.float_roots) != 0
                        }
                        _ => false,
                    };
                    for v in &writes {
                        if let Variable::Register { root } = v {
                            let b = float_reg_bit(root, ctx.float_roots);
                            if b != 0 {
                                state.copy_held &= !b;
                                if full_fp_write {
                                    state.live &= !b;
                                }
                                if let Some(a) = acc.as_deref_mut() {
                                    a.touches_float = true;
                                }
                                if root == ctx.float_ret_root {
                                    if let Some(a) = acc.as_deref_mut() {
                                        a.writes_float_return = true;
                                    }
                                    state.ret_unknown = true;
                                    state.ret_calls.clear();
                                    state.unconsumed_v0 = false;
                                }
                            } else if root == ctx.int_ret_root {
                                state.int_ret = true;
                            }
                        }
                    }
                }
            }
        }
        if let Some((call_conv, target)) = saw_call {
            if insn.status == LiftStatus::Opaque {
                return None;
            }
            if ii == last_idx {
                state.last_saw_call = true;
            }
            state.ret_calls.clear();
            state.ret_unknown = false;
            state.copy_held = 0;
            state.unconsumed_v0 = false;
            if let (Some(c), ControlTarget::Direct { address }) = (call_conv, target)
                && c == ctx.convention
            {
                if let Some(a) = acc.as_deref_mut()
                    && state.live != 0
                {
                    match a
                        .forwarded_float
                        .iter_mut()
                        .find(|(addr, _)| *addr == *address)
                    {
                        Some((_, m)) => *m |= state.live,
                        None => a.forwarded_float.push((*address, state.live)),
                    }
                }
                state.ret_calls.push(*address);
            } else {
                if let Some(a) = acc.as_deref_mut() {
                    a.may_forward_to_unknown |= state.live;
                }
                state.ret_unknown = true;
            }
            state.live = 0;
            state.int_ret = false;
        }
    }
    Some(())
}

fn summarize_callee_float_from_ir(
    ir: &FunctionIr,
    convention: CallConvention,
) -> Option<CalleeFloatSummary> {
    let aarch64 = convention == CallConvention::Aapcs64;
    let float_roots = super::ssa_build::float_argument_roots(convention, true);
    let float_ret_root = float_roots[0];
    let int_ret_root = if aarch64 { "x0" } else { "rax" };
    let is_ret_insn = |effects: &[Effect]| {
        effects
            .iter()
            .any(|e| matches!(e, Effect::Return { .. } | Effect::RegisterReturn { .. }))
    };
    let is_trap_insn = |effects: &[Effect]| {
        effects
            .iter()
            .any(|e| matches!(e, Effect::Aarch64Trap { .. }))
    };
    let index_by_start: HashMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, i))
        .collect();

    let n = ir.blocks.len();
    let mut live_in = vec![0u8; n];
    live_in[0] = 0xff;
    let mut reached = vec![false; n];
    reached[0] = true;
    let mut int_ret_in = vec![true; n];
    int_ret_in[0] = false;
    let mut ret_unknown_in = vec![false; n];
    let mut ret_calls_in: Vec<Vec<u64>> = vec![Vec::new(); n];
    let mut copy_held_in = vec![0u8; n];
    let mut unconsumed_v0_in = vec![false; n];

    let ctx = FloatBlockCtx {
        convention,
        float_roots,
        float_ret_root,
        int_ret_root,
        index_by_start: &index_by_start,
    };

    for pass in 0..64 {
        let mut changed = false;
        for (bi, block) in ir.blocks.iter().enumerate() {
            if !reached[bi] {
                continue;
            }
            let mut ret_calls = ret_calls_in[bi].clone();
            let mut state = FloatBlockState {
                live: live_in[bi],
                int_ret: int_ret_in[bi],
                ret_unknown: ret_unknown_in[bi],
                ret_calls: &mut ret_calls,
                copy_held: copy_held_in[bi],
                unconsumed_v0: unconsumed_v0_in[bi],
                last_saw_call: false,
            };
            step_callee_float_block(block, &ctx, &mut state, None)?;
            let last = block.instructions.last()?;
            if !is_ret_insn(&last.effects)
                && !is_trap_insn(&last.effects)
                && !block.successors.is_empty()
            {
                for &succ in &block.successors {
                    let &next = index_by_start.get(&succ)?;
                    if !reached[next] {
                        reached[next] = true;
                        live_in[next] = state.live;
                        int_ret_in[next] = state.int_ret;
                        ret_unknown_in[next] = state.ret_unknown;
                        ret_calls_in[next] = state.ret_calls.clone();
                        copy_held_in[next] = state.copy_held;
                        unconsumed_v0_in[next] = state.unconsumed_v0;
                        changed = true;
                    } else {
                        let new_live = live_in[next] | state.live;
                        let new_int = int_ret_in[next] && state.int_ret;
                        let new_unk = ret_unknown_in[next] || state.ret_unknown;
                        let new_copy = copy_held_in[next] & state.copy_held;
                        let new_uncons = unconsumed_v0_in[next] || state.unconsumed_v0;
                        if new_live != live_in[next]
                            || new_int != int_ret_in[next]
                            || new_unk != ret_unknown_in[next]
                            || new_copy != copy_held_in[next]
                            || new_uncons != unconsumed_v0_in[next]
                        {
                            live_in[next] = new_live;
                            int_ret_in[next] = new_int;
                            ret_unknown_in[next] = new_unk;
                            copy_held_in[next] = new_copy;
                            unconsumed_v0_in[next] = new_uncons;
                            changed = true;
                        }
                        for c in state.ret_calls.iter() {
                            if !ret_calls_in[next].contains(c) {
                                ret_calls_in[next].push(*c);
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
        if pass == 63 {
            return None;
        }
    }

    let mut acc = FloatSummaryAcc {
        integer_return_on_every_return: true,
        ..FloatSummaryAcc::default()
    };
    for (bi, block) in ir.blocks.iter().enumerate() {
        if !reached[bi] {
            continue;
        }
        let mut ret_calls = ret_calls_in[bi].clone();
        let mut state = FloatBlockState {
            live: live_in[bi],
            int_ret: int_ret_in[bi],
            ret_unknown: ret_unknown_in[bi],
            ret_calls: &mut ret_calls,
            copy_held: copy_held_in[bi],
            unconsumed_v0: unconsumed_v0_in[bi],
            last_saw_call: false,
        };
        step_callee_float_block(block, &ctx, &mut state, Some(&mut acc))?;
        let last = block.instructions.last()?;
        let is_ret = is_ret_insn(&last.effects);
        let is_trap = is_trap_insn(&last.effects);
        let is_tail_direct = block.successors.is_empty() && state.last_saw_call;
        let is_unresolved_exit =
            block.successors.is_empty() && !is_ret && !is_trap && !is_tail_direct;
        if is_ret || is_tail_direct {
            if state.unconsumed_v0 {
                acc.writes_float_return = true;
                acc.touches_float = true;
            }
            if !state.int_ret {
                acc.integer_return_on_every_return = false;
                if state.ret_unknown {
                    acc.returns_may_be_float = true;
                }
                for c in state.ret_calls.iter() {
                    if !acc.forwarded_return_callees.contains(c) {
                        acc.forwarded_return_callees.push(*c);
                    }
                }
            }
        } else if is_unresolved_exit {
            acc.may_forward_to_unknown |= state.live;
            acc.integer_return_on_every_return = false;
            acc.returns_may_be_float = true;
            if state.unconsumed_v0 {
                acc.writes_float_return = true;
                acc.touches_float = true;
            }
        }
    }

    let is_nop_ret_stub = ir.blocks.len() == 1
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
        && ir.blocks[0]
            .instructions
            .last()
            .is_some_and(|insn| is_ret_insn(&insn.effects));

    Some(CalleeFloatSummary {
        direct_float_reads: acc.direct_float_reads,
        forwarded_float: acc.forwarded_float,
        may_forward_to_unknown: acc.may_forward_to_unknown,
        writes_float_return: acc.writes_float_return,
        touches_float: acc.touches_float,
        integer_return_on_every_return: acc.integer_return_on_every_return,
        returns_may_be_float: acc.returns_may_be_float,
        forwarded_return_callees: acc.forwarded_return_callees,
        is_nop_ret_stub,
    })
}

/// The argument registers the function at `entry` reads, following what
/// each body forwards through at most [`MAX_DEPTH`] functions and
/// [`MAX_BODIES`] bodies in all. A function already on the chain
/// (recursion), one past the depth and one past the body budget read
/// nothing more. `None` when the function at `entry` itself has no answer.
pub fn resolve_reads(entry: u64, mut body: impl FnMut(u64) -> Option<BodyReads>) -> Option<u32> {
    let mut budget = MAX_BODIES;
    let mut limited = |address: u64| {
        budget = budget.checked_sub(1)?;
        body(address)
    };
    fn visit(
        entry: u64,
        chain: &mut Vec<u64>,
        body: &mut dyn FnMut(u64) -> Option<BodyReads>,
    ) -> Option<u32> {
        let reads = body(entry)?;
        if chain.len() >= MAX_DEPTH {
            return Some(reads.direct);
        }
        chain.push(entry);
        let mask = reads.resolve(|destination| {
            if chain.contains(&destination) {
                None
            } else {
                visit(destination, chain, body)
            }
        });
        chain.pop();
        Some(mask)
    }
    visit(entry, &mut Vec::new(), &mut limited)
}

const MAX_JNI_DATA_BYTES: u64 = 64 << 20;
const MAX_JNI_RELOCATIONS: usize = 1 << 22;

fn scan_elf_jni_methods(
    image: &Image,
) -> HashMap<u64, Arc<super::library_types::jni::JniFunctionSig>> {
    use super::library_types::jni::{JniFunctionSig, parse_registered_method};

    if image.info.format != "elf" {
        return HashMap::new();
    }
    let (ptr_size, is_aarch64, is_arm32) = match image.info.architecture.as_str() {
        "aarch64" => (8usize, true, false),
        "x86_64" => (8usize, false, false),
        "arm" | "arm32" | "armv7" | "thumb" => (4usize, false, true),
        "x86" | "i386" | "i686" | "x86_32" => (4usize, false, false),
        _ => return HashMap::new(),
    };
    let mut exec_ranges: Vec<(u64, u64)> = Vec::new();
    let mut data_segs: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut total_data = 0u64;
    for (index, segment) in image.info.segments.iter().enumerate() {
        let backed = segment.file_size.min(segment.memory_size);
        if backed == 0 {
            continue;
        }
        if segment.executable {
            exec_ranges.push((segment.address, segment.address.saturating_add(backed)));
        } else if segment.readable {
            let Some(next_total) = total_data.checked_add(backed) else {
                return HashMap::new();
            };
            if next_total > MAX_JNI_DATA_BYTES {
                continue;
            }
            total_data = next_total;
            let mut bytes = Vec::with_capacity(backed as usize);
            while (bytes.len() as u64) < backed {
                let want = (backed - bytes.len() as u64).min(64 * 1024) as usize;
                let Ok(chunk) = image.read_data_chunk(index, bytes.len() as u64, want) else {
                    bytes.clear();
                    break;
                };
                if chunk.is_empty() {
                    break;
                }
                bytes.extend_from_slice(&chunk);
            }
            if !bytes.is_empty() {
                data_segs.push((segment.address, bytes));
            }
        }
    }
    if exec_ranges.is_empty() || data_segs.is_empty() {
        return HashMap::new();
    }
    let in_exec_target = |addr: u64| {
        let check = if is_arm32 { addr & !1 } else { addr };
        (!is_aarch64 || check & 3 == 0)
            && exec_ranges
                .iter()
                .any(|&(start, end)| check >= start && check < end)
    };
    let in_any_exec_bytes = |addr: u64| {
        exec_ranges
            .iter()
            .any(|&(start, end)| addr >= start && addr < end)
    };
    let relocs: HashMap<u64, u64> = if image.elf_metadata_linked() {
        image
            .elf_relative_relocations(MAX_JNI_RELOCATIONS)
            .ok()
            .filter(|(_, more)| !more)
            .map(|(list, _)| list.into_iter().collect())
            .unwrap_or_default()
    } else {
        HashMap::new()
    };
    let first_byte_at = |addr: u64| -> Option<u8> {
        for (start, bytes) in &data_segs {
            let end = start.saturating_add(bytes.len() as u64);
            if addr >= *start && addr < end {
                return bytes.get((addr - *start) as usize).copied();
            }
        }
        // String literals in `.rodata` merged into an RX segment may sit at arbitrary 1-byte offsets.
        if in_any_exec_bytes(addr) {
            return image
                .read_code(addr, 1)
                .ok()
                .and_then(|c| c.first().copied());
        }
        None
    };
    let read_cstr = |addr: u64, max_len: usize| -> Option<String> {
        if addr < 0x1000 {
            return None;
        }
        for (start, bytes) in &data_segs {
            let end = start.saturating_add(bytes.len() as u64);
            if addr >= *start && addr < end {
                let slice = &bytes[(addr - *start) as usize..];
                let limit = slice.len().min(max_len);
                let nul = slice[..limit].iter().position(|&b| b == 0)?;
                return std::str::from_utf8(&slice[..nul]).ok().map(str::to_owned);
            }
        }
        if in_any_exec_bytes(addr)
            && let Ok(bytes) = image.read_code(addr, max_len)
            && let Some(nul) = bytes.iter().position(|&b| b == 0)
        {
            return std::str::from_utf8(&bytes[..nul]).ok().map(str::to_owned);
        }
        None
    };
    let read_ptr_in = |bytes: &[u8], off: usize, va: u64| -> Option<u64> {
        if let Some(&rel) = relocs.get(&va) {
            return (rel != 0).then_some(rel);
        }
        let raw = if ptr_size == 8 {
            u64::from_le_bytes(bytes.get(off..off + 8)?.try_into().ok()?)
        } else {
            u64::from(u32::from_le_bytes(
                bytes.get(off..off + 4)?.try_into().ok()?,
            ))
        };
        (raw != 0).then_some(raw)
    };
    let mut found: HashMap<u64, Option<Arc<JniFunctionSig>>> = HashMap::new();
    let triple_bytes = ptr_size * 3;
    for (seg_addr, bytes) in &data_segs {
        let mut off = 0usize;
        while off + triple_bytes <= bytes.len() {
            let fn_va = seg_addr.wrapping_add((off + ptr_size * 2) as u64);
            let Some(raw_fn) =
                read_ptr_in(bytes, off + ptr_size * 2, fn_va).filter(|&addr| in_exec_target(addr))
            else {
                off += ptr_size;
                continue;
            };
            let fn_ptr = if is_arm32 { raw_fn & !1 } else { raw_fn };
            let sig_va = seg_addr.wrapping_add((off + ptr_size) as u64);
            let Some(sig_ptr) = read_ptr_in(bytes, off + ptr_size, sig_va)
                .filter(|&addr| first_byte_at(addr) == Some(b'('))
            else {
                off += ptr_size;
                continue;
            };
            let name_va = seg_addr.wrapping_add(off as u64);
            let Some(name_ptr) = read_ptr_in(bytes, off, name_va).filter(|&addr| addr != sig_ptr)
            else {
                off += ptr_size;
                continue;
            };
            if let Some(sig_str) = read_cstr(sig_ptr, 1024)
                && let Some(name_str) = read_cstr(name_ptr, 256)
                && let Some(parsed) = parse_registered_method(&name_str, &sig_str)
            {
                match found.entry(fn_ptr) {
                    std::collections::hash_map::Entry::Vacant(slot) => {
                        slot.insert(Some(Arc::new(parsed)));
                    }
                    std::collections::hash_map::Entry::Occupied(mut slot) => {
                        if slot
                            .get()
                            .as_ref()
                            .is_some_and(|prev| prev.as_ref() != &parsed)
                        {
                            slot.insert(None);
                        }
                    }
                }
            }
            off += ptr_size;
        }
    }
    found
        .into_iter()
        .filter_map(|(addr, sig)| Some((addr, sig?)))
        .collect()
}

#[cfg(test)]
#[path = "callee_reads_tests.rs"]
mod tests;

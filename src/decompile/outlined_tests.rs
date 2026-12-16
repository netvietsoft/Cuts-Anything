//! Calls to outlined routines (`outlined`): which leaf routines are
//! recorded, and what the call of a recorded routine becomes.
//!
//! Every routine is given by its A64 words, each with its assembly beside
//! it; what is expected of a routine follows from that assembly and the
//! rules of the module documentation. The routines named after libAGFX are
//! code of that library.

use super::*;
use crate::analysis::Block;
use crate::ir::lift_function_for_schema;

const ENTRY: u64 = 0x1000;
const ROUTINE: u64 = 0x2000;
const SCHEMA: u32 = crate::ir::AARCH64_PE_GAPS_IR_SCHEMA_VERSION;

const NOP: u32 = 0xd503_201f;
/// `stp x29, x30, [sp, #-0x10]!`
const PUSH_FRAME: u32 = 0xa9bf_7bfd;
/// `ldp x29, x30, [sp], #0x10`
const POP_FRAME: u32 = 0xa8c1_7bfd;
/// `cmp x0, x1`
const CMP_X0_X1: u32 = 0xeb01_001f;
/// `cset w0, eq`
const CSET_W0_EQ: u32 = 0x1a9f_17e0;
/// libAGFX 0x77a68, the comparison of a stack guard:
/// `ldr x8, [x19, #0x28]`; `ldur x9, [x29, #-0x18]`; `cmp x8, x9`.
const GUARD_COMPARE: [u32; 3] = [0xf940_1668, 0xf85e_83a9, 0xeb09_011f];
/// libAGFX 0x77244, whether one bit of D0 is set: `cnt v0.8b, v0.8b`;
/// `uaddlv h0, v0.8b`; `fmov w8, s0`; `cmp x8, #1`.
const ONE_BIT: [u32; 4] = [0x0e20_5800, 0x2e30_3800, 0x1e26_0008, 0xf100_051f];

type Lifted = Vec<(InstructionIr, BTreeSet<Variable>, BTreeSet<Variable>)>;

/// `bl` at `from` to `to`.
fn bl(from: u64, to: u64) -> u32 {
    0x9400_0000 | (((to as i64 - from as i64) >> 2) as u32 & 0x03ff_ffff)
}

/// An ELF AArch64 function of one block at [`ENTRY`] with the `warnings`
/// given. Every word but the last continues at the next one; a `bl` is a
/// call, and a `bl` that comes last is a call that does not return.
fn caller(words: &[u32], warnings: &[String]) -> FunctionGraph {
    let mut graph = crate::decompile::macho_cleanup::tests::fixture();
    graph.format = "elf".to_owned();
    graph.architecture = "aarch64".to_owned();
    graph.schema_version = crate::analysis::AARCH64_REGISTER_OFFSET_SCHEMA;
    graph.entry = ENTRY;
    graph.status = AnalysisStatus::Complete;
    graph.exception_cleanup = None;
    graph.warnings = warnings.to_vec();
    let mut instructions = Vec::new();
    let mut targets = Vec::new();
    for (index, &word) in words.iter().enumerate() {
        let address = ENTRY + 4 * index as u64;
        let mut record = record(address, word);
        if index + 1 < words.len() {
            record.successors = vec![address + 4];
        }
        if let Some(target) = bl_target(&record) {
            record.flow = "call".to_owned();
            targets.push(target);
        } else if word == RET {
            record.flow = "return".to_owned();
        }
        instructions.push(record);
    }
    graph.instruction_count = instructions.len();
    graph.limits.max_instructions = 64;
    graph.call_targets = targets;
    graph.blocks = vec![Block {
        start: ENTRY,
        instructions,
        successors: Vec::new(),
    }];
    graph
}

/// `stp`; `bl ROUTINE`; `cset w0, eq`; `ldp`; `ret`.
fn comparing_caller(warnings: &[String]) -> FunctionGraph {
    caller(
        &[
            PUSH_FRAME,
            bl(ENTRY + 4, ROUTINE),
            CSET_W0_EQ,
            POP_FRAME,
            RET,
        ],
        warnings,
    )
}

/// The warning that records `routines`, as the analysis writes it.
fn warning(routines: &[(u64, &[u32])]) -> String {
    let parts: Vec<String> = routines
        .iter()
        .map(|(target, words)| {
            let hex: String = words
                .iter()
                .flat_map(|word| word.to_le_bytes())
                .map(|byte| format!("{byte:02x}"))
                .collect();
            format!("0x{target:x} {hex}")
        })
        .collect();
    format!("{OUTLINED_CALLEE_WARNING_PREFIX}{}", parts.join("; "))
}

fn lifted(words: &[u32]) -> Option<Lifted> {
    lift(&caller(&[RET], &[]), ROUTINE, words, SCHEMA)
}

/// `b` at `from` to `to`.
fn b(from: u64, to: u64) -> u32 {
    0x1400_0000 | (((to as i64 - from as i64) >> 2) as u32 & 0x03ff_ffff)
}

fn breaks(words: &[u32]) -> bool {
    let lifted =
        lifted(words).unwrap_or_else(|| panic!("{words:08x?} does not lift to run in place"));
    breaks_convention(&lifted, false)
}

/// As [`breaks`], for a routine that ends in a `b` after `words`.
fn breaks_before_a_jump(words: &[u32]) -> bool {
    let lifted =
        lifted(words).unwrap_or_else(|| panic!("{words:08x?} does not lift to run in place"));
    breaks_convention(&lifted, true)
}

fn register(root: &str) -> Variable {
    Variable::Register {
        root: root.to_owned(),
    }
}

/// `body` between the push and the pop of the link register.
fn framed(body: &[u32]) -> Vec<u32> {
    [&[PUSH_LINK][..], body, &[POP_LINK][..]].concat()
}

/// `mov x0, x19`
const MOV_X0_X19: u32 = 0xaa13_03e0;
/// `mov x20, x0`
const MOV_X20_X0: u32 = 0xaa00_03f4;
/// `str x8, [x19, #0x10]`
const STORE: u32 = 0xf900_0a68;

fn addresses(ir: &FunctionIr) -> Vec<u64> {
    ir.blocks[0]
        .instructions
        .iter()
        .map(|instruction| instruction.address)
        .collect()
}

fn counts(ir: &FunctionIr) -> (usize, usize, usize) {
    (ir.exact_count, ir.partial_count, ir.opaque_count)
}

/// The call of `callee` that leaves `link` in X30.
fn abi_call(callee: u64, link: u64) -> [Effect; 1] {
    [Effect::AbiCall {
        target: ControlTarget::Direct { address: callee },
        convention: CallConvention::Aapcs64,
        link_address: Some(link),
        go_evidence: None,
    }]
}

/// `inline` reads nothing in place and leaves the IR as it was.
fn stays(graph: &FunctionGraph) {
    let before = lift_function_for_schema(graph, SCHEMA);
    let mut ir = before.clone();
    assert_eq!(inline(graph, &mut ir), 0);
    assert_eq!(json(&ir), json(&before));
}

fn json(ir: &FunctionIr) -> String {
    serde_json::to_string(ir).unwrap()
}

#[test]
fn a_routine_lifts_at_its_own_addresses_with_what_each_instruction_reads_and_writes() {
    let lifted = lifted(&GUARD_COMPARE).unwrap();
    let addresses: Vec<u64> = lifted
        .iter()
        .map(|(instruction, _, _)| instruction.address)
        .collect();
    assert_eq!(addresses, [ROUTINE, ROUTINE + 4, ROUTINE + 8]);
    for (instruction, _, _) in &lifted {
        assert_eq!(instruction.status, LiftStatus::Exact);
        assert_eq!(instruction.size, 4);
    }
    assert_eq!(&*lifted[0].0.bytes, "681640f9");
    assert_eq!(
        lifted[0].1,
        BTreeSet::from([register("x19"), Variable::Memory])
    );
    assert_eq!(lifted[0].2, BTreeSet::from([register("x8")]));
    assert_eq!(
        lifted[1].1,
        BTreeSet::from([register("x29"), Variable::Memory])
    );
    assert_eq!(lifted[1].2, BTreeSet::from([register("x9")]));
    assert_eq!(
        lifted[2].1,
        BTreeSet::from([register("x8"), register("x9")])
    );
    assert_eq!(lifted[2].2, BTreeSet::from([Variable::Nzcv]));
}

#[test]
fn an_advanced_simd_instruction_of_a_routine_reads_and_writes_its_registers() {
    let lifted = lifted(&ONE_BIT).unwrap();
    assert_eq!(lifted.len(), 4);
    // `cnt` and `uaddlv` each write the whole of V0 from V0.
    for (instruction, read, written) in &lifted[..2] {
        assert_eq!(instruction.status, LiftStatus::Exact);
        assert!(
            matches!(
                instruction.effects[..],
                [Effect::Write {
                    value: Value::Aarch64Intrinsic { .. },
                    ..
                }]
            ),
            "{:?}",
            instruction.effects
        );
        assert_eq!(*read, BTreeSet::from([register("v0")]));
        assert_eq!(*written, BTreeSet::from([register("v0")]));
    }
    assert_eq!(lifted[2].1, BTreeSet::from([register("v0")]));
    assert_eq!(lifted[2].2, BTreeSet::from([register("x8")]));
    // The routine leaves the flags and X8 to its caller.
    assert!(breaks(&ONE_BIT));
    // With the count in X0 it is a function of the convention.
    assert!(!breaks(&[ONE_BIT[0], ONE_BIT[1], 0x1e26_0000])); // fmov w0, s0
    assert!(!breaks(&[0x0e20_5820])); // cnt v0.8b, v1.8b
    // A function preserves V8 and returns nothing in V16.
    assert!(breaks(&[0x0e20_5808])); // cnt v8.8b, v0.8b
    assert!(breaks(&[0x0e20_5810])); // cnt v16.8b, v0.8b

    // Its call becomes the link write and the four instructions.
    let graph = comparing_caller(&[warning(&[(ROUTINE, &ONE_BIT)])]);
    let mut ir = lift_function_for_schema(&graph, SCHEMA);
    assert_eq!(inline(&graph, &mut ir), 1);
    let addresses: Vec<u64> = ir.blocks[0]
        .instructions
        .iter()
        .map(|instruction| instruction.address)
        .collect();
    assert_eq!(
        addresses,
        [
            ENTRY,
            ENTRY + 4,
            ROUTINE,
            ROUTINE + 4,
            ROUTINE + 8,
            ROUTINE + 12,
            ENTRY + 8,
            ENTRY + 12,
            ENTRY + 16
        ]
    );
    assert_eq!(
        (ir.exact_count, ir.partial_count, ir.opaque_count),
        (9, 0, 0)
    );
    assert_eq!(ir.status, AnalysisStatus::Complete);
}

#[test]
fn a_read_of_what_no_call_passes_shows_a_routine() {
    // X19 and X29 as the caller left them.
    assert!(breaks(&GUARD_COMPARE));
    assert!(breaks(&[0xaa09_03e0])); // mov x0, x9
    assert!(breaks(&[0xaa1d_03e0])); // mov x0, x29
    // The flags as the caller left them.
    assert!(breaks(&[CSET_W0_EQ]));
    // X0 to X7 pass arguments and X8 the address of a result; a function
    // reads the stack pointer and memory as well.
    assert!(!breaks(&[0xf940_0400])); // ldr x0, [x0, #8]
    assert!(!breaks(&[0xf900_0401])); // str x1, [x0, #8]
    assert!(!breaks(&[0xf900_0100])); // str x0, [x8]
    assert!(!breaks(&[0xaa07_03e0])); // mov x0, x7
    assert!(!breaks(&[0xf940_07e0])); // ldr x0, [sp, #8]
    // A register the routine wrote first is its own.
    assert!(!breaks(&[
        0xf940_0009, // ldr x9, [x0]
        0xf940_0920, // ldr x0, [x9, #0x10]
    ]));
}

#[test]
fn a_write_of_a_register_a_function_preserves_shows_a_routine() {
    assert!(breaks(&[0xaa00_03f3])); // mov x19, x0
    assert!(breaks(&[0xaa00_03fd])); // mov x29, x0
    assert!(breaks(&[0x1e60_4008])); // fmov d8, d0
    assert!(breaks(&[0x1e60_400f])); // fmov d15, d0
    // The first instruction of libAGFX 0x7a550.
    assert!(breaks(&[0xd53b_d053])); // mrs x19, tpidr_el0
    // X18 is the platform's, and no rule names it.
    assert!(!breaks(&[0xaa00_03e0])); // mov x0, x0
    assert!(!breaks(&[0x1e60_4020])); // fmov d0, d1
}

#[test]
fn a_value_left_where_a_function_returns_nothing_shows_a_routine() {
    assert!(breaks(&[CMP_X0_X1]));
    assert!(breaks(&[0xaa00_03e8])); // mov x8, x0
    assert!(breaks(&[0xaa00_03e4])); // mov x4, x0
    assert!(breaks(&[0xaa00_03f1])); // mov x17, x0
    assert!(breaks(&[0x1e60_4004])); // fmov d4, d0
    assert!(breaks(&[0x1e60_4010])); // fmov d16, d0
    // libAGFX 0x7c5d8: the arguments of the call its callers make next.
    assert!(breaks(&[
        0x9100_33e1, // add x1, sp, #0xc
        0x9100_43e2, // add x2, sp, #0x10
        0x5280_0023, // mov w3, #1
        0x5280_0044, // mov w4, #2
        0x5280_0025, // mov w5, #1
    ]));
    // A value the routine reads again was its own to use.
    assert!(!breaks(&[CMP_X0_X1, CSET_W0_EQ]));
    assert!(!breaks(&[
        0xf940_0008, // ldr x8, [x0]
        0xf940_0900, // ldr x0, [x8, #0x10]
    ]));
    // X0 to X3 and V0 to V3 may hold a result.
    assert!(!breaks(&[0x5280_0023])); // mov w3, #1
    assert!(!breaks(&[0x1e60_4023])); // fmov d3, d1
    // The value read once and written again is left unread.
    assert!(breaks(&[
        0xf940_0008, // ldr x8, [x0]
        0xf940_0100, // ldr x0, [x8]
        0xaa01_03e8, // mov x8, x1
    ]));
}

#[test]
fn a_routine_that_jumps_on_is_shown_by_what_no_wrapper_does() {
    // libkrypton 0x180af4, before its `b`: the caller's X19.
    assert!(breaks_before_a_jump(&[
        0xf900_0a68, // str x8, [x19, #0x10]
        0x3d80_0260, // str q0, [x19]
    ]));
    // libalog 0x9ed4, before its `b` to `vsnprintf`: the caller's frame.
    assert!(breaks_before_a_jump(&[
        0xd101_83a3, // sub x3, x29, #0x60
        0x5282_0001, // mov w1, #0x1000
        0xad3d_03a1, // stp q1, q0, [x29, #-0x60]
    ]));
    assert!(breaks_before_a_jump(&[CSET_W0_EQ]));
    assert!(breaks_before_a_jump(&[0xaa00_03f3])); // mov x19, x0
    // A value no function it jumps to can read.
    assert!(breaks_before_a_jump(&[0xaa00_03e9])); // mov x9, x0
    assert!(breaks_before_a_jump(&[CMP_X0_X1]));
    assert!(breaks_before_a_jump(&[0x1e60_4010])); // fmov d16, d0
    // A wrapper sets arguments, the address of a result, and what a
    // veneer may use.
    assert!(!breaks_before_a_jump(&[0x5280_0001])); // mov w1, #0
    assert!(!breaks_before_a_jump(&[0xaa00_03e4])); // mov x4, x0
    assert!(!breaks_before_a_jump(&[0x1e60_4004])); // fmov d4, d0
    assert!(!breaks_before_a_jump(&[0xaa00_03e8])); // mov x8, x0
    assert!(!breaks_before_a_jump(&[0xaa00_03f1])); // mov x17, x0
    assert!(!breaks_before_a_jump(&[
        0xf940_0009, // ldr x9, [x0]
        0xf940_0920, // ldr x0, [x9, #0x10]
    ]));
}

#[test]
fn the_words_of_a_record_part_into_a_run_and_the_function_it_goes_on_in() {
    assert_eq!(parts(ROUTINE, &[CMP_X0_X1]), Some((&[CMP_X0_X1][..], None)));
    assert_eq!(
        parts(ROUTINE, &GUARD_COMPARE),
        Some((&GUARD_COMPARE[..], None))
    );
    // The `b` is the routine's second instruction, at its own address.
    assert_eq!(
        parts(ROUTINE, &[CMP_X0_X1, b(ROUTINE + 4, 0x3000)]),
        Some((&[CMP_X0_X1][..], Some(0x3000)))
    );
    assert_eq!(
        parts(ROUTINE, &[CMP_X0_X1, b(ROUTINE + 4, ROUTINE - 0x40)]),
        Some((&[CMP_X0_X1][..], Some(ROUTINE - 0x40)))
    );
    let nothing: &[u32] = &[];
    assert_eq!(
        parts(ROUTINE, &[b(ROUTINE, 0x3000)]),
        Some((nothing, Some(0x3000)))
    );
    assert_eq!(parts(ROUTINE, nothing), None);
}

#[test]
fn the_call_of_a_routine_that_jumps_on_follows_its_instructions_to_that_function() {
    // `str x8, [x19, #0x10]`, then `b 0x3000`.
    let routine = [0xf900_0a68, b(ROUTINE + 4, 0x3000)];
    let graph = caller(
        &[PUSH_FRAME, bl(ENTRY + 4, ROUTINE), POP_FRAME, RET],
        &[warning(&[(ROUTINE, &routine)])],
    );
    let before = lift_function_for_schema(&graph, SCHEMA);
    assert_eq!(
        (
            before.exact_count,
            before.partial_count,
            before.opaque_count
        ),
        (3, 1, 0)
    );
    let mut ir = before.clone();
    assert_eq!(inline(&graph, &mut ir), 1);
    let instructions = &ir.blocks[0].instructions;
    let addresses: Vec<u64> = instructions
        .iter()
        .map(|instruction| instruction.address)
        .collect();
    assert_eq!(
        addresses,
        [ENTRY, ROUTINE, ENTRY + 4, ENTRY + 8, ENTRY + 12]
    );
    // The routine's instruction is what the lifter gives at its address.
    let own = crate::ir::lift_aarch64_record(&graph, &record(ROUTINE, routine[0]), SCHEMA);
    assert_eq!(own.status, LiftStatus::Exact);
    assert_eq!(instructions[1].effects, own.effects);
    // The call keeps its address, bytes and link, and enters the function
    // the routine jumps to.
    let call = &instructions[2];
    assert_eq!(call.status, LiftStatus::Partial);
    assert_eq!(&*call.bytes, &*before.blocks[0].instructions[1].bytes);
    assert_eq!(
        call.effects,
        [Effect::AbiCall {
            target: ControlTarget::Direct { address: 0x3000 },
            convention: CallConvention::Aapcs64,
            link_address: Some(ENTRY + 8),
            go_evidence: None,
        }]
    );
    for (after, earlier) in [(0, 0), (3, 2), (4, 3)] {
        assert_eq!(
            instructions[after].effects,
            before.blocks[0].instructions[earlier].effects
        );
    }
    assert_eq!(
        (ir.exact_count, ir.partial_count, ir.opaque_count),
        (4, 1, 0)
    );
    assert_eq!(ir.status, AnalysisStatus::Partial);
    assert_eq!(ir.blocks[0].successors, before.blocks[0].successors);
}

#[test]
fn a_routine_goes_on_in_a_routine_and_a_chain_ends() {
    // The first jumps to the second, which returns.
    let first = [0xf900_0a68, b(ROUTINE + 4, ROUTINE + 0x100)];
    let graph = caller(
        &[
            PUSH_FRAME,
            bl(ENTRY + 4, ROUTINE),
            CSET_W0_EQ,
            POP_FRAME,
            RET,
        ],
        &[warning(&[
            (ROUTINE, &first),
            (ROUTINE + 0x100, &[CMP_X0_X1]),
        ])],
    );
    let mut ir = lift_function_for_schema(&graph, SCHEMA);
    assert_eq!(inline(&graph, &mut ir), 2);
    let addresses: Vec<u64> = ir.blocks[0]
        .instructions
        .iter()
        .map(|instruction| instruction.address)
        .collect();
    assert_eq!(
        addresses,
        [
            ENTRY,
            ROUTINE,
            ENTRY + 4,
            ROUTINE + 0x100,
            ENTRY + 8,
            ENTRY + 12,
            ENTRY + 16
        ]
    );
    assert_eq!(ir.blocks[0].instructions[2].status, LiftStatus::Exact);
    assert_eq!(
        (ir.exact_count, ir.partial_count, ir.opaque_count),
        (7, 0, 0)
    );
    assert_eq!(ir.status, AnalysisStatus::Complete);

    // A record that jumps to itself is read a bounded number of times, and
    // the call stays.
    let own = [CMP_X0_X1, b(ROUTINE + 4, ROUTINE)];
    let graph = caller(
        &[PUSH_FRAME, bl(ENTRY + 4, ROUTINE), POP_FRAME, RET],
        &[warning(&[(ROUTINE, &own)])],
    );
    let mut ir = lift_function_for_schema(&graph, SCHEMA);
    assert_eq!(inline(&graph, &mut ir), MAX_CHAIN);
    let instructions = &ir.blocks[0].instructions;
    assert_eq!(instructions.len(), 4 + MAX_CHAIN);
    assert!(
        instructions[1..=MAX_CHAIN]
            .iter()
            .all(|instruction| instruction.address == ROUTINE)
    );
    assert_eq!(instructions[1 + MAX_CHAIN].address, ENTRY + 4);
    assert_eq!(
        instructions[1 + MAX_CHAIN].effects,
        [Effect::AbiCall {
            target: ControlTarget::Direct { address: ROUTINE },
            convention: CallConvention::Aapcs64,
            link_address: Some(ENTRY + 8),
            go_evidence: None,
        }]
    );
    assert_eq!(
        (ir.exact_count, ir.partial_count, ir.opaque_count),
        (3 + MAX_CHAIN, 1, 0)
    );
}

#[test]
fn only_instructions_that_run_in_place_make_a_routine() {
    for word in [
        0xaa1e_03e0, // mov x0, x30
        0xf900_07fe, // str x30, [sp, #8]
        0xd280_001e, // mov x30, #0
        PUSH_FRAME,
        POP_FRAME,
        0x5400_0040, // b.eq +8
        0x1400_0002, // b +8
        0x9400_0002, // bl +8
        0xb400_0040, // cbz x0, +8
        0x3600_0040, // tbz w0, #0, +8
        0xd63f_0100, // blr x8
        0xd61f_0100, // br x8
        0xd65f_0020, // ret x1
        0xd420_0020, // brk #1
        0xd400_0001, // svc #0
        0x0000_0000, // udf #0
        RET,
    ] {
        assert!(lifted(&[word]).is_none(), "{word:08x}");
        assert!(lifted(&[CMP_X0_X1, word]).is_none(), "{word:08x}");
        assert!(lifted(&[word, CMP_X0_X1]).is_none(), "{word:08x}");
    }
    assert!(lifted(&[]).is_none());
    assert_eq!(
        lifted(&[NOP; MAX_BODY_INSTRUCTIONS]).map(|lifted| lifted.len()),
        Some(MAX_BODY_INSTRUCTIONS)
    );
    assert!(lifted(&[NOP; MAX_BODY_INSTRUCTIONS + 1]).is_none());
    // A write of the stack pointer is the caller's as well: neither the
    // `bl` nor the `ret` reads or writes it (the last word: `mov sp, x29`).
    for word in [RESERVE, RELEASE, MOV_SP_X0, 0x9100_03bf] {
        assert!(lifted(&[word]).is_some(), "{word:08x}");
        assert!(lifted(&[CMP_X0_X1, word]).is_some(), "{word:08x}");
    }
    assert!(lifted(&SAVES).is_some());
    assert!(lifted(&RESTORES).is_some());
}

/// `sub sp, sp, #0x10`
const RESERVE: u32 = 0xd100_43ff;
/// `add sp, sp, #0x10`
const RELEASE: u32 = 0x9100_43ff;
/// `mov sp, x0`
const MOV_SP_X0: u32 = 0x9100_001f;
/// `str x0, [sp]`
const STORE_AT_SP: u32 = 0xf900_03e0;
/// A prologue shared between functions: `stp x20, x19, [sp, #-0x20]!`;
/// `stp x22, x21, [sp, #0x10]`. It saves registers a function preserves
/// below the stack pointer, and leaves the stack pointer there.
const SAVES: [u32; 2] = [0xa9be_4ff4, 0xa901_57f6];
/// The epilogue that goes with it: `ldp x22, x21, [sp, #0x10]`; `ldp x20,
/// x19, [sp], #0x20`.
const RESTORES: [u32; 2] = [0xa941_57f6, 0xa8c2_4ff4];
/// `mov x9, x30`: the caller keeps its link over the call of a prologue.
const MOV_X9_X30: u32 = 0xaa1e_03e9;
/// `mov x30, x9`
const MOV_X30_X9: u32 = 0xaa09_03fe;

#[test]
fn what_a_routine_adds_to_the_stack_pointer_is_read_from_its_writes() {
    let change = |words: &[u32]| {
        let lifted =
            lifted(words).unwrap_or_else(|| panic!("{words:08x?} does not lift to run in place"));
        stack_change(&lifted)
    };
    // A writeback of an address on the stack pointer, before the access
    // and after it.
    assert_eq!(change(&SAVES), Some(-0x20));
    assert_eq!(change(&RESTORES), Some(0x20));
    // `sub` and `add` of a constant, and the two together.
    assert_eq!(change(&[RESERVE]), Some(-0x10));
    assert_eq!(change(&[RELEASE]), Some(0x10));
    assert_eq!(change(&[RESERVE, STORE_AT_SP, RELEASE]), Some(0));
    assert_eq!(change(&[CMP_X0_X1]), Some(0));
    // The frame of a routine with calls of its own gives back what it
    // takes; its call is taken to leave the stack pointer as it was.
    assert_eq!(change(&framed(&[bl(ROUTINE + 4, 0x3000)])), Some(0));
    // A stack pointer set from another register.
    assert_eq!(change(&[MOV_SP_X0]), None);
    assert_eq!(change(&[RESERVE, MOV_SP_X0, RELEASE]), None);
    assert_eq!(change(&[0x9100_03bf]), None); // mov sp, x29
}

#[test]
fn a_routine_that_leaves_the_stack_pointer_moved_shows_itself() {
    // Nothing else of these is evidence: the stack pointer is no register
    // a function preserves by the rules of the others.
    assert!(breaks(&[RESERVE]));
    assert!(breaks(&[RELEASE]));
    assert!(breaks(&[MOV_SP_X0]));
    assert!(breaks_before_a_jump(&[RESERVE]));
    // A routine that gives back what it takes is held to the other rules.
    assert!(!breaks(&[RESERVE, RELEASE]));
    assert!(!breaks(&[RESERVE, STORE_AT_SP, RELEASE]));
    assert!(!breaks_before_a_jump(&[RESERVE, RELEASE]));
    assert!(breaks(&[RESERVE, CMP_X0_X1, RELEASE]));
    // The shared prologue and epilogue: each moves the stack pointer, the
    // one reads X19 to X22 as the caller left them, and the other writes
    // them.
    assert!(breaks(&SAVES));
    assert!(breaks(&RESTORES));
}

#[test]
fn the_call_of_a_shared_prologue_becomes_its_saves_and_the_stack_pointer_it_leaves() {
    let graph = caller(
        &[
            MOV_X9_X30,
            bl(ENTRY + 4, ROUTINE),
            MOV_X30_X9,
            RESTORES[0],
            RESTORES[1],
            RET,
        ],
        &[warning(&[(ROUTINE, &SAVES)])],
    );
    let before = lift_function_for_schema(&graph, SCHEMA);
    assert_eq!(counts(&before), (5, 1, 0));
    let mut ir = before.clone();
    assert_eq!(inline(&graph, &mut ir), 1);
    assert_eq!(
        addresses(&ir),
        [
            ENTRY,
            ENTRY + 4,
            ROUTINE,
            ROUTINE + 4,
            ENTRY + 8,
            ENTRY + 12,
            ENTRY + 16,
            ENTRY + 20
        ]
    );
    // The saves stand as the lifter gives them, the writeback of the stack
    // pointer with them.
    let instructions = &ir.blocks[0].instructions;
    for (after, index) in [(2, 0), (3, 1)] {
        let address = ROUTINE + 4 * index as u64;
        let own = crate::ir::lift_aarch64_record(&graph, &record(address, SAVES[index]), SCHEMA);
        assert_eq!(instructions[after].status, LiftStatus::Exact);
        assert_eq!(instructions[after].effects, own.effects);
    }
    assert!(instructions[2].effects.iter().any(|effect| matches!(
        effect,
        Effect::Write { destination: Location::Register { slice }, value, .. }
            if slice.root.as_str() == "sp" && stack_step(value) == Some(-0x20)
    )));
    assert_eq!(counts(&ir), (8, 0, 0));
    assert_eq!(ir.status, AnalysisStatus::Complete);

    // Its epilogue, called the same way, is read in place as well.
    let graph = caller(
        &[
            MOV_X9_X30,
            bl(ENTRY + 4, ROUTINE),
            MOV_X30_X9,
            MOV_X9_X30,
            bl(ENTRY + 16, ROUTINE + 0x100),
            MOV_X30_X9,
            RET,
        ],
        &[warning(&[(ROUTINE, &SAVES), (ROUTINE + 0x100, &RESTORES)])],
    );
    let mut ir = lift_function_for_schema(&graph, SCHEMA);
    assert_eq!(inline(&graph, &mut ir), 2);
    assert_eq!(counts(&ir), (11, 0, 0));
    assert_eq!(ir.status, AnalysisStatus::Complete);
}

#[test]
fn a_recorded_routine_reads_back_as_its_words() {
    let graph = caller(
        &[RET],
        &[
            warning(&[(0x2000, &[CMP_X0_X1]), (0x2010, &GUARD_COMPARE)]),
            // Three bytes, a digit that is none, and two lists for one
            // routine: none of them is a record.
            format!(
                "{OUTLINED_CALLEE_WARNING_PREFIX}0x2020 1f0001; 0x2030 zz0001eb; \
                 0x2040 1f0001eb e0179f1a"
            ),
            "callee preserves: 0x2050 x19".to_owned(),
            warning(&[(0x2060, &[CSET_W0_EQ])]),
        ],
    );
    assert_eq!(
        warning(&[(0x2000, &[CMP_X0_X1]), (0x2010, &GUARD_COMPARE)]),
        "outlined callee: 0x2000 1f0001eb; 0x2010 681640f9a9835ef81f0109eb"
    );
    let routines = recorded(&graph);
    let mut addresses: Vec<u64> = routines.keys().copied().collect();
    addresses.sort_unstable();
    assert_eq!(addresses, [0x2000, 0x2010, 0x2060]);
    assert_eq!(routines[&0x2000], [CMP_X0_X1]);
    assert_eq!(routines[&0x2010], GUARD_COMPARE);
    assert_eq!(routines[&0x2060], [CSET_W0_EQ]);
}

#[test]
fn the_call_of_a_recorded_routine_becomes_its_link_write_and_its_instructions() {
    let graph = comparing_caller(&[warning(&[(ROUTINE, &[CMP_X0_X1])])]);
    let before = lift_function_for_schema(&graph, SCHEMA);
    assert_eq!(before.status, AnalysisStatus::Partial);
    assert_eq!(
        (
            before.exact_count,
            before.partial_count,
            before.opaque_count
        ),
        (4, 1, 0)
    );
    assert_eq!(before.blocks[0].instructions[1].status, LiftStatus::Partial);

    let mut ir = before.clone();
    assert_eq!(inline(&graph, &mut ir), 1);
    assert_eq!(ir.blocks.len(), 1);
    let instructions = &ir.blocks[0].instructions;
    let addresses: Vec<u64> = instructions
        .iter()
        .map(|instruction| instruction.address)
        .collect();
    assert_eq!(
        addresses,
        [ENTRY, ENTRY + 4, ROUTINE, ENTRY + 8, ENTRY + 12, ENTRY + 16]
    );
    // The `bl` keeps its address and bytes, and writes what it writes.
    let link = &instructions[1];
    assert_eq!(link.status, LiftStatus::Exact);
    assert_eq!(link.size, 4);
    assert_eq!(&*link.bytes, &*before.blocks[0].instructions[1].bytes);
    assert_eq!(
        link.effects,
        [Effect::Write {
            destination: Location::Register {
                slice: RegisterSlice {
                    root: "x30".into(),
                    low_bit: 0,
                    bits: 64,
                },
            },
            value: Value::Constant {
                value: ENTRY + 8,
                bits: 64,
            },
            zero_extend_upper: false,
        }]
    );
    // The routine's instruction is what the lifter gives at its address.
    let own = crate::ir::lift_aarch64_record(&graph, &record(ROUTINE, CMP_X0_X1), SCHEMA);
    assert_eq!(own.status, LiftStatus::Exact);
    assert_eq!(instructions[2].status, LiftStatus::Exact);
    assert_eq!(instructions[2].effects, own.effects);
    assert_eq!(&*instructions[2].bytes, "1f0001eb");
    // Every other instruction is as it was.
    for (after, earlier) in [(0, 0), (3, 2), (4, 3), (5, 4)] {
        assert_eq!(
            instructions[after].effects,
            before.blocks[0].instructions[earlier].effects
        );
        assert_eq!(
            instructions[after].status,
            before.blocks[0].instructions[earlier].status
        );
    }
    assert_eq!(
        (ir.exact_count, ir.partial_count, ir.opaque_count),
        (6, 0, 0)
    );
    assert_eq!(ir.status, AnalysisStatus::Complete);
    assert_eq!(ir.blocks[0].successors, before.blocks[0].successors);
}

#[test]
fn every_call_of_a_routine_is_replaced_and_a_partial_graph_stays_partial() {
    // Two calls of the guard comparison and one of a callee no warning
    // records.
    let words = [
        PUSH_FRAME,
        bl(ENTRY + 4, ROUTINE),
        bl(ENTRY + 8, 0x3000),
        bl(ENTRY + 12, ROUTINE),
        POP_FRAME,
        RET,
    ];
    let mut graph = caller(&words, &[warning(&[(ROUTINE, &GUARD_COMPARE)])]);
    graph.status = AnalysisStatus::Partial;
    let before = lift_function_for_schema(&graph, SCHEMA);
    assert_eq!(
        (
            before.exact_count,
            before.partial_count,
            before.opaque_count
        ),
        (3, 3, 0)
    );
    let mut ir = before.clone();
    assert_eq!(inline(&graph, &mut ir), 2);
    let addresses: Vec<u64> = ir.blocks[0]
        .instructions
        .iter()
        .map(|instruction| instruction.address)
        .collect();
    assert_eq!(
        addresses,
        [
            ENTRY,
            ENTRY + 4,
            ROUTINE,
            ROUTINE + 4,
            ROUTINE + 8,
            ENTRY + 8,
            ENTRY + 12,
            ROUTINE,
            ROUTINE + 4,
            ROUTINE + 8,
            ENTRY + 16,
            ENTRY + 20,
        ]
    );
    assert_eq!(
        (ir.exact_count, ir.partial_count, ir.opaque_count),
        (11, 1, 0)
    );
    // The graph itself is partial, and one call is left.
    assert_eq!(ir.status, AnalysisStatus::Partial);
    assert_eq!(
        ir.blocks[0].instructions[5].effects,
        before.blocks[0].instructions[2].effects
    );
}

#[test]
fn a_call_keeps_its_place_without_a_record_that_runs_in_place() {
    let unchanged = |graph: &FunctionGraph| {
        let before = lift_function_for_schema(graph, SCHEMA);
        let mut ir = before.clone();
        assert_eq!(inline(graph, &mut ir), 0);
        assert_eq!(json(&ir), json(&before));
    };
    // No record, and the record of another address.
    unchanged(&comparing_caller(&[]));
    unchanged(&comparing_caller(&[warning(&[(
        ROUTINE + 4,
        &[CMP_X0_X1],
    )])]));
    // Records whose instructions do not run in place.
    unchanged(&comparing_caller(&[warning(&[(
        ROUTINE,
        &[0xaa1e_03e0], // mov x0, x30
    )])]));
    unchanged(&comparing_caller(&[warning(&[(
        ROUTINE,
        &[CMP_X0_X1, 0x5400_0040], // b.eq +8
    )])]));
    unchanged(&comparing_caller(&[warning(&[(
        ROUTINE,
        &[CMP_X0_X1, RET],
    )])]));
    unchanged(&comparing_caller(&[warning(&[(
        ROUTINE,
        &[NOP; MAX_BODY_INSTRUCTIONS + 1],
    )])]));
    // A call that does not return.
    unchanged(&caller(
        &[PUSH_FRAME, bl(ENTRY + 4, ROUTINE)],
        &[warning(&[(ROUTINE, &[CMP_X0_X1])])],
    ));
    // Another architecture's graph with the same warning.
    let mut other = comparing_caller(&[warning(&[(ROUTINE, &[CMP_X0_X1])])]);
    other.architecture = "x86_64".to_owned();
    let mut ir = lift_function_for_schema(&comparing_caller(&[]), SCHEMA);
    let before = json(&ir);
    assert_eq!(inline(&other, &mut ir), 0);
    assert_eq!(json(&ir), before);
}

#[test]
fn a_routine_is_lifted_at_the_schema_of_the_function_it_joins() {
    // Before the schema that lifts `mrs`, the routine holds an instruction
    // that is not lifted, and its call stays.
    let routine = [0xd53b_d053, 0xf940_1668]; // mrs x19, tpidr_el0; ldr x8, [x19, #0x28]
    let graph = comparing_caller(&[warning(&[(ROUTINE, &routine)])]);
    let earlier = crate::ir::AARCH64_SYSTEM_IR_SCHEMA_VERSION - 1;
    let mut old = lift_function_for_schema(&graph, earlier);
    let before = json(&old);
    assert_eq!(inline(&graph, &mut old), 0);
    assert_eq!(json(&old), before);
    let mut new = lift_function_for_schema(&graph, SCHEMA);
    assert_eq!(inline(&graph, &mut new), 1);
    assert_eq!(new.blocks[0].instructions.len(), 7);
}

#[test]
fn a_routine_with_calls_of_its_own_lifts_with_its_frame_and_its_calls() {
    // `mov x0, x19`; `bl 0x3000`; `mov x20, x0`.
    let words = framed(&[MOV_X0_X19, bl(ROUTINE + 8, 0x3000), MOV_X20_X0]);
    let lifted = lifted(&words).unwrap();
    let at: Vec<u64> = lifted
        .iter()
        .map(|(instruction, _, _)| instruction.address)
        .collect();
    assert_eq!(
        at,
        [
            ROUTINE,
            ROUTINE + 4,
            ROUTINE + 8,
            ROUTINE + 12,
            ROUTINE + 16
        ]
    );
    // The push and the pop are what the lifter gives at their addresses.
    for (index, word) in [(0, PUSH_LINK), (4, POP_LINK)] {
        let address = ROUTINE + 4 * index as u64;
        let own =
            crate::ir::lift_aarch64_record(&caller(&[RET], &[]), &record(address, word), SCHEMA);
        assert_eq!(own.status, LiftStatus::Exact);
        assert_eq!(lifted[index].0.effects, own.effects);
        assert!(lifted[index].2.contains(&register("sp")));
    }
    assert!(lifted[0].1.contains(&register("x30")));
    assert!(lifted[0].2.contains(&Variable::Memory));
    assert!(lifted[4].2.contains(&register("x30")));
    // The `bl` is the call it is in a function of the convention.
    let call = &lifted[2];
    assert_eq!(call.0.status, LiftStatus::Partial);
    assert_eq!(call.0.size, 4);
    assert_eq!(call.0.effects, abi_call(0x3000, ROUTINE + 12));
    assert_eq!(
        &*call.0.bytes,
        &*record(ROUTINE + 8, bl(ROUTINE + 8, 0x3000)).bytes
    );
    assert!(call.1.is_empty() && call.2.is_empty());
    let own = lift_function_for_schema(&caller(&[bl(ENTRY, 0x3000), RET], &[]), SCHEMA);
    assert_eq!(
        own.blocks[0].instructions[0].effects,
        abi_call(0x3000, ENTRY + 4)
    );
    assert_eq!(own.blocks[0].instructions[0].status, LiftStatus::Partial);
}

#[test]
fn a_frame_is_the_push_first_the_pop_last_and_calls_out_between() {
    let call = bl(ROUTINE + 4, 0x3000);
    assert!(lifted(&framed(&[call])).is_some());
    assert!(lifted(&framed(&[CMP_X0_X1])).is_some());
    // No pop, nothing between, a pop that is not last.
    assert!(lifted(&[PUSH_LINK, call]).is_none());
    assert!(lifted(&[PUSH_LINK, POP_LINK]).is_none());
    assert!(lifted(&[PUSH_LINK, call, POP_LINK, CMP_X0_X1]).is_none());
    // A second push, and a pop before the last.
    assert!(lifted(&framed(&[PUSH_LINK, call])).is_none());
    assert!(lifted(&framed(&[call, POP_LINK, CMP_X0_X1])).is_none());
    // A call without a frame, and a pop without a push.
    assert!(lifted(&[CMP_X0_X1, bl(ROUTINE + 4, 0x3000)]).is_none());
    assert!(lifted(&[CMP_X0_X1, POP_LINK]).is_none());
    // A `bl` to the next instruction, into the routine, and to its end,
    // where its `ret` or `b` stands.
    assert!(lifted(&framed(&[bl(ROUTINE + 4, ROUTINE + 8)])).is_none());
    assert!(lifted(&framed(&[bl(ROUTINE + 4, ROUTINE)])).is_none());
    assert!(lifted(&framed(&[bl(ROUTINE + 4, ROUTINE + 12)])).is_none());
    assert!(lifted(&framed(&[bl(ROUTINE + 4, ROUTINE + 16)])).is_some());
    assert!(lifted(&framed(&[bl(ROUTINE + 4, ROUTINE - 4)])).is_some());
    // Between the push and the pop the other instructions run in place.
    for word in [
        0xaa1e_03e0, // mov x0, x30
        0xd100_43ff, // sub sp, sp, #0x10
        PUSH_FRAME,
        POP_FRAME,
        0xd63f_0100, // blr x8
        0x5400_0040, // b.eq +8
        0xd420_0020, // brk #1
        RET,
    ] {
        assert!(
            lifted(&framed(&[word, bl(ROUTINE + 8, 0x3000)])).is_none(),
            "{word:08x}"
        );
    }
}

#[test]
fn the_instructions_of_a_frame_keep_away_from_its_sixteen_bytes() {
    let within = |word: u32| lifted(&framed(&[word, bl(ROUTINE + 8, 0x3000)])).is_some();
    // Slots of the caller's frame: sixteen bytes up and more.
    assert!(within(0xf940_0be0)); // ldr x0, [sp, #0x10]
    assert!(within(0xf900_0fe0)); // str x0, [sp, #0x18]
    assert!(within(0xa941_07e0)); // ldp x0, x1, [sp, #0x10]
    assert!(within(0x9100_43e0)); // add x0, sp, #0x10
    assert!(within(0x9100_83e1)); // add x1, sp, #0x20
    // The saved link and the eight bytes beside it.
    assert!(!within(0xf940_03e0)); // ldr x0, [sp]
    assert!(!within(0xf900_07e0)); // str x0, [sp, #8]
    assert!(!within(0xa940_07e0)); // ldp x0, x1, [sp]
    assert!(!within(0x9100_23e0)); // add x0, sp, #8
    assert!(!within(0x9100_03e0)); // mov x0, sp
    // An address the stack pointer does not bound from below.
    assert!(!within(0xd100_43e0)); // sub x0, sp, #0x10
    assert!(!within(0xf860_6be0)); // ldr x0, [sp, x0]
    // The frame of the caller is named through other registers as before.
    assert!(within(0xf85e_83a9)); // ldur x9, [x29, #-0x18]
    assert!(within(0xf940_0400)); // ldr x0, [x0, #8]
    // Without a frame the routine's stack pointer is its caller's.
    assert!(lifted(&[0xf940_03e0]).is_some()); // ldr x0, [sp]
    assert!(lifted(&[0x9100_03e0]).is_some()); // mov x0, sp
}

#[test]
fn a_call_of_its_own_ends_what_a_routine_reads_of_its_caller() {
    let breaks = |body: &[u32]| {
        let words = framed(body);
        let lifted =
            lifted(&words).unwrap_or_else(|| panic!("{words:08x?} does not lift to run in place"));
        breaks_convention(&lifted, false)
    };
    // The call that is instruction `index` of the routine.
    let call = |index: u64| bl(ROUTINE + 4 * index, 0x3000);
    // X19 is the caller's before the call and after it.
    assert!(breaks(&[MOV_X0_X19, call(2)]));
    assert!(breaks(&[call(1), 0xaa13_03e1])); // mov x1, x19
    // X9 and the flags are the caller's before the call, and undefined
    // after it.
    assert!(breaks(&[0xaa09_03e0, call(2)])); // mov x0, x9
    assert!(!breaks(&[call(1), 0xaa09_03e0]));
    assert!(breaks(&[CSET_W0_EQ, call(2)]));
    assert!(!breaks(&[call(1), CSET_W0_EQ]));
    // A register a function preserves is written.
    assert!(breaks(&[call(1), MOV_X20_X0]));
    assert!(breaks(&[MOV_X20_X0, call(2)]));
    // What is written before the call is the call's to read; what is left
    // after it is the caller's.
    assert!(!breaks(&[0xaa00_03e9, call(2)])); // mov x9, x0
    assert!(breaks(&[call(1), 0xaa00_03e9]));
    assert!(!breaks(&[CMP_X0_X1, call(2)]));
    assert!(breaks(&[call(1), CMP_X0_X1]));
    // A function that calls two others: an argument in, the result on.
    assert!(!breaks(&[0xaa01_03e0, call(2)])); // mov x0, x1
    assert!(!breaks(&[call(1), 0xaa00_03e1, call(3)])); // mov x1, x0
    assert!(!breaks(&[call(1)]));
    // The same before a `b`.
    let words = framed(&[call(1), 0xaa00_03e4]); // mov x4, x0
    let lifted = lifted(&words).unwrap();
    assert!(breaks_convention(&lifted, false));
    assert!(!breaks_convention(&lifted, true));
}

#[test]
fn the_call_of_a_routine_with_calls_of_its_own_becomes_its_frame_and_its_calls() {
    let routine = framed(&[MOV_X0_X19, bl(ROUTINE + 8, 0x3000), MOV_X20_X0]);
    let graph = caller(
        &[PUSH_FRAME, bl(ENTRY + 4, ROUTINE), POP_FRAME, RET],
        &[warning(&[(ROUTINE, &routine)])],
    );
    let before = lift_function_for_schema(&graph, SCHEMA);
    assert_eq!(counts(&before), (3, 1, 0));
    let mut ir = before.clone();
    assert_eq!(inline(&graph, &mut ir), 1);
    assert_eq!(
        addresses(&ir),
        [
            ENTRY,
            ENTRY + 4,
            ROUTINE,
            ROUTINE + 4,
            ROUTINE + 8,
            ROUTINE + 12,
            ROUTINE + 16,
            ENTRY + 8,
            ENTRY + 12
        ]
    );
    let instructions = &ir.blocks[0].instructions;
    // The `bl` writes its link, and the routine's instructions follow as
    // the lifter gives them, its `bl` as a call.
    assert_eq!(instructions[1].status, LiftStatus::Exact);
    for (after, word) in [
        (2, PUSH_LINK),
        (3, MOV_X0_X19),
        (5, MOV_X20_X0),
        (6, POP_LINK),
    ] {
        let address = instructions[after].address;
        let own = crate::ir::lift_aarch64_record(&graph, &record(address, word), SCHEMA);
        assert_eq!(instructions[after].status, LiftStatus::Exact);
        assert_eq!(instructions[after].effects, own.effects);
    }
    assert_eq!(instructions[4].status, LiftStatus::Partial);
    assert_eq!(instructions[4].effects, abi_call(0x3000, ROUTINE + 12));
    for (after, earlier) in [(0, 0), (7, 2), (8, 3)] {
        assert_eq!(
            instructions[after].effects,
            before.blocks[0].instructions[earlier].effects
        );
    }
    // The call the function made is read; the call the routine makes is
    // the one left.
    assert_eq!(counts(&ir), (8, 1, 0));
    assert_eq!(ir.status, AnalysisStatus::Partial);
}

#[test]
fn a_routine_with_calls_of_its_own_that_jumps_on_ends_in_the_call_of_that_function() {
    // `mov x0, x19`; `bl 0x3000`; the pop; `b 0x4000`.
    let jump = b(ROUTINE + 16, 0x4000);
    let routine = [framed(&[MOV_X0_X19, bl(ROUTINE + 8, 0x3000)]), vec![jump]].concat();
    let graph = caller(
        &[PUSH_FRAME, bl(ENTRY + 4, ROUTINE), POP_FRAME, RET],
        &[warning(&[(ROUTINE, &routine)])],
    );
    let before = lift_function_for_schema(&graph, SCHEMA);
    let mut ir = before.clone();
    assert_eq!(inline(&graph, &mut ir), 1);
    assert_eq!(
        addresses(&ir),
        [
            ENTRY,
            ENTRY + 4,
            ROUTINE,
            ROUTINE + 4,
            ROUTINE + 8,
            ROUTINE + 12,
            ROUTINE + 16,
            ENTRY + 8,
            ENTRY + 12
        ]
    );
    let instructions = &ir.blocks[0].instructions;
    assert_eq!(instructions[1].status, LiftStatus::Exact);
    assert_eq!(instructions[4].effects, abi_call(0x3000, ROUTINE + 12));
    // The `b` stands at its own address, and enters its function with the
    // link the function's `bl` wrote.
    let last = &instructions[6];
    assert_eq!(last.status, LiftStatus::Partial);
    assert_eq!(last.size, 4);
    assert_eq!(&*last.bytes, &*record(ROUTINE + 16, jump).bytes);
    assert_eq!(last.effects, abi_call(0x4000, ENTRY + 8));
    assert_eq!(counts(&ir), (7, 2, 0));
    assert_eq!(ir.status, AnalysisStatus::Partial);
}

#[test]
fn the_calls_of_a_routine_read_in_place_are_read_in_turn() {
    // The routine calls one that compares, and reads the flags it left.
    let outer = framed(&[bl(ROUTINE + 4, ROUTINE + 0x100), CSET_W0_EQ]);
    let graph = caller(
        &[PUSH_FRAME, bl(ENTRY + 4, ROUTINE), POP_FRAME, RET],
        &[warning(&[
            (ROUTINE, &outer),
            (ROUTINE + 0x100, &[CMP_X0_X1]),
        ])],
    );
    let mut ir = lift_function_for_schema(&graph, SCHEMA);
    assert_eq!(inline(&graph, &mut ir), 2);
    assert_eq!(
        addresses(&ir),
        [
            ENTRY,
            ENTRY + 4,
            ROUTINE,
            ROUTINE + 4,
            ROUTINE + 0x100,
            ROUTINE + 8,
            ROUTINE + 12,
            ENTRY + 8,
            ENTRY + 12
        ]
    );
    assert!(
        ir.blocks[0]
            .instructions
            .iter()
            .all(|instruction| instruction.status == LiftStatus::Exact)
    );
    assert_eq!(counts(&ir), (9, 0, 0));
    assert_eq!(ir.status, AnalysisStatus::Complete);

    // Two routines that call each other: the second would read the first
    // in place again, and the call of the first stays.
    let first = framed(&[bl(ROUTINE + 4, ROUTINE + 0x100)]);
    let second = framed(&[bl(ROUTINE + 0x104, ROUTINE)]);
    stays(&caller(
        &[PUSH_FRAME, bl(ENTRY + 4, ROUTINE), POP_FRAME, RET],
        &[warning(&[(ROUTINE, &first), (ROUTINE + 0x100, &second)])],
    ));
}

/// `stp`; `bl ROUTINE`; `ldp`; `ret`.
fn once() -> [u32; 4] {
    [PUSH_FRAME, bl(ENTRY + 4, ROUTINE), POP_FRAME, RET]
}

/// `stp`; `bl ROUTINE`; `bl ROUTINE`; `ldp`; `ret`.
fn twice() -> [u32; 5] {
    [
        PUSH_FRAME,
        bl(ENTRY + 4, ROUTINE),
        bl(ENTRY + 8, ROUTINE),
        POP_FRAME,
        RET,
    ]
}

#[test]
fn a_routine_with_a_call_of_its_own_is_read_in_place_where_a_function_reaches_it_once() {
    let returns = framed(&[MOV_X0_X19, bl(ROUTINE + 8, 0x3000)]);
    let jumps = [&returns[..], &[b(ROUTINE + 16, 0x4000)][..]].concat();
    for routine in [&returns[..], &jumps[..]] {
        let record = [warning(&[(ROUTINE, routine)])];
        let mut ir = lift_function_for_schema(&caller(&once(), &record), SCHEMA);
        assert_eq!(
            inline(&caller(&once(), &record), &mut ir),
            1,
            "{routine:08x?}"
        );
        // Reached twice, its call would stand twice: both calls stay.
        stays(&caller(&twice(), &record));
    }
    // A routine without a call stands wherever it is called: one that
    // loads and compares, and one that stores.
    for routine in [
        &GUARD_COMPARE[..],
        &[STORE][..],
        &[STORE, b(ROUTINE + 4, 0x3000)][..],
    ] {
        let record = [warning(&[(ROUTINE, routine)])];
        let mut ir = lift_function_for_schema(&caller(&twice(), &record), SCHEMA);
        assert_eq!(
            inline(&caller(&twice(), &record), &mut ir),
            2,
            "{routine:08x?}"
        );
    }

    // One call of a routine that goes on in a routine with a call, and one
    // of that routine: it would be read in place twice, and its calls stay.
    // The routine before it is read in place all the same.
    let first = [CMP_X0_X1, b(ROUTINE + 4, ROUTINE + 0x100)];
    let second = framed(&[MOV_X0_X19, bl(ROUTINE + 0x108, 0x3000)]);
    let graph = caller(
        &[
            PUSH_FRAME,
            bl(ENTRY + 4, ROUTINE),
            bl(ENTRY + 8, ROUTINE + 0x100),
            POP_FRAME,
            RET,
        ],
        &[warning(&[(ROUTINE, &first), (ROUTINE + 0x100, &second)])],
    );
    let mut ir = lift_function_for_schema(&graph, SCHEMA);
    assert_eq!(inline(&graph, &mut ir), 1);
    assert_eq!(
        addresses(&ir),
        [ENTRY, ROUTINE, ENTRY + 4, ENTRY + 8, ENTRY + 12, ENTRY + 16]
    );
    let instructions = &ir.blocks[0].instructions;
    assert_eq!(
        instructions[2].effects,
        abi_call(ROUTINE + 0x100, ENTRY + 8)
    );
    assert_eq!(
        instructions[3].effects,
        abi_call(ROUTINE + 0x100, ENTRY + 12)
    );

    // A routine with a call that lies among the function's own instructions
    // would have that call stand a second time; one without a call may lie
    // there.
    let within = |routine: &[u32]| {
        let words = [
            &[PUSH_FRAME, bl(ENTRY + 4, ENTRY + 16), POP_FRAME, RET][..],
            routine,
            &[RET][..],
        ]
        .concat();
        caller(&words, &[warning(&[(ENTRY + 16, routine)])])
    };
    stays(&within(&framed(&[MOV_X0_X19, bl(ENTRY + 24, 0x3000)])));
    for routine in [&[CMP_X0_X1][..], &[STORE][..]] {
        let graph = within(routine);
        let mut ir = lift_function_for_schema(&graph, SCHEMA);
        assert_eq!(inline(&graph, &mut ir), 1, "{routine:08x?}");
    }
}

#[test]
fn a_routine_whose_call_hides_a_write_is_known_by_its_own_code() {
    let call = bl;
    let at = |index: u64| ROUTINE + 0x100 * index;
    let routines: Vec<(u64, Vec<u32>)> = vec![
        // 0: it compares.
        (at(0), vec![CMP_X0_X1]),
        // 1: it stores.
        (at(1), vec![STORE]),
        // 2 and 3: a register a function preserves.
        (at(2), vec![0xaa00_03f3]), // mov x19, x0
        (at(3), vec![0x1e60_4008]), // fmov d8, d0
        // 4: its push is its only store, and X0 its only register.
        (at(4), framed(&[MOV_X0_X19, call(at(4) + 8, 0x3000)])),
        // 5: X20 after its call.
        (at(5), framed(&[call(at(5) + 4, 0x3000), MOV_X20_X0])),
        // 6: it goes on in the routine that stores.
        (at(6), vec![CMP_X0_X1, b(at(6) + 4, at(1))]),
        // 7 and 8: it calls the routine that compares, and the one that
        // stores.
        (at(7), framed(&[call(at(7) + 4, at(0)), CSET_W0_EQ])),
        (at(8), framed(&[call(at(8) + 4, at(1)), CSET_W0_EQ])),
        // 9: it goes on in 8, which calls the one that stores.
        (at(9), vec![CMP_X0_X1, b(at(9) + 4, at(8))]),
        // 10: a record that does not run in place.
        (at(10), vec![0xaa1e_03e0]), // mov x0, x30
        // 11: it loads from the frame of its caller.
        (at(11), GUARD_COMPARE.to_vec()),
        // 12: it leaves the stack pointer lower, and writes nothing else.
        (at(12), vec![RESERVE]),
        // 13: it gives back what it takes.
        (at(13), vec![RESERVE, RELEASE]),
        // 14: it goes on in the one that leaves the stack pointer lower.
        (at(14), vec![CMP_X0_X1, b(at(14) + 4, at(12))]),
    ];
    let records: Vec<(u64, &[u32])> = routines
        .iter()
        .map(|(target, words)| (*target, &words[..]))
        .collect();
    let graph = caller(&[RET], &[warning(&records)]);
    assert_eq!(
        unseen_writers(&graph, SCHEMA),
        [1, 2, 3, 5, 6, 8, 9, 10, 12, 14].map(at)
    );
    let mut other = graph.clone();
    other.architecture = "x86_64".to_owned();
    assert!(unseen_writers(&other, SCHEMA).is_empty());
    assert!(unseen_writers(&caller(&[RET], &[]), SCHEMA).is_empty());
}

#[test]
fn a_call_left_to_a_routine_that_writes_is_an_issue_of_the_function() {
    let build = |ir: &FunctionIr| {
        crate::decompile::ssa_build::build(ir, &Default::default())
            .unwrap()
            .function
    };
    let kept = |function: &Function| -> Vec<Option<u64>> {
        function
            .issues
            .iter()
            .filter(|issue| issue.kind == IssueKind::OutlinedCallKept)
            .map(|issue| issue.address)
            .collect()
    };
    // A routine with a call of its own that writes X20, reached twice: both
    // calls stay, and each is an issue.
    let routine = framed(&[bl(ROUTINE + 4, 0x3000), MOV_X20_X0]);
    let graph = caller(&twice(), &[warning(&[(ROUTINE, &routine)])]);
    let writers = unseen_writers(&graph, SCHEMA);
    assert_eq!(writers, [ROUTINE]);
    let mut ir = lift_function_for_schema(&graph, SCHEMA);
    assert_eq!(inline(&graph, &mut ir), 0);
    let mut function = build(&ir);
    assert!(kept(&function).is_empty());
    report_kept(&ir, &writers, &mut function);
    assert_eq!(kept(&function), [Some(ENTRY + 4), Some(ENTRY + 8)]);
    // Reported again, each stands once.
    report_kept(&ir, &writers, &mut function);
    assert_eq!(kept(&function), [Some(ENTRY + 4), Some(ENTRY + 8)]);

    // Reached once it is read in place, and no call of it is left.
    let graph = caller(&once(), &[warning(&[(ROUTINE, &routine)])]);
    let mut ir = lift_function_for_schema(&graph, SCHEMA);
    assert_eq!(inline(&graph, &mut ir), 1);
    let mut function = build(&ir);
    report_kept(&ir, &writers, &mut function);
    assert!(kept(&function).is_empty());

    // A call the function does not go on after hides nothing from it, and
    // a call of another function is none of a routine.
    let graph = caller(
        &[PUSH_FRAME, bl(ENTRY + 4, 0x3000), bl(ENTRY + 8, ROUTINE)],
        &[warning(&[(ROUTINE, &routine)])],
    );
    let ir = lift_function_for_schema(&graph, SCHEMA);
    let mut function = build(&ir);
    report_kept(&ir, &writers, &mut function);
    assert!(kept(&function).is_empty());
}

#[test]
fn the_general_registers_an_instruction_writes_are_those_of_its_exact_lifting() {
    let writes = |word: u32| {
        written(word, 0x1000).map(|written| (written.general, written.upper_clear, written.flags))
    };
    // `fadd s0, s8, s10` writes a vector register only.
    assert_eq!(writes(0x1e2a_2900), Some((0, 0, false)));
    // `mul x0, x1, x2` and `mul x23, x1, x2` write all 64 bits; `lsl w10,
    // w24, w8` writes W10, which clears the upper half of X10.
    assert_eq!(writes(0x9b02_7c20), Some((1, 0, false)));
    assert_eq!(writes(0x9b02_7c37), Some((1 << 23, 0, false)));
    assert_eq!(writes(0x1ac8_230a), Some((1 << 10, 1 << 10, false)));
    // `ldp x0, x1, [sp], #0x10` writes both, and the stack pointer, which
    // is no general register.
    assert_eq!(writes(0xa8c1_07e0), Some((0b11, 0, false)));
    // `and x9, x8, #0x7` and `mov x8, #0x5` leave the upper half clear,
    // `movk x8, #0x5, lsl #16` keeps what it held.
    assert_eq!(writes(0x9240_0909), Some((1 << 9, 1 << 9, false)));
    assert_eq!(writes(0xd280_00a8), Some((1 << 8, 1 << 8, false)));
    assert_eq!(writes(0xf2a0_00a8), Some((1 << 8, 0, false)));
    // `adds w0, w0, #1` and `fcmp s0, s1` write the flags.
    assert_eq!(writes(0x3100_0400), Some((1, 1, true)));
    assert_eq!(writes(0x1e21_2000), Some((0, 0, true)));
    // `bl`, `b`, `ret` and `brk #1` do not continue at the next instruction.
    for word in [0x9400_0010, 0x1400_0010, 0xd65f_03c0, 0xd420_0020] {
        assert_eq!(writes(word), None, "{word:#x}");
    }
}

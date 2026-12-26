//! Android's stack canary under the use-types layer (`condense_canary`,
//! `run_tls`): ELF A64 functions given by their words, printed under the
//! dispatcher before the layer and under `current()`. The expected text is
//! worked out from the listing beside each case.

use super::calls::CalleeSource;
use super::pipeline::{GraphSideInfo, Output, native};
use super::profile::{self, SemanticProfile};
use super::ssa_build::BuildOptions;
use crate::analysis::{AnalysisStatus, Block, FunctionGraph, InstructionRecord};
use crate::ir::lift_function_for_schema;

const ENTRY: u64 = 0x1000;
/// The function the failing arm calls.
const CALLEE: u64 = 0x9000;

/// `sub sp, sp, #0x10`
const SUB_SP: u32 = 0xd100_43ff;
/// `add sp, sp, #0x10`
const ADD_SP: u32 = 0x9100_43ff;
/// `mrs x8, tpidr_el0`
const MRS_X8_TPIDR: u32 = 0xd53b_d048;
/// `mrs x19, tpidr_el0`
const MRS_X19_TPIDR: u32 = 0xd53b_d053;
/// `ldr x8, [x8, #0x28]`
const LDR_X8_GUARD: u32 = 0xf940_1508;
/// `ldr x8, [x19, #0x28]`
const LDR_X8_GUARD_X19: u32 = 0xf940_1668;
/// `ldr x8, [x8, #0x30]`
const LDR_X8_NEXT_WORD: u32 = 0xf940_1908;
/// `str x8, [sp, #8]`
const STR_X8_SLOT: u32 = 0xf900_07e8;
/// `ldr x9, [sp, #8]`
const LDR_X9_SLOT: u32 = 0xf940_07e9;
/// `str x1, [x0]`
const STR_X1_X0: u32 = 0xf900_0001;
/// `cmp x8, x9`
const CMP_X8_X9: u32 = 0xeb09_011f;
/// `b.ne` 0x10 bytes on
const BNE_16: u32 = 0x5400_0081;
/// `b.ne` 0xc bytes on
const BNE_12: u32 = 0x5400_0061;
/// `sub sp, sp, #0x20`
const SUB_SP_0X20: u32 = 0xd100_83ff;
/// `add sp, sp, #0x20`
const ADD_SP_0X20: u32 = 0x9100_83ff;
/// `str q0, [sp, #0x10]`
const STR_Q0_SAVE: u32 = 0x3d80_07e0;
/// `ldr q0, [sp, #0x10]`
const LDR_Q0_SAVE: u32 = 0x3dc0_07e0;
/// A function no table names, whose result may be in q0.
const FLOAT_CALLEE: u64 = 0x8000;
/// A function no table names, which a loop calls.
const WORK: u64 = 0x8100;
/// `cbnz w0` 4 bytes back
const CBNZ_W0_BACK_4: u32 = 0x35ff_ffe0;
/// `mov w0, #5`
const MOV_W0_5: u32 = 0x5280_00a0;
/// `ret`
const RET: u32 = 0xd65f_03c0;

/// The function at `CALLEE`, by name.
struct Named(&'static str);

impl CalleeSource for Named {
    fn name(&self, address: u64) -> Option<String> {
        (address == CALLEE).then(|| self.0.to_owned())
    }
}

/// `bl` at `from` to `to`.
fn bl(from: u64, to: u64) -> u32 {
    0x9400_0000 | (((to as i64 - from as i64) >> 2) as u32 & 0x03ff_ffff)
}

fn record(address: u64, word: u32, flow: &str, successors: Vec<u64>) -> InstructionRecord {
    InstructionRecord {
        address,
        size: 4,
        bytes: word
            .to_le_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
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

/// How a block ends.
enum End {
    /// A conditional branch to this address, or on to the next block.
    Branch(u64),
    Return,
    /// A call that does not return.
    Call,
    /// A call of this address that returns to the next block.
    CallOn(u64),
    /// On to the next block, which another block also enters.
    Fall,
}

/// Blocks of A64 words laid out from `ENTRY` in order.
fn graph(blocks: &[(&[u32], End)]) -> FunctionGraph {
    let mut graph = super::macho_cleanup::tests::fixture();
    graph.architecture = "aarch64".to_owned();
    graph.format = "elf".to_owned();
    graph.schema_version = crate::analysis::AARCH64_REGISTER_OFFSET_SCHEMA;
    graph.exception_cleanup = None;
    graph.status = AnalysisStatus::Complete;
    graph.entry = ENTRY;
    graph.warnings.clear();
    graph.call_targets.clear();
    let mut starts = Vec::new();
    let mut address = ENTRY;
    for (words, _) in blocks {
        starts.push(address);
        address += 4 * words.len() as u64;
    }
    let mut out = Vec::new();
    let mut count = 0;
    for (index, (words, end)) in blocks.iter().enumerate() {
        let mut records = Vec::new();
        let mut successors = Vec::new();
        for (at, &word) in words.iter().enumerate() {
            let address = starts[index] + 4 * at as u64;
            let fall = address + 4;
            let (flow, next) = if at + 1 < words.len() {
                ("next", vec![fall])
            } else {
                match end {
                    End::Branch(target) => ("conditional_branch", vec![fall, *target]),
                    End::Return => ("return", Vec::new()),
                    End::Call => {
                        graph.call_targets.push(CALLEE);
                        ("call", Vec::new())
                    }
                    End::CallOn(target) => {
                        graph.call_targets.push(*target);
                        ("call", vec![fall])
                    }
                    End::Fall => ("next", vec![fall]),
                }
            };
            if at + 1 == words.len() {
                successors = next.clone();
            }
            records.push(record(address, word, flow, next));
            count += 1;
        }
        out.push(Block {
            start: starts[index],
            instructions: records,
            successors,
        });
    }
    graph.instruction_count = count;
    graph.blocks = out;
    graph.limits.max_instructions = 4096;
    graph.limits.max_blocks = 256;
    graph
}

fn run_with(graph: &FunctionGraph, dispatcher: &'static SemanticProfile, callee: &Named) -> Output {
    let selected = profile::for_graph(dispatcher, graph);
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let ir = lift_function_for_schema(graph, selected.ir_schema);
    let side = GraphSideInfo::for_semantics(graph, selected, callee);
    native(ir, side, selected, &options, callee)
}

/// The text before the layer and with it.
fn texts(graph: &FunctionGraph, callee: &Named) -> (String, String) {
    let before = run_with(graph, profile::before_use_types(), callee);
    let after = run_with(graph, profile::current(), callee);
    assert!(after.profile.has_use_types());
    assert!(!before.profile.has_use_types());
    assert_eq!(after.decompilation.status, before.decompilation.status);
    let (before, after) = (before.decompilation.text(), after.decompilation.text());
    println!("{before}\n----\n{after}");
    (before, after)
}

/// `sub sp, sp, #0x10; mrs x8, tpidr_el0; ldr x8, [x8, #0x28];
/// str x8, [sp, #8]; str x1, [x0]; mrs x8, tpidr_el0; ldr x8, [x8, #check];
/// ldr x9, [sp, #8]; cmp x8, x9; b.ne 0x1034; mov w0, #5;
/// add sp, sp, #0x10; ret; 0x1034: bl CALLEE`: the prologue copies the
/// word at 0x28 past the thread pointer to the frame, and the epilogue
/// compares the copy with the word at `check` and calls `CALLEE` when they
/// differ.
fn protected(check: u32) -> FunctionGraph {
    graph(&[
        (
            &[
                SUB_SP,
                MRS_X8_TPIDR,
                LDR_X8_GUARD,
                STR_X8_SLOT,
                STR_X1_X0,
                MRS_X8_TPIDR,
                check,
                LDR_X9_SLOT,
                CMP_X8_X9,
                BNE_16,
            ],
            End::Branch(0x1034),
        ),
        (&[MOV_W0_5, ADD_SP, RET], End::Return),
        (&[bl(0x1034, CALLEE)], End::Call),
    ])
}

#[test]
fn a_check_that_fails_into_stack_chk_fail_is_folded() {
    // Under the stated assumption the copy equals the word again: the
    // branch to `__stack_chk_fail` goes, and the copy is not shown.
    let (before, after) = texts(&protected(LDR_X8_GUARD), &Named("__stack_chk_fail"));
    assert!(before.contains("__stack_chk_fail("), "{before}");
    assert!(!before.contains("stack canary"), "{before}");
    assert!(
        after.contains("the stack canary at tpidr_el0+0x28 is intact"),
        "{after}"
    );
    assert!(!after.contains("__stack_chk_fail"), "{after}");
    assert!(after.contains("return 5;"), "{after}");
    assert!(after.contains("= x1;"), "{after}");
    // The reads of the thread pointer served the copy and the check alone.
    assert!(before.contains("__mrs_tpidr_el0()"), "{before}");
    assert!(!after.contains("__mrs_tpidr_el0"), "{after}");
}

#[test]
fn a_check_that_fails_into_another_call_is_kept() {
    // The same words calling a function of another name: the word may be
    // a thread-local variable the function compares, and nothing folds.
    let (_, after) = texts(&protected(LDR_X8_GUARD), &Named("abort"));
    assert!(!after.contains("stack canary"), "{after}");
    assert!(after.contains("abort("), "{after}");
}

#[test]
fn a_value_in_v0_at_the_folded_failure_call_is_no_argument() {
    // `sub sp, sp, #0x20; mrs x19, tpidr_el0; ldr x8, [x19, #0x28];
    // str x8, [sp, #8]; bl 0x8000; str q0, [sp, #0x10];
    // ldr q0, [sp, #0x10]; ldr x8, [x19, #0x28]; ldr x9, [sp, #8];
    // cmp x8, x9; b.ne 0x1034; add sp, sp, #0x20; ret; 0x1034: bl CALLEE`:
    // the thread pointer is read once into a register the call keeps, the
    // function reloads q0 before the check, and q0 holds that value when
    // the failing arm calls `__stack_chk_fail`, which may take it. Under
    // the stated assumption that call is never made, so the value is no
    // floating-point argument the text leaves out.
    let graph = graph(&[
        (
            &[
                SUB_SP_0X20,
                MRS_X19_TPIDR,
                LDR_X8_GUARD_X19,
                STR_X8_SLOT,
                bl(0x1010, FLOAT_CALLEE),
            ],
            End::CallOn(FLOAT_CALLEE),
        ),
        (
            &[
                STR_Q0_SAVE,
                LDR_Q0_SAVE,
                LDR_X8_GUARD_X19,
                LDR_X9_SLOT,
                CMP_X8_X9,
                BNE_12,
            ],
            End::Branch(0x1034),
        ),
        (&[ADD_SP_0X20, RET], End::Return),
        (&[bl(0x1034, CALLEE)], End::Call),
    ]);
    let after = run_with(&graph, profile::current(), &Named("__stack_chk_fail"));
    let text = after.decompilation.text();
    let unknowns = &after.decompilation.unknowns;
    println!("{text}\n{unknowns:?}");
    assert!(
        text.contains("the stack canary at tpidr_el0+0x28 is intact"),
        "{text}"
    );
    assert!(
        unknowns
            .iter()
            .all(|unknown| !unknown.reason.contains("floating-point call argument")),
        "{unknowns:?}\n{text}"
    );
    assert_eq!(
        after.decompilation.status,
        crate::decompile::DecompilationStatus::Complete,
        "{unknowns:?}\n{text}"
    );
    // x19 keeps the thread pointer across the call and up to the return,
    // where it is state a caller relies on, not a value the text prints:
    // the read served the left-out copy alone.
    assert!(!text.contains("__mrs_tpidr_el0"), "{text}");
}

#[test]
fn a_thread_pointer_a_loop_carries_is_read_for_the_copy_alone() {
    // `sub sp, sp, #0x20; mrs x19, tpidr_el0; ldr x8, [x19, #0x28];
    // str x8, [sp, #8]; 0x1010: bl 0x8100; cbnz w0, 0x1010;
    // ldr x8, [x19, #0x28]; ldr x9, [sp, #8]; cmp x8, x9; b.ne 0x1030;
    // add sp, sp, #0x20; ret; 0x1030: bl CALLEE`: x19 holds the thread
    // pointer around the loop, up to the check after it, and x8 holds the
    // guard into the loop, where the call may take it as an argument the
    // text does not show.
    let graph = graph(&[
        (
            &[SUB_SP_0X20, MRS_X19_TPIDR, LDR_X8_GUARD_X19, STR_X8_SLOT],
            End::Fall,
        ),
        (&[bl(0x1010, WORK)], End::CallOn(WORK)),
        (&[CBNZ_W0_BACK_4], End::Branch(0x1010)),
        (
            &[LDR_X8_GUARD_X19, LDR_X9_SLOT, CMP_X8_X9, BNE_12],
            End::Branch(0x1030),
        ),
        (&[ADD_SP_0X20, RET], End::Return),
        (&[bl(0x1030, CALLEE)], End::Call),
    ]);
    let after = run_with(&graph, profile::current(), &Named("__stack_chk_fail"));
    let text = after.decompilation.text();
    println!("{text}");
    assert!(
        text.contains("the stack canary at tpidr_el0+0x28 is intact"),
        "{text}"
    );
    assert!(text.contains("sub_8100("), "{text}");
    assert!(!text.contains("__stack_chk_fail"), "{text}");
    assert!(!text.contains("__mrs_tpidr_el0"), "{text}");
}

#[test]
fn a_comparison_with_another_word_of_the_block_is_no_check() {
    // The epilogue loads the word at 0x30: the copy is compared with
    // another word, and nothing folds.
    let (_, after) = texts(&protected(LDR_X8_NEXT_WORD), &Named("__stack_chk_fail"));
    assert!(!after.contains("stack canary"), "{after}");
    assert!(after.contains("__stack_chk_fail("), "{after}");
}

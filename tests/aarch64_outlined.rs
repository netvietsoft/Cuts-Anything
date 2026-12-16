//! AArch64 calls to code the compiler moved out of its functions (LLVM's
//! machine outliner): the analysis records a routine whose own code shows
//! that it is no function of the calling convention, and the decompiler
//! reads the routine's instructions in place of the call.
//!
//! The fixtures are hand-assembled A64 in an ELF image. Every expected
//! address is derived from the encodings written here.

mod common;

use anyhow::Result;
use common::{Scratch, corpus};
use cuts::{
    analysis::{self, AnalysisStatus, FunctionGraph, Limits},
    decompile::{
        DecompilationStatus,
        callees::CalleeNames,
        calls::{CalleeSource, Start},
        pipeline::{self, Context},
    },
    image::Image,
};

const TEXT: u64 = corpus::ELF_BASE + corpus::ELF_TEXT_OFFSET as u64;
const LIMITS: Limits = Limits {
    max_instructions: 1024,
    max_blocks: 256,
};
/// Prefix of the graph warning that records outlined callees.
const RECORD: &str = "outlined callee: ";
const RET: u32 = 0xd65f_03c0;
/// `stp x29, x30, [sp, #-0x10]!`
const PUSH_FRAME: u32 = 0xa9bf_7bfd;
/// `ldp x29, x30, [sp], #0x10`
const POP_FRAME: u32 = 0xa8c1_7bfd;

const COMPARES: u64 = 0x00;
const BRANCHES: u64 = 0x20;
const READS: u64 = 0x40;
const KEEPS: u64 = 0x50;
/// `cmp x0, x1`: it leaves the flags to its caller.
const COMPARISON: u64 = 0x80;
/// `ldr x0, [x0, #8]`: a function of the convention.
const FIELD: u64 = 0x90;
/// `mov x19, #5`: it writes a register a function preserves.
const SETS_X19: u64 = 0xa0;

const FORWARDS: u64 = 0xc0;
const DISPATCHES: u64 = 0xe0;
const CARRIES: u64 = 0x100;
/// `str x0, [x19, #8]`, then `b` to [`FIELD`]: it reads its caller's X19.
const STORES_AND_GOES: u64 = 0x120;
/// `ldr x9, [x8]`; `mov x0, x8`: it leaves X9 to its caller.
const LOADS: u64 = 0x130;
/// `mov x9, x0`: it leaves X9 to its caller.
const SETS_X9: u64 = 0x140;
/// `add x0, x0, x9`: it reads its caller's X9.
const ADDS_X9: u64 = 0x150;

const COUNTS: u64 = 0x160;
const TWICE: u64 = 0x180;
const EITHER: u64 = 0x1a0;
/// `cnt v0.8b, v0.8b`; `uaddlv h0, v0.8b`; `fmov w8, s0`; `cmp x8, #1`: it
/// leaves the flags to its caller.
const ONE_BIT: u64 = 0x1d0;
/// `add x9, x9, x9`: it reads and writes its caller's X9.
const DOUBLES_X9: u64 = 0x1f0;

/// `str x30, [sp, #-0x10]!`: the first instruction of a routine with calls
/// of its own.
const PUSH_LINK: u32 = 0xf81f_0ffe;
/// `ldr x30, [sp], #0x10`: the last before its `ret` or `b`.
const POP_LINK: u32 = 0xf841_07fe;

const WRAPS: u64 = 0x200;
const WRAPS_TWICE: u64 = 0x220;
const WRAPS_AND_GOES: u64 = 0x250;
/// The push; `mov x0, x19`; `bl field`; `mov x20, x0`; the pop: it reads
/// its caller's X19 and writes its caller's X20.
const CALLS_FIELD: u64 = 0x270;
/// The push; `mov x0, x19`; `bl field`; the pop; `b field`: it reads its
/// caller's X19.
const CALLS_AND_GOES: u64 = 0x290;
const WRAPS_DIES: u64 = 0x2b0;
/// The push; `mov x0, x19`; `bl` to [`DIES`]; the pop.
const CALLS_DIES: u64 = 0x2d0;
/// `brk #1`: a call of it does not return.
const DIES: u64 = 0x2f0;

const SPILLS: u64 = 0x300;
/// The push; `ldr x0, [sp, #0x28]`; `bl field`; `mov x8, x0`; the pop: it
/// loads from its caller's frame, sixteen bytes further up than the caller
/// stored, and leaves X8 to its caller.
const LOADS_SLOT: u64 = 0x320;

/// `BL` from `from` to `to`.
fn bl(from: u64, to: u64) -> u32 {
    0x9400_0000 | (((to as i64 - from as i64) >> 2) as u32 & 0x03ff_ffff)
}

/// `B` from `from` to `to`.
fn b(from: u64, to: u64) -> u32 {
    0x1400_0000 | (((to as i64 - from as i64) >> 2) as u32 & 0x03ff_ffff)
}

fn image(scratch: &Scratch) -> Result<Image> {
    let words = [
        // compares(a, b): a == b.
        (COMPARES, PUSH_FRAME),
        (COMPARES + 0x04, bl(COMPARES + 0x04, COMPARISON)),
        (COMPARES + 0x08, 0x1a9f_17e0), // cset w0, eq
        (COMPARES + 0x0c, POP_FRAME),
        (COMPARES + 0x10, RET),
        // branches(a, b): 1 when a == b, 2 otherwise.
        (BRANCHES, PUSH_FRAME),
        (BRANCHES + 0x04, bl(BRANCHES + 0x04, COMPARISON)),
        (BRANCHES + 0x08, 0x5400_0061), // b.ne BRANCHES + 0x14
        (BRANCHES + 0x0c, 0x5280_0020), // mov w0, #1
        (BRANCHES + 0x10, 0x1400_0002), // b BRANCHES + 0x18
        (BRANCHES + 0x14, 0x5280_0040), // mov w0, #2
        (BRANCHES + 0x18, POP_FRAME),
        (BRANCHES + 0x1c, RET),
        // reads(p): field(p).
        (READS, PUSH_FRAME),
        (READS + 0x04, bl(READS + 0x04, FIELD)),
        (READS + 0x08, POP_FRAME),
        (READS + 0x0c, RET),
        // keeps(a): it keeps `a` in X19 across a `bl`, and returns X19.
        (KEEPS, 0xa9be_7bfd),        // stp x29, x30, [sp, #-0x20]!
        (KEEPS + 0x04, 0xf900_0bf3), // str x19, [sp, #0x10]
        (KEEPS + 0x08, 0xaa00_03f3), // mov x19, x0
        (KEEPS + 0x0c, bl(KEEPS + 0x0c, SETS_X19)),
        (KEEPS + 0x10, 0xaa13_03e0), // mov x0, x19
        (KEEPS + 0x14, 0xf940_0bf3), // ldr x19, [sp, #0x10]
        (KEEPS + 0x18, 0xa8c2_7bfd), // ldp x29, x30, [sp], #0x20
        (KEEPS + 0x1c, RET),
        (COMPARISON, 0xeb01_001f), // cmp x0, x1
        (COMPARISON + 4, RET),
        (FIELD, 0xf940_0400), // ldr x0, [x0, #8]
        (FIELD + 4, RET),
        (SETS_X19, 0xd280_00b3), // mov x19, #5
        (SETS_X19 + 4, RET),
        // forwards(a, p): p[1] = a, then field(a).
        (FORWARDS, 0xa9be_7bfd),        // stp x29, x30, [sp, #-0x20]!
        (FORWARDS + 0x04, 0xf900_0bf3), // str x19, [sp, #0x10]
        (FORWARDS + 0x08, 0xaa01_03f3), // mov x19, x1
        (FORWARDS + 0x0c, bl(FORWARDS + 0x0c, STORES_AND_GOES)),
        (FORWARDS + 0x10, 0xf940_0bf3), // ldr x19, [sp, #0x10]
        (FORWARDS + 0x14, 0xa8c2_7bfd), // ldp x29, x30, [sp], #0x20
        (FORWARDS + 0x18, RET),
        // dispatches(o): a virtual tail call of o[0x1e] when there is one,
        // field(o) otherwise. The link register is kept in X1 over the
        // routine's `bl` (the outliner's register save).
        (DISPATCHES, 0xf940_7808),        // ldr x8, [x0, #0xf0]
        (DISPATCHES + 0x04, 0xb400_00c8), // cbz x8, DISPATCHES + 0x1c
        (DISPATCHES + 0x08, 0xaa1e_03e1), // mov x1, x30
        (DISPATCHES + 0x0c, bl(DISPATCHES + 0x0c, LOADS)),
        (DISPATCHES + 0x10, 0xaa01_03fe), // mov x30, x1
        (DISPATCHES + 0x14, 0xf941_5121), // ldr x1, [x9, #0x2a0]
        (DISPATCHES + 0x18, 0xd61f_0020), // br x1
        (DISPATCHES + 0x1c, b(DISPATCHES + 0x1c, FIELD)),
        // carries(a): a + field(a), with `a` in X9 over the call of
        // `field`. Only the routines name X9.
        (CARRIES, PUSH_FRAME),
        (CARRIES + 0x04, bl(CARRIES + 0x04, SETS_X9)),
        (CARRIES + 0x08, bl(CARRIES + 0x08, FIELD)),
        (CARRIES + 0x0c, bl(CARRIES + 0x0c, ADDS_X9)),
        (CARRIES + 0x10, POP_FRAME),
        (CARRIES + 0x14, RET),
        (STORES_AND_GOES, 0xf900_0660), // str x0, [x19, #8]
        (STORES_AND_GOES + 4, b(STORES_AND_GOES + 4, FIELD)),
        (LOADS, 0xf940_0109),     // ldr x9, [x8]
        (LOADS + 4, 0xaa08_03e0), // mov x0, x8
        (LOADS + 8, RET),
        (SETS_X9, 0xaa00_03e9), // mov x9, x0
        (SETS_X9 + 4, RET),
        (ADDS_X9, 0x8b09_0000), // add x0, x0, x9
        (ADDS_X9 + 4, RET),
        // counts(a): whether one bit of `a` is set.
        (COUNTS, PUSH_FRAME),
        (COUNTS + 0x04, 0x9e67_0000), // fmov d0, x0
        (COUNTS + 0x08, bl(COUNTS + 0x08, ONE_BIT)),
        (COUNTS + 0x0c, 0x1a9f_17e0), // cset w0, eq
        (COUNTS + 0x10, POP_FRAME),
        (COUNTS + 0x14, RET),
        // twice(): 1 doubled two times, in X9.
        (TWICE, PUSH_FRAME),
        (TWICE + 0x04, 0xd280_0029), // mov x9, #1
        (TWICE + 0x08, bl(TWICE + 0x08, DOUBLES_X9)),
        (TWICE + 0x0c, bl(TWICE + 0x0c, DOUBLES_X9)),
        (TWICE + 0x10, 0xaa09_03e0), // mov x0, x9
        (TWICE + 0x14, POP_FRAME),
        (TWICE + 0x18, RET),
        // either(a): 5 doubled when `a` is zero, 3 doubled otherwise.
        (EITHER, PUSH_FRAME),
        (EITHER + 0x04, 0xb400_0080), // cbz x0, EITHER + 0x14
        (EITHER + 0x08, 0xd280_0069), // mov x9, #3
        (EITHER + 0x0c, bl(EITHER + 0x0c, DOUBLES_X9)),
        (EITHER + 0x10, 0x1400_0003), // b EITHER + 0x1c
        (EITHER + 0x14, 0xd280_00a9), // mov x9, #5
        (EITHER + 0x18, bl(EITHER + 0x18, DOUBLES_X9)),
        (EITHER + 0x1c, 0xaa09_03e0), // mov x0, x9
        (EITHER + 0x20, POP_FRAME),
        (EITHER + 0x24, RET),
        (ONE_BIT, 0x0e20_5800),        // cnt v0.8b, v0.8b
        (ONE_BIT + 0x04, 0x2e30_3800), // uaddlv h0, v0.8b
        (ONE_BIT + 0x08, 0x1e26_0008), // fmov w8, s0
        (ONE_BIT + 0x0c, 0xf100_051f), // cmp x8, #1
        (ONE_BIT + 0x10, RET),
        (DOUBLES_X9, 0x8b09_0129), // add x9, x9, x9
        (DOUBLES_X9 + 4, RET),
        // wraps(p): field(p), by way of X19 and X20 and a routine that
        // makes the call.
        (WRAPS, 0xa9be_7bfd),        // stp x29, x30, [sp, #-0x20]!
        (WRAPS + 0x04, 0xa901_53f3), // stp x19, x20, [sp, #0x10]
        (WRAPS + 0x08, 0xaa00_03f3), // mov x19, x0
        (WRAPS + 0x0c, bl(WRAPS + 0x0c, CALLS_FIELD)),
        (WRAPS + 0x10, 0xaa14_03e0), // mov x0, x20
        (WRAPS + 0x14, 0xa941_53f3), // ldp x19, x20, [sp, #0x10]
        (WRAPS + 0x18, 0xa8c2_7bfd), // ldp x29, x30, [sp], #0x20
        (WRAPS + 0x1c, RET),
        // wraps_twice(p): field(field(p)), by the same routine twice.
        (WRAPS_TWICE, 0xa9be_7bfd),        // stp x29, x30, [sp, #-0x20]!
        (WRAPS_TWICE + 0x04, 0xa901_53f3), // stp x19, x20, [sp, #0x10]
        (WRAPS_TWICE + 0x08, 0xaa00_03f3), // mov x19, x0
        (WRAPS_TWICE + 0x0c, bl(WRAPS_TWICE + 0x0c, CALLS_FIELD)),
        (WRAPS_TWICE + 0x10, 0xaa14_03f3), // mov x19, x20
        (WRAPS_TWICE + 0x14, bl(WRAPS_TWICE + 0x14, CALLS_FIELD)),
        (WRAPS_TWICE + 0x18, 0xaa14_03e0), // mov x0, x20
        (WRAPS_TWICE + 0x1c, 0xa941_53f3), // ldp x19, x20, [sp, #0x10]
        (WRAPS_TWICE + 0x20, 0xa8c2_7bfd), // ldp x29, x30, [sp], #0x20
        (WRAPS_TWICE + 0x24, RET),
        // wraps_and_goes(p): field(field(p)), the second call by the `b`
        // the routine ends in.
        (WRAPS_AND_GOES, 0xa9be_7bfd), // stp x29, x30, [sp, #-0x20]!
        (WRAPS_AND_GOES + 0x04, 0xf900_0bf3), // str x19, [sp, #0x10]
        (WRAPS_AND_GOES + 0x08, 0xaa00_03f3), // mov x19, x0
        (
            WRAPS_AND_GOES + 0x0c,
            bl(WRAPS_AND_GOES + 0x0c, CALLS_AND_GOES),
        ),
        (WRAPS_AND_GOES + 0x10, 0xf940_0bf3), // ldr x19, [sp, #0x10]
        (WRAPS_AND_GOES + 0x14, 0xa8c2_7bfd), // ldp x29, x30, [sp], #0x20
        (WRAPS_AND_GOES + 0x18, RET),
        (CALLS_FIELD, PUSH_LINK),
        (CALLS_FIELD + 0x04, 0xaa13_03e0), // mov x0, x19
        (CALLS_FIELD + 0x08, bl(CALLS_FIELD + 0x08, FIELD)),
        (CALLS_FIELD + 0x0c, 0xaa00_03f4), // mov x20, x0
        (CALLS_FIELD + 0x10, POP_LINK),
        (CALLS_FIELD + 0x14, RET),
        (CALLS_AND_GOES, PUSH_LINK),
        (CALLS_AND_GOES + 0x04, 0xaa13_03e0), // mov x0, x19
        (CALLS_AND_GOES + 0x08, bl(CALLS_AND_GOES + 0x08, FIELD)),
        (CALLS_AND_GOES + 0x0c, POP_LINK),
        (CALLS_AND_GOES + 0x10, b(CALLS_AND_GOES + 0x10, FIELD)),
        // wraps_dies(p): the routine it calls makes a call that does not
        // return.
        (WRAPS_DIES, 0xa9be_7bfd),        // stp x29, x30, [sp, #-0x20]!
        (WRAPS_DIES + 0x04, 0xf900_0bf3), // str x19, [sp, #0x10]
        (WRAPS_DIES + 0x08, 0xaa00_03f3), // mov x19, x0
        (WRAPS_DIES + 0x0c, bl(WRAPS_DIES + 0x0c, CALLS_DIES)),
        (WRAPS_DIES + 0x10, 0xf940_0bf3), // ldr x19, [sp, #0x10]
        (WRAPS_DIES + 0x14, 0xa8c2_7bfd), // ldp x29, x30, [sp], #0x20
        (WRAPS_DIES + 0x18, RET),
        (CALLS_DIES, PUSH_LINK),
        (CALLS_DIES + 0x04, 0xaa13_03e0), // mov x0, x19
        (CALLS_DIES + 0x08, bl(CALLS_DIES + 0x08, DIES)),
        (CALLS_DIES + 0x0c, POP_LINK),
        (CALLS_DIES + 0x10, RET),
        (DIES, 0xd420_0020), // brk #1
        // spills(p): field(p), with `p` kept in a slot of the frame over
        // the routine's push.
        (SPILLS, 0xa9be_7bfd),        // stp x29, x30, [sp, #-0x20]!
        (SPILLS + 0x04, 0xf900_0fe0), // str x0, [sp, #0x18]
        (SPILLS + 0x08, bl(SPILLS + 0x08, LOADS_SLOT)),
        (SPILLS + 0x0c, 0xaa08_03e0), // mov x0, x8
        (SPILLS + 0x10, 0xa8c2_7bfd), // ldp x29, x30, [sp], #0x20
        (SPILLS + 0x14, RET),
        (LOADS_SLOT, PUSH_LINK),
        (LOADS_SLOT + 0x04, 0xf940_17e0), // ldr x0, [sp, #0x28]
        (LOADS_SLOT + 0x08, bl(LOADS_SLOT + 0x08, FIELD)),
        (LOADS_SLOT + 0x0c, 0xaa00_03e8), // mov x8, x0
        (LOADS_SLOT + 0x10, POP_LINK),
        (LOADS_SLOT + 0x14, RET),
    ];
    let mut code = vec![0_u8; 0x400];
    for (offset, word) in words {
        code[offset as usize..offset as usize + 4].copy_from_slice(&word.to_le_bytes());
    }
    // The routines have no symbols, as in a stripped library.
    let symbols: Vec<_> = [
        ("compares", COMPARES, 0x14),
        ("branches", BRANCHES, 0x20),
        ("reads", READS, 0x10),
        ("keeps", KEEPS, 0x20),
        ("field", FIELD, 8),
        ("forwards", FORWARDS, 0x1c),
        ("dispatches", DISPATCHES, 0x20),
        ("carries", CARRIES, 0x18),
        ("counts", COUNTS, 0x18),
        ("twice", TWICE, 0x1c),
        ("either", EITHER, 0x28),
        ("wraps", WRAPS, 0x20),
        ("wraps_twice", WRAPS_TWICE, 0x28),
        ("wraps_and_goes", WRAPS_AND_GOES, 0x1c),
        ("wraps_dies", WRAPS_DIES, 0x1c),
        ("spills", SPILLS, 0x18),
    ]
    .iter()
    .map(|&(name, offset, size)| (name.to_owned(), offset, size))
    .collect();
    let layout = corpus::elf64(183, &code, &symbols, Vec::new(), false);
    Image::open(&scratch.file("fixture.elf", &layout.bytes))
}

fn records(graph: &FunctionGraph) -> Vec<&str> {
    graph
        .warnings
        .iter()
        .filter_map(|warning| warning.strip_prefix(RECORD))
        .collect()
}

/// The graph without its records of outlined callees: what the analysis
/// gave before it recorded them.
fn without_records(graph: &FunctionGraph) -> FunctionGraph {
    let mut graph = graph.clone();
    graph
        .warnings
        .retain(|warning| !warning.starts_with(RECORD));
    graph
}

fn decompile(image: &Image, graph: &FunctionGraph) -> (DecompilationStatus, String) {
    let callees = CalleeNames::build(image, None);
    let output = pipeline::run_with(graph, &Context::current(), &callees);
    (output.decompilation.status, output.decompilation.text())
}

/// The reasons for which the decompilation of `graph` is partial.
fn reasons(image: &Image, graph: &FunctionGraph) -> Vec<String> {
    let callees = CalleeNames::build(image, None);
    let output = pipeline::run_with(graph, &Context::current(), &callees);
    output
        .decompilation
        .unknowns
        .iter()
        .map(|unknown| unknown.reason.to_string())
        .collect()
}

/// The bytes of `words` as a record lists them.
fn hex(words: &[u32]) -> String {
    words
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn has(text: &str, line: &str) {
    assert!(
        text.lines().any(|candidate| candidate.trim() == line),
        "missing `{line}` in:\n{text}"
    );
}

#[test]
fn an_outlined_comparison_leaves_its_flags_to_the_caller() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-flags");
    let image = image(&scratch)?;

    let graph = analysis::analyze_function(&image, TEXT + COMPARES, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    assert_eq!(
        records(&graph),
        [format!("0x{:x} 1f0001eb", TEXT + COMPARISON)]
    );
    let (status, text) = decompile(&image, &graph);
    eprintln!("compares:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    has(&text, "return x0 == x1;");

    // Read as a call, the routine hands the flags back as a result of its
    // own (`callee writes:`), and the comparison is not seen.
    let (_, earlier) = decompile(&image, &without_records(&graph));
    eprintln!("compares, as a call:\n{earlier}");
    assert!(earlier.contains("__result_nzcv()"), "{earlier}");
    assert!(
        earlier.contains(&format!("sub_{:x}(", TEXT + COMPARISON)),
        "{earlier}"
    );

    // The same routine before a conditional branch.
    let graph = analysis::analyze_function(&image, TEXT + BRANCHES, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    assert_eq!(
        records(&graph),
        [format!("0x{:x} 1f0001eb", TEXT + COMPARISON)]
    );
    let (status, text) = decompile(&image, &graph);
    eprintln!("branches:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    has(&text, "if (x0 != x1) return 2;");
    has(&text, "return 1;");
    let (_, earlier) = decompile(&image, &without_records(&graph));
    eprintln!("branches, as a call:\n{earlier}");
    assert!(earlier.contains("__result_nzcv()"), "{earlier}");
    Ok(())
}

#[test]
fn a_function_of_the_convention_is_not_recorded_as_outlined() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-function");
    let image = image(&scratch)?;
    let graph = analysis::analyze_function(&image, TEXT + READS, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    assert!(records(&graph).is_empty(), "{:?}", graph.warnings);
    let (status, text) = decompile(&image, &graph);
    eprintln!("reads:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(text.contains(&format!("sub_{:x}(", TEXT + FIELD)), "{text}");
    Ok(())
}

#[test]
fn a_routine_that_jumps_on_is_read_before_a_call_of_its_function() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-jumps-on");
    let image = image(&scratch)?;
    let graph = analysis::analyze_function(&image, TEXT + FORWARDS, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    // The record ends with the routine's `b`, at its own address.
    let jump: String = b(STORES_AND_GOES + 4, FIELD)
        .to_le_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        records(&graph),
        [format!("0x{:x} 600600f9{jump}", TEXT + STORES_AND_GOES)]
    );
    // The store the routine makes through the caller's X19 is the
    // caller's, and the call is of the function the routine jumps to.
    let (status, text) = decompile(&image, &graph);
    eprintln!("forwards:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(text.contains(&format!("sub_{:x}(", TEXT + FIELD)), "{text}");
    assert!(
        !text.contains(&format!("sub_{:x}(", TEXT + STORES_AND_GOES)),
        "{text}"
    );
    let (_, earlier) = decompile(&image, &without_records(&graph));
    eprintln!("forwards, as a call:\n{earlier}");
    assert!(
        earlier.contains(&format!("sub_{:x}(", TEXT + STORES_AND_GOES)),
        "{earlier}"
    );
    Ok(())
}

/// A name source that knows the starts of functions and nothing else.
struct Starts(Vec<u64>);

impl CalleeSource for Starts {
    fn start(&self, address: u64) -> Option<Start> {
        self.0.contains(&address).then_some(Start::Function)
    }
}

#[test]
fn an_indirect_tail_call_stands_beside_a_direct_one_in_a_function_without_a_frame() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-dispatch");
    let image = image(&scratch)?;
    let graph = analysis::analyze_function(&image, TEXT + DISPATCHES, LIMITS)?;
    assert_eq!(
        records(&graph),
        [format!("0x{:x} 090140f9e00308aa", TEXT + LOADS)]
    );
    // With the routine read in place no instruction of the function names
    // the stack pointer. The jump to `field` is a tail call; so is the jump
    // through the pointer the routine loaded, with the link register the
    // function restored from X1.
    let source = Starts(vec![TEXT + FIELD]);
    let output = pipeline::run_with(&graph, &Context::current(), &source);
    let text = output.decompilation.text();
    eprintln!("dispatches:\n{text}");
    assert_eq!(
        output.decompilation.status,
        DecompilationStatus::Complete,
        "{text}"
    );
    assert!(!text.contains("__jump_indirect"), "{text}");
    assert_eq!(text.matches("/* tail call */").count(), 2, "{text}");
    Ok(())
}

#[test]
fn a_register_only_the_routines_name_is_kept_over_a_call_between_them() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-carries");
    let image = image(&scratch)?;
    let graph = analysis::analyze_function(&image, TEXT + CARRIES, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    assert_eq!(
        records(&graph),
        [format!(
            "0x{:x} e90300aa; 0x{:x} 0000098b",
            TEXT + SETS_X9,
            TEXT + ADDS_X9
        )]
    );
    // `field` writes no X9, and the function names X9 through the routines.
    let preserves = format!("0x{:x} x9", TEXT + FIELD);
    assert!(
        graph.warnings.iter().any(|warning| {
            warning.starts_with("callee preserves: ") && warning.contains(&preserves)
        }),
        "{:?}",
        graph.warnings
    );
    let (status, text) = decompile(&image, &graph);
    eprintln!("carries:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    // Without that record the call of `field` leaves X9 unknown.
    let mut forgetful = graph.clone();
    forgetful
        .warnings
        .retain(|warning| !warning.starts_with("callee preserves: "));
    let (status, earlier) = decompile(&image, &forgetful);
    eprintln!("carries, without what `field` preserves:\n{earlier}");
    assert_eq!(status, DecompilationStatus::Partial, "{earlier}");
    Ok(())
}

#[test]
fn an_outlined_advanced_simd_instruction_is_read_in_place() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-simd");
    let image = image(&scratch)?;
    let graph = analysis::analyze_function(&image, TEXT + COUNTS, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    assert_eq!(
        records(&graph),
        [format!(
            "0x{:x} 0058200e0038302e0800261e1f0500f1",
            TEXT + ONE_BIT
        )]
    );
    // The count and its comparison are the function's own.
    let (status, text) = decompile(&image, &graph);
    eprintln!("counts:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    assert!(
        !text.contains(&format!("sub_{:x}(", TEXT + ONE_BIT)),
        "{text}"
    );
    has(
        &text,
        "return (uint32_t)__aarch64_uaddlv_8b((uint64_t)__aarch64_cnt_8b(x0)) == 1;",
    );
    let (_, earlier) = decompile(&image, &without_records(&graph));
    eprintln!("counts, as a call:\n{earlier}");
    assert!(
        earlier.contains(&format!("sub_{:x}(", TEXT + ONE_BIT)),
        "{earlier}"
    );
    Ok(())
}

#[test]
fn a_routine_called_again_reads_what_its_caller_holds_each_time() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-again");
    let image = image(&scratch)?;
    let record = format!("0x{:x} 2901098b", TEXT + DOUBLES_X9);

    // Two calls in one block: the second doubles what the first left.
    let graph = analysis::analyze_function(&image, TEXT + TWICE, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    assert_eq!(records(&graph), std::slice::from_ref(&record));
    let (status, text) = decompile(&image, &graph);
    eprintln!("twice:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    has(&text, "return 4;");

    // One call on each side of a branch: each doubles its own side's X9.
    let graph = analysis::analyze_function(&image, TEXT + EITHER, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    assert_eq!(records(&graph), [record]);
    let (status, text) = decompile(&image, &graph);
    eprintln!("either:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    assert!(
        !text.contains(&format!("sub_{:x}(", TEXT + DOUBLES_X9)),
        "{text}"
    );
    has(&text, "if (x0 == 0) return 0xa;");
    has(&text, "return 6;");
    Ok(())
}

/// The record of the routine at [`CALLS_FIELD`].
fn calls_field() -> String {
    format!(
        "0x{:x} {}",
        TEXT + CALLS_FIELD,
        hex(&[
            PUSH_LINK,
            0xaa13_03e0,
            bl(CALLS_FIELD + 0x08, FIELD),
            0xaa00_03f4,
            POP_LINK,
        ])
    )
}

#[test]
fn a_routine_with_a_call_of_its_own_is_read_in_place_with_that_call() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-framed");
    let image = image(&scratch)?;
    let graph = analysis::analyze_function(&image, TEXT + WRAPS, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    assert_eq!(records(&graph), [calls_field()]);
    // The argument goes through X19 to the call of `field`, and its result
    // through X20 to the return.
    let (status, text) = decompile(&image, &graph);
    eprintln!("wraps:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    assert!(
        !text.contains(&format!("sub_{:x}(", TEXT + CALLS_FIELD)),
        "{text}"
    );
    has(
        &text,
        &format!(
            "return sub_{:x}(x0) /* arguments inferred */;",
            TEXT + FIELD
        ),
    );
    // The push stores the link the function's `bl` wrote, sixteen bytes
    // below the function's frame, and the text shows that store.
    has(&text, &format!("local_30 = 0x{:x};", TEXT + WRAPS + 0x10));
    // Read as a call, the routine's write of X20 is not seen: the text
    // returns the X20 the function was entered with.
    let (_, earlier) = decompile(&image, &without_records(&graph));
    eprintln!("wraps, as a call:\n{earlier}");
    assert!(
        earlier.contains(&format!("sub_{:x}(", TEXT + CALLS_FIELD)),
        "{earlier}"
    );
    has(&earlier, "return x20;");
    Ok(())
}

#[test]
fn a_routine_reads_a_slot_of_its_caller_above_its_own_push() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-framed-slot");
    let image = image(&scratch)?;
    let graph = analysis::analyze_function(&image, TEXT + SPILLS, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    assert_eq!(
        records(&graph),
        [format!(
            "0x{:x} {}",
            TEXT + LOADS_SLOT,
            hex(&[
                PUSH_LINK,
                0xf940_17e0,
                bl(LOADS_SLOT + 0x08, FIELD),
                0xaa00_03e8,
                POP_LINK,
            ])
        )]
    );
    // Between the push and the pop the stack pointer is sixteen bytes
    // lower: `[sp, #0x28]` there is the slot the function stored `p` in.
    let (status, text) = decompile(&image, &graph);
    eprintln!("spills:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    assert!(
        !text.contains(&format!("sub_{:x}(", TEXT + LOADS_SLOT)),
        "{text}"
    );
    has(
        &text,
        &format!(
            "return sub_{:x}(x0) /* arguments inferred */;",
            TEXT + FIELD
        ),
    );
    Ok(())
}

#[test]
fn a_routine_that_calls_and_jumps_on_is_read_in_place_with_both_calls() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-framed-jump");
    let image = image(&scratch)?;
    let graph = analysis::analyze_function(&image, TEXT + WRAPS_AND_GOES, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    // The record ends with the routine's `b`, at its own address.
    assert_eq!(
        records(&graph),
        [format!(
            "0x{:x} {}",
            TEXT + CALLS_AND_GOES,
            hex(&[
                PUSH_LINK,
                0xaa13_03e0,
                bl(CALLS_AND_GOES + 0x08, FIELD),
                POP_LINK,
                b(CALLS_AND_GOES + 0x10, FIELD),
            ])
        )]
    );
    // The call the routine makes, and the call of the function it jumps to
    // with what the first returned.
    let (status, text) = decompile(&image, &graph);
    eprintln!("wraps_and_goes:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    assert!(
        !text.contains(&format!("sub_{:x}(", TEXT + CALLS_AND_GOES)),
        "{text}"
    );
    has(
        &text,
        &format!(
            "uint64_t v1 = sub_{:x}(x0) /* arguments inferred */;",
            TEXT + FIELD
        ),
    );
    has(
        &text,
        &format!(
            "return sub_{:x}(v1) /* arguments inferred */;",
            TEXT + FIELD
        ),
    );
    Ok(())
}

#[test]
fn a_routine_with_a_call_of_its_own_reached_twice_keeps_its_calls() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-framed-twice");
    let image = image(&scratch)?;
    let graph = analysis::analyze_function(&image, TEXT + WRAPS_TWICE, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    assert_eq!(records(&graph), [calls_field()]);
    // Read in place twice, the routine's call would stand twice at one
    // address. Both calls stay, and each hides the routine's write of X20:
    // the function is partial for them.
    let (status, text) = decompile(&image, &graph);
    eprintln!("wraps_twice:\n{text}");
    assert_eq!(status, DecompilationStatus::Partial, "{text}");
    assert_eq!(
        text.matches(&format!("sub_{:x}(", TEXT + CALLS_FIELD))
            .count(),
        2,
        "{text}"
    );
    // What the text says after the calls is what the convention says of a
    // call: X20 as the function was entered with it. The routine wrote it.
    has(&text, "return x20;");
    let given = reasons(&image, &graph);
    assert_eq!(
        given
            .iter()
            .filter(|reason| *reason == "call of an outlined routine is not read in place")
            .count(),
        2,
        "{given:?}"
    );
    // Without the record nothing says the calls are no calls of the
    // convention.
    let earlier = reasons(&image, &without_records(&graph));
    assert!(
        !earlier
            .iter()
            .any(|reason| reason.contains("outlined routine")),
        "{earlier:?}"
    );
    Ok(())
}

#[test]
fn a_routine_whose_call_does_not_return_is_not_recorded() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-framed-dies");
    let image = image(&scratch)?;
    let graph = analysis::analyze_function(&image, TEXT + WRAPS_DIES, LIMITS)?;
    eprintln!("wraps_dies: {:?}", graph.warnings);
    // The routine runs straight to its call of `dies`, which does not
    // return: neither does the function's call of the routine, and the
    // path ends there. Only a call that returns is read in place.
    let evidence = format!(
        "noreturn: call at 0x{:x} to 0x{:x}: ",
        TEXT + WRAPS_DIES + 0x0c,
        TEXT + CALLS_DIES
    );
    assert!(
        graph
            .warnings
            .iter()
            .any(|warning| warning.starts_with(&evidence)),
        "{:?}",
        graph.warnings
    );
    assert!(records(&graph).is_empty(), "{:?}", graph.warnings);
    Ok(())
}

#[test]
fn an_outlined_write_of_a_preserved_register_reaches_the_caller() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-preserved");
    let image = image(&scratch)?;
    let graph = analysis::analyze_function(&image, TEXT + KEEPS, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    assert_eq!(
        records(&graph),
        [format!("0x{:x} b30080d2", TEXT + SETS_X19)]
    );
    // X19 holds what the routine wrote, not the argument kept in it.
    let (status, text) = decompile(&image, &graph);
    eprintln!("keeps:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    has(&text, "return 5;");
    let (_, earlier) = decompile(&image, &without_records(&graph));
    eprintln!("keeps, as a call:\n{earlier}");
    Ok(())
}

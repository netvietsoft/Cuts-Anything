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

const SAVES: u64 = 0x340;
/// `stp x20, x19, [sp, #-0x20]!`: a prologue shared between functions. It
/// saves two registers a function preserves below the stack pointer, and
/// leaves the stack pointer there for its caller's frame.
const PROLOGUE: u64 = 0x370;
/// `ldp x20, x19, [sp], #0x20`: the epilogue that restores them and gives
/// the bytes back.
const EPILOGUE: u64 = 0x378;
const RESERVING: u64 = 0x380;
/// `sub sp, sp, #0x10`: it moves the stack pointer, and does nothing else.
const RESERVE: u64 = 0x3a0;

/// `mov x9, x30`: the link kept over the call of a prologue or epilogue.
const KEEP_LINK: u32 = 0xaa1e_03e9;
/// `mov x30, x9`
const RESTORE_LINK: u32 = 0xaa09_03fe;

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
        // saves(p, q): field(p) + q, with `q` kept in X19 over the call.
        // The frame is made and given back by routines the function shares.
        (SAVES, KEEP_LINK),
        (SAVES + 0x04, bl(SAVES + 0x04, PROLOGUE)),
        (SAVES + 0x08, RESTORE_LINK),
        (SAVES + 0x0c, 0xa901_7bfd), // stp x29, x30, [sp, #0x10]
        (SAVES + 0x10, 0xaa01_03f3), // mov x19, x1
        (SAVES + 0x14, bl(SAVES + 0x14, FIELD)),
        (SAVES + 0x18, 0x8b13_0000), // add x0, x0, x19
        (SAVES + 0x1c, 0xa941_7bfd), // ldp x29, x30, [sp, #0x10]
        (SAVES + 0x20, KEEP_LINK),
        (SAVES + 0x24, bl(SAVES + 0x24, EPILOGUE)),
        (SAVES + 0x28, RESTORE_LINK),
        (SAVES + 0x2c, RET),
        (PROLOGUE, 0xa9be_4ff4), // stp x20, x19, [sp, #-0x20]!
        (PROLOGUE + 4, RET),
        (EPILOGUE, 0xa8c2_4ff4), // ldp x20, x19, [sp], #0x20
        (EPILOGUE + 4, RET),
        // reserving(p): p, by way of a slot a routine makes room for.
        (RESERVING, KEEP_LINK),
        (RESERVING + 0x04, bl(RESERVING + 0x04, RESERVE)),
        (RESERVING + 0x08, RESTORE_LINK),
        (RESERVING + 0x0c, 0xf900_07e0), // str x0, [sp, #8]
        (RESERVING + 0x10, 0xf940_07e0), // ldr x0, [sp, #8]
        (RESERVING + 0x14, 0x9100_43ff), // add sp, sp, #0x10
        (RESERVING + 0x18, RET),
        (RESERVE, 0xd100_43ff), // sub sp, sp, #0x10
        (RESERVE + 4, RET),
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
        ("saves", SAVES, 0x30),
        ("reserving", RESERVING, 0x1c),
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

#[test]
fn a_shared_prologue_and_epilogue_move_the_stack_pointer_of_their_caller() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-prologue");
    let image = image(&scratch)?;
    let graph = analysis::analyze_function(&image, TEXT + SAVES, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    // Each moves the stack pointer; the prologue also reads the caller's
    // X19 and X20, and the epilogue writes them.
    assert_eq!(
        records(&graph),
        [format!(
            "0x{:x} f44fbea9; 0x{:x} f44fc2a8",
            TEXT + PROLOGUE,
            TEXT + EPILOGUE
        )]
    );
    // Read in place, the frame record goes 0x10 bytes below the entry stack
    // pointer, the saves of X19 and X20 below it, and every one is undone
    // before the return.
    let (status, text) = decompile(&image, &graph);
    eprintln!("saves:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    for routine in [PROLOGUE, EPILOGUE] {
        assert!(
            !text.contains(&format!("sub_{:x}(", TEXT + routine)),
            "{text}"
        );
    }
    assert!(!text.contains("sp + 0x"), "{text}");
    // The saves the prologue makes are those of the function's own frame.
    assert!(
        text.contains("saves of x20, x19, x29, x30 not shown"),
        "{text}"
    );
    has(&text, &format!("return sub_{:x}(?) + x1;", TEXT + FIELD));
    // Read as calls of functions of the convention, they are calls, and
    // what they do to X19, X20 and the stack pointer is not seen.
    let (_, earlier) = decompile(&image, &without_records(&graph));
    eprintln!("saves, as calls:\n{earlier}");
    for routine in [PROLOGUE, EPILOGUE] {
        assert!(
            earlier.contains(&format!("sub_{:x}(", TEXT + routine)),
            "{earlier}"
        );
    }
    Ok(())
}

#[test]
fn a_routine_that_only_moves_the_stack_pointer_is_recorded_and_read_in_place() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-reserve");
    let image = image(&scratch)?;
    let graph = analysis::analyze_function(&image, TEXT + RESERVING, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    // It reads and leaves nothing a function of the convention would not:
    // the stack pointer it moves is the evidence.
    assert_eq!(
        records(&graph),
        [format!("0x{:x} ff4300d1", TEXT + RESERVE)]
    );
    let (status, text) = decompile(&image, &graph);
    eprintln!("reserving:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    assert!(
        !text.contains(&format!("sub_{:x}(", TEXT + RESERVE)),
        "{text}"
    );
    assert!(!text.contains("sp + 8"), "{text}");
    has(&text, "return x0;");
    let (_, earlier) = decompile(&image, &without_records(&graph));
    eprintln!("reserving, as a call:\n{earlier}");
    assert!(
        earlier.contains(&format!("sub_{:x}(", TEXT + RESERVE)),
        "{earlier}"
    );
    Ok(())
}

/// picks(k): a switch on `k - 0x58` over 0 to 3, whose bound a routine
/// compares (`bl BOUND; b.hi`). It has an image of its own, with the table
/// in `.rodata`.
const PICKS: u64 = 0x00;
/// `sub w9, w0, #0x58`; `cmp w9, #3`: it leaves W9 and the flags to its
/// caller, which indexes the table with the one and bounds it with the other.
const BOUND: u64 = 0x40;
const SUB_W9: u32 = 0x5101_6009;
const CMP_W9: u32 = 0x7100_0d3f;
/// picks2(k): the same switch, with the subtraction and the comparison its
/// own and a call of [`MOVES`] between them. Its cases stand where those of
/// `picks` do from the dispatch, so both read the same table.
const PICKS2: u64 = 0x50;
/// `mov x13, x1`: it leaves X13 to its caller and keeps W9.
const MOVES: u64 = 0x98;
/// picks3(k): `bl BOUND; b.ls dispatch`, the default after the `b.ls`.
const PICKS3: u64 = 0xa0;
/// picks4(k, p): as `picks3`, but `cbz x1` enters the dispatch without the
/// guard, so nothing bounds the row it reads.
const PICKS4: u64 = 0xe0;

/// `ADRP X<register>` at `from` for the page of `to`.
fn adrp(from: u64, to: u64, register: u32) -> u32 {
    let pages = ((to >> 12) as i64 - (from >> 12) as i64) as u32;
    0x9000_0000 | ((pages & 3) << 29) | (((pages >> 2) & 0x7_ffff) << 5) | register
}

/// The image of `picks` with its table at `table`. Where the table goes
/// does not depend on `table`, so a first layout gives the address.
fn switch_layout(table: u64) -> corpus::ElfLayout {
    let words = [
        (PICKS, bl(PICKS, BOUND)),
        (PICKS + 0x04, 0x5400_01a8), // b.hi PICKS + 0x38
        (PICKS + 0x08, adrp(TEXT + PICKS + 0x08, table, 10)),
        // add x10, x10, #:lo12:table
        (PICKS + 0x0c, 0x9100_014a | (((table & 0xfff) as u32) << 10)),
        (PICKS + 0x10, 0x1000_008b), // adr x11, PICKS + 0x20
        (PICKS + 0x14, 0x3869_694c), // ldrb w12, [x10, x9]
        (PICKS + 0x18, 0x8b0c_096b), // add x11, x11, x12, lsl #2
        (PICKS + 0x1c, 0xd61f_0160), // br x11
        (PICKS + 0x20, 0x5280_0140), // mov w0, #10
        (PICKS + 0x24, RET),
        (PICKS + 0x28, 0x5280_0280), // mov w0, #20
        (PICKS + 0x2c, RET),
        (PICKS + 0x30, 0x5280_03c0), // mov w0, #30
        (PICKS + 0x34, RET),
        (PICKS + 0x38, 0x5280_0000), // mov w0, #0
        (PICKS + 0x3c, RET),
        (BOUND, SUB_W9),
        (BOUND + 4, CMP_W9),
        (BOUND + 8, RET),
        (PICKS2, SUB_W9),
        (PICKS2 + 0x04, bl(PICKS2 + 0x04, MOVES)),
        (PICKS2 + 0x08, CMP_W9),
        (PICKS2 + 0x0c, 0x5400_01a8), // b.hi PICKS2 + 0x40
        (PICKS2 + 0x10, adrp(TEXT + PICKS2 + 0x10, table, 10)),
        (
            PICKS2 + 0x14,
            0x9100_014a | (((table & 0xfff) as u32) << 10),
        ),
        (PICKS2 + 0x18, 0x1000_008b), // adr x11, PICKS2 + 0x28
        (PICKS2 + 0x1c, 0x3869_694c), // ldrb w12, [x10, x9]
        (PICKS2 + 0x20, 0x8b0c_096b), // add x11, x11, x12, lsl #2
        (PICKS2 + 0x24, 0xd61f_0160), // br x11
        (PICKS2 + 0x28, 0x5280_0140), // mov w0, #10
        (PICKS2 + 0x2c, RET),
        (PICKS2 + 0x30, 0x5280_0280), // mov w0, #20
        (PICKS2 + 0x34, RET),
        (PICKS2 + 0x38, 0x5280_03c0), // mov w0, #30
        (PICKS2 + 0x3c, RET),
        (PICKS2 + 0x40, 0x5280_0000), // mov w0, #0
        (PICKS2 + 0x44, RET),
        (MOVES, 0xaa01_03ed), // mov x13, x1
        (MOVES + 4, RET),
        (PICKS3, bl(PICKS3, BOUND)),
        (PICKS3 + 0x04, 0x5400_0069), // b.ls PICKS3 + 0x10
        (PICKS3 + 0x08, 0x5280_0000), // mov w0, #0
        (PICKS3 + 0x0c, RET),
        (PICKS3 + 0x10, adrp(TEXT + PICKS3 + 0x10, table, 10)),
        (
            PICKS3 + 0x14,
            0x9100_014a | (((table & 0xfff) as u32) << 10),
        ),
        (PICKS3 + 0x18, 0x1000_008b), // adr x11, PICKS3 + 0x28
        (PICKS3 + 0x1c, 0x3869_694c), // ldrb w12, [x10, x9]
        (PICKS3 + 0x20, 0x8b0c_096b), // add x11, x11, x12, lsl #2
        (PICKS3 + 0x24, 0xd61f_0160), // br x11
        (PICKS3 + 0x28, 0x5280_0140), // mov w0, #10
        (PICKS3 + 0x2c, RET),
        (PICKS3 + 0x30, 0x5280_0280), // mov w0, #20
        (PICKS3 + 0x34, RET),
        (PICKS3 + 0x38, 0x5280_03c0), // mov w0, #30
        (PICKS3 + 0x3c, RET),
        (PICKS4, 0xb400_0081), // cbz x1, PICKS4 + 0x10
        (PICKS4 + 0x04, bl(PICKS4 + 0x04, BOUND)),
        (PICKS4 + 0x08, 0x5400_0049), // b.ls PICKS4 + 0x10
        (PICKS4 + 0x0c, RET),
        (PICKS4 + 0x10, adrp(TEXT + PICKS4 + 0x10, table, 10)),
        (
            PICKS4 + 0x14,
            0x9100_014a | (((table & 0xfff) as u32) << 10),
        ),
        (PICKS4 + 0x18, 0x1000_008b), // adr x11, PICKS4 + 0x28
        (PICKS4 + 0x1c, 0x3869_694c), // ldrb w12, [x10, x9]
        (PICKS4 + 0x20, 0x8b0c_096b), // add x11, x11, x12, lsl #2
        (PICKS4 + 0x24, 0xd61f_0160), // br x11
        (PICKS4 + 0x28, 0x5280_0140), // mov w0, #10
        (PICKS4 + 0x2c, RET),
        (PICKS4 + 0x30, 0x5280_0280), // mov w0, #20
        (PICKS4 + 0x34, RET),
        (PICKS4 + 0x38, 0x5280_03c0), // mov w0, #30
        (PICKS4 + 0x3c, RET),
    ];
    let mut code = vec![0_u8; 0x120];
    for (offset, word) in words {
        code[offset as usize..offset as usize + 4].copy_from_slice(&word.to_le_bytes());
    }
    // Rows count instructions from PICKS + 0x20: cases 0, 1, 2 and 3.
    let rows = corpus::ElfSection {
        name: ".rodata",
        kind: 1,  // SHT_PROGBITS
        flags: 2, // SHF_ALLOC
        data: vec![0, 2, 4, 4],
    };
    corpus::elf64(
        183,
        &code,
        &[
            ("picks".to_owned(), PICKS, 0x40),
            ("picks2".to_owned(), PICKS2, 0x48),
            ("picks3".to_owned(), PICKS3, 0x40),
            ("picks4".to_owned(), PICKS4, 0x40),
        ],
        vec![rows],
        false,
    )
}

/// The table of the dispatch whose `br` is at `jump`, checked against the
/// rows of [`switch_layout`], whose cases start 4 bytes after the `br`.
fn check_switch_table(graph: &FunctionGraph, jump: u64, guard: u64, default: u64, table: u64) {
    let jump = graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|record| record.address == jump)
        .expect("the dispatch is analyzed");
    let evidence = jump.jump_table.as_ref().expect("the table is recovered");
    let case = |at: u64| jump.address + 4 + at;
    assert_eq!(evidence.guard_address, guard);
    assert_eq!(evidence.default_address, Some(default));
    assert_eq!(evidence.table_address, table);
    assert_eq!(evidence.selector, "w9");
    assert_eq!(
        evidence
            .entries
            .iter()
            .map(|entry| entry.target_address)
            .collect::<Vec<_>>(),
        [0x00, 0x08, 0x10, 0x10].map(case)
    );
}

#[test]
fn a_switch_whose_bound_a_routine_compares_is_recovered() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-switch");
    let table = corpus::ELF_BASE + switch_layout(0).extra[0].0 as u64;
    let layout = switch_layout(table);
    assert_eq!(corpus::ELF_BASE + layout.extra[0].0 as u64, table);
    let image = Image::open(&scratch.file("switch.elf", &layout.bytes))?;
    let graph = analysis::analyze_function(&image, TEXT + PICKS, LIMITS)?;
    assert_eq!(
        graph.status,
        AnalysisStatus::Complete,
        "{:?}",
        graph.warnings
    );
    assert_eq!(
        records(&graph),
        [format!("0x{:x} {}", TEXT + BOUND, hex(&[SUB_W9, CMP_W9]))]
    );
    // The routine's comparison bounds W9, which indexes the table.
    check_switch_table(
        &graph,
        TEXT + PICKS + 0x1c,
        TEXT + PICKS + 0x04,
        TEXT + PICKS + 0x38,
        table,
    );
    let (status, text) = decompile(&image, &graph);
    eprintln!("picks:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    assert!(text.contains("switch"), "{text}");
    assert!(
        !text.contains(&format!("sub_{:x}(", TEXT + BOUND)),
        "{text}"
    );
    // Read as a call, the routine hands the flags back as a result of its
    // own: the bound is not seen, and the jump is no switch.
    let as_call = without_records(&graph);
    let (status, earlier) = decompile(&image, &as_call);
    eprintln!("picks, as a call:\n{earlier}");
    eprintln!("{:?}", reasons(&image, &as_call));
    assert_eq!(status, DecompilationStatus::Partial, "{earlier}");
    assert!(!earlier.contains("switch"), "{earlier}");
    Ok(())
}

#[test]
fn a_switch_whose_selector_a_routine_keeps_is_recovered() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-switch-kept");
    let table = corpus::ELF_BASE + switch_layout(0).extra[0].0 as u64;
    let layout = switch_layout(table);
    assert_eq!(corpus::ELF_BASE + layout.extra[0].0 as u64, table);
    let image = Image::open(&scratch.file("switch.elf", &layout.bytes))?;
    let graph = analysis::analyze_function(&image, TEXT + PICKS2, LIMITS)?;
    assert_eq!(
        graph.status,
        AnalysisStatus::Complete,
        "{:?}",
        graph.warnings
    );
    assert_eq!(
        records(&graph),
        [format!("0x{:x} {}", TEXT + MOVES, hex(&[0xaa01_03ed]))]
    );
    // The table indexes with all of X9, whose upper half the 32-bit `sub`
    // cleared: the routine's instructions leave it so, where a call of the
    // convention would not.
    check_switch_table(
        &graph,
        TEXT + PICKS2 + 0x24,
        TEXT + PICKS2 + 0x0c,
        TEXT + PICKS2 + 0x40,
        table,
    );
    let (status, text) = decompile(&image, &graph);
    eprintln!("picks2:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    assert!(text.contains("switch"), "{text}");
    assert!(
        !text.contains(&format!("sub_{:x}(", TEXT + MOVES)),
        "{text}"
    );
    // Read as a call, the call stays; what the routine's code shows it
    // keeps (`callee preserves:`) still carries W9 over it.
    let (_, earlier) = decompile(&image, &without_records(&graph));
    eprintln!("picks2, as a call:\n{earlier}");
    assert!(
        earlier.contains(&format!("sub_{:x}(", TEXT + MOVES)),
        "{earlier}"
    );
    Ok(())
}

#[test]
fn a_switch_its_guard_branches_to_is_recovered_when_nothing_else_enters_it() -> Result<()> {
    let scratch = Scratch::new("a64-outlined-switch-taken");
    let table = corpus::ELF_BASE + switch_layout(0).extra[0].0 as u64;
    let layout = switch_layout(table);
    assert_eq!(corpus::ELF_BASE + layout.extra[0].0 as u64, table);
    let image = Image::open(&scratch.file("switch.elf", &layout.bytes))?;
    let graph = analysis::analyze_function(&image, TEXT + PICKS3, LIMITS)?;
    assert_eq!(
        graph.status,
        AnalysisStatus::Complete,
        "{:?}",
        graph.warnings
    );
    assert_eq!(
        records(&graph),
        [format!("0x{:x} {}", TEXT + BOUND, hex(&[SUB_W9, CMP_W9]))]
    );
    // The `b.ls` goes to the dispatch; the default is what follows it.
    check_switch_table(
        &graph,
        TEXT + PICKS3 + 0x24,
        TEXT + PICKS3 + 0x04,
        TEXT + PICKS3 + 0x08,
        table,
    );
    let (status, text) = decompile(&image, &graph);
    eprintln!("picks3:\n{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    assert!(text.contains("switch"), "{text}");

    // `cbz x1` reaches the dispatch with any W9: the table is not kept, and
    // the jump stays unresolved.
    let graph = analysis::analyze_function(&image, TEXT + PICKS4, LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Partial);
    assert!(
        graph
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .all(|record| record.jump_table.is_none())
    );
    let unresolved = format!("unresolved indirect branch at 0x{:x}", TEXT + PICKS4 + 0x24);
    assert!(graph.warnings.contains(&unresolved), "{:?}", graph.warnings);
    Ok(())
}

# Speed goal for the batch 10 features (set 2026-11-25)

Batch 11 is one speed pass over every feature batch 10 adds, run after all eight have landed and before the final benchmark rerun, so the published numbers include it. It is done when every row below holds, measured on this host and recorded with conditions.

## How it is measured

- Corpus: the eight gate binaries (`/root/zword-bench/corpus`), plus robustness corpus id 277 (chrome.dll, 314 MB) for the large-input rows.
- Build: the plain release build, and the shipped build (`scripts/pgo-build.sh`). Both are reported; the targets apply to the plain build.
- Warm: the second call on the same store in the same process (MCP) or with the store already prepared (CLI). Cold: a fresh store, the first call.
- Each figure is the median of 5 runs, one CPU pinned, load average under 2. Peak RSS is the whole process.
- "Reference" is `callers` for the same function on the same binary, measured in the same session.

## Targets

| Feature | Warm, per call | Cold, per call | Peak RSS | Large input (id 277) |
|---|---|---|---|---|
| Saved annotations: read and set | under 10 ms | under 50 ms | at most reference + 2 MiB | 1,000 annotations listed in under 50 ms |
| Decompile with annotations applied | at most 5% slower than without | at most 5% slower | at most reference + 2 MiB | |
| Code search: bytes | under 50 ms | under 200 ms | at most reference | whole-image scan in under 1 s, one call |
| Code search: instructions, constants | under 200 ms | under 1 s | at most reference | one call, under 2 s (needs a persistent index) |
| Data flow: `value_origin`, `value_uses` | under 50 ms | under 300 ms | at most reference | |
| Data flow: `caller_args`, 32 call sites | under 200 ms | under 1 s | at most reference | |
| Comparing two binaries (ntdll-sized pair) | summary and one pair under 100 ms once computed | whole diff under 2x the time of sweeping both | under 2x a one-worker sweep of the larger input | |
| Emulation | at least 5 million emulated instructions per second | first run under 300 ms | at most reference + 16 MiB | |
| RISC-V sweep | within 1.5x the CPU per instruction of AArch64 on comparable binaries | | within 1.2x AArch64 per function | |
| Types and debug info: apply a PDB or DWARF set | load under 2 s for python3.12 or ntdll-sized debug info | | at most reference + 32 MiB while loading | |
| IDA/Ghidra import or export | 10,000 names in under 1 s | | at most reference + 16 MiB | |
| Decompile with C++ classes applied (virtual calls resolved; added in batch 11) | at most 5% slower than without | at most 5% slower once the function's model and calls are stored | at most reference + 2 MiB | |

## Rules

- No target may be met by making an answer less complete or hiding a partial state.
- No existing benchmark row, gate fact or sweep result may get worse; instructions of the existing sweep within 1%, peak RSS not higher.
- A feature that is not used costs nothing: a sweep with every new feature unused has the same instructions and peak RSS as before.
- Any row that is not met is published with its number and the reason.

## Measuring builds

The plain release profile (16 codegen units, thin local LTO) moves instruction counts by several percent when unrelated code changes: adding one sweep-profile constant to five match lists in `src/sweep.rs` raised `sweep-prepare` on tar by 5.1% (139.5M to 146.4M) because discovery's hot loop stopped being inlined, while the shipped `dist` build (fat LTO, one codegen unit) was 0.3% lower (`../riscv-batch10/NOTES.md`). Batch 11 measures its targets, and the speed guard, on a build with one codegen unit (the `dist` profile, or a gate profile with `codegen-units = 1`), so that a number moves only when the work moves.

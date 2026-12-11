# Robustness sweep 6: int8's head over the robustness-4 corpus, the batch 10 inputs and the one-call tools

Batch 12 final checks. Three runs with the `dist` build of int8's head (`8c154c94`, Rust source identical to `3a7c67b8`, the build of the published comparisons):

1. the 825 inputs of robustness-4 (as robustness-5);
2. 979 new inputs for what batch 10 added: RISC-V, PowerPC (32, 64 big and little endian), MIPS in both byte orders, SPARC and SPARC V9, AVR, Xtensa, C++ binaries, binaries with DWARF, and 247 hostile mutants of them;
3. the new one-call tools (search, data flow, emulation, classes, annotations, types and debug info, library signatures, diff, patch and patch preview) through `zword-mcp` on a stratified 120-file subset of both corpora, each call under a hard wall limit.

One defect was found and fixed: **AVR executables with initialised data made the reference index panic** (`callers`, `xrefs`, `callees`, `caller_args`, `list_classes`). Runs 2 and 3 were repeated with the fix (`54700ad4`); everything else is unchanged.

## State and next steps

- [x] Robustness-4 corpus on `8c154c94`: 0 crashes, panics, hangs, OOMs or silent failures; every refusal explicit.
- [x] Batch 10 inputs on `8c154c94`: 36 AVR panics (one cause), fixed in `54700ad4` with a reproducer test; with the fix 0 defects in 979 inputs.
- [x] One-call tools on `8c154c94`: 3 AVR files panic in `caller_args` and `list_classes` (the same cause); with the fix 0 defects in 2,331 calls.
- Open, not defects: the IPSW import failed once with the host's `ENOMEM` from drvfs (2 of 7 runs since robustness-4, see below); relocatable objects of the batch 10 processors are `unsupported` (only x86-64 and AArch64 objects are laid out); little-endian 32-bit PowerPC executables are `unsupported` for discovery; the one-call tools refuse the batch 10 processors with explicit `unsupported` states (instruction search, types, signatures, diff and patch cover x86-64/i386/AArch64; emulation x86-64/AArch64).

Next steps: (1) lay out relocatable objects of the batch 10 processors (254 of the 979 inputs are such objects and stop at `unsupported`); (2) trace the drvfs `ENOMEM` on the 13 GB IPSW import (retry the read, or report it as a host condition); (3) AVR code pointers are word addresses: the reference scan now reads AVR data pointers as byte addresses only, so a pointer to code is found when the value equals the byte address (see "The defect").

## Conditions

| | |
|---|---|
| Builds | `8c154c94` (int8 head) and `54700ad4` (this branch: the fix), each `git archive`, `ZWORD_BUILD_COMMIT=<commit> cargo build --profile dist --locked --offline`, WSL2 Ubuntu 24.04; SHA-256 in `zword-version.txt` |
| Runner | `benchmarks/robustness/run_sweep.py --cpus 12-19 --wall-s 1200 --rss-gib 4 --mcp-subset 60` (one job per CPU); `run_onecall.py --cpus 12-19 --files 120 --call-s 120 --file-s 900 --rss-gib 4` |
| Corpora | robustness-4: `~/zword-bench/work/rob4/corpus` (its manifest, unchanged, read only). Batch 10: `add_batch10_inputs.py` over the batch 10 tracks' inputs (`C:\zb10-riscv`, `C:\zb10-procs`, `C:\zb10-mipsbe`, `~/zword-bench/b10-sparcetc-{real,inputs}`, `C:\zb10-cpp`, `C:\zb10-types\dwarf`, `~/zword-bench/b10-types-dwarf`, `~/zword-bench/b10-debug-prog`, `C:\zb10-debug\prog`), ids 2000-2978, `ext-manifest.json.gz` |
| Host | AMD Ryzen 9 9950X3D; this track's Apple checks ran on CPUs 20-23 during run 1; other tracks on CPUs 0-11 and 24-31; 1-minute load 2.5 to 15 (`run-times.txt`) |
| Dates | 2026-11-26: run 1 04:47-05:03, the runner reruns 05:08-05:13, run 2 05:11-05:13, run 3 05:13-05:14, with the fix 05:20-05:22 (+07) |

The runner was corrected twice during the batch (`run_sweep.py`'s architecture check and `run_onecall.py`'s picks, below); every row was produced by the corrected runner except as stated.

## 1. The robustness-4 corpus (`results.jsonl.gz`, `comparison-robustness-5.md`)

| outcome | robustness-5 (`10682c5`) | this run (`8c154c94`) |
|---|---:|---:|
| complete | 1 | 1 |
| partial | 619 | 620 |
| partial_budget | 2 | 1 |
| unsupported | 167 | 166 |
| failed_explicit | 36 | 37 |
| crash, panic, OOM, timeout, unbounded or bad output, silent failure, runner error | 0 | **0** |

Two inputs changed outcome: a 233 MB NVIDIA PE that stopped at the time budget now finishes (`partial`), and the IPSW (id 824) ended `failed_explicit` with `import: Cannot allocate memory (os error 12)` after 26.8 s at 10 MiB peak RSS. The rerun of id 824 with the same binary imported the 13.2 GB file in 137.8 s and ended `unsupported` with the ZIP instructions (`rerun-742-743-824.jsonl.gz`). zword reads the input with a 1 MiB buffer and its RSS stayed at 10 MiB: the `ENOMEM` comes from the drvfs read of `/mnt/c` under host load; it is now 2 of 7 runs since robustness-4 (robustness-4 traced the first). The failure is explicit; its cause is not zword's memory.

`results.jsonl.gz` carries the rerun's rows for ids 742 and 743 (same binary): the first run flagged them `silent_problem` because the runner's architecture check did not know zword's names `riscv64` and `ppc64le` for the ELF machines the header classifier calls `riscv` and `ppc64`. The runner now maps zword's class, byte-order and ABI suffixes to the machine (`run_sweep.py` `norm_arch`); both are `unsupported` relocatable objects, as in robustness-5. The MCP subset: 60 of 60 `ok`.

| cost | robustness-5 | this run |
|---|---:|---:|
| CPU seconds, all inputs | 5,845 | 5,416 (-7%) |
| Wall seconds summed over inputs | 7,534 | 6,919 |
| Median CPU ratio, inputs over 1 s (180) | | 0.94 |
| Largest peak RSS (id 277, the 314 MB PE) | 575 MiB | 502 MiB |
| Inputs whose peak RSS rose / fell more than 10% | | 15 / 131 |
| Median peak RSS ratio | | 0.93 |

The memory loss robustness-5 recorded is reversed: the batch 11 speed and memory work brought the median input back under robustness-5 and the largest one 73 MiB lower. Robustness-5 ran the plain release profile, this run the `dist` profile (one codegen unit, fat LTO), so part of the CPU difference is the profile.

## 2. The batch 10 inputs (`ext-results-*.jsonl.gz`, `comparison-ext-54700ad4-vs-8c154c94.md`)

| stratum | inputs | | stratum | inputs |
|---|---:|---|---|---:|
| b10-mips-be | 189 | | b10-sparc | 42 |
| b10-mips-le | 103 | | b10-cpp | 27 |
| b10-ppc32 | 100 | | b10-sparcv9 | 21 |
| b10-riscv | 83 | | b10-xtensa | 8 |
| b10-avr | 61 | | b10-hostile | 247 |
| b10-dwarf | 54 | | b10-ppc64 | 44 |

The hostile stratum: for the median and the largest file (up to 8 MiB) of each other stratum, truncations to 64 bytes, 1% and half, `e_phnum` and `e_shnum` 65535, `e_phoff` past the end, a PT_LOAD of 128 TiB (in the source's own class and byte order), and six mutants of the batch 10 fuzz mutator (`../xrefhang-batch10/fuzz/mutate.py`) with fixed seeds.

| outcome | `8c154c94` | `54700ad4` (the fix) |
|---|---:|---:|
| complete | 17 | 17 |
| partial | 539 | 575 |
| unsupported | 272 | 272 |
| failed_explicit | 115 | 115 |
| panic | **36** | **0** |
| crash, OOM, timeout, unbounded or bad output, silent failure, runner error | 0 | 0 |

Every `unsupported` and `failed_explicit` input carries its reason (none is empty): relocatable objects of processors zword does not lay out (254), malformed headers of the hostile inputs (`ELF program headers extend beyond the file`, `ELF extended program-header count is not supported yet`, `ELF LOAD segment N extends beyond the file`, `ambiguous ELF executable LOAD mapping`), images without file-backed code, and `function discovery does not support elf images for machine_20` (2 little-endian 32-bit PowerPC executables) and `for mips` (1). CPU 642 s for 979 inputs (581 s with the fix: the 36 AVR inputs no longer die in their first warm read), largest peak RSS 75 MiB. The MCP subset: 58 of 58 `ok` with the fix (3 AVR `panic` before).

## 3. The one-call tools (`onecall-results-*.jsonl.gz`, `onecall-summary-*.md`)

120 files from 60 strata of both corpora (round robin, plain files up to 64 MiB, no container views), a fresh store and server per file. Per file: `import_artifact`, `find_function`, `list_functions` (its middle row is the function the later calls use), `search_bytes`, `search_instructions`, `search_constants`, `value_origin`, `value_uses`, `caller_args`, `emulate_function`, `list_classes`, `read_class`, `annotate`, `annotations`, `define_types`, `apply_type`, `load_debug_info`, `apply_signatures`, `signature_matches`, `diff_binaries` (against the next file of its stratum), `patch` (an `assemble nop` set and a `bytes` set) and `patch_preview`. Each call: 120 s wall limit (a missed one is a timeout and the server is killed), 900 s per file, 4 GiB resident cap on the server.

| | `8c154c94` | `54700ad4` |
|---|---:|---:|
| calls | 2,331 | 2,331 |
| answered ok (complete, partial or a tool's own state) | 1,869 | 1,872 |
| unsupported | 434 | 437 |
| failed_explicit (a message) | 22 | 22 |
| timeout, crash, OOM, unbounded or bad output, silent failure | 0 | 0 |
| panic | **6 calls on 3 AVR files** (and their 3 server panics) | **0** |
| slowest call / largest reply / largest server RSS | 2.81 s / 28,591 B / 537 MiB | 2.36 s / 28,571 B / 537 MiB |

(A first `8c154c94` run, not published, picked one robustness-4 file twice, so two jobs shared a store and one deleted the other's; `run_onecall.py` now never picks a file twice, and the run above is the corrected runner's.) Every `unsupported` and `failed_explicit` answer names its reason: instruction search, types, signatures, diff and patch for i386 (PE), the batch 10 processors and containers; malformed hostile layouts. No call reached its wall limit; no answer exceeded 29 KB.

## The defect

`src/quick_refs.rs`, `scan_data_pointers`: the reference index records data words that equal a function start. The width table gives AVR 2-byte pointers (batch 10), but the read matched widths 8 and "anything else", which converted the chunk to 4 bytes with `try_into().unwrap()`. Any AVR executable with a mapped data range panicked there on the first question that needs references; the smallest real case was a 704-byte avr-gcc `hello-world` (14 bytes of `.data`). Every input with this cause: the 36 AVR files with data in run 2, and 3 of the one-call files. The fix reads each value by its length in the image's byte order (the 4- and 8-byte reads are unchanged); the test `quick_refs::tests::avr_data_holds_two_byte_pointers` builds the smallest AVR executable with a `.data` pointer to a function and checks the reference is recorded. A panic was caught by the sweep's isolation and the MCP task (the server answered `failed` with the panic message and kept serving), so it never took a process down; it was still a panic reachable from ordinary input.

## Suites and the fast gate

- `cargo fmt --check` clean.
- Linux (WSL, `54700ad4`, `cargo test --release --locked --offline --no-fail-fast -j 12` on CPUs 12-23): 2,182 passed, 0 failed, 31 ignored.
- Windows GNU (this branch, code of `54700ad4`, `-j 12` under affinity `FFF000`): 2,170 passed, 0 failed, 25 ignored (52 test binaries).
- Fast gate, same session, CPUs 12-23, Ghidra comparison on, dist builds: plain int8 `8c154c94` **PASS** (`fast-gate/int8-8c154c94.md`), this branch `54700ad4` **PASS** (`fast-gate/head-54700ad4.md`). No row changed between the two: every correctness row, every native-replay count (Ghidra seeds passed 495 / 479, structured and passed 259 / 232, as int8) and every sweep count are identical. The speed guard reads `same` on all eight binaries in both runs: instructions within -0.04% to +0.04% of the `3a7c67b8` baseline on the branch (-0.08% to +0.04% on int8), peak RSS within -0.9% to +1.5% (int8: -2.7% to +2.0%), run-to-run spread. The fix touches only AVR, which no gate binary is.

## Files

| file | |
|---|---|
| `results.jsonl.gz` | run 1, one record per robustness-4 input (ids 742 and 743 from the rerun) |
| `rerun-742-743-824.jsonl.gz` | the rerun of the two misjudged rows and the IPSW, same binary |
| `comparison-robustness-5.md` | `compare_runs.py` against `../robustness-5` |
| `ext-manifest.json.gz` | the batch 10 manifest (source paths, SHA-256, reasons of every hostile input) |
| `ext-results-8c154c94.jsonl.gz`, `ext-results-54700ad4.jsonl.gz`, `comparison-ext-54700ad4-vs-8c154c94.md` | run 2 before and after the fix |
| `onecall-results-*.jsonl.gz`, `onecall-summary-*.md` | run 3 before and after the fix (`summarize_onecall.py`) |
| `zword-version.txt`, `run-times.txt` | build identities, start and end times with load |

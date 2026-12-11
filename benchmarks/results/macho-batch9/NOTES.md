# Batch 9, Mach-O arm64e track: the regressions of candidate `e2ba425` traced

The independent baseline (`../baseline-e2ba425/NOTES.md`) listed rows on `macho-arm64-BootabilityBrain` and the two Go binaries that were worse at `e2ba425` than at the batch 7 integration (`int7`, `a95527c`). This note reproduces each one, names the commit that caused it and says, from the bytes of the binaries, whether zword got worse.

**Result in one paragraph.** No Mach-O or ARM64 analysis result got worse. Every listed row moved for one of three reasons: (1) `c739691` stopped sweeping 52 jump tables and constant pools as functions, which also changed the gate's random sample and with it every sampled row and the agent-task target; (2) `19ef700` and `2cce8d7` started reading code that only the unwinder or the Go runtime enters (C++/ObjC landing pads, Go panic-recovery epilogues) and report the functions that have such code as partial, where the earlier build called them complete without having looked at that code; (3) three texts carry new, more exact spellings that the native-replay translator did not know. Only (3) needed a fix, and it is in the benchmark translator, not in the engine. Two real gaps were found on the way; both are as old as `a95527c` and are listed under "Not done".

## Conditions

| | |
|---|---|
| Date | 2026-11-24, 18:15 to 19:30 (+07) |
| Builds | `git archive <commit>`, `ZWORD_BUILD_COMMIT=<commit> cargo build --release --locked --offline -j 10` in WSL2 Ubuntu 24.04, pinned to CPUs 20-29. `a95527c` and `e2ba425` built fresh (`~/zword-bench/b9-macho-<commit>`); 23 more commits built in one reused directory for the bisects (`19ef700` does not compile). Windows GNU builds of `a95527c` and `e2ba425` for the dyld-cache controls |
| Sweeps | `zword import`, `sweep-prepare`, `sweep-run --all --workers 1`, one CPU each (`scripts/sweep.py`); per-function status and artifact ids from `sweep-page`, stored diagnostics from `read-decompilation-diagnostics`, graph warnings from `read` |
| Partial causes | `decompile::partial_causes_tests` (the ignored harness) built at each commit, over the same stores: `causes/causes-<commit>-<binary>.txt` |
| Independent evidence | `scripts/machoinfo.py` (load commands, `LC_FUNCTION_STARTS`, symbol table, `__unwind_info`, every direct `B`/`BL` in `__text`), `scripts/lsda.py` (compact-unwind LSDA index and the Itanium call-site and action tables in `__gcc_except_tab`), `scripts/partial_evidence.py` (Go `pclntab` `_func.deferreturn`), `llvm-objdump` 18. Standard library only; none of it calls zword |
| Sample-dependent rows | recomputed on fixed address lists with the gate's own parser (`scripts/m4same.py`, `scripts/alltexts.py` use `m4_quality.analyze_zword`) |

## Before and after, every listed row

| Row | `a95527c` | `e2ba425` | Reproduced here | Verdict |
|---|---:|---:|---|---|
| BootabilityBrain, functions discovered | 13,957 | 13,905 | yes, both | more correct: the 52 are data |
| BootabilityBrain, share with named call targets (gate sample) | 100% (162/162) | 98.19% (163/166) | yes | no change in zword; the sample changed |
| BootabilityBrain, share with call arguments (gate sample) | 100% | 98.19% | yes | same |
| BootabilityBrain, share structured (gate sample) | 47.0% | 45.5% | yes | same |
| BootabilityBrain, text compiles as C (seed 20261119 / 20261120) | 100 / 100 | 99 / 99 | from the gate records | translator fault as old as `a95527c`, exposed by the sample; fixed |
| BootabilityBrain, ran to the end (seed 20261119) | 88 | 87 | from the gate records | follows from the row above and the sample |
| BootabilityBrain, baseline-route `callers` and `xrefs_to` answer in one call on a prepared index | true | false | yes | no change in zword; the gate's target function changed |
| BootabilityBrain, finished without a partial flag | 98.22% (13,709) | 96.17% (13,372) | yes | more correct: 299 functions have unwinder-entered code |
| elf-a64-gofmt, finished without a partial flag | 95.94% (3,052) | 92.30% (2,936) | yes | more correct: 123 functions have a runtime-entered recovery path |
| macho-arm64-gofmt, finished without a partial flag | 96.56% (3,142) | 93.67% (3,048) | yes | same, 117 functions; 23 others turned complete |
| elf-a64-gofmt, text compiles as C (seed 20261119) | 100 | 99 | from the gate records | better text the translator could not read; fixed |
| macho-arm64-gofmt, text compiles as C (seed 20261120) | 100 | 99 | from the gate records | same; fixed (not in the baseline's list) |

## Per-regression table

| # | Regression | Cause commit | Evidence | Loss or more correct | Done |
|---|---|---|---|---|---|
| 1 | 52 functions no longer discovered | `c739691` "Screen Mach-O function starts for verified inline data reads" (parent `0785c52`: 13,957; `c739691`: 13,905, 52 inline-data entries) | All 52 are `LC_FUNCTION_STARTS` rows with no external symbol, no `BL` or `B` to them anywhere in `__text`, and compact-unwind encoding 0. 42 are jump tables of 32-bit offsets read by an `adrp/add/ldrsw/adr/add/br` dispatch; 10 are constant pools (`K256`, `_Rcon`, `_S_Box_Inverse_Zero`, `.Lbswap_mask`, `K_XMM_AR`) read by `adrp/add` and vector loads. Each witness was decoded again outside zword (`evidence/inline-data-52.json`) | More correct. `a95527c` reported 44 of these 52 as *complete* functions, having "decompiled" `udf #0xc; udf #0x338; ...` | Kept. zword lists them with `sweep-inline-data` (original bytes, witness instruction, file offsets) |
| 2 | Named call targets 100% to 98.19%, call arguments 100% to 98.19%, structured 47.0% to 45.5% | `c739691`, through the sample: the gate samples 200 of the functions both tools list (`random.Random(seed).sample`), and with 46 fewer common entries the draw is a different set (4 of 200 shared) | On the old sample both builds score 162/162, 162/162 and 47.0%. On the new sample both score 163/166, 163/166 and 45.5%. Over all 13,905 common functions both builds print 121,627 calls, 118,238 named, 111,892 with arguments; no function has fewer named calls or lost its arguments (`evidence/call-naming-*.json`) | Neither: zword's output is the same | Explained. The three sampled functions without a named call make one call each through an authenticated pointer loaded from a structure (`blraa`/`braa`); the binary holds no name for the target |
| 3 | 299 BootabilityBrain functions turned partial | `19ef700` "Recover detached Mach-O exception cleanup blocks" (parent `67c33bb`: 13,709 complete; `19ef700` does not compile; the next commit `1c718fe`: 13,410) | The 299 are exactly the functions that have an LSDA with landing pads and were complete before: 304 functions have landing pads, 299 complete and 5 partial at `a95527c`, all 304 partial at `e2ba425`. 248 have cleanup pads only, 40 pads with catch or filter actions only, 11 both. Of the 1,277 distinct landing pads 1,084 are not the target of any direct branch: only the unwinder reaches them | More correct. The earlier "complete" text had not decoded the landing-pad code at all | Kept. See "What the partial state means" |
| 4 | 123 (ELF) and 117 (Mach-O) gofmt functions turned partial | `2cce8d7` "Recover verified ARM64 Go panic epilogues" (parent `91c5dea`: 3,052 and 3,160 complete; `2cce8d7`: 2,929 and 3,042) | Every one of the 123 and 117 has a non-zero `deferreturn` in its `pclntab` `_func` record: the address where `runtime.recovery` resumes the function after a recovered panic. 129 (ELF) and 124 (Mach-O) functions have one; 126 and 121 of them are partial at `e2ba425` | More correct, same reason as 3 | Kept |
| 5 | BootabilityBrain text does not compile as C: `0x18d140` (seed 20261119), `0x1c5c00` (seed 20261120) | Not a zword commit. The text is byte-identical at `a95527c`; the functions entered the sample with `c739691` | `use of undeclared identifier 'ACFUFile'` and `'SERestoreInfo'`: the callee is a destructor, `return ACFUFile::~ACFUFile(x0);`, and the translator's callee pattern had no `~`, so it left `ACFUFile::` in the C unit | Translator fault (same pattern at `a95527c`) | Fixed in `benchmarks/replay/native-replay/translate.py` |
| 6 | elf-a64-gofmt `0x18890` (`internal/runtime/maps.memHashAES`) does not compile | `af356c1` "Recover ARM64 AES effects alongside PE AVX register extracts" (parent `0aa12a8`: no `__aarch64_aese` in the text) | `effect argument without a register: __load_lanes_lane_bits8_128(0x2da2c0)`. Before: 236 lines, nearly all of them `__opaque("AArch64 instruction semantics are not modeled", memory)`, which compiled and stopped at the first one. Now: 116 lines with parameters, the AES rounds as `__aarch64_aesmc(__aarch64_aese(a, b))` and the loads | More correct text; the translator read `__aarch64_*` with positional operands as a machine effect | Fixed in the translator: such an operation stops the replay like every value operation outside `zword.h`. The function still does not count as run |
| 7 | macho-arm64-gofmt `0x1000025f0` (`internal/runtime/sys.DITEnabled`) does not compile | `2075dcd` "Recover AArch64 DIT state in native decompilation" (parent `5328da3`: no `dit` in the text) | `use of undeclared identifier 'dit'`. Before: `__opaque(...)` and two unknown registers, partial. Now complete: `*(uint8_t*)(sp + 8) = (uint8_t)(((dit & 0x1000000) >> 0x18) & 1); return dit & 0x1000000;` (`mrs x0, DIT`) | More correct text; the recorder does not capture `PSTATE.DIT` | Fixed in the translator: `dit` is an unknown input, reading it stops the replay |
| 8 | Baseline-route `callers` and `xrefs_to` no longer answer in one call on a prepared index | `c739691`, through the sample: the gate's target function moved from `0x29b910` to `0x1d383c` | `xref-to <index> 0x29b910` returns its one call at both commits. `xref-to <index> 0x1d383c` returns 0 references at both commits. The binary has three `BL 0x1d383c` (`0x1d76b4`, `0x1d7e2c`, `0x1d8780`); all three follow landing pads whose action list is `catch, catch, cleanup, cleanup`, code neither build puts in a function graph. The one-call `callers`/`xrefs` returns all three at both commits, cold and on a prepared store | Neither: same answers at both commits. The earlier "true" was the answer to a different question | Not changed. The gap is real and older than `a95527c`: see "Not done" |
| 9 | 23 macho-arm64-gofmt functions turned complete (not a regression) | 18 at `5ce4e83` "Admit disjoint file-only Mach-O debug segments" (parent `6fe5fbb`: 3,142; `5ce4e83`: 3,160; one of the 18 has a recovery entry and is partial again from `2cce8d7`); the rest with `2075dcd` (+2; +3 on the ELF gofmt, +5 on BootabilityBrain), `af356c1` (+2) and commits between `0617770` and `0aa12a8` (+2) | 17 had "block continuation is unresolved" at an indirect branch as their only diagnostic; 6 had unmodeled instructions | Improvement | - |

The other suspects changed no function count and no complete count on these three binaries (`evidence/scan.txt`, function and complete counts at 25 commits): `b9078ba` (stub witnesses) and `6fe5fbb` (Go dispatch bodies) equal `a95527c`; the PAC-LR commits `015092c`, `884fe05` and `508c556` lie between `73cddf6` and `91c5dea`, which are equal; `9e5c200` (typed LSDA) equals its parent `237896b`; `0617770` equals `c739691`. Between `0617770` and `0aa12a8` (the ARC commits `8ca2969`/`217d339`, the compact sweep commits, `db557fe`) BootabilityBrain's complete count moves by one (13,371 to 13,372) and each gofmt's by two; those commits were not built one by one. No stub or chained-fixup binding lost its name: the whole-binary call counts above are identical at the two ends.

## The 52 addresses

`0x19a58 0x19a98 0x37328 0x38bf4 0x52db4 0x7a1d0 0xb4ebc 0x115810 0x119aa0 0x119ab0 0x119ac0 0x119d80 0x119da0 0x11a340 0x11a360 0x127300 0x12c020 0x135324 0x13ae40 0x13c3ec 0x13c418 0x14b568 0x153eb4 0x154850 0x154cb0 0x15b9a4 0x15ba00 0x15bb24 0x15cb54 0x15cbb0 0x15cc0c 0x15cc7c 0x15cc90 0x15cd00 0x15e4a0 0x1602dc 0x1602f8 0x160320 0x160334 0x160360 0x19bce0 0x1a0350 0x1aba64 0x1acaec 0x1dd94c 0x1ddb30 0x1ddb40 0x1ddb50 0x1f6ff8 0x1f7744 0x1fa754 0x227990`

What found them before: an `LC_FUNCTION_STARTS` row (all 52), plus a local symbol for eight (`K256` twice, `_Constants`/`_Rcon`, `_S_Box_Inverse_Zero`, `_InvShiftRows_RotWord`, `.Lbswap_mask` twice, `K_XMM_AR`). Why not now: an instruction elsewhere reads the bytes as data, and nothing calls, branches to, unwinds or names them as code. Two examples, from `llvm-objdump`:

```
+[BYError _descriptionForErrorCode:]
   196c4: cmp   x16, #0xf            19a58: udf #0xc      <- function start 0x19a58
   196c8: csel  x16, x16, xzr, ls    19a5c: udf #0x338
   196cc: adrp  x17, 0x19000         19a60: udf #0x308
   196d0: add   x17, x17, #0xa58     19a64: udf #0x320
   196d4: ldrsw x16, [x17, x16, lsl #2]
   196d8: adr   x17, 0x196d8
   196dc: add   x16, x17, x16
   196e0: br    x16

_AccelerateCrypto_SHA256_compress_arm64neon
  115914: adrp x3, 0x115000          115810 <K256>: 428a2f98 71374491 b5c0fbcf e9b5dba5
  115920: add  x3, x3, #0x810                       (the SHA-256 round constants)
```

`scripts/residual.py` counts function starts that begin with a `UDF` word, have no unwind encoding and are reached by no direct branch: 44, all swept as functions at `a95527c`, none at `e2ba425`.

The gate row "functions discovered" counts sweep candidates against Borer's indexed functions, so Borer (13,952) now leads it; 46 of the 52 are in Borer's function list. The row measures a count, not whether the entries are functions.

## What the partial state means

Before `19ef700` a function with landing pads was swept from its entry only. The code the unwinder enters (destructor calls and `_Unwind_Resume`, `catch` bodies, `__cxa_end_catch`) was not decoded, did not appear in the text, and the function was reported complete. From `19ef700` on, action-zero landing pads are decoded as detached blocks kept with the graph (`exception_cleanup`), with the LSDA rows and their file offsets as evidence, their direct references are indexed (`73cddf6`), and their machine effects are persisted as traces under symbolic landing registers. The function is partial because the pseudocode still does not contain these paths: "Mach-O exception cleanup entry state is unmodeled" (264 partial graphs) and "Mach-O exception catch and filter actions are unmodeled" (51), with "source IR coverage is partial" as the function's diagnostic (300 functions have only that one). Go is the same shape: the epilogue at `deferreturn` is entered by `runtime.recovery` with a state the function did not set up ("Go panic recovery entry state is unmodeled").

This is not the Windows case, where a handler that could be proved was rejected by a narrow proof. Here the state reports code the reader does not get in the text. Making these functions complete needs the landing-pad and recovery entries modelled and printed (see "Not done"), not a wider proof.

Partial functions by diagnostic, from the harness (`causes/`):

| | BootabilityBrain | | elf gofmt | | macho gofmt | |
|---|---:|---:|---:|---:|---:|---:|
| | `a95527c` | `e2ba425` | `a95527c` | `e2ba425` | `a95527c` | `e2ba425` |
| Partial functions | 248 | 533 | 129 | 245 | 112 | 206 |
| ...of the 52 addresses that are no longer swept | 8 | - | - | - | - | - |
| turned partial (unwinder- or runtime-entered code) | | 299 | | 123 | | 117 |
| turned complete | | 6 | | 7 | | 23 |

`causes/turned-partial-by-cause.txt` groups every function that turned partial by its stored diagnostics and graph warnings; `evidence/status-changes-<binary>.json` lists the addresses.

## The two agent lookups

The gate takes the first sampled function that fits (30 to 120 instructions, 4 or more blocks, a caller) as its target. With the old sample that was `0x29b910` (`RoseRestoreHost::init.cold.1`, one caller); with the new one it is `0x1d383c` (`SERestoreInfo::SEException::CreateCFError`, three callers, each in a `catch` handler).

| Query | `a95527c` | `e2ba425` |
|---|---|---|
| `xref-build`, then `xref-to <index> 0x29b910` | 1 reference (`0x1c0f48`), correct | 1 reference, correct |
| `xref-build`, then `xref-to <index> 0x1d383c` | 0 references (index status partial) | 0 references (index status partial) |
| `zword callers <path> 0x1d383c`, cold and on a prepared store | `_SEUpdaterGetTags 0x1d76b4`, `_SEUpdaterCreateRequest 0x1d7e2c`, `_SEUpdaterCopyFirmware 0x1d8780` | the same three |

So the earlier one-call answer was not wrong and is still given; the new target asks about callers that the graph-built index has never covered. What an agent needs instead is the one-call `callers` or `xrefs` (CLI or MCP), which scans the image and answers in one call at both commits.

## Control binaries from the dyld shared cache

`libdispatch.dylib` and `libobjc.A.dylib` of the arm64e cache at `<inputs>\apple-work\dsc` (84 files, 7.0 GB), Windows GNU builds, `zword dyld-cache <cache> select --image <name>` then the same sweep. zword cannot sweep an image in place: `select` imports the main cache, every subcache and the `.symbols` file into the store. The one import cost 15.2 s of wall time and 7.0 GB in the store (a copy; the files' link count did not change). Both builds then used that one store, where `select` takes 0.2 to 0.5 s. Sweeps: 3.7 and 1.9 s (`a95527c`), 3.2 and 1.9 s (`e2ba425`), one worker.

| | libdispatch.dylib | | libobjc.A.dylib | |
|---|---:|---:|---:|---:|
| | `a95527c` | `e2ba425` | `a95527c` | `e2ba425` |
| Functions discovered | 1,381 | 1,377 | 869 | 869 |
| Complete | 877 (63.50%) | 873 (63.40%) | 531 (61.10%) | 531 (61.10%) |
| Partial | 504 | 504 | 338 | 338 |
| Functions with calls | 1,024 | 1,024 | 673 | 673 |
| ...with a named call | 998 (97.46%) | 998 (97.46%) | 663 (98.51%) | 663 (98.51%) |
| Calls, named calls | 6,474 / 6,024 | 6,474 / 6,024 | 4,742 / 4,519 | 4,742 / 4,519 |

The same pattern: call naming is identical, and the four libdispatch entries that are gone are jump tables that `a95527c` swept as complete functions (`0x1aef710a0`, `0x1aef710b0`, `0x1aef710cc`, `0x1aef710e8`; offsets `0x3c 0xc 0x18 0x20 ...`, each read by an `adrp/add` dispatch; the raw bytes were read from `dyld_shared_cache_arm64e.11` at the recorded file offsets by `scripts/dsc_inline.py`). Neither image gained a partial function: their partial counts were already high for other reasons, and this track did not examine those.

## What changed in the repository

`benchmarks/replay/native-replay/translate.py` (and three tests in `test_native_replay.py`, 66 pass):

- a callee name may contain `~` (C++ destructors);
- a `__aarch64_*`/`__x86_*` operation whose operands are all positional is a value operation that stops the replay (`zr_stop("intrinsic ...")`); one with register-keyed operands is a machine effect as before; a mix is still a translation error;
- on AArch64 the free identifier `dit` is an unknown input.

No Rust source changed, so no sweep profile, store format or analyzer version changed. The translator is part of the native-replay producer, so cached competitor replay results are refused once and replayed again from the cached texts.

## Fast gate on the result

`benchmarks/replay/fast_gate.sh` on `fb50fac` (this branch's translator commit; the Rust source equals `e2ba425`), `FAST_CPUS=20-29`, `FAST_GHIDRA=0`, 73 jobs, 137.5 s, 19:09 to 19:11, load average 8.7 to 13.9 from the batch's other tracks. Verdict `FAIL`, as in the baseline: the PE partial rows, the rows explained above and the peak-RSS guard are untouched by this track. `fast-gate-summary.md` and `.json` are next to this note; `scripts/gatecmp.py` and `scripts/gatefacts.py` compare them with `../baseline-e2ba425/fast-gate-summary.json`.

Against the baseline run, of the 283 Borer-gate rows two non-timing rows changed, both for the better; no row is worse:

| Row | baseline run of `e2ba425` | this run |
|---|---:|---:|
| elf-a64-gofmt, functions whose text compiles as C | 99 | 100 |
| BootabilityBrain, functions whose text compiles as C | 99 | 100 |

Facts that changed between the two runs (seed 20261120 is reported as facts, not rows): `compiled` is 100 again on BootabilityBrain (both seeds), elf-a64-gofmt (seed 20261119) and macho-arm64-gofmt (seed 20261120); on BootabilityBrain seed 20261120 `ran` went from 87 to 88 and `passed` from 72 to 73 (the destructor function runs and passes). Native replay over the eight binaries: 594 / 597 passing (baseline 594 / 596), structured and passing 415 / 410 (baseline 415 / 410). The two regressed facts of the baseline (`callers` and `xrefs_to` on the baseline route) are still listed; row 8 explains them. The Ghidra section was not run.

Speed guard, same engine as the baseline run: instructions within 0.05% on every binary (BootabilityBrain 91,861,542,103 and 91,876,251,599; +0.016%), peak RSS between -1.95% (tar) and +1.63% (shell32, 101,260 and 102,912 KiB), which is the guard's run-to-run spread. Its `REGRESSED` statuses against the `3d3c83b` baseline are the baseline run's.

## Tests

- Linux (WSL, `cargo test --release --locked --offline -j 10 --no-fail-fast`, CPUs 20-29) on `fb50fac`: **1,747 passed, 0 failed, 22 ignored**, the baseline's numbers.
- Windows GNU (`cargo +stable-x86_64-pc-windows-gnu test --release --locked --offline -j 10 --no-fail-fast`, affinity `3FF00000`) on `fb50fac`: **1,732 passed, 3 failed, 20 ignored**. The three fail again when run alone, twice: `capsule::draft::tests::bootstrap_policy_is_visible_only_inside_the_live_private_draft` and `zword-mcp tests::artifact_byte_pages_read_only_verified_snapshots` ("Access is denied. (os error 5)"), and `sweep::complete::tests::damaged_pending_spool_falls_back_to_checked_export` ("expected one pending spool before releasing the gap"). This branch changes no Rust file, so the same source fails at `e2ba425`; the tests belong to the capsule, sweep and MCP code of the other tracks.
- `python3 -m unittest test_native_replay`: 66 pass (three new).
- `cargo fmt`: nothing to format, no Rust file changed.

## Not done

- **References from `catch` handlers in the graph-built index.** Landing pads with catch or filter actions are still not decoded (`src/analysis/macho_cleanup.rs` seeds the detached traversal with action-zero pads only), so `xref-build`/`xref-to` and the function graph miss every call made from a C++ or Objective-C `catch` body: 51 functions in BootabilityBrain. Seeding the traversal with those pads too is a small change in the analysis, but it changes stored graphs and therefore needs a new Mach-O ARM64 sweep profile and analyzer version in `src/sweep.rs` and `src/store.rs`, files that belong to the sweep and store track of this batch. It was left for the integration.
- **Complete pseudocode for functions with landing pads or a Go recovery entry.** 304 functions of BootabilityBrain and about 125 of each gofmt would be complete again, honestly, if the pseudocode printed these paths from a modelled entry state (Itanium ABI: `x0` the exception object, `x1` the selector, callee-saved registers and the frame as at the call site, under the verified `__gxx_personality_v0`/`__objc_personality_v0`; Go: the frame as `runtime.recovery` leaves it). The traces and evidence are stored already; the IR, SSA and structuring have one entry per function.
- **Names for calls through authenticated pointers.** 209 of BootabilityBrain's 11,584 functions with calls have no named call (98.196%, at both commits). The sampled three load the pointer from a heap structure, so there is nothing to name; the share that are virtual calls through a known vtable was not measured.
- The native replay does not implement AES rounds or record `PSTATE.DIT`, so the two Go functions compile and stop instead of running.
- The partial counts of the two dyld-cache images (36.6% and 38.9%) were not analysed.
- Peak RSS rose between `0617770` (53,332 KiB on BootabilityBrain's sweep) and `0aa12a8` (61,468 KiB); that belongs to the memory track and was not bisected further here.

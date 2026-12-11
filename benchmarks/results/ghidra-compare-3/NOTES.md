# zword versus Ghidra 12.2 (and Borer), third run: int8 `3a7c67b8`, dist build

Goal 1 (owner decision of 2026-11-25): zword wins or ties against Ghidra, radare2/rizin and angr on the eight gate binaries, with Ghidra's decompiler as the correctness bar on the native replay test. This directory is the Ghidra half; radare2, rizin, angr, GhidraMCP and RetDec are in [`../mainstream-compare-3`](../mainstream-compare-3/NOTES.md). Borer is information only.

Generated tables: [`summary.md`](summary.md), `summary.json`, raw records under `raw/`, run logs under `logs/`. Harness: [`../../replay/ghidra-compare`](../../replay/ghidra-compare/README.md), unchanged.

## Result

Tally of all 432 rows: **zword 341**, tie (zword, Borer, Ghidra) 49, tie (zword, Borer) 18, **Ghidra 8**, Borer 6, tie (zword, Ghidra) 6, n/a 4. (ghidra-compare-2: zword 327, Ghidra 22.) Updated by the batch 12 losses track ([`../losses-batch12`](../losses-batch12/NOTES.md)). zword now answers `find_by_string` on macho gofmt, so that row moved from tie (Borer, Ghidra) to a three-way tie. The section "Batch 12 update" below has the details.

**Native replay, the correctness bar.** Functions whose compiled pseudocode agrees with the original machine code on every generated input, 100 sampled per binary and seed:

| binary | seed 20261119 zword / Ghidra / Borer | seed 20261120 zword / Ghidra / Borer |
| --- | --- | --- |
| notepad | **88** / 77 / 65 | **87** / 76 / 57 |
| tar | **81** / 73 / 56 | **82** / 76 / 63 |
| macho gofmt | **77** / 40 / 66 | **81** / 36 / 64 |
| elf gofmt | **73** / 53 / 55 | **75** / 44 / 55 |
| ntdll | **72** / 62 / 55 | **60** / 56 / 44 |
| python3.12 | **55** / 53 / 51 | **57** / 55 / 46 |
| BootabilityBrain | **75** / 62 / 52 | **73** / 63 / 59 |
| shell32 | **85** / 75 / 65 | **82** / 73 / 65 |
| **all eight** | **606** / 495 / 465 | **597** / 479 / 453 |

zword passes more functions than Ghidra on all 16 binary-seed rows (ghidra-compare-2 had one tie). Every function compiles for zword (800 of 800 per seed).

**Speed and memory** (zword dist build, Ghidra's fastest of three analysis configurations): whole-binary CPU zword 0.48 to 20.1 s against Ghidra 33 to 978 s (28 to 113 times less; python3.12 13.4 s against 978 s); peak RSS 26 to 56 MiB against 0.58 to 2.99 GiB; first answer from a cold start 35 to 152 ms against 4.8 to 9.4 s (Ghidra without auto-analysis); repeat answer in a new process 8.7 to 24.6 ms against 3.8 to 4.5 s; live read 0.1 to 0.2 ms against 17 to 84 ms.

## Every row zword does not win alone

Rows where zword loses (Ghidra or Borer ahead):

| # | binary | row | zword | Ghidra | Borer | cause |
| ---: | --- | --- | ---: | ---: | ---: | --- |
| 1 | macho-arm64-gofmt | functions found | 3,254 | **3,321** | 3,252 | different discovery rules. Batch 12 checked every entry against the file's own tables. Ghidra's 70 extra entries are 67 starts 6 bytes into the 12-byte `__symbol_stub1` stubs (Ghidra follows the section's `reserved2 = 6`, so half its stub thunks start mid-instruction) and 3 NOPs after `bl runtime.throw`. No real function is missing ([`../losses-batch12`](../losses-batch12/NOTES.md)) |
| 2 | macho-arm64-gofmt | functions decompiled | 3,254 | **3,321** | 3,252 | follows row 1 (every tool decompiled everything it found) |
| 3 | macho-arm64-BootabilityBrain | functions found | 13,905 | **14,228** | 13,952 | as row 1. Ghidra's list holds all of zword's starts. Its 323 extra entries are 186 synthetic external thunks with no bytes in the file, 124 points inside zword's functions (121 just after a `pacibsp` that starts the function; 3 shrink-wrapped prologues), and 13 entries in `__TEXT,__const` data. No real function is missing (`../losses-batch12`) |
| 4 | macho-arm64-BootabilityBrain | functions decompiled | 13,905 | **14,228** | 13,952 | follows row 3 |
| 5 | elf-x64-tar | share with named call targets (metric 4) | 84.4% | **86.3%** | 83.8% | corrected cause (batch 12): in 5 functions Ghidra's only named call is the stack-canary failure call `__stack_chk_fail`. zword does not print the canary check at all, and says so in each function's `assumes` line. In 1 more function, the harness parses a Ghidra cast `undefined1 (*)[16]` as a call. No call target that zword prints as `sub_<hex>` has a name in the file's tables (`../losses-batch12`) |
| 6 | elf-x64-python3.12 | share with named call targets | 89.1% | **89.8%** | 88.4% | 1 hidden canary check, as in row 5. In 2 more functions (`endbr64; jmp`), Ghidra prints the body of the jump target (with `_Py_Dealloc`), while zword prints the thunk itself as a tail call to an unnamed body |
| 7 | pe-x64-ntdll.dll | seed 20261120: functions whose text ran to the end on an input | 62 | **63** | 53 | Ghidra's extra function ran but did not agree; on passing zword leads 60 to 56 |
| 9 | elf-x64-tar | agent task `xrefs_to`, live wall per call | 0.2 ms | **0.1 ms** | 0.4 ms | Ghidra answers from in-memory tables over a one-line stdin protocol; zword answers a full JSON-RPC MCP request. Below 0.1 ms difference, within run-to-run noise |
| 10 | pe-x64-notepad.exe | agent task `decompile`, CLI cold wall | 58.6 ms | 181 s | **54.7 ms** | Borer ahead by 3.9 ms on a cold store (zword creates its store and analyses the function; Borer decompiles directly). Ghidra's cold figure includes its default auto-analysis |
| 11 | elf-x64-tar, ntdll, macho-arm64-gofmt | metric 4 median lines per instruction | 0.576, 0.583, 0.660 | 0.606, 0.707, 0.976 | **0.562, 0.571, 0.657** | Borer prints slightly fewer lines; zword is ahead of Ghidra on all three |
| 12 | elf-a64-gofmt, BootabilityBrain | metric 4 share with named call targets | 99.4%, 96.5% | 17.7%, 89.7% | **99.5%, 100.0%** | Borer ahead; zword ahead of Ghidra |

Rows where zword ties Ghidra for first: 48 three-way ties (mostly agent-task correctness, 100% shares and "share decompiled without timeout/failure") and 6 two-way ties (functions whose text compiles, 100 of 100 for both, on five binary-seed rows; notepad seed 20261119 "text ran to the end", 88 each).

Against goal 1 for Ghidra: zword wins or ties every row except rows 1 to 7 and 9. Rows 1 to 4 are discovery counts under different rules; they are not about the correctness of the same functions. Rows 5 and 6 come from the hidden canary check and from Ghidra decompiling a thunk's target. Row 7 is not a passing count. Row 9 is a live-latency difference of under 0.1 ms. Row 8, the `find_by_string` gap, is closed (below).

## Conditions

| | |
|---|---|
| zword | int8 `3a7c67b8`, dist profile (`cargo build --profile dist --locked --offline`, fat LTO, one codegen unit), `zword` `d1ad7214…98e8`, `zword-mcp` `bd9a72bd…9f3f`. The correctness steps (Ghidra texts, quality, replay) ran first against int8 `fb0e8f47`'s gate; the `3a7c67b8` gate reproduces that gate's targets, samples, inventories, metric 4 texts, replay texts and verdicts byte for byte (`../borer-compare-batch11/NOTES.md`, "Same output"). Every zword timing row is of `3a7c67b8` |
| Ghidra | 12.2 PUBLIC build 20261016, zip `2c2cd776…be67`, Temurin 25.0.5.1+2 `760f91b2…62c0`; trees checked file by file against the archives at seeding (5,324 files, 399 JDK entries, no mismatch) |
| Borer | v0.3.0 `7c160f4d…cf6a` |
| Configuration | as in ghidra-compare-1 and -2 (README "Configuration, chosen in Ghidra's favour"): JVM started directly, `-Xmx4G`/`-Xmx8G` by size, default decompiler options and 30 s timeout, `-XX:TieredStopAtLevel=1` for one-request processes; speed rows take the fastest of default, speed-tuned and fast analysis |
| Ghidra correctness steps | 2026-11-25 21:38 to 23:21 +07: `ghidra_m1` (default analysis, which also answers the cold agent tasks) in three parallel groups pinned to CPUs 18 (python3.12), 20 (shell32) and 22 (the other six, one after another); then `ghidra_texts`, `quality`, `replay`, `ghidra_agent` per group. Load average 4 to 14 (this track's gate and mainstream runs on other CPUs). The default runs are therefore not single-job timings; they feed only the "default" figure in the speed rows' notes, and the fast or tuned configuration was faster on every binary |
| Timed steps | 2026-11-26 00:52 to 02:28 +07, one at a time, every measured process pinned to CPU 16 (SMT sibling 17 idle), driver on CPU 18: `peers_m1`, `peers_first`, `peers_warm`, `peers_agent` (zword and Borer through the same sandbox), `ghidra_first`, `ghidra_warm`, `ghidra_agent`, `ghidra_fast` (all eight), `ghidra_tuned` (the six binaries where tuned was fastest in ghidra-compare-2; on python3.12 and shell32 the fast configuration was 5 and 1.1 times faster there, and it ran here). Medians of 3 (`GC_ROUNDS`), one run per whole-binary configuration |
| Load average (1 min) | 3.8 to 5.1 before each timed step (`logs/timed-load.log`, with the busiest processes). All of it was this track's own mainstream comparison: GhidraMCP, angr and RetDec pinned to CPUs 24 and 26. The integrator confirmed no other engine track was running |
| Not reused | Unlike ghidra-compare-2, no Ghidra run was taken over from an earlier comparison: every sample, target, name and string changed with the hash-ranked samples (`10682c5`), so the default runs' argv differ, and all three configurations were run again |

## Competitor cache

`ghidra_cache.py seed` (harness `566237c2` of this branch, `--m1-harness-src` `a56fe5ed` and `566237c2`, read from a git bundle of this branch): all checks pass; stored `ghidra_m1.counts` 8, `ghidra_texts` 2,989, `ghidra_m6` 47, `peers_m1.borer` 8; none refused (`logs/ghidra-seed-report.json`). The fast gate compares Ghidra rows again (`../../replay/fast-gate`, default baseline now this directory).

## Not like for like, or limited

Everything in ghidra-compare-1 and -2 "Limits" still applies: Ghidra's cold rows are read inside the metric 1 default process (one measurement); live rows use different transports (zword and Borer: JSON-RPC MCP over stdio; Ghidra: one line per request on stdin); zword's and Borer's agent-task correctness is the gate's verdict for the same build. In addition, Ghidra's three whole-binary configurations ran under different conditions (default in parallel, fast and tuned one at a time on CPU 16); the speed rows take the fastest, which was the one-at-a-time fast or tuned run on every binary.

## Batch 12 update: `find_by_string` on macho gofmt (row 8 closed)

The batch 12 losses track ([`../losses-batch12`](../losses-batch12/NOTES.md)) changed `find_string`. It now finds text anywhere inside a long string run, not only in the first 256 bytes the index stores. It also follows one and two levels of data pointers to the functions that use the match.

For `allowmultiple`:
- the answer is the piece at `0x100128883`, 10,339 bytes into a 19,491-byte Go blob;
- the pointer chain runs from the `internal/godebugs.All` table slot `0x100290830` through the slice header `0x10028ca30`;
- it lists `runtime.initMetrics` (`0x100020050`) and `internal/godebug.lookup` (`0x1000ffdf0`), the same two functions Ghidra lists.

Rerun:
- `compare.py peers_m1 peers_agent` with `GC_ONLY=macho-arm64-gofmt`, then `summarize.py` over all eight binaries.
- Build: dist build of `e03e7e3f` (`zword` `4754e0b6…6792`, `zword-mcp` `6d73e23a…f280`).
- `GC_GATE` is the Borer gate rerun of the same binary (`../borer-compare-batch11`, "Batch 12 update").
- Conditions:
  - 2026-11-26 05:44 to 05:45 +07;
  - `GC_CPU=4`, one of this track's CPUs, where the published run used CPU 16;
  - load average 0.5 to 1.4.
- The rerun replaced only `raw/peers-m6/macho-arm64-gofmt.json`. The other binaries' records and every Ghidra measurement are unchanged.

Results:
- Row 8 is now a three-way tie.
- `find_by_string` CLI warm went from 9.9 to 13.4 ms, and cold from 121.2 to 130.0 ms. The new call reads the binary's 14 long runs (55 KB) and scans its data for pointer slots.
- zword's other five agent-task timing rows on macho gofmt moved by at most 14 ms, all within run-to-run spread on a different CPU.
- Every other row is unchanged.
- The notes column of the agent rows now names the rerun gate.

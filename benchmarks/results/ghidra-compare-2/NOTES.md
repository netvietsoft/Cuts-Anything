# zword versus Borer versus Ghidra, second run (zword int6 at bbf46c8)

The generated tables are in [`summary.md`](summary.md), with the raw JSON in `summary.json` and `raw/`. The harness is [`benchmarks/replay/ghidra-compare`](../../replay/ghidra-compare/README.md) on branch `ghidra6`: the first run's harness (3fa7bdd) merged onto int6 at bbf46c8, with int6's versions of the shared harness files. The first run is [`../ghidra-compare-1`](../ghidra-compare-1/NOTES.md).

## Conditions

| | |
|---|---|
| Date | 2026-11-21, 08:45 to 12:20 (+07) |
| zword | int6 at `bbf46c8` (batch 6 merged and repaired). Built in WSL Ubuntu 24.04 from `git archive bbf46c8` (tar SHA-256 `82a85224…2020`, the same bytes as a fresh archive) with `ZWORD_BUILD_COMMIT=bbf46c8 cargo build --release --locked --offline`, 08:39 to 08:41 on CPUs 16-23 (`logs/build.log`). `zword` SHA-256 `841f4b49…0e37`, `zword-mcp` `05f863f1…2c3282`; both report `commit bbf46c8` |
| Borer | v0.3.0, SHA-256 `7c160f4d…cf6a` (unchanged) |
| Ghidra | 12.2 PUBLIC build 20261016 with Temurin 25.0.5.1+2, the first run's sandboxed tree under `~/zword-bench/peers/ghidra-official`. Zip `2c2cd776…be67` and JDK `760f91b2…62c0` checked against the published hashes again, and the installed trees checked file by file against the archives (5,324 files, 399 JDK entries, no mismatch; `raw/reuse.json`) |
| Ghidra configuration | as in the first run, including the reviewer's tuning in Ghidra's favour: JVM started directly (no LaunchSupport), `-Xmx4G`/`-Xmx8G` by size, default decompiler options and 30 s timeout, speed rows take the fastest of default, speed-tuned and fast analysis, `-XX:TieredStopAtLevel=1` for one-request processes |
| Gate | the int6 Borer gate (`run_gate.sh`, all steps) run for this build first, `BENCH_CPU=28`, 08:45 to 09:27, load 5.8 at start and 17.3 at the end (`logs/gate.log`; summary, manifest, targets and agent verdicts in `gate-bbf46c8/`). Its targets, samples, inventories, metric 4 texts and agent verdicts are this comparison's inputs |
| Samples | the same as the first run: the metric 4 sample (200 per binary), both replay samples (seeds 20261119 and 20261120, 100 functions each) and every agent-task target address, name and string are identical to batch 4's (checked; only zword's own result hashes in `targets.json` differ) |
| CPU | every measured process of all three tools pinned to CPU 28 (`taskset` inside the common bwrap wrapper, timer inside the sandbox), one at a time. CPU 29, its SMT sibling, was left idle. Other agents' work ran on CPUs 0-23 and 30 throughout (CPUs 14, 16-23 and 30 at 100% during the run) |
| Driver | the Python driver (not measured) ran on CPUs 20-23 in parts a and b and on CPUs 24-27 in part c; see "Live rows" below |
| Load average (1 min) | gate 5.8 → 17.3; comparison part a 17.4 (09:27) → 17.5 (10:26), part b 16.6 (10:28) → 15.4 (11:56), part c 12.3 (11:58) → 7.4 (12:19). The first run had 6 to 30 |
| Repeats | as before: 3 runs (plus one unrecorded warm-up for the first-answer and warm-read routes), median; Ghidra whole binary one run per configuration |
| Commands | `logs/queue.sh` (part a), `logs/queue-b.sh`, `logs/queue-c.sh`, `logs/queue-d.sh`; all output in `logs/queue.log` |

## What was run again and what was reused

Rerun in this session: the gate; zword and Borer on every axis (whole binary, first answer, warm read, agent tasks, quality, replay); Ghidra's fast whole-binary configuration, first answer, warm read (CLI and live), agent tasks (CLI and live), and the export of Ghidra's texts and sidecars for every sampled entry.

Reused from the first run: Ghidra's whole-binary runs with default and with speed-tuned analysis (16 records, `raw/ghidra-m1/*.default.json`, `*.tuned.json`) and the saved default-analysis projects they produced. `compare.py reuse` copied them only after these checks passed (`raw/reuse.json`, 10:28):

- the corpus files' SHA-256 equal the first run's manifest;
- the Ghidra zip and the JDK tarball equal the first run's and the published hashes; the installed trees equal the archives file by file;
- the JVM arguments, heap sizes and analyzer lists recorded then equal this harness's;
- each reused run's recorded process argv equals the argv this harness builds now (same target address, name and string from this build's gate).

Ghidra's texts were then exported again from those projects with the current scripts (`texts_identical`, `raw/ghidra-texts-identical.json`): all 2,993 records of all eight binaries are byte-identical to the first run's export (C text and sidecar) except the decompiler's own timing field `decompile_ms`. So metric 4 and metric 5 for Ghidra read the same Ghidra output as the first run.

One limit of the proof: the ZwBench.java revision that ran the reused default and tuned processes is not recorded. Every committed revision (6e65485 to 3fa7bdd) has the same analysis, per-function decompile loop and inventory; later revisions changed only the sidecar type export and the `find_function_by_name`/`find_by_string` answers. The cold agent-task answers read from the reused default runs are therefore from the older script (they feed only the "CLI cold wall" rows; correctness uses the rerun CLI warm answers).

The reused default and tuned runs were measured on 2026-11-20 at a lower load than today's runs. Where one of them is Ghidra's fastest configuration (tar, both gofmt, ntdll, BootabilityBrain: tuned), Ghidra's speed row is from that day and zword's from today, which can only favour Ghidra.

## Harness changes for this run

- **zword and Borer follow the int6 gate's rules exactly.** In the first run Ghidra's function listing joined every tool's trapped entries. On this branch it joins only Ghidra's own original run (`replay.py`, `ghidra_original` in each record when it differs). Result: zword's and Borer's replay counts in this run equal this build's gate on all 16 binary-seed rows (table "this run against the int6 bbf46c8 gate" in `summary.md`), and they also equal the official int6 gate run of the same commit by another job (`~/zword-bench/results/borer-compare-batch6`, CPU 12): zword 592 and 596, Borer 450 and 437. Metric 4's zword and Borer shares, re-parsed by this harness, equal the gate's on every binary (`reparse_matches_gate`).
- **Metric 4 call rule 2 for Ghidra.** int6 counts calls with rule 2 (one parser and vocabulary; operations spelled as calls are not calls). The first run counted Ghidra under rule 1, where p-code helpers (`CONCAT44`, `SUB84`, ...) and user ops (`LOCK`, ...) counted as named calls. `m4_quality.c_calls_ghidra` applies rule 2 to Ghidra: `FUN_`/`thunk_FUN_`/`func_0x` are calls without a name, Ghidra's p-code helpers and the sidecar's user ops are operations. zword's and Borer's vocabulary is unchanged (`ANONYMOUS` is int6's again; tested in `test_m4_quality.py`). Ghidra's rule 1 fields are kept and equal the first run's. Effect on Ghidra's "named call targets" share (rule 2 / rule 1): notepad 71.1 / 82.8, tar 86.6 / 85.3, macho gofmt 98.8 / 100, elf gofmt 17.1 / 43.3, ntdll 57.4 / 83.9, python3.12 83.7 / 83.8, BootabilityBrain 92.5 / 100, shell32 37.2 / 45.6. "Call arguments" moved both ways (ntdll 71.6 / 91.3, macho gofmt 91.9 / 68.9).
- **Review correction to rule 2 for Ghidra (after the run).** The first version of `c_calls_ghidra` read two of Ghidra's spellings as something else, both against Ghidra. (1) A cast to one of Ghidra's own type names, `(uint)(x)`, `(undefined8 *)(p + 8)`, `(ulong)(ushort)a`, `(undefined1 [16])(v)`, `(ID)(...)`, was counted as a call through an expression, with arguments: the parser knows C's type words (`uint64_t`), which zword and Borer print, but not Ghidra's. (2) A call whose argument list Ghidra wraps onto the next line lost its callee (`uVar3 = _UARPSuperBinaryGetInternalPayloadMetaData` / `(param_1,...);`), because the parser reads one line at a time and zword and Borer never wrap. `ghidra_uncast` and `ghidra_statements` now remove Ghidra's casts (its built-in type names, the types the function and its sidecar declare, and any parenthesised name followed by `*` or `[n]`) and join wrapped statements before the same parser runs (tests in `test_m4_quality.py`). Only Ghidra's call counts changed; zword's and Borer's are untouched and still equal the gate. The shares above are the corrected ones. Before the correction they read: named calls notepad 68.5, tar 83.4, macho gofmt 94.0, elf gofmt 16.0, ntdll 47.6, python3.12 77.5, BootabilityBrain 85.0, shell32 34.5; call arguments notepad 96.2, tar 89.1, macho gofmt 98.4, elf gofmt 99.5, ntdll 77.0, python3.12 89.8, BootabilityBrain 96.2, shell32 91.4 (the casts with an expression inside had inflated it). Three rows changed winner: notepad "call arguments" (Ghidra to zword) and tar and python3.12 "named call targets" (Borer and zword to Ghidra). Ghidra still prints `(*pcVar1)()` after `swi(0x2e)` in ntdll's system-call stubs; that is a call in its text and counts as an unnamed one.
- `compare.py`: the gate under test is a parameter (`GC_GATE`); `reuse` and `texts_identical` as above; the replay can capture zword's and Borer's texts itself. Fixed during the run: `reuse` first skipped copying the projects because the argv check had already created the home directory, so the first warm and agent attempt found no project; both steps were rerun after the fix (`369bc2e`).
- Tests after the port (WSL): `test_m4_quality`, `test_manifest`, `test_summarize` (38 tests) and `test_native_replay` (56 tests) pass.

## Live rows

Parts a and b pinned the Python driver to CPUs 20-23, which another benchmark kept at 100%. A reply from a live server then waited about 4 ms for the driver to be scheduled: zword's and Borer's live rows read 3.6 to 4.9 ms, against 0.4 to 0.5 ms (zword) in the first run. A check with the driver on idle CPUs 24-27 gave zword 0.5 ms, Borer 0.7 ms and Ghidra 2.4 ms for the same calls, against 4.0, 0.7 and 4.5 ms with the driver on 20-23 (a diagnostic run, not kept). Part c reran every step with live calls (Ghidra warm and agent, zword and Borer warm and agent) with the driver on CPUs 24-27; the tables use part c. Rows timed inside the sandbox (whole binary, first answer, CLI warm, CLI agent tasks) are not affected by where the driver runs, and part c's CLI values agree with part b's within the run-to-run spread.

## Tally

Rows: zword 327, tie (zword, Borer, Ghidra) 53, Ghidra 22, tie (zword, Borer) 14, tie (zword, Ghidra) 8, Borer 4, n/a 4 (432 rows). Before the review correction of Ghidra's call counting (above): Ghidra 21, Borer 5.

First run (after its review): zword 300, tie (all three) 54, Borer 29, Ghidra 26, tie (zword, Borer) 12, tie (zword, Ghidra) 6, n/a 4, tie (Borer, Ghidra) 1.

## Native replay, functions passing (every input agrees)

| seed | binary | zword | Borer | Ghidra | first run zword / Borer / Ghidra |
| --- | --- | ---: | ---: | ---: | --- |
| 20261119 | pe-x64-notepad.exe | 85 | 64 | 76 | 83 / 64 / 76 |
| 20261119 | elf-x64-tar | 77 | 58 | 70 | 75 / 58 / 70 |
| 20261119 | macho-arm64-gofmt | 71 | 50 | 24 | 48 / 50 / 24 |
| 20261119 | elf-a64-gofmt | 72 | 51 | 40 | 55 / 51 / 40 |
| 20261119 | pe-x64-ntdll.dll | 68 | 40 | 61 | 65 / 40 / 61 |
| 20261119 | elf-x64-python3.12 | 62 | 53 | 57 | 62 / 53 / 57 |
| 20261119 | macho-arm64-BootabilityBrain | 75 | 66 | 68 | 75 / 66 / 68 |
| 20261119 | pe-x64-shell32.dll | 82 | 68 | 75 | 80 / 68 / 75 |
| 20261119 | **total** | **592** | **450** | **471** | 543 / 450 / 471 |
| 20261120 | pe-x64-notepad.exe | 90 | 65 | 84 | 86 / 65 / 84 |
| 20261120 | elf-x64-tar | 82 | 57 | 73 | 80 / 56 / 72 |
| 20261120 | macho-arm64-gofmt | 70 | 55 | 33 | 53 / 55 / 33 |
| 20261120 | elf-a64-gofmt | 72 | 48 | 45 | 55 / 48 / 45 |
| 20261120 | pe-x64-ntdll.dll | 72 | 45 | 69 | 69 / 45 / 68 |
| 20261120 | elf-x64-python3.12 | 51 | 44 | 51 | 47 / 43 / 51 |
| 20261120 | macho-arm64-BootabilityBrain | 74 | 59 | 65 | 74 / 58 / 64 |
| 20261120 | pe-x64-shell32.dll | 85 | 64 | 80 | 84 / 64 / 80 |
| 20261120 | **total** | **596** | **437** | **500** | 548 / 434 / 497 |

Structured and passing: zword 403 / 398, Borer 259 / 253, Ghidra 258 / 259 (first run 341 / 329, 263 / 250, 258 / 259). Compiled: zword 800 / 800, Borer 739 / 728, Ghidra 759 / 766.

zword is first on 15 of the 16 binary-seed rows and ties Ghidra on python3.12 seed 20261120 (51 each; the first run lost it 47 to 51). Ghidra's seed 20261119 counts are the first run's exactly; seed 20261120 rose by one on tar, ntdll and BootabilityBrain (497 to 500) because Ghidra's original run now traps this build's zword listing plus Ghidra's own, not batch 4's. Borer's seed 20261120 differences from the first run (tar, python3.12, BootabilityBrain, +1 each) come from the set of entries the original run traps: Ghidra's listing no longer joins it, and this build's zword listing does (the Borer binary and texts are unchanged).

Ghidra's own original run (its listing and `FUN_` names trapped as well) can define different input vectors from the shared one, so the "replayable" count in `summary.md` (the shared run's) is not Ghidra's denominator on every row. This review found two such functions, both in python3.12, in the five binaries where Ghidra has its own original run (both gofmt, python3.12, BootabilityBrain, shell32; on notepad, tar and ntdll it is the shared run): at 0x6fbad0 (seed 20261120) Ghidra's original run faults on all 8 inputs while the shared run defines one, so Ghidra's text is `not_replayable` while zword and Borer pass it. In the first run all three tools shared the faulting run and none could pass it. One of zword's four extra passes on python3.12 seed 20261120 (47 to 51) is this function. Ghidra could not have passed it under this run's rule, and its 51-51 tie there is best read as Ghidra 51 of 54 replayable inputs against zword 51 of 55. At 0x6a8f10 (seed 20261119) Ghidra's original run defines vectors 0, 3 and 6 against the shared run's 0, 2, 3 and 6; Ghidra crashes on vector 3 either way.

## Speed and memory

zword wins every whole-binary, first-answer and CLI warm-read speed, CPU, RSS and disk row on all eight binaries. Ghidra (its fastest configuration) against zword, CPU time: notepad 71.6 s vs 0.70 s, tar 39.0 s vs 2.14 s, macho gofmt 113.7 s vs 5.13 s, elf gofmt 65.6 s vs 5.36 s, ntdll 110.3 s vs 10.0 s, python3.12 1,170.6 s vs 23.0 s, BootabilityBrain 343.5 s vs 17.2 s, shell32 948.7 s vs 37.8 s (11x to 102x). Peak RSS: Ghidra 0.66 to 2.9 GiB, zword 29 to 60 MiB. First answer, cold: Ghidra 7.4 to 13.5 s, zword 41 to 473 ms. CLI warm read: Ghidra 4.7 to 5.3 s, zword 6.4 to 9.0 ms. Live read: Ghidra 20 to 103 ms, zword 0.5 to 0.6 ms.

The host was slower for every tool than in the first run. Same Borer binary, whole binary CPU: python3.12 77.2 to 93.7 s (+21%), shell32 141.1 to 192.9 s (+37%). Ghidra fast configuration: python3.12 999.8 to 1,170.6 s (+17%), notepad 54.8 to 71.6 s. Ghidra first answer 4.5 to 8.8 s then, 7.4 to 13.5 s now; CLI warm 3.7 to 4.1 s then, 4.7 to 5.3 s now. zword whole binary CPU: notepad 0.65 to 0.70 s, python3.12 16.4 to 23.0 s (+41%), shell32 23.9 to 37.8 s (+58%). zword's increase on python3.12 and shell32 is larger than Borer's on the same host, so part of it may be the int6 build doing more work. This run cannot separate the two; this build's gate on the same CPU three hours earlier (load 6 to 17) measured zword shell32 at 28.0 s CPU and Borer at 147.4 s. Cross-run speed ratios should be read with this in mind. The within-run comparisons are on the same CPU in the same hours, except the reused Ghidra default and tuned runs.

## Every row Ghidra wins (22 of 432)

- **Functions found and decompiled** (4 rows): macho gofmt 3,321 against zword's 3,254 and Borer's 3,252; BootabilityBrain 14,228 against zword's 13,957 and Borer's 13,952. The tools follow different discovery rules (zword: sweep candidates; Ghidra: non-external functions after default auto-analysis, thunks included), so these counts are not like for like. Same counts as the first run.
- **Quality, share with named call targets** (3 rows):
  - notepad: Ghidra 71.1% (128 of 180 functions with calls), zword 64.8% (118 of 182), Borer 64.3%. Cause, from the per-function rows: in 12 sampled functions Ghidra names a call that zword prints as `sub_<hex>`, all statically linked CRT routines Ghidra identifies by its Function ID analyzer: `atexit` (5 functions), `_o_free` (4), `FID_conflict__vsnprintf` (2), `AcquireSRWLockExclusive`. zword names 2 that Ghidra does not. A zword gap: no library-function identification for static CRT code;
  - tar: Ghidra 86.6% (161 of 186), zword and Borer 85.9% (158 of 184, 159 of 185). In 3 functions Ghidra prints the call to the imported `__stack_chk_fail` where zword's text has only `sub_<hex>` callees;
  - python3.12: Ghidra 83.7% (149 of 178), zword 83.6% (148 of 177), Borer 80.3%. One function's difference, the same `__stack_chk_fail` pattern.
- **Native replay, text ran to the end on an input** (2 rows): ntdll seed 20261120, Ghidra 74 against zword 73; python3.12 seed 20261120, Ghidra 54 against zword 53. Ghidra's extra function ran but did not agree; on passing, zword wins ntdll 72 to 69 and ties python3.12 51 to 51.
- **Live calls per agent task** (13 rows, Ghidra 0.2 to 0.6 ms against zword 0.5 to 0.7 ms): `callers` on six binaries (macho gofmt 0.2 vs 0.5, elf gofmt 0.3 vs 0.5, ntdll 0.4 vs 0.6, python3.12 0.4 vs 0.5, BootabilityBrain 0.2 vs 0.5, shell32 0.2 vs 0.5), `find_by_address` on four (elf gofmt, python3.12, BootabilityBrain 0.5 vs 0.5-0.6; shell32 0.6 vs 0.7), `xrefs_to` on two (notepad 0.3 vs 0.5, elf gofmt 0.5 vs 0.5), `find_function_by_name` on BootabilityBrain (0.5 vs 0.6). Cause: Ghidra answers these from in-memory tables over a one-line stdin protocol; zword and Borer answer full JSON-RPC MCP requests, whose framing costs more. Several rows are won by less than 0.1 ms (printed as equal), within run-to-run noise; the first run had 12 such rows, on a partly different set of tasks.

Ghidra ties for best on 61 more rows (mostly the agent-task correctness rows and shares of 100%).

## Rows Ghidra won in the first run and no longer wins

- python3.12 seed 20261120 functions passing: 51 to 47 for Ghidra then, 51 to 51 now (zword gained 4).
- Five "text ran to the end" rows (ntdll seed 20261119, notepad, tar and shell32 seed 20261120, the seed 20261120 total) are now zword wins or ties.
- BootabilityBrain share with call arguments: Ghidra 95.6% then; now zword 100%, Ghidra 95.0%.
- notepad share with call arguments: Ghidra 96.2% before the review correction of its call counting; now zword 96.2%, Ghidra 92.8%.
- Live rows moved in both directions between the runs; differences of 0.1 to 0.3 ms.

## zword findings from this comparison

28 sampled functions pass for Ghidra and fail for zword (12 in seed 20261119, 16 in seed 20261120; list from `raw/m5-native-seed*/`):
- BootabilityBrain (12): nine call mismatches, mostly a call zword's text records to a different callee than the original run makes (`fn:0x108118|...` where the original calls `fn:0x135b54`), and three argument mismatches that differ only in the top byte of a pointer, where pointer-authentication bits live (`0x5a0000000d7e54` against `0x7f0000000d7e54`);
- python3.12 (3): `jump_unrecovered` at 0x49456d and 0x4467cb (indirect jumps Ghidra resolves) and a crash at 0x4a880d, three of the first run's five;
- notepad and shell32 (5): three where the original run calls `fn:0x3e6003ffc0` (the harness's target behind the CFG dispatch) and zword's text records another callee, one stop on an unknown `rcx`, one `opaque` stop;
- tar (3): an `opaque` stop, `jump_unrecovered`, an unsupported packed 32-bit lane add intrinsic;
- elf gofmt (3): a `trap` stop, `jump_indirect`, an AArch64 64-bit float compare;
- ntdll (2): an argument mismatch (`b2+0x3000` against 0) and a crash.

## Not like for like, or limited

Everything listed in the first run's NOTES still applies: Ghidra's cold rows are read inside the metric 1 process; zword's and Borer's agent-task correctness is the gate's verdict for the same build; the Go replay approximations; the two unchanged argument-width rules. In addition:

- The Ghidra whole-binary default and tuned runs and the cold agent-task rows are the first run's (2026-11-20), reused under the proof above. The fast configuration and every other Ghidra row are measured today.
- The live-row driver placement differs between parts b and c (above); the tables use part c.

## Adversarial review (2026-11-21, 12:30 to 12:38 +07)

- `summarize.py` rerun on the committed `raw/` reproduces `summary.json` row for row. Replay counts recomputed from the per-function records equal the per-binary totals. The reused Ghidra default and tuned records are byte-identical to ghidra-compare-1's. The `git archive bbf46c8` SHA-256 is `82a85224…2020`. The binaries hash to the values in `manifest.json` and report `commit bbf46c8`. WSL's topology lists CPU 29 as CPU 28's SMT sibling.
- Rows rerun with the same harness, binaries and pinning (measured processes on CPU 28 and the driver on CPUs 24-27, steps `setup peers_m1 peers_first peers_warm ghidra_first replay`, `GC_ONLY=pe-x64-notepad.exe,elf-x64-tar`; 1-minute load 4.7 at the start and 3.9 at the end; CPUs 17, 22 and 30 busy with other jobs):
  - Native replay on both seeds for notepad and tar (16 binary-seed-tool rows): passed, structured-and-passed, compiled and ran equal the committed values for all three tools.
  - zword and Borer whole binary: CPU, wall, RSS, disk and functions found agree within 4%.
  - zword and Borer first answer and CLI warm read agree within 4%, except Borer's first answer on tar: 116 ms against 147 ms.
  - Ghidra's first answer without analysis: notepad 5.51 s wall and 5.01 s CPU, tar 5.49 s and 4.96 s, against the committed 7.46 / 6.86 s and 7.38 / 6.80 s. At this lower load Ghidra was about 26% faster, while zword's rows did not move. So the run's load (about 17) cost Ghidra more than zword. The winners do not change: zword's first answer is 40 to 47 ms.
- Corrected: Ghidra's call counting in metric 4 (see "Review correction to rule 2" above). It changes the tally to Ghidra 22 and Borer 4.
- Disclosed: one python3.12 function is not replayable for Ghidra alone because Ghidra has its own original run (see "Native replay" above).
- Not changed, and noted for a later run: Ghidra's remaining replay compile errors where zword passes (44). Most are Go type-shape translation limits in `translate.py`/`ghidra.h`. A few are missing PE declarations (`GUID`, `ImgDelayDescr_*`). Both are harness gaps, and they can only cost Ghidra. These are the same Ghidra texts and the same failures as the first run's review.

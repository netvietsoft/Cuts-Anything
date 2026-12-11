# Mainstream comparison: zword's side rerun on bbf46c8

## Why

The first full run (2026-11-20 23:56 to 2026-11-21 17:47) measured an old zword build, **9eb9aa2** (batch 4), not the current one. Two things caused it: `runner.py` and `run.sh` defaulted `ZWORD_SRC` to `/root/zword-bench/src-9eb9aa2`, and the gate inputs (`GATE_RESULTS`) defaulted to the batch 4 gate. Every zword figure in the first `summary.md` was therefore batch 4's. That includes analysis, first answer, warm and live read, tasks, bytes, texts, quality, replay, and the fairness-review rows. This rerun measures zword **bbf46c8** against the **batch 6** gate, which is the gate of that build. It then rescores every tool.

The harness no longer has a default build. `ZWORD_SRC` (a tree with `target/release`) or `ZWORD_BIN_DIR` must name it. Without one, every zword unit is written as `failed` with the reason "zword build not named", and `fairness_review.py` exits with it. This was checked with both variables unset. `manifest.json` and every zword unit record `zword --version` (`reported_version`). The gate default is now `/root/zword-bench/results/borer-compare-batch6`.

## Conditions

| | |
| --- | --- |
| Date | 2026-11-21, 19:21 to 20:07 (WSL clock) |
| zword | `/root/zword-bench/src-bbf46c8/target/release`. `zword --version`: `zword 0.1.0 (commit bbf46c8, x86_64-unknown-linux-gnu)`. SHA-256: `zword` 841f4b4945312688e75480c8c1e93ce0fb4fbbf81d7357abe775553ae3110e37, `zword-mcp` 05f863f1a9a05340e5bd5a556a75e2f4c607b18814c33cdf3eb39b3eb12c3282. Both equal `borer-compare-batch6/manifest.json` |
| Other tools | unchanged from the first run: Borer 0.3.0 (7c160f4d...), radare2 6.2.6 + r2ghidra/r2dec/r2mcp, rizin 0.9.1 + rz-ghidra + rizin-mcp 4ee627c, GhidraMCP 2.0 on Ghidra 12.1.4, angr 10.0.7, RetDec v5.0. The regenerated manifest's SHA-256s for borer, radare2, rizin and angr equal the first run's |
| Gate inputs | `/root/zword-bench/results/borer-compare-batch6`. These were checked against batch 4: target addresses, inside addresses, named functions, strings and the m4 sample are identical (only zword's result hashes in `targets.json` differ). Both m5 samples are identical. The inventory's Borer rows are identical. Its zword listing is bbf46c8's, which native replay reads for known entries and names |
| Harness | `benchmarks/replay/mainstream-compare` as committed here, on int6 0e09d2a's `peer-compare`, `native-replay` (with the Ghidra translator merged), `borer-compare` and `competitor-cache` (newly copied by `run.sh`, because native-replay's sampler imports it). Run copy: `/root/zword-bench/mainstream-run-bbf46c8`. Results: `/root/zword-bench/results/mainstream-1-bbf46c8` (started as a copy of the first run's `mainstream-1`, which was not modified) |
| Settings | the first run's: PEER_REPEAT 3, SWEEP_BUDGET_S 900, FUNC_TIMEOUT_S 60, TEXT_BUDGET_S 1200, CALL_TIMEOUT_S 900, LONG_RUN_S 300, RETDEC_ANALYSE_BUDGET_S 3600 |
| CPUs | zword units on CPU 30 (19:21 to 19:26, driver also pinned to 30). Fairness rows on CPU 31 (19:26 to 19:35). Judge, quality and replay for all tools on CPU 30 (19:35 to 20:06). Unit tests on CPUs 3-10. Nothing else of this rerun ran elsewhere |
| Load (1 min) | 0.06 at the start; 2.5 when the zword units ended; 1.0 to 2.0 during the CPU 31 rows; 2.6 at the end (other agents' jobs on other CPUs) |

`rerun-bbf46c8.log` is the rerun's full log, with phase stamps and load. `run.log` is the first run's.

## What was rerun and what was reused

Rerun:
- Every zword unit on the 8 binaries: analysis (import + sweep-prepare + sweep-run --all + prepare --wait, 3 runs), first answer, CLI warm read, live read over zword-mcp, the six m6 tasks with bytes, and the 2,993 sampled texts (the m2 target, the m4 sample and both m5 samples; every one returned text).
- Fairness review on CPU 31:
  - `zword-phases` on all 8 binaries;
  - radare2 and rizin `aaa` + project save, 3 runs each, on tar, ntdll, python3.12 and shell32, right after zword's (same session);
  - `zword-text` (`decompile --text`; on every target it equals the JSON's complete pseudocode);
  - `live`: angr's client round trip and zword-mcp's, in one session.
- Judge (m6 oracle; its xref probe set is the union of every tool's answers), quality (m4) and native replay (m5, both seeds) for every tool.

Reused from the first run:
- Every non-zword unit (analysis, sweeps, tasks, texts) of Borer, radare2, radare2-mcp, radare2-pdd, rizin, rizin-mcp, GhidraMCP, angr and RetDec.
- `fairness-review/borer-callers.json` and `affinity.json`.

The first run's zword fairness files are in `fairness-review/9eb9aa2/`.

Borer's values in this comparison never came from the gate: this harness ran Borer itself. Its sample texts match the batch 6 gate's Borer m4 texts on 1,599 of 1,600 entries, apart from the gate capture's two trailer lines (`# since=`, `# evidence:`). The one exception is a64-gofmt 0xdaa10, where the gate's text was cut by `BORER_BUDGET` and this harness's text is whole. So both zword and Borer are compared on one consistent gate (batch 6), and no Borer value needed replacing.

On the other tools' replay counts: they were rescored with int6's native-replay. They are the first run's exactly, except where the known-entry set (now including bbf46c8's listing) moved a trap. There were four such changes, each +1 pass:
- Borer, tar seed 20261120: 56 to 57;
- Borer, BootabilityBrain seed 20261120: 58 to 59;
- GhidraMCP, tar seed 20261120: 51 to 52;
- GhidraMCP, BootabilityBrain seed 20261119: 41 to 42.

Every other count is unchanged. This is the same effect `ghidra-compare-2/NOTES.md` describes.

## Tally

Same 360 rows.

| | zword | borer | radare2-mcp | radare2 | rizin | rizin-mcp | angr | ghidra-mcp | retdec | radare2-pdd | rows zword loses |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| before (9eb9aa2, batch 4 gate) | 241 | 73 | 36 | 25 | 26 | 23 | 14 | 13 | 7 | 9 | 109 |
| after (bbf46c8, batch 6 gate) | 264 | 50 | 35 | 26 | 25 | 23 | 15 | 11 | 7 | 6 | 86 |

Losses by axis, before and after:

| axis | before | after |
| --- | ---: | ---: |
| 1 analysis | 18 | 20 |
| 3 warm read | 8 | 10 |
| 4 agent tasks | 1 | 0 |
| 5 agent cost | 45 | 45 |
| 6 quality | 26 | 10 |
| 7 replay | 11 | 1 |

29 losses were removed:
- shell32 `find_by_name` is now correct;
- 18 quality rows;
- 10 replay rows. For example, macho-gofmt replay passes went from 48/53 to 71/70.

6 losses are new:
- tar and shell32 retained disk;
- notepad and ntdll CLI warm-read RSS;
- tar and python3.12 named call targets.

Agent tasks: zword answers 47 of 47 correctly, all 47 in one call (before: 46 correct).

bbf46c8 is more expensive than 9eb9aa2 in several respects:
- analysis CPU is 15 to 21 % higher on tar, ntdll, python3.12 and shell32 (same-session CPU 31 figures);
- analysis peak RSS is 3 to 12 MiB higher;
- retained store is 20 to 43 % larger;
- the CLI warm-read process has 2.1 to 2.8 MiB more RSS.

The disk and warm-RSS losses come from these increases.

## Every row zword still loses (86)

### Axis 1: whole-binary analysis (20)

| binary | row | zword | best |
| --- | --- | ---: | --- |
| tar | functions found | 1034 | ghidra-mcp 1045 |
| tar | functions decompiled | 1034 | ghidra-mcp 1045 |
| macho-gofmt | functions found | 3254 | angr 3585 |
| macho-gofmt | functions decompiled | 3254 | rizin 3328 |
| a64-gofmt | functions found | 3181 | angr 3477 |
| a64-gofmt | functions decompiled | 3181 | rizin 3241 |
| python3.12 | functions found | 12221 | ghidra-mcp 15161 |
| Bootability | functions found | 13957 | rizin 14968 |
| Bootability | functions decompiled | 13957 | rizin 14360 |
| tar | analysis CPU s | 1.64 | radare2 0.97 |
| tar | analysis wall s | 1.97 | radare2 1.04 |
| ntdll | analysis CPU s | 7.83 | rizin 5.97 |
| ntdll | analysis wall s | 8.56 | rizin 6.40 |
| python3.12 | analysis CPU s | 16.7 | rizin 11.2 |
| python3.12 | analysis wall s | 17.8 | rizin 11.9 |
| shell32 | analysis CPU s | 26.5 | radare2 19.5 |
| shell32 | analysis wall s | 28.7 | radare2 18.9 |
| tar | retained disk MB | 2.60 | borer 2.48 |
| python3.12 | retained disk MB | 36.52 | radare2 26.70 |
| shell32 | retained disk MB | 54.42 | radare2 45.53 |

Not like for like, though still losses:
- **Functions found and decompiled (9 rows).** Each tool counts under its own rules:
  - radare2/rizin include `sym.imp` stubs;
  - GhidraMCP counts PLT thunks and external functions (tar: 218 external);
  - angr's CFGFast lists more fragments;
  - zword counts Mach-O symbol stubs but not ELF PLT stubs.

  No common rule was applied. The "decompiled" rows are where rizin or GhidraMCP decompiled more entries than zword listed.
- **Analysis CPU and wall (8 rows).** These are zword's full pipeline (discover, decompile every function, build the task indexes) against radare2/rizin `aaa` + project save, which is discovery only and decompiles nothing. Both sides were measured back to back on CPU 31; see the table below. On the like-for-like row, "decompile-all" (analysis + `pdg` of every function), zword wins every binary. zword's discovery alone (`import` + `sweep-prepare`) takes 0.00 to 0.24 s CPU. But it builds a candidate list only, without the cross-references `aaa` computes, so it is not ranked either.
- **Retained disk (3 rows).** zword's store holds every function's pseudocode and its indexes. radare2's project and Borer's state hold analysis only and no pseudocode. These are still losses, and two of them (tar, shell32) are new with bbf46c8's larger store.

Contested back-to-back rows (CPU 31, 3 runs each, medians; same session, zword first, then radare2, then rizin):

| binary | zword bbf46c8 full pipeline CPU / wall s / RSS MiB | radare2 `aaa` CPU / wall s / RSS MiB | rizin `aaa` CPU / wall s / RSS MiB | first run (zword 9eb9aa2) |
| --- | ---: | ---: | ---: | --- |
| tar | 1.64 / 1.97 / 29.2 | 0.97 / 1.04 / 67.6 | 1.14 / 1.23 / 68.3 | zword 1.36 / 1.94, radare2 1.04 / 1.11, rizin 1.26 / 1.35 |
| ntdll | 7.83 / 8.56 / 43.1 | 8.66 / 9.16 / 200.4 | 5.97 / 6.40 / 215.6 | zword 6.45 / 7.25, radare2 9.57 / 10.14, rizin 6.38 / 6.67 |
| python3.12 | 16.68 / 17.81 / 43.2 | 15.18 / 14.26 / 322.6 | 11.19 / 11.92 / 404.4 | zword 14.19 / 16.75, radare2 17.03 / 16.42, rizin 12.26 / 12.71 |
| shell32 | 26.48 / 28.73 / 60.9 | 19.51 / 18.90 / 511.6 | 20.53 / 20.02 / 679.4 | zword 22.91 / 26.25, radare2 21.74 / 21.39, rizin 21.93 / 21.89 |

zword beats radare2 on ntdll here but loses that row to rizin. zword wins the peak-RSS row on all four binaries.

### Axis 3: warm read (10)

| binary | row | zword | best |
| --- | --- | ---: | --- |
| notepad | CLI fresh process peak RSS MiB | 14.1 | retdec 11.5 |
| tar | CLI fresh process peak RSS MiB | 13.9 | retdec 10.7 |
| ntdll | CLI fresh process peak RSS MiB | 13.8 | retdec 11.2 |
| notepad | live, wall per read | 0.27 ms | angr 0.03 ms |
| tar | live, wall per read | 0.24 ms | angr 0.04 ms |
| macho-gofmt | live, wall per read | 0.22 ms | angr 0.03 ms |
| a64-gofmt | live, wall per read | 0.28 ms | angr 0.05 ms |
| ntdll | live, wall per read | 0.24 ms | angr 0.03 ms |
| python3.12 | live, wall per read | 0.23 ms | angr 0.03 ms |
| shell32 | live, wall per read | 0.24 ms | angr 0.03 ms |

Not like for like, though still losses:
- **RetDec's warm read** is a `python3 -I` script cutting the function out of the C file RetDec wrote during analysis. It is not a RetDec process. The three RSS rows are new with bbf46c8: 9eb9aa2's process was 11.3 to 11.5 MiB and won them.
- **angr's live read** is a repeat read of one function from angr's decompilation cache in the adapter's JSON-lines Python session. zword's is an MCP `decompile` request over zword-mcp's stdio, with a JSON-RPC envelope. Both are client round trips measured in the same session (CPU 31, 19:34). angr took 0.025 to 0.045 ms and zword 0.22 to 0.28 ms, so angr is 6 to 9x faster. In the first run's session the figures were 0.09 to 0.13 ms and 0.38 to 0.43 ms.

### Axis 5: agent cost, bytes returned (45)

zword returns compact JSON with provenance on every task (addresses, status, function records, paging fields). The winners return bare text or minimal lines:
- radare2-mcp/rizin: one-line names or addresses;
- Borer: plain text;
- angr and RetDec: script output, shown but never ranked.

This is not a like-for-like format comparison, but each row is a loss. For decompile, zword's figure is its plain `--text` output, the same kind of output as `pdg`.

| binary | task | zword bytes | best |
| --- | --- | ---: | --- |
| notepad | find_by_name | 1,022 | borer 226 |
| notepad | find_by_string | 2,165 | borer 474 |
| notepad | find_by_address | 834 | borer 120 |
| notepad | decompile (`--text`) | 2,620 | radare2-mcp 1,465 |
| notepad | xrefs_to | 1,411 | rizin 102 |
| notepad | callers | 1,310 | borer 345 |
| tar | find_by_name | 918 | radare2-mcp 99 |
| tar | find_by_string | 1,738 | borer 209 |
| tar | find_by_address | 798 | borer 118 |
| tar | decompile (`--text`) | 3,083 | radare2-mcp 1,735 |
| tar | xrefs_to | 5,253 | borer 775 |
| macho-gofmt | find_by_name | 945 | radare2-mcp 196 |
| macho-gofmt | find_by_string | 1,755 | borer 1,053 |
| macho-gofmt | find_by_address | 839 | borer 152 |
| macho-gofmt | decompile (`--text`) | 2,780 | radare2-mcp 1,967 |
| macho-gofmt | xrefs_to | 1,643 | rizin 102 |
| macho-gofmt | callers | 1,367 | radare2 524 |
| a64-gofmt | find_by_name | 934 | borer 123 |
| a64-gofmt | find_by_address | 807 | borer 127 |
| a64-gofmt | decompile (`--text`) | 862 | radare2 653 |
| a64-gofmt | xrefs_to | 1,460 | rizin 90 |
| a64-gofmt | callers | 1,310 | radare2 322 |
| ntdll | find_by_name | 1,016 | radare2-mcp 122 |
| ntdll | find_by_string | 1,665 | borer 191 |
| ntdll | find_by_address | 839 | borer 122 |
| ntdll | xrefs_to | 1,894 | borer 245 |
| ntdll | callers | 2,326 | borer 1,589 (2 calls) |
| python3.12 | find_by_name | 923 | radare2-mcp 99 |
| python3.12 | find_by_string | 2,266 | borer 327 |
| python3.12 | find_by_address | 794 | borer 114 |
| python3.12 | decompile (`--text`) | 1,795 | radare2-mcp 1,332 |
| python3.12 | xrefs_to | 1,319 | rizin 46 |
| python3.12 | callers | 1,306 | borer 498 (2 calls) |
| Bootability | find_by_name | 1,009 | radare2-mcp 140 |
| Bootability | find_by_string | 9,080 | borer 1,074 |
| Bootability | find_by_address | 927 | borer 141 |
| Bootability | decompile (`--text`) | 989 | radare2-mcp 962 |
| Bootability | xrefs_to | 1,444 | rizin 46 |
| Bootability | callers | 1,516 | radare2 300 |
| shell32 | find_by_name | 977 | radare2-mcp 113 |
| shell32 | find_by_string | 1,767 | borer 250 |
| shell32 | find_by_address | 840 | borer 124 |
| shell32 | decompile (`--text`) | 1,447 | radare2-mcp 1,220 |
| shell32 | xrefs_to | 1,307 | rizin 52 |
| shell32 | callers | 1,300 | ghidra-mcp 881 |

zword wins the ntdll decompile bytes row (1,532) and the tar callers row. Every zword answer in this axis is correct, untruncated and complete in one call, which is not true of most winners: Borer needs 2 calls for the ntdll and python3.12 callers.

### Axis 6: quality on the m4 sample (10)

| binary | row | zword | best |
| --- | --- | ---: | --- |
| notepad | share with named call targets | 64.8% | ghidra-mcp 75.8% |
| tar | lines per instruction (median, lower wins) | 0.642 | borer 0.584 |
| tar | share with named call targets | 84.2% | radare2-pdd 90.2% |
| tar | share with call arguments | 88.6% | angr 97.6% |
| ntdll | lines per instruction (median) | 0.649 | borer 0.571 |
| ntdll | share with named call targets | 74.4% | radare2 86.2% |
| ntdll | share with call arguments | 96.8% | retdec 99.2% |
| python3.12 | lines per instruction (median) | 0.600 | borer 0.563 |
| python3.12 | share with named call targets | 83.1% | radare2-pdd 85.3% |
| shell32 | share with named call targets | 46.6% | borer 53.4% |

These rows use the same parser and rules for every tool, so they are like for like as far as the m4 proxy goes. The named-call rule counts only callees not spelled as an address. A tool that keeps an import's or symbol's name at a call site scores higher there, whatever the text's correctness. The tar and python3.12 named-call rows are new with bbf46c8.

### Axis 7: native replay (1)

| binary | row | zword | best |
| --- | --- | ---: | --- |
| macho-gofmt | seed 20261120: text ran to the end on an input (of 100, 81 replayable) | 72 | borer 77 |

zword passes more functions than Borer on that same row: 70 against 55. It is first on functions passing and on structured-and-passing for every binary and seed.

## Checks

- Harness: there are no tests of its own. `py_compile` passes on all its Python, `ast` parses 22 files, and `bash -n run.sh` passes. The unnamed-build path was run with `ZWORD_SRC`/`ZWORD_BIN_DIR` unset: every step was recorded failed with the reason, and `fairness_review.py` exited 1.
- int6 test suites on CPUs 3-10, run from a copy of the worktree tree (so no `__pycache__` in the checkout), all OK: native-replay `test_native_replay` + `test_replay_cache` (59 tests), fast-gate `test_fast_gate` (23), competitor-cache (32), borer-compare `test_borer_cache` + `test_summarize` (22).
- `summarize.py` rerun on the final raw results reproduces the committed `summary.md`/`summary.json` (360 rows, 86 losses).
- No Rust changes.

## Not done

- The other tools' main units were not rerun (by design). Their CPU 30 figures are from the first run's sessions (2026-11-20/21; the summary's load line, median 5.3 and max 22.6, is mostly theirs). The exceptions are the four contested binaries' radare2/rizin analysis rows and angr's live read, which were re-measured beside zword.
- GhidraMCP's python3.12 analysis anomaly (one 132 s run against two of about 4,950 s) is still unexplained. It decides no zword row.
- `raw/inventory` (the batch 6 gate's inventory) is not committed, to keep the results small. It is under `/root/zword-bench/results/mainstream-1-bbf46c8/raw/inventory` and identical to `borer-compare-batch6/raw/inventory`.

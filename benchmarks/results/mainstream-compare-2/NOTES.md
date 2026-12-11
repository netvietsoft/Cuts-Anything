# Mainstream comparison, corrected: a zword-only rerun on bbf46c8

`mainstream-compare-1` compared zword `bbf46c8` with Borer v0.3.0, radare2, rizin, GhidraMCP, angr and RetDec. Two of its rows were not measured the same way for every tool: RetDec's warm read was a file read, and the live read of zword and Borer timed a thread start. This directory holds the corrected comparison, made as a zword-only rerun from the competitor cache. `mainstream-compare-1` is unchanged. The tool installs and their hashes are recorded there.

## What was run

| | |
|---|---|
| zword | `bbf46c8` (`/root/zword-bench/src-bbf46c8`). Run again on all eight binaries: analysis and sweep, first decompile, CLI warm read, the six agent tasks with bytes, the 2,993 sampled texts, and the fairness rows `zword-phases`, `zword-text` and `live` |
| Competitors | Every unit of Borer, radare2, radare2-mcp, radare2-pdd, rizin, rizin-mcp, GhidraMCP, angr and RetDec is `mainstream-compare-1`'s, restored byte for byte from the unit cache (`raw/competitor-cache/`), with the fairness files `competitors.json`, `borer-callers.json`, `affinity.json` and angr's rows of `live.json`. Two things were measured again: RetDec's warm read, and every tool's live read |
| Scoring | judge, quality and native replay (both seeds) for every tool, with the harness of this commit |
| zword's units | 2026-11-21 23:17 to 23:23 (+07) on CPU 30; fairness rows 23:23 to 23:28 on CPU 31. One job at a time; each started with its CPU and that CPU's SMT sibling at 0 to 1% busy; load average 1.6 to 5.8 (`logs/final-run.log`) |
| RetDec warm read | 20:59 on CPU 30, the CPU of RetDec's units, load average 2.6 to 4.0 (`logs/warm-read-reruns.log`) |
| Live re-timing | zword, Borer, radare2, rizin, GhidraMCP and angr, one after another on CPU 30 with CPU 31 idle, 23:28 to 23:38 (`raw/<binary>/live-retime.json`) |
| Replay | all tools, both seeds, 21:17 to 21:34 on CPUs 20 to 23. Replay is scoring; none of its rows is a timing |
| Settings | `mainstream-compare-1`'s: PEER_REPEAT 3, SWEEP_BUDGET_S 900, FUNC_TIMEOUT_S 60, TEXT_BUDGET_S 1200, CALL_TIMEOUT_S 900, LONG_RUN_S 300, RETDEC_ANALYSE_BUDGET_S 3600. They are part of every cache key |

## The defects, with before and after

### 1. RetDec's warm read was a Python script reading a file

The adapter cut the function out of the whole-binary C file with `python3 -I`. That is not a RetDec process, and it won the warm-read peak RSS row on notepad, tar and ntdll. On python3.12 and shell32 RetDec had no whole-binary C, so the same row was a fresh whole-image `--select-ranges` process of about 330 and 350 s.

Rule now, for every tool: a warm read is a process of the tool itself; a read of a tool's output files by another program is shown `nc` and never ranked. RetDec has no reader for its outputs, but its persisted `config.json` gives the function's extent, and `retdec-decompiler --select-ranges START-END --select-decode-only` decodes only that range. That is its warm read now. Where no extent is persisted (the three AArch64 files, which RetDec fails on) it is the `--select-ranges` process as before.

| binary | before: wall s / CPU s / RSS MiB | after: wall s / CPU s / RSS MiB | zword: RSS MiB |
| --- | --- | --- | --- |
| notepad | 0.02 / 0.01 / 11.5 (file read) | 0.40 / 0.37 / 124.1 | 14.1 |
| tar | 0.03 / 0.02 / 10.7 (file read) | 0.18 / 0.16 / 63.7 | 13.9 |
| ntdll | 0.08 / 0.08 / 11.2 (file read) | 0.88 / 0.82 / 137.3 | 13.5 |
| python3.12 | 329.0 / 329.4 / 4317.2 (whole-image process) | 2.36 / 2.22 / 113.8 | 13.5 |
| shell32 | 353.7 / 354.3 / 8294.7 (whole-image process) | 2.08 / 1.94 / 163.6 | 14.2 |
| macho-arm64-gofmt | 0.36 / 0.35 / 76.1, no pseudocode | 0.31 / 0.29 / 79.4, no pseudocode | 13.4 |
| elf-a64-gofmt | 0.22 / 0.20 / 74.1, no pseudocode | 0.21 / 0.19 / 76.8, no pseudocode | 13.5 |
| BootabilityBrain | 0.47 / 0.43 / 91.5, no pseudocode | 0.49 / 0.46 / 94.9, no pseudocode | 13.1 |

zword's CLI warm read is under 0.01 s on every binary. The rule cost RetDec three RSS rows and gave it a warm read 140 and 170 times faster on the two large binaries. zword wins every CLI warm-read row now.

### 2. The live read timed a thread start for zword and Borer

`peer-compare/sandbox.py`'s MCP client started a `threading.Timer` inside every request's timed window; angr's client did not. GhidraMCP's and rizin-mcp's clients started a reader thread per request or decoded the payload inside the window. The fix and the audit of all clients are described in `../peer-compare-2/NOTES.md` (defect 4): one watchdog per session, the clock around the round trip only, read loops back to back, and a test that fails when a request starts a thread.

Every live client was then measured again, one after another on CPU 30. Median wall per live read in ms, `mainstream-compare-1` -> here:

| tool | notepad | tar | macho-gofmt | a64-gofmt | ntdll | python3.12 | BootabilityBrain | shell32 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| zword | 0.274 -> 0.075 | 0.236 -> 0.129 | 0.224 -> 0.107 | 0.276 -> 0.110 | 0.241 -> 0.069 | 0.234 -> 0.066 | 0.258 -> 0.071 | 0.238 -> 0.063 |
| angr | 0.025 -> 0.064 | 0.035 -> 0.052 | 0.027 -> 0.047 | 0.045 -> 0.029 | 0.029 -> 0.037 | 0.027 -> 0.030 | unsupported | 0.026 -> 0.029 |
| Borer | 1.097 -> 0.648 | 1.034 -> 1.259 | 0.899 -> 1.045 | 1.084 -> 0.907 | 0.985 -> 1.030 | 0.846 -> 0.764 | 1.021 -> 0.714 | 1.177 -> 0.625 |
| GhidraMCP | 343.8 -> 349.0 | 319.6 -> 336.7 | 303.7 -> 338.4 | 299.6 -> 283.9 | 323.5 -> 320.4 | 352.2 -> 327.6 | 291.9 -> 289.7 | 331.5 -> 327.9 |

radare2's and rizin's live figures are not client round trips: they are the difference between a one-command and a six-command process, at GNU time's 10 ms resolution, and are not ranked below that resolution. They were measured again the same way and are in `live-retime.json`.

The result: zword's live read was reported at 0.22 to 0.28 ms and measures 0.06 to 0.13 ms. angr's measures 0.03 to 0.06 ms. angr still wins the row on six of the seven binaries it supports, by a factor of 1.9 to 3.8 instead of 6 to 11; notepad is a tie within the row's tolerance (0.075 against 0.064 ms). The loss stays.

### 3. Timing conditions

CPUs 30 and 31 are SMT siblings, as are 0 and 1. In this rerun every measured zword job started with its CPU's sibling idle, and nothing else of this harness ran at the same time. A first zword-only rerun of this batch (20:59 to 21:17) ran while a compiler and a test suite of the same batch were running on other CPUs of the host: its analysis CPU times were 1.3 to 2.1 times `mainstream-compare-1`'s with byte-identical outputs. It was discarded and is not in this directory. The lesson is in the harness README: one job at a time, sibling idle, and the host's load recorded.

## The competitor cache and the zword-only rerun

`runner.py run --zword-only` takes every competitor unit from the unit cache and runs zword alone; it refuses before running anything when a unit is missing. `FR_ZWORD_ONLY=1 scripts/fairness_review.py live` keeps angr's cached rows and measures zword's.

- **Seed.** `runner.py seed` imported `mainstream-compare-1`: 168 units (6 tools with 3 phases and 3 variants with 1 phase, on 8 binaries) and 4 fairness files. Each tool's files hash to the values `manifest.json` recorded. Producers were read from a `git archive` of commit `e34d85c`.
  - Only 2 units (and the fairness files) can be tied to a harness copy that was checked against that commit. The other 166 ran before that copy existed (it dates from 2026-11-21 19:20), from a run copy that later syncs overwrote. They are stored with `harness_verified: false`: their code is taken on the commit's word.
  - No unit of this run hit the unit time limit.
- **Refusal.** A changed adapter function refuses the units it produced. After the client fix, a dry lookup refused Borer's 24 units and named `adapters/borer.py::py:_live` and `sandbox.py`; they were then stored again with the difference declared. RetDec's `ask` units were rerun with `runner.py rerun-step` before the first lookup. The refusals of the same mechanism in the peer comparison are kept in `../peer-compare-2/raw/competitor-cache/`.
- **Declared delta.** Six producer parts differ from the commit: `retdec.py::warm_read` (rerun), `ghidra-mcp.py::Session` and `::warm_read`, `rizin.py::mcp_live_read`, `borer.py::_live` and `sandbox.py` (the client fix). Each unit's provenance lists them with the reason. GhidraMCP runs everything through its session client, so its published client-side wall times include the old client's reader thread per request; its live read was measured again.
- **Dry check.** In an empty results directory the lookup served 168 of 168 units, and the 358 restored files are byte-identical to this directory's (`raw/competitor-cache/dry-zword-only.json`).

### Does a zword-only rerun reproduce `mainstream-compare-1`?

zword's outputs, published run against this rerun (`raw/reproduction/zword-outputs.txt`):

| | identical |
| --- | --- |
| sampled texts | 2,993 of 2,993 |
| first-decompile and warm-read texts | 16 of 16 |
| analysis and sweep counts | 64 of 64 |
| task answers (answer, addresses, calls) | 48 of 48 |
| task verdicts | 48 of 48 |

zword's cells in the 360 summary rows (`raw/reproduction/zword-cells.txt`): 277 identical, 82 timing or memory cells differ, and 1 task cell differs in its CPU figure (`<0.01s` against `0.01s`). No count, share, verdict or replay cell differs.

The timing cells against the published ones (`raw/reproduction/timing-ratios.txt`): analysis CPU 1.04 to 1.37 times the published value (median 1.08), analysis wall 1.03 to 1.36, first-decompile CPU 1.07 to 1.25 and wall 1.07 to 2.10, peak RSS 0.98 to 1.01, live read 0.25 to 0.54 (defect 2). The published zword rows were taken at a load average of 0.06 to 2.5, these at 1.6 to 5.8 with other agents' jobs on the host. The outputs are identical, so the 8% is the host, not zword. `mainstream-compare-1`'s figures are the better measurement of zword's analysis time; the summary here ranks this run's.

## Results

360 rows. zword wins or ties 267 (264 in `mainstream-compare-1`) and loses 83 (86).

- Left the list: RetDec's three warm-read RSS rows (defect 1), and the live read on notepad (now a tie with angr).
- Joined the list: first-decompile wall on macho-arm64-gofmt, zword 0.21 s against radare2 0.10 s. zword's CPU on that row is 0.08 s here and in `mainstream-compare-1`, where its wall was 0.10 s: the CPU row does not confirm the loss, but the wall row stands as measured.

Losses by axis:

| axis | rows | who wins |
| --- | ---: | --- |
| 1 analysis: functions found and decompiled | 9 | GhidraMCP, angr and rizin list or decompile 1 to 24% more functions on five binaries |
| 1 analysis: CPU and wall | 8 | radare2 and rizin finish `aaa` without decompiling in less time on tar, ntdll, python3.12 and shell32 (shell32: 19.5 s against 31.1 s CPU); zword's figure includes decompiling everything |
| 1 analysis: retained disk | 3 | radare2 on python3.12 and shell32, Borer on tar |
| 2 first decompile | 1 | radare2 (above) |
| 3 warm read: live session | 6 | angr, 0.03 to 0.05 ms against 0.06 to 0.13 ms |
| 5 agent cost in bytes | 45 | Borer, radare2-mcp and rizin answer in fewer bytes (for example `find_by_name`: about 100 to 230 bytes against about 900 to 1,000) |
| 6 quality | 10 | named call targets (radare2-pdd, GhidraMCP, radare2, Borer), lines per instruction (Borer), call arguments (angr, RetDec) |
| 7 replay | 1 | Borer, text ran to the end, one seed on one binary |

The full list is "Every row any tool beats zword" in `summary.md`.

## Limits

- Competitor timings are `mainstream-compare-1`'s, taken on CPU 30 between 2026-11-20 23:00 and 2026-11-21 17:47 with other jobs on the host. Only zword, RetDec's warm read and the live reads were measured under the conditions above.
- 166 of 168 competitor units are unverified (see the seed).
- The WSL clock was stepped back about a second at least twice during the evening's reruns. The ranked timings are GNU time's per process, but a step inside one measured process would distort that process's wall time.
- radare2's and rizin's live rows have 2 ms resolution and are mostly unranked.
- The agent-cost rows count bytes, with tokens estimated as bytes / 4.

## Reproduce

```sh
export COMPETITOR_CACHE=/root/zword-bench/competitor-cache-units ZWORD_SRC=/root/zword-bench/src-<commit>
export PEER_REPEAT=3 SWEEP_BUDGET_S=900 FUNC_TIMEOUT_S=60 TEXT_BUDGET_S=1200 CALL_TIMEOUT_S=900 LONG_RUN_S=300 RETDEC_ANALYSE_BUDGET_S=3600
cd benchmarks/replay/mainstream-compare
MS_OUT=<dir> PEER_CPU=30 MS_M5=0 python3 -I runner.py run --zword-only
for what in zword-phases zword-text live; do MS_OUT=<dir> FR_OUT=<dir>/fairness-review FR_ZWORD_ONLY=1 PEER_CPU=31 python3 -I scripts/fairness_review.py $what; done
MS_OUT=<dir> PEER_CPU=20 python3 -I runner.py replay
MS_OUT=<dir> python3 -I summarize.py
```

`<dir>` needs `targets.json`, `samples.json`, `manifest.json` and `raw/inventory/` from this directory. Run the steps one after another: CPUs 30 and 31 share a core.

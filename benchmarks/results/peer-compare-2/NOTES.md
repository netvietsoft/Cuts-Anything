# Rust peer comparison, corrected: a zword-only rerun on bbf46c8

`peer-compare-1` compared zword `bbf46c8`, Borer v0.3.0 and 45 Rust reversing tools. Reading its results turned up six measurement defects. This directory holds the corrected comparison. `peer-compare-1` is unchanged.

## What was run

| | |
|---|---|
| zword | `bbf46c8` (`/root/zword-bench/src-bbf46c8`, the build of `borer-compare-batch6`, `ghidra-compare-2` and `peer-compare-1`). Run again: analysis, first answer, warm read, the six agent tasks and the 20 sampled texts on all eight binaries |
| Competitors | Every unit of Borer and the 45 peers is `peer-compare-1`'s, restored byte for byte from the unit cache (`raw/competitor-cache/`). Two steps were measured again: the warm read of kuna and of admiralgrace (defect 3), and every tool's live repeat read (defect 4) |
| Scoring | judge, quality and native replay for every tool, with the harness of this commit (`benchmarks/replay/peer-compare`, `native-replay`, `borer-compare`) |
| zword's units | 2026-11-21 23:05 to 23:12 (+07), one job at a time. Each binary's units ran on the CPU the competitors' units of that binary ran on: 11 (notepad, tar, both gofmt, ntdll), 2 (python3.12), 1 (BootabilityBrain), 0 (shell32). Each job started with that CPU and its SMT sibling at 0% busy; load average 1.8 to 3.2 (`logs/final-run.log`) |
| Warm-read reruns | kuna and admiralgrace, 20:59 to 21:01 on the same lane CPUs, load average 2.8 to 9.0; admiralgrace on shell32 21:08 to 21:36 on CPU 0 (`logs/warm-read-reruns.log`) |
| Live re-timing | every tool with a live client, on the binary's lane CPU, 21:49 to 23:17 in three passes (`logs/live-retime-passes.log`, `raw/<binary>/live-retime.json`); see defect 4 |
| Replay | all tools, 21:43 to 21:45 (shell32 again at 22:20) on CPUs 20 to 23. Replay is scoring; none of its rows is a timing |
| Host | AMD Ryzen 9 9950X3D, WSL2 Ubuntu 24.04, shared with other agents' jobs the whole time |

## The defects, with before and after

### 1. AArch64 replay scored 0 of 20 for every tool

`peer-compare-1`'s replay was started as `python3 peers.py replay`, not through `run_peers.sh`, so `QEMU_AARCH64` was not set, and `qemu-aarch64` is not on `PATH` on this host. Every run of the original AArch64 code ended `error no qemu-aarch64`. The harness counted a function without a defined original run as `not_replayable`, so all three AArch64 binaries read 0 of 20 for every tool, with nothing saying why. Reproduced on the published texts: without the variable 0 of 20 are replayable on macho-arm64-gofmt, with it 11.

Fix: `peers.py` sets the default `~/zword-bench/tools/qemu-aarch64` itself, and `replay_binary` refuses an AArch64 binary without QEMU (`replay.json` says `failed`, the tables show `fail`).

Functions passing native replay, of 20, `peer-compare-1` -> here:

| binary | replayable | zword (dialect) | Borer (dialect) | zword (identical rules) | Borer (identical rules) | best peer |
| --- | --- | --- | --- | --- | --- | --- |
| notepad | 18 -> 18 | 16 -> 16 | 16 -> 16 | 16 -> 16 | 0 -> 16 | kuna 9 -> kuna 9 |
| tar | 16 -> 16 | 14 -> 14 | 11 -> 11 | 11 -> 11 | 0 -> 11 | kuna 5 -> kuna 5 |
| macho-arm64-gofmt | 0 -> 11 | 0 -> 8 | 0 -> 5 | 0 -> 3 | 0 -> 5 | 0 -> binfera 1 |
| elf-a64-gofmt | 0 -> 14 | 0 -> 11 | 0 -> 10 | 0 -> 5 | 0 -> 10 | 0 -> ghidrust 2 |
| ntdll | 14 -> 14 | 14 -> 14 | 8 -> 8 | 13 -> 13 | 0 -> 8 | fathom 9 -> fathom 9 |
| python3.12 | 16 -> 16 | 11 -> 11 | 10 -> 10 | 9 -> 9 | 0 -> 10 | admiralgrace 6 -> admiralgrace 6 |
| macho-arm64-BootabilityBrain | 0 -> 20 | 0 -> 17 | 0 -> 15 | 0 -> 15 | 0 -> 15 | 0 -> kuna 15 |
| shell32 | 18 -> 18 | 11 -> 18 | 15 -> 15 | 11 -> 18 | 0 -> 15 | kuna 11 -> kuna 11 |

On BootabilityBrain 16 peers now pass at least one function (kuna 15, fathom and rbinmcp 10, binfera, fission and paranoia 8). On the x86-64 binaries no peer's count changed.

### 2. The identical-rules replay gave Borer 0 of 20 on every binary

Borer prints no C definition header. Its prototype is in a `// signature:` comment, and its globals carry `// @ 0xADDR` comments. `translate.generic_unit` stripped comments first, so every Borer text ended `translate_error: no function definition header`.

Fix, as rules for every tool (`native-replay/translate.py`): a text with no definition-shaped line whose comments state a prototype in `// signature: <prototype>` uses it; a declaration annotated `// @ 0x<hex>` names the memory at that address; `// layout <name>: <offset> <type>, ...` gives field widths. All 4,031 sample texts of this run were translated with the old and the new function: the 160 Borer texts go from error to source, and every other text gives the same source byte for byte.

Borer's identical-rules counts now equal its dialect counts on all eight binaries (table above).

This changes who wins. The generic rule set is Borer's rule set plus additions, so it fits Borer's text better than zword's: zword's text fails to compile under it on 1 to 8 of 20 functions per binary (undeclared `v<n>` temporaries, `flags_t`, `unknown_<register>_<address>`, `fs_base`), Borer's on 0 to 3. Under identical rules Borer now passes more functions than zword on macho-arm64-gofmt (5 against 3), elf-a64-gofmt (10 against 5) and python3.12 (10 against 9); zword passes more on ntdll (13 against 8) and shell32 (18 against 15); notepad, tar and BootabilityBrain tie. Under each tool's own rules zword passes more on seven binaries and ties on notepad. Both tables are in `summary.md` (axes 5 and 5b), and the identical-rules losses are listed.

### 3. Two warm reads were file reads

kuna's and admiralgrace's warm read was a sandboxed `sh`/`dd` or `cat` of the files their export had written, not a process of the tool. kuna won the warm-read peak RSS row on seven binaries with 1.9 to 2.0 MiB.

Rule now, for every tool: a warm read is a process of the tool itself. kuna and admiralgrace keep no analysis cache and have no command that reads their export, so their read path after analysis is the same fresh process as their first answer. Those processes were measured again on the lane CPUs. The file read is still recorded (`export_file_read`) and never ranks; a result that is a file read is shown `nc`.

| binary | tool | before: wall s / CPU s / RSS MiB | after: wall s / CPU s / RSS MiB | CPU |
| --- | --- | --- | --- | --- |
| notepad | kuna | 0.00 / 0.00 / 1.9 (file read) | 0.25 / 0.23 / 77.0 | 11 |
| notepad | admiralgrace | 0.00 / 0.00 / 1.6 (file read) | 0.09 / 0.08 / 52.3 | 11 |
| tar | kuna | 0.00 / 0.00 / 1.9 (file read) | 0.41 / 0.38 / 83.8 | 11 |
| tar | admiralgrace | 0.00 / 0.00 / 1.6 (file read) | 0.13 / 0.12 / 74.2 | 11 |
| macho-arm64-gofmt | kuna | 0.00 / 0.00 / 2.0 (file read) | 0.13 / 0.12 / 85.2 | 11 |
| macho-arm64-gofmt | admiralgrace | 0.00 / 0.00 / 1.6 (file read) | 3.23 / 3.01 / 411.2 | 11 |
| elf-a64-gofmt | kuna | 0.00 / 0.00 / 2.0 (file read) | 0.11 / 0.09 / 81.0 | 11 |
| elf-a64-gofmt | admiralgrace | 0.08 / 0.06 / 22.3 (already a process) | 0.07 / 0.06 / 23.0 | 11 |
| ntdll | kuna | 0.00 / 0.00 / 1.9 (file read) | 0.11 / 0.11 / 82.7 | 11 |
| ntdll | admiralgrace | 0.00 / 0.00 / 1.6 (file read) | 3.42 / 3.21 / 760.0 | 11 |
| python3.12 | kuna | 0.73 / 0.69 / 130.8 (already a process) | 0.69 / 0.65 / 132.0 | 2 |
| python3.12 | admiralgrace | 0.00 / 0.00 / 1.6 (file read) | 8.04 / 7.85 / 1514.3 | 2 |
| BootabilityBrain | kuna | 0.00 / 0.00 / 2.0 (file read) | 0.27 / 0.25 / 130.0 | 1 |
| BootabilityBrain | admiralgrace | 3.52 / 2.93 / 351.3 (already a process) | 3.07 / 2.87 / 352.2 | 1 |
| shell32 | kuna | 0.00 / 0.00 / 2.0 (file read) | 0.53 / 0.41 / 141.0 | 0 |
| shell32 | admiralgrace | timeout | timeout (killed at 1,800 s again) | 0 |

zword's warm read is 13.3 to 14.0 MiB. Warm-read peak RSS winners now: ghidra-rust on notepad, tar and elf-a64-gofmt (2.1 MiB: its console serves pseudocode saved in a project file), reipa on macho-arm64-gofmt (7.7 MiB), reipa and zword tied on BootabilityBrain, zword on ntdll, python3.12 and shell32. In `peer-compare-1` kuna's file read hid the ghidra-rust and reipa rows; they are losses.

### 4. The live read timed a thread start for zword and Borer

`sandbox.StdioMcp.request`, the MCP client of zword and Borer, started a `threading.Timer` inside every request's timed window. Other clients did not, so the live rows were not timed alike. An audit of every live client in `peer-compare` and `mainstream-compare` found the same or worse in 16 adapters: a timer or a reader thread per request (paranoia, sleuthre, binfera, rbinmcp, prism, GhidraMCP, binscout), or JSON decoding of the payload, file reads and `/proc` scans inside the window (rea-rust, recore, ghidra-rust, rampage, rizin-mcp, rust-debugger, windy).

Fix: one watchdog thread per session, started before any request; a request only assigns a deadline. The request is encoded before the clock starts, and the clock stops when the matching reply line is read. zword's and Borer's read loops run back to back; their `/proc` CPU scan brackets a second batch instead of running between timed reads. `peer-compare/test_live_timing.py` fails when a request starts a thread.

Every live client was then measured again by `retime_live.py`: each tool in its own child process, one after another, on the binary's lane CPU, on the state the run persisted. Median wall per live read in ms, `peer-compare-1` -> here, for zword, Borer and the closest ranked peers:

| tool | notepad | tar | macho-gofmt | a64-gofmt | ntdll | python3.12 | BootabilityBrain | shell32 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| zword | 0.434 -> 0.067 | 0.498 -> 0.082 | 0.488 -> 0.089 | 0.440 -> 0.079 | 0.380 -> 0.071 | 0.448 -> 0.066 | 0.399 -> 0.076 | 0.427 -> 0.090 |
| Borer | 1.072 -> 0.698 | 1.262 -> 0.619 | 1.563 -> 0.787 | 1.085 -> 0.578 | 0.929 -> 0.656 | 1.207 -> 0.795 | 0.851 -> 0.932 | 1.150 -> 0.870 |
| n0xis | 0.625 -> 0.408 | 0.749 -> 0.633 | - -> 0.207 | 0.451 -> 0.515 | 0.723 -> 0.631 | 1.194 -> 1.082 | - -> 0.184 | 2.583 -> 1.718 |
| rea-rust | 0.331 -> 0.377 | 0.418 -> 0.593 | 1.390 -> 1.583 | 0.409 -> 0.333 | 0.418 -> 0.353 | 0.477 -> 0.313 | 1.437 -> 1.121 | 0.598 -> 0.399 |
| sleuthre | 0.566 -> 0.412 | 0.618 -> 0.489 | 0.770 -> 0.805 | 0.305 -> 0.045 | 0.983 -> 0.742 | 1.801 -> 1.134 | 4.235 -> 3.632 | 4.447 -> 2.565 |
| paranoia | 12.447 -> 1.229 | 18.144 -> 1.124 | 4.394 -> 3.800 | 0.291 -> 0.279 | 3.785 -> 1.831 | 8.839 -> 10.282 | 4.075 -> 10.293 | 19.987 -> 17.614 |
| admiralgrace (shown, not ranked: its warm read returns no pseudocode) | 0.188 -> 0.068 | 0.151 -> 0.071 | 0.156 -> 0.197 | 0.142 -> 0.104 | 0.196 -> 0.076 | 0.170 -> 0.093 | 0.226 -> 0.101 | timeout |

All 24 tools are in `raw/<binary>/live-retime.json` and in `summary.md`. zword wins the live row on all eight binaries, as in `peer-compare-1`. sleuthre's 0.045 ms on elf-a64-gofmt is the reply `No function found at address`, without pseudocode, and is not ranked.

Conditions of the re-timing, because they are not equal for every figure:
- zword and Borer on every binary, and every client that gave a figure on BootabilityBrain and shell32, are from the final pass (23:12 to 23:17): one job at a time, the lane CPU and its sibling idle. The first passes of those two binaries had run at the same time on CPUs 0 and 1, which are SMT siblings, so they were repeated.
- The other tools' figures on the other six binaries are from the first pass (21:49 to 22:45) and a supplementary pass for seven tools the first pass's detection had missed (22:19 to 23:02). Other agents' jobs ran on the host then (load average 6 to 10), and the state of the sibling CPUs was not recorded.
- A client that gave no figure within 300 s (900 s in the first pass on the five CPU-11 binaries) keeps its unit's own figure, marked `*` and not ranked.

### 5. The published scoring used a stale copy of the harness

`peer-compare-1`'s judge, quality and replay ran from `/root/zword-bench/work/review/src`, a copy of the harness made at 13:43 on 2026-11-21, whose `native-replay` and `borer-compare` were older than the commit that published the results (its `translate.py` differs from the committed one in 845 diff lines). Scored with the committed harness, the same zword texts give:

- shell32 replay: zword 11 -> 18 of 20 passing, under both rule sets. `peer-compare-1`'s loss to Borer there (15 against 11) was the old translator.
- share of functions with named call targets: python3.12 82% -> 79%, shell32 89% -> 79% (the committed parser counts differently). Scored with the old copy, these texts give 82% and 89% again.

zword's 160 sampled texts are byte-identical to `peer-compare-1`'s, so neither change is a change in zword.

### 6. `peer-compare-1`'s tally counted the empty AArch64 replay rows

In the 24 AArch64 replay rows (three binaries, eight tables) every tool had 0 of 20, and the tally counted that as a shared win for every tool. zword's tally was 178 there and is 165 here. Borer has 54 (51 before), hexray 44 (63), recore 40 (61).

## The competitor cache and the zword-only rerun

`peers.py run --zword-only` takes every competitor unit from the unit cache (`benchmarks/replay/competitor-cache/unit_cache.py`) and runs zword alone. It refuses before running anything when a unit is missing.

- **Seed.** `peers.py seed` imported `peer-compare-1`: 720 units (45 tools, 8 binaries, 2 phases). Producers were read from a `git archive` of commit `0e09d2a`, the commit that recorded the run. The run copy of the harness was checked against that commit part by part and matched for every competitor. The four lane copies of each peer's `bin/` hash to the same tree as `/root/zword-bench/peers/<tool>/bin`.
  - 502 units ran after that run copy existed and are stored as verified.
  - 218 units ran before it (the first run, 2026-11-20 and the morning of 2026-11-21). The harness they ran under no longer exists. They are stored with `harness_verified: false`: their code is taken on the commit's word.
  - 39 units hit a time limit or crashed in the published run. They are stored marked `timing_dependent`, as that outcome.
  - The run recorded only each adapter's `VERSION` (the peer's commit), not a hash of the peer's binaries. The tool identity is the content hash of `bin/` taken at seed time.
- **Refusal.** After the warm-read fix, `--zword-only` refused the 16 `ask` units of kuna and admiralgrace and named `adapters/kuna.py::py:warm_read` (`raw/competitor-cache/refusal-after-warm-read-change.json`). After the client fix it refused 90 units of one binary and named `peer-compare/sandbox.py` and `adapters/borer.py::py:_live` (`refusal-after-client-change.json`). Nothing ran either time.
- **Declared delta.** The fixes of defects 3 and 4 changed code that is part of the units' producers (21 adapter definitions and `sandbox.py`; `raw/competitor-cache/seed-report.json` lists them). The units were stored again under the current producers with that difference declared: each unit's provenance lists the parts that differ and the reason, and every zword-only run lists such units. What the delta leaves as published: binfera, prism, rbinmcp, rust-debugger and windy run their analysis, first answer, warm read and tasks through session clients that had the per-request timer or thread. Where such a figure is a wall time taken at the client, it includes that overhead (about 0.1 ms per request). Live figures were measured again; the warm reads of kuna and admiralgrace were rerun.
- **Dry check.** In an empty results directory the lookup served 720 of 720 units, and the 1,203 restored files are byte-identical to this directory's (`raw/competitor-cache/dry-zword-only.json`).

### Does a zword-only rerun reproduce `peer-compare-1`?

zword's outputs, published run against this rerun (`raw/reproduction/zword-outputs.txt`):

| | identical |
| --- | --- |
| sampled texts | 160 of 160 |
| target texts | 8 of 8 |
| analysis counts (status, functions, decompiled, complete, partial, failed) | 56 of 56 |
| task answers (answer, addresses, calls) | 48 of 48 |
| task verdicts | 48 of 48 |

zword's cells in the 296 summary rows, scored with the harness copy that scored the published run and with `QEMU_AARCH64` unset as it was (`raw/reproduction/zword-cells-published-harness.txt`): 237 identical, 59 timing or memory cells differ, 0 other cells differ. That run used the first zword-only rerun of this batch (21:36 to 22:20, load average 5 to 9).

Scored with the corrected harness (`summary.md`): 208 identical, 59 timing or memory cells differ, 29 other cells differ. The 29 are the AArch64 and shell32 replay rows and the two quality cells of defects 1 and 5.

The timing cells of the final rerun against the published ones (`raw/reproduction/timing-ratios.txt`): analysis CPU 0.95 to 1.07 times the published value (median 0.99), peak RSS 0.99 to 1.01, wall 0.60 to 1.10, first-answer and warm-read CPU (0.01 to 0.3 s at GNU time's 10 ms resolution) 0.80 to 1.50, live read 0.16 to 0.21 (defect 4).

## Results

Rows another tool wins: 120 (107 in `peer-compare-1`). Six left: three kuna warm-read RSS rows and three Borer dialect-replay rows. Nineteen came: 18 identical-rules replay rows that Borer wins now that its text translates, and one dialect row (text ran to the end, macho-arm64-gofmt, Borer 9 against 8). zword still wins or ties every agent-task row.

### Rows that bear on the release goal

1. **Whole-binary decompile CPU and wall: re-argo** on tar (0.51 s CPU against 1.79 s) and python3.12 (4.39 s against 17.0 s). Unchanged from `peer-compare-1`: re-argo finds fewer functions (880 against 1,034; 6,134 against 12,221) and passes replay on 2 and 0 of 20 where zword passes 14 and 11.
2. **Whole-binary peak RSS: aletheia** on notepad, 12.8 MiB against 38.9 MiB. Unchanged.
3. **Warm read peak RSS: ghidra-rust** on notepad, tar and elf-a64-gofmt (2.1 MiB against 13.5 to 14.0 MiB) and **reipa** on macho-arm64-gofmt (7.7 against 13.3). New here: kuna's file read hid them.
4. **Native replay under identical rules: Borer** on macho-arm64-gofmt, elf-a64-gofmt and python3.12 (defect 2). Under dialect rules zword passes more on seven binaries and ties on one.
5. **First answer** from an empty cache: hexray or reipa in 0.01 to 0.12 s on all eight binaries, zword 0.03 to 0.33 s. Peak RSS: aletheia, ghidra-rust or reipa 7.7 to 13.1 MiB on five binaries and rsleigh 43.2 MiB on shell32, zword 16.7 to 47.8 MiB. Unchanged.

The other lost rows are the same kinds as in `peer-compare-1`: discovery-only tools in the "any analysis depth" rows, tools that keep nothing on disk, tools that report more functions, and output-quality shares (structured, goto-free, lines per instruction, named call targets, call arguments). The full list is "Rows where another tool beats zword" in `summary.md`.

## Limits

- The replay and quality sample is 20 functions per binary. The Borer gate uses 100 per seed and two seeds.
- Competitor timings are `peer-compare-1`'s, taken on 2026-11-20 and 2026-11-21 at load averages up to 30. Only zword, the two warm reads and the live reads were measured under the conditions above.
- The lane CPUs 0 and 1 are SMT siblings. `peer-compare-1`'s lanes on BootabilityBrain (CPU 1) and shell32 (CPU 0) ran at the same time, so the competitors' timings on those two binaries were taken with a busy sibling. zword's were taken with an idle one. This favours zword on those two binaries and is not corrected.
- ghidra-rust's CPU and RSS come from a `/proc` sampler, not from GNU time, because its worker runs in a nested PID namespace. A process shorter than the sampling period can be under-counted.
- 218 competitor units are unverified and 39 are a time limit's outcome (see the seed).
- The WSL clock was stepped back about a second at least twice during the reruns (a driver duration in `logs/final-run.log` reads 0.0 s, and an earlier judge step printed a negative duration). The ranked timings are GNU time's and `/proc` CPU counters per process, not the driver's wall clock, but a step inside one measured process would distort that process's wall time.
- The identical-rules replay is not neutral: the generic rules derive from Borer's.

## Reproduce

```sh
export COMPETITOR_CACHE=/root/zword-bench/competitor-cache-units ZWORD_SRC=/root/zword-bench/src-<commit>
cd benchmarks/replay/peer-compare
PEERS_OUT=<dir> PEER_CPU=11 PEERS_M5=0 python3 peers.py run --zword-only --binaries pe-x64-notepad.exe,elf-x64-tar,macho-arm64-gofmt,elf-a64-gofmt,pe-x64-ntdll.dll
PEERS_OUT=<dir> PEER_CPU=2 PEERS_M5=0 python3 peers.py run --zword-only --binaries elf-x64-python3.12
PEERS_OUT=<dir> PEER_CPU=1 PEERS_M5=0 python3 peers.py run --zword-only --binaries macho-arm64-BootabilityBrain
PEERS_OUT=<dir> PEER_CPU=0 PEERS_M5=0 python3 peers.py run --zword-only --binaries pe-x64-shell32.dll
PEERS_OUT=<dir> PEER_CPU=20 python3 peers.py replay
PEERS_OUT=<dir> python3 summarize.py
```

`<dir>` needs `targets.json`, `samples.json` and `raw/inventory/` from this directory. Run the four lanes one after another: CPUs 0 and 1 share a core. `retime_live.py` re-times the live reads (see `benchmarks/replay/peer-compare/README.md`).

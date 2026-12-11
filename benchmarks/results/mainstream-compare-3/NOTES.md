# Goal 1 comparison, batch 11: zword against Ghidra, radare2, rizin and angr (and GhidraMCP, RetDec, Borer)

Goal 1 since 2026-11-25: zword wins or ties against Ghidra, radare2/rizin and angr on the eight gate binaries, with Ghidra's decompiler as the correctness bar on the native replay test. Borer is information only. IDA and Binary Ninja were not compared (no licensed copies on the machine).

This directory is the mainstream comparison (`../../replay/mainstream-compare`): radare2 6.2.6 (r2ghidra `pdg`, r2dec, r2mcp), rizin 0.9.1 (rz-ghidra, rizin-mcp), angr 10.0.7, GhidraMCP 2.0 on Ghidra 12.1.4, RetDec 5.0, Borer 0.3.0. Plain Ghidra 12.2 headless is measured by [`../ghidra-compare-3`](../ghidra-compare-3/NOTES.md); the Borer gate is [`../borer-compare-batch11`](../borer-compare-batch11/NOTES.md). Generated tables: [`summary.md`](summary.md), `summary.json`; raw units under `raw/`, fairness rows under `fairness-review/`, run logs under `logs/` and `run-logs/`.

## Headline: the correctness bar (native replay, 1,600 sampled functions)

Functions whose pseudocode, compiled as C, agrees with the original machine code on every input (100 per binary and seed, two seeds, eight binaries):

| tool | passing (of 1,600) | source |
| --- | ---: | --- |
| **zword** | **1,201** (gate harness: 1,203) | this run / `../ghidra-compare-3` |
| Ghidra 12.2 headless | 974 | `../ghidra-compare-3` |
| Borer 0.3 | 915 (918) | this run / gate |
| GhidraMCP (Ghidra 12.1.4) | 574 | this run |
| angr | 375 (BootabilityBrain unsupported) | this run |
| rizin (rz-ghidra) | 328 | this run |
| RetDec | 178 (fails on the three AArch64 binaries) | this run |
| radare2 (r2ghidra) | 93 | this run |
| radare2 (r2dec) | 19 | this run |

zword is first on all 16 binary-seed rows against every tool, in both harnesses. The mainstream tools' texts go through native-replay's generic rule set plus each tool's exact helper conventions (`replay_ext.py`); their known untranslated conventions (README "Native replay for the mainstream tools") can only cost them.

Agent tasks (six questions per binary, 47 with a target): zword 47 correct, 47 in one call (46 before the batch 12 update); Ghidra 12.2 (headless, `../ghidra-compare-3`) 37; GhidraMCP 42; radare2 40 (radare2-mcp 41); rizin 40 (rizin-mcp 36); angr 36 of 41 answered; RetDec 25; Borer 47.

Whole binary, analysis plus decompiling every function, CPU: zword 0.44 to 20.1 s; radare2 46 to 912 s; rizin 34 to 756 s; angr 234 to 1,499 s (stopped by the 900 s sweep budget on five binaries, unsupported on BootabilityBrain); GhidraMCP 116 to 5,046 s; RetDec 44 to 230 s on the three binaries it finishes (it fails on the three AArch64 binaries, python3.12 and shell32); Ghidra 12.2 headless 33 to 978 s. Peak RSS zword 25 to 61 MiB, every other tool 79 MiB (Borer) to 4.6 GiB (RetDec, ntdll).

## Every row zword does not win against radare2, rizin and angr

Exact per-tool lists from `summary.json` (a row is listed when that tool's value is better than zword's; rows marked `*` or `nc` in the summary do not count, as the summary's own rule says). Rounded figures that print equal are listed when the unrounded value is ahead.

### radare2 (r2ghidra `pdg`, r2mcp, r2dec): 45 rows

| kind | rows | detail and cause |
| --- | ---: | --- |
| bytes an agent receives for a task answer (axis 5) | 28 | radare2-mcp returns fewer bytes on 20 rows (find by name about 100 to 160 bytes against zword's 200 to 240; decompile 768 to 1,182 against 968 to 1,824; xrefs_to 122 to 273 against 256 to 611), radare2 CLI on 8 (decompile and xrefs_to). zword's replies are bounded JSON with status, provenance and the observed/inferred split; radare2's are bare text. Correctness is not involved: zword's answer is correct and complete in one call on every one of these rows |
| discovery counts (axis 1) | 3 | radare2 lists 3,298 functions on macho gofmt (zword 3,254), decompiles 3,263; BootabilityBrain 13,942 against 13,905. Different discovery rules |
| analysis time (axis 1) | 2 | tar: `aaa` + project save 1.05 s CPU against zword's full pipeline 1.14 s, which also decompiles every function and builds the task indexes; on decompile-all (the like-for-like row) zword 1.14 s against radare2 474 s |
| retained disk (axis 1) | 3 | ntdll 16.0 against 16.5 MB, python3.12 26.7 against 35.9, shell32 45.5 against 64.2: zword stores every decompiled function and the indexes; radare2's project holds no pseudocode |
| quality proxy (axis 6) | 9 | radare2: tar named call targets 88.9% against 84.4%, tar call arguments 95.2% against 91.6%, ntdll named call targets 82.5% against 76.6%, shell32 share structured 64.0% against 60.5%; r2dec: named call targets on tar, ntdll, python3.12 and BootabilityBrain (88.3, 78.3, 90.1, 100% against 84.4, 76.6, 89.1, 96.5%), elf gofmt call arguments 99.4% against 98.9%. The proxy counts spelling only; radare2's texts pass replay on 93 of 1,600 functions (r2dec 19) |

### rizin (rz-ghidra, rizin-mcp): 29 rows

| kind | rows | detail and cause |
| --- | ---: | --- |
| bytes per task answer | 13 | rizin CLI `xrefs_to` (52 to 180 bytes against 256 to 611) on 7 binaries, decompile on 3 (tar 1,544 against 1,555, elf gofmt 953 against 1,111, BootabilityBrain 1,822 against 1,824); rizin-mcp xrefs_to on 3 |
| discovery counts | 6 | macho gofmt found 3,365 / decompiled 3,328 (zword 3,254), elf gofmt 3,245 / 3,241 (zword 3,181), BootabilityBrain 14,968 / 14,360 (zword 13,905). Different rules; rizin's lists include entries zword classifies as data or does not reach |
| analysis time | 4 | ntdll `aaa` 6.30 s CPU against zword 6.57 s, python3.12 12.1 s against 13.4 s (and the wall rows): `aaa` decompiles nothing; on decompile-all zword 6.57 s against 152.9 s and 13.4 s against 641 s |
| quality proxy | 6 | tar named call targets 88.6% and call arguments 96.2% (zword 84.4, 91.6), ntdll named call targets 84.0% and call arguments 98.9% (zword 76.6, 98.6), macho gofmt call arguments 98.9% (98.8), shell32 share structured 66.5% (60.5). rizin's texts pass replay on 328 of 1,600 |

### angr: 10 rows

| kind | rows | detail and cause |
| --- | ---: | --- |
| discovery counts | 2 | macho gofmt 3,585 functions, elf gofmt 3,477 (zword 3,254 and 3,181); angr decompiled fewer (2,486 and 2,540) within the budget |
| live read latency (axis 3) | 4 | angr's repeat read from its in-process decompilation cache in a JSON-lines Python session: 0.13 ms against 0.16 ms (macho gofmt), 0.10 against 0.12 (ntdll), 0.13 against 0.14 (shell32), 0.12 against 0.12 (elf gofmt, ahead below the printed precision); zword answers an MCP JSON-RPC request. zword wins the other four binaries |
| quality proxy | 4 | tar named call targets 85.0% and call arguments 96.4% (zword 84.4, 91.6), elf gofmt named call targets 100% (99.4), ntdll named call targets 83.3% (76.6). angr's texts pass replay on 375 of 1,600 |

### `find_by_string` on macho gofmt (closed in batch 12)

The gate's string here is `allowmultiple`. It sits 10,339 bytes into one of Go's long concatenated string blobs, and the published run's zword matched only the first 256 bytes of a run. The batch 12 losses track ([`../losses-batch12`](../losses-batch12/NOTES.md)) made `find_string` search whole runs and follow data pointers to the string's users.

zword's units on macho gofmt were run again: analysis and sweep, the first decompile, the warm read and the six tasks. Then every tool's answers on that binary were judged again, and the summary was rebuilt (section "Batch 12 update").

zword now answers correctly in one call (426 bytes). That removes the rizin and angr agent-correctness rows, and Borer's `find_by_string` win and its bytes row.

### GhidraMCP, RetDec (also measured)

GhidraMCP is ahead on 9 rows: discovery on tar (1,045 against 1,034 found and decompiled), macho gofmt (3,321 / 3,318), python3.12 (15,161 listed, against Ghidra 12.2 headless's 7,270 non-external functions; GhidraMCP's listing counts more) and BootabilityBrain (14,228), and call arguments on notepad, macho gofmt and elf gofmt (96.2, 99.4, 99.3% against 94.9, 98.8, 98.9%). RetDec is ahead on 2 quality rows (tar named call targets 85.3% against 83.1%; ntdll call arguments, equal at one decimal). Borer is ahead on byte counts of several answers and on lines per instruction, as in the gate.

## Tally

Rows won (ties count for every tied tool): zword 277, Borer 47, radare2-mcp 34, rizin 29, rizin-mcp 22, radare2 21, angr 15, GhidraMCP 11, radare2-pdd 8, RetDec 4. The summary lists 73 rows where any tool beats zword; 49 of them are bytes per answer (axis 5). (Before the batch 12 update: zword 275, Borer 49, rizin-mcp 21, 75 rows, 50 of them bytes.)

## Conditions

| | |
|---|---|
| zword | int8 `3a7c67b8`, dist build (`zword` `d1ad7214…98e8`, `zword-mcp` `bd9a72bd…9f3f`), `ZWORD_BIN_DIR`. Every zword unit (analysis and sweep, first decompile, warm read, the six tasks with bytes, the 2,993 sampled texts) ran on this build, 2026-11-26 03:12 to 03:22 +07, one binary at a time, pinned to CPU 16 (sibling 17 idle), load average 1.3 to 3.3 (this track's RetDec unit on CPU 26 was the only other job) |
| Competitors | radare2, rizin, GhidraMCP, angr, RetDec and Borer: every unit run again (the samples and targets changed with `10682c5`, so no cached unit matched), 2026-11-25 21:57 to 2026-11-26 03:59 +07. To finish in one night the eight binaries ran **in parallel**, one binary per CPU (notepad 24, tar 26, macho gofmt 28, elf gofmt 30, then ntdll 22, BootabilityBrain 20, python3.12 26, shell32 24), each binary's tools one after another on its CPU, with this track's Ghidra and gate jobs on other CPUs: load average 4 to 20 at unit start (median 9.6). Each competitor process was pinned to its own CPU, but its SMT sibling and the shared cache were busy. Their CPU times and wall times are therefore upper bounds, which can only favour zword in the timing rows; correctness, discovery, bytes and quality rows do not depend on it. Borer's `ask` units were run again on CPU 16 (03:17 to 03:29) because the parallel run let two binaries' Borer (and zword) task processes share the adapter's cold-state directory (`FileExistsError` on two rows); zword's were all rerun as above |
| Fairness rows | `scripts/fairness_review.py` `zword-phases`, `zword-text`, `affinity`, `competitors`, `borer-callers`, `live` for every tool (nothing taken from a cache), then `peer-compare/retime_live.py` for zword, Borer, radare2, rizin, GhidraMCP and angr back to back: CPU 16, driver CPU 18, 03:29 to 03:52 +07, load average 2.0 to 2.5 |
| Settings | the published run's: `PEER_REPEAT=3`, `SWEEP_BUDGET_S=900`, `FUNC_TIMEOUT_S=60`, `TEXT_BUDGET_S=1200`, `CALL_TIMEOUT_S=900`, `LONG_RUN_S=300`, `RETDEC_ANALYSE_BUDGET_S=3600` |
| Inputs | targets, inventory and samples of the `fb0e8f47` gate run, byte-identical to the `3a7c67b8` gate's (`../borer-compare-batch11/NOTES.md`, "Same output") |
| Scoring | `runner.py judge`, `quality`, `replay` (both seeds, every tool) after the last unit, 03:59 to 04:31, CPUs 20-23 |
| Tool versions and SHA-256 | `summary.md`, "Versions, SHA-256 and configurations", and `manifest.json` (installs of `../mainstream-compare-1`, unchanged) |
| Unit cache | every competitor unit was recorded in the unit cache (`~/zword-bench/competitor-cache-units`), so a zword-only rerun (`runner.py run --zword-only`) can reuse them |

The summary's generated "Conditions" line still says "pinned to CPU 30, one process at a time": that is the harness's fixed text; the conditions above are what this run did.

## Batch 12 update

Two changes, both by the batch 12 losses track ([`../losses-batch12`](../losses-batch12/NOTES.md)).

### 1. Harness defect in metric 4, fixed and rescored

- `peer-compare/quality.py` scored "named call targets" without the binary's own symbol names. The gate's metric 4 passes them as `known`.
- As a result, an import spelled with `__`, such as `__errno_location`, counted as an operation and not as a named call. This affected every tool that prints such names: zword, Borer, GhidraMCP, angr and RetDec.
- `runner.py quality` now passes the names the gate stored (`raw/m4-quality/<binary>.symbols.json.gz` of `../borer-compare-batch11`). All eight binaries were rescored from the published texts.
- zword's named-call shares now equal the gate's:

| binary | before | after |
| --- | --- | --- |
| tar | 83.1% | 84.4% |
| python3.12 | 88.4% | 89.1% |

- The other tools changed by the same rule: GhidraMCP tar 82.4 → 86.2%, RetDec tar 85.3 → 87.4%, angr tar 84.9 → 85.0%, Borer tar 82.6 → 83.8%.
- No row changed winner.

### 2. zword rerun on macho gofmt with `find_string` inside runs

- `runner.py run --tools zword --binaries macho-arm64-gofmt --phases analyse,ask --force`.
- Build: dist build of `e03e7e3f` (`zword` `4754e0b6…6792`).
- `PEER_CPU=4`, 2026-11-26 05:43 +07, load average 0.9.
- Then `runner.py judge --binaries macho-arm64-gofmt` judged all tools, and `summarize.py` rebuilt the summary.
- zword's timing rows on that binary moved by at most 0.01 s CPU and 0.2 MiB.
- The replay records were not rerun.

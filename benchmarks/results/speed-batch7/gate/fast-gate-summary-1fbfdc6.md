# Fast gate summary

Verdict: **PASS** (every correctness row equals the baseline or improves on it)

| | |
|---|---|
| Started / finished | 2026-11-21T22:35:43+0700 / 2026-11-21T22:40:29+0700 |
| Wall | 286.1 s (jobs 280.1 s) |
| CPUs | 3,4,5,6: the driver and every job are pinned to them, one job per CPU (81 jobs) |
| Load average at start / end | (4.54833984375, 4.556640625, 5.97412109375) / (6.677734375, 6.208984375, 6.32177734375) |
| zword | `/root/zword-bench/b7-speed-1fbfdc6/target/release/zword` (source /root/zword-bench/b7-speed-1fbfdc6) |
| Borer baseline | /root/zword-bench/b7-speed-1fbfdc6/benchmarks/results/borer-compare-batch6 |
| Ghidra baseline | /root/zword-bench/b7-speed-1fbfdc6/benchmarks/results/ghidra-compare-2 |
| Competitor cache | `/root/zword-bench/competitor-cache`: ghidra_m1.counts reused 8; ghidra_m6 reused 47; ghidra_texts reused 3001; inventory.functions reused 8; inventory.pick_string reused 8; m1_sweep.borer_index reused 8; m4_quality.decompile reused 1600; m5_fixture.capture reused 1; m5_native.decompile reused 1600; m5_native.replay reused 3199; m6_agent.cli reused 141; m6_agent.mcp reused 94; peers_m1.borer reused 8 |

## Where the cached competitor values came from

Every reused competitor output by step, with the run or import that stored it and when.

| step | source | reused | stored (first / last) |
| --- | --- | ---: | --- |
| ghidra_m1.counts | seeded from a finished Ghidra comparison: /root/zword-bench/fastgate-src/5693027/benchmarks/results/ghidra-compare-2 | 8 | 2026-11-21T16:52:28+0700 / 2026-11-21T16:52:31+0700 |
| ghidra_m6 | seeded from a finished Ghidra comparison: /root/zword-bench/fastgate-src/5693027/benchmarks/results/ghidra-compare-2 | 47 | 2026-11-21T16:52:28+0700 / 2026-11-21T16:52:32+0700 |
| ghidra_texts | seeded from a finished Ghidra comparison: /root/zword-bench/fastgate-src/5693027/benchmarks/results/ghidra-compare-2 | 3001 | 2026-11-21T16:52:28+0700 / 2026-11-21T16:52:32+0700 |
| inventory.functions | seeded from a finished gate run: /root/zword-bench/fastgate-src/5693027/benchmarks/results/borer-compare-batch6 | 8 | 2026-11-21T16:52:18+0700 / 2026-11-21T16:52:23+0700 |
| inventory.pick_string | seeded from a finished gate run: /root/zword-bench/fastgate-src/5693027/benchmarks/results/borer-compare-batch6 | 8 | 2026-11-21T16:52:18+0700 / 2026-11-21T16:52:23+0700 |
| m1_sweep.borer_index | seeded from a finished gate run: /root/zword-bench/fastgate-src/5693027/benchmarks/results/borer-compare-batch6 | 8 | 2026-11-21T16:52:18+0700 / 2026-11-21T16:52:23+0700 |
| m4_quality.decompile | seeded from a finished gate run: /root/zword-bench/fastgate-src/5693027/benchmarks/results/borer-compare-batch6 | 1600 | 2026-11-21T16:52:18+0700 / 2026-11-21T16:52:23+0700 |
| m5_fixture.capture | seeded from a finished gate run: /root/zword-bench/fastgate-src/5693027/benchmarks/results/borer-compare-batch6 | 1 | 2026-11-21T16:52:23+0700 / 2026-11-21T16:52:23+0700 |
| m5_native.decompile | seeded from a finished gate run: /root/zword-bench/fastgate-src/5693027/benchmarks/results/borer-compare-batch6 | 1600 | 2026-11-21T16:52:18+0700 / 2026-11-21T16:52:23+0700 |
| m5_native.replay | stored by run fast gate b7-speed-fast-3d3c83b 2026-11-21T21:16:38+0700 | 721 | 2026-11-21T21:21:36+0700 / 2026-11-21T21:24:55+0700 |
| m5_native.replay | stored by run fast gate fast-b7-agent-f816078 2026-11-21T21:14:29+0700 | 2478 | 2026-11-21T21:16:26+0700 / 2026-11-21T21:24:55+0700 |
| m6_agent.cli | stored by run fast gate fast-review-r1 2026-11-21T16:52:52+0700 | 141 | 2026-11-21T16:56:20+0700 / 2026-11-21T16:58:28+0700 |
| m6_agent.mcp | stored by run fast gate fast-review-r1 2026-11-21T16:52:52+0700 | 94 | 2026-11-21T16:56:21+0700 / 2026-11-21T16:58:28+0700 |
| peers_m1.borer | seeded from a finished Ghidra comparison: /root/zword-bench/fastgate-src/5693027/benchmarks/results/ghidra-compare-2 | 8 | 2026-11-21T16:52:28+0700 / 2026-11-21T16:52:32+0700 |

## Borer gate

Rows by status: not measured: fast gate 112, same 163

Winners of the non-timing rows, now / baseline: borer 12 / 12, n/a 1 / 1, tie 68 / 68, zword 82 / 82 (equal)

Correctness facts compared: 2086, equal 2086; zword changed 0 (regressed 0), competitor changed 0 (with changed inputs 0), other changed 0, missing now 0, new now 0.

### Rows that changed against the baseline (0; regressions first)

None.

### Every loss now (12: a competitor is ahead of zword)

| row | values now | winner | status |
| --- | --- | --- | --- |
| 1 sweep / pe-x64-notepad.exe / share of functions finished without a partial/failed/panic flag | zword 0.9675, borer 1 | borer | same |
| 1 sweep / pe-x64-ntdll.dll / share of functions finished without a partial/failed/panic flag | zword 0.9377, borer 1 | borer | same |
| 4 quality / pe-x64-ntdll.dll / lines per instruction (median) | zword 0.625, borer 0.5714 | borer | same |
| 4 quality / pe-x64-ntdll.dll / share with named call targets (functions with calls) | zword 0.744, borer 0.746 | borer | same |
| 1 sweep / pe-x64-shell32.dll / share of functions finished without a partial/failed/panic flag | zword 0.9785, borer 1 | borer | same |
| 4 quality / pe-x64-shell32.dll / share with named call targets (functions with calls) | zword 0.466, borer 0.534 | borer | same |
| 1 sweep / elf-x64-tar / share of functions finished without a partial/failed/panic flag | zword 0.8994, borer 1 | borer | same |
| 4 quality / elf-x64-tar / share with named call targets (functions with calls) | zword 0.8587, borer 0.8595 | borer | same |
| 1 sweep / elf-x64-python3.12 / share of functions finished without a partial/failed/panic flag | zword 0.9043, borer 0.9998 | borer | same |
| 1 sweep / elf-a64-gofmt / share of functions finished without a partial/failed/panic flag | zword 0.9544, borer 1 | borer | same |
| 1 sweep / macho-arm64-BootabilityBrain / share of functions finished without a partial/failed/panic flag | zword 0.9619, borer 1 | borer | same |
| 1 sweep / macho-arm64-gofmt / share of functions finished without a partial/failed/panic flag | zword 0.9619, borer 1 | borer | same |

### Timing and resource rows (112): not measured: fast gate

Run the full timed gate (`run_gate.sh`, `run_ghidra.sh`) for these.

| metric | measure | binaries | status |
| --- | --- | --- | --- |
| 1 sweep | CPU, process tree | 8: pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll, elf-x64-tar, elf-x64-python3.12, elf-a64-gofmt, macho-arm64-BootabilityBrain, macho-arm64-gofmt | not measured: fast gate |
| 1 sweep | peak RSS | 8: pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll, elf-x64-tar, elf-x64-python3.12, elf-a64-gofmt, macho-arm64-BootabilityBrain, macho-arm64-gofmt | not measured: fast gate |
| 1 sweep | retained disk (logical) | 8: pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll, elf-x64-tar, elf-x64-python3.12, elf-a64-gofmt, macho-arm64-BootabilityBrain, macho-arm64-gofmt | not measured: fast gate |
| 1 sweep | throughput (functions/s) | 8: pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll, elf-x64-tar, elf-x64-python3.12, elf-a64-gofmt, macho-arm64-BootabilityBrain, macho-arm64-gofmt | not measured: fast gate |
| 1 sweep | wall, whole sweep | 8: pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll, elf-x64-tar, elf-x64-python3.12, elf-a64-gofmt, macho-arm64-BootabilityBrain, macho-arm64-gofmt | not measured: fast gate |
| 2 first answer | CLI, fresh process: wall | 8: pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll, elf-x64-tar, elf-x64-python3.12, elf-a64-gofmt, macho-arm64-BootabilityBrain, macho-arm64-gofmt | not measured: fast gate |
| 2 first answer | CLI: CPU | 8: pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll, elf-x64-tar, elf-x64-python3.12, elf-a64-gofmt, macho-arm64-BootabilityBrain, macho-arm64-gofmt | not measured: fast gate |
| 2 first answer | CLI: peak RSS | 8: pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll, elf-x64-tar, elf-x64-python3.12, elf-a64-gofmt, macho-arm64-BootabilityBrain, macho-arm64-gofmt | not measured: fast gate |
| 2 first answer | MCP stdio, fresh server: wall | 8: pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll, elf-x64-tar, elf-x64-python3.12, elf-a64-gofmt, macho-arm64-BootabilityBrain, macho-arm64-gofmt | not measured: fast gate |
| 2 first answer | best complete route: wall | 8: pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll, elf-x64-tar, elf-x64-python3.12, elf-a64-gofmt, macho-arm64-BootabilityBrain, macho-arm64-gofmt | not measured: fast gate |
| 3 warm read | CLI, fresh process: wall | 8: pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll, elf-x64-tar, elf-x64-python3.12, elf-a64-gofmt, macho-arm64-BootabilityBrain, macho-arm64-gofmt | not measured: fast gate |
| 3 warm read | CLI: peak RSS | 8: pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll, elf-x64-tar, elf-x64-python3.12, elf-a64-gofmt, macho-arm64-BootabilityBrain, macho-arm64-gofmt | not measured: fast gate |
| 3 warm read | live MCP server: peak RSS | 8: pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll, elf-x64-tar, elf-x64-python3.12, elf-a64-gofmt, macho-arm64-BootabilityBrain, macho-arm64-gofmt | not measured: fast gate |
| 3 warm read | live MCP server: wall per read | 8: pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll, elf-x64-tar, elf-x64-python3.12, elf-a64-gofmt, macho-arm64-BootabilityBrain, macho-arm64-gofmt | not measured: fast gate |

## Ghidra comparison

Rows by status: not measured: fast gate 240, same 192

Winners of the non-timing rows, now / baseline: Borer 4 / 4, Ghidra 9 / 9, n/a 1 / 1, tie (zword, Borer) 14 / 14, tie (zword, Borer, Ghidra) 53 / 53, tie (zword, Ghidra) 8 / 8, zword 103 / 103 (equal)

Correctness facts compared: 1128, equal 1128; zword changed 0 (regressed 0), competitor changed 0 (with changed inputs 0), other changed 0, missing now 0, new now 0.

### Rows that changed against the baseline (0; regressions first)

None.

### Every loss now (13: a competitor is ahead of zword)

| row | values now | winner | status |
| --- | --- | --- | --- |
| 1 whole binary / macho-arm64-gofmt / functions found | zword 3254, borer 3252, ghidra 3321 | Ghidra | same |
| 1 whole binary / macho-arm64-gofmt / functions decompiled | zword 3254, borer 3252, ghidra 3321 | Ghidra | same |
| 1 whole binary / macho-arm64-BootabilityBrain / functions found | zword 13957, borer 13952, ghidra 14228 | Ghidra | same |
| 1 whole binary / macho-arm64-BootabilityBrain / functions decompiled | zword 13957, borer 13952, ghidra 14228 | Ghidra | same |
| 4 quality / pe-x64-notepad.exe / share with named call targets | zword 0.6484, borer 0.6429, ghidra 0.7111 | Ghidra | same |
| 4 quality / elf-x64-tar / share with named call targets | zword 0.8587, borer 0.8595, ghidra 0.8656 | Ghidra | same |
| 4 quality / pe-x64-ntdll.dll / lines per instruction (median) | zword 0.625, borer 0.5714, ghidra 0.7319 | Borer | same |
| 4 quality / pe-x64-ntdll.dll / share with named call targets | zword 0.744, borer 0.746, ghidra 0.5741 | Borer | same |
| 4 quality / elf-x64-python3.12 / share with named call targets | zword 0.8362, borer 0.8034, ghidra 0.8371 | Ghidra | same |
| 4 quality / pe-x64-shell32.dll / share with named call targets | zword 0.466, borer 0.534, ghidra 0.3717 | Borer | same |
| 5 native replay / macho-arm64-gofmt / seed 20261120: functions whose text ran to the end on an input | zword 72, borer 77, ghidra 55 | Borer | same |
| 5 native replay / pe-x64-ntdll.dll / seed 20261120: functions whose text ran to the end on an input | zword 73, borer 59, ghidra 74 | Ghidra | same |
| 5 native replay / elf-x64-python3.12 / seed 20261120: functions whose text ran to the end on an input | zword 53, borer 52, ghidra 54 | Ghidra | same |

### Timing and resource rows (240): not measured: fast gate

Run the full timed gate (`run_gate.sh`, `run_ghidra.sh`) for these.

| metric | measure | binaries | status |
| --- | --- | --- | --- |
| 1 whole binary | CPU time | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 1 whole binary | peak RSS (all processes) | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 1 whole binary | retained disk (durable store) | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 1 whole binary | wall, analysis + decompile every function | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 2 first answer | cold, one process: wall | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 2 first answer | cold: CPU | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 2 first answer | cold: peak RSS | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 3 warm read | CLI, fresh process on the durable store: wall | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 3 warm read | CLI: CPU | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 3 warm read | CLI: peak RSS | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 3 warm read | live process: peak RSS | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 3 warm read | live process: wall per read | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | callers: CLI cold wall | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | callers: CLI warm wall | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | callers: live wall per call | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | decompile: CLI cold wall | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | decompile: CLI warm wall | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | decompile: live wall per call | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | find_by_address: CLI cold wall | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | find_by_address: CLI warm wall | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | find_by_address: live wall per call | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | find_by_string: CLI cold wall | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | find_by_string: CLI warm wall | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | find_by_string: live wall per call | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | find_function_by_name: CLI cold wall | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | find_function_by_name: CLI warm wall | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | find_function_by_name: live wall per call | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | xrefs_to: CLI cold wall | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | xrefs_to: CLI warm wall | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |
| 6 agent task | xrefs_to: live wall per call | 8: pe-x64-notepad.exe, elf-x64-tar, macho-arm64-gofmt, elf-a64-gofmt, pe-x64-ntdll.dll, elf-x64-python3.12, macho-arm64-BootabilityBrain, pe-x64-shell32.dll | not measured: fast gate |

## Speed guard (instructions:u of the one-worker sweep)

Baseline: `/root/zword-bench/b7-speed-1fbfdc6/benchmarks/replay/fast-gate/speed-baseline.json` (commit 3d3c83b). A binary regresses at more instructions than the threshold over the baseline, or more peak RSS than the RSS threshold. Instructions count import, sweep-prepare and sweep-run, user mode only.

| binary | status | instructions | baseline | delta | peak RSS KiB | baseline | delta | sweep counts |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| elf-a64-gofmt | same | 39,940,964,372 | 39,952,797,783 | -0.03% | 29,276 | 29,440 | -0.56% | unchanged |
| elf-x64-python3.12 | same | 154,285,404,486 | 154,421,303,046 | -0.09% | 43,768 | 43,532 | +0.54% | unchanged |
| elf-x64-tar | same | 16,530,618,077 | 16,527,677,887 | +0.02% | 29,124 | 29,252 | -0.44% | unchanged |
| macho-arm64-BootabilityBrain | same | 106,674,089,187 | 106,655,050,479 | +0.02% | 48,844 | 48,756 | +0.18% | unchanged |
| macho-arm64-gofmt | same | 38,708,994,062 | 38,689,775,551 | +0.05% | 31,264 | 31,400 | -0.43% | unchanged |
| pe-x64-notepad.exe | same | 4,387,468,208 | 4,384,944,082 | +0.06% | 39,228 | 39,460 | -0.59% | unchanged |
| pe-x64-ntdll.dll | same | 71,408,263,582 | 71,336,396,759 | +0.10% | 43,592 | 43,812 | -0.50% | unchanged |
| pe-x64-shell32.dll | same | 193,973,323,979 | 194,018,329,948 | -0.02% | 60,776 | 60,308 | +0.78% | unchanged |

## Timing-dependent by design

- metric 1: a sweep that exhausts SWEEP_BUDGET_S (900 s) stops with budget_exhausted; its counts depend on speed
- metric 5: a replay run (original or text) that exceeds the 30 s per-run limit is a timeout
- metric 6: zword's one-call answers run with --budget-ms 600000; a reply saying it is still preparing would be timing-dependent (the default-budget run, which tests exactly that, is left out of the fast gate)
- Ghidra: decompile timeouts (30 s per function), in its whole-binary run and in its exported texts; cached as Ghidra recorded them (the fast gate never runs Ghidra), marked timing-dependent, each reused one listed below
- competitor replay results whose run hit the 30 s limit are never stored: they are replayed again in every run

Timing-dependent outcomes in this run: 13

- Ghidra text pe-x64-notepad.exe 0x140013154: decompile timed out (31517.924021 ms against the 30 s default); reused as the outcome ghidra-compare recorded
- m5-native/elf-a64-gofmt 0x490d0: original run timed out on 2 input(s)
- m5-native/elf-x64-tar 0x340f0: original run timed out on 1 input(s)
- m5-native/elf-x64-tar 0x38450: original run timed out on 1 input(s)
- m5-native/elf-x64-tar 0x4cbe0: original run timed out on 1 input(s)
- m5-native/macho-arm64-BootabilityBrain 0x771ac: original run timed out on 1 input(s)
- m5-native/macho-arm64-gofmt 0x100052a80: original run timed out on 3 input(s)
- m5-native/pe-x64-notepad.exe 0x140001a14: original run timed out on 2 input(s)
- m5-native-seed20261120/elf-x64-tar 0x47da0: original run timed out on 1 input(s)
- m5-native-seed20261120/elf-x64-tar 0x48ae0: original run timed out on 1 input(s)
- m5-native-seed20261120/elf-x64-tar 0x3d0c0: original run timed out on 1 input(s)
- m5-native-seed20261120/macho-arm64-gofmt 0x10005e6c0: original run timed out on 2 input(s)
- m5-native-seed20261120/pe-x64-ntdll.dll 0x18008f30c: original run timed out on 1 input(s)

## Jobs

| job | CPU | seconds | status |
| --- | ---: | ---: | --- |
| m5:macho-arm64-BootabilityBrain:20261119 | 4 | 102.79 | ok |
| m5:macho-arm64-BootabilityBrain:20261120 | 3 | 99.74 | ok |
| m5:macho-arm64-gofmt:20261119 | 3 | 82.92 | ok |
| m5:macho-arm64-gofmt:20261120 | 5 | 76.2 | ok |
| m5:pe-x64-shell32.dll:20261120 | 5 | 72.3 | ok |
| m5:pe-x64-shell32.dll:20261119 | 6 | 71.1 | ok |
| m5:elf-a64-gofmt:20261119 | 6 | 67.13 | ok |
| m5:elf-x64-python3.12:20261119 | 4 | 60.59 | ok |
| m5:elf-a64-gofmt:20261120 | 5 | 60.31 | ok |
| m5:elf-x64-python3.12:20261120 | 3 | 57.18 | ok |
| m5:pe-x64-ntdll.dll:20261120 | 5 | 33.06 | ok |
| m5:elf-x64-tar:20261120 | 6 | 32.37 | ok |
| speed:pe-x64-shell32.dll | 4 | 32.13 | ok |
| m1:pe-x64-shell32.dll | 3 | 31.71 | ok |
| m5:pe-x64-notepad.exe:20261119 | 4 | 30.86 | ok |
| m5:pe-x64-ntdll.dll:20261119 | 6 | 29.82 | ok |
| m5:elf-x64-tar:20261119 | 4 | 29.44 | ok |
| m5:pe-x64-notepad.exe:20261120 | 6 | 26.19 | ok |
| speed:elf-x64-python3.12 | 5 | 19.21 | ok |
| m1:elf-x64-python3.12 | 4 | 18.59 | ok |
| speed:macho-arm64-BootabilityBrain | 6 | 15.68 | ok |
| m1:macho-arm64-BootabilityBrain | 5 | 15.47 | ok |
| m6:pe-x64-shell32.dll | 6 | 11.19 | ok |
| speed:pe-x64-ntdll.dll | 3 | 9.59 | ok |
| m1:pe-x64-ntdll.dll | 6 | 9.16 | ok |
| m5-fixture | 3 | 8.29 | ok |
| m6:macho-arm64-BootabilityBrain | 4 | 5.99 | ok |
| m6:elf-x64-python3.12 | 4 | 5.89 | ok |
| speed:elf-a64-gofmt | 6 | 5.13 | ok |
| speed:macho-arm64-gofmt | 5 | 5.03 | ok |
| m1:macho-arm64-gofmt | 6 | 4.79 | ok |
| m1:elf-a64-gofmt | 6 | 4.77 | ok |
| m6:pe-x64-ntdll.dll | 6 | 3.6 | ok |
| m4:pe-x64-shell32.dll | 6 | 3.46 | ok |
| m4:elf-x64-tar | 4 | 3.31 | ok |
| m6:macho-arm64-gofmt | 4 | 2.98 | ok |
| m4:pe-x64-notepad.exe | 3 | 2.93 | ok |
| m4:macho-arm64-BootabilityBrain | 4 | 2.73 | ok |
| speed:elf-x64-tar | 6 | 2.52 | ok |
| m1:elf-x64-tar | 5 | 2.31 | ok |
| m4:elf-x64-python3.12 | 5 | 2.28 | ok |
| m6:elf-a64-gofmt | 4 | 2.27 | ok |
| inv:pe-x64-shell32.dll | 6 | 2.21 | ok |
| m4:elf-a64-gofmt | 6 | 2.17 | ok |
| ghidra-cache:pe-x64-shell32.dll | 6 | 1.96 | ok |
| m4:macho-arm64-gofmt | 5 | 1.94 | ok |
| ghidra-cache:macho-arm64-BootabilityBrain | 5 | 1.92 | ok |
| m4:pe-x64-ntdll.dll | 5 | 1.57 | ok |
| ghidra-cache:elf-x64-python3.12 | 3 | 1.3 | ok |
| ghidra-cache:macho-arm64-gofmt | 6 | 1.26 | ok |
| m2:pe-x64-shell32.dll | 6 | 1.25 | ok |
| ghidra-cache:pe-x64-ntdll.dll | 3 | 1.02 | ok |
| m6:elf-x64-tar | 6 | 1.01 | ok |
| ghidra-cache:elf-x64-tar | 3 | 0.92 | ok |
| ghidra-cache:elf-a64-gofmt | 5 | 0.92 | ok |
| m1:pe-x64-notepad.exe | 5 | 0.88 | ok |
| speed:pe-x64-notepad.exe | 3 | 0.84 | ok |
| m6:pe-x64-notepad.exe | 5 | 0.84 | ok |
| inv:macho-arm64-BootabilityBrain | 3 | 0.83 | ok |
| ghidra-cache:pe-x64-notepad.exe | 5 | 0.77 | ok |
| inv:elf-x64-python3.12 | 3 | 0.75 | ok |
| m3:pe-x64-shell32.dll | 5 | 0.73 | ok |
| m2:macho-arm64-BootabilityBrain | 5 | 0.7 | ok |
| m2:elf-x64-python3.12 | 6 | 0.62 | ok |
| m2:macho-arm64-gofmt | 4 | 0.56 | ok |
| m2:pe-x64-ntdll.dll | 4 | 0.52 | ok |
| m2:elf-a64-gofmt | 5 | 0.45 | ok |
| inv:pe-x64-ntdll.dll | 5 | 0.42 | ok |
| m3:macho-arm64-BootabilityBrain | 6 | 0.4 | ok |
| m3:elf-x64-python3.12 | 5 | 0.39 | ok |
| m2:elf-x64-tar | 6 | 0.31 | ok |
| inv:macho-arm64-gofmt | 5 | 0.31 | ok |
| inv:elf-a64-gofmt | 5 | 0.29 | ok |
| m2:pe-x64-notepad.exe | 3 | 0.27 | ok |
| m3:pe-x64-ntdll.dll | 6 | 0.25 | ok |
| m3:macho-arm64-gofmt | 3 | 0.24 | ok |
| m3:elf-a64-gofmt | 6 | 0.23 | ok |
| inv:elf-x64-tar | 3 | 0.22 | ok |
| inv:pe-x64-notepad.exe | 5 | 0.16 | ok |
| m3:elf-x64-tar | 5 | 0.12 | ok |
| m3:pe-x64-notepad.exe | 5 | 0.11 | ok |

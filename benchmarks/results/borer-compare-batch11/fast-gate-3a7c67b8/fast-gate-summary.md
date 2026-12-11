# Fast gate summary

Verdict: **PASS** (every correctness row equals the baseline or improves on it)

| | |
|---|---|
| Started / finished | 2026-11-26T02:24:59+0700 / 2026-11-26T02:28:25+0700 |
| Wall | 213.2 s (jobs 206.4 s) |
| CPUs | 16,17,18,19,20,21,22,23: the driver and every job are pinned to them, one job per CPU (81 jobs) |
| Load average at start / end | (4.87939453125, 4.8994140625, 4.8154296875) / (12.04833984375, 9.60693359375, 6.79345703125) |
| zword | `/root/zword-bench/b12-rebase-3a7c67b8/target/dist/zword` (source /root/zword-bench/b12-rebase-3a7c67b8) |
| Borer baseline | /root/zword-bench/b12-rebase-harness-f09f4f32/benchmarks/results/borer-compare-batch11 |
| Ghidra baseline | /root/zword-bench/b12-rebase-harness-f09f4f32/benchmarks/results/ghidra-compare-3 |
| Competitor cache | `/root/zword-bench/competitor-cache`: ghidra_m1.counts reused 8; ghidra_m6 reused 47; ghidra_texts reused 2989; inventory.functions reused 8; inventory.pick_string reused 8; m1_sweep.borer_index reused 8; m4_quality.decompile reused 1600; m5_fixture.capture reused 1; m5_native.decompile reused 1600; m5_native.replay refused 1599, reused 1600, stored 1599; m6_agent.cli reused 141; m6_agent.mcp reused 94; peers_m1.borer reused 8 |

## Where the cached competitor values came from

Every reused competitor output by step, with the run or import that stored it and when.

| step | source | reused | stored (first / last) |
| --- | --- | ---: | --- |
| ghidra_m1.counts | seeded from a finished Ghidra comparison: /root/zword-bench/b12-rebase-results/ghidra-compare-3 | 8 | 2026-11-26T02:24:06+0700 / 2026-11-26T02:24:11+0700 |
| ghidra_m6 | seeded from a finished Ghidra comparison: /root/zword-bench/b12-rebase-results/ghidra-compare-3 | 47 | 2026-11-26T02:24:07+0700 / 2026-11-26T02:24:12+0700 |
| ghidra_texts | seeded from a finished Ghidra comparison: /root/zword-bench/b12-rebase-results/ghidra-compare-3 | 2989 | 2026-11-26T02:24:06+0700 / 2026-11-26T02:24:12+0700 |
| inventory.functions | seeded from a finished gate run: /root/zword-bench/b12-rebase-results/borer-compare-batch11 | 8 | 2026-11-25T21:58:01+0700 / 2026-11-25T21:58:05+0700 |
| inventory.pick_string | seeded from a finished gate run: /root/zword-bench/b12-rebase-results/borer-compare-batch11 | 8 | 2026-11-25T21:58:01+0700 / 2026-11-25T21:58:05+0700 |
| m1_sweep.borer_index | stored by m1_sweep (run not recorded) | 8 | 2026-11-26T00:41:12+0700 / 2026-11-26T00:41:12+0700 |
| m4_quality.decompile | seeded from a finished gate run: /root/zword-bench/b12-rebase-results/borer-compare-batch11 | 1600 | 2026-11-25T21:58:01+0700 / 2026-11-25T21:58:05+0700 |
| m5_fixture.capture | seeded from a finished gate run: /root/zword-bench/fastgate-src/5693027/benchmarks/results/borer-compare-batch6 | 1 | 2026-11-21T16:52:23+0700 / 2026-11-21T16:52:23+0700 |
| m5_native.decompile | seeded from a finished gate run: /root/zword-bench/b12-rebase-results/borer-compare-batch11 | 800 | 2026-11-25T21:58:01+0700 / 2026-11-25T21:58:05+0700 |
| m5_native.decompile | stored by run fast gate int8-fast-10682c5 2026-11-25T01:48:03+0700 | 800 | 2026-11-25T01:48:35+0700 / 2026-11-25T01:55:28+0700 |
| m5_native.replay | stored by run fast gate before-1 2026-11-25T01:54:58+0700 | 90 | 2026-11-25T01:55:30+0700 / 2026-11-25T01:56:36+0700 |
| m5_native.replay | stored by run fast gate int8-fast-10682c5 2026-11-25T01:48:03+0700 | 1510 | 2026-11-25T01:48:39+0700 / 2026-11-25T01:56:27+0700 |
| m6_agent.cli | stored by m6_agent (run not recorded) | 141 | 2026-11-26T00:52:03+0700 / 2026-11-26T00:52:03+0700 |
| m6_agent.mcp | stored by m6_agent (run not recorded) | 16 | 2026-11-26T00:52:03+0700 / 2026-11-26T00:52:03+0700 |
| m6_agent.mcp | stored by run fast gate b11-floor-fast-int8-1023d541 2026-11-25T20:07:03+0700 | 10 | 2026-11-25T20:09:44+0700 / 2026-11-25T20:09:44+0700 |
| m6_agent.mcp | stored by run fast gate gate-55abd31 2026-11-25T02:34:53+0700 | 20 | 2026-11-25T02:36:53+0700 / 2026-11-25T02:41:09+0700 |
| m6_agent.mcp | stored by run fast gate int8-fast-10682c5 2026-11-25T01:48:03+0700 | 48 | 2026-11-25T01:52:05+0700 / 2026-11-25T01:53:17+0700 |
| peers_m1.borer | seeded from a finished Ghidra comparison: /root/zword-bench/b12-rebase-results/ghidra-compare-3 | 8 | 2026-11-26T02:24:07+0700 / 2026-11-26T02:24:12+0700 |

## Borer gate

Rows by status: not measured: fast gate 112, same 171

Winners of the non-timing rows, now / baseline: borer 7 / 7, informational 8 / 8, n/a 1 / 1, tie 66 / 66, zword 89 / 89 (equal)

Correctness facts compared: 2182, equal 2181; zword changed 0 (regressed 0), competitor changed 0 (with changed inputs 0), other changed 1, missing now 0, new now 0.

### Rows that changed against the baseline (0; regressions first)

None.

Facts, other changed (1):

- self_check/failed: baseline 3, now 0

### Every loss now (7: a competitor is ahead of zword)

| row | values now | winner | status |
| --- | --- | --- | --- |
| 4 quality / pe-x64-ntdll.dll / lines per instruction (median) | zword 0.5833, borer 0.5714 | borer | same |
| 4 quality / elf-x64-tar / lines per instruction (median) | zword 0.5763, borer 0.5625 | borer | same |
| 4 quality / elf-a64-gofmt / share with named call targets (functions with calls) | zword 0.9945, borer 0.9945 | borer | same |
| 1 sweep / macho-arm64-BootabilityBrain / functions discovered | zword 13905, borer 13952 | borer | same |
| 4 quality / macho-arm64-BootabilityBrain / share with named call targets (functions with calls) | zword 0.9649, borer 1 | borer | same |
| 4 quality / macho-arm64-gofmt / lines per instruction (median) | zword 0.6598, borer 0.6571 | borer | same |
| 6 agent task / macho-arm64-gofmt / find_by_string in one call | zword False, borer True | borer | same |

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

Winners of the non-timing rows, now / baseline: Borer 5 / 5, Ghidra 7 / 7, n/a 1 / 1, tie (Borer, Ghidra) 1 / 1, tie (zword, Borer) 18 / 18, tie (zword, Borer, Ghidra) 48 / 48, tie (zword, Ghidra) 6 / 6, zword 106 / 106 (equal)

Correctness facts compared: 1128, equal 1128; zword changed 0 (regressed 0), competitor changed 0 (with changed inputs 0), other changed 0, missing now 0, new now 0.

### Rows that changed against the baseline (0; regressions first)

None.

### Every loss now (13: a competitor is ahead of zword)

| row | values now | winner | status |
| --- | --- | --- | --- |
| 1 whole binary / macho-arm64-gofmt / functions found | zword 3254, borer 3252, ghidra 3321 | Ghidra | same |
| 1 whole binary / macho-arm64-gofmt / functions decompiled | zword 3254, borer 3252, ghidra 3321 | Ghidra | same |
| 1 whole binary / macho-arm64-BootabilityBrain / functions found | zword 13905, borer 13952, ghidra 14228 | Ghidra | same |
| 1 whole binary / macho-arm64-BootabilityBrain / functions decompiled | zword 13905, borer 13952, ghidra 14228 | Ghidra | same |
| 4 quality / elf-x64-tar / lines per instruction (median) | zword 0.5763, borer 0.5625, ghidra 0.6064 | Borer | same |
| 4 quality / elf-x64-tar / share with named call targets | zword 0.8436, borer 0.838, ghidra 0.8626 | Ghidra | same |
| 4 quality / macho-arm64-gofmt / lines per instruction (median) | zword 0.6598, borer 0.6571, ghidra 0.9759 | Borer | same |
| 4 quality / elf-a64-gofmt / share with named call targets | zword 0.9945, borer 0.9945, ghidra 0.1768 | Borer | same |
| 4 quality / pe-x64-ntdll.dll / lines per instruction (median) | zword 0.5833, borer 0.5714, ghidra 0.7069 | Borer | same |
| 4 quality / elf-x64-python3.12 / share with named call targets | zword 0.8908, borer 0.8844, ghidra 0.8977 | Ghidra | same |
| 4 quality / macho-arm64-BootabilityBrain / share with named call targets | zword 0.9649, borer 1, ghidra 0.897 | Borer | same |
| 5 native replay / pe-x64-ntdll.dll / seed 20261120: functions whose text ran to the end on an input | zword 62, borer 53, ghidra 63 | Ghidra | same |
| 6 agent task / macho-arm64-gofmt / find_by_string: answered correctly in one call | zword 0, borer 1, ghidra 1 | tie (Borer, Ghidra) | same |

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

Baseline: `/root/zword-bench/b12-rebase-harness-f09f4f32/benchmarks/replay/fast-gate/speed-baseline.json` (commit 3a7c67b8, build profile dist). A binary regresses at more instructions than the threshold over the baseline, or more peak RSS than the RSS threshold. Instructions count import, sweep-prepare and sweep-run, user mode only.

| binary | status | instructions | baseline | delta | peak RSS KiB | baseline | delta | sweep counts |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| elf-a64-gofmt | same | 35,299,689,275 | 35,293,585,842 | +0.02% | 26,380 | 26,240 | +0.53% | unchanged |
| elf-x64-python3.12 | same | 137,167,406,830 | 137,199,771,347 | -0.02% | 35,328 | 34,952 | +1.08% | unchanged |
| elf-x64-tar | same | 11,659,475,406 | 11,659,054,762 | +0.00% | 26,292 | 26,248 | +0.17% | unchanged |
| macho-arm64-BootabilityBrain | same | 90,052,935,765 | 90,042,984,592 | +0.01% | 45,824 | 45,784 | +0.09% | unchanged |
| macho-arm64-gofmt | same | 34,658,476,756 | 34,642,942,060 | +0.04% | 27,896 | 27,972 | -0.27% | unchanged |
| pe-x64-notepad.exe | same | 4,250,151,651 | 4,250,532,311 | -0.01% | 39,048 | 39,200 | -0.39% | unchanged |
| pe-x64-ntdll.dll | same | 63,851,836,495 | 63,853,138,935 | -0.00% | 36,408 | 36,592 | -0.50% | unchanged |
| pe-x64-shell32.dll | same | 177,960,426,931 | 177,955,425,337 | +0.00% | 56,992 | 57,376 | -0.67% | unchanged |

## Native replay: original runs set aside

Every original run is executed twice, the second time under address-space randomization. An input on which the two executions differ, or which ended at a limit that depends on the host's load, is set aside: recorded with its reason and compared for no tool (native-replay/README.md, "Reproducible original runs").

Set aside in this run: 0 input(s) of 0 function(s); budget: instructions; second executions: 274.2 s of job time in all.

| seed | binary | functions with an input set aside | inputs set aside | of them completed | functions left without a reproducible input | reasons | second executions (s) |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| 20261119 | elf-a64-gofmt | 0 | 0 | 0 | 0 | - | 20.4 |
| 20261119 | elf-x64-python3.12 | 0 | 0 | 0 | 0 | - | 24.2 |
| 20261119 | elf-x64-tar | 0 | 0 | 0 | 0 | - | 2.7 |
| 20261119 | macho-arm64-BootabilityBrain | 0 | 0 | 0 | 0 | - | 32.4 |
| 20261119 | macho-arm64-gofmt | 0 | 0 | 0 | 0 | - | 19.2 |
| 20261119 | pe-x64-notepad.exe | 0 | 0 | 0 | 0 | - | 15.5 |
| 20261119 | pe-x64-ntdll.dll | 0 | 0 | 0 | 0 | - | 6.3 |
| 20261119 | pe-x64-shell32.dll | 0 | 0 | 0 | 0 | - | 23.0 |
| 20261120 | elf-a64-gofmt | 0 | 0 | 0 | 0 | - | 19.5 |
| 20261120 | elf-x64-python3.12 | 0 | 0 | 0 | 0 | - | 24.2 |
| 20261120 | elf-x64-tar | 0 | 0 | 0 | 0 | - | 3.7 |
| 20261120 | macho-arm64-BootabilityBrain | 0 | 0 | 0 | 0 | - | 32.0 |
| 20261120 | macho-arm64-gofmt | 0 | 0 | 0 | 0 | - | 18.9 |
| 20261120 | pe-x64-notepad.exe | 0 | 0 | 0 | 0 | - | 2.7 |
| 20261120 | pe-x64-ntdll.dll | 0 | 0 | 0 | 0 | - | 6.5 |
| 20261120 | pe-x64-shell32.dll | 0 | 0 | 0 | 0 | - | 23.0 |

## Timing-dependent by design

- metric 1: a sweep that exhausts SWEEP_BUDGET_S (900 s) stops with budget_exhausted; its counts depend on speed
- metric 5: a replay run ends as a timeout at its instruction budget, the same point of the run on every host and under any load, so that outcome is not timing-dependent. A run that ends at the CPU-time or wall limit instead (the budget itself on a host without an instruction counter) is: for an original run that input is set aside for every tool, for a text it is listed below
- metric 6: zword's one-call answers run with --budget-ms 600000; a reply saying it is still preparing would be timing-dependent (the default-budget run, which tests exactly that, is left out of the fast gate)
- Ghidra: decompile timeouts (30 s per function), in its whole-binary run and in its exported texts; cached as Ghidra recorded them (the fast gate never runs Ghidra), marked timing-dependent, each reused one listed below
- competitor replay results whose run ended at the CPU-time or wall limit are never stored: they are replayed again in every run

Timing-dependent outcomes in this run: 0 (none).


## Jobs

| job | CPU | seconds | status |
| --- | ---: | ---: | --- |
| m5:macho-arm64-BootabilityBrain:20261119 | 21 | 128.51 | ok |
| m5:macho-arm64-BootabilityBrain:20261120 | 19 | 119.71 | ok |
| m5:pe-x64-shell32.dll:20261120 | 22 | 112.05 | ok |
| m5:pe-x64-shell32.dll:20261119 | 16 | 111.24 | ok |
| m5:elf-x64-python3.12:20261120 | 20 | 94.92 | ok |
| m5:elf-x64-python3.12:20261119 | 17 | 93.07 | ok |
| m5:elf-a64-gofmt:20261120 | 18 | 85.03 | ok |
| m5:elf-a64-gofmt:20261119 | 23 | 83.1 | ok |
| m5:macho-arm64-gofmt:20261119 | 23 | 78.89 | ok |
| m5:macho-arm64-gofmt:20261120 | 17 | 78.88 | ok |
| m5:pe-x64-notepad.exe:20261119 | 16 | 66.85 | ok |
| m5:pe-x64-ntdll.dll:20261119 | 18 | 54.68 | ok |
| m5:pe-x64-ntdll.dll:20261120 | 22 | 53.04 | ok |
| m5:elf-x64-tar:20261120 | 19 | 42.36 | ok |
| m5:elf-x64-tar:20261119 | 20 | 41.78 | ok |
| m5:pe-x64-notepad.exe:20261120 | 21 | 40.66 | ok |
| speed:pe-x64-shell32.dll | 23 | 25.04 | ok |
| m1:pe-x64-shell32.dll | 16 | 23.88 | ok |
| speed:elf-x64-python3.12 | 22 | 15.87 | ok |
| m1:elf-x64-python3.12 | 17 | 15.8 | ok |
| m6:pe-x64-shell32.dll | 18 | 12.9 | ok |
| speed:macho-arm64-BootabilityBrain | 21 | 11.77 | ok |
| m1:macho-arm64-BootabilityBrain | 18 | 11.59 | ok |
| m5-fixture | 20 | 8.13 | ok |
| speed:pe-x64-ntdll.dll | 20 | 8.01 | ok |
| m1:pe-x64-ntdll.dll | 19 | 7.71 | ok |
| m6:elf-x64-python3.12 | 20 | 6.42 | ok |
| m6:macho-arm64-BootabilityBrain | 20 | 6.36 | ok |
| m4:pe-x64-shell32.dll | 20 | 5.25 | ok |
| speed:elf-a64-gofmt | 19 | 4.21 | ok |
| m1:elf-a64-gofmt | 20 | 4.17 | ok |
| speed:macho-arm64-gofmt | 18 | 4.15 | ok |
| m1:macho-arm64-gofmt | 21 | 4.08 | ok |
| m6:pe-x64-ntdll.dll | 18 | 3.7 | ok |
| m6:macho-arm64-gofmt | 20 | 3.22 | ok |
| m4:elf-x64-tar | 20 | 2.95 | ok |
| m4:pe-x64-notepad.exe | 22 | 2.77 | ok |
| m4:macho-arm64-BootabilityBrain | 19 | 2.62 | ok |
| m6:elf-a64-gofmt | 18 | 2.4 | ok |
| m4:macho-arm64-gofmt | 18 | 2.31 | ok |
| inv:pe-x64-shell32.dll | 16 | 2.28 | ok |
| ghidra-cache:pe-x64-shell32.dll | 16 | 2.16 | ok |
| m4:elf-x64-python3.12 | 18 | 2.06 | ok |
| m4:elf-a64-gofmt | 19 | 2.06 | ok |
| m4:pe-x64-ntdll.dll | 18 | 2.0 | ok |
| ghidra-cache:macho-arm64-BootabilityBrain | 19 | 1.98 | ok |
| speed:elf-x64-tar | 19 | 1.56 | ok |
| m1:elf-x64-tar | 22 | 1.51 | ok |
| ghidra-cache:elf-x64-python3.12 | 17 | 1.32 | ok |
| ghidra-cache:macho-arm64-gofmt | 18 | 1.27 | ok |
| ghidra-cache:pe-x64-ntdll.dll | 20 | 1.05 | ok |
| m6:elf-x64-tar | 18 | 1.03 | ok |
| m2:pe-x64-shell32.dll | 19 | 1.02 | ok |
| ghidra-cache:elf-x64-tar | 21 | 0.93 | ok |
| ghidra-cache:elf-a64-gofmt | 20 | 0.93 | ok |
| m6:pe-x64-notepad.exe | 18 | 0.88 | ok |
| m2:elf-x64-python3.12 | 18 | 0.84 | ok |
| ghidra-cache:pe-x64-notepad.exe | 19 | 0.77 | ok |
| inv:macho-arm64-BootabilityBrain | 20 | 0.77 | ok |
| speed:pe-x64-notepad.exe | 20 | 0.74 | ok |
| inv:elf-x64-python3.12 | 17 | 0.73 | ok |
| m1:pe-x64-notepad.exe | 23 | 0.71 | ok |
| m2:macho-arm64-gofmt | 20 | 0.63 | ok |
| m2:pe-x64-ntdll.dll | 22 | 0.57 | ok |
| m2:elf-a64-gofmt | 19 | 0.55 | ok |
| m2:macho-arm64-BootabilityBrain | 19 | 0.46 | ok |
| inv:pe-x64-ntdll.dll | 19 | 0.39 | ok |
| m3:pe-x64-shell32.dll | 18 | 0.34 | ok |
| m2:pe-x64-notepad.exe | 19 | 0.32 | ok |
| inv:macho-arm64-gofmt | 19 | 0.32 | ok |
| m2:elf-x64-tar | 22 | 0.29 | ok |
| inv:elf-a64-gofmt | 20 | 0.29 | ok |
| m3:macho-arm64-BootabilityBrain | 18 | 0.26 | ok |
| m3:pe-x64-ntdll.dll | 20 | 0.21 | ok |
| inv:elf-x64-tar | 20 | 0.21 | ok |
| m3:elf-x64-python3.12 | 19 | 0.21 | ok |
| m3:macho-arm64-gofmt | 18 | 0.21 | ok |
| inv:pe-x64-notepad.exe | 20 | 0.17 | ok |
| m3:elf-a64-gofmt | 18 | 0.16 | ok |
| m3:elf-x64-tar | 18 | 0.12 | ok |
| m3:pe-x64-notepad.exe | 21 | 0.1 | ok |

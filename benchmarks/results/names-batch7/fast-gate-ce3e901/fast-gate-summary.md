# Fast gate summary

Verdict: **PASS** (every correctness row equals the baseline or improves on it)

| | |
|---|---|
| Started / finished | 2026-11-21T21:43:07+0700 / 2026-11-21T21:47:57+0700 |
| Wall | 289.4 s (jobs 283.2 s) |
| CPUs | 12,13,14,15: the driver and every job are pinned to them, one job per CPU (81 jobs) |
| Load average at start / end | (6.14208984375, 7.65087890625, 12.03466796875) / (8.16259765625, 8.8271484375, 11.4072265625) |
| zword | `/root/zword-bench/b7-names-ce3e901/target/release/zword` (source /root/zword-bench/b7-names-ce3e901) |
| Borer baseline | /root/zword-bench/b7-names-ce3e901/benchmarks/results/borer-compare-batch6 |
| Ghidra baseline | /root/zword-bench/b7-names-ce3e901/benchmarks/results/ghidra-compare-2 |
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
| m5_native.replay | stored by run fast gate fast-b7-names-383f7ff 2026-11-21T21:30:25+0700 | 3199 | 2026-11-21T21:31:32+0700 / 2026-11-21T21:38:09+0700 |
| m6_agent.cli | stored by run fast gate fast-review-r1 2026-11-21T16:52:52+0700 | 141 | 2026-11-21T16:56:20+0700 / 2026-11-21T16:58:28+0700 |
| m6_agent.mcp | stored by run fast gate fast-review-r1 2026-11-21T16:52:52+0700 | 94 | 2026-11-21T16:56:21+0700 / 2026-11-21T16:58:28+0700 |
| peers_m1.borer | seeded from a finished Ghidra comparison: /root/zword-bench/fastgate-src/5693027/benchmarks/results/ghidra-compare-2 | 8 | 2026-11-21T16:52:28+0700 / 2026-11-21T16:52:32+0700 |

## Borer gate

Rows by status: improved 2, not measured: fast gate 112, same 161

Winners of the non-timing rows, now / baseline: borer 11 / 12, n/a 1 / 1, tie 68 / 68, zword 83 / 82 (DIFFERENT)

Correctness facts compared: 2086, equal 2006; zword changed 80 (regressed 0), competitor changed 0 (with changed inputs 0), other changed 0, missing now 0, new now 0.

### Rows that changed against the baseline (2; regressions first)

| status | row | zword now | zword baseline | winner now | winner baseline |
| --- | --- | ---: | ---: | --- | --- |
| improved | 4 quality / pe-x64-notepad.exe / share with named call targets (functions with calls) | 0.7637 | 0.6484 | zword | zword |
| improved | 4 quality / pe-x64-shell32.dll / share with named call targets (functions with calls) | 0.5707 | 0.466 | zword | borer |

Facts, zword changed (80):

- m2/elf-a64-gofmt/zword_cli/zword_lines: baseline 23, now 22
- m2/elf-a64-gofmt/zword_cli_onecall/zword_full_pseudocode_lines: baseline 23, now 22
- m2/elf-a64-gofmt/zword_cli_onecall/zword_lines: baseline 23, now 22
- m2/elf-a64-gofmt/zword_cli_onecall_entry/zword_full_pseudocode_lines: baseline 23, now 22
- m2/elf-a64-gofmt/zword_cli_onecall_entry/zword_lines: baseline 23, now 22
- m2/elf-a64-gofmt/zword_mcp_durable/zword_lines: baseline 23, now 22
- m2/elf-a64-gofmt/zword_mcp_onecall/zword_full_pseudocode_lines: baseline 23, now 22
- m2/elf-a64-gofmt/zword_mcp_onecall/zword_lines: baseline 23, now 22
- m2/elf-a64-gofmt/zword_mcp_preview/zword_full_pseudocode_lines: baseline 23, now 22
- m2/elf-a64-gofmt/zword_mcp_preview/zword_lines: baseline 23, now 22
- m2/elf-x64-tar/zword_cli/zword_lines: baseline 68, now 67
- m2/elf-x64-tar/zword_cli_onecall/zword_full_pseudocode_lines: baseline 68, now 67
- m2/elf-x64-tar/zword_cli_onecall/zword_lines: baseline 68, now 67
- m2/elf-x64-tar/zword_cli_onecall_entry/zword_full_pseudocode_lines: baseline 68, now 67
- m2/elf-x64-tar/zword_cli_onecall_entry/zword_lines: baseline 68, now 67
- m2/elf-x64-tar/zword_mcp_durable/zword_lines: baseline 68, now 67
- m2/elf-x64-tar/zword_mcp_onecall/zword_full_pseudocode_lines: baseline 68, now 67
- m2/elf-x64-tar/zword_mcp_onecall/zword_lines: baseline 68, now 67
- m2/elf-x64-tar/zword_mcp_preview/zword_complete_answer: baseline False, now True
- m2/elf-x64-tar/zword_mcp_preview/zword_full_pseudocode_lines: baseline 68, now 67
- m2/macho-arm64-BootabilityBrain/zword_cli/zword_lines: baseline 25, now 24
- m2/macho-arm64-BootabilityBrain/zword_cli_onecall/zword_full_pseudocode_lines: baseline 25, now 24
- m2/macho-arm64-BootabilityBrain/zword_cli_onecall/zword_lines: baseline 25, now 24
- m2/macho-arm64-BootabilityBrain/zword_cli_onecall_entry/zword_full_pseudocode_lines: baseline 25, now 24
- m2/macho-arm64-BootabilityBrain/zword_cli_onecall_entry/zword_lines: baseline 25, now 24
- m2/macho-arm64-BootabilityBrain/zword_mcp_durable/zword_lines: baseline 25, now 24
- m2/macho-arm64-BootabilityBrain/zword_mcp_onecall/zword_full_pseudocode_lines: baseline 25, now 24
- m2/macho-arm64-BootabilityBrain/zword_mcp_onecall/zword_lines: baseline 25, now 24
- m2/macho-arm64-BootabilityBrain/zword_mcp_preview/zword_complete_answer: baseline False, now True
- m2/macho-arm64-BootabilityBrain/zword_mcp_preview/zword_full_pseudocode_lines: baseline 25, now 24
- m2/macho-arm64-gofmt/zword_cli/zword_lines: baseline 88, now 87
- m2/macho-arm64-gofmt/zword_cli_onecall/zword_full_pseudocode_lines: baseline 88, now 87
- m2/macho-arm64-gofmt/zword_cli_onecall/zword_lines: baseline 88, now 87
- m2/macho-arm64-gofmt/zword_cli_onecall_entry/zword_full_pseudocode_lines: baseline 88, now 87
- m2/macho-arm64-gofmt/zword_cli_onecall_entry/zword_lines: baseline 88, now 87
- m2/macho-arm64-gofmt/zword_mcp_durable/zword_lines: baseline 88, now 87
- m2/macho-arm64-gofmt/zword_mcp_onecall/zword_full_pseudocode_lines: baseline 88, now 87
- m2/macho-arm64-gofmt/zword_mcp_onecall/zword_lines: baseline 88, now 87
- m2/macho-arm64-gofmt/zword_mcp_preview/zword_full_pseudocode_lines: baseline 88, now 87
- m2/macho-arm64-gofmt/zword_mcp_preview/zword_lines: baseline 88, now 87
- m3/elf-a64-gofmt/zword_cli/zword_lines: baseline 23, now 22
- m3/elf-a64-gofmt/zword_cli_onecall/zword_lines: baseline 23, now 22
- m3/elf-a64-gofmt/zword_mcp_live/zword_lines: baseline 23, now 22
- m3/elf-a64-gofmt/zword_mcp_onecall_live/zword_lines: baseline 23, now 22
- m3/elf-x64-tar/zword_cli/zword_lines: baseline 68, now 67
- m3/elf-x64-tar/zword_cli_onecall/zword_lines: baseline 68, now 67
- m3/elf-x64-tar/zword_mcp_live/zword_lines: baseline 68, now 67
- m3/elf-x64-tar/zword_mcp_onecall_live/zword_lines: baseline 68, now 67
- m3/macho-arm64-BootabilityBrain/zword_cli/zword_lines: baseline 25, now 24
- m3/macho-arm64-BootabilityBrain/zword_cli_onecall/zword_lines: baseline 25, now 24
- m3/macho-arm64-BootabilityBrain/zword_mcp_live/zword_lines: baseline 25, now 24
- m3/macho-arm64-BootabilityBrain/zword_mcp_onecall_live/zword_lines: baseline 25, now 24
- m3/macho-arm64-gofmt/zword_cli/zword_lines: baseline 88, now 87
- m3/macho-arm64-gofmt/zword_cli_onecall/zword_lines: baseline 88, now 87
- m3/macho-arm64-gofmt/zword_mcp_live/zword_lines: baseline 88, now 87
- m3/macho-arm64-gofmt/zword_mcp_onecall_live/zword_lines: baseline 88, now 87
- m4/elf-x64-tar/branching/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.8733333333333333, now 0.88
- m4/elf-x64-tar/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.8611111111111112, now 0.8666666666666667
- m4/pe-x64-notepad.exe/branching/zword/share_named_call_targets_among_functions_with_calls: baseline 0.7669172932330827, now 0.8045112781954887
- m4/pe-x64-notepad.exe/branching/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.832, now 0.872
- m4/pe-x64-notepad.exe/branching/zword/share_named_call_targets_of_sample: baseline 0.7391304347826086, now 0.7753623188405797
- m4/pe-x64-notepad.exe/zword/share_named_call_targets_among_functions_with_calls: baseline 0.6483516483516484, now 0.7637362637362637
- m4/pe-x64-notepad.exe/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.7011494252873564, now 0.8218390804597702
- m4/pe-x64-notepad.exe/zword/share_named_call_targets_of_sample: baseline 0.59, now 0.695
- m4/pe-x64-shell32.dll/branching/zword/share_named_call_targets_among_functions_with_calls: baseline 0.5483870967741935, now 0.6290322580645161
- m4/pe-x64-shell32.dll/branching/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.6611570247933884, now 0.7355371900826446
- m4/pe-x64-shell32.dll/branching/zword/share_named_call_targets_of_sample: baseline 0.53125, now 0.609375
- m4/pe-x64-shell32.dll/zword/share_named_call_targets_among_functions_with_calls: baseline 0.46596858638743455, now 0.5706806282722513
- m4/pe-x64-shell32.dll/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.5483870967741935, now 0.6505376344086021
- m4/pe-x64-shell32.dll/zword/share_named_call_targets_of_sample: baseline 0.445, now 0.545
- m6/elf-a64-gofmt/decompile/zword_baseline_route/full_pseudocode_lines: baseline 23, now 22
- m6/elf-a64-gofmt/decompile/zword_baseline_route/preview_lines: baseline 23, now 22
- m6/elf-x64-tar/decompile/zword_baseline_route/full_pseudocode_lines: baseline 68, now 67
- m6/elf-x64-tar/decompile/zword_baseline_route/one_call: baseline False, now True
- m6/elf-x64-tar/decompile/zword_baseline_route/one_call_truncated: baseline True, now False
- m6/macho-arm64-BootabilityBrain/decompile/zword_baseline_route/full_pseudocode_lines: baseline 25, now 24
- m6/macho-arm64-BootabilityBrain/decompile/zword_baseline_route/one_call: baseline False, now True
- m6/macho-arm64-BootabilityBrain/decompile/zword_baseline_route/one_call_truncated: baseline True, now False
- m6/macho-arm64-gofmt/decompile/zword_baseline_route/full_pseudocode_lines: baseline 88, now 87
- m6/macho-arm64-gofmt/decompile/zword_baseline_route/preview_lines: baseline 88, now 87

### Every loss now (11: a competitor is ahead of zword)

| row | values now | winner | status |
| --- | --- | --- | --- |
| 1 sweep / pe-x64-notepad.exe / share of functions finished without a partial/failed/panic flag | zword 0.9675, borer 1 | borer | same |
| 1 sweep / pe-x64-ntdll.dll / share of functions finished without a partial/failed/panic flag | zword 0.9377, borer 1 | borer | same |
| 4 quality / pe-x64-ntdll.dll / lines per instruction (median) | zword 0.625, borer 0.5714 | borer | same |
| 4 quality / pe-x64-ntdll.dll / share with named call targets (functions with calls) | zword 0.744, borer 0.746 | borer | same |
| 1 sweep / pe-x64-shell32.dll / share of functions finished without a partial/failed/panic flag | zword 0.9785, borer 1 | borer | same |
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

Rows by status: improved 2, not measured: fast gate 240, same 190

Winners of the non-timing rows, now / baseline: Borer 3 / 4, Ghidra 8 / 9, n/a 1 / 1, tie (zword, Borer) 14 / 14, tie (zword, Borer, Ghidra) 53 / 53, tie (zword, Ghidra) 8 / 8, zword 105 / 103 (DIFFERENT)

Correctness facts compared: 1128, equal 1119; zword changed 9 (regressed 0), competitor changed 0 (with changed inputs 0), other changed 0, missing now 0, new now 0.

### Rows that changed against the baseline (2; regressions first)

| status | row | zword now | zword baseline | winner now | winner baseline |
| --- | --- | ---: | ---: | --- | --- |
| improved | 4 quality / pe-x64-notepad.exe / share with named call targets | 0.7637 | 0.6484 | zword | Ghidra |
| improved | 4 quality / pe-x64-shell32.dll / share with named call targets | 0.5707 | 0.466 | zword | Borer |

Facts, zword changed (9):

- gc/4 quality/pe-x64-notepad.exe/share with named call targets/zword: baseline 0.6483516483516484, now 0.7637362637362637
- gc/4 quality/pe-x64-shell32.dll/share with named call targets/zword: baseline 0.46596858638743455, now 0.5706806282722513
- gc/m4/elf-x64-tar/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.8611111111111112, now 0.8666666666666667
- gc/m4/pe-x64-notepad.exe/zword/share_named_call_targets_among_functions_with_calls: baseline 0.6483516483516484, now 0.7637362637362637
- gc/m4/pe-x64-notepad.exe/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.7011494252873564, now 0.8218390804597702
- gc/m4/pe-x64-notepad.exe/zword/share_named_call_targets_of_sample: baseline 0.59, now 0.695
- gc/m4/pe-x64-shell32.dll/zword/share_named_call_targets_among_functions_with_calls: baseline 0.46596858638743455, now 0.5706806282722513
- gc/m4/pe-x64-shell32.dll/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.5483870967741935, now 0.6505376344086021
- gc/m4/pe-x64-shell32.dll/zword/share_named_call_targets_of_sample: baseline 0.445, now 0.545

### Every loss now (11: a competitor is ahead of zword)

| row | values now | winner | status |
| --- | --- | --- | --- |
| 1 whole binary / macho-arm64-gofmt / functions found | zword 3254, borer 3252, ghidra 3321 | Ghidra | same |
| 1 whole binary / macho-arm64-gofmt / functions decompiled | zword 3254, borer 3252, ghidra 3321 | Ghidra | same |
| 1 whole binary / macho-arm64-BootabilityBrain / functions found | zword 13957, borer 13952, ghidra 14228 | Ghidra | same |
| 1 whole binary / macho-arm64-BootabilityBrain / functions decompiled | zword 13957, borer 13952, ghidra 14228 | Ghidra | same |
| 4 quality / elf-x64-tar / share with named call targets | zword 0.8587, borer 0.8595, ghidra 0.8656 | Ghidra | same |
| 4 quality / pe-x64-ntdll.dll / lines per instruction (median) | zword 0.625, borer 0.5714, ghidra 0.7319 | Borer | same |
| 4 quality / pe-x64-ntdll.dll / share with named call targets | zword 0.744, borer 0.746, ghidra 0.5741 | Borer | same |
| 4 quality / elf-x64-python3.12 / share with named call targets | zword 0.8362, borer 0.8034, ghidra 0.8371 | Ghidra | same |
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

Baseline: `/root/zword-bench/b7-names-ce3e901/benchmarks/replay/fast-gate/speed-baseline.json` (commit 62bf972). A binary regresses at more instructions than the threshold over the baseline, or more peak RSS than the RSS threshold. Instructions count import, sweep-prepare and sweep-run, user mode only.

| binary | status | instructions | baseline | delta | peak RSS KiB | baseline | delta | sweep counts |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| elf-a64-gofmt | same | 42,153,799,330 | 42,106,378,922 | +0.11% | 29,840 | 29,352 | +1.66% | unchanged |
| elf-x64-python3.12 | same | 165,304,039,512 | 164,988,766,446 | +0.19% | 44,548 | 43,604 | +2.16% | unchanged |
| elf-x64-tar | same | 17,209,731,833 | 17,189,086,631 | +0.12% | 30,184 | 29,512 | +2.28% | unchanged |
| macho-arm64-BootabilityBrain | same | 113,273,783,781 | 113,158,708,071 | +0.10% | 49,248 | 48,832 | +0.85% | unchanged |
| macho-arm64-gofmt | same | 40,900,747,323 | 40,832,544,571 | +0.17% | 31,488 | 31,148 | +1.09% | unchanged |
| pe-x64-notepad.exe | same | 4,598,821,553 | 4,589,620,339 | +0.20% | 39,560 | 39,368 | +0.49% | unchanged |
| pe-x64-ntdll.dll | same | 75,830,618,603 | 75,606,148,041 | +0.30% | 43,828 | 43,812 | +0.04% | unchanged |
| pe-x64-shell32.dll | same | 215,150,242,906 | 214,711,572,309 | +0.20% | 61,888 | 60,292 | +2.65% | unchanged |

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
| m5:macho-arm64-BootabilityBrain:20261119 | 15 | 102.12 | ok |
| m5:macho-arm64-BootabilityBrain:20261120 | 12 | 99.5 | ok |
| m5:macho-arm64-gofmt:20261119 | 12 | 77.0 | ok |
| m5:pe-x64-shell32.dll:20261120 | 14 | 71.2 | ok |
| m5:macho-arm64-gofmt:20261120 | 14 | 71.09 | ok |
| m5:pe-x64-shell32.dll:20261119 | 13 | 69.68 | ok |
| m5:elf-a64-gofmt:20261119 | 13 | 68.43 | ok |
| m5:elf-a64-gofmt:20261120 | 14 | 60.87 | ok |
| m5:elf-x64-python3.12:20261119 | 12 | 58.32 | ok |
| m5:elf-x64-python3.12:20261120 | 15 | 55.56 | ok |
| m1:pe-x64-shell32.dll | 12 | 42.64 | ok |
| speed:pe-x64-shell32.dll | 15 | 42.39 | ok |
| m5:pe-x64-ntdll.dll:20261120 | 14 | 32.87 | ok |
| m5:elf-x64-tar:20261120 | 13 | 30.93 | ok |
| m5:pe-x64-ntdll.dll:20261119 | 13 | 29.46 | ok |
| m5:elf-x64-tar:20261119 | 15 | 28.65 | ok |
| m5:pe-x64-notepad.exe:20261119 | 15 | 27.04 | ok |
| m5:pe-x64-notepad.exe:20261120 | 13 | 22.52 | ok |
| speed:elf-x64-python3.12 | 14 | 21.74 | ok |
| m1:elf-x64-python3.12 | 13 | 20.78 | ok |
| speed:macho-arm64-BootabilityBrain | 13 | 19.71 | ok |
| m1:macho-arm64-BootabilityBrain | 14 | 19.07 | ok |
| m6:pe-x64-shell32.dll | 13 | 11.29 | ok |
| speed:pe-x64-ntdll.dll | 13 | 10.44 | ok |
| m1:pe-x64-ntdll.dll | 15 | 10.26 | ok |
| m5-fixture | 12 | 7.31 | ok |
| m6:elf-x64-python3.12 | 15 | 5.92 | ok |
| m6:macho-arm64-BootabilityBrain | 15 | 5.89 | ok |
| speed:elf-a64-gofmt | 12 | 5.65 | ok |
| speed:macho-arm64-gofmt | 14 | 5.56 | ok |
| m1:macho-arm64-gofmt | 15 | 5.55 | ok |
| m1:elf-a64-gofmt | 15 | 5.47 | ok |
| m6:pe-x64-ntdll.dll | 13 | 3.57 | ok |
| m4:pe-x64-shell32.dll | 13 | 3.55 | ok |
| m4:elf-x64-tar | 15 | 3.36 | ok |
| m4:pe-x64-notepad.exe | 12 | 3.16 | ok |
| m6:macho-arm64-gofmt | 15 | 2.9 | ok |
| m4:macho-arm64-BootabilityBrain | 15 | 2.76 | ok |
| m1:elf-x64-tar | 14 | 2.6 | ok |
| speed:elf-x64-tar | 12 | 2.57 | ok |
| m6:elf-a64-gofmt | 15 | 2.38 | ok |
| m4:elf-x64-python3.12 | 14 | 2.2 | ok |
| m4:elf-a64-gofmt | 13 | 2.12 | ok |
| inv:pe-x64-shell32.dll | 14 | 2.05 | ok |
| m4:macho-arm64-gofmt | 14 | 2.03 | ok |
| ghidra-cache:pe-x64-shell32.dll | 13 | 1.92 | ok |
| ghidra-cache:macho-arm64-BootabilityBrain | 14 | 1.83 | ok |
| m4:pe-x64-ntdll.dll | 14 | 1.63 | ok |
| m2:pe-x64-shell32.dll | 13 | 1.43 | ok |
| ghidra-cache:elf-x64-python3.12 | 12 | 1.25 | ok |
| ghidra-cache:macho-arm64-gofmt | 13 | 1.23 | ok |
| m6:elf-x64-tar | 13 | 1.04 | ok |
| ghidra-cache:pe-x64-ntdll.dll | 12 | 1.02 | ok |
| m1:pe-x64-notepad.exe | 13 | 1.01 | ok |
| speed:pe-x64-notepad.exe | 14 | 0.95 | ok |
| m6:pe-x64-notepad.exe | 14 | 0.91 | ok |
| ghidra-cache:elf-a64-gofmt | 14 | 0.91 | ok |
| ghidra-cache:elf-x64-tar | 12 | 0.81 | ok |
| inv:macho-arm64-BootabilityBrain | 12 | 0.79 | ok |
| ghidra-cache:pe-x64-notepad.exe | 14 | 0.75 | ok |
| m3:pe-x64-shell32.dll | 14 | 0.74 | ok |
| m2:macho-arm64-BootabilityBrain | 13 | 0.71 | ok |
| inv:elf-x64-python3.12 | 12 | 0.7 | ok |
| m2:elf-x64-python3.12 | 14 | 0.65 | ok |
| m2:macho-arm64-gofmt | 14 | 0.58 | ok |
| m2:pe-x64-ntdll.dll | 15 | 0.55 | ok |
| m2:elf-a64-gofmt | 13 | 0.47 | ok |
| inv:pe-x64-ntdll.dll | 13 | 0.4 | ok |
| m3:macho-arm64-BootabilityBrain | 14 | 0.4 | ok |
| m3:elf-x64-python3.12 | 13 | 0.33 | ok |
| m2:elf-x64-tar | 15 | 0.32 | ok |
| m2:pe-x64-notepad.exe | 13 | 0.3 | ok |
| inv:macho-arm64-gofmt | 14 | 0.29 | ok |
| inv:elf-a64-gofmt | 14 | 0.27 | ok |
| m3:pe-x64-ntdll.dll | 14 | 0.22 | ok |
| m3:elf-a64-gofmt | 15 | 0.22 | ok |
| m3:macho-arm64-gofmt | 12 | 0.22 | ok |
| inv:elf-x64-tar | 12 | 0.17 | ok |
| inv:pe-x64-notepad.exe | 13 | 0.15 | ok |
| m3:elf-x64-tar | 12 | 0.12 | ok |
| m3:pe-x64-notepad.exe | 12 | 0.11 | ok |

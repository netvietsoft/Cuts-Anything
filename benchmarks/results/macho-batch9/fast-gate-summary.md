# Fast gate summary

Verdict: **FAIL**: gate: 16 row(s) regressed, changed winner, lost or show a changed competitor value with unchanged competitor inputs; gate: 2 zword fact(s) regressed (a verdict or check that held no longer does), 0 competitor fact(s) changed with unchanged inputs, 0 fact(s) missing; speed guard: 7 binaries regressed, failed or missing (elf-a64-gofmt, elf-x64-python3.12, macho-arm64-BootabilityBrain, macho-arm64-gofmt, pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll)

| | |
|---|---|
| Started / finished | 2026-11-24T19:09:17+0700 / 2026-11-24T19:11:34+0700 |
| Wall | 137.5 s (jobs 136.4 s) |
| CPUs | 20,21,22,23,24,25,26,27,28,29: the driver and every job are pinned to them, one job per CPU (73 jobs) |
| Load average at start / end | (8.6865234375, 10.64599609375, 9.66455078125) / (13.8701171875, 12.35009765625, 10.48046875) |
| zword | `/root/zword-bench/b9-macho-dev/target/release/zword` (source /root/zword-bench/b9-macho-dev) |
| Borer baseline | /root/zword-bench/b9-macho-dev/benchmarks/results/borer-compare-batch6 |
| Ghidra baseline | NOT RUN: FAST_GHIDRA=0, no Ghidra row was compared |
| Competitor cache | `/root/zword-bench/competitor-cache`: inventory.functions reused 8; inventory.pick_string reused 8; m1_sweep.borer_index reused 8; m4_quality.decompile reused 1600; m5_fixture.capture reused 1; m5_native.decompile reused 1600; m5_native.replay refused 1600, stored 1600; m6_agent.cli reused 141; m6_agent.mcp reused 94 |

**Partial run**: FAST_GHIDRA=0: the Ghidra comparison was not run; no Ghidra row was compared.

zword's sample or targets changed for macho-arm64-BootabilityBrain: competitor values of the rows drawn from them may change with them (status `competitor changed with zword's sample`).

## Where the cached competitor values came from

Every reused competitor output by step, with the run or import that stored it and when.

| step | source | reused | stored (first / last) |
| --- | --- | ---: | --- |
| inventory.functions | stored by run fast gate int7-fast-daab129 2026-11-22T00:07:52+0700 | 8 | 2026-11-22T00:08:34+0700 / 2026-11-22T00:12:15+0700 |
| inventory.pick_string | stored by run fast gate base-fast-e2ba425 2026-11-24T17:38:43+0700 | 1 | 2026-11-24T17:39:53+0700 / 2026-11-24T17:39:53+0700 |
| inventory.pick_string | stored by run fast gate int7-fast-daab129 2026-11-22T00:07:52+0700 | 7 | 2026-11-22T00:08:34+0700 / 2026-11-22T00:12:15+0700 |
| m1_sweep.borer_index | seeded from a finished gate run: /root/zword-bench/fastgate-src/5693027/benchmarks/results/borer-compare-batch6 | 8 | 2026-11-21T16:52:18+0700 / 2026-11-21T16:52:23+0700 |
| m4_quality.decompile | stored by run fast gate base-fast-e2ba425 2026-11-24T17:38:43+0700 | 200 | 2026-11-24T17:41:24+0700 / 2026-11-24T17:41:28+0700 |
| m4_quality.decompile | stored by run fast gate int7-fast-daab129 2026-11-22T00:07:52+0700 | 1400 | 2026-11-22T00:15:26+0700 / 2026-11-22T00:17:33+0700 |
| m5_fixture.capture | seeded from a finished gate run: /root/zword-bench/fastgate-src/5693027/benchmarks/results/borer-compare-batch6 | 1 | 2026-11-21T16:52:23+0700 / 2026-11-21T16:52:23+0700 |
| m5_native.decompile | stored by run fast gate base-fast-e2ba425 2026-11-24T17:38:43+0700 | 200 | 2026-11-24T17:40:48+0700 / 2026-11-24T17:40:50+0700 |
| m5_native.decompile | stored by run fast gate int7-fast-daab129 2026-11-22T00:07:52+0700 | 1400 | 2026-11-22T00:09:04+0700 / 2026-11-22T00:15:19+0700 |
| m6_agent.cli | stored by run fast gate base-fast-e2ba425 2026-11-24T17:38:43+0700 | 18 | 2026-11-24T17:41:15+0700 / 2026-11-24T17:41:24+0700 |
| m6_agent.cli | stored by run fast gate fast-review-r1 2026-11-21T16:52:52+0700 | 123 | 2026-11-21T16:56:20+0700 / 2026-11-21T16:58:28+0700 |
| m6_agent.mcp | stored by run fast gate base-fast-e2ba425 2026-11-24T17:38:43+0700 | 12 | 2026-11-24T17:41:16+0700 / 2026-11-24T17:41:24+0700 |
| m6_agent.mcp | stored by run fast gate int7-fast-daab129 2026-11-22T00:07:52+0700 | 82 | 2026-11-22T00:14:30+0700 / 2026-11-22T00:16:27+0700 |

## Borer gate

Rows by status: REGRESSED 16, competitor changed with zword's sample 8, improved 17, new row 8, not measured: fast gate 112, same 122

Winners of the non-timing rows, now / baseline: borer 14 / 12, n/a 1 / 1, tie 67 / 68, zword 89 / 82 (DIFFERENT)

Correctness facts compared: 2086, equal 1788; zword changed 239 (regressed 2), competitor changed 0 (with changed inputs 49), other changed 10, missing now 0, new now 0.

### Rows that changed against the baseline (49; regressions first)

| status | row | zword now | zword baseline | winner now | winner baseline |
| --- | --- | ---: | ---: | --- | --- |
| REGRESSED | 1 sweep / pe-x64-notepad.exe / share of functions finished without a partial/failed/panic flag | 0.8279 | 0.9675 | borer | borer |
| REGRESSED | 1 sweep / pe-x64-ntdll.dll / share of functions finished without a partial/failed/panic flag | 0.8304 | 0.9377 | borer | borer |
| REGRESSED | 1 sweep / pe-x64-shell32.dll / share of functions finished without a partial/failed/panic flag | 0.6835 | 0.9785 | borer | borer |
| REGRESSED | 4 quality / pe-x64-shell32.dll / lines per instruction (median) | 0.4706 | 0.4694 | zword | zword |
| REGRESSED | 4 quality / elf-x64-tar / share with named call targets (functions with calls) | 0.8533 | 0.8587 | borer | borer |
| REGRESSED | 4 quality / elf-x64-python3.12 / share structured (control keyword, no goto, no raw fallback) | 0.675 | 0.68 | zword | zword |
| REGRESSED | 4 quality / elf-x64-python3.12 / lines per instruction (median) | 0.5556 | 0.55 | zword | zword |
| REGRESSED | 1 sweep / elf-a64-gofmt / share of functions finished without a partial/failed/panic flag | 0.923 | 0.9544 | borer | borer |
| REGRESSED | 1 sweep / macho-arm64-BootabilityBrain / functions discovered | 13905 | 13957 | borer | zword |
| REGRESSED | 1 sweep / macho-arm64-BootabilityBrain / share of functions finished without a partial/failed/panic flag | 0.9617 | 0.9619 | borer | borer |
| REGRESSED (a competitor value moved too) | 4 quality / macho-arm64-BootabilityBrain / share structured (control keyword, no goto, no raw fallback) | 0.455 | 0.47 | zword | zword |
| REGRESSED (a competitor value moved too) | 4 quality / macho-arm64-BootabilityBrain / share with named call targets (functions with calls) | 0.9819 | 1 | borer | tie |
| REGRESSED (a competitor value moved too) | 4 quality / macho-arm64-BootabilityBrain / share with call arguments (functions with calls) | 0.9819 | 1 | zword | zword |
| REGRESSED (a competitor value moved too) | 5 native replay / macho-arm64-BootabilityBrain / functions whose text ran to the end on an input | 87 | 88 | zword | zword |
| REGRESSED | 1 sweep / macho-arm64-gofmt / share of functions finished without a partial/failed/panic flag | 0.9367 | 0.9619 | borer | borer |
| REGRESSED | 4 quality / macho-arm64-gofmt / lines per instruction (median) | 0.6545 | 0.6538 | zword | zword |
| competitor changed with zword's sample | 4 quality / macho-arm64-BootabilityBrain / share goto-free and fallback-free | 0.985 | 0.985 | zword | zword |
| competitor changed with zword's sample | 4 quality / macho-arm64-BootabilityBrain / lines per instruction (median) | 0.3333 | 0.3333 | zword | zword |
| competitor changed with zword's sample | 5 native replay / macho-arm64-BootabilityBrain / functions structured (m4 definition) | 55 | 48 | zword | zword |
| competitor changed with zword's sample | 5 native replay / macho-arm64-BootabilityBrain / functions whose text compiles as C | 100 | 100 | zword | zword |
| competitor changed with zword's sample | 5 native replay / macho-arm64-BootabilityBrain / functions passing replay (every input agrees) | 75 | 75 | zword | zword |
| competitor changed with zword's sample | 5 native replay / macho-arm64-BootabilityBrain / functions structured AND passing replay | 42 | 34 | zword | zword |
| competitor changed with zword's sample | 5 native replay / all binaries / functions passing replay, all eight binaries | 594 | 592 | zword | zword |
| competitor changed with zword's sample | 5 native replay / all binaries / functions structured AND passing replay, all eight binaries | 415 | 403 | zword | zword |
| improved | 4 quality / pe-x64-notepad.exe / share with named call targets (functions with calls) | 0.7637 | 0.6484 | zword | zword |
| improved | 5 native replay / pe-x64-notepad.exe / functions whose text ran to the end on an input | 87 | 86 | zword | zword |
| improved | 5 native replay / pe-x64-notepad.exe / functions passing replay (every input agrees) | 86 | 85 | zword | zword |
| improved | 5 native replay / pe-x64-notepad.exe / functions structured AND passing replay | 55 | 54 | zword | zword |
| improved | 4 quality / pe-x64-shell32.dll / share with named call targets (functions with calls) | 0.5707 | 0.466 | zword | borer |
| improved | 1 sweep / elf-x64-tar / share of functions finished without a partial/failed/panic flag | 0.972 | 0.8994 | borer | borer |
| improved | 4 quality / elf-x64-tar / share structured (control keyword, no goto, no raw fallback) | 0.645 | 0.62 | zword | zword |
| improved | 4 quality / elf-x64-tar / share goto-free and fallback-free | 0.855 | 0.82 | zword | zword |
| improved | 4 quality / elf-x64-tar / lines per instruction (median) | 0.5714 | 0.5843 | zword | zword |
| improved | 5 native replay / elf-x64-tar / functions structured (m4 definition) | 69 | 66 | zword | zword |
| improved | 5 native replay / elf-x64-tar / functions whose text ran to the end on an input | 78 | 77 | zword | zword |
| improved | 5 native replay / elf-x64-tar / functions passing replay (every input agrees) | 78 | 77 | zword | zword |
| improved | 5 native replay / elf-x64-tar / functions structured AND passing replay | 55 | 52 | zword | zword |
| improved | 1 sweep / elf-x64-python3.12 / share of functions finished without a partial/failed/panic flag | 0.9371 | 0.9043 | borer | borer |
| improved | 5 native replay / elf-x64-python3.12 / functions structured (m4 definition) | 58 | 57 | zword | zword |
| improved | 4 quality / elf-a64-gofmt / lines per instruction (median) | 0.6333 | 0.6364 | zword | zword |
| improved | 5 native replay / macho-arm64-gofmt / functions structured (m4 definition) | 87 | 86 | zword | zword |
| new row | 5 native replay / pe-x64-notepad.exe / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.79 | n/a | zword | None |
| new row | 5 native replay / pe-x64-ntdll.dll / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.57 | n/a | zword | None |
| new row | 5 native replay / pe-x64-shell32.dll / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.58 | n/a | borer | None |
| new row | 5 native replay / elf-x64-tar / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.78 | n/a | zword | None |
| new row | 5 native replay / elf-x64-python3.12 / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.6 | n/a | zword | None |
| new row | 5 native replay / elf-a64-gofmt / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.69 | n/a | zword | None |
| new row | 5 native replay / macho-arm64-BootabilityBrain / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.72 | n/a | zword | None |
| new row | 5 native replay / macho-arm64-gofmt / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.68 | n/a | zword | None |

Facts, zword regressed (2):

- m6/macho-arm64-BootabilityBrain/callers/zword_baseline_route/one_call_with_prebuilt_index: baseline True, now False
- m6/macho-arm64-BootabilityBrain/xrefs_to/zword_baseline_route/one_call_with_prebuilt_index: baseline True, now False

Facts, zword changed (239):

- inventory/macho-arm64-BootabilityBrain/zword_candidates: baseline 13957, now 13905
- inventory/macho-arm64-BootabilityBrain/zword_only: baseline 606, now 600
- m1/elf-a64-gofmt/zword/complete: baseline 3036, now 2936
- m1/elf-a64-gofmt/zword/partial: baseline 145, now 245
- m1/elf-x64-python3.12/zword/complete: baseline 11051, now 11452
- m1/elf-x64-python3.12/zword/partial: baseline 1170, now 769
- m1/elf-x64-tar/zword/complete: baseline 930, now 1005
- m1/elf-x64-tar/zword/partial: baseline 104, now 29
- m1/macho-arm64-BootabilityBrain/zword/complete: baseline 13425, now 13372
- m1/macho-arm64-BootabilityBrain/zword/functions_discovered: baseline 13957, now 13905
- m1/macho-arm64-BootabilityBrain/zword/partial: baseline 532, now 533
- m1/macho-arm64-gofmt/zword/complete: baseline 3130, now 3048
- m1/macho-arm64-gofmt/zword/partial: baseline 124, now 206
- m1/pe-x64-notepad.exe/zword/complete: baseline 506, now 433
- m1/pe-x64-notepad.exe/zword/partial: baseline 17, now 90
- m1/pe-x64-ntdll.dll/zword/complete: baseline 5956, now 5275
- m1/pe-x64-ntdll.dll/zword/partial: baseline 396, now 1077
- m1/pe-x64-shell32.dll/zword/complete: baseline 33544, now 23431
- m1/pe-x64-shell32.dll/zword/partial: baseline 736, now 10849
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
- m2/macho-arm64-BootabilityBrain/zword_cli/zword_lines: baseline 25, now 16
- m2/macho-arm64-BootabilityBrain/zword_cli_onecall/zword_full_pseudocode_lines: baseline 25, now 16
- m2/macho-arm64-BootabilityBrain/zword_cli_onecall/zword_lines: baseline 25, now 16
- m2/macho-arm64-BootabilityBrain/zword_cli_onecall_entry/zword_full_pseudocode_lines: baseline 25, now 16
- m2/macho-arm64-BootabilityBrain/zword_cli_onecall_entry/zword_lines: baseline 25, now 16
- m2/macho-arm64-BootabilityBrain/zword_mcp_durable/zword_lines: baseline 25, now 16
- m2/macho-arm64-BootabilityBrain/zword_mcp_onecall/zword_full_pseudocode_lines: baseline 25, now 16
- m2/macho-arm64-BootabilityBrain/zword_mcp_onecall/zword_lines: baseline 25, now 16
- m2/macho-arm64-BootabilityBrain/zword_mcp_preview/zword_complete_answer: baseline False, now True
- m2/macho-arm64-BootabilityBrain/zword_mcp_preview/zword_full_pseudocode_lines: baseline 25, now 16
- m2/macho-arm64-BootabilityBrain/zword_mcp_preview/zword_lines: baseline 24, now 16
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
- m3/macho-arm64-BootabilityBrain/zword_cli/zword_lines: baseline 25, now 16
- m3/macho-arm64-BootabilityBrain/zword_cli_onecall/zword_lines: baseline 25, now 16
- m3/macho-arm64-BootabilityBrain/zword_mcp_live/zword_lines: baseline 25, now 16
- m3/macho-arm64-BootabilityBrain/zword_mcp_onecall_live/zword_lines: baseline 25, now 16
- m3/macho-arm64-gofmt/zword_cli/zword_lines: baseline 88, now 87
- m3/macho-arm64-gofmt/zword_cli_onecall/zword_lines: baseline 88, now 87
- m3/macho-arm64-gofmt/zword_mcp_live/zword_lines: baseline 88, now 87
- m3/macho-arm64-gofmt/zword_mcp_onecall_live/zword_lines: baseline 88, now 87
- m4/elf-a64-gofmt/branching/zword/mean_lines_per_instruction: baseline 0.6485607531263249, now 0.647154206383966
- m4/elf-a64-gofmt/branching/zword/median_lines_per_instruction: baseline 0.6333333333333333, now 0.63
- m4/elf-a64-gofmt/branching/zword/statuses: baseline {"complete":172,"partial":7}, now {"complete":169,"partial":10}
- m4/elf-a64-gofmt/branching/zword/total_instructions: baseline 20611, now 20726
- m4/elf-a64-gofmt/branching/zword/total_lines: baseline 16080, now 16118
- m4/elf-a64-gofmt/zword/mean_lines_per_instruction: baseline 0.6435686393757563, now 0.6411986689302341
- m4/elf-a64-gofmt/zword/median_lines_per_instruction: baseline 0.6363636363636364, now 0.6333333333333333
- m4/elf-a64-gofmt/zword/statuses: baseline {"complete":190,"partial":10}, now {"complete":188,"partial":12}
- m4/elf-a64-gofmt/zword/total_instructions: baseline 20892, now 21007
- m4/elf-a64-gofmt/zword/total_lines: baseline 16148, now 16184
- m4/elf-x64-python3.12/branching/zword/mean_lines_per_instruction: baseline 0.6346784390254514, now 0.6349220150485867
- m4/elf-x64-python3.12/branching/zword/statuses: baseline {"complete":131,"partial":12}, now {"complete":133,"partial":10}
- m4/elf-x64-python3.12/branching/zword/total_instructions: baseline 16816, now 16797
- m4/elf-x64-python3.12/branching/zword/total_lines: baseline 13254, now 13252
- m4/elf-x64-python3.12/zword/mean_lines_per_instruction: baseline 0.5992738317358249, now 0.6076951150291482
- m4/elf-x64-python3.12/zword/median_lines_per_instruction: baseline 0.55, now 0.5555555555555556
- m4/elf-x64-python3.12/zword/share_structured: baseline 0.68, now 0.675
- m4/elf-x64-python3.12/zword/share_structured_ignoring_entry_jump: baseline 0.68, now 0.675
- m4/elf-x64-python3.12/zword/share_with_control_keywords: baseline 0.75, now 0.745
- m4/elf-x64-python3.12/zword/statuses: baseline {"complete":184,"partial":16}, now {"complete":187,"partial":13}
- m4/elf-x64-python3.12/zword/total_instructions: baseline 17434, now 17382
- m4/elf-x64-python3.12/zword/total_lines: baseline 13460, now 13446
- m4/elf-x64-tar/branching/zword/mean_lines_per_instruction: baseline 0.5906070502646801, now 0.5777207070768968
- m4/elf-x64-tar/branching/zword/median_lines_per_instruction: baseline 0.5692307692307692, now 0.5416666666666666
- m4/elf-x64-tar/branching/zword/share_goto_free_ignoring_entry_jump: baseline 0.7721518987341772, now 0.8164556962025317
- m4/elf-x64-tar/branching/zword/share_goto_free_no_fallback: baseline 0.7721518987341772, now 0.8164556962025317
- m4/elf-x64-tar/branching/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.8733333333333333, now 0.88
- m4/elf-x64-tar/branching/zword/share_structured: baseline 0.759493670886076, now 0.8037974683544303
- m4/elf-x64-tar/branching/zword/share_structured_ignoring_entry_jump: baseline 0.759493670886076, now 0.8037974683544303
- m4/elf-x64-tar/branching/zword/share_with_goto: baseline 0.22784810126582278, now 0.18354430379746836
- m4/elf-x64-tar/branching/zword/statuses: baseline {"complete":126,"partial":32}, now {"complete":147,"partial":11}
- m4/elf-x64-tar/branching/zword/total_instructions: baseline 25760, now 21883
- m4/elf-x64-tar/branching/zword/total_lines: baseline 19363, now 16630
- m4/elf-x64-tar/zword/mean_lines_per_instruction: baseline 0.7998432730462791, now 0.7894316112081075
- m4/elf-x64-tar/zword/median_lines_per_instruction: baseline 0.5842696629213483, now 0.5714285714285714
- m4/elf-x64-tar/zword/share_goto_free_ignoring_entry_jump: baseline 0.82, now 0.855
- m4/elf-x64-tar/zword/share_goto_free_no_fallback: baseline 0.82, now 0.855
- m4/elf-x64-tar/zword/share_named_call_targets_among_functions_with_calls: baseline 0.8586956521739131, now 0.8532608695652174
- m4/elf-x64-tar/zword/share_named_call_targets_of_sample: baseline 0.79, now 0.785
- m4/elf-x64-tar/zword/share_structured: baseline 0.62, now 0.645
- m4/elf-x64-tar/zword/share_structured_ignoring_entry_jump: baseline 0.62, now 0.645
- m4/elf-x64-tar/zword/share_with_control_keywords: baseline 0.8, now 0.79
- m4/elf-x64-tar/zword/share_with_goto: baseline 0.18, now 0.145
- m4/elf-x64-tar/zword/statuses: baseline {"complete":167,"partial":33}, now {"complete":189,"partial":11}
- m4/elf-x64-tar/zword/total_instructions: baseline 26119, now 22131
- m4/elf-x64-tar/zword/total_lines: baseline 19584, now 16789
- m4/macho-arm64-BootabilityBrain/branching/zword/functions_with_calls: baseline 100, now 99
- m4/macho-arm64-BootabilityBrain/branching/zword/functions_with_calls_rule1: baseline 100, now 97
- m4/macho-arm64-BootabilityBrain/branching/zword/mean_lines_per_instruction: baseline 0.4617598482515712, now 0.5007613102204224
- m4/macho-arm64-BootabilityBrain/branching/zword/median_lines_per_instruction: baseline 0.43243243243243246, now 0.46875
- m4/macho-arm64-BootabilityBrain/branching/zword/sampled: baseline 110, now 106
- m4/macho-arm64-BootabilityBrain/branching/zword/share_call_arguments_of_sample: baseline 0.9090909090909091, now 0.9339622641509434
- m4/macho-arm64-BootabilityBrain/branching/zword/share_goto_free_ignoring_entry_jump: baseline 0.9727272727272728, now 0.9716981132075472
- m4/macho-arm64-BootabilityBrain/branching/zword/share_goto_free_no_fallback: baseline 0.9727272727272728, now 0.9716981132075472
- m4/macho-arm64-BootabilityBrain/branching/zword/share_named_call_targets_among_functions_with_calls: baseline 1.0, now 0.9797979797979798
- m4/macho-arm64-BootabilityBrain/branching/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 1.0, now 0.9896907216494846
- m4/macho-arm64-BootabilityBrain/branching/zword/share_named_call_targets_of_sample: baseline 0.9090909090909091, now 0.9150943396226415
- m4/macho-arm64-BootabilityBrain/branching/zword/share_structured: baseline 0.8090909090909091, now 0.7830188679245284
- m4/macho-arm64-BootabilityBrain/branching/zword/share_structured_ignoring_entry_jump: baseline 0.8090909090909091, now 0.7830188679245284
- m4/macho-arm64-BootabilityBrain/branching/zword/share_with_control_keywords: baseline 0.8363636363636363, now 0.8113207547169812
- m4/macho-arm64-BootabilityBrain/branching/zword/share_with_goto: baseline 0.02727272727272727, now 0.02830188679245283
- m4/macho-arm64-BootabilityBrain/branching/zword/statuses: baseline {"complete":105,"partial":5}, now {"complete":98,"partial":8}
- m4/macho-arm64-BootabilityBrain/branching/zword/total_instructions: baseline 8142, now 9243
- m4/macho-arm64-BootabilityBrain/branching/zword/total_lines: baseline 4310, now 4935
- m4/macho-arm64-BootabilityBrain/zword/functions_with_calls: baseline 162, now 166
- m4/macho-arm64-BootabilityBrain/zword/functions_with_calls_rule1: baseline 161, now 163
- m4/macho-arm64-BootabilityBrain/zword/mean_lines_per_instruction: baseline 0.39234775694712726, now 0.41520763363636914
- m4/macho-arm64-BootabilityBrain/zword/share_call_arguments_among_functions_with_calls: baseline 1.0, now 0.9819277108433735
- m4/macho-arm64-BootabilityBrain/zword/share_call_arguments_among_functions_with_calls_rule1: baseline 1.0, now 0.9815950920245399
- m4/macho-arm64-BootabilityBrain/zword/share_call_arguments_of_sample: baseline 0.81, now 0.815
- m4/macho-arm64-BootabilityBrain/zword/share_named_call_targets_among_functions_with_calls: baseline 1.0, now 0.9819277108433735
- m4/macho-arm64-BootabilityBrain/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 1.0, now 0.9877300613496932
- m4/macho-arm64-BootabilityBrain/zword/share_named_call_targets_of_sample: baseline 0.81, now 0.815
- m4/macho-arm64-BootabilityBrain/zword/share_structured: baseline 0.47, now 0.455
- m4/macho-arm64-BootabilityBrain/zword/share_structured_ignoring_entry_jump: baseline 0.47, now 0.455
- m4/macho-arm64-BootabilityBrain/zword/share_with_control_keywords: baseline 0.485, now 0.47
- m4/macho-arm64-BootabilityBrain/zword/statuses: baseline {"complete":195,"partial":5}, now {"complete":191,"partial":9}
- m4/macho-arm64-BootabilityBrain/zword/total_instructions: baseline 12975, now 13039
- m4/macho-arm64-BootabilityBrain/zword/total_lines: baseline 4539, now 5250
- m4/macho-arm64-gofmt/branching/zword/mean_lines_per_instruction: baseline 0.6803503373877743, now 0.6824481440494814
- m4/macho-arm64-gofmt/branching/zword/median_lines_per_instruction: baseline 0.6470588235294118, now 0.65
- m4/macho-arm64-gofmt/branching/zword/statuses: baseline {"complete":168,"partial":8}, now {"complete":169,"partial":7}
- m4/macho-arm64-gofmt/branching/zword/total_instructions: baseline 16163, now 16292
- m4/macho-arm64-gofmt/branching/zword/total_lines: baseline 12136, now 12246
- m4/macho-arm64-gofmt/zword/mean_lines_per_instruction: baseline 0.6801296495649527, now 0.6797534972050328
- m4/macho-arm64-gofmt/zword/median_lines_per_instruction: baseline 0.6538461538461539, now 0.6545454545454545
- m4/macho-arm64-gofmt/zword/statuses: baseline {"complete":191,"partial":9}, now {"complete":192,"partial":8}
- m4/macho-arm64-gofmt/zword/total_instructions: baseline 16437, now 16566
- m4/macho-arm64-gofmt/zword/total_lines: baseline 12273, now 12379
- m4/pe-x64-notepad.exe/branching/zword/mean_lines_per_instruction: baseline 0.47937202091303677, now 0.4787325329943381
- m4/pe-x64-notepad.exe/branching/zword/share_named_call_targets_among_functions_with_calls: baseline 0.7669172932330827, now 0.8045112781954887
- m4/pe-x64-notepad.exe/branching/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.832, now 0.872
- m4/pe-x64-notepad.exe/branching/zword/share_named_call_targets_of_sample: baseline 0.7391304347826086, now 0.7753623188405797
- m4/pe-x64-notepad.exe/branching/zword/statuses: baseline {"complete":136,"partial":2}, now {"complete":105,"partial":33}
- m4/pe-x64-notepad.exe/branching/zword/total_instructions: baseline 10854, now 10863
- m4/pe-x64-notepad.exe/zword/mean_lines_per_instruction: baseline 0.560883162011364, now 0.5604419153474619
- m4/pe-x64-notepad.exe/zword/share_named_call_targets_among_functions_with_calls: baseline 0.6483516483516484, now 0.7637362637362637
- m4/pe-x64-notepad.exe/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.7011494252873564, now 0.8218390804597702
- m4/pe-x64-notepad.exe/zword/share_named_call_targets_of_sample: baseline 0.59, now 0.695
- m4/pe-x64-notepad.exe/zword/statuses: baseline {"complete":195,"partial":5}, now {"complete":163,"partial":37}
- m4/pe-x64-notepad.exe/zword/total_instructions: baseline 11332, now 11341
- m4/pe-x64-ntdll.dll/branching/zword/statuses: baseline {"complete":147,"partial":11}, now {"complete":114,"partial":44}
- m4/pe-x64-ntdll.dll/zword/statuses: baseline {"complete":188,"partial":12}, now {"complete":155,"partial":45}
- m4/pe-x64-shell32.dll/branching/zword/share_named_call_targets_among_functions_with_calls: baseline 0.5483870967741935, now 0.6290322580645161
- m4/pe-x64-shell32.dll/branching/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.6611570247933884, now 0.7355371900826446
- m4/pe-x64-shell32.dll/branching/zword/share_named_call_targets_of_sample: baseline 0.53125, now 0.609375
- m4/pe-x64-shell32.dll/branching/zword/statuses: baseline {"complete":128}, now {"complete":56,"partial":72}
- m4/pe-x64-shell32.dll/zword/mean_lines_per_instruction: baseline 0.5641444069798939, now 0.5651444069798939
- m4/pe-x64-shell32.dll/zword/median_lines_per_instruction: baseline 0.46938775510204084, now 0.47058823529411764
- m4/pe-x64-shell32.dll/zword/share_named_call_targets_among_functions_with_calls: baseline 0.46596858638743455, now 0.5706806282722513
- m4/pe-x64-shell32.dll/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.5483870967741935, now 0.6505376344086021
- m4/pe-x64-shell32.dll/zword/share_named_call_targets_of_sample: baseline 0.445, now 0.545
- m4/pe-x64-shell32.dll/zword/statuses: baseline {"complete":198,"partial":2}, now {"complete":126,"partial":74}
- m4/pe-x64-shell32.dll/zword/total_lines: baseline 4590, now 4591
- m5/20261119/elf-x64-python3.12/zword/structured: baseline 57, now 58
- m5/20261119/elf-x64-tar/zword/failures: baseline {"not_replayable":20,"stopped":3}, now {"not_replayable":20,"stopped":2}
- m5/20261119/elf-x64-tar/zword/passed: baseline 77, now 78
- m5/20261119/elf-x64-tar/zword/passed_functions_sha256: baseline fdfe522daa25f909ec47ad7fb6e98bd4e03bfcb12387c5dbd3770af610a2cbbd, now ec7275a77110411a245bd7b6783abc83eeb3c06100d7836d32a16c307f9dd64e
- m5/20261119/elf-x64-tar/zword/ran: baseline 77, now 78
- m5/20261119/elf-x64-tar/zword/structured: baseline 66, now 69
- m5/20261119/elf-x64-tar/zword/structured_and_passed: baseline 52, now 55
- m5/20261119/macho-arm64-BootabilityBrain/zword/failures: baseline {"mismatch_args":1,"mismatch_calls":10,"mismatch_memory":1,"not_replayable":12,"stopped":1}, now {"mismatch_args":1,"mismatch_calls":8,"mismatch_memory":1,"not_replayable":8,"stopped":7}
- m5/20261119/macho-arm64-BootabilityBrain/zword/passed_functions_sha256: baseline d03c4a85ab8675599cd1bc0ab1f64ffa4535bf5d0723c0bee2b4497511d06737, now 266b31bc0f59a4c39d4b21201c304ff1c0b1f42a95a5ee02f615569955c33761
- m5/20261119/macho-arm64-BootabilityBrain/zword/ran: baseline 88, now 87

Facts, competitor changed with inputs (49):

- inventory/macho-arm64-BootabilityBrain/borer_only: baseline 1, now 47
- m4/macho-arm64-BootabilityBrain/borer/functions_with_calls: baseline 153, now 154
- m4/macho-arm64-BootabilityBrain/borer/functions_with_calls_rule1: baseline 152, now 155
- m4/macho-arm64-BootabilityBrain/borer/mean_lines_per_instruction: baseline 0.5417302923248893, now 0.574096795733412
- m4/macho-arm64-BootabilityBrain/borer/median_lines_per_instruction: baseline 0.484375, now 0.5321100917431193
- m4/macho-arm64-BootabilityBrain/borer/share_call_arguments_among_functions_with_calls: baseline 0.8758169934640523, now 0.9090909090909091
- m4/macho-arm64-BootabilityBrain/borer/share_call_arguments_among_functions_with_calls_rule1: baseline 0.9342105263157895, now 0.9225806451612903
- m4/macho-arm64-BootabilityBrain/borer/share_call_arguments_of_sample: baseline 0.67, now 0.7
- m4/macho-arm64-BootabilityBrain/borer/share_goto_free_no_fallback: baseline 0.785, now 0.78
- m4/macho-arm64-BootabilityBrain/borer/share_named_call_targets_among_functions_with_calls: baseline 1.0, now 0.9935064935064936
- m4/macho-arm64-BootabilityBrain/borer/share_named_call_targets_among_functions_with_calls_rule1: baseline 1.0, now 0.9935483870967742
- m4/macho-arm64-BootabilityBrain/borer/share_structured: baseline 0.355, now 0.345
- m4/macho-arm64-BootabilityBrain/borer/share_with_control_keywords: baseline 0.525, now 0.51
- m4/macho-arm64-BootabilityBrain/borer/share_with_goto: baseline 0.13, now 0.115
- m4/macho-arm64-BootabilityBrain/borer/share_with_raw_fallback: baseline 0.105, now 0.115
- m4/macho-arm64-BootabilityBrain/borer/total_instructions: baseline 8359, now 9526
- m4/macho-arm64-BootabilityBrain/borer/total_lines: baseline 4602, now 5273
- m4/macho-arm64-BootabilityBrain/branching/borer/functions_with_calls: baseline 100, now 98
- m4/macho-arm64-BootabilityBrain/branching/borer/functions_with_calls_rule1: baseline 100, now 99
- m4/macho-arm64-BootabilityBrain/branching/borer/mean_lines_per_instruction: baseline 0.5611618146701879, now 0.5923726074452771
- m4/macho-arm64-BootabilityBrain/branching/borer/median_lines_per_instruction: baseline 0.5588235294117647, now 0.5652173913043478
- m4/macho-arm64-BootabilityBrain/branching/borer/sampled: baseline 110, now 106
- m4/macho-arm64-BootabilityBrain/branching/borer/share_call_arguments_among_functions_with_calls: baseline 0.95, now 0.9795918367346939
- m4/macho-arm64-BootabilityBrain/branching/borer/share_call_arguments_among_functions_with_calls_rule1: baseline 0.97, now 0.9797979797979798
- m4/macho-arm64-BootabilityBrain/branching/borer/share_call_arguments_of_sample: baseline 0.8636363636363636, now 0.9056603773584906
- m4/macho-arm64-BootabilityBrain/branching/borer/share_goto_free_no_fallback: baseline 0.7, now 0.7169811320754716
- m4/macho-arm64-BootabilityBrain/branching/borer/share_named_call_targets_among_functions_with_calls: baseline 1.0, now 0.9897959183673469
- m4/macho-arm64-BootabilityBrain/branching/borer/share_named_call_targets_among_functions_with_calls_rule1: baseline 1.0, now 0.98989898989899
- m4/macho-arm64-BootabilityBrain/branching/borer/share_named_call_targets_of_sample: baseline 0.9090909090909091, now 0.9150943396226415
- m4/macho-arm64-BootabilityBrain/branching/borer/share_structured: baseline 0.6, now 0.6037735849056604
- m4/macho-arm64-BootabilityBrain/branching/borer/share_with_control_keywords: baseline 0.9, now 0.8867924528301887
- m4/macho-arm64-BootabilityBrain/branching/borer/share_with_goto: baseline 0.15454545454545454, now 0.11320754716981132
- m4/macho-arm64-BootabilityBrain/branching/borer/share_with_raw_fallback: baseline 0.18181818181818182, now 0.18867924528301888
- m4/macho-arm64-BootabilityBrain/branching/borer/total_instructions: baseline 7732, now 8848
- m4/macho-arm64-BootabilityBrain/branching/borer/total_lines: baseline 4366, now 4961
- m5/20261119/macho-arm64-BootabilityBrain/borer/compiled: baseline 92, now 90
- m5/20261119/macho-arm64-BootabilityBrain/borer/failures: baseline {"call_limit":1,"compile_error":8,"mismatch_args":10,"not_replayable":12,"stopped":3}, now {"compile_error":10,"mismatch_args":11,"mismatch_calls":1,"mismatch_memory":1,"mismatch_return":2,"not_replayable":6,"stopped":7}
- m5/20261119/macho-arm64-BootabilityBrain/borer/passed: baseline 66, now 62
- m5/20261119/macho-arm64-BootabilityBrain/borer/passed_functions_sha256: baseline bcd7266f19c01fa37892a6d928bb922ddedc8288fb012383838636c37047cb58, now f8a81499ccc1c44ced138884ef7389ca377c4779553fe7703cb1a29b7a4c9f44
- m5/20261119/macho-arm64-BootabilityBrain/borer/ran: baseline 77, now 78
- m5/20261119/macho-arm64-BootabilityBrain/borer/structured: baseline 34, now 36
- m5/20261119/macho-arm64-BootabilityBrain/borer/structured_and_passed: baseline 18, now 22
- m5/20261120/macho-arm64-BootabilityBrain/borer/compiled: baseline 85, now 80
- m5/20261120/macho-arm64-BootabilityBrain/borer/failures: baseline {"compile_error":15,"crash":1,"mismatch_args":9,"mismatch_calls":2,"mismatch_return":2,"not_replayable":8,"stopped":4}, now {"compile_error":20,"crash":1,"mismatch_args":8,"mismatch_calls":2,"mismatch_return":1,"not_replayable":7,"stopped":5}
- m5/20261120/macho-arm64-BootabilityBrain/borer/passed: baseline 59, now 56
- m5/20261120/macho-arm64-BootabilityBrain/borer/passed_functions_sha256: baseline bd487269c69b63ed5b29c9661dc889fe06ea9b7bda9aa869c66fb5c06215a338, now 3926f9894bf6b394534cf43b78cceb411a03c966ae274d559309a8329ece053e
- m5/20261120/macho-arm64-BootabilityBrain/borer/ran: baseline 72, now 67
- m5/20261120/macho-arm64-BootabilityBrain/borer/structured: baseline 30, now 38
- m5/20261120/macho-arm64-BootabilityBrain/borer/structured_and_passed: baseline 14, now 22

Facts, other changed (10):

- inventory/macho-arm64-BootabilityBrain/common_entries: baseline 13351, now 13305
- inventory/macho-arm64-BootabilityBrain/named_function: baseline {"address":"0x194ae4","name":"UARPProtocolVersionResponseAdjustByProtocolVersion","src":"sym"}, now {"address":"0x19587c","name":"uarpPlatformEndpointAssetFullyStaged","src":"sym"}
- inventory/macho-arm64-BootabilityBrain/sample_sha256: baseline 656dd2dad15904a9bac47e8acc57732595a3d4498fbb8d671d57c8b9e516f1de, now 08b11ef3dcc134d63832263f467c5acf7d0bac9a2d06c7b5383a065ceb1b9a33
- inventory/macho-arm64-BootabilityBrain/string: baseline {"function":"0x27cf34","text":"AMAuthInstallBasebandLocalSign"}, now {"function":"0x27f2cc","text":"DERDecoderInitialize"}
- inventory/macho-arm64-BootabilityBrain/target: baseline 0x29b910, now 0x1d383c
- m4/macho-arm64-BootabilityBrain/branching/size: baseline 110, now 106
- m5/20261119/macho-arm64-BootabilityBrain/replayable: baseline 88, now 92
- m5/20261119/macho-arm64-BootabilityBrain/sample_sha256: baseline cd618ac62a4ee65086fe4efda41f77ae8bf7bd59887d03e34a220ff315f13cbe, now ac453a506a0184283e7253b84ae464dd9cb48b2fac66f28c1a4f416cd2f24236
- m5/20261120/macho-arm64-BootabilityBrain/replayable: baseline 91, now 90
- m5/20261120/macho-arm64-BootabilityBrain/sample_sha256: baseline bd99d4a9a50756b4aab45e641e2e9935d0ea6660ef6843b7a8cfe71b96c4cb6e, now e9083160fe4181780b401ab31cb5daee4f8cdf92f11e6b6e09564f38afcaba9d

### Every loss now (14: a competitor is ahead of zword)

| row | values now | winner | status |
| --- | --- | --- | --- |
| 1 sweep / pe-x64-notepad.exe / share of functions finished without a partial/failed/panic flag | zword 0.8279, borer 1 | borer | REGRESSED |
| 1 sweep / pe-x64-ntdll.dll / share of functions finished without a partial/failed/panic flag | zword 0.8304, borer 1 | borer | REGRESSED |
| 4 quality / pe-x64-ntdll.dll / lines per instruction (median) | zword 0.625, borer 0.5714 | borer | same |
| 4 quality / pe-x64-ntdll.dll / share with named call targets (functions with calls) | zword 0.744, borer 0.746 | borer | same |
| 1 sweep / pe-x64-shell32.dll / share of functions finished without a partial/failed/panic flag | zword 0.6835, borer 1 | borer | REGRESSED |
| 1 sweep / elf-x64-tar / share of functions finished without a partial/failed/panic flag | zword 0.972, borer 1 | borer | improved |
| 4 quality / elf-x64-tar / share with named call targets (functions with calls) | zword 0.8533, borer 0.8595 | borer | REGRESSED |
| 1 sweep / elf-x64-python3.12 / share of functions finished without a partial/failed/panic flag | zword 0.9371, borer 0.9998 | borer | improved |
| 1 sweep / elf-a64-gofmt / share of functions finished without a partial/failed/panic flag | zword 0.923, borer 1 | borer | REGRESSED |
| 1 sweep / macho-arm64-BootabilityBrain / functions discovered | zword 13905, borer 13952 | borer | REGRESSED |
| 1 sweep / macho-arm64-BootabilityBrain / share of functions finished without a partial/failed/panic flag | zword 0.9617, borer 1 | borer | REGRESSED |
| 4 quality / macho-arm64-BootabilityBrain / share with named call targets (functions with calls) | zword 0.9819, borer 0.9935 | borer | REGRESSED |
| 1 sweep / macho-arm64-gofmt / share of functions finished without a partial/failed/panic flag | zword 0.9367, borer 1 | borer | REGRESSED |
| 5 native replay / pe-x64-shell32.dll / share of the replay sample finished without a partial/failed/panic flag AND passing replay | zword 0.58, borer 0.68 | borer | new row |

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

NOT RUN: FAST_GHIDRA=0: the Ghidra comparison was not run; no Ghidra row was compared.

## Speed guard (instructions:u of the one-worker sweep)

Baseline: `/root/zword-bench/b9-macho-dev/benchmarks/replay/fast-gate/speed-baseline.json` (commit 3d3c83b). A binary regresses at more instructions than the threshold over the baseline, or more peak RSS than the RSS threshold. Instructions count import, sweep-prepare and sweep-run, user mode only.

| binary | status | instructions | baseline | delta | peak RSS KiB | baseline | delta | sweep counts |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| elf-a64-gofmt | REGRESSED (peak RSS +24.5% > 10.0%) | 35,572,151,474 | 39,952,797,783 | -10.96% | 36,640 | 29,440 | +24.46% | complete 3036->2936, partial 145->245 |
| elf-x64-python3.12 | REGRESSED (peak RSS +34.0% > 10.0%) | 141,751,338,385 | 154,421,303,046 | -8.21% | 58,316 | 43,532 | +33.96% | complete 11051->11452, partial 1170->769 |
| elf-x64-tar | improved | 12,138,006,548 | 16,527,677,887 | -26.56% | 30,760 | 29,252 | +5.16% | complete 930->1005, partial 104->29 |
| macho-arm64-BootabilityBrain | REGRESSED (peak RSS +24.8% > 10.0%) | 91,876,251,599 | 106,655,050,479 | -13.86% | 60,840 | 48,756 | +24.78% | candidate_count 13957->13905, complete 13425->13372, partial 532->533 |
| macho-arm64-gofmt | REGRESSED (peak RSS +30.7% > 10.0%) | 35,140,212,562 | 38,689,775,551 | -9.17% | 41,044 | 31,400 | +30.71% | complete 3130->3048, partial 124->206 |
| pe-x64-notepad.exe | REGRESSED (peak RSS +32.3% > 10.0%) | 4,393,165,858 | 4,384,944,082 | +0.19% | 52,208 | 39,460 | +32.31% | complete 506->433, partial 17->90 |
| pe-x64-ntdll.dll | REGRESSED (peak RSS +24.4% > 10.0%) | 65,661,168,495 | 71,336,396,759 | -7.96% | 54,508 | 43,812 | +24.41% | complete 5956->5275, partial 396->1077 |
| pe-x64-shell32.dll | REGRESSED (peak RSS +70.6% > 10.0%) | 179,256,446,472 | 194,018,329,948 | -7.61% | 102,912 | 60,308 | +70.64% | complete 33544->23431, partial 736->10849 |

## Timing-dependent by design

- metric 1: a sweep that exhausts SWEEP_BUDGET_S (900 s) stops with budget_exhausted; its counts depend on speed
- metric 5: a replay run (original or text) that exceeds the 30 s per-run limit is a timeout
- metric 6: zword's one-call answers run with --budget-ms 600000; a reply saying it is still preparing would be timing-dependent (the default-budget run, which tests exactly that, is left out of the fast gate)
- Ghidra: decompile timeouts (30 s per function), in its whole-binary run and in its exported texts; cached as Ghidra recorded them (the fast gate never runs Ghidra), marked timing-dependent, each reused one listed below
- competitor replay results whose run hit the 30 s limit are never stored: they are replayed again in every run

Timing-dependent outcomes in this run: 13

- m5-native/elf-a64-gofmt 0x490d0: original run timed out on 2 input(s)
- m5-native/elf-x64-tar 0x340f0: original run timed out on 1 input(s)
- m5-native/elf-x64-tar 0x38450: original run timed out on 1 input(s)
- m5-native/elf-x64-tar 0x4cbe0: original run timed out on 1 input(s)
- m5-native/macho-arm64-BootabilityBrain 0x1d3f60: original run timed out on 1 input(s)
- m5-native/macho-arm64-BootabilityBrain 0x18d140: original run timed out on 1 input(s)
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
| m5:macho-arm64-BootabilityBrain:20261119 | 22 | 121.72 | ok |
| m5:macho-arm64-BootabilityBrain:20261120 | 27 | 108.55 | ok |
| m5:pe-x64-shell32.dll:20261120 | 24 | 86.0 | ok |
| m5:macho-arm64-gofmt:20261120 | 25 | 85.02 | ok |
| m5:macho-arm64-gofmt:20261119 | 23 | 82.46 | ok |
| m5:pe-x64-shell32.dll:20261119 | 20 | 78.64 | ok |
| m5:elf-a64-gofmt:20261119 | 26 | 76.76 | ok |
| m5:elf-a64-gofmt:20261120 | 29 | 71.5 | ok |
| m5:elf-x64-python3.12:20261119 | 21 | 66.64 | ok |
| m5:elf-x64-python3.12:20261120 | 28 | 61.28 | ok |
| m5:pe-x64-ntdll.dll:20261120 | 25 | 51.37 | ok |
| m5:elf-x64-tar:20261120 | 26 | 51.05 | ok |
| m5:pe-x64-notepad.exe:20261119 | 28 | 47.47 | ok |
| m5:pe-x64-ntdll.dll:20261119 | 24 | 47.29 | ok |
| m5:elf-x64-tar:20261119 | 21 | 46.35 | ok |
| m5:pe-x64-notepad.exe:20261120 | 29 | 42.26 | ok |
| speed:pe-x64-shell32.dll | 28 | 32.74 | ok |
| m1:pe-x64-shell32.dll | 20 | 31.96 | ok |
| speed:elf-x64-python3.12 | 29 | 22.95 | ok |
| m1:elf-x64-python3.12 | 21 | 22.31 | ok |
| speed:macho-arm64-BootabilityBrain | 27 | 17.21 | ok |
| m1:macho-arm64-BootabilityBrain | 22 | 16.88 | ok |
| m6:pe-x64-shell32.dll | 23 | 14.02 | ok |
| m4:pe-x64-shell32.dll | 23 | 12.82 | ok |
| speed:pe-x64-ntdll.dll | 26 | 11.82 | ok |
| m1:pe-x64-ntdll.dll | 23 | 11.18 | ok |
| m5-fixture | 23 | 9.56 | ok |
| m6:macho-arm64-BootabilityBrain | 23 | 9.24 | ok |
| m6:elf-x64-python3.12 | 20 | 7.23 | ok |
| speed:elf-a64-gofmt | 24 | 6.55 | ok |
| speed:macho-arm64-gofmt | 25 | 6.43 | ok |
| m1:macho-arm64-gofmt | 25 | 5.62 | ok |
| m4:pe-x64-notepad.exe | 20 | 5.58 | ok |
| m4:elf-x64-tar | 29 | 5.5 | ok |
| m1:elf-a64-gofmt | 24 | 5.5 | ok |
| m6:pe-x64-ntdll.dll | 20 | 5.41 | ok |
| m4:pe-x64-ntdll.dll | 20 | 4.2 | ok |
| m6:macho-arm64-gofmt | 27 | 3.93 | ok |
| m4:elf-a64-gofmt | 27 | 3.53 | ok |
| m4:macho-arm64-BootabilityBrain | 27 | 3.53 | ok |
| m6:elf-a64-gofmt | 20 | 3.41 | ok |
| m4:macho-arm64-gofmt | 21 | 3.38 | ok |
| m4:elf-x64-python3.12 | 20 | 3.32 | ok |
| inv:pe-x64-shell32.dll | 20 | 2.53 | ok |
| speed:elf-x64-tar | 23 | 2.35 | ok |
| m1:elf-x64-tar | 26 | 2.2 | ok |
| m2:pe-x64-shell32.dll | 27 | 1.82 | ok |
| m6:elf-x64-tar | 23 | 1.34 | ok |
| speed:pe-x64-notepad.exe | 24 | 1.13 | ok |
| m1:pe-x64-notepad.exe | 27 | 1.1 | ok |
| m6:pe-x64-notepad.exe | 20 | 1.1 | ok |
| inv:macho-arm64-BootabilityBrain | 22 | 0.99 | ok |
| m2:pe-x64-ntdll.dll | 22 | 0.85 | ok |
| m2:macho-arm64-BootabilityBrain | 27 | 0.83 | ok |
| inv:elf-x64-python3.12 | 21 | 0.81 | ok |
| m2:macho-arm64-gofmt | 22 | 0.7 | ok |
| m3:pe-x64-shell32.dll | 21 | 0.69 | ok |
| m2:elf-x64-python3.12 | 22 | 0.69 | ok |
| inv:pe-x64-ntdll.dll | 25 | 0.65 | ok |
| m2:elf-a64-gofmt | 21 | 0.6 | ok |
| m2:pe-x64-notepad.exe | 27 | 0.51 | ok |
| m2:elf-x64-tar | 28 | 0.49 | ok |
| inv:elf-a64-gofmt | 25 | 0.47 | ok |
| m3:macho-arm64-BootabilityBrain | 21 | 0.46 | ok |
| m3:elf-x64-python3.12 | 27 | 0.45 | ok |
| inv:macho-arm64-gofmt | 24 | 0.41 | ok |
| m3:macho-arm64-gofmt | 27 | 0.31 | ok |
| m3:pe-x64-ntdll.dll | 21 | 0.28 | ok |
| inv:pe-x64-notepad.exe | 25 | 0.26 | ok |
| inv:elf-x64-tar | 25 | 0.25 | ok |
| m3:elf-a64-gofmt | 27 | 0.24 | ok |
| m3:pe-x64-notepad.exe | 21 | 0.2 | ok |
| m3:elf-x64-tar | 21 | 0.19 | ok |

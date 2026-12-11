# Fast gate summary

Verdict: **FAIL**: gate self-check FAILED: macho-arm64-gofmt zword agent task find_by_string (cli_cold): correct before, wrong now; gate self-check FAILED: macho-arm64-gofmt zword agent task find_by_string (cli_warm): correct before, wrong now; gate self-check FAILED: macho-arm64-gofmt zword agent task find_by_string (mcp_live): correct before, wrong now; gate: 41 row(s) regressed, changed winner, lost or show a changed competitor value with unchanged competitor inputs; gate: 7 zword fact(s) regressed (a verdict or check that held no longer does), 0 competitor fact(s) changed with unchanged inputs, 0 fact(s) missing

| | |
|---|---|
| Started / finished | 2026-11-25T22:54:34+0700 / 2026-11-25T22:57:19+0700 |
| Wall | 168.3 s (jobs 167.4 s) |
| CPUs | 0,1,2,3,4,5,6,7: the driver and every job are pinned to them, one job per CPU (73 jobs) |
| Load average at start / end | (12.22802734375, 11.41162109375, 11.14892578125) / (17.85791015625, 14.62939453125, 12.44580078125) |
| zword | `/root/zword-bench/b11-floor-cb27ec82/target/release/zword` (source /root/zword-bench/b11-floor-cb27ec82) |
| Borer baseline | /root/zword-bench/b11-floor-cb27ec82/benchmarks/results/borer-compare-batch6 |
| Ghidra baseline | NOT RUN: FAST_GHIDRA=0, no Ghidra row was compared |
| Competitor cache | `/root/zword-bench/competitor-cache`: inventory.functions reused 8; inventory.pick_string reused 8; m1_sweep.borer_index reused 8; m4_quality.decompile reused 1600; m5_fixture.capture reused 1; m5_native.decompile reused 1600; m5_native.replay reused 1600; m6_agent.cli reused 141; m6_agent.mcp reused 94 |

**Partial run**: FAST_GHIDRA=0: the Ghidra comparison was not run; no Ghidra row was compared; speed guard not measured for elf-a64-gofmt, elf-x64-python3.12, elf-x64-tar, macho-arm64-BootabilityBrain, macho-arm64-gofmt, pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll: not comparable: measured a release build (the cargo target directory), the baseline is of the dist profile (cargo build --profile dist; FAST_SPEED_ZWORD).

zword's sample or targets changed for elf-a64-gofmt, elf-x64-python3.12, elf-x64-tar, macho-arm64-BootabilityBrain, macho-arm64-gofmt, pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll: competitor values of the rows drawn from them may change with them (status `competitor changed with zword's sample`).

## Where the cached competitor values came from

Every reused competitor output by step, with the run or import that stored it and when.

| step | source | reused | stored (first / last) |
| --- | --- | ---: | --- |
| inventory.functions | seeded from a finished gate run: /root/zword-bench/b12-rebase-results/borer-compare-batch11 | 8 | 2026-11-25T21:58:01+0700 / 2026-11-25T21:58:05+0700 |
| inventory.pick_string | seeded from a finished gate run: /root/zword-bench/b12-rebase-results/borer-compare-batch11 | 8 | 2026-11-25T21:58:01+0700 / 2026-11-25T21:58:05+0700 |
| m1_sweep.borer_index | seeded from a finished gate run: /root/zword-bench/b12-rebase-results/borer-compare-batch11 | 8 | 2026-11-25T21:58:01+0700 / 2026-11-25T21:58:05+0700 |
| m4_quality.decompile | seeded from a finished gate run: /root/zword-bench/b12-rebase-results/borer-compare-batch11 | 1600 | 2026-11-25T21:58:01+0700 / 2026-11-25T21:58:05+0700 |
| m5_fixture.capture | seeded from a finished gate run: /root/zword-bench/fastgate-src/5693027/benchmarks/results/borer-compare-batch6 | 1 | 2026-11-21T16:52:23+0700 / 2026-11-21T16:52:23+0700 |
| m5_native.decompile | seeded from a finished gate run: /root/zword-bench/b12-rebase-results/borer-compare-batch11 | 800 | 2026-11-25T21:58:01+0700 / 2026-11-25T21:58:05+0700 |
| m5_native.decompile | stored by run fast gate int8-fast-10682c5 2026-11-25T01:48:03+0700 | 800 | 2026-11-25T01:48:35+0700 / 2026-11-25T01:55:28+0700 |
| m5_native.replay | stored by run fast gate before-1 2026-11-25T01:54:58+0700 | 90 | 2026-11-25T01:55:30+0700 / 2026-11-25T01:56:36+0700 |
| m5_native.replay | stored by run fast gate int8-fast-10682c5 2026-11-25T01:48:03+0700 | 1510 | 2026-11-25T01:48:39+0700 / 2026-11-25T01:56:27+0700 |
| m6_agent.cli | stored by m6_agent (run not recorded) | 141 | 2026-11-25T21:45:16+0700 / 2026-11-25T21:45:17+0700 |
| m6_agent.mcp | stored by m6_agent (run not recorded) | 16 | 2026-11-25T21:45:16+0700 / 2026-11-25T21:45:17+0700 |
| m6_agent.mcp | stored by run fast gate b11-floor-fast-int8-1023d541 2026-11-25T20:07:03+0700 | 10 | 2026-11-25T20:09:44+0700 / 2026-11-25T20:09:44+0700 |
| m6_agent.mcp | stored by run fast gate gate-55abd31 2026-11-25T02:34:53+0700 | 20 | 2026-11-25T02:36:53+0700 / 2026-11-25T02:41:09+0700 |
| m6_agent.mcp | stored by run fast gate int8-fast-10682c5 2026-11-25T01:48:03+0700 | 48 | 2026-11-25T01:52:05+0700 / 2026-11-25T01:53:17+0700 |

## Borer gate

Rows by status: REGRESSED 41, competitor changed with zword's sample 44, improved 5, new row 8, not measured: fast gate 112, same 73

Winners of the non-timing rows, now / baseline: borer 15 / 12, n/a 1 / 1, tie 66 / 68, zword 89 / 82 (DIFFERENT)

Correctness facts compared: 2086, equal 1115; zword changed 539 (regressed 7), competitor changed 0 (with changed inputs 361), other changed 71, missing now 0, new now 96.

### Rows that changed against the baseline (98; regressions first)

| status | row | zword now | zword baseline | winner now | winner baseline |
| --- | --- | ---: | ---: | --- | --- |
| REGRESSED | 1 sweep / pe-x64-notepad.exe / share of functions finished without a partial/failed/panic flag | 0.9637 | 0.9675 | borer | borer |
| REGRESSED (a competitor value moved too) | 4 quality / pe-x64-notepad.exe / share structured (control keyword, no goto, no raw fallback) | 0.625 | 0.68 | zword | zword |
| REGRESSED (a competitor value moved too) | 4 quality / pe-x64-notepad.exe / lines per instruction (median) | 0.52 | 0.4922 | zword | zword |
| REGRESSED (a competitor value moved too) | 4 quality / pe-x64-notepad.exe / share with call arguments (functions with calls) | 0.9492 | 0.9615 | zword | zword |
| REGRESSED (a competitor value moved too) | 5 native replay / pe-x64-notepad.exe / functions structured (m4 definition) | 63 | 64 | zword | zword |
| REGRESSED | 1 sweep / pe-x64-ntdll.dll / share of functions finished without a partial/failed/panic flag | 0.9263 | 0.9377 | borer | borer |
| REGRESSED (a competitor value moved too) | 4 quality / pe-x64-ntdll.dll / share structured (control keyword, no goto, no raw fallback) | 0.765 | 0.785 | zword | zword |
| REGRESSED (a competitor value moved too) | 4 quality / pe-x64-ntdll.dll / share goto-free and fallback-free | 0.92 | 0.94 | zword | zword |
| REGRESSED (a competitor value moved too) | 5 native replay / pe-x64-ntdll.dll / functions structured (m4 definition) | 73 | 78 | zword | zword |
| REGRESSED (a competitor value moved too) | 5 native replay / pe-x64-ntdll.dll / functions whose text ran to the end on an input | 72 | 73 | zword | zword |
| REGRESSED (a competitor value moved too) | 4 quality / pe-x64-shell32.dll / share structured (control keyword, no goto, no raw fallback) | 0.605 | 0.65 | zword | zword |
| REGRESSED | 4 quality / pe-x64-shell32.dll / lines per instruction (median) | 0.5 | 0.4694 | tie | zword |
| REGRESSED (a competitor value moved too) | 4 quality / pe-x64-shell32.dll / share with call arguments (functions with calls) | 0.9894 | 0.9895 | zword | zword |
| REGRESSED (a competitor value moved too) | 5 native replay / pe-x64-shell32.dll / functions structured (m4 definition) | 62 | 63 | zword | zword |
| REGRESSED (a competitor value moved too) | 4 quality / elf-x64-tar / lines per instruction (median) | 0.5763 | 0.5843 | borer | zword |
| REGRESSED (a competitor value moved too) | 4 quality / elf-x64-tar / share with named call targets (functions with calls) | 0.8436 | 0.8587 | zword | borer |
| REGRESSED (a competitor value moved too) | 6 agent task / elf-x64-tar / callers in one call | True | True | tie | zword |
| REGRESSED (a competitor value moved too) | 4 quality / elf-x64-python3.12 / share structured (control keyword, no goto, no raw fallback) | 0.67 | 0.68 | zword | zword |
| REGRESSED (a competitor value moved too) | 4 quality / elf-x64-python3.12 / share with call arguments (functions with calls) | 0.9943 | 0.9944 | zword | zword |
| REGRESSED (a competitor value moved too) | 5 native replay / elf-x64-python3.12 / functions whose text ran to the end on an input | 56 | 63 | zword | zword |
| REGRESSED (a competitor value moved too) | 5 native replay / elf-x64-python3.12 / functions passing replay (every input agrees) | 55 | 62 | zword | zword |
| REGRESSED | 1 sweep / elf-a64-gofmt / share of functions finished without a partial/failed/panic flag | 0.9403 | 0.9544 | borer | borer |
| REGRESSED (a competitor value moved too) | 4 quality / elf-a64-gofmt / share goto-free and fallback-free | 0.965 | 0.97 | zword | zword |
| REGRESSED (a competitor value moved too) | 4 quality / elf-a64-gofmt / lines per instruction (median) | 0.6474 | 0.6364 | zword | zword |
| REGRESSED (a competitor value moved too) | 4 quality / elf-a64-gofmt / share with named call targets (functions with calls) | 0.9945 | 1 | borer | tie |
| REGRESSED (a competitor value moved too) | 4 quality / elf-a64-gofmt / share with call arguments (functions with calls) | 0.989 | 1 | zword | zword |
| REGRESSED (a competitor value moved too) | 5 native replay / elf-a64-gofmt / functions structured (m4 definition) | 86 | 88 | zword | zword |
| REGRESSED (a competitor value moved too) | 5 native replay / elf-a64-gofmt / functions structured AND passing replay | 61 | 63 | zword | zword |
| REGRESSED | 1 sweep / macho-arm64-BootabilityBrain / functions discovered | 13905 | 13957 | borer | zword |
| REGRESSED (a competitor value moved too) | 4 quality / macho-arm64-BootabilityBrain / share structured (control keyword, no goto, no raw fallback) | 0.44 | 0.47 | zword | zword |
| REGRESSED | 4 quality / macho-arm64-BootabilityBrain / share with named call targets (functions with calls) | 0.9649 | 1 | borer | tie |
| REGRESSED (a competitor value moved too) | 4 quality / macho-arm64-BootabilityBrain / share with call arguments (functions with calls) | 0.9825 | 1 | zword | zword |
| REGRESSED | 5 native replay / macho-arm64-BootabilityBrain / functions structured (m4 definition) | 46 | 48 | zword | zword |
| REGRESSED (a competitor value moved too) | 5 native replay / macho-arm64-BootabilityBrain / functions structured AND passing replay | 30 | 34 | zword | zword |
| REGRESSED | 1 sweep / macho-arm64-gofmt / share of functions finished without a partial/failed/panic flag | 0.9518 | 0.9619 | borer | borer |
| REGRESSED (a competitor value moved too) | 4 quality / macho-arm64-gofmt / share structured (control keyword, no goto, no raw fallback) | 0.785 | 0.85 | zword | zword |
| REGRESSED (a competitor value moved too) | 4 quality / macho-arm64-gofmt / share goto-free and fallback-free | 0.945 | 0.96 | zword | zword |
| REGRESSED (a competitor value moved too) | 4 quality / macho-arm64-gofmt / lines per instruction (median) | 0.6598 | 0.6538 | borer | zword |
| REGRESSED (a competitor value moved too) | 4 quality / macho-arm64-gofmt / share with call arguments (functions with calls) | 0.9884 | 1 | zword | zword |
| REGRESSED | 5 native replay / macho-arm64-gofmt / functions structured (m4 definition) | 83 | 86 | zword | zword |
| REGRESSED | 6 agent task / macho-arm64-gofmt / find_by_string in one call | False | True | borer | tie |
| competitor changed with zword's sample | 4 quality / pe-x64-notepad.exe / share goto-free and fallback-free | 0.975 | 0.97 | zword | zword |
| competitor changed with zword's sample | 4 quality / pe-x64-notepad.exe / share with named call targets (functions with calls) | 0.7627 | 0.6484 | zword | zword |
| competitor changed with zword's sample | 5 native replay / pe-x64-notepad.exe / functions whose text compiles as C | 100 | 100 | zword | zword |
| competitor changed with zword's sample | 5 native replay / pe-x64-notepad.exe / functions whose text ran to the end on an input | 88 | 86 | zword | zword |
| competitor changed with zword's sample | 5 native replay / pe-x64-notepad.exe / functions passing replay (every input agrees) | 88 | 85 | zword | zword |
| competitor changed with zword's sample | 5 native replay / pe-x64-notepad.exe / functions structured AND passing replay | 56 | 54 | zword | zword |
| competitor changed with zword's sample | 4 quality / pe-x64-ntdll.dll / share with named call targets (functions with calls) | 0.7655 | 0.744 | zword | borer |
| competitor changed with zword's sample | 4 quality / pe-x64-ntdll.dll / share with call arguments (functions with calls) | 0.9862 | 0.968 | zword | zword |
| competitor changed with zword's sample | 5 native replay / pe-x64-ntdll.dll / functions whose text compiles as C | 100 | 100 | zword | zword |
| competitor changed with zword's sample | 5 native replay / pe-x64-ntdll.dll / functions passing replay (every input agrees) | 72 | 68 | zword | zword |
| competitor changed with zword's sample | 5 native replay / pe-x64-ntdll.dll / functions structured AND passing replay | 53 | 53 | zword | zword |
| competitor changed with zword's sample | 4 quality / pe-x64-shell32.dll / share goto-free and fallback-free | 1 | 0.995 | zword | zword |
| competitor changed with zword's sample | 4 quality / pe-x64-shell32.dll / share with named call targets (functions with calls) | 0.6277 | 0.466 | zword | borer |
| competitor changed with zword's sample | 5 native replay / pe-x64-shell32.dll / functions whose text compiles as C | 100 | 100 | zword | zword |
| competitor changed with zword's sample | 5 native replay / pe-x64-shell32.dll / functions whose text ran to the end on an input | 95 | 86 | zword | zword |
| competitor changed with zword's sample | 5 native replay / pe-x64-shell32.dll / functions passing replay (every input agrees) | 85 | 82 | zword | zword |
| competitor changed with zword's sample | 5 native replay / pe-x64-shell32.dll / functions structured AND passing replay | 50 | 49 | zword | zword |
| competitor changed with zword's sample | 4 quality / elf-x64-tar / share structured (control keyword, no goto, no raw fallback) | 0.675 | 0.62 | zword | zword |
| competitor changed with zword's sample | 4 quality / elf-x64-tar / share goto-free and fallback-free | 0.84 | 0.82 | zword | zword |
| competitor changed with zword's sample | 4 quality / elf-x64-tar / share with call arguments (functions with calls) | 0.9162 | 0.8913 | zword | zword |
| competitor changed with zword's sample | 5 native replay / elf-x64-tar / functions structured (m4 definition) | 76 | 66 | zword | zword |
| competitor changed with zword's sample | 5 native replay / elf-x64-tar / functions whose text compiles as C | 100 | 100 | zword | zword |
| competitor changed with zword's sample | 5 native replay / elf-x64-tar / functions whose text ran to the end on an input | 81 | 77 | zword | zword |
| competitor changed with zword's sample | 5 native replay / elf-x64-tar / functions passing replay (every input agrees) | 81 | 77 | zword | zword |
| competitor changed with zword's sample | 5 native replay / elf-x64-tar / functions structured AND passing replay | 62 | 52 | zword | zword |
| competitor changed with zword's sample | 4 quality / elf-x64-python3.12 / share goto-free and fallback-free | 0.935 | 0.93 | zword | zword |
| competitor changed with zword's sample | 4 quality / elf-x64-python3.12 / lines per instruction (median) | 0.5 | 0.55 | zword | zword |
| competitor changed with zword's sample | 4 quality / elf-x64-python3.12 / share with named call targets (functions with calls) | 0.8908 | 0.8362 | zword | zword |
| competitor changed with zword's sample | 5 native replay / elf-x64-python3.12 / functions structured (m4 definition) | 67 | 57 | zword | zword |
| competitor changed with zword's sample | 5 native replay / elf-x64-python3.12 / functions whose text compiles as C | 100 | 100 | zword | zword |
| competitor changed with zword's sample | 5 native replay / elf-x64-python3.12 / functions structured AND passing replay | 42 | 38 | zword | zword |
| competitor changed with zword's sample | 4 quality / elf-a64-gofmt / share structured (control keyword, no goto, no raw fallback) | 0.87 | 0.87 | zword | zword |
| competitor changed with zword's sample | 5 native replay / elf-a64-gofmt / functions whose text ran to the end on an input | 77 | 72 | zword | zword |
| competitor changed with zword's sample | 5 native replay / elf-a64-gofmt / functions passing replay (every input agrees) | 73 | 72 | zword | zword |
| competitor changed with zword's sample | 4 quality / macho-arm64-BootabilityBrain / share goto-free and fallback-free | 0.985 | 0.985 | zword | zword |
| competitor changed with zword's sample | 4 quality / macho-arm64-BootabilityBrain / lines per instruction (median) | 0.3333 | 0.3333 | zword | zword |
| competitor changed with zword's sample | 5 native replay / macho-arm64-BootabilityBrain / functions whose text compiles as C | 100 | 100 | zword | zword |
| competitor changed with zword's sample | 5 native replay / macho-arm64-BootabilityBrain / functions whose text ran to the end on an input | 88 | 88 | zword | zword |
| competitor changed with zword's sample | 5 native replay / macho-arm64-BootabilityBrain / functions passing replay (every input agrees) | 75 | 75 | zword | zword |
| competitor changed with zword's sample | 5 native replay / macho-arm64-gofmt / functions whose text ran to the end on an input | 78 | 73 | zword | tie |
| competitor changed with zword's sample | 5 native replay / macho-arm64-gofmt / functions passing replay (every input agrees) | 77 | 71 | zword | zword |
| competitor changed with zword's sample | 5 native replay / macho-arm64-gofmt / functions structured AND passing replay | 61 | 60 | zword | zword |
| competitor changed with zword's sample | 5 native replay / all binaries / functions passing replay, all eight binaries | 606 | 592 | zword | zword |
| competitor changed with zword's sample | 5 native replay / all binaries / functions structured AND passing replay, all eight binaries | 415 | 403 | zword | zword |
| improved | 4 quality / pe-x64-ntdll.dll / lines per instruction (median) | 0.5833 | 0.625 | borer | borer |
| improved | 1 sweep / pe-x64-shell32.dll / share of functions finished without a partial/failed/panic flag | 0.9798 | 0.9785 | borer | borer |
| improved | 1 sweep / elf-x64-tar / share of functions finished without a partial/failed/panic flag | 0.972 | 0.8994 | borer | borer |
| improved | 1 sweep / elf-x64-python3.12 / share of functions finished without a partial/failed/panic flag | 0.9371 | 0.9043 | borer | borer |
| improved | 1 sweep / macho-arm64-BootabilityBrain / share of functions finished without a partial/failed/panic flag | 0.9677 | 0.9619 | borer | borer |
| new row | 5 native replay / pe-x64-notepad.exe / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.87 | n/a | zword | None |
| new row | 5 native replay / pe-x64-ntdll.dll / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.67 | n/a | zword | None |
| new row | 5 native replay / pe-x64-shell32.dll / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.84 | n/a | zword | None |
| new row | 5 native replay / elf-x64-tar / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.78 | n/a | zword | None |
| new row | 5 native replay / elf-x64-python3.12 / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.54 | n/a | zword | None |
| new row | 5 native replay / elf-a64-gofmt / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.71 | n/a | zword | None |
| new row | 5 native replay / macho-arm64-BootabilityBrain / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.74 | n/a | zword | None |
| new row | 5 native replay / macho-arm64-gofmt / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.74 | n/a | zword | None |

Facts, zword regressed (7):

- m6/macho-arm64-gofmt/find_by_string/reference/zword_cli_cold: baseline True, now False
- m6/macho-arm64-gofmt/find_by_string/reference/zword_cli_warm: baseline True, now False
- m6/macho-arm64-gofmt/find_by_string/reference/zword_mcp_live: baseline True, now False
- m6/macho-arm64-gofmt/find_by_string/zword_one_call/cli_cold: baseline True, now False
- m6/macho-arm64-gofmt/find_by_string/zword_one_call/cli_warm: baseline True, now False
- m6/macho-arm64-gofmt/find_by_string/zword_one_call/mcp_live: baseline True, now False
- m6/macho-arm64-gofmt/find_by_string/zword_one_call/one_call: baseline True, now False

Facts, zword changed (539):

- inventory/macho-arm64-BootabilityBrain/zword_candidates: baseline 13957, now 13905
- inventory/macho-arm64-BootabilityBrain/zword_only: baseline 606, now 600
- m1/elf-a64-gofmt/zword/complete: baseline 3036, now 2991
- m1/elf-a64-gofmt/zword/partial: baseline 145, now 190
- m1/elf-x64-python3.12/zword/complete: baseline 11051, now 11452
- m1/elf-x64-python3.12/zword/partial: baseline 1170, now 769
- m1/elf-x64-tar/zword/complete: baseline 930, now 1005
- m1/elf-x64-tar/zword/partial: baseline 104, now 29
- m1/macho-arm64-BootabilityBrain/zword/complete: baseline 13425, now 13456
- m1/macho-arm64-BootabilityBrain/zword/functions_discovered: baseline 13957, now 13905
- m1/macho-arm64-BootabilityBrain/zword/partial: baseline 532, now 449
- m1/macho-arm64-gofmt/zword/complete: baseline 3130, now 3097
- m1/macho-arm64-gofmt/zword/partial: baseline 124, now 157
- m1/pe-x64-notepad.exe/zword/complete: baseline 506, now 504
- m1/pe-x64-notepad.exe/zword/partial: baseline 17, now 19
- m1/pe-x64-ntdll.dll/zword/complete: baseline 5956, now 5884
- m1/pe-x64-ntdll.dll/zword/partial: baseline 396, now 468
- m1/pe-x64-shell32.dll/zword/complete: baseline 33544, now 33588
- m1/pe-x64-shell32.dll/zword/partial: baseline 736, now 692
- m2/elf-a64-gofmt/zword_cli/zword_lines: baseline 23, now 29
- m2/elf-a64-gofmt/zword_cli_onecall/zword_full_pseudocode_lines: baseline 23, now 29
- m2/elf-a64-gofmt/zword_cli_onecall/zword_lines: baseline 23, now 29
- m2/elf-a64-gofmt/zword_cli_onecall_entry/zword_full_pseudocode_lines: baseline 23, now 29
- m2/elf-a64-gofmt/zword_cli_onecall_entry/zword_lines: baseline 23, now 29
- m2/elf-a64-gofmt/zword_mcp_durable/zword_lines: baseline 23, now 29
- m2/elf-a64-gofmt/zword_mcp_onecall/zword_full_pseudocode_lines: baseline 23, now 29
- m2/elf-a64-gofmt/zword_mcp_onecall/zword_lines: baseline 23, now 29
- m2/elf-a64-gofmt/zword_mcp_preview/zword_full_pseudocode_lines: baseline 23, now 29
- m2/elf-a64-gofmt/zword_mcp_preview/zword_lines: baseline 23, now 29
- m2/elf-x64-python3.12/zword_cli/zword_lines: baseline 46, now 43
- m2/elf-x64-python3.12/zword_cli_onecall/zword_full_pseudocode_lines: baseline 46, now 43
- m2/elf-x64-python3.12/zword_cli_onecall/zword_lines: baseline 46, now 43
- m2/elf-x64-python3.12/zword_cli_onecall_entry/zword_full_pseudocode_lines: baseline 46, now 43
- m2/elf-x64-python3.12/zword_cli_onecall_entry/zword_lines: baseline 46, now 43
- m2/elf-x64-python3.12/zword_mcp_durable/zword_lines: baseline 46, now 43
- m2/elf-x64-python3.12/zword_mcp_onecall/zword_full_pseudocode_lines: baseline 46, now 43
- m2/elf-x64-python3.12/zword_mcp_onecall/zword_lines: baseline 46, now 43
- m2/elf-x64-python3.12/zword_mcp_preview/zword_full_pseudocode_lines: baseline 46, now 43
- m2/elf-x64-python3.12/zword_mcp_preview/zword_lines: baseline 46, now 43
- m2/elf-x64-tar/zword_cli/zword_lines: baseline 68, now 39
- m2/elf-x64-tar/zword_cli_onecall/zword_full_pseudocode_lines: baseline 68, now 39
- m2/elf-x64-tar/zword_cli_onecall/zword_lines: baseline 68, now 39
- m2/elf-x64-tar/zword_cli_onecall_entry/zword_full_pseudocode_lines: baseline 68, now 39
- m2/elf-x64-tar/zword_cli_onecall_entry/zword_lines: baseline 68, now 39
- m2/elf-x64-tar/zword_mcp_durable/zword_lines: baseline 68, now 39
- m2/elf-x64-tar/zword_mcp_onecall/zword_full_pseudocode_lines: baseline 68, now 39
- m2/elf-x64-tar/zword_mcp_onecall/zword_lines: baseline 68, now 39
- m2/elf-x64-tar/zword_mcp_preview/zword_complete_answer: baseline False, now True
- m2/elf-x64-tar/zword_mcp_preview/zword_full_pseudocode_lines: baseline 68, now 39
- m2/elf-x64-tar/zword_mcp_preview/zword_lines: baseline 67, now 39
- m2/macho-arm64-BootabilityBrain/zword_cli/zword_lines: baseline 25, now 57
- m2/macho-arm64-BootabilityBrain/zword_cli_onecall/zword_full_pseudocode_lines: baseline 25, now 57
- m2/macho-arm64-BootabilityBrain/zword_cli_onecall/zword_lines: baseline 25, now 57
- m2/macho-arm64-BootabilityBrain/zword_cli_onecall_entry/zword_full_pseudocode_lines: baseline 25, now 57
- m2/macho-arm64-BootabilityBrain/zword_cli_onecall_entry/zword_lines: baseline 25, now 57
- m2/macho-arm64-BootabilityBrain/zword_mcp_durable/zword_lines: baseline 25, now 57
- m2/macho-arm64-BootabilityBrain/zword_mcp_onecall/zword_full_pseudocode_lines: baseline 25, now 57
- m2/macho-arm64-BootabilityBrain/zword_mcp_onecall/zword_lines: baseline 25, now 57
- m2/macho-arm64-BootabilityBrain/zword_mcp_preview/zword_complete_answer: baseline False, now True
- m2/macho-arm64-BootabilityBrain/zword_mcp_preview/zword_full_pseudocode_lines: baseline 25, now 57
- m2/macho-arm64-BootabilityBrain/zword_mcp_preview/zword_lines: baseline 24, now 57
- m2/macho-arm64-gofmt/zword_cli/zword_lines: baseline 88, now 92
- m2/macho-arm64-gofmt/zword_cli_onecall/zword_full_pseudocode_lines: baseline 88, now 92
- m2/macho-arm64-gofmt/zword_cli_onecall/zword_lines: baseline 88, now 92
- m2/macho-arm64-gofmt/zword_cli_onecall_entry/zword_full_pseudocode_lines: baseline 88, now 92
- m2/macho-arm64-gofmt/zword_cli_onecall_entry/zword_lines: baseline 88, now 92
- m2/macho-arm64-gofmt/zword_mcp_durable/zword_lines: baseline 88, now 92
- m2/macho-arm64-gofmt/zword_mcp_onecall/zword_full_pseudocode_lines: baseline 88, now 92
- m2/macho-arm64-gofmt/zword_mcp_onecall/zword_lines: baseline 88, now 92
- m2/macho-arm64-gofmt/zword_mcp_preview/zword_full_pseudocode_lines: baseline 88, now 92
- m2/macho-arm64-gofmt/zword_mcp_preview/zword_lines: baseline 88, now 92
- m2/pe-x64-notepad.exe/zword_cli/zword_lines: baseline 56, now 36
- m2/pe-x64-notepad.exe/zword_cli_onecall/zword_full_pseudocode_lines: baseline 56, now 36
- m2/pe-x64-notepad.exe/zword_cli_onecall/zword_lines: baseline 56, now 36
- m2/pe-x64-notepad.exe/zword_cli_onecall_entry/zword_full_pseudocode_lines: baseline 56, now 36
- m2/pe-x64-notepad.exe/zword_cli_onecall_entry/zword_lines: baseline 56, now 36
- m2/pe-x64-notepad.exe/zword_mcp_durable/zword_lines: baseline 56, now 36
- m2/pe-x64-notepad.exe/zword_mcp_onecall/zword_full_pseudocode_lines: baseline 56, now 36
- m2/pe-x64-notepad.exe/zword_mcp_onecall/zword_lines: baseline 56, now 36
- m2/pe-x64-notepad.exe/zword_mcp_preview/zword_full_pseudocode_lines: baseline 56, now 36
- m2/pe-x64-notepad.exe/zword_mcp_preview/zword_lines: baseline 56, now 36
- m2/pe-x64-ntdll.dll/zword_cli/zword_lines: baseline 43, now 32
- m2/pe-x64-ntdll.dll/zword_cli_onecall/zword_full_pseudocode_lines: baseline 43, now 32
- m2/pe-x64-ntdll.dll/zword_cli_onecall/zword_lines: baseline 43, now 32
- m2/pe-x64-ntdll.dll/zword_cli_onecall_entry/zword_full_pseudocode_lines: baseline 43, now 32
- m2/pe-x64-ntdll.dll/zword_cli_onecall_entry/zword_lines: baseline 43, now 32
- m2/pe-x64-ntdll.dll/zword_mcp_durable/zword_lines: baseline 43, now 32
- m2/pe-x64-ntdll.dll/zword_mcp_onecall/zword_full_pseudocode_lines: baseline 43, now 32
- m2/pe-x64-ntdll.dll/zword_mcp_onecall/zword_lines: baseline 43, now 32
- m2/pe-x64-ntdll.dll/zword_mcp_preview/zword_full_pseudocode_lines: baseline 43, now 32
- m2/pe-x64-ntdll.dll/zword_mcp_preview/zword_lines: baseline 43, now 32
- m2/pe-x64-shell32.dll/zword_cli/zword_lines: baseline 29, now 19
- m2/pe-x64-shell32.dll/zword_cli_onecall/zword_full_pseudocode_lines: baseline 29, now 19
- m2/pe-x64-shell32.dll/zword_cli_onecall/zword_lines: baseline 29, now 19
- m2/pe-x64-shell32.dll/zword_cli_onecall_entry/zword_full_pseudocode_lines: baseline 29, now 19
- m2/pe-x64-shell32.dll/zword_cli_onecall_entry/zword_lines: baseline 29, now 19
- m2/pe-x64-shell32.dll/zword_mcp_durable/zword_lines: baseline 29, now 19
- m2/pe-x64-shell32.dll/zword_mcp_onecall/zword_full_pseudocode_lines: baseline 29, now 19
- m2/pe-x64-shell32.dll/zword_mcp_onecall/zword_lines: baseline 29, now 19
- m2/pe-x64-shell32.dll/zword_mcp_preview/zword_full_pseudocode_lines: baseline 29, now 19
- m2/pe-x64-shell32.dll/zword_mcp_preview/zword_lines: baseline 29, now 19
- m3/elf-a64-gofmt/zword_cli/zword_lines: baseline 23, now 29
- m3/elf-a64-gofmt/zword_cli_onecall/zword_lines: baseline 23, now 29
- m3/elf-a64-gofmt/zword_mcp_live/zword_lines: baseline 23, now 29
- m3/elf-a64-gofmt/zword_mcp_onecall_live/zword_lines: baseline 23, now 29
- m3/elf-x64-python3.12/zword_cli/zword_lines: baseline 46, now 43
- m3/elf-x64-python3.12/zword_cli_onecall/zword_lines: baseline 46, now 43
- m3/elf-x64-python3.12/zword_mcp_live/zword_lines: baseline 46, now 43
- m3/elf-x64-python3.12/zword_mcp_onecall_live/zword_lines: baseline 46, now 43
- m3/elf-x64-tar/zword_cli/zword_lines: baseline 68, now 39
- m3/elf-x64-tar/zword_cli_onecall/zword_lines: baseline 68, now 39
- m3/elf-x64-tar/zword_mcp_live/zword_lines: baseline 68, now 39
- m3/elf-x64-tar/zword_mcp_onecall_live/zword_lines: baseline 68, now 39
- m3/macho-arm64-BootabilityBrain/zword_cli/zword_lines: baseline 25, now 57
- m3/macho-arm64-BootabilityBrain/zword_cli_onecall/zword_lines: baseline 25, now 57
- m3/macho-arm64-BootabilityBrain/zword_mcp_live/zword_lines: baseline 25, now 57
- m3/macho-arm64-BootabilityBrain/zword_mcp_onecall_live/zword_lines: baseline 25, now 57
- m3/macho-arm64-gofmt/zword_cli/zword_lines: baseline 88, now 92
- m3/macho-arm64-gofmt/zword_cli_onecall/zword_lines: baseline 88, now 92
- m3/macho-arm64-gofmt/zword_mcp_live/zword_lines: baseline 88, now 92
- m3/macho-arm64-gofmt/zword_mcp_onecall_live/zword_lines: baseline 88, now 92
- m3/pe-x64-notepad.exe/zword_cli/zword_lines: baseline 56, now 36
- m3/pe-x64-notepad.exe/zword_cli_onecall/zword_lines: baseline 56, now 36
- m3/pe-x64-notepad.exe/zword_mcp_live/zword_lines: baseline 56, now 36
- m3/pe-x64-notepad.exe/zword_mcp_onecall_live/zword_lines: baseline 56, now 36
- m3/pe-x64-ntdll.dll/zword_cli/zword_lines: baseline 43, now 32
- m3/pe-x64-ntdll.dll/zword_cli_onecall/zword_lines: baseline 43, now 32
- m3/pe-x64-ntdll.dll/zword_mcp_live/zword_lines: baseline 43, now 32
- m3/pe-x64-ntdll.dll/zword_mcp_onecall_live/zword_lines: baseline 43, now 32
- m3/pe-x64-shell32.dll/zword_cli/zword_lines: baseline 29, now 19
- m3/pe-x64-shell32.dll/zword_cli_onecall/zword_lines: baseline 29, now 19
- m3/pe-x64-shell32.dll/zword_mcp_live/zword_lines: baseline 29, now 19
- m3/pe-x64-shell32.dll/zword_mcp_onecall_live/zword_lines: baseline 29, now 19
- m4/elf-a64-gofmt/branching/zword/functions_with_calls: baseline 171, now 177
- m4/elf-a64-gofmt/branching/zword/functions_with_calls_rule1: baseline 171, now 177
- m4/elf-a64-gofmt/branching/zword/mean_lines_per_instruction: baseline 0.6485607531263249, now 0.65535459682444
- m4/elf-a64-gofmt/branching/zword/median_lines_per_instruction: baseline 0.6333333333333333, now 0.6470588235294118
- m4/elf-a64-gofmt/branching/zword/sampled: baseline 179, now 181
- m4/elf-a64-gofmt/branching/zword/share_call_arguments_among_functions_with_calls: baseline 1.0, now 0.9943502824858758
- m4/elf-a64-gofmt/branching/zword/share_call_arguments_among_functions_with_calls_rule1: baseline 1.0, now 0.9943502824858758
- m4/elf-a64-gofmt/branching/zword/share_call_arguments_of_sample: baseline 0.9553072625698324, now 0.9723756906077348
- m4/elf-a64-gofmt/branching/zword/share_goto_free_ignoring_entry_jump: baseline 0.9664804469273743, now 0.9613259668508287
- m4/elf-a64-gofmt/branching/zword/share_goto_free_no_fallback: baseline 0.9664804469273743, now 0.9613259668508287
- m4/elf-a64-gofmt/branching/zword/share_named_call_targets_among_functions_with_calls: baseline 1.0, now 0.9943502824858758
- m4/elf-a64-gofmt/branching/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 1.0, now 0.9943502824858758
- m4/elf-a64-gofmt/branching/zword/share_named_call_targets_of_sample: baseline 0.9553072625698324, now 0.9723756906077348
- m4/elf-a64-gofmt/branching/zword/share_structured: baseline 0.9608938547486033, now 0.9613259668508287
- m4/elf-a64-gofmt/branching/zword/share_structured_ignoring_entry_jump: baseline 0.9608938547486033, now 0.9613259668508287
- m4/elf-a64-gofmt/branching/zword/share_with_control_keywords: baseline 0.994413407821229, now 1.0
- m4/elf-a64-gofmt/branching/zword/share_with_goto: baseline 0.0335195530726257, now 0.03867403314917127
- m4/elf-a64-gofmt/branching/zword/statuses: baseline {"complete":172,"partial":7}, now {"complete":172,"partial":9}
- m4/elf-a64-gofmt/branching/zword/total_instructions: baseline 20611, now 21003
- m4/elf-a64-gofmt/branching/zword/total_lines: baseline 16080, now 14475
- m4/elf-a64-gofmt/zword/functions_with_calls: baseline 176, now 181
- m4/elf-a64-gofmt/zword/functions_with_calls_rule1: baseline 176, now 181
- m4/elf-a64-gofmt/zword/mean_lines_per_instruction: baseline 0.6435686393757563, now 0.6587753121194737
- m4/elf-a64-gofmt/zword/median_lines_per_instruction: baseline 0.6363636363636364, now 0.6473988439306358
- m4/elf-a64-gofmt/zword/share_call_arguments_among_functions_with_calls: baseline 1.0, now 0.988950276243094
- m4/elf-a64-gofmt/zword/share_call_arguments_among_functions_with_calls_rule1: baseline 1.0, now 0.988950276243094
- m4/elf-a64-gofmt/zword/share_call_arguments_of_sample: baseline 0.88, now 0.895
- m4/elf-a64-gofmt/zword/share_goto_free_ignoring_entry_jump: baseline 0.97, now 0.965
- m4/elf-a64-gofmt/zword/share_goto_free_no_fallback: baseline 0.97, now 0.965
- m4/elf-a64-gofmt/zword/share_named_call_targets_among_functions_with_calls: baseline 1.0, now 0.994475138121547
- m4/elf-a64-gofmt/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 1.0, now 0.994475138121547
- m4/elf-a64-gofmt/zword/share_named_call_targets_of_sample: baseline 0.88, now 0.9
- m4/elf-a64-gofmt/zword/share_with_control_keywords: baseline 0.9, now 0.905
- m4/elf-a64-gofmt/zword/share_with_goto: baseline 0.03, now 0.035
- m4/elf-a64-gofmt/zword/statuses: baseline {"complete":190,"partial":10}, now {"complete":189,"partial":11}
- m4/elf-a64-gofmt/zword/total_instructions: baseline 20892, now 21167
- m4/elf-a64-gofmt/zword/total_lines: baseline 16148, now 14524
- m4/elf-x64-python3.12/branching/zword/functions_with_calls: baseline 136, now 139
- m4/elf-x64-python3.12/branching/zword/functions_with_calls_rule1: baseline 134, now 131
- m4/elf-x64-python3.12/branching/zword/mean_lines_per_instruction: baseline 0.6346784390254514, now 0.6288007080798323
- m4/elf-x64-python3.12/branching/zword/median_lines_per_instruction: baseline 0.5869565217391305, now 0.54
- m4/elf-x64-python3.12/branching/zword/sampled: baseline 143, now 144
- m4/elf-x64-python3.12/branching/zword/share_call_arguments_of_sample: baseline 0.951048951048951, now 0.9652777777777778
- m4/elf-x64-python3.12/branching/zword/share_goto_free_ignoring_entry_jump: baseline 0.9020979020979021, now 0.9097222222222222
- m4/elf-x64-python3.12/branching/zword/share_goto_free_no_fallback: baseline 0.9020979020979021, now 0.9097222222222222
- m4/elf-x64-python3.12/branching/zword/share_named_call_targets_among_functions_with_calls: baseline 0.8823529411764706, now 0.9280575539568345
- m4/elf-x64-python3.12/branching/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.8880597014925373, now 0.9541984732824428
- m4/elf-x64-python3.12/branching/zword/share_named_call_targets_of_sample: baseline 0.8391608391608392, now 0.8958333333333334
- m4/elf-x64-python3.12/branching/zword/share_structured: baseline 0.8811188811188811, now 0.875
- m4/elf-x64-python3.12/branching/zword/share_structured_ignoring_entry_jump: baseline 0.8811188811188811, now 0.875
- m4/elf-x64-python3.12/branching/zword/share_with_control_keywords: baseline 0.9790209790209791, now 0.9652777777777778
- m4/elf-x64-python3.12/branching/zword/share_with_goto: baseline 0.0979020979020979, now 0.09027777777777778
- m4/elf-x64-python3.12/branching/zword/statuses: baseline {"complete":131,"partial":12}, now {"complete":133,"partial":11}
- m4/elf-x64-python3.12/branching/zword/total_instructions: baseline 16816, now 13862
- m4/elf-x64-python3.12/branching/zword/total_lines: baseline 13254, now 11360
- m4/elf-x64-python3.12/zword/functions_with_calls: baseline 177, now 174
- m4/elf-x64-python3.12/zword/functions_with_calls_rule1: baseline 171, now 162
- m4/elf-x64-python3.12/zword/mean_lines_per_instruction: baseline 0.5992738317358249, now 0.586337561543531
- m4/elf-x64-python3.12/zword/median_lines_per_instruction: baseline 0.55, now 0.5
- m4/elf-x64-python3.12/zword/share_call_arguments_among_functions_with_calls: baseline 0.9943502824858758, now 0.9942528735632183
- m4/elf-x64-python3.12/zword/share_call_arguments_among_functions_with_calls_rule1: baseline 0.9941520467836257, now 1.0
- m4/elf-x64-python3.12/zword/share_call_arguments_of_sample: baseline 0.88, now 0.865
- m4/elf-x64-python3.12/zword/share_goto_free_ignoring_entry_jump: baseline 0.93, now 0.935
- m4/elf-x64-python3.12/zword/share_goto_free_no_fallback: baseline 0.93, now 0.935
- m4/elf-x64-python3.12/zword/share_named_call_targets_among_functions_with_calls: baseline 0.8361581920903954, now 0.8908045977011494
- m4/elf-x64-python3.12/zword/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.8596491228070176, now 0.9320987654320988
- m4/elf-x64-python3.12/zword/share_named_call_targets_of_sample: baseline 0.74, now 0.775

Facts, competitor changed with inputs (361):

- inventory/macho-arm64-BootabilityBrain/borer_only: baseline 1, now 47
- m4/elf-a64-gofmt/borer/functions_with_calls: baseline 176, now 182
- m4/elf-a64-gofmt/borer/functions_with_calls_rule1: baseline 180, now 182
- m4/elf-a64-gofmt/borer/mean_lines_per_instruction: baseline 0.696780227004003, now 0.6838210857207722
- m4/elf-a64-gofmt/borer/median_lines_per_instruction: baseline 0.7017543859649122, now 0.6833333333333333
- m4/elf-a64-gofmt/borer/share_call_arguments_among_functions_with_calls: baseline 0.9886363636363636, now 0.9725274725274725
- m4/elf-a64-gofmt/borer/share_call_arguments_among_functions_with_calls_rule1: baseline 0.9888888888888889, now 0.978021978021978
- m4/elf-a64-gofmt/borer/share_call_arguments_of_sample: baseline 0.87, now 0.885
- m4/elf-a64-gofmt/borer/share_goto_free_no_fallback: baseline 0.84, now 0.85
- m4/elf-a64-gofmt/borer/share_named_call_targets_among_functions_with_calls: baseline 1.0, now 0.9945054945054945
- m4/elf-a64-gofmt/borer/share_named_call_targets_among_functions_with_calls_rule1: baseline 1.0, now 0.9945054945054945
- m4/elf-a64-gofmt/borer/share_named_call_targets_of_sample: baseline 0.88, now 0.905
- m4/elf-a64-gofmt/borer/share_structured: baseline 0.75, now 0.76
- m4/elf-a64-gofmt/borer/share_with_control_keywords: baseline 0.905, now 0.91
- m4/elf-a64-gofmt/borer/share_with_goto: baseline 0.155, now 0.15
- m4/elf-a64-gofmt/borer/share_with_raw_fallback: baseline 0.01, now 0.0
- m4/elf-a64-gofmt/borer/total_instructions: baseline 20816, now 19416
- m4/elf-a64-gofmt/borer/total_lines: baseline 14254, now 13473
- m4/elf-a64-gofmt/branching/borer/functions_with_calls: baseline 171, now 177
- m4/elf-a64-gofmt/branching/borer/functions_with_calls_rule1: baseline 174, now 177
- m4/elf-a64-gofmt/branching/borer/mean_lines_per_instruction: baseline 0.7045782708605695, now 0.6959480557819633
- m4/elf-a64-gofmt/branching/borer/median_lines_per_instruction: baseline 0.7058823529411765, now 0.6857142857142857
- m4/elf-a64-gofmt/branching/borer/sampled: baseline 179, now 181
- m4/elf-a64-gofmt/branching/borer/share_call_arguments_among_functions_with_calls: baseline 0.9941520467836257, now 0.9830508474576272
- m4/elf-a64-gofmt/branching/borer/share_call_arguments_among_functions_with_calls_rule1: baseline 0.9942528735632183, now 0.9887005649717514
- m4/elf-a64-gofmt/branching/borer/share_call_arguments_of_sample: baseline 0.9497206703910615, now 0.9613259668508287
- m4/elf-a64-gofmt/branching/borer/share_goto_free_no_fallback: baseline 0.8268156424581006, now 0.8342541436464088
- m4/elf-a64-gofmt/branching/borer/share_named_call_targets_among_functions_with_calls: baseline 1.0, now 0.9943502824858758
- m4/elf-a64-gofmt/branching/borer/share_named_call_targets_among_functions_with_calls_rule1: baseline 1.0, now 0.9943502824858758
- m4/elf-a64-gofmt/branching/borer/share_named_call_targets_of_sample: baseline 0.9553072625698324, now 0.9723756906077348
- m4/elf-a64-gofmt/branching/borer/share_structured: baseline 0.8212290502793296, now 0.8342541436464088
- m4/elf-a64-gofmt/branching/borer/share_with_control_keywords: baseline 0.994413407821229, now 1.0
- m4/elf-a64-gofmt/branching/borer/share_with_goto: baseline 0.17318435754189945, now 0.16574585635359115
- m4/elf-a64-gofmt/branching/borer/share_with_raw_fallback: baseline 0.00558659217877095, now 0.0
- m4/elf-a64-gofmt/branching/borer/total_instructions: baseline 20656, now 19344
- m4/elf-a64-gofmt/branching/borer/total_lines: baseline 14188, now 13436
- m4/elf-x64-python3.12/borer/functions_with_calls: baseline 178, now 173
- m4/elf-x64-python3.12/borer/functions_with_calls_rule1: baseline 175, now 168
- m4/elf-x64-python3.12/borer/mean_lines_per_instruction: baseline 0.5537228075182905, now 0.5458988176645063
- m4/elf-x64-python3.12/borer/median_lines_per_instruction: baseline 0.5641025641025641, now 0.5357142857142857
- m4/elf-x64-python3.12/borer/share_call_arguments_among_functions_with_calls: baseline 0.9550561797752809, now 0.9710982658959537
- m4/elf-x64-python3.12/borer/share_call_arguments_among_functions_with_calls_rule1: baseline 0.96, now 0.9761904761904762
- m4/elf-x64-python3.12/borer/share_call_arguments_of_sample: baseline 0.85, now 0.84
- m4/elf-x64-python3.12/borer/share_goto_free_no_fallback: baseline 0.61, now 0.63
- m4/elf-x64-python3.12/borer/share_named_call_targets_among_functions_with_calls: baseline 0.8033707865168539, now 0.884393063583815
- m4/elf-x64-python3.12/borer/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.8228571428571428, now 0.9285714285714286
- m4/elf-x64-python3.12/borer/share_named_call_targets_of_sample: baseline 0.715, now 0.765
- m4/elf-x64-python3.12/borer/share_structured: baseline 0.365, now 0.375
- m4/elf-x64-python3.12/borer/share_with_control_keywords: baseline 0.755, now 0.745
- m4/elf-x64-python3.12/borer/share_with_goto: baseline 0.39, now 0.37
- m4/elf-x64-python3.12/borer/total_instructions: baseline 16815, now 13963
- m4/elf-x64-python3.12/borer/total_lines: baseline 11167, now 9338
- m4/elf-x64-python3.12/branching/borer/functions_with_calls: baseline 136, now 138
- m4/elf-x64-python3.12/branching/borer/mean_lines_per_instruction: baseline 0.6047182635645408, now 0.5941112321027932
- m4/elf-x64-python3.12/branching/borer/median_lines_per_instruction: baseline 0.6129032258064516, now 0.6
- m4/elf-x64-python3.12/branching/borer/sampled: baseline 143, now 144
- m4/elf-x64-python3.12/branching/borer/share_call_arguments_among_functions_with_calls: baseline 0.9852941176470589, now 0.9855072463768116
- m4/elf-x64-python3.12/branching/borer/share_call_arguments_of_sample: baseline 0.9370629370629371, now 0.9444444444444444
- m4/elf-x64-python3.12/branching/borer/share_goto_free_no_fallback: baseline 0.4965034965034965, now 0.5138888888888888
- m4/elf-x64-python3.12/branching/borer/share_named_call_targets_among_functions_with_calls: baseline 0.8455882352941176, now 0.9202898550724637
- m4/elf-x64-python3.12/branching/borer/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.8455882352941176, now 0.9558823529411765
- m4/elf-x64-python3.12/branching/borer/share_named_call_targets_of_sample: baseline 0.8041958041958042, now 0.8819444444444444
- m4/elf-x64-python3.12/branching/borer/share_structured: baseline 0.4825174825174825, now 0.4791666666666667
- m4/elf-x64-python3.12/branching/borer/share_with_control_keywords: baseline 0.986013986013986, now 0.9652777777777778
- m4/elf-x64-python3.12/branching/borer/share_with_goto: baseline 0.5034965034965035, now 0.4861111111111111
- m4/elf-x64-python3.12/branching/borer/total_instructions: baseline 16387, now 13530
- m4/elf-x64-python3.12/branching/borer/total_lines: baseline 11008, now 9174
- m4/elf-x64-tar/borer/functions_with_calls: baseline 185, now 179
- m4/elf-x64-tar/borer/functions_with_calls_rule1: baseline 182, now 173
- m4/elf-x64-tar/borer/mean_lines_per_instruction: baseline 0.6910490858528271, now 0.6394416401116354
- m4/elf-x64-tar/borer/median_lines_per_instruction: baseline 0.5845824411134903, now 0.5625
- m4/elf-x64-tar/borer/share_call_arguments_among_functions_with_calls: baseline 0.8864864864864865, now 0.9050279329608939
- m4/elf-x64-tar/borer/share_call_arguments_among_functions_with_calls_rule1: baseline 0.8846153846153846, now 0.9017341040462428
- m4/elf-x64-tar/borer/share_call_arguments_of_sample: baseline 0.82, now 0.81
- m4/elf-x64-tar/borer/share_goto_free_no_fallback: baseline 0.72, now 0.7
- m4/elf-x64-tar/borer/share_named_call_targets_among_functions_with_calls: baseline 0.8594594594594595, now 0.8379888268156425
- m4/elf-x64-tar/borer/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.8241758241758241, now 0.8092485549132948
- m4/elf-x64-tar/borer/share_named_call_targets_of_sample: baseline 0.795, now 0.75
- m4/elf-x64-tar/borer/share_structured: baseline 0.51, now 0.53
- m4/elf-x64-tar/borer/share_with_control_keywords: baseline 0.79, now 0.83
- m4/elf-x64-tar/borer/share_with_goto: baseline 0.28, now 0.3
- m4/elf-x64-tar/borer/total_instructions: baseline 22431, now 21245
- m4/elf-x64-tar/borer/total_lines: baseline 15217, now 13436
- m4/elf-x64-tar/branching/borer/functions_with_calls: baseline 152, now 155
- m4/elf-x64-tar/branching/borer/mean_lines_per_instruction: baseline 0.5740710145578404, now 0.5738114065707027
- m4/elf-x64-tar/branching/borer/median_lines_per_instruction: baseline 0.5714285714285714, now 0.5609756097560976
- m4/elf-x64-tar/branching/borer/sampled: baseline 158, now 166
- m4/elf-x64-tar/branching/borer/share_call_arguments_among_functions_with_calls: baseline 0.993421052631579, now 0.9806451612903225
- m4/elf-x64-tar/branching/borer/share_call_arguments_among_functions_with_calls_rule1: baseline 0.9865771812080537, now 0.9731543624161074
- m4/elf-x64-tar/branching/borer/share_call_arguments_of_sample: baseline 0.9556962025316456, now 0.9156626506024096
- m4/elf-x64-tar/branching/borer/share_goto_free_no_fallback: baseline 0.6455696202531646, now 0.6385542168674698
- m4/elf-x64-tar/branching/borer/share_named_call_targets_among_functions_with_calls: baseline 0.8881578947368421, now 0.8580645161290322
- m4/elf-x64-tar/branching/borer/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.8456375838926175, now 0.825503355704698
- m4/elf-x64-tar/branching/borer/share_named_call_targets_of_sample: baseline 0.8544303797468354, now 0.8012048192771084
- m4/elf-x64-tar/branching/borer/share_structured: baseline 0.6329113924050633, now 0.6204819277108434
- m4/elf-x64-tar/branching/borer/share_with_control_keywords: baseline 0.9873417721518988, now 0.9819277108433735
- m4/elf-x64-tar/branching/borer/share_with_goto: baseline 0.35443037974683544, now 0.3614457831325301
- m4/elf-x64-tar/branching/borer/total_instructions: baseline 22183, now 21030
- m4/elf-x64-tar/branching/borer/total_lines: baseline 15072, now 13330
- m4/macho-arm64-BootabilityBrain/borer/functions_with_calls: baseline 153, now 156
- m4/macho-arm64-BootabilityBrain/borer/functions_with_calls_rule1: baseline 152, now 153
- m4/macho-arm64-BootabilityBrain/borer/mean_lines_per_instruction: baseline 0.5417302923248893, now 0.566592645209877
- m4/macho-arm64-BootabilityBrain/borer/median_lines_per_instruction: baseline 0.484375, now 0.5185185185185185
- m4/macho-arm64-BootabilityBrain/borer/share_call_arguments_among_functions_with_calls: baseline 0.8758169934640523, now 0.9102564102564102
- m4/macho-arm64-BootabilityBrain/borer/share_call_arguments_among_functions_with_calls_rule1: baseline 0.9342105263157895, now 0.954248366013072
- m4/macho-arm64-BootabilityBrain/borer/share_call_arguments_of_sample: baseline 0.67, now 0.71
- m4/macho-arm64-BootabilityBrain/borer/share_goto_free_no_fallback: baseline 0.785, now 0.78
- m4/macho-arm64-BootabilityBrain/borer/share_named_call_targets_of_sample: baseline 0.765, now 0.78
- m4/macho-arm64-BootabilityBrain/borer/share_structured: baseline 0.355, now 0.35
- m4/macho-arm64-BootabilityBrain/borer/share_with_control_keywords: baseline 0.525, now 0.495
- m4/macho-arm64-BootabilityBrain/borer/share_with_goto: baseline 0.13, now 0.135
- m4/macho-arm64-BootabilityBrain/borer/share_with_raw_fallback: baseline 0.105, now 0.095
- m4/macho-arm64-BootabilityBrain/borer/total_instructions: baseline 8359, now 7511
- m4/macho-arm64-BootabilityBrain/borer/total_lines: baseline 4602, now 4532
- m4/macho-arm64-BootabilityBrain/branching/borer/functions_with_calls: baseline 100, now 101
- m4/macho-arm64-BootabilityBrain/branching/borer/functions_with_calls_rule1: baseline 100, now 98
- m4/macho-arm64-BootabilityBrain/branching/borer/mean_lines_per_instruction: baseline 0.5611618146701879, now 0.5849117404748593
- m4/macho-arm64-BootabilityBrain/branching/borer/median_lines_per_instruction: baseline 0.5588235294117647, now 0.5555555555555556
- m4/macho-arm64-BootabilityBrain/branching/borer/sampled: baseline 110, now 105
- m4/macho-arm64-BootabilityBrain/branching/borer/share_call_arguments_among_functions_with_calls: baseline 0.95, now 0.9801980198019802
- m4/macho-arm64-BootabilityBrain/branching/borer/share_call_arguments_among_functions_with_calls_rule1: baseline 0.97, now 0.9897959183673469
- m4/macho-arm64-BootabilityBrain/branching/borer/share_call_arguments_of_sample: baseline 0.8636363636363636, now 0.9428571428571428
- m4/macho-arm64-BootabilityBrain/branching/borer/share_goto_free_no_fallback: baseline 0.7, now 0.7333333333333333
- m4/macho-arm64-BootabilityBrain/branching/borer/share_named_call_targets_of_sample: baseline 0.9090909090909091, now 0.9619047619047619
- m4/macho-arm64-BootabilityBrain/branching/borer/share_structured: baseline 0.6, now 0.6190476190476191
- m4/macho-arm64-BootabilityBrain/branching/borer/share_with_control_keywords: baseline 0.9, now 0.8857142857142857
- m4/macho-arm64-BootabilityBrain/branching/borer/share_with_goto: baseline 0.15454545454545454, now 0.12380952380952381
- m4/macho-arm64-BootabilityBrain/branching/borer/share_with_raw_fallback: baseline 0.18181818181818182, now 0.1619047619047619
- m4/macho-arm64-BootabilityBrain/branching/borer/total_instructions: baseline 7732, now 6925
- m4/macho-arm64-BootabilityBrain/branching/borer/total_lines: baseline 4366, now 4291
- m4/macho-arm64-gofmt/borer/functions_with_calls_rule1: baseline 175, now 174
- m4/macho-arm64-gofmt/borer/mean_lines_per_instruction: baseline 0.6838599723585617, now 0.6758693556714693
- m4/macho-arm64-gofmt/borer/median_lines_per_instruction: baseline 0.6776859504132231, now 0.6571428571428571
- m4/macho-arm64-gofmt/borer/share_call_arguments_among_functions_with_calls: baseline 0.9826589595375722, now 0.9653179190751445
- m4/macho-arm64-gofmt/borer/share_call_arguments_among_functions_with_calls_rule1: baseline 0.9885714285714285, now 0.9655172413793104
- m4/macho-arm64-gofmt/borer/share_call_arguments_of_sample: baseline 0.85, now 0.835
- m4/macho-arm64-gofmt/borer/share_goto_free_no_fallback: baseline 0.85, now 0.805
- m4/macho-arm64-gofmt/borer/share_structured: baseline 0.745, now 0.65
- m4/macho-arm64-gofmt/borer/share_with_control_keywords: baseline 0.89, now 0.84
- m4/macho-arm64-gofmt/borer/share_with_goto: baseline 0.145, now 0.18
- m4/macho-arm64-gofmt/borer/share_with_raw_fallback: baseline 0.01, now 0.015
- m4/macho-arm64-gofmt/borer/total_instructions: baseline 16547, now 21225
- m4/macho-arm64-gofmt/borer/total_lines: baseline 11685, now 14881
- m4/macho-arm64-gofmt/branching/borer/functions_with_calls: baseline 164, now 163
- m4/macho-arm64-gofmt/branching/borer/functions_with_calls_rule1: baseline 166, now 164
- m4/macho-arm64-gofmt/branching/borer/mean_lines_per_instruction: baseline 0.6876944589146214, now 0.685228432314282
- m4/macho-arm64-gofmt/branching/borer/median_lines_per_instruction: baseline 0.6847826086956522, now 0.6842105263157895
- m4/macho-arm64-gofmt/branching/borer/sampled: baseline 176, now 168
- m4/macho-arm64-gofmt/branching/borer/share_call_arguments_among_functions_with_calls: baseline 0.9939024390243902, now 0.9877300613496932
- m4/macho-arm64-gofmt/branching/borer/share_call_arguments_among_functions_with_calls_rule1: baseline 1.0, now 0.9878048780487805
- m4/macho-arm64-gofmt/branching/borer/share_call_arguments_of_sample: baseline 0.9261363636363636, now 0.9583333333333334
- m4/macho-arm64-gofmt/branching/borer/share_goto_free_no_fallback: baseline 0.8352272727272727, now 0.7738095238095238
- m4/macho-arm64-gofmt/branching/borer/share_named_call_targets_of_sample: baseline 0.9318181818181818, now 0.9702380952380952
- m4/macho-arm64-gofmt/branching/borer/share_structured: baseline 0.8352272727272727, now 0.7738095238095238
- m4/macho-arm64-gofmt/branching/borer/share_with_goto: baseline 0.16477272727272727, now 0.21428571428571427
- m4/macho-arm64-gofmt/branching/borer/share_with_raw_fallback: baseline 0.005681818181818182, now 0.011904761904761904
- m4/macho-arm64-gofmt/branching/borer/total_instructions: baseline 16320, now 21039
- m4/macho-arm64-gofmt/branching/borer/total_lines: baseline 11541, now 14783
- m4/pe-x64-notepad.exe/borer/functions_with_calls: baseline 182, now 176
- m4/pe-x64-notepad.exe/borer/functions_with_calls_rule1: baseline 176, now 171
- m4/pe-x64-notepad.exe/borer/mean_lines_per_instruction: baseline 0.6022321083352731, now 0.6197083614179715
- m4/pe-x64-notepad.exe/borer/median_lines_per_instruction: baseline 0.5217391304347826, now 0.5252918287937743
- m4/pe-x64-notepad.exe/borer/share_call_arguments_among_functions_with_calls: baseline 0.9065934065934066, now 0.9318181818181818
- m4/pe-x64-notepad.exe/borer/share_call_arguments_among_functions_with_calls_rule1: baseline 0.9431818181818182, now 0.9532163742690059
- m4/pe-x64-notepad.exe/borer/share_call_arguments_of_sample: baseline 0.825, now 0.82
- m4/pe-x64-notepad.exe/borer/share_goto_free_no_fallback: baseline 0.955, now 0.945
- m4/pe-x64-notepad.exe/borer/share_named_call_targets_among_functions_with_calls: baseline 0.6428571428571429, now 0.625
- m4/pe-x64-notepad.exe/borer/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.6818181818181818, now 0.6608187134502924
- m4/pe-x64-notepad.exe/borer/share_named_call_targets_of_sample: baseline 0.585, now 0.55
- m4/pe-x64-notepad.exe/borer/share_structured: baseline 0.67, now 0.595
- m4/pe-x64-notepad.exe/borer/share_with_control_keywords: baseline 0.715, now 0.65
- m4/pe-x64-notepad.exe/borer/share_with_goto: baseline 0.045, now 0.055
- m4/pe-x64-notepad.exe/borer/total_instructions: baseline 11326, now 10343
- m4/pe-x64-notepad.exe/borer/total_lines: baseline 6136, now 5599
- m4/pe-x64-notepad.exe/branching/borer/functions_with_calls: baseline 134, now 121
- m4/pe-x64-notepad.exe/branching/borer/functions_with_calls_rule1: baseline 127, now 116
- m4/pe-x64-notepad.exe/branching/borer/mean_lines_per_instruction: baseline 0.5202303046175349, now 0.5069473552650683
- m4/pe-x64-notepad.exe/branching/borer/sampled: baseline 138, now 126
- m4/pe-x64-notepad.exe/branching/borer/share_call_arguments_among_functions_with_calls: baseline 0.9402985074626866, now 0.9669421487603306
- m4/pe-x64-notepad.exe/branching/borer/share_call_arguments_among_functions_with_calls_rule1: baseline 0.984251968503937, now 0.9655172413793104
- m4/pe-x64-notepad.exe/branching/borer/share_call_arguments_of_sample: baseline 0.9130434782608695, now 0.9285714285714286
- m4/pe-x64-notepad.exe/branching/borer/share_goto_free_no_fallback: baseline 0.9347826086956522, now 0.9126984126984127
- m4/pe-x64-notepad.exe/branching/borer/share_named_call_targets_among_functions_with_calls: baseline 0.7835820895522388, now 0.8099173553719008
- m4/pe-x64-notepad.exe/branching/borer/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.84251968503937, now 0.853448275862069
- m4/pe-x64-notepad.exe/branching/borer/share_named_call_targets_of_sample: baseline 0.7608695652173914, now 0.7777777777777778
- m4/pe-x64-notepad.exe/branching/borer/share_structured: baseline 0.9130434782608695, now 0.8888888888888888
- m4/pe-x64-notepad.exe/branching/borer/share_with_control_keywords: baseline 0.9782608695652174, now 0.9761904761904762
- m4/pe-x64-notepad.exe/branching/borer/share_with_goto: baseline 0.06521739130434782, now 0.0873015873015873
- m4/pe-x64-notepad.exe/branching/borer/total_instructions: baseline 10851, now 9833
- m4/pe-x64-notepad.exe/branching/borer/total_lines: baseline 5862, now 5277
- m4/pe-x64-ntdll.dll/borer/functions_with_calls: baseline 126, now 145
- m4/pe-x64-ntdll.dll/borer/mean_lines_per_instruction: baseline 0.6220416670271489, now 0.603978516924492
- m4/pe-x64-ntdll.dll/borer/share_call_arguments_among_functions_with_calls: baseline 0.9523809523809523, now 0.9793103448275862
- m4/pe-x64-ntdll.dll/borer/share_call_arguments_among_functions_with_calls_rule1: baseline 0.9526627218934911, now 0.9585798816568047
- m4/pe-x64-ntdll.dll/borer/share_call_arguments_of_sample: baseline 0.6, now 0.71
- m4/pe-x64-ntdll.dll/borer/share_goto_free_no_fallback: baseline 0.88, now 0.87
- m4/pe-x64-ntdll.dll/borer/share_named_call_targets_among_functions_with_calls: baseline 0.746031746031746, now 0.7517241379310344
- m4/pe-x64-ntdll.dll/borer/share_named_call_targets_among_functions_with_calls_rule1: baseline 0.8579881656804734, now 0.7928994082840237
- m4/pe-x64-ntdll.dll/borer/share_named_call_targets_of_sample: baseline 0.47, now 0.545
- m4/pe-x64-ntdll.dll/borer/share_structured: baseline 0.72, now 0.71

Facts, other changed (71):

- inventory/elf-a64-gofmt/named_function: baseline {"address":"0x9a8f0","name":"syscall.Errno.Is","src":"sym"}, now {"address":"0x9b970","name":"syscall.pwrite","src":"sym"}
- inventory/elf-a64-gofmt/sample_sha256: baseline 47829fe580f655ab507471caf61c1e9b5c67633f97ce32b4a985cda2289efa6f, now 9b519a1d5dcb8225040131b48a2dc24b98e58dcb587f29bb43ab515a37c7b896
- inventory/elf-a64-gofmt/target: baseline 0x113e80, now 0xa7480
- inventory/elf-x64-python3.12/named_function: baseline {"address":"0x4467fb","name":"PyCell_Get","src":"sym"}, now {"address":"0x4486d9","name":"PyUnstable_Code_New","src":"sym"}
- inventory/elf-x64-python3.12/sample_sha256: baseline 4be37a7818ea15adccf6105a51ab99a13adb65daeff4a6ed59c56802a6a894b9, now f19d825f0be129542da144ff6c3ac40b2cb5ca573d4af5dd284d0a2d502eeef9
- inventory/elf-x64-python3.12/string: baseline {"function":"0x650b40","text":"mode out of range"}, now {"function":"0x543c70","text":"cannot add more objects to bytearray"}
- inventory/elf-x64-python3.12/target: baseline 0x4a282f, now 0x510fb1
- inventory/elf-x64-tar/named_function: baseline {"address":"0x470f0","name":"argp_usage","src":"sym"}, now {"address":"0x460a0","name":"argp_parse","src":"sym"}
- inventory/elf-x64-tar/sample_sha256: baseline 8222c3a14b3c030cfaec1ef6d48fd30b07379f32c6c7b19c1d0ccd70f534ca0c, now 677d8b650412f074b96d694b86ce351b6948a12133a76efd015cbb5367653705
- inventory/elf-x64-tar/string: baseline {"function":"0x350c0","text":"filter the archive through %s"}, now {"function":"0x15630","text":"A lone zero block at %s"}
- inventory/elf-x64-tar/target: baseline 0x488c0, now 0x2d810
- inventory/macho-arm64-BootabilityBrain/common_entries: baseline 13351, now 13305
- inventory/macho-arm64-BootabilityBrain/named_function: baseline {"address":"0x194ae4","name":"UARPProtocolVersionResponseAdjustByProtocolVersion","src":"sym"}, now {"address":"0xb0a68","name":"i2d_RSA_OAEP_PARAMS","src":"sym"}
- inventory/macho-arm64-BootabilityBrain/sample_sha256: baseline 656dd2dad15904a9bac47e8acc57732595a3d4498fbb8d671d57c8b9e516f1de, now 173d934353af0d3b869509cfa4578da6a69e93a819ae731c769c75d9adda8c04
- inventory/macho-arm64-BootabilityBrain/string: baseline {"function":"0x27cf34","text":"AMAuthInstallBasebandLocalSign"}, now {"function":"0x15bc3c","text":"DeserializeVerifyPolicy"}
- inventory/macho-arm64-BootabilityBrain/target: baseline 0x29b910, now 0x10a2bc
- inventory/macho-arm64-gofmt/named_function: baseline {"address":"0x10005ad80","name":"runtime.moveSlice","src":"sym"}, now {"address":"0x10005a780","name":"runtime.minitSignalMask","src":"sym"}
- inventory/macho-arm64-gofmt/sample_sha256: baseline 517ffdf413cdc7344c7ef89c4546c6683f39e5cb2b0a5c51b33a3b2686ae8017, now 968fea33c900330f87d04d31eec8a1f46642a169eefc1372fe0629a51320a0f3
- inventory/macho-arm64-gofmt/string: baseline {"function":"0x1000167b0","text":"lue specified for "}, now {"function":"0x1000dbb70","prefix":true,"text":"allowmultiple"}
- inventory/macho-arm64-gofmt/target: baseline 0x10009bac0, now 0x1000b9020
- inventory/pe-x64-notepad.exe/sample_sha256: baseline f4c2250ce84a38c7cecaee627e94bc631808717d57777c984353f0f7d7ffeffd, now ef1d7fc6f4b71d4ccfa86340be67de3dbb835ad04bd6f91285b77ce27a11bea9
- inventory/pe-x64-notepad.exe/string: baseline {"function":"0x140009798","text":"ntdll.dll"}, now {"function":"0x140006634","text":"RtlDisownModuleHeapAllocation"}
- inventory/pe-x64-notepad.exe/target: baseline 0x140009798, now 0x140023e28
- inventory/pe-x64-ntdll.dll/named_function: baseline {"address":"0x1800e7200","name":"RtlAreLongPathsEnabled","src":"sym"}, now {"address":"0x180144670","name":"RtlValidateProcessHeaps","src":"sym"}
- inventory/pe-x64-ntdll.dll/sample_sha256: baseline 8a56cd7a3a0d909ad916f3e5c2eaaf5e573305bc1d4a85b279b6be573a4b6f33, now dec06d7f2077a77c83c283e7f423bf02507063f864eb196394ddb94fb2a644f3
- inventory/pe-x64-ntdll.dll/string: baseline {"function":"0x1800e36a0","text":"LdrpDetectDetour"}, now {"function":"0x1800b18c8","text":"RtlGetAssemblyStorageRoot"}
- inventory/pe-x64-ntdll.dll/target: baseline 0x1800dfbf0, now 0x180060fbc
- inventory/pe-x64-shell32.dll/named_function: baseline {"address":"0x1801ffa20","name":"Ordinal_270","src":"sym"}, now {"address":"0x18021d0e0","name":"Ordinal_205","src":"sym"}
- inventory/pe-x64-shell32.dll/sample_sha256: baseline 45fb6afdbca397945a367aa088002a79c3a34b0ae46fd1012fb8306f8a2dd3f0, now 5c8068dace044dd39a59caae2248e7f8f628dbf5f091aac1ad8ff2894cf718f0
- inventory/pe-x64-shell32.dll/string: baseline {"function":"0x18001ca74","text":"UEME_CTLSESSION"}, now {"function":"0x1804abc28","text":"DesktopWindow"}
- inventory/pe-x64-shell32.dll/target: baseline 0x1805d0cec, now 0x18038ee30
- m4/elf-a64-gofmt/branching/size: baseline 179, now 181
- m4/elf-x64-python3.12/branching/size: baseline 143, now 144
- m4/elf-x64-tar/branching/size: baseline 158, now 166
- m4/macho-arm64-BootabilityBrain/branching/size: baseline 110, now 105
- m4/macho-arm64-gofmt/branching/size: baseline 176, now 168
- m4/pe-x64-notepad.exe/branching/size: baseline 138, now 126
- m4/pe-x64-ntdll.dll/branching/size: baseline 158, now 166
- m4/pe-x64-shell32.dll/branching/size: baseline 128, now 121
- m5/20261119/elf-a64-gofmt/replayable: baseline 79, now 84
- m5/20261119/elf-a64-gofmt/sample_sha256: baseline d94edca11392070e425dae61989ad3cb638aad43f942171fff797b39da9a3217, now c7f0cba9fde78123792d7cfdcb22db72c22949b440a2ef905a2a5910e7fd9c8d
- m5/20261119/elf-x64-python3.12/replayable: baseline 64, now 56
- m5/20261119/elf-x64-python3.12/sample_sha256: baseline 5d4a81e63f32a62ccc95dbe88346937494d468fdbcb843917427565e531d78dc, now 455e661224bf853faef8d46978681f88a8df7dd5ab71952c7709f1ccb4b7894e
- m5/20261119/elf-x64-tar/replayable: baseline 80, now 84
- m5/20261119/elf-x64-tar/sample_sha256: baseline c7234dff24e2e5b502ef57a0ef0567c3829d377889068b74f438650444bd00c2, now dc7cfd53d9d8598d0b6066799cc2f8acaea0e578bfa085698e8a9623e97c7b4f
- m5/20261119/macho-arm64-BootabilityBrain/replayable: baseline 88, now 92
- m5/20261119/macho-arm64-BootabilityBrain/sample_sha256: baseline cd618ac62a4ee65086fe4efda41f77ae8bf7bd59887d03e34a220ff315f13cbe, now db5ef9d18598f9f35b215084ff73ad291c7a258d71dc7526dec62c3d44ff28ce
- m5/20261119/macho-arm64-gofmt/replayable: baseline 79, now 84
- m5/20261119/macho-arm64-gofmt/sample_sha256: baseline 95a1f545913192ea55cebf164b312d3e596f46659e1a1d8aa73678700b4f5dd7, now 5329c17e24ddaff50cae04d83de64628d2ceefc5f3b098d1895c93be32acab95
- m5/20261119/pe-x64-notepad.exe/sample_sha256: baseline b8d84983a0de0df6b360563ef77e9ea9a00cf8e79f865a7ec7f96d5131460771, now 2fa649014ef57f6ab4346747579bad187fba05d6b5d2feb321f08073313d419d
- m5/20261119/pe-x64-ntdll.dll/replayable: baseline 73, now 74
- m5/20261119/pe-x64-ntdll.dll/sample_sha256: baseline ed2f8657d91a8804dd205c7f99d5a312f8bc0566eec396024fda11c1746bbf3c, now e037ff25cfd77c9f3f24a0ce2a2569151400ae8bd7db301b8934a416590ae0c1
- m5/20261119/pe-x64-shell32.dll/replayable: baseline 86, now 95
- m5/20261119/pe-x64-shell32.dll/sample_sha256: baseline 6e2846a0044e27a8c79f162da3cbd343904ec27772a55893d6d57160563c1752, now 7f3ea778876539e5678447208eb36b9269054c1361e28bb0a2eaf58e57a49385
- m5/20261120/elf-a64-gofmt/replayable: baseline 79, now 81
- m5/20261120/elf-a64-gofmt/sample_sha256: baseline 04408a201b80f6868ac22638befc41fb3a841a8fc0a20437988574882666b3ea, now 5d1f2b423c8193a41321f52dd503cf1a206f1211a8a2f82d79178e5809ddc06e
- m5/20261120/elf-x64-python3.12/replayable: baseline 55, now 58
- m5/20261120/elf-x64-python3.12/sample_sha256: baseline f90ecb26003f2b95d495c44e2dac7dac8113fd96cd64f8019b0f06755d45660e, now 8f64724c3be703b215120fbd05a3ae50f64be4f18623854d15725c77228d2a25
- m5/20261120/elf-x64-tar/replayable: baseline 87, now 83
- m5/20261120/elf-x64-tar/sample_sha256: baseline 077f61d8570a9984cf82ae74f84dc085567fc43b518460130bcbb14d02b242e7, now 72786f7a8f6ce23bb1f819ac5daf2dc70a80c0269265c1f758afd4253894e835
- m5/20261120/macho-arm64-BootabilityBrain/replayable: baseline 91, now 89
- m5/20261120/macho-arm64-BootabilityBrain/sample_sha256: baseline bd99d4a9a50756b4aab45e641e2e9935d0ea6660ef6843b7a8cfe71b96c4cb6e, now a6626cb6a4aeb2b687d06c90a9ce53e5c7ede6b58e9d73e9f85aa5a3ae4074a5
- m5/20261120/macho-arm64-gofmt/replayable: baseline 81, now 85
- m5/20261120/macho-arm64-gofmt/sample_sha256: baseline a97740859068cb6ee8e690cc7276713fd17f91a16f3263afc799f0ccf836e95b, now 94818f16f0319f164a9b5260bb948a5afaca9553eae6d00b2dca24cd4681ceab
- m5/20261120/pe-x64-notepad.exe/replayable: baseline 91, now 88
- m5/20261120/pe-x64-notepad.exe/sample_sha256: baseline 29fd241f5fd01ef0193316dbeb6592a2decd079eb848f45b9602cd191f53dbc3, now 84b29278f8d1694f572a16863a28487ba183740bef5414daf42b3271da874d27
- m5/20261120/pe-x64-ntdll.dll/replayable: baseline 75, now 65
- m5/20261120/pe-x64-ntdll.dll/sample_sha256: baseline b5b324a7ee38da58e41e5f52286ffe4c3691f3914b0cbb5c4bef3e7734a69ad5, now 2c12015eeb7a5c67082d348cafeaf849d4e7d23e1c401b2a9c44868f35a31cca
- m5/20261120/pe-x64-shell32.dll/replayable: baseline 93, now 90
- m5/20261120/pe-x64-shell32.dll/sample_sha256: baseline 4b47d4f81b38096e1e32373ad46274f9f56020114fd2f794409af8332a94feb8, now e2b76da71de1a49fad6a2e16c163338bfda4ca79dd593c544e06294157b3a5bb
- self_check/failed: baseline 0, now 3

### Every loss now (15: a competitor is ahead of zword)

| row | values now | winner | status |
| --- | --- | --- | --- |
| 1 sweep / pe-x64-notepad.exe / share of functions finished without a partial/failed/panic flag | zword 0.9637, borer 1 | borer | REGRESSED |
| 1 sweep / pe-x64-ntdll.dll / share of functions finished without a partial/failed/panic flag | zword 0.9263, borer 1 | borer | REGRESSED |
| 4 quality / pe-x64-ntdll.dll / lines per instruction (median) | zword 0.5833, borer 0.5714 | borer | improved |
| 1 sweep / pe-x64-shell32.dll / share of functions finished without a partial/failed/panic flag | zword 0.9798, borer 1 | borer | improved |
| 1 sweep / elf-x64-tar / share of functions finished without a partial/failed/panic flag | zword 0.972, borer 1 | borer | improved |
| 4 quality / elf-x64-tar / lines per instruction (median) | zword 0.5763, borer 0.5625 | borer | REGRESSED |
| 1 sweep / elf-x64-python3.12 / share of functions finished without a partial/failed/panic flag | zword 0.9371, borer 0.9998 | borer | improved |
| 1 sweep / elf-a64-gofmt / share of functions finished without a partial/failed/panic flag | zword 0.9403, borer 1 | borer | REGRESSED |
| 4 quality / elf-a64-gofmt / share with named call targets (functions with calls) | zword 0.9945, borer 0.9945 | borer | REGRESSED |
| 1 sweep / macho-arm64-BootabilityBrain / functions discovered | zword 13905, borer 13952 | borer | REGRESSED |
| 1 sweep / macho-arm64-BootabilityBrain / share of functions finished without a partial/failed/panic flag | zword 0.9677, borer 1 | borer | improved |
| 4 quality / macho-arm64-BootabilityBrain / share with named call targets (functions with calls) | zword 0.9649, borer 1 | borer | REGRESSED |
| 1 sweep / macho-arm64-gofmt / share of functions finished without a partial/failed/panic flag | zword 0.9518, borer 1 | borer | REGRESSED |
| 4 quality / macho-arm64-gofmt / lines per instruction (median) | zword 0.6598, borer 0.6571 | borer | REGRESSED |
| 6 agent task / macho-arm64-gofmt / find_by_string in one call | zword False, borer True | borer | REGRESSED |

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

Baseline: `/root/zword-bench/b11-floor-cb27ec82/benchmarks/replay/fast-gate/speed-baseline.json` (commit 3e0bc53b, build profile dist). A binary regresses at more instructions than the threshold over the baseline, or more peak RSS than the RSS threshold. Instructions count import, sweep-prepare and sweep-run, user mode only.

| binary | status | instructions | baseline | delta | peak RSS KiB | baseline | delta | sweep counts |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| elf-a64-gofmt | not comparable: measured a release build (the cargo target directory), the baseline is of the dist profile (cargo build --profile dist; FAST_SPEED_ZWORD) | 36,532,968,389 | 35,410,346,934 | +3.17% | 31,944 | 26,540 | +20.36% | unchanged |
| elf-x64-python3.12 | not comparable: measured a release build (the cargo target directory), the baseline is of the dist profile (cargo build --profile dist; FAST_SPEED_ZWORD) | 142,343,215,084 | 137,452,761,320 | +3.56% | 41,040 | 34,124 | +20.27% | unchanged |
| elf-x64-tar | not comparable: measured a release build (the cargo target directory), the baseline is of the dist profile (cargo build --profile dist; FAST_SPEED_ZWORD) | 12,099,663,155 | 11,685,610,547 | +3.54% | 32,440 | 25,664 | +26.40% | unchanged |
| macho-arm64-BootabilityBrain | not comparable: measured a release build (the cargo target directory), the baseline is of the dist profile (cargo build --profile dist; FAST_SPEED_ZWORD) | 93,273,768,327 | 90,357,302,901 | +3.23% | 51,596 | 45,528 | +13.33% | unchanged |
| macho-arm64-gofmt | not comparable: measured a release build (the cargo target directory), the baseline is of the dist profile (cargo build --profile dist; FAST_SPEED_ZWORD) | 35,879,704,204 | 34,783,735,862 | +3.15% | 33,916 | 27,692 | +22.48% | unchanged |
| pe-x64-notepad.exe | not comparable: measured a release build (the cargo target directory), the baseline is of the dist profile (cargo build --profile dist; FAST_SPEED_ZWORD) | 4,414,429,075 | 4,262,662,139 | +3.56% | 45,024 | 39,460 | +14.10% | unchanged |
| pe-x64-ntdll.dll | not comparable: measured a release build (the cargo target directory), the baseline is of the dist profile (cargo build --profile dist; FAST_SPEED_ZWORD) | 66,239,999,247 | 63,966,819,044 | +3.55% | 42,580 | 36,420 | +16.91% | unchanged |
| pe-x64-shell32.dll | not comparable: measured a release build (the cargo target directory), the baseline is of the dist profile (cargo build --profile dist; FAST_SPEED_ZWORD) | 185,028,832,940 | 178,498,048,551 | +3.66% | 64,260 | 58,244 | +10.33% | unchanged |

## Native replay: original runs set aside

Every original run is executed twice, the second time under address-space randomization. An input on which the two executions differ, or which ended at a limit that depends on the host's load, is set aside: recorded with its reason and compared for no tool (native-replay/README.md, "Reproducible original runs").

Set aside in this run: 0 input(s) of 0 function(s); budget: instructions; second executions: 196.8 s of job time in all.

| seed | binary | functions with an input set aside | inputs set aside | of them completed | functions left without a reproducible input | reasons | second executions (s) |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| 20261119 | elf-a64-gofmt | 0 | 0 | 0 | 0 | - | 12.8 |
| 20261119 | elf-x64-python3.12 | 0 | 0 | 0 | 0 | - | 15.0 |
| 20261119 | elf-x64-tar | 0 | 0 | 0 | 0 | - | 3.3 |
| 20261119 | macho-arm64-BootabilityBrain | 0 | 0 | 0 | 0 | - | 20.4 |
| 20261119 | macho-arm64-gofmt | 0 | 0 | 0 | 0 | - | 12.2 |
| 20261119 | pe-x64-notepad.exe | 0 | 0 | 0 | 0 | - | 16.8 |
| 20261119 | pe-x64-ntdll.dll | 0 | 0 | 0 | 0 | - | 7.9 |
| 20261119 | pe-x64-shell32.dll | 0 | 0 | 0 | 0 | - | 19.2 |
| 20261120 | elf-a64-gofmt | 0 | 0 | 0 | 0 | - | 12.3 |
| 20261120 | elf-x64-python3.12 | 0 | 0 | 0 | 0 | - | 15.0 |
| 20261120 | elf-x64-tar | 0 | 0 | 0 | 0 | - | 4.4 |
| 20261120 | macho-arm64-BootabilityBrain | 0 | 0 | 0 | 0 | - | 20.3 |
| 20261120 | macho-arm64-gofmt | 0 | 0 | 0 | 0 | - | 12.0 |
| 20261120 | pe-x64-notepad.exe | 0 | 0 | 0 | 0 | - | 2.8 |
| 20261120 | pe-x64-ntdll.dll | 0 | 0 | 0 | 0 | - | 8.0 |
| 20261120 | pe-x64-shell32.dll | 0 | 0 | 0 | 0 | - | 14.4 |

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
| m5:pe-x64-shell32.dll:20261119 | 0 | 96.91 | ok |
| m5:macho-arm64-BootabilityBrain:20261119 | 3 | 90.65 | ok |
| m5:macho-arm64-BootabilityBrain:20261120 | 2 | 82.25 | ok |
| m5:pe-x64-shell32.dll:20261120 | 6 | 74.37 | ok |
| m5:elf-x64-python3.12:20261120 | 4 | 63.74 | ok |
| m5:elf-x64-python3.12:20261119 | 1 | 62.99 | ok |
| m5:pe-x64-notepad.exe:20261119 | 3 | 59.38 | ok |
| m5:elf-a64-gofmt:20261119 | 7 | 57.01 | ok |
| m5:elf-a64-gofmt:20261120 | 5 | 54.54 | ok |
| m5:macho-arm64-gofmt:20261120 | 4 | 53.79 | ok |
| m5:macho-arm64-gofmt:20261119 | 1 | 53.52 | ok |
| m5:pe-x64-ntdll.dll:20261119 | 6 | 47.42 | ok |
| m5:pe-x64-ntdll.dll:20261120 | 5 | 46.38 | ok |
| m1:pe-x64-shell32.dll | 0 | 37.34 | ok |
| m5:elf-x64-tar:20261119 | 7 | 35.71 | ok |
| m5:elf-x64-tar:20261120 | 2 | 33.99 | ok |
| speed:pe-x64-shell32.dll | 7 | 33.33 | ok |
| m5:pe-x64-notepad.exe:20261120 | 7 | 30.41 | ok |
| speed:elf-x64-python3.12 | 6 | 20.64 | ok |
| m1:elf-x64-python3.12 | 1 | 19.25 | ok |
| m6:pe-x64-shell32.dll | 5 | 16.87 | ok |
| speed:macho-arm64-BootabilityBrain | 4 | 15.38 | ok |
| m1:macho-arm64-BootabilityBrain | 2 | 14.07 | ok |
| m5-fixture | 5 | 11.48 | ok |
| speed:pe-x64-ntdll.dll | 5 | 9.49 | ok |
| m4:pe-x64-shell32.dll | 0 | 9.4 | ok |
| m1:pe-x64-ntdll.dll | 3 | 9.23 | ok |
| m6:elf-x64-python3.12 | 2 | 8.43 | ok |
| m6:macho-arm64-BootabilityBrain | 1 | 8.13 | ok |
| speed:macho-arm64-gofmt | 2 | 5.7 | ok |
| m6:pe-x64-ntdll.dll | 0 | 5.69 | ok |
| m4:pe-x64-notepad.exe | 4 | 5.21 | ok |
| m1:macho-arm64-gofmt | 5 | 5.09 | ok |
| m1:elf-a64-gofmt | 4 | 5.01 | ok |
| speed:elf-a64-gofmt | 3 | 4.92 | ok |
| m4:macho-arm64-BootabilityBrain | 1 | 4.92 | ok |
| m4:elf-x64-tar | 2 | 4.58 | ok |
| m6:macho-arm64-gofmt | 4 | 4.02 | ok |
| m4:macho-arm64-gofmt | 5 | 3.46 | ok |
| m4:elf-x64-python3.12 | 2 | 3.17 | ok |
| m4:elf-a64-gofmt | 6 | 3.15 | ok |
| m6:elf-a64-gofmt | 4 | 3.08 | ok |
| inv:pe-x64-shell32.dll | 0 | 2.97 | ok |
| m4:pe-x64-ntdll.dll | 4 | 2.89 | ok |
| speed:elf-x64-tar | 3 | 1.94 | ok |
| m1:elf-x64-tar | 6 | 1.74 | ok |
| m6:elf-x64-tar | 0 | 1.5 | ok |
| m2:pe-x64-shell32.dll | 6 | 1.34 | ok |
| m6:pe-x64-notepad.exe | 6 | 1.28 | ok |
| inv:macho-arm64-BootabilityBrain | 5 | 1.09 | ok |
| m2:elf-x64-python3.12 | 6 | 1.06 | ok |
| inv:elf-x64-python3.12 | 1 | 0.99 | ok |
| speed:pe-x64-notepad.exe | 5 | 0.9 | ok |
| m2:pe-x64-ntdll.dll | 5 | 0.87 | ok |
| m1:pe-x64-notepad.exe | 7 | 0.82 | ok |
| m2:macho-arm64-gofmt | 1 | 0.79 | ok |
| m2:macho-arm64-BootabilityBrain | 1 | 0.68 | ok |
| m2:elf-a64-gofmt | 6 | 0.63 | ok |
| inv:pe-x64-ntdll.dll | 3 | 0.59 | ok |
| m2:elf-x64-tar | 6 | 0.49 | ok |
| m2:pe-x64-notepad.exe | 5 | 0.48 | ok |
| m3:pe-x64-shell32.dll | 1 | 0.45 | ok |
| inv:elf-a64-gofmt | 5 | 0.45 | ok |
| inv:macho-arm64-gofmt | 3 | 0.44 | ok |
| m3:macho-arm64-BootabilityBrain | 5 | 0.31 | ok |
| inv:elf-x64-tar | 5 | 0.3 | ok |
| m3:elf-x64-python3.12 | 5 | 0.26 | ok |
| inv:pe-x64-notepad.exe | 3 | 0.25 | ok |
| m3:pe-x64-ntdll.dll | 1 | 0.25 | ok |
| m3:macho-arm64-gofmt | 5 | 0.18 | ok |
| m3:elf-a64-gofmt | 1 | 0.15 | ok |
| m3:elf-x64-tar | 5 | 0.14 | ok |
| m3:pe-x64-notepad.exe | 6 | 0.12 | ok |

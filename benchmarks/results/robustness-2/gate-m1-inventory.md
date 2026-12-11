# Gate m1_sweep and inventory with this branch

run_gate.sh manifest m1_sweep inventory summarize, BENCH_CPU=24, the eight gate binaries, against batch 5 (6233588, benchmarks/results/borer-compare-batch5). Candidate, complete, partial and inventory counts are deterministic and must match; CPU and wall are noisy.

Pass 2 (build 5e04f85, 2026-11-20T20:59Z, load average 7.4 at start, after the robustness run had finished):

| binary | run | status | candidates | complete | partial | failed | CPU s | wall s | peak RSS MiB | disk MB | inventory zword / borer |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| elf-a64-gofmt | batch5 6233588 | complete | 3181 | 3036 | 145 | 0 | 4.27 | 4.75 | 28.2 | 8.5 | 3181 / 3179 |
| elf-a64-gofmt | this branch | complete | 3181 | 3036 | 145 | 0 | 4.33 | 4.64 | 28.8 | 8.5 | 3181 / 3179 |
| elf-a64-gofmt | Borer (this run) | complete | 3179 | | | | 14.61 | 15.14 | 92.9 | | |
| elf-x64-python3.12 | batch5 6233588 | complete | 12221 | 10341 | 1880 | 0 | 17.04 | 17.83 | 40.0 | 29.7 | 12221 / 11399 |
| elf-x64-python3.12 | this branch | complete | 12221 | 10341 | 1880 | 0 | 16.81 | 17.77 | 40.3 | 29.7 | 12221 / 11399 |
| elf-x64-python3.12 | Borer (this run) | complete | 11882 | | | | 77.25 | 80.42 | 276.1 | | |
| elf-x64-tar | batch5 6233588 | complete | 1034 | 892 | 142 | 0 | 1.80 | 2.06 | 28.6 | 2.2 | 1034 / 606 |
| elf-x64-tar | this branch | complete | 1034 | 892 | 142 | 0 | 1.78 | 2.06 | 28.6 | 2.2 | 1034 / 606 |
| elf-x64-tar | Borer (this run) | complete | 820 | | | | 4.70 | 4.89 | 77.1 | | |
| macho-arm64-BootabilityBrain | batch5 6233588 | complete | 13957 | 13425 | 532 | 0 | 13.24 | 14.66 | 45.5 | 20.6 | 13957 / 13352 |
| macho-arm64-BootabilityBrain | this branch | complete | 13957 | 13425 | 532 | 0 | 13.26 | 14.76 | 45.5 | 20.6 | 13957 / 13352 |
| macho-arm64-BootabilityBrain | Borer (this run) | complete | 13952 | | | | 49.66 | 51.57 | 221.4 | | |
| macho-arm64-gofmt | batch5 6233588 | complete | 3254 | 3130 | 124 | 0 | 4.19 | 4.50 | 30.1 | 9.8 | 3254 / 3185 |
| macho-arm64-gofmt | this branch | complete | 3254 | 3130 | 124 | 0 | 4.43 | 4.80 | 30.3 | 9.8 | 3254 / 3185 |
| macho-arm64-gofmt | Borer (this run) | complete | 3252 | | | | 16.58 | 17.22 | 107.7 | | |
| pe-x64-notepad.exe | batch5 6233588 | complete | 523 | 503 | 20 | 0 | 0.55 | 0.66 | 38.0 | 1.1 | 523 / 481 |
| pe-x64-notepad.exe | this branch | complete | 523 | 503 | 20 | 0 | 0.58 | 0.70 | 38.2 | 1.1 | 523 / 481 |
| pe-x64-notepad.exe | Borer (this run) | complete | 523 | | | | 2.86 | 2.95 | 114.0 | | |
| pe-x64-ntdll.dll | batch5 6233588 | complete | 6352 | 5376 | 976 | 0 | 7.99 | 8.61 | 42.3 | 12.5 | 6352 / 4441 |
| pe-x64-ntdll.dll | this branch | complete | 6352 | 5376 | 976 | 0 | 8.10 | 8.82 | 42.3 | 12.5 | 6352 / 4441 |
| pe-x64-ntdll.dll | Borer (this run) | complete | 4690 | | | | 25.45 | 26.37 | 137.1 | | |
| pe-x64-shell32.dll | batch5 6233588 | complete | 34280 | 33170 | 1110 | 0 | 27.60 | 31.32 | 57.6 | 42.5 | 34280 / 33242 |
| pe-x64-shell32.dll | this branch | complete | 34280 | 33170 | 1110 | 0 | 27.59 | 31.82 | 57.9 | 42.5 | 34280 / 33242 |
| pe-x64-shell32.dll | Borer (this run) | complete | 34261 | | | | 138.73 | 143.75 | 382.4 | | |

Gate summarize over these steps (pass 2): Tally of comparable rows: zword wins 47, Borer wins 8, tie or not comparable 1.
The 8 Borer rows are the complete-share rows (Borer has no partial state, so they favour it by construction), as in batch 5.

Pass 1 (build 1b8a9fc, 2026-11-20T20:16Z, load average 8.3 at start and about 21 during the run, while the robustness-2 sweep used CPUs 3-10, CPU 8 being CPU 24's SMT sibling, and a full Windows cargo test ran): the same counts on all eight binaries; zword CPU and wall were 1.3x to 4.4x higher than batch 5 and ntdll's zword wall (100.7 s) lost to Borer (80.5 s), giving zword wins 46, Borer wins 9, tie or not comparable 1. Pass 2 shows that row was host load.

The inventory column of the table holds the inventory step's function counts (zword / Borer); they equal batch 5 on all eight binaries.

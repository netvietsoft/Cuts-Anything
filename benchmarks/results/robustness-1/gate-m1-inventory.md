# Gate m1_sweep and inventory after the robustness fixes

Build 8bb45fd (this branch) against batch 4 (9eb9aa2, benchmarks/results/borer-compare-batch4). This run: run_gate.sh manifest m1_sweep inventory summarize, BENCH_CPU=3, the eight gate binaries, 2026-11-20, load average at start 15.36. Batch 4 ran pinned to CPU 12. Other agents were building and benchmarking on other CPUs during both runs, so wall and CPU differences of a few tens of percent are noise; candidate, complete and inventory counts are deterministic and must match.

| binary | run | status | candidates | complete | partial | failed | CPU s | wall s | peak RSS MiB | disk MB | inventory zword / borer |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| elf-a64-gofmt | batch4 9eb9aa2 | complete | 3181 | 2304 | 877 | 0 | 3.73 | 5.26 | 23.1 | 8.5 | 3181 / 3179 |
| elf-a64-gofmt | this branch | complete | 3181 | 2304 | 877 | 0 | 4.63 | 5.08 | 22.9 | 8.5 | 3181 / 3179 |
| elf-a64-gofmt | Borer (this run) | complete | 3179 | | | | 20.48 | 20.96 | 94.7 | | |
| elf-x64-python3.12 | batch4 9eb9aa2 | complete | 12221 | 10277 | 1944 | 0 | 14.61 | 22.40 | 33.5 | 29.0 | 12221 / 11399 |
| elf-x64-python3.12 | this branch | complete | 12221 | 10277 | 1944 | 0 | 15.30 | 16.08 | 33.3 | 29.0 | 12221 / 11399 |
| elf-x64-python3.12 | Borer (this run) | complete | 11882 | | | | 83.80 | 85.77 | 273.3 | | |
| elf-x64-tar | batch4 9eb9aa2 | complete | 1034 | 875 | 159 | 0 | 1.42 | 2.40 | 25.2 | 2.2 | 1034 / 606 |
| elf-x64-tar | this branch | complete | 1034 | 875 | 159 | 0 | 1.51 | 1.75 | 24.9 | 2.2 | 1034 / 606 |
| elf-x64-tar | Borer (this run) | complete | 820 | | | | 4.95 | 5.09 | 76.9 | | |
| macho-arm64-BootabilityBrain | batch4 9eb9aa2 | complete | 13957 | 12561 | 1396 | 0 | 12.46 | 22.54 | 36.1 | 20.4 | 13957 / 13352 |
| macho-arm64-BootabilityBrain | this branch | complete | 13957 | 12561 | 1396 | 0 | 13.06 | 14.57 | 35.7 | 20.4 | 13957 / 13352 |
| macho-arm64-BootabilityBrain | Borer (this run) | complete | 13952 | | | | 52.97 | 54.19 | 219.8 | | |
| macho-arm64-gofmt | batch4 9eb9aa2 | complete | 3254 | 2423 | 831 | 0 | 4.32 | 4.98 | 24.5 | 9.7 | 3254 / 3185 |
| macho-arm64-gofmt | this branch | complete | 3254 | 2423 | 831 | 0 | 4.34 | 4.71 | 24.3 | 9.7 | 3254 / 3185 |
| macho-arm64-gofmt | Borer (this run) | complete | 3252 | | | | 22.18 | 22.71 | 104.0 | | |
| pe-x64-notepad.exe | batch4 9eb9aa2 | complete | 523 | 493 | 30 | 0 | 0.51 | 1.04 | 35.1 | 1.1 | 523 / 481 |
| pe-x64-notepad.exe | this branch | complete | 523 | 493 | 30 | 0 | 0.50 | 0.79 | 36.4 | 1.1 | 523 / 481 |
| pe-x64-notepad.exe | Borer (this run) | complete | 523 | | | | 2.97 | 3.04 | 112.7 | | |
| pe-x64-ntdll.dll | batch4 9eb9aa2 | complete | 6352 | 5034 | 1318 | 0 | 6.79 | 12.09 | 37.1 | 12.6 | 6352 / 4441 |
| pe-x64-ntdll.dll | this branch | complete | 6352 | 5034 | 1318 | 0 | 7.26 | 8.97 | 37.0 | 12.6 | 6352 / 4441 |
| pe-x64-ntdll.dll | Borer (this run) | complete | 4690 | | | | 26.26 | 26.91 | 142.2 | | |
| pe-x64-shell32.dll | batch4 9eb9aa2 | complete | 34280 | 31434 | 2846 | 0 | 28.75 | 62.81 | 43.1 | 43.2 | 34280 / 33242 |
| pe-x64-shell32.dll | this branch | complete | 34280 | 31434 | 2846 | 0 | 27.02 | 34.47 | 42.8 | 43.2 | 34280 / 33242 |
| pe-x64-shell32.dll | Borer (this run) | complete | 34261 | | | | 161.00 | 164.76 | 380.0 | | |

Gate summarize over the steps run here (m1 and inventory only):

Tally of comparable rows: zword wins 47, Borer wins 8, tie or not comparable 1.
## zword wins, largest gap first

Inventory lines of this run:

```
inventory pe-x64-notepad.exe             zword=523 borer=481 common=481 target=0x140009798 named=__chkstk string='ntdll.dll' []
inventory pe-x64-ntdll.dll               zword=6352 borer=4441 common=4420 target=0x1800dfbf0 named=RtlAreLongPathsEnabled string='LdrpDetectDetour' []
inventory pe-x64-shell32.dll             zword=34280 borer=33242 common=33178 target=0x1805d0cec named=Ordinal_270 string='UEME_CTLSESSION' []
inventory elf-x64-tar                    zword=1034 borer=606 common=606 target=0x488c0 named=argp_usage string='filter the archive through %s' []
inventory elf-x64-python3.12             zword=12221 borer=11399 common=11396 target=0x4a282f named=PyCell_Get string='mode out of range' []
inventory elf-a64-gofmt                  zword=3181 borer=3179 common=3179 target=0x113e80 named=syscall.Errno.Is string=None []
inventory macho-arm64-BootabilityBrain   zword=13957 borer=13352 common=13351 target=0x29b910 named=UARPProtocolVersionResponseAdjustByProtocolVersion string='AMAuthInstallBasebandLocalSign' []
inventory macho-arm64-gofmt              zword=3254 borer=3185 common=3184 target=0x10009bac0 named=runtime.moveSlice string='lue specified for ' []
```

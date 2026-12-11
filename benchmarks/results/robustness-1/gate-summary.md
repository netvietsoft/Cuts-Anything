# zword versus Borer gate summary

zword `3189d33fe3ae65d1` (), zword-mcp `e7fd1a9d6e31fb12`, Borer `borer 0.3.0-dev` `7c160f4d5dc06785`.
Host: AMD Ryzen 9 9950X3D 16-Core Processor, Linux 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64, work dir on ext2/ext3, pinned CPU 3.
Tally of comparable rows: zword wins 47, Borer wins 8, tie or not comparable 1.


## pe-x64-notepad.exe

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 792.4 ms | 3.04 s | zword | 3.8x |  |
| 1 sweep | CPU, process tree | 495.4 ms | 2.97 s | zword | 6.0x |  |
| 1 sweep | peak RSS | 36.4 MiB | 112.7 MiB | zword | 3.1x |  |
| 1 sweep | retained disk (logical) | 1.1 MB | 1.6 MB | zword | 1.5x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 523 | 523 | tie | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 660.1/s | 172.0/s | zword | 3.8x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 94.3% | 100.0% | borer | 1.1x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |

## pe-x64-ntdll.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 8.97 s | 26.91 s | zword | 3.0x |  |
| 1 sweep | CPU, process tree | 7.26 s | 26.26 s | zword | 3.6x |  |
| 1 sweep | peak RSS | 37.0 MiB | 142.2 MiB | zword | 3.8x |  |
| 1 sweep | retained disk (logical) | 12.6 MB | 15.0 MB | zword | 1.2x | zword store includes its 2.6 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 6352 | 4690 | zword | 1.4x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 708.1/s | 174.3/s | zword | 4.1x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 79.3% | 100.0% | borer | 1.3x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |

## pe-x64-shell32.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 34.47 s | 164.76 s | zword | 4.8x |  |
| 1 sweep | CPU, process tree | 27.02 s | 161.00 s | zword | 6.0x |  |
| 1 sweep | peak RSS | 42.8 MiB | 380.0 MiB | zword | 8.9x |  |
| 1 sweep | retained disk (logical) | 43.2 MB | 71.3 MB | zword | 1.7x | zword store includes its 8.1 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 34280 | 34261 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 994.5/s | 207.9/s | zword | 4.8x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 91.7% | 100.0% | borer | 1.1x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |

## elf-x64-tar

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 1.75 s | 5.09 s | zword | 2.9x |  |
| 1 sweep | CPU, process tree | 1.51 s | 4.95 s | zword | 3.3x |  |
| 1 sweep | peak RSS | 24.9 MiB | 76.9 MiB | zword | 3.1x |  |
| 1 sweep | retained disk (logical) | 2.2 MB | 2.5 MB | zword | 1.1x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 1034 | 820 | zword | 1.3x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 589.8/s | 161.2/s | zword | 3.7x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 84.6% | 100.0% | borer | 1.2x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |

## elf-x64-python3.12

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 16.08 s | 85.77 s | zword | 5.3x |  |
| 1 sweep | CPU, process tree | 15.30 s | 83.80 s | zword | 5.5x |  |
| 1 sweep | peak RSS | 33.3 MiB | 273.3 MiB | zword | 8.2x |  |
| 1 sweep | retained disk (logical) | 29.0 MB | 37.5 MB | zword | 1.3x | zword store includes its 8.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 12221 | 11882 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 759.9/s | 138.5/s | zword | 5.5x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 84.1% | 100.0% | borer | 1.2x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |

## elf-a64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 5.08 s | 20.96 s | zword | 4.1x |  |
| 1 sweep | CPU, process tree | 4.63 s | 20.48 s | zword | 4.4x |  |
| 1 sweep | peak RSS | 22.9 MiB | 94.7 MiB | zword | 4.1x |  |
| 1 sweep | retained disk (logical) | 8.5 MB | 12.9 MB | zword | 1.5x | zword store includes its 2.8 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3181 | 3179 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 626.2/s | 151.7/s | zword | 4.1x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 72.4% | 100.0% | borer | 1.4x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |

## macho-arm64-BootabilityBrain

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 14.57 s | 54.19 s | zword | 3.7x |  |
| 1 sweep | CPU, process tree | 13.06 s | 52.97 s | zword | 4.1x |  |
| 1 sweep | peak RSS | 35.7 MiB | 219.8 MiB | zword | 6.2x |  |
| 1 sweep | retained disk (logical) | 20.4 MB | 34.7 MB | zword | 1.7x | zword store includes its 6.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 13957 | 13952 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 958.1/s | 257.4/s | zword | 3.7x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 90.0% | 100.0% | borer | 1.1x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |

## macho-arm64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 4.71 s | 22.71 s | zword | 4.8x |  |
| 1 sweep | CPU, process tree | 4.34 s | 22.18 s | zword | 5.1x |  |
| 1 sweep | peak RSS | 24.3 MiB | 104.0 MiB | zword | 4.3x |  |
| 1 sweep | retained disk (logical) | 9.7 MB | 13.1 MB | zword | 1.3x | zword store includes its 4.2 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3254 | 3252 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 690.4/s | 143.2/s | zword | 4.8x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 74.5% | 100.0% | borer | 1.3x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |

## zword losses, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | elf-a64-gofmt | 1 sweep | share of functions finished without a partial/failed/panic flag | 72.4% | 100.0% | 1.4x |
| 2 | macho-arm64-gofmt | 1 sweep | share of functions finished without a partial/failed/panic flag | 74.5% | 100.0% | 1.3x |
| 3 | pe-x64-ntdll.dll | 1 sweep | share of functions finished without a partial/failed/panic flag | 79.3% | 100.0% | 1.3x |
| 4 | elf-x64-python3.12 | 1 sweep | share of functions finished without a partial/failed/panic flag | 84.1% | 100.0% | 1.2x |
| 5 | elf-x64-tar | 1 sweep | share of functions finished without a partial/failed/panic flag | 84.6% | 100.0% | 1.2x |
| 6 | macho-arm64-BootabilityBrain | 1 sweep | share of functions finished without a partial/failed/panic flag | 90.0% | 100.0% | 1.1x |
| 7 | pe-x64-shell32.dll | 1 sweep | share of functions finished without a partial/failed/panic flag | 91.7% | 100.0% | 1.1x |
| 8 | pe-x64-notepad.exe | 1 sweep | share of functions finished without a partial/failed/panic flag | 94.3% | 100.0% | 1.1x |

## zword wins, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | pe-x64-shell32.dll | 1 sweep | peak RSS | 42.8 MiB | 380.0 MiB | 8.9x |
| 2 | elf-x64-python3.12 | 1 sweep | peak RSS | 33.3 MiB | 273.3 MiB | 8.2x |
| 3 | macho-arm64-BootabilityBrain | 1 sweep | peak RSS | 35.7 MiB | 219.8 MiB | 6.2x |
| 4 | pe-x64-notepad.exe | 1 sweep | CPU, process tree | 495.4 ms | 2.97 s | 6.0x |
| 5 | pe-x64-shell32.dll | 1 sweep | CPU, process tree | 27.02 s | 161.00 s | 6.0x |
| 6 | elf-x64-python3.12 | 1 sweep | throughput (functions/s) | 759.9/s | 138.5/s | 5.5x |
| 7 | elf-x64-python3.12 | 1 sweep | CPU, process tree | 15.30 s | 83.80 s | 5.5x |
| 8 | elf-x64-python3.12 | 1 sweep | wall, whole sweep | 16.08 s | 85.77 s | 5.3x |
| 9 | macho-arm64-gofmt | 1 sweep | CPU, process tree | 4.34 s | 22.18 s | 5.1x |
| 10 | macho-arm64-gofmt | 1 sweep | throughput (functions/s) | 690.4/s | 143.2/s | 4.8x |
| 11 | macho-arm64-gofmt | 1 sweep | wall, whole sweep | 4.71 s | 22.71 s | 4.8x |
| 12 | pe-x64-shell32.dll | 1 sweep | throughput (functions/s) | 994.5/s | 207.9/s | 4.8x |
| 13 | pe-x64-shell32.dll | 1 sweep | wall, whole sweep | 34.47 s | 164.76 s | 4.8x |
| 14 | elf-a64-gofmt | 1 sweep | CPU, process tree | 4.63 s | 20.48 s | 4.4x |
| 15 | macho-arm64-gofmt | 1 sweep | peak RSS | 24.3 MiB | 104.0 MiB | 4.3x |
| 16 | elf-a64-gofmt | 1 sweep | peak RSS | 22.9 MiB | 94.7 MiB | 4.1x |
| 17 | elf-a64-gofmt | 1 sweep | throughput (functions/s) | 626.2/s | 151.7/s | 4.1x |
| 18 | elf-a64-gofmt | 1 sweep | wall, whole sweep | 5.08 s | 20.96 s | 4.1x |
| 19 | pe-x64-ntdll.dll | 1 sweep | throughput (functions/s) | 708.1/s | 174.3/s | 4.1x |
| 20 | macho-arm64-BootabilityBrain | 1 sweep | CPU, process tree | 13.06 s | 52.97 s | 4.1x |
| 21 | pe-x64-ntdll.dll | 1 sweep | peak RSS | 37.0 MiB | 142.2 MiB | 3.8x |
| 22 | pe-x64-notepad.exe | 1 sweep | wall, whole sweep | 792.4 ms | 3.04 s | 3.8x |
| 23 | pe-x64-notepad.exe | 1 sweep | throughput (functions/s) | 660.1/s | 172.0/s | 3.8x |
| 24 | macho-arm64-BootabilityBrain | 1 sweep | throughput (functions/s) | 958.1/s | 257.4/s | 3.7x |
| 25 | macho-arm64-BootabilityBrain | 1 sweep | wall, whole sweep | 14.57 s | 54.19 s | 3.7x |
| 26 | elf-x64-tar | 1 sweep | throughput (functions/s) | 589.8/s | 161.2/s | 3.7x |
| 27 | pe-x64-ntdll.dll | 1 sweep | CPU, process tree | 7.26 s | 26.26 s | 3.6x |
| 28 | elf-x64-tar | 1 sweep | CPU, process tree | 1.51 s | 4.95 s | 3.3x |
| 29 | pe-x64-notepad.exe | 1 sweep | peak RSS | 36.4 MiB | 112.7 MiB | 3.1x |
| 30 | elf-x64-tar | 1 sweep | peak RSS | 24.9 MiB | 76.9 MiB | 3.1x |
| 31 | pe-x64-ntdll.dll | 1 sweep | wall, whole sweep | 8.97 s | 26.91 s | 3.0x |
| 32 | elf-x64-tar | 1 sweep | wall, whole sweep | 1.75 s | 5.09 s | 2.9x |
| 33 | macho-arm64-BootabilityBrain | 1 sweep | retained disk (logical) | 20.4 MB | 34.7 MB | 1.7x |
| 34 | pe-x64-shell32.dll | 1 sweep | retained disk (logical) | 43.2 MB | 71.3 MB | 1.7x |
| 35 | elf-a64-gofmt | 1 sweep | retained disk (logical) | 8.5 MB | 12.9 MB | 1.5x |
| 36 | pe-x64-notepad.exe | 1 sweep | retained disk (logical) | 1.1 MB | 1.6 MB | 1.5x |
| 37 | pe-x64-ntdll.dll | 1 sweep | functions discovered | 6352 | 4690 | 1.4x |
| 38 | macho-arm64-gofmt | 1 sweep | retained disk (logical) | 9.7 MB | 13.1 MB | 1.3x |
| 39 | elf-x64-python3.12 | 1 sweep | retained disk (logical) | 29.0 MB | 37.5 MB | 1.3x |
| 40 | elf-x64-tar | 1 sweep | functions discovered | 1034 | 820 | 1.3x |
| 41 | pe-x64-ntdll.dll | 1 sweep | retained disk (logical) | 12.6 MB | 15.0 MB | 1.2x |
| 42 | elf-x64-tar | 1 sweep | retained disk (logical) | 2.2 MB | 2.5 MB | 1.1x |
| 43 | elf-x64-python3.12 | 1 sweep | functions discovered | 12221 | 11882 | 1.0x |
| 44 | elf-a64-gofmt | 1 sweep | functions discovered | 3181 | 3179 | 1.0x |
| 45 | macho-arm64-gofmt | 1 sweep | functions discovered | 3254 | 3252 | 1.0x |
| 46 | pe-x64-shell32.dll | 1 sweep | functions discovered | 34280 | 34261 | 1.0x |
| 47 | macho-arm64-BootabilityBrain | 1 sweep | functions discovered | 13957 | 13952 | 1.0x |

## Not measured or not comparable

- pe-x64-notepad.exe: metric 2 (time to first answer)
- pe-x64-notepad.exe: metric 3 (warm read)
- pe-x64-notepad.exe: metric 4 (quality proxy)
- pe-x64-notepad.exe: metric 5 native replay (no result file)
- pe-x64-notepad.exe: metric 6 (agent tasks)
- pe-x64-ntdll.dll: metric 2 (time to first answer)
- pe-x64-ntdll.dll: metric 3 (warm read)
- pe-x64-ntdll.dll: metric 4 (quality proxy)
- pe-x64-ntdll.dll: metric 5 native replay (no result file)
- pe-x64-ntdll.dll: metric 6 (agent tasks)
- pe-x64-shell32.dll: metric 2 (time to first answer)
- pe-x64-shell32.dll: metric 3 (warm read)
- pe-x64-shell32.dll: metric 4 (quality proxy)
- pe-x64-shell32.dll: metric 5 native replay (no result file)
- pe-x64-shell32.dll: metric 6 (agent tasks)
- elf-x64-tar: metric 2 (time to first answer)
- elf-x64-tar: metric 3 (warm read)
- elf-x64-tar: metric 4 (quality proxy)
- elf-x64-tar: metric 5 native replay (no result file)
- elf-x64-tar: metric 6 (agent tasks)
- elf-x64-python3.12: metric 2 (time to first answer)
- elf-x64-python3.12: metric 3 (warm read)
- elf-x64-python3.12: metric 4 (quality proxy)
- elf-x64-python3.12: metric 5 native replay (no result file)
- elf-x64-python3.12: metric 6 (agent tasks)
- elf-a64-gofmt: metric 2 (time to first answer)
- elf-a64-gofmt: metric 3 (warm read)
- elf-a64-gofmt: metric 4 (quality proxy)
- elf-a64-gofmt: metric 5 native replay (no result file)
- elf-a64-gofmt: metric 6 (agent tasks)
- macho-arm64-BootabilityBrain: metric 2 (time to first answer)
- macho-arm64-BootabilityBrain: metric 3 (warm read)
- macho-arm64-BootabilityBrain: metric 4 (quality proxy)
- macho-arm64-BootabilityBrain: metric 5 native replay (no result file)
- macho-arm64-BootabilityBrain: metric 6 (agent tasks)
- macho-arm64-gofmt: metric 2 (time to first answer)
- macho-arm64-gofmt: metric 3 (warm read)
- macho-arm64-gofmt: metric 4 (quality proxy)
- macho-arm64-gofmt: metric 5 native replay (no result file)
- macho-arm64-gofmt: metric 6 (agent tasks)
- metric 5 fixture replay (97-function AArch64 fixture): no result file
- metric 5 native replay on the real corpus: no result (raw/m5-native/summary.json missing)

## Notes

- elf-x64-python3.12: Borer index logged 2 decompiler panic(s): crates/borer-engine/src/analysis/decompile/masks.rs:1005:50:

# Fresh whole-binary sweep work

Fresh sweeps still spend substantial time on analysis after saved export was optimized. On source `280f93e01623`, sampled user cycles put the decompiler pipeline at 30.85% on macOS arm64 `gofmt` and 35.38% on Windows private game DLL. Graph analysis accounted for 25.45% and 20.50%, and staged semantic persistence for 9.17% and 8.89%. These are inclusive samples from fresh single-worker runs. [Saved export baseline](saved-export-speed.md)

The candidate at `38c8c8d88e1c` writes pseudocode token fields directly into the compact chunk using the shared JSON field mapping. The SSA planning pass performs the same analysis and charges the same budgets while retaining intrinsic operands and definitions only in the final builder. Callee cache entries share immutable fingerprints and still read and compare every original code range on each hit. On Unix, source reads use one positional exact read under their original lock. Windows keeps the original seek-and-read route. All stored format versions remain the same.

An isolated SSA-only build kept the same export, sweep ID, and sealed manifest for all 28 paired SPU ALU and FPU trials. The 23 IR and 23 SSA documents reopened byte for byte, including legacy-store reads with the candidate, and all 23 original explicit absent-HIR states were preserved. Every pair used fewer retired instructions. The medians fell 0.35% on ALU and 0.38% on FPU. Median ALU elapsed time rose from 343 to 370 ms and FPU fell from 91.0 to 87.7 ms, with overlapping ranges on both fixtures. The isolated check does not establish a fresh ALU latency improvement.

## Matched counter and wall measurements

Five randomized pairs per input used warmed files and fresh stores on logical CPU 22 of a Ryzen 9 9950X3D under WSL2. One worker performed import, whole-binary analysis, retained publication, and TSV export. Both builds ran under the same attached `perf stat` counters. The elapsed column measures the timed CLI through exit. A separate outer timing includes observer startup. The release suite ran on CPUs 0–19 during part of this cohort.

| Input | Export rows per run | Retired user instructions | Median seek calls | Median CLI wall | Median peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| macOS arm64 `gofmt` | 3,254 | 2.37% fewer | 167,834 → 28,716 | 4.740 → 4.820 s | 36,840 → 37,220 KiB |
| Windows x64 private game DLL | 4,899 | 2.41% fewer | 189,933 → 81,900 | 5.860 → 5.790 s | 41,640 → 41,784 KiB |
| PS5 sectionless Brotli ELF | 67 | 2.64% fewer | 3,040 → 1,026 | 170 → 160 ms | 26,224 → 25,820 KiB |

The 30 runs compared all 82,200 output rows and matched the full TSV hashes, artifact pins, and sealed manifests. The number of sync calls matched on each workload at 720, 1,084, and 27 respectively. Wall-time ranges overlap and the outer observer medians can differ in direction. The measured improvement is less CPU work and fewer seeks. [Whole-binary comparison leaderboard](competition-leaderboard.md)

The exact candidate passed 1,604 release tests. A separate compatibility replay reproduced all 11,314 export rows, sweep IDs, and sealed manifests across eight real fixtures. Both PS3 SPU fixtures reproduced the 23 original export rows and manifests. With the original inputs and captured snapshots offline, the candidate reopened all 23 IR and SSA pins byte for byte from both generations of stores and preserved each explicit absent HIR state. The shared media scanner replay recovered all nine original TIM textures with the same PNG bytes, concurrent child and origin IDs, and source-detached reads. [VAG workflow and controls](playstation-vag-audio.md)

# Borer comparison after batch 6

## Build and conditions

| | |
|---|---|
| zword build | `int6` at `bbf46c8`: batch 5 (`6f78647`) plus the six batch 6 tracks: complete share, shorter output, names, call arguments and structure, agent one-call experience, relocatable formats and explicit states. Merged and adversarially reviewed; all 16 review findings fixed. Built in WSL with `cargo build --release --locked --offline` from `git archive`, `ZWORD_BUILD_COMMIT=bbf46c8` |
| Peer | Borer v0.3.0 (`~/zword-bench/peers/borer-v0.3.0/borer`) |
| Host | WSL2 Ubuntu 24.04, AMD Ryzen 9 9950X3D, 32 CPUs, 61 GiB visible to WSL; every measured process pinned with `taskset -c 12` |
| Load | load average 8.6 at the start and 17.5 at the end. Other benchmark jobs (Rust peers, mainstream tools, Ghidra and robustness reruns) were running on other CPUs. Wall times on CPU 12 are therefore noisier than in batch 5; CPU times and RSS are less affected |
| Gate | `run_gate.sh` with every step, `BENCH_CPU=12`; full log in `gate.log` |
| Date | 2026-11-21 |

The summary header now records the build commit. `manifest.py` takes it from `zword --version` when `git rev-parse` is not usable, as in a `git archive` tree.

## Tally

zword wins 194 rows, Borer wins 12, and 69 are ties or not comparable.

| Batch | zword | Borer | Tie or not comparable |
|---|---|---|---|
| 3 | 151 | 55 | 68 |
| 4 | 171 | 38 | 66 |
| 5 | 190 | 17 | 68 |
| 6 | 194 | 12 | 69 |

The gate self-check against batch 5 found 0 FAILED rows. The fixture is still a tie at 3444/3936 vectors.

The metric 4 call rules changed in this batch (rule 2, which applies to both tools alike; see `benchmarks/replay/borer-compare/README.md`). So the named-call and call-argument rows are not directly comparable with batch 5. Rule 2 counts the callee of each call site by C syntax and the binary's symbols. It no longer counts intrinsics as named calls for one tool and not the other.

## Behaviour replay on the real binaries

Functions passing, zword / Borer, 100 sampled functions per binary:

| Binary | Seed 20261119 | Seed 20261120 |
|---|---|---|
| notepad | 85 / 64 | 90 / 65 |
| ntdll | 68 / 40 | 72 / 45 |
| shell32 | 82 / 68 | 85 / 64 |
| tar | 77 / 58 | 82 / 57 |
| python3.12 | 62 / 53 | 51 / 44 |
| elf gofmt | 72 / 51 | 72 / 48 |
| BootabilityBrain | 75 / 66 | 74 / 59 |
| macho gofmt | 71 / 50 | 70 / 55 |
| **Total** | **592 / 450** | **596 / 437** |

Structured and passing: 403 / 259 (seed 20261119) and 398 / 253 (seed 20261120).

In batch 5 the totals were 587 / 450 and 586 / 435. zword passes more functions than Borer on all eight binaries in both seeds.

## Sweep cost (one worker, CPU 12)

| Binary | CPU, zword / Borer | Peak RSS, zword / Borer |
|---|---|---|
| notepad | 0.57 s / 2.76 s | 39 MiB / 115 MiB |
| ntdll | 9.69 s / 28.88 s | 43 MiB / 137 MiB |
| shell32 | 28.24 s / 144.22 s | 59 MiB / 387 MiB |
| tar | 2.13 s / 5.30 s | 29 MiB / 78 MiB |
| python3.12 | 19.04 s / 75.04 s | 43 MiB / 276 MiB |
| elf gofmt | 4.39 s / 15.46 s | 29 MiB / 96 MiB |
| BootabilityBrain | 13.73 s / 46.35 s | 48 MiB / 220 MiB |
| macho gofmt | 4.31 s / 15.45 s | 30 MiB / 107 MiB |

Under higher host load, zword's sweep CPU rose 3–21% from batch 5, for example ntdll 7.99 s to 9.69 s. Borer's rose by similar amounts, for example ntdll 24.49 s to 28.88 s. Part of zword's rise is new work: the system-call, SSE and bit-test semantics now finish functions that were partial before. A quiet-host remeasurement is needed before quoting absolute times.

## Every row Borer still wins (12)

- **Finished without a partial flag (all 8):**

  | Binary | Batch 5 | Batch 6 | Borer |
  |---|---|---|---|
  | tar | 86.3% | 89.9% | 100% |
  | python3.12 | 84.6% | 90.4% | 100% |
  | ntdll | 84.6% | 93.8% | 100% |
  | elf gofmt | 95.4% | 95.4% | 100% |
  | BootabilityBrain | 96.2% | 96.2% | 100% |
  | macho gofmt | 96.2% | 96.2% | 100% |
  | notepad | 96.2% | 96.7% | 100% |
  | shell32 | 96.8% | 97.9% | 100% |

  Borer never marks a function partial, so this row favours Borer by construction. It is still counted as a loss. What remains partial in zword:
  - x86 scalar and packed floating point;
  - unresolved indirect jumps, including GCC `.cold` fragments not linked to their parent;
  - caller-saved registers read after callees without a summary;
  - on AArch64 (no change in this batch): fpcr/fpsr and v-register reads after `bl`, crypto/NEON and `svc`.

- **Share with named call targets (3):**

  | Binary | zword | Borer |
  |---|---|---|
  | shell32 | 46.6% | 53.4% |
  | ntdll | 74.4% | 74.6% |
  | tar | 85.9% | 85.9% (Borer ahead by one call site) |

  Batch 6 rule 2 changes the ntdll comparison. In batch 5, ntdll was 76.1% vs 85.8% under rule 1, because rule 1 counted Borer's intrinsics as named calls. Under rule 2, zword's `__jump_indirect` now counts as an unnamed call and Borer's SEH filter funclets are no longer counted as calls.

- **Lines per instruction, median (1):** ntdll 0.62 vs 0.57. In batch 5 the gap was 0.67 vs 0.57. tar (0.58 / 0.58), macho gofmt (0.64 / 0.70) and python3.12 (0.55 / 0.56) are now zword wins.

## Rows that changed hands since batch 5

- **Now won by zword:**
  - lines per instruction on tar, macho gofmt and python3.12;
  - named calls on BootabilityBrain;
  - call arguments on tar;
  - native replay structured on shell32.
- **Lost under the new call rule:** tar named calls. Under rule 1 it was not lost.

## Tests

| Platform | Passed | Failed | Ignored |
|---|---|---|---|
| Windows (61e9ae7, same code as bbf46c8) | 1,378 | 0 | 19 |
| Linux (WSL) | 1,382 | 0 | 19 |

`cargo fmt --check` is clean. The harness tests (test_m4_quality, test_manifest, test_summarize: 36; test_native_replay: 51) pass.

## Not in this report

- The Rust-peer, Ghidra and mainstream-tool comparisons are published separately.
- The Rust-peer comparison still measures an older zword build and is being rerun on `bbf46c8`.
- The full robustness sweep rerun on `bbf46c8` is running.

# Borer comparison after batch 5

## Build and conditions

| | |
|---|---|
| zword build | `int5` at `6233588`: batch 4 (`6bac40e`) plus the batch 5 tracks (regressions, condensed output, call arguments and names, structuring, Go replay, complete share), batch 5b (robustness, product) and the Apple branches (kernelcache, dyld shared cache, cryptex/AEA decryption, iBoot and SEP, Apple platform formats), merged and adversarially reviewed. Built in WSL with `cargo build --release --locked --offline` from `git archive` |
| Peer | Borer v0.3.0 (`~/zword-bench/peers/borer-v0.3.0/borer`) |
| Host | WSL2 Ubuntu 24.04, AMD Ryzen 9 9950X3D, 32 CPUs, 61 GiB visible to WSL; every measured process pinned with `taskset -c 12` |
| Load | load average 4.8 at the start and 6.4 at the end; other benchmark workflows were running on other CPUs |
| Gate | `run_gate.sh` with every step, `BENCH_CPU=12`; full log in `gate.log` |

The summary header shows an empty version string `()` because `manifest.py` reads the commit with `git rev-parse`, which fails in a `git archive` tree. The build is `6233588`.

## Tally

zword wins 190 rows, Borer wins 17, and 68 are ties or not comparable.

| Batch | zword | Borer | Tie or not comparable |
|---|---|---|---|
| 3 | 151 | 55 | 68 |
| 4 | 171 | 38 | 66 |
| 5 | 190 | 17 | 68 |

The gate self-check against batch 4 found 0 FAILED rows. Both batch 4 regressions are gone:
- **Fixture:** 3444/3936 vectors for both tools, a tie. Both tools print `void` for the same 12 routines.
- **shell32 `find_function_by_name`:** answered correctly in all three modes, through PE ordinal lookup.

## Behaviour replay on the real binaries

Functions passing, zword / Borer, 100 sampled functions per binary:

| Binary | Seed 20261119 | Seed 20261120 |
|---|---|---|
| notepad | 84 / 64 | 87 / 65 |
| ntdll | 65 / 40 | 70 / 45 |
| shell32 | 82 / 68 | 84 / 64 |
| tar | 76 / 58 | 79 / 56 |
| python3.12 | 62 / 53 | 50 / 44 |
| elf gofmt | 72 / 51 | 72 / 48 |
| BootabilityBrain | 75 / 66 | 74 / 58 |
| macho gofmt | 71 / 50 | 70 / 55 |
| **Total** | **587 / 450** | **586 / 435** |

Structured and passing, seed 20261119: 400 / 263.

zword now passes more functions than Borer on all eight binaries in both seeds. macho gofmt, a narrow loss in batch 4, is now 71 / 50 and 70 / 55.

## Sweep cost (one worker, CPU 12)

| Binary | CPU, zword / Borer | Peak RSS, zword / Borer |
|---|---|---|
| notepad | 0.55 s / 2.89 s | 38 MiB / 115 MiB |
| ntdll | 7.99 s / 24.49 s | 42 MiB / 136 MiB |
| shell32 | 27.60 s / 141.75 s | 58 MiB / 382 MiB |
| tar | 1.80 s / 4.72 s | 29 MiB / 77 MiB |
| python3.12 | 17.04 s / 74.08 s | 40 MiB / 278 MiB |
| elf gofmt | 4.27 s / 15.02 s | 28 MiB / 96 MiB |
| BootabilityBrain | 13.24 s / 44.55 s | 46 MiB / 222 MiB |
| macho gofmt | 4.19 s / 15.07 s | 30 MiB / 106 MiB |

## Every row Borer still wins (17)

- **Finished without a partial flag (all 8):**

  | Binary | zword | Borer |
  |---|---|---|
  | python3.12 | 84.6% | 100% |
  | ntdll | 84.6% | 100% |
  | tar | 86.3% | 100% |
  | elf gofmt | 95.4% | 100% |
  | notepad | 96.2% | 100% |
  | BootabilityBrain | 96.2% | 100% |
  | macho gofmt | 96.2% | 100% |
  | shell32 | 96.8% | 100% |

  Batch 4 was 72–94%. Borer never marks a function partial, so this row favours Borer by construction; it is still counted as a loss.

- **Lines per instruction, median (4):**

  | Binary | zword | Borer |
  |---|---|---|
  | ntdll | 0.67 | 0.57 |
  | tar | 0.63 | 0.58 |
  | macho gofmt | 0.69 | 0.68 |
  | python3.12 | 0.57 | 0.56 |

  Batch 4 lost this row on 7 binaries.

- **Share with named call targets (3):**

  | Binary | zword | Borer |
  |---|---|---|
  | ntdll | 76.1% | 85.8% |
  | shell32 | 54.8% | 60.3% (batch 4: 43.6%) |
  | BootabilityBrain | 99.4% | 100% |

  Much of Borer's lead on ntdll comes from intrinsics it spells as calls (`syscall`, `NtCurrentTeb`, bit-scan helpers), which the m4 rule counts as named calls while it skips zword's `__` helpers. That rule needs a fairness review applied to both tools.

- **Share with call arguments (1):** tar 87.8% vs 88.5%. Batch 4 lost this row on 7 binaries.
- **Native replay, functions structured (1):** shell32 63 vs 64.

## Tests

| Platform | Passed | Failed | Ignored |
|---|---|---|---|
| Windows | 1,296 | 1 | 17 |
| Linux (WSL) | 1,301 | 0 | 17 |

The Windows failure is `batch_pack::tests::a_repeated_commit_and_a_repeated_batch_leave_published_bytes_alone`, which hit "Access is denied" from a Windows file lock while replacing a temp file. It passes when rerun alone. `cargo fmt --check` is clean.

## Not in this report

The Rust-peer, Ghidra and mainstream-tool comparisons are still running and are published separately.

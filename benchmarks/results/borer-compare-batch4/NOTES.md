# Borer comparison after batch 4

## Build and conditions

| | |
|---|---|
| zword build | `zword-next` at `9eb9aa2` (batch 3 `e9e247a` plus nine batch 4 branches: store durability, partial share and discovery, x86 replay and harness fairness, switch structuring, shorter output and call arguments, AArch64 replay, agent reliability, arm64e chained fixups, Objective-C and Swift metadata), built in WSL with `cargo build --release --locked --offline` from `git archive` |
| Peer | Borer v0.3.0 (`~/zword-bench/peers/borer-v0.3.0/borer`) |
| Host | WSL2 Ubuntu 24.04, 32 CPUs, 61 GiB visible to WSL; every measured process pinned with `taskset -c 12` |
| Load | load average 16.5 at the start and 7.1 at the end; other agents were building on other CPUs |
| Gate | `run_gate.sh` with every step, `BENCH_CPU=12`; full log in `gate.log` |

Because of the load, wall-clock rows in this run are noisier than CPU time, peak RSS, disk and correctness rows. They will be repeated on a quiet host.

## Tally

zword wins 171 rows, Borer wins 38, and 66 are ties or not comparable. After batch 3 it was 151 / 55 / 68.

## Behaviour replay on the real binaries

The replay sample is now 100 functions per binary and two seeds. The harness changes in this batch apply the same rule to both tools:
- A thunk and the import it jumps to count as the same call.
- C keywords are never calls.
- Uncertain zword arguments (`/*?*/`) are scored like any other argument.

Functions passing, zword / Borer:

| Binary | Seed 20261119 | Seed 20261120 |
|---|---|---|
| notepad | 83 / 64 | 86 / 65 |
| ntdll | 65 / 40 | 69 / 45 |
| shell32 | 80 / 68 | 84 / 64 |
| tar | 75 / 58 | 80 / 56 |
| python3.12 | 62 / 53 | 48 / 44 |
| elf gofmt | 55 / 51 | 55 / 48 |
| BootabilityBrain | 75 / 66 | 74 / 58 |
| macho gofmt | **48 / 50** | **53 / 55** |
| **Total** | **543 / 450** | **549 / 435** |

Structured and passing, total: 341 / 263 and 330 / 250.

zword passes more functions than Borer on seven of the eight binaries in both seeds. macho gofmt is a narrow loss in both seeds.

## Every row Borer still wins (38)

- **Finished without a partial flag (all 8):** zword 0.72–0.94, Borer 1.0. Borer never marks a function partial, so this row is not like for like; it is still counted as a loss.
- **Lines per instruction, median (7):**

  | Binary | zword | Borer |
  |---|---|---|
  | notepad | 0.565 | 0.522 |
  | ntdll | 0.691 | 0.571 |
  | shell32 | 0.571 | 0.500 |
  | tar | 0.692 | 0.585 |
  | python3.12 | 0.578 | 0.564 |
  | elf gofmt | 0.706 | 0.702 |
  | macho gofmt | 0.701 | 0.678 |

- **Share with call arguments (7):**

  | Binary | zword | Borer |
  |---|---|---|
  | notepad | 0.893 | 0.943 |
  | shell32 | 0.909 | 0.973 |
  | tar | 0.873 | 0.885 |
  | python3.12 | 0.943 | 0.960 |
  | elf gofmt | 0.926 | 0.989 |
  | BootabilityBrain | 0.919 | 0.934 |
  | macho gofmt | 0.948 | 0.989 |

- **Share with named call targets (3):** ntdll 0.763 vs 0.858; shell32 0.436 vs 0.603 (down from 0.583 after batch 3, a regression); BootabilityBrain 0.994 vs 1.0.
- **Structured share (3):** notepad 0.640 vs 0.675, ntdll 0.715 vs 0.725, shell32 0.630 vs 0.635.
- **Goto-free share (2):** notepad 0.930 vs 0.955, ntdll 0.870 vs 0.880.
- **Native replay, other rows (5):**
  - Structured functions: notepad 57 vs 62, shell32 61 vs 64.
  - Text ran to the end: shell32 83 vs 84, elf gofmt 68 vs 70, macho gofmt 65 vs 73.
  - Functions passing: macho gofmt 48 vs 50.
- **Agent task (1):** shell32 `find_function_by_name` was answered in one call but judged wrong, a regression from batch 3.
- **Fixture replay (1):** the 97-function AArch64 fixture scored zword 0 of 3,936 vectors against Borer's 3,444. This is a regression in zword's export, not in its decompilation:
  - zword decompiled all 97 functions as complete, and all 97 reopened from the store.
  - The normalized export carried no instruction evidence (`exact_instructions: 0`), so the scorer rejected every function with `source_evidence_mismatch`.

## Tests

| Platform | Passed | Failed | Ignored |
|---|---|---|---|
| Windows | 1,069 | 0 | 16 |
| Linux (WSL) | 1,072 | 0 | 16 |

`cargo fmt --check` is clean.

## Not in this build

The Apple tracks are reviewed but not merged: kernelcache, dyld shared cache, iBoot and SEP, the Apple platform track (RTKit, APFS, cryptex and OTA formats), and cryptex decryption, which is still in progress. The competitor benchmark against other Rust tools is still running and is published separately.

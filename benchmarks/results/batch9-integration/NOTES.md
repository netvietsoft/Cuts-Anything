# Batch 9 integration on `int8`: state at `98cbe10`

Batch 9 fixes the regressions the independent baseline found in candidate `e2ba425` (`../baseline-e2ba425/NOTES.md`). This note records what is merged, what was checked on the merged tree, and what is open. Each track has its own record: `../macho-batch9`, `../wintests-batch9`, `../memory-batch9`, `../handlers-batch9`, `../bigfn-batch9`.

## Conditions

| | |
|---|---|
| Date | 2026-11-24, 20:50 to 2026-11-25, 00:00 (+07) |
| Build | `git archive 98cbe10`, `ZWORD_BUILD_COMMIT=98cbe10 cargo build --release --locked --offline` in WSL2 Ubuntu 24.04 (Rust 1.100.0), plain release profile. `int8-check.sh 98cbe10 10-29 10-17 build gate tests` |
| Fast gate | `FAST_CPUS=10-17`, `FAST_GHIDRA=0`, 151 s; 1-minute load 7 to 10 from one other track. `fast-gate-summary.md` and `.json` are next to this note |
| Linux tests | `cargo test --release --locked --offline -j 20 --no-fail-fast`, CPUs 10-29 |
| Windows tests | `cargo +stable-x86_64-pc-windows-gnu test --release --locked --offline -j 10 --no-fail-fast`, CPUs 20-29 |

## What is merged

| Track | Merge | Result |
|---|---|---|
| Mach-O arm64e trace | `8d76db1` | No engine change. The Mach-O rows of the baseline were corrections (52 data entries no longer swept as functions; functions with unwinder- or runtime-entered code reported partial) or came from the gate's sample reshuffling. Three native-replay translator faults fixed |
| Windows test failures | `d1d54a4`, `3898dde`, `2d6a750` | Three tests assumed POSIX behaviour; none was a fault a Windows user reaches. A packed store on Windows is now reported as unsupported on this host instead of damaged |
| Sweep memory | `1f5d9ff` | Sweep input paged from its file with per-page digests; image tables shared between handles; publication groups bounded by bytes |
| Read-failure handling | `3f008dc` | Found by independent review of the paged input: a failed read could become an empty table and a complete row. Now the capture is marked, nothing computed afterwards is recorded, and the run ends with an error naming the cause |
| Staging prune | `b9c76d0` | A file time later than the clock has age zero. The WSL clock steps back by seconds (one write in 200,000 was 2.9 s ahead of a later clock read, `mtime.py`); two publication recovery tests failed in about 2.5% of runs because of it. This is also the likelier cause of the one test failure the baseline attributed to the full disk |
| Windows language handlers | `43a847d` | New reader identifies PE x64 handlers by kind. **Whole-binary sweeps do not use it**: sweep profile v92 (`../handlers-batch9/integration/sweep-profile-v92.patch`) is not applied, and an independent soundness review found a hang, a panic and wrong "complete" verdicts on crafted images, which the track is fixing |
| Large-function memory | `98cbe10` | Smaller lifted form and earlier release of working state. Rows byte-identical |

## Checked on `98cbe10`

**Tests:** Linux 1,790 passed, 0 failed, 24 ignored. Windows GNU 1,778 passed, 0 failed, 22 ignored. (Candidate `e2ba425`: Linux 1,747 / 0 / 22; Windows 1,732 passed, 3 failed.)

**Speed guard, one worker** (the fast gate's own job, one run; "candidate" is the baseline run of `e2ba425`):

| Binary | Peak RSS, candidate (KiB) | `98cbe10` | Change | Against the guard reference | Instructions against candidate |
|---|---:|---:|---:|---:|---:|
| elf-a64-gofmt | 37,088 | 29,612 | -20.2% | -6.4% | -0.6% |
| elf-x64-python3.12 | 58,052 | 36,840 | -36.5% | -15.4% | -0.8% |
| elf-x64-tar | 31,372 | 29,308 | -6.6% | -2.3% | -1.2% |
| macho-arm64-BootabilityBrain | 61,256 | 48,564 | -20.7% | -0.8% | -2.3% |
| macho-arm64-gofmt | 40,732 | 30,296 | -25.6% | -8.4% | -1.2% |
| pe-x64-notepad.exe | 52,324 | 41,560 | -20.6% | +5.3% | -1.8% |
| pe-x64-ntdll.dll | 54,332 | 39,520 | -27.3% | -9.8% | -1.1% |
| pe-x64-shell32.dll | 101,260 | 63,832 | -37.0% | +5.8% | -0.2% |

All eight read `same` against the guard baseline (reference: `c780dec` for instructions and for the five non-PE binaries' RSS; the `3d3c83b` RSS for the three PE binaries, kept on purpose at integration). The guard no longer reports a regression. notepad and shell32 are inside the 10% allowance by about 1.8 and 2.5 MiB in this run; the large-function track measured thinner margins on its own builds (1.0 and 0.7 MiB), so they are close to the limit, not clear of it.

**Fast gate: FAIL**, for two reasons, both known:

1. 16 rows regressed against batch 6 (the baseline run had 18; the two "text compiles as C" rows are back at 100). Non-timing winners: zword 89, Borer 14, ties 67, the same as the baseline run.
   - Three PE rows, "finished without a partial flag": shell32 68.4%, notepad 82.8%, ntdll 83.0%. Unchanged, because sweeps still use the earlier handler reader. With profile v92 the handler track measured 98.0%, 96.4% and 92.6% in scratch builds, before the review fixes.
   - Seven BootabilityBrain rows and the two gofmt partial rows: explained in `../macho-batch9` as corrections or as the sample reshuffle. They still count as regressed against batch 6 until the baselines are rerun.
   - Four rows that move in the third decimal with the sample (tar named calls, python3.12 structured, three "lines per instruction" medians).
2. Two agent-task facts on BootabilityBrain (`callers` and `xrefs_to` on the prebuilt-index route): the gate's target function changed with the sample; the graph-built index has never covered calls made from C++ catch handlers (`../macho-batch9`, "Not done").

Native replay: 594 / 597 passing over the two seeds, 415 / 410 structured and passing (baseline run 594 / 596 and 415 / 410). The Ghidra section was not run: Ghidra has to be rerun for the changed function sample.

## Open

- Profile v92 is not applied. The handler track's agent was denied the edit to `src/sweep.rs` and `src/store.rs` by the permission system; the owner decides. Until then direct analysis of PE x64 uses the new reader under the earlier analyzer id, which the track is tracing.
- The handler review fixes are not merged.
- Calls made from C++ catch handlers are missing from the graph-built reference index (Mach-O; older than `a95527c`). Needs a new Mach-O sweep profile.
- Functions with landing pads or a Go recovery entry stay partial until that code is printed (304 in BootabilityBrain, about 125 per gofmt).
- Inputs over 8 MiB, sweep slices and MCP sweeps do not use the paged capture and still answer a failed read as "nothing there".
- On Windows no directory is synced after a publication, and a packed store written on Linux cannot be read.
- `b9-stable-sample` (`7781fa8`) ranks the gate's samples by hash so a changed listing moves only what changed. It is not merged: it changes every sample once and goes in with the baseline reruns.
- The "functions discovered" row on BootabilityBrain reads as a Borer win (13,952 against 13,905) because 46 of the 52 data entries are in Borer's list. Whether the row should exclude proven data for both tools is the owner's decision.
- Not rerun on this tree: Ghidra, the full Borer gate with timing rows, the peer and mainstream comparisons, the robustness sweep, the Apple numbers, the cold dogfooding run. Default-worker RSS and the small single-run RSS differences between `int8` builds have not been settled with repeated runs on a quiet host.

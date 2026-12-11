# Speed batch 7: whole-binary sweep CPU

Batch 7 speed track. Starting point: int6 at `e34d85c`, whose analysis code is `bbf46c8`'s. The ranked list in [`speed-profile-1`](../speed-profile-1/NOTES.md) was the plan. Every change keeps analysis output byte-identical. The proof for each change:

- all eight corpus sweeps' result rows are byte-identical before and after. Each row pins the SHA-256 manifest ID of the function's stored graph and decompilation, and each manifest holds the digests of the pseudocode, provenance, diagnostics and the derived IR, SSA and HIR documents;
- the stores have the same byte size;
- the fast gate passes.

Part 2 of this batch, below ([Part 2](#part-2-mimalloc-and-the-shipped-build)), adds mimalloc as an optional allocator and measures the shipped build (`dist` + PGO + mimalloc) with the peer harness itself. Its headline numbers:

| peer `analyse` CPU, median of 3 | `e34d85c` release | final release | shipped build (dist + PGO + mimalloc) | re-argo |
| --- | ---: | ---: | ---: | ---: |
| tar | 1.77 s | 1.70 s | 1.24 s | 0.51 s |
| python3.12 | 17.68 s | 16.00 s | 12.11 s | 4.39 s |

## Summary

- **Instructions** (user mode, the one-worker sweep, import + sweep-prepare + sweep-run): -3.8% (tar) to -9.6% (shell32) with the code changes alone (`3d3c83b`). A profile-guided build of the same code (`scripts/pgo-build.sh`) takes off another 12 to 13%. Together that is -16.5% (tar) to -21.4% (shell32).
- **CPU time** of the peer benchmark's zword `analyse` commands (import, sweep-prepare, sweep-run, prepare --wait), with the three builds paired on the same host at the same time:
  - code changes: python3.12 -8%, tar -2 to -10%;
  - code changes with PGO: python3.12 -17%, tar -6 to -17%.

  The host was heavily loaded (1-minute load 12 to 25 from other tracks), so these are ratios, not absolute seconds. See [CPU](#cpu-the-peer-benchmarks-analyse-commands).
- **Peak RSS**: unchanged by the code changes (±1%). The PGO build lowers it 4 to 12%.
- **Store size**: unchanged (byte-identical artifacts).
- **What landed**:
  - the claim protocol (item 1);
  - PGO made reproducible from the repository (item 2);
  - smaller per-function store-write allocations (part of item 3);
  - a callee summary cache counter (the measurement item 5 asked for first).
- **Not landed**: arenas and typed instruction records (item 4), and bottom-up summaries and no-return proofs (item 5). See [Not done](#not-done).
- **re-argo is still far ahead on these rows.** Per function, zword with PGO needs about 1.7x re-argo's CPU on python3.12; in total, about 3.5x. See [Gap to re-argo](#gap-to-re-argo).

## Conditions

| | |
| --- | --- |
| Date | 2026-11-21, 20:15 to 22:00 (UTC+7) |
| Host | AMD Ryzen 9 9950X3D, WSL2 Ubuntu 24.04, kernel 6.18.58.1-microsoft-standard-WSL2. The PMU is exposed |
| CPUs | 3, 4, 5, 6 only. SMT pairs are 2-3, 4-5 and 6-7, so CPUs 3 and 6 share cores with other tracks' CPUs. Other tracks ran builds, gates and benchmarks on the other CPUs throughout: 1-minute load 4 to 27 |
| Toolchain | rustc 1.100.0 (0ef1bc386 2026-11-09), the same compiler for every build. The PGO run uses the `1.100.0` toolchain name because its `llvm-profdata` is installed there |
| Builds | `git archive` of each commit, `cargo build --release --locked --offline -j 4` pinned to CPUs 3-6 (`scripts/build.sh`). zword SHA-256: `e34d85c` `2b91c843…cb0a`, `ad1685f` (claims), `3d3c83b` `a6a503b4…9e5e`. PGO: `scripts/pgo-build.sh` with `PGO_PROFILE=release` on `3d3c83b` (`scripts/pgo_run.sh`) |
| Sweep measurement | `scripts/sweep1.sh` runs the gate's metric 1 commands on a fresh ext4 store, `LC_ALL=C`, each step pinned to one CPU under `perf stat -x, -e instructions:u,task-clock` and GNU time: `import`, `sweep-prepare` without limits arguments, `sweep-run --all --workers 1 --time-budget 900`. It then dumps every result row (`sweep-page`), and the store's byte size and file count. `scripts/measure.sh` runs all eight binaries, four at a time on CPUs 3-6. Instruction counts do not depend on load (speed-profile-1 measured a spread of at most 0.17%); task-clock does, and is reported only in paired runs |
| Peer commands | `scripts/peer.sh` runs `adapters/zword.py analyse()`'s steps in the same order: `import`, `sweep-prepare`, `sweep-run --all --workers 1`, `sweep-progress`, `prepare --wait`. The four measured steps each run under `taskset` and GNU time (user + sys). Unlike the harness, it uses no bwrap. `scripts/peer3.sh` runs three builds at the same time on CPUs 3, 4 and 6, rotating the CPUs every repetition |

## Changes

| Commit | Files | What |
| --- | --- | --- |
| `ad1685f` | `src/sweep.rs`, `src/sweep/complete.rs` | Claim chunks for sealed-plan sweeps (v46, v47), described below. Older sweeps keep the per-candidate protocol of released versions |
| `b5e2386`, `2d9e1cc` | `src/io_stats.rs`, `src/callee_effects.rs`, `src/sweep/complete.rs`, `src/decomp_store.rs` | `ZWORD_IO_STATS` counts callee summary cache events: hit, kept miss, uncached miss, stale. `sweep-run --all` now writes its io-stats line too. Derived documents (IR, SSA, HIR) are digested through an 8 KiB buffer instead of 64 KiB. Releasing a 64 KiB block made glibc consolidate its fast bins on every document: `malloc_consolidate` was 2.1% of the sweep. In the compact line encoding, the line JSON is only measured, through a counting sink, instead of being copied into a 256 KiB chunk buffer that was never stored |
| `3d3c83b` | `src/line_codec.rs`, `src/decomp_store.rs` | The line codec parses each line's token JSON into one reused flat buffer instead of a `Vec` per token. `LimitedWriter::write_all` checks the limit once per serializer write |
| `cfcde53` | `scripts/pgo-build.sh`, `.github/workflows/release.yml`, `docs/install.md` | The profile-guided build, below |

### Claim chunks

`speed-profile-1` measured the claim protocol at 5 to 11% of the sweep. Each candidate created, locked and removed its own claim file `claims/<index>.lock`, and every claim batch rescanned the results directory twice. In sealed-plan sweeps the claims now work like this:

- **Claim chunks.** Chunk `k` holds candidates `32k ..`. A claimant either takes the chunk exclusively, or takes it shared and then each candidate it claims exclusively:
  - **Exclusive:** it locks `claims/chunk-<k>.lock` exclusively and owns every unfinished candidate of the chunk, with no file per candidate.
  - **Shared:** it locks the chunk file shared, then each candidate's own file exclusively, as before.
- **When a claimant takes a chunk exclusively.** It does so when every candidate it can reserve there fits what it wants. `sweep-run --all` with no candidate budget always claims whole chunks. A slice of 32 on an untouched chunk takes the chunk too.
  - Two slices of `run(1)` on one chunk, and any claim limited by a candidate budget, use shared mode, so concurrent claimants still split a chunk as before.
  - A chunk held exclusively elsewhere is skipped.
- **Transient attempts** are still counted in `claims/<index>.lock`. In an exclusive chunk that file is created only when an attempt has to be recorded.
- **Removing a chunk's file.** The last release under an exclusive lock removes it, and only when every candidate of the chunk is published. This is the argument that already made removing per-candidate files safe: whoever locks the old copy finds every candidate published.
  - A claim dropped without being released published (an error, a stop, a deadline) marks its chunk so that its file stays.
  - So does an exclusive claim that did not cover every unfinished candidate.
  - `remove_idle_claims` still clears what a killed process left behind once the sweep is finished.
- **One results scan per claim**, after locking, instead of two. `sweep-run --all` keeps its own view of published rows between claims, and the scan after locking finds whatever other processes published. A claim from an empty view, which is every slice, scans first, as before.
- **`sweep-run --all` keeps 128 candidates claimed instead of 32**, and claims again at 64. Rows are still published 32 to a batch in index order, so for one worker the grouping of rows into batch files is unchanged.

Effect on shell32 (io-stats): 1,072 lock calls instead of 34,280, and no claim file created or removed per candidate. In instructions it is small: -0.2 to -1.9%, and -5.6% on shell32, whose results directory is the largest to rescan. Most of the protocol's cost was kernel time (ext4 inode creation), which `instructions:u` does not count. CPU time shows it: paired, `b5e2386` against `e34d85c`, python3.12 -6%, tar -7%.

Compatibility:

- The protocol is unchanged for sweeps before v46, so released versions working on the same store still exclude each other.
- v46 and v47 are unreleased. A pre-batch-7 development build that claims per candidate does not see an exclusive chunk claim, so the two must not sweep one v46/v47 sweep at the same time.

Tests:

- `a_claim_chunk_held_exclusively_elsewhere_blocks_its_candidates` (new): an exclusive chunk held elsewhere blocks its candidates, and the chunk file is gone once the chunk is published.
- Two tests that held a foreign claim by locking `<index>.lock` alone now also hold the chunk shared, as a claimant of this version does.
- One test checked a per-candidate file of a failed slice. It now checks the chunk and that its file is removed after publication.
- `concurrent_slices_publish_one_result_per_candidate` passes unchanged.

### PGO

`scripts/pgo-build.sh` runs four steps:

1. Builds `zword` instrumented with the chosen profile (`dist` by default) for the target.
2. Trains it with one-worker whole-binary sweeps of the training set.
3. Merges the raw profiles with the toolchain's `llvm-profdata` (`rustup component add llvm-tools`).
4. Builds `zword` and `zword-mcp` with `-Cprofile-use`, then builds a plain binary and checks that both builds' sweep rows on the fixtures are identical.

The training set uses only files from the checkout. It is recorded with SHA-256s in `<work>/training.txt`:

- **The instrumented zword executable itself**, sweep bounded to 4,000 candidates: ELF on Linux, PE on Windows, Mach-O on macOS. It is the project's own code, so it may be redistributed.
- **The committed fixtures:** `tests/fixtures/relocatable/*.o` and `*.obj` (ELF, Mach-O and COFF objects for x86-64 and AArch64, built from the C sources next to them) and `tests/fixtures/macho_fixups/lld-arm64-chained.dylib`.

No corpus binary is used and no profile is committed. The profile is regenerated from the code it optimises every time.

The run on `3d3c83b`, Linux x86-64, `release` profile:

- 9 minutes of wall on four CPUs, all three builds included;
- training set: 12 inputs, listed in `runs/3d3c83b-pgo/training.txt`;
- check: every fixture's rows identical;
- on all eight corpus binaries, rows identical and counts the same.

The corpus binaries were not in the training set.

`release.yml` now runs the script for every native target, with `components: llvm-tools`, and puts the training record into each archive as `docs/pgo-training.txt`. The cross-compiled `x86_64-apple-darwin` build stays a plain `dist` build. **The workflow change is untested:** GitHub Actions cannot run here, and the script ran only on Linux. `docs/install.md` documents the script.

The benchmark harnesses build `cargo build --release`, so their numbers do not include PGO unless they are pointed at a PGO build.

## Instructions and peak RSS: one-worker sweep, all eight binaries

`e34d85c` against `3d3c83b`, code changes only (`runs/`):

| binary | instructions before (G) | after (G) | delta | peak RSS before (MiB) | after (MiB) | delta | store (MB) | counts | rows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| elf-a64-gofmt | 42.121 | 39.981 | -5.08% | 28.5 | 28.6 | +0.4% | 8.46 = | same | identical |
| elf-x64-python3.12 | 165.010 | 154.412 | -6.42% | 42.9 | 42.8 | -0.2% | 29.40 = | same | identical |
| elf-x64-tar | 17.188 | 16.536 | -3.79% | 28.7 | 28.6 | -0.3% | 2.20 = | same | identical |
| macho-arm64-BootabilityBrain | 113.145 | 106.685 | -5.71% | 47.7 | 47.7 | 0.0% | 20.57 = | same | identical |
| macho-arm64-gofmt | 40.878 | 38.717 | -5.29% | 30.5 | 30.5 | +0.2% | 9.76 = | same | identical |
| pe-x64-notepad.exe | 4.588 | 4.387 | -4.38% | 37.8 | 38.2 | +1.0% | 1.08 = | same | identical |
| pe-x64-ntdll.dll | 75.622 | 71.345 | -5.66% | 43.0 | 42.7 | -0.6% | 12.53 = | same | identical |
| pe-x64-shell32.dll | 214.677 | 194.120 | -9.58% | 59.0 | 59.4 | +0.7% | 42.36 = | same | identical |

`e34d85c` against `3d3c83b` built with PGO:

| binary | instructions before (G) | after (G) | delta | peak RSS before (MiB) | after (MiB) | delta | rows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| elf-a64-gofmt | 42.121 | 35.083 | -16.71% | 28.5 | 26.6 | -6.6% | identical |
| elf-x64-python3.12 | 165.010 | 133.936 | -18.83% | 42.9 | 39.4 | -8.0% | identical |
| elf-x64-tar | 17.188 | 14.358 | -16.46% | 28.7 | 25.1 | -12.6% | identical |
| macho-arm64-BootabilityBrain | 113.145 | 93.956 | -16.96% | 47.7 | 45.4 | -4.7% | identical |
| macho-arm64-gofmt | 40.878 | 34.014 | -16.79% | 30.5 | 28.1 | -7.8% | identical |
| pe-x64-notepad.exe | 4.588 | 3.801 | -17.17% | 37.8 | 36.4 | -3.7% | identical |
| pe-x64-ntdll.dll | 75.622 | 61.812 | -18.26% | 43.0 | 40.2 | -6.3% | identical |
| pe-x64-shell32.dll | 214.677 | 168.731 | -21.40% | 59.0 | 56.9 | -3.6% | identical |

For the claim change alone (`ad1685f`): -0.15% (notepad) to -1.92% (BootabilityBrain), and -5.55% on shell32. The per-run JSON and the SHA-256 of every run's row dump are in `runs/<build>/`. All four builds' row dumps have the same SHA-256 per binary.

"Rows identical" covers all eight binaries. That includes notepad, tar and BootabilityBrain, the three the task named for complete-output diffs.

## CPU: the peer benchmark's analyse commands

`peer-paired.txt`: base `e34d85c`, new `3d3c83b`, PGO `3d3c83b` at the same time, one per CPU of 3, 4 and 6, rotated. tar 3 repetitions, python3.12 3 repetitions, 1-minute load 12.5 at the start and 25.4 at the end from other tracks. Absolute seconds are inflated by that load (an earlier, quieter run measured base python3.12 at 18.3 to 18.5 s), so read the ratios to base in the same repetition:

| binary | rep | base (s) | new (s) | new / base | PGO (s) | PGO / base |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| tar | 1 | 2.38 | 2.38 | 1.00 | 2.24 | 0.94 |
| tar | 2 | 2.48 | 2.22 | 0.90 | 2.05 | 0.83 |
| tar | 3 | 2.43 | 2.41 | 0.99 | 2.21 | 0.91 |
| python3.12 | 1 | 25.85 | 23.82 | 0.92 | 21.07 | 0.82 |
| python3.12 | 2 | 27.46 | 25.07 | 0.91 | 22.60 | 0.82 |
| python3.12 | 3 | 31.35 | 29.40 | 0.94 | 26.48 | 0.84 |

An earlier pair on a quieter host, base on CPUs 3 and 5 and `b5e2386` (claims and buffers) on 4 and 6:

| binary | base (s) | `b5e2386` (s) |
| --- | --- | --- |
| tar | 1.91, 1.88, 1.86 | 1.76, 1.79, 1.72 |
| python3.12 | 18.50, 18.34 | 17.35, 17.25 |

That is -6 to -7%. Of python3.12's analyse CPU, `sweep-run` is 98%, `prepare --wait` 1.1% and `sweep-prepare` 0.7%.

## Callee summary cache (item 5's measurement)

Counted with `ZWORD_IO_STATS` on `2d9e1cc` (`summary-cache-events.txt`):

| binary | hits | misses (computed, kept) | uncached | stale | hit rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| elf-x64-python3.12 | 38,169 | 3,701 | 0 | 0 | 91.2% |
| macho-arm64-BootabilityBrain | 51,230 | 8,258 | 0 | 0 | 86.1% |
| pe-x64-ntdll.dll | 16,799 | 2,795 | 0 | 0 | 85.7% |
| pe-x64-shell32.dll | 63,871 | 16,736 | 0 | 0 | 79.2% |

The per-thread cache already serves 79 to 91% of lookups. Misses are roughly one per distinct callee, and each miss analyses the callee's graph again (profile `PreFunctionBounds`) and lifts it. A bottom-up pass can save that second analysis of each callee, not the lookups. Three per-call analyses each re-analyse callees on their own:

- the preserve summaries (`callee_effects`);
- argument reads (`decompile/callee_reads`, with its own process cache);
- the no-return proofs (`analysis::noreturn_calls`).

Merging them is the larger opportunity. It touches `analysis.rs` and `decompile/calls*`, which other tracks own, so it was not done here.

## Where a sweep still spends its time

Profile of the new code, `3d3c83b`'s analysis code at `2d9e1cc`: python3.12, one worker, `perf record -F 999 -g`, frame pointers, 9,904 samples. Phases from `perf_phases.py`:

| phase | % of cycles |
| --- | ---: |
| store writes | 29.8 |
| graph | 21.6 |
| simplify | 11.1 |
| SSA construction | 9.6 |
| structuring | 9.5 |
| calls / arguments / types | 6.4 |
| printing | 4.3 |
| lifting | 3.9 |
| condense | 1.4 |

The allocator, memcpy and memset are about 33% of all cycles, spread over every phase. No zword caller of the allocator holds more than 2.1%.

Within store writes:

| item | % of cycles |
| --- | ---: |
| `stage_output_batch` | 11.7 |
| └ JSON of the IR document, digested only | 4.6 |
| └ compact line encoding | 3.9 |
| └ callee answers log | 2.5 |
| graph pack (`stage_function_batch`) | 6.3 |
| └ `graph_codec` encode | 1.3 |
| └ verification decode | 1.3 |
| batch container seal (deflate) | 4.1 |
| batch container commit (file system) | 2.6 |
| SHA-256 | 2.1 |

## Gap to re-argo

The peer benchmark's rows (`peer-compare-1`, `bbf46c8`) are tar 1.77 s against re-argo's 0.51 s, and python3.12 17.3 s against 4.39 s. Applying the paired ratios above to those figures gives the estimates below. They are estimates, not a rerun of the peer harness:

| | tar | python3.12 |
| --- | ---: | ---: |
| zword `bbf46c8` (peer-compare-1) | 1.77 s, 1,034 functions | 17.3 s, 12,221 functions |
| zword `3d3c83b`, release (×0.92 to 0.97) | about 1.65 to 1.7 s | about 15.9 s |
| zword `3d3c83b`, PGO (×0.83 to 0.89) | about 1.5 to 1.6 s | about 14.3 s |
| re-argo | 0.51 s, 880 functions | 4.39 s, 6,134 functions |
| per function, zword PGO / re-argo | about 1.5 ms / 0.58 ms | about 1.2 ms / 0.72 ms |

Remaining gap:

- **In total:** about 3x on tar and 3.3x on python3.12.
- **Per function:** about 1.7x on python3.12 and 2.5x on tar.
- **Per real function:** re-argo's counts include 425 (tar) and 462 (python3.12) PLT stubs, so per real function re-argo's figure is about 1.1 ms on tar and 0.78 ms on python3.12.

What re-argo does differently: a read-only review of its source at `/root/zword-bench/peers/re-argo` (commit `b020f2a`) and of its adapter. No code was copied.

- **It analyses less.**
  - Discovery is reachability from symbols, the entry point and the init arrays, plus a narrow prologue sweep. `.eh_frame` never seeds a function.
  - It has no type recovery in the decompile path and no parameter or stack-variable recovery: tar's output names no `param_1` and keeps 611 `rsp = rsp - 8` lines.
  - Its structuring is weaker: 1,285 `goto` in tar.
  - It reports no partial, unsupported or failed states and no provenance.
  - It stores no pseudocode: its cache is bincode + zstd of listings and references, and every decompile recomputes.
- **Its engineering:**
  - mimalloc;
  - leaking at exit in one-shot commands;
  - u32-indexed SSA with SmallVec operands;
  - FxHash maps;
  - dirty-block tracking that skips quiet optimiser passes;
  - one shared lift per function across analyses;
  - fat LTO with one codegen unit.

  Under `taskset` its rayon pool has one thread, so parallelism plays no part in these rows.

What could close the rest without analysing less, by expected size:

1. **The allocator (about a third of cycles).** No faster allocator is vendored (`~/.cargo/registry` has no mimalloc or jemalloc), the network is off, and `src/` may hold no `unsafe`, which a hand-written `GlobalAlloc` needs. The alternative is cutting allocations at the source:
   - typed instruction records in `analysis.rs` instead of a hex `String` and a text `String` per instruction, which the lifter, the callee summaries and the store parse back;
   - `ssa::Variable::Register { root: String }`, a heap string in every SSA definition;
   - `Effect`/`Value` trees cloned between passes.

   This is item 4. It crosses `analysis.rs`, `ir.rs`, `ssa.rs` and about 25 decompiler files that other tracks own. Estimate: 10 to 20%.
2. **One callee analysis instead of three:** preserve summaries, argument reads and no-return proofs each decode and lift callees again. That is 6 to 10% of the sweep together; see above.
3. **Store writes that only feed digests:**
   - the IR, SSA and HIR documents are serialized to JSON only to compute `documents_sha256` (4.6% for the IR alone);
   - each line's JSON is measured only to cut chunks (2.4%).

   A digest over a compact encoding would change every v46/v47 artifact ID. Those profiles are unreleased and may change in place, but the rows would then no longer be byte-identical to batch 6, which this batch required. Estimate: 6 to 8%.
4. **Compression:** the deflate level of batch containers, 4.1%. Store size is a row zword also loses, so this is a trade-off, not a free gain.
5. **PGO in the benchmark build**, about 12 to 13% fewer instructions and 11 to 17% less CPU in the pairs above. This needs only a decision on which build the benchmarks measure, the release archives' or a plain `cargo build --release`.

Even items 1 to 4 together (roughly 30 to 45%) and PGO would leave zword at about 1.8 to 2.5x re-argo's total CPU on python3.12. zword analyses twice the functions there, with more recovery per function. Winning the raw rows needs either about 3.5x on the per-function pipeline or a different work split, for example deferring the pseudocode text to the first read, which changes what the analyse step produces.

## Fast gate

**PASS.** The run:

- Build: `3d3c83b`, plain release. Its `src/` is identical to the final commit's; the commits after it change only scripts, docs, the workflow, this directory and the speed baseline.
- When and where: 2026-11-21 21:16 to 21:25, CPUs 3-6, 81 jobs, 518 s, 1-minute load 24 to 26 from other tracks. Copy in `gate/fast-gate-summary.md`.
- Borer gate: 163 rows same, 0 changed. 2,086 correctness facts equal; zword changed 0, competitor changed 0.
- Ghidra comparison: 192 rows same. 1,128 facts equal, 0 changed.
- Losses: the 12 against Borer are batch 6's, unchanged.
- Instruction-count guard against the old `62bf972` baseline: every binary **improved**.

| binary | instructions | baseline (`62bf972`) | delta | peak RSS KiB | baseline | delta | sweep counts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| elf-a64-gofmt | 39,961,045,509 | 42,106,378,922 | -5.09% | 30,332 | 29,352 | +3.34% | unchanged |
| elf-x64-python3.12 | 154,484,638,850 | 164,988,766,446 | -6.37% | 43,532 | 43,604 | -0.17% | unchanged |
| elf-x64-tar | 16,529,613,358 | 17,189,086,631 | -3.84% | 29,252 | 29,512 | -0.88% | unchanged |
| macho-arm64-BootabilityBrain | 106,690,098,132 | 113,158,708,071 | -5.72% | 48,776 | 48,832 | -0.11% | unchanged |
| macho-arm64-gofmt | 38,688,868,648 | 40,832,544,571 | -5.25% | 31,664 | 31,148 | +1.66% | unchanged |
| pe-x64-notepad.exe | 4,384,942,173 | 4,589,620,339 | -4.46% | 40,496 | 39,368 | +2.87% | unchanged |
| pe-x64-ntdll.dll | 71,326,876,348 | 75,606,148,041 | -5.66% | 43,812 | 43,812 | +0.00% | unchanged |
| pe-x64-shell32.dll | 194,116,255,062 | 214,711,572,309 | -9.59% | 60,308 | 60,292 | +0.03% | unchanged |

### New speed baseline

`benchmarks/replay/fast-gate/speed-baseline.json` now holds `3d3c83b`'s counts. Each binary's count is the median of three runs:

- the gate run above;
- two `speed_guard.py run` repetitions of all eight binaries, one job per CPU of 3-6 in two waves (`scripts/guard2.sh`), 21:26 to 21:27, 1-minute load 16 to 24.

Spread over the three runs was 0.03 to 0.15% per binary. Sweep counts are unchanged from the old baseline, and the rows are byte-identical. The thresholds stay 3% and 10%.

## Part 2: mimalloc and the shipped build

Asked after part 1: add mimalloc as the global allocator, make published numbers come from the shipped build (`dist` + PGO), and run the peer harness's zword `analyse` step on tar and python3.12. Commits `810afde`, `f0a41ef` and `1fbfdc6`.

### mimalloc: crates, audit, fetch

| crate | version | crates.io checksum (Cargo.lock) |
| --- | --- | --- |
| `mimalloc` | 0.1.52 | `2d4139bb28d14ad1facf21d5eb8825051b326e172d216b39f6d31df53cc97862` |
| `libmimalloc-sys` | 0.1.49 | `6a45a52f43e1c16f667ccfe4dd8c85b7f7c204fd5e3bf46c5b0db9a5c3c0b8e9` |
| `cc` (build dependency) | 1.11.2 | already locked; no new version |

- **Pinning:** `mimalloc = { version = "=0.1.52", optional = true, features = ["v2"] }`, enabled through the cargo feature `mimalloc`. Cargo.lock gains only the two crates above.
- **Fetch, Windows:** `cargo fetch` with the GNU toolchain, once, with network. It also downloaded four crates that Cargo.lock already listed for other platforms but this machine had never cached: nix 0.32.0, iana-time-zone 0.1.65, iana-time-zone-haiku 0.1.2, android_system_properties 0.1.6. They are not new to the lock.
- **Fetch, WSL:** `cargo fetch --locked --target x86_64-unknown-linux-gnu` downloaded exactly the two crates.
- **Builds after the fetch:** all `--locked --offline`.
- **Audit of `libmimalloc-sys` 0.1.49:**
  - `build.rs` only drives `cc`: it compiles `c_src/mimalloc/<v2|v3>/src/static.c` with include paths and defines from cargo features.
  - On MSVC it writes a one-line C++ wrapper (`#include "static.c"`) into `OUT_DIR`. That is its only generated file.
  - It links libatomic on 32-bit ARM Linux, and on Windows the system libraries psapi, shell32, user32, advapi32 and bcrypt.
  - No network access, no downloads, no cmake run, no environment-dependent sources.
  - The vendored C has the upstream microsoft/mimalloc layout (`src/*.c`, `include/mimalloc.h`, upstream `LICENSE` and `CMakeLists.txt`), at mimalloc 3.3.2 (`v3`, the default) and 2.3.2 (`v2`). No source file calls sockets, `system`, `popen` or `exec`.
  - **Not done:** the sources were not byte-compared with the upstream git tags, because the network was approved for the crates only.
- **`mimalloc` 0.1.52** has no build script. `#[global_allocator] static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;` (in `src/lib.rs`, under `cfg(feature = "mimalloc")`) is safe code; `src/` contains no `unsafe`.
- **Features:** no `override` and no `secure`.

### mimalloc raises peak RSS beyond the gate's 10% guard

With the default features (mimalloc 3.3.2):

- instructions -18 to -20%;
- CPU -9 to -19%;
- **peak RSS +107 to +234%** on the one-worker sweep (`runs/m-3d3c83b` against `runs/m-810afde`).

Variants, one `sweep-run` each:

| peak RSS (MiB) / CPU (s) | system | v3 (default) | v3 `no_thp` | v2 | v2 with `MIMALLOC_ARENA_EAGER_COMMIT=0` (env) |
| --- | --- | --- | --- | --- | --- |
| tar | 28.8 / 1.88 | 76.9 / 1.63 | 36.7 / 1.58 | 42.0 / 1.58 | 35.3 / 1.51 |
| python3.12 | 42.7 / 17.11 | 126.4 / 14.85 | 76.0 / 15.26 | 57.8 / 15.09 | 52.1 / 14.47 |
| shell32 | 58.8 / 24.95 | 114.5 / 21.70 | 78.5 / 21.83 | 73.2 / 22.34 | not run |

- A shipped binary cannot set mimalloc's runtime options for its users without `unsafe` FFI, so the env column is information only.
- `MIMALLOC_PURGE_DELAY=0` brought RSS within 0 to 10% of the system allocator, but gave back most of the CPU gain (python3.12 15.5 to 16.4 s).

**No configuration kept peak RSS within the 10% guard and kept the speed-up**, so the guard was not loosened:

- mimalloc is an **opt-in feature, off by default**: `--features mimalloc`, or `PGO_FEATURES=mimalloc`.
- It uses `v2`, measured to halve the default's RSS increase at the same CPU.
- The plain release build, the fast gate and its baseline stay on the system allocator.
- `release.yml` does not enable it.

**Whether the shipped archives should trade +18 to +52% peak RSS for up to 20% less CPU is a decision for the user.**

All targets still build:

- The feature off is the previous configuration.
- With the feature on, it was built and its lib tests run on Windows GNU (mingw; 1,064 passed). On Linux x86-64 it was built and swept all eight corpus binaries with identical rows; the Linux test suite was not run.
- For macOS and aarch64 Linux, `cc` needs only the runner's C compiler. Nothing is fetched at build time.

### mimalloc (v2) against the system allocator: release profile, all eight binaries

`f0a41ef` release with the system allocator against the same with `--features mimalloc`:

- each binary swept back to back on the same CPU (`scripts/measure2.sh`), four binaries at a time on CPUs 3-6;
- 2026-11-21 22:27 to 22:29, 1-minute load 4.3 to 6.8;
- CPU is GNU time user + sys;
- wall comes from `/proc/uptime`: GNU time's `%e` follows the wall clock, which WSL stepped during these runs (it once printed a negative wall).

| binary | instr before (G) | after (G) | delta | CPU before (s) | after (s) | delta | wall before (s) | after (s) | peak RSS before (MiB) | after (MiB) | delta | store (MB) | counts | rows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |
| elf-a64-gofmt | 39.942 | 32.028 | -19.8% | 4.14 | 3.31 | -20.0% | 4.52 | 3.73 | 28.7 | 42.2 | +47.0% | 8.46 = | same | identical |
| elf-x64-python3.12 | 154.406 | 126.814 | -17.9% | 17.02 | 14.07 | -17.3% | 19.13 | 15.39 | 42.6 | 60.7 | +42.5% | 29.40 = | same | identical |
| elf-x64-tar | 16.529 | 13.261 | -19.8% | 1.76 | 1.46 | -17.0% | 2.23 | 1.81 | 28.8 | 43.4 | +50.7% | 2.20 = | same | identical |
| macho-arm64-BootabilityBrain | 106.709 | 87.142 | -18.3% | 12.41 | 9.99 | -19.5% | 14.63 | 11.63 | 47.9 | 62.3 | +30.1% | 20.57 = | same | identical |
| macho-arm64-gofmt | 38.703 | 31.247 | -19.3% | 3.96 | 3.30 | -16.7% | 4.46 | 3.77 | 30.5 | 43.6 | +42.9% | 9.76 = | same | identical |
| pe-x64-notepad.exe | 4.387 | 3.575 | -18.5% | 0.48 | 0.47 | -2.1% | 0.72 | 0.57 | 38.1 | 57.9 | +51.7% | 1.08 = | same | identical |
| pe-x64-ntdll.dll | 71.352 | 57.921 | -18.8% | 7.62 | 6.67 | -12.5% | 8.91 | 7.67 | 42.3 | 61.9 | +46.2% | 12.53 = | same | identical |
| pe-x64-shell32.dll | 194.230 | 158.890 | -18.2% | 24.01 | 20.30 | -15.5% | 28.72 | 23.11 | 59.1 | 72.7 | +23.1% | 42.36 = | same | identical |

### The shipped build against `e34d85c`: all eight binaries

`e34d85c` plain release against `f0a41ef` built with `scripts/pgo-build.sh` (`PGO_PROFILE=dist PGO_FEATURES=mimalloc`):

- fat LTO, one codegen unit, stripped, PGO, mimalloc 2.3.2;
- `peer-rows/build-info.json`; training record in `peer-rows/pgo-training.txt`;
- the script's check of its rows against a plain `dist` build on the 11 fixtures: all identical;
- 15 minutes on CPUs 3-6;
- same method as the previous table, 22:29 to 22:30.

| binary | instr before (G) | after (G) | delta | CPU before (s) | after (s) | delta | wall before (s) | after (s) | peak RSS before (MiB) | after (MiB) | delta | store (MB) | counts | rows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |
| elf-a64-gofmt | 42.131 | 26.969 | -36.0% | 4.42 | 2.88 | -34.8% | 5.18 | 3.20 | 28.8 | 38.8 | +34.6% | 8.46 = | same | identical |
| elf-x64-python3.12 | 165.029 | 102.945 | -37.6% | 17.60 | 12.16 | -30.9% | 20.32 | 13.60 | 42.6 | 54.7 | +28.4% | 29.40 = | same | identical |
| elf-x64-tar | 17.194 | 10.737 | -37.6% | 1.74 | 1.25 | -28.2% | 2.30 | 1.61 | 28.6 | 39.1 | +36.7% | 2.20 = | same | identical |
| macho-arm64-BootabilityBrain | 113.166 | 73.784 | -34.8% | 14.13 | 8.71 | -38.4% | 18.17 | 11.36 | 47.7 | 57.8 | +21.0% | 20.57 = | same | identical |
| macho-arm64-gofmt | 40.829 | 26.343 | -35.5% | 4.41 | 2.90 | -34.2% | 5.19 | 3.31 | 30.7 | 41.5 | +34.9% | 9.76 = | same | identical |
| pe-x64-notepad.exe | 4.588 | 2.902 | -36.7% | 0.54 | 0.42 | -22.2% | 0.86 | 0.56 | 38.1 | 53.8 | +41.0% | 1.08 = | same | identical |
| pe-x64-ntdll.dll | 75.606 | 46.836 | -38.1% | 8.50 | 5.79 | -31.9% | 9.93 | 6.97 | 42.4 | 57.0 | +34.6% | 12.53 = | same | identical |
| pe-x64-shell32.dll | 214.723 | 129.389 | -39.7% | 28.95 | 17.64 | -39.1% | 37.50 | 20.66 | 58.7 | 69.4 | +18.3% | 42.36 = | same | identical |

The row dumps' SHA-256s are the same in `runs/base-e34d85c`, `runs/m-810afde`, `runs/f-mi` and `runs/g-ship`: every build produced identical output.

### The peer rows: the harness's own analyse unit

How it was run:

- `peers.py unit zword <binary> analyse` from `benchmarks/replay/peer-compare` (`scripts/peerrun.sh`, `scripts/peer_all.sh`);
- `supports()`, then `adapters/zword.py analyse()`: `import`, `sweep-prepare`, `sweep-run --all --workers 1`, `sweep-progress` and `prepare --wait`, each in the harness's bwrap sandbox under GNU time;
- `PEER_CPU=5`, `PEER_REPEAT=3`, the adapter's medians;
- the three builds back to back on the same CPU, 2026-11-21 22:30 to 22:33, 1-minute load 3.0 to 6.4;
- the builds given through `ZWORD_BIN_DIR`;
- records in `peer-rows/*.analyse.json`, each with the new `build` field.

| binary | build | CPU median (s) | CPU samples (s) | peak RSS (KiB) | functions decompiled |
| --- | --- | ---: | --- | ---: | ---: |
| tar | `e34d85c` release | 1.77 | 1.73, 1.77, 1.81 | 29,352 | 1,034 |
| tar | `f0a41ef` release | 1.70 | 1.70, 1.70, 1.67 | 29,220 | 1,034 |
| tar | `f0a41ef` dist + PGO + mimalloc | 1.24 | 1.24, 1.22, 1.25 | 40,032 | 1,034 |
| python3.12 | `e34d85c` release | 17.68 | 17.68, 18.21, 17.66 | 43,396 | 12,221 |
| python3.12 | `f0a41ef` release | 16.00 | 15.98, 16.00, 16.06 | 43,544 | 12,221 |
| python3.12 | `f0a41ef` dist + PGO + mimalloc | 12.11 | 12.11, 12.00, 12.11 | 57,148 | 12,221 |

- The harness's wall comes from GNU time `%e`, which the WSL clock steps affect, so only CPU is quoted.
- `e34d85c`'s tar figure equals peer-compare-1's published 1.77 s. Its python3.12 figure is 17.68 s against the published 17.3 s.

### Remaining gap to re-argo

peer-compare-1's re-argo figures: tar 0.51 s for 880 functions, python3.12 4.39 s for 6,134 functions.

| | tar | python3.12 |
| --- | ---: | ---: |
| shipped zword / re-argo, total CPU | 1.24 / 0.51 s = **2.4x** | 12.11 / 4.39 s = **2.8x** |
| per function | 1.20 / 0.58 ms = 2.1x | 0.99 / 0.72 ms = 1.4x |
| per function, against re-argo's non-PLT functions (455 and 5,672) | 1.20 / 1.12 ms = 1.07x | 0.99 / 0.77 ms = 1.3x |

- **Per non-PLT function**, the shipped build is within 7% of re-argo on tar and within 30% on python3.12. Each zword function also gets types, parameters, structuring, explicit partial and failed states, and stored, paged pseudocode.
- **The raw rows stay losses**, at 2.4x and 2.8x.
- **Closing them** needs about 2.5 to 3x less per-function pipeline work, or a different work split (deferring the pseudocode text to the first read). The remaining items are part 1's [Gap to re-argo](#gap-to-re-argo) list:
  - cutting allocations at the source, for RSS as much as for speed;
  - one callee analysis instead of three;
  - store writes that only feed digests;
  - the deflate level.

### Build recording in the harnesses

- **`scripts/pgo-build.sh`:**
  - `PGO_FEATURES` passes cargo features to all three of its builds.
  - `PGO_INSTALL_DIR` copies `zword` and `zword-mcp` into a directory once the fixture check has passed, with `build-info.json` and `pgo-training.txt`. `build-info.json` holds the profile, PGO, features, target, rustc and the training record's SHA-256.
  - The `dist` profile now runs end to end.
- **The single command** is in `docs/install.md`: `PGO_INSTALL_DIR=<dir> scripts/pgo-build.sh`, then `ZWORD_BIN_DIR=<dir>`, or `ZWORD_BIN` and `ZWORD_MCP_BIN` into it.
- **Manifests now record `build_info`** from the `build-info.json` beside the measured binary:
  - the Borer gate (`borer-compare/manifest.py`, helper `zword_build` in `common.py`);
  - the Ghidra comparison (`ghidra-compare/compare.py`);
  - the mainstream comparison (`mainstream-compare/runner.py`);
  - the peer comparison (`adapters/zword.py` `BUILD`, written by `peers.py` into every unit record).

  A plain cargo build reads "not recorded".
- **The fast gate's instruction guard stays on the plain release build**, so its baseline is deterministic. Its README says so.

### Part 2 fast gate

**PASS** on `1fbfdc6`, the final source.

- The run: plain release, system allocator, zword `4649f652…93c5`. 2026-11-21 22:35 to 22:40, CPUs 3-6, 1-minute load 4.6 to 6.7. Copy in `gate/fast-gate-summary-1fbfdc6.md`.
- Borer gate: 163 rows same, 2,086 facts equal, 0 changed.
- Ghidra comparison: 192 rows same, 1,128 facts equal, 0 changed.
- Competitor cache: every entry was reused and none refused, so the manifest changes did not touch a cached producer.
- Speed guard against the new `3d3c83b` baseline: every binary `same`, instructions -0.09% to +0.10%, peak RSS -0.6% to +0.8%.

## Files

| Path | Content |
| --- | --- |
| `runs/m-*`, `runs/f-*`, `runs/g-*` | part 2's allocator and shipped-build measurements |
| `peer-rows/` | part 2's peer harness unit records, the shipped build's `build-info.json` and its PGO training record |
| `runs/<build>/` | per-binary records: instructions per step, task-clock, peak RSS, counts, store bytes and files. Also `conditions.txt` and the SHA-256 of each binary's full row dump |
| `runs/3d3c83b-pgo/training.txt` | the PGO training set with SHA-256s |
| `peer-paired.txt` | the paired runs of the peer analyse commands |
| `summary-cache-events.txt` | the io-stats lines with the callee summary cache counters |
| `scripts/` | every script used, as run, from `C:\zb7s` (`/mnt/c/zb7s` in WSL); builds and stores under `~/zword-bench/b7-speed-<commit>` and `~/zword-bench/b7s` |

## Not done

- **Item 4** (arenas, index-based IR and typed instruction records) and **item 5** (bottom-up summaries and no-return proofs), beyond measuring the cache: both cross files other tracks own (`analysis.rs`, the decompiler passes), and neither fitted this batch with byte-identical output.
- **Item 3:** only the allocation side was done. Deferring the derived documents or digesting a compact form changes artifact IDs.
- **Part 1's CPU figures are not harness runs.** They come from the same commands without bwrap, paired on a loaded host. Part 2 ran the peer harness's own unit; its re-argo figures are still peer-compare-1's, not rerun.
- **The release workflow change has not run on GitHub.** The PGO script ran on Linux x86-64 only, with the `release` profile (part 1) and with `dist` plus mimalloc (part 2). Windows and macOS runners are untested.
- **The release workflow does not enable mimalloc.** See part 2: that needs a decision on its peak RSS.

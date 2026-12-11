# Batch 11, track `floor`: the guard's measuring build, PE peak memory, the process floor, the SPEED-GOAL table

Track `floor`, CPUs 0-7. Owned: (1) what the fast gate's speed guard measures and its baseline; (2) notepad, ntdll and shell32 peak RSS against the held `3d3c83b` references; (3) the process floor of small runs; (4) the batch's summary table of every SPEED-GOAL row on the final integrated build.

## Conditions

| | |
|---|---|
| Date | 2026-11-25, from 18:55 (+07, WSL clock) |
| Host | AMD Ryzen 9 9950X3D, 32 CPUs, WSL2 Ubuntu 24.04, kernel 6.18.58.1, glibc 2.39, perf 6.8.12, rustc 1.100.0 |
| CPUs | 0-7 only (`taskset -c 0-7`, builds `-j 8`); Windows affinity mask `FF`. Other tracks loaded the host's other CPUs (1-minute load average 3 to 6 the whole time). Instruction counts and peak RSS do not depend on that load; wall and CPU seconds do |
| Builds | `git archive <commit>` into `~/zword-bench/b11-floor-<commit>`, `cargo build --profile <p> --locked --offline -j 8` (`scripts/build3.sh`, `scripts/bgate.sh`, `scripts/bpack.sh`). int8 `a3c9ea75` plus this track's first commit is `29a3f4eb` (only a Cargo profile added). `542be906`: int8 `1023d541` (library signatures) merged. `befa26f8`: plus the `--version` shortcut |
| Guard runs | `scripts/g.sh`: `speed_guard.py run` (this branch's harness) for the eight corpus binaries at once, one per CPU 0-7, as the fast gate's speed job runs them |
| Rows | `scripts/ident.sh` (`sweep1.sh`, `collect.py`, as earlier tracks): one-worker sweep of each binary and every result row read back with `sweep-page` and hashed |
| Floor | `scripts/floor.sh`: `--version`; `inspect` of a 92-byte wasm (robustness corpus id 516, unsupported); `import`, `sweep-prepare`, `sweep-run --all --workers 1` of a 105 KiB ELF (coreutils sort, id 344). GNU time and the `floordump.c` shim (memory-batch9), executable read whole into the page cache first, 5 runs, medians (`scripts/floormed.py`) |
| Heap | `heapprof.c` (bigfn-batch9's `LD_PRELOAD` shim), on a dist build of the same code generation with line tables (`CARGO_PROFILE_DIST_DEBUG=line-tables-only CARGO_PROFILE_DIST_STRIP=none`) |

WSL incident: at 18:55 WSL's `/dev/null` was a regular file (54 bytes), which broke every `cargo` invocation (rustc's target probe read it as source). It was recreated as the character device (`mknod -m 666 /dev/null c 1 3`). Who replaced it is not known.

## 1. The speed guard's measuring build

### Build times (CPUs 0-7, `-j 8`, clean target directory, `zword` and `zword-mcp`; `data/buildtimes.txt`)

| Profile | Build | `zword` bytes |
|---|---:|---:|
| release (16 codegen units, thin local LTO) | 142 s | 36,508,864 (not stripped) |
| release with `codegen-units = 1` (a "gate" profile) | 411 s | |
| dist (fat LTO, one codegen unit, symbols stripped) | 479 s (488 to 518 s on later commits) | 26,515,096 |

### What each profile reads on the guard (int8 `a3c9ea75`, one guard run each; `scripts/profiles_table.py`)

| Binary | instructions: release | one codegen unit | dist | peak RSS KiB: release | one codegen unit | dist |
|---|---:|---:|---:|---:|---:|---:|
| elf-a64-gofmt | 36,511,376,148 | 36,010,345,785 (-1.4%) | 35,411,810,768 (-3.0%) | 32,116 | 29,316 (-2.7 MiB) | 26,460 (-5.5 MiB) |
| elf-x64-python3.12 | 142,267,398,425 | 140,470,211,683 (-1.3%) | 137,525,131,859 (-3.3%) | 40,392 | 38,456 (-1.9 MiB) | 34,072 (-6.2 MiB) |
| elf-x64-tar | 12,078,556,384 | 11,930,125,135 (-1.2%) | 11,684,317,779 (-3.3%) | 32,108 | 29,148 (-2.9 MiB) | 26,512 (-5.5 MiB) |
| macho-arm64-BootabilityBrain | 93,224,082,073 | 92,027,703,462 (-1.3%) | 90,346,319,140 (-3.1%) | 51,208 | 48,824 (-2.3 MiB) | 45,304 (-5.8 MiB) |
| macho-arm64-gofmt | 35,858,587,235 | 35,376,322,677 (-1.3%) | 34,771,025,300 (-3.0%) | 33,428 | 31,196 (-2.2 MiB) | 27,128 (-6.2 MiB) |
| pe-x64-notepad.exe | 4,409,784,822 | 4,352,753,774 (-1.3%) | 4,263,692,176 (-3.3%) | 45,560 | 42,752 (-2.7 MiB) | 39,204 (-6.2 MiB) |
| pe-x64-ntdll.dll | 66,152,107,381 | 65,373,219,520 (-1.2%) | 63,949,723,830 (-3.3%) | 41,604 | 40,596 (-1.0 MiB) | 36,356 (-5.1 MiB) |
| pe-x64-shell32.dll | 184,782,449,572 | 182,306,013,735 (-1.3%) | 178,525,901,445 (-3.4%) | 64,188 | 60,804 (-3.3 MiB) | 58,840 (-5.2 MiB) |

The peak RSS difference is mostly the executable's own resident pages: fat LTO lays out the code that runs together closer, so fewer 64 KiB fault-around windows are touched (section 3: resident `.text` of a small sweep 17.0 MiB release, 14.8 one codegen unit, 11.2 dist).

### Choice: the `dist` profile

The guard now measures `cargo build --profile dist` (no PGO). It costs 68 s more per gate build than a one-codegen-unit release profile, is the build that ships before PGO, and is the one with one codegen unit already in `Cargo.toml`, so no second measuring profile is added (the `[profile.gate]` of the first commit was removed again). Profiling the same code generation needs only `CARGO_PROFILE_DIST_DEBUG=line-tables-only CARGO_PROFILE_DIST_STRIP=none` (comment in `Cargo.toml`). A PGO build stays out: its counts depend on its training run.

### What changed in the guard (`benchmarks/replay/fast-gate/speed_guard.py`, README, test)

- It measures `FAST_SPEED_ZWORD` if set, else `ZWORD_BIN` (before: always `ZWORD_BIN`). Result rows are identical across profiles (section 2), so a gate can run everything on the dist build, or keep a release `ZWORD_BIN` for the correctness jobs and point `FAST_SPEED_ZWORD` at the dist build.
- Every record carries `build_profile` and where it was read: a `build-info.json` next to the executable (`scripts/pgo-build.sh` writes one; a PGO build reads `dist + PGO`), else the cargo target directory (`target/<profile>/zword`, `target/<triple>/<profile>/zword`; `debug` is `dev`), else `FAST_SPEED_PROFILE` (recorded as a declaration).
- A baseline records its `build_profile`; `baseline` refuses runs of mixed profiles. A run of another profile than the baseline's reads `not comparable: measured a <p> build (...), the baseline is of the dist profile (...)` and counts as partial (verdict at best `PARTIAL PASS`), instead of being judged: a release build against the dist baseline would read +3.5% instructions and +10 to +15% peak RSS on the PE binaries and fail for no change in the work. A baseline without `build_profile` (all earlier ones) judges any build as before.
- Thresholds unchanged (3% instructions, 10% peak RSS). Tests: `test_a_build_of_another_profile_is_not_comparable`, `test_build_profile_is_read_from_the_build` (`python3 -m unittest test_fast_gate`: 31 tests, 1 skipped, on Windows).

### Round 1 baseline (commit `3e0bc53b`, `build_profile: dist`)

Superseded by the round 2 baseline (`67ac0b63`, every reference the new build's median, none held: notepad 39,304, ntdll 36,364, shell32 57,312 KiB; `data/baseline-d67ac.json`, section 7).

Three guard runs of the dist build of the final merge `3e0bc53b` (int8 `5db97b0a` merged; `scripts/final.sh`, `scripts/g3.sh`, `scripts/mkbase.py`), medians. The first baseline of this track (`befa26f8`, before int8 `5db97b0a`; `data/baseline-dbefa.json`) read within 0.09% on every instruction count and within 1.1 MiB on every peak.

| Binary | instructions | spread | peak RSS KiB (runs) | reference |
|---|---:|---:|---|---:|
| elf-a64-gofmt | 35,410,346,934 | 0.015% | 26,540 (26,376, 26,540, 26,596) | 26,540 |
| elf-x64-python3.12 | 137,452,761,320 | 0.035% | 34,124 (35,336, 34,124, 33,544) | 34,124 |
| elf-x64-tar | 11,685,610,547 | 0.004% | 25,664 (25,540, 25,664, 25,852) | 25,664 |
| macho-arm64-BootabilityBrain | 90,357,302,901 | 0.023% | 45,528 (45,528, 45,632, 45,260) | 45,528 |
| macho-arm64-gofmt | 34,783,735,862 | 0.049% | 27,692 (27,408, 27,692, 27,696) | 27,692 |
| pe-x64-notepad.exe | 4,262,662,139 | 0.068% | 39,736 (39,204, 39,736, 39,888) | **39,460 held (`3d3c83b`)** |
| pe-x64-ntdll.dll | 63,966,819,044 | 0.131% | 36,420 (36,376, 36,420, 36,640) | 36,420 (was 43,812 held) |
| pe-x64-shell32.dll | 178,498,048,551 | 0.096% | 58,244 (58,848, 58,244, 57,984) | 58,244 (was 60,308 held) |

ntdll and shell32 are under their `3d3c83b` references on the new build and take its medians. notepad's median is 0.7% over its reference, so that reference stays held (`peak_rss_kib_held_from`, measured value in `peak_rss_kib_measured`); it reads `same` because the guard allows 10%. The sweep counts are int8's since the v92 handler reader (notepad 504 complete / 19 partial, ntdll 5,884 / 468, shell32 33,588 / 692). The note `int8 5db97b0a`'s own track reported (notepad "+15.5%") is the release build against the old `c780dec` release baseline; on this branch's guard the same row reads `same` (fast gate below).

## 2. Output identity

`scripts/ident.sh`, all eight binaries, one worker: the rows of the int8 `a3c9ea75` release build, of the `befa26f8` dist build and of the `befa26f8` dist build with packed relocations hash identically (sha256 of all rows: elf-a64-gofmt `2feee15b438c`, python3.12 `a2cdffff5769`, tar `11ae80783f95`, BootabilityBrain `e1cf519b1be3`, macho gofmt `ca34793bc288`, notepad `f2738824135b`, ntdll `34a2691c66e6`, shell32 `e4d2bedf3496`; row counts equal to the candidate counts). No sweep profile, analyzer, pack or store format changed.

## 3. notepad, ntdll and shell32 peak RSS

On the build the guard now measures, against the held references (`3d3c83b`: notepad 39,460, ntdll 43,812, shell32 60,308 KiB):

| Binary | release `a3c9ea75` | dist `a3c9ea75` | dist `542be906` (3 runs) | dist `befa26f8` (3 runs) | dist `3e0bc53b` (3 runs, and the gate's run) | reference |
|---|---:|---:|---|---|---|---:|
| notepad | 45,560 | 39,204 | 39,624, 39,288, 39,348 | 40,076, 39,456, 39,720 | 39,204, 39,736, 39,888; 39,784 | 39,460 |
| ntdll | 41,604 | 36,356 | 36,324, 36,604, 36,840 | 36,804, 36,276, 36,560 | 36,376, 36,420, 36,640; 36,360 | 43,812 |
| shell32 | 64,188 | 58,840 | 58,576, 57,624, 58,220 | 58,216, 58,600, 57,756 | 58,848, 58,244, 57,984; 58,264 | 60,308 |

- ntdll is 7.3 MiB and shell32 2.1 MiB under their references. Met.
- **notepad is at its reference, not under it**: ten dist runs of three builds read 39,204 to 40,076 KiB (median 39,686, +0.6%). Not met: 0.2 to 0.6 MiB over, within run-to-run spread but above in most runs. With packed relocations (section 4) the same build read 38,704 KiB (one run).

What holds notepad's peak (heap profile of the one-worker `sweep-run`, `542be906` dist with line tables; `data/heap-notepad-d542-head.txt`):

- Peak live heap 17.0 MiB, reached inside `decompile::simplify::run` of the 11,304-instruction function `0x140013154`, at the moment the simplifier's table of equal expressions (`HashMap<Key, Candidates>`, 41-byte buckets) grows from 32,768 to 65,536 buckets (2.7 MiB new table while the old 1.3 MiB one is still live), beside the value arena (2.5 MiB after `shrink_to`), the simplifier's per-value arrays (`room<u32>`/`room<u64>`, 1.4 MiB) and the lifted instructions (0.7 MiB).
- The resident set at the peak is about 39.5 MiB: heap extent about 21 MiB (the live 17.0 plus free space between pieces), the executable's resident pages about 14 MiB, shared libraries 2.4 MiB.
- What could take it under with margin, not done here: sizing that table from a count of the values that get a key (a size taken from the value count alone would make shell32's table four times larger: there 17,348 keys come from 63,295 values, on notepad about 30,000 from about 43,000); or packed relocations in the measured build (−0.75 MiB on notepad, section 4), which the guard's plain `cargo build --profile dist` does not use.
- The executable grew 0.6 MB with library signatures (`1023d541`): +0.1 to +0.3 MiB on the floor steps and on notepad between `a3c9ea75` and `542be906` dist (39,204 single run against a 39,348 median).

## 4. The process floor

Peak RSS KiB (GNU time), medians of 5 runs, with the parts at exit (`data/floor-*.txt`): anonymous memory, the executable's resident pages and of them `.text`, `.rela.dyn` and `.data.rel.ro`, shared libraries.

| Step | release `a3c9ea75` | dist `a3c9ea75` | dist `542be906` | dist `befa26f8` | dist `befa26f8`, packed relocations | dist `3e0bc53b` (final) |
|---|---:|---:|---:|---:|---:|---:|
| `--version` | 9,364 | 8,680 | 8,948 | **4,336** | **3,824** | 4,368 |
| inspect, 92-byte unsupported file | 8,544 | 7,196 | 7,136 | 7,148 | 6,864 | 7,220 |
| import, 105 KiB ELF | 11,968 | 9,932 | 9,960 | 10,264 | 9,468 | 10,256 |
| sweep-prepare, ELF | 19,140 | 14,644 | 14,924 | 14,904 | 14,552 | 14,960 |
| sweep-run --all --workers 1, ELF | 31,316 | 25,116 | 25,168 | 25,324 | 24,596 | 25,180 |

Attribution (`befa26f8` dist, `scripts/fsum.sh`):

| Step | anonymous | of it: heap in use / malloc arena | executable resident (`.text`, `.rodata`, `.rela.dyn`, `.data.rel.ro`) | libraries (libc, libm, ld.so, libgcc) |
|---|---:|---|---|---:|
| `--version` | 592 | 3 / small; stack 36 | 1,960 (740, -, 536, 428) | 2,176 |
| inspect | 624 | 16 / 132 | 4,976 (3,036, 836, 536, 428) | 2,168 |
| import | 1,892 | 15 / 1,304: the command-line thread's arena (clap tree, 1.2 MiB touched) | 6,492 (4,436, 964, 536, 428) | 2,432 |
| sweep-run | 9,536 | 1,439 / 10,000: the worker's arena after the run; the 7.2 MiB live peak is the graph analysis of sort's largest function | 14,000 (11,416, 1,408, 536, 428) | 2,432 |

- **Relocations** (`scripts/relocs.py` on the unstripped release build): 34,632 load-time relocations, 831 KB of `.rela.dyn` in that build (536 KiB resident in dist), patching 30,787 pointers in `.data.rel.ro` and 3,806 in the GOT. 24,861 belong to anonymous constants (panic locations, string-slice tables, vtables). The largest named ones are iced-x86's `GEN_DEBUG_MNEMONIC` and `TO_MNEMONIC_STR` (1,894 string slices each, 91 KB of `.rela.dyn` and 60 KB of `.data.rel.ro` between them): `Debug for Mnemonic` is used by the IR lifter, the patch assembler and instruction search; `TO_MNEMONIC_STR` comes with `OpCodeInfo::new`, which the patch assembler needs (`code.op_code()`). These are the "76 KB of relocations of the x86 encoder". Removing them in source would mean not using `OpCodeInfo` and `{:?}` of mnemonics; not done. The loader cost is removed by the build instead: **packed relative relocations** (`-z pack-relative-relocs`) shrink `.rela.dyn` from 536 KiB to 3.6 KiB plus 6.8 KiB of `.relr.dyn`, and every step reads 284 to 728 KiB less (table above); in the eight one-worker sweeps peak RSS falls by 0.3 to 1.2 MiB (single runs), instructions within ±0.09%, rows identical (section 2). Applied in `scripts/pgo-build.sh` for `*-linux-gnu` targets (`PGO_PACK_RELOCS=1` by default, recorded as `link_flags` in `build-info.json`; it needs binutils 2.38 or lld 15 to link and glibc 2.36 to run). PE and Mach-O targets are not affected (their relocation formats are different and the script adds nothing there). The whole script ran with it on Linux (`scripts/pgo.sh 0b75a705`: instrumented build, training on its self-sweep and the 11 fixtures, optimized build, plain build; 1,475 s on CPUs 0-7 with `-j 8`): every fixture's rows identical between the plain and the PGO build, `.rela.dyn` 3.6 KiB and `.relr.dyn` 7.1 KiB in the installed executable, `link_flags` recorded in its `build-info.json`. The script's Windows and macOS paths are unchanged (the flag is added only for `*-linux-gnu`), so they were not rerun.
- **`--version` built the whole command tree** (the clap tree is most of the code and heap a version check touches). `zword --version` or `-V` alone now prints clap's exact text (`zword <version>\n`; a unit test compares it with `Cli::command().render_version()`) without building it: 8,948 to 4,336 KiB, resident `.text` 3,020 to 740 KiB, anonymous 2,200 to 592 KiB. `--version` after other arguments still goes through clap.
- **The command-line thread's arena** (1.2 MiB of anonymous memory in every whole-tree command): the clap tree's heap stays in that thread's malloc arena. For `sweep-run` the worker thread reuses that arena (why memory-batch9 put the parser on a thread); for single-threaded commands such as `import` it stays resident unused. Giving it back needs `malloc_trim`, which is not reachable without `unsafe`; not changed.
- **Eager statics and lazy tables**: no large table is built at start. The tables found (`OnceLock`/`LazyLock` in the IR, the simplifier's rule buckets, the patch assembler's mnemonic and encoding tables, iced's decoder handler tables) are built on first use.
- **Resident code**: the rest of each step's floor is executable pages that step's code touches through 64 KiB fault-around windows. The dist profile's layout takes 2.8 to 5.6 MiB off the release profile's figures on every step; small runs read what they run.
- **Against `bbf46c8`**: memory-batch9 measured `bbf46c8` (release) at 7,916 (`--version`), 11,712 (inspect wasm) and 26,864 KiB (sweep-run ELF) in another session. This session's release build of int8 reads 9,364, 8,544 and 31,316; the dist build of `befa26f8` 4,336, 7,148 and 25,324; with packed relocations 3,824, 6,864 and 24,596.

## 5. SPEED-GOAL rows on the round 1 build

Round 1's table. Section 7.5 is the batch's summary table on the round 2 build; it supersedes this one.

`scripts/speedgoal.py` (written for this track; each row follows the method of the batch 10 track that owns the feature, named in the notes column of `data/speedgoal-*.md`), run 21:08 to 21:13 on the final merge: the dist build of `3e0bc53b` (int8 `5db97b0a` with this branch) pinned to CPU 7, five runs per figure, and the plain release build of int8 `5db97b0a` pinned to CPU 5 at the same time, three runs per figure. Medians. Warm = second call in a fresh `zword-mcp` process on a prepared store (`budget_ms` differs by one so the MCP result cache does not answer it); cold = a fresh store, one CLI process; peak RSS of MCP rows = the process's VmHWM against `callers` of the same function measured the same way (the "reference"); CLI-only rows (types, interop) under GNU time against CLI `callers`. **Load average was 4 to 9 during the run (the goal says under 2)**: other tracks' builds were on the host's other CPUs; times can read high, ratios and peak RSS less so. The shipped `dist` + PGO build was not measured for this table (no PGO build of the final merge was made; `0b75a705`'s exists).

| Feature | Cell | Target | dist `3e0bc53b`, median (min-max), unit | verdict | release int8 `5db97b0a`, median | verdict |
|---|---|---|---|---|---|---|
| Saved annotations: read and set | warm (read) | under 10 ms | 0.352 (0.305-0.454) ms | met (0.35 ms) | 0.445 | met (0.45 ms) |
| Saved annotations: read and set | warm (set) | under 10 ms | 11.4 (11.2-11.6) ms | NOT met (11.4 ms) | 12 | NOT met (12.0 ms) |
| Saved annotations: read and set | cold (read) | under 50 ms | 5.87 (5.42-29.8) ms | met (5.87 ms) | 6.2 | met (6.20 ms) |
| Saved annotations: read and set | cold (set) | under 50 ms | 29.9 (28.2-60.9) ms | met (29.9 ms) | 45.5 | met (45.5 ms) |
| Saved annotations: read and set (read) | peak RSS | at most reference + 2 MiB (reference median 36.5 MiB, so <= 38.5 MiB) | 15.4 (15-15.8) MiB | met (15.4 MiB) | 19.1 | met (19.1 MiB) |
| Saved annotations: read and set (set) | peak RSS | at most reference + 2 MiB (reference median 36.5 MiB, so <= 38.5 MiB) | 15.4 (15.1-15.7) MiB | met (15.4 MiB) | 19.2 | met (19.2 MiB) |
| Saved annotations: read and set | large input (id 277) | 1,000 listed in under 50 ms | 1.71 (1.55-1.96) ms | met (1.71 ms) | 1.72 | met (1.72 ms) |
| Decompile with annotations applied | warm | at most 5% slower than without (ratio <= 1.05) | 0.963 (0.946-0.993) ratio | met (0.963 ratio) | 0.97 | met (0.970 ratio) |
| Decompile with annotations applied | cold | at most 5% slower (ratio <= 1.05) | 1.02 (1.02-1.02) ratio | met (1.023 ratio) | 0.942 | met (0.942 ratio) |
| Decompile with annotations applied | peak RSS | at most reference + 2 MiB (reference median 36.5 MiB, so <= 38.5 MiB) | 36.4 (36.2-36.6) MiB | met (36.4 MiB) | 43.1 | met (43.1 MiB) |
| Code search: bytes | warm (bytes) | under 50 ms | 9.68 (9.35-10.2) ms | met (9.68 ms) | 8.92 | met (8.92 ms) |
| Code search: bytes | cold (bytes) | under 200 ms | 31 (30.2-31.5) ms | met (31.0 ms) | 32.6 | met (32.6 ms) |
| Code search: bytes (bytes) | peak RSS | at most reference (reference median 36.1 MiB) | 18.4 (18.3-18.7) MiB | met (18.4 MiB) | 23 | met (23.0 MiB) |
| Code search: instructions, constants | warm (instructions) | under 200 ms | 8.79 (8.48-10) ms | met (8.79 ms) | 10.6 | met (10.6 ms) |
| Code search: instructions, constants | cold (instructions) | under 1 s | 254 (249-272) ms | met (254.2 ms) | 259 | met (258.9 ms) |
| Code search: instructions, constants (instructions) | peak RSS | at most reference (reference median 36.1 MiB) | 21.6 (21-32.1) MiB | met (21.6 MiB) | 26.3 | met (26.3 MiB) |
| Code search: instructions, constants | warm (constants) | under 200 ms | 2.76 (2.59-3.95) ms | met (2.76 ms) | 2.92 | met (2.92 ms) |
| Code search: instructions, constants | cold (constants) | under 1 s | 242 (227-255) ms | met (242.5 ms) | 243 | met (242.8 ms) |
| Code search: instructions, constants (constants) | peak RSS | at most reference (reference median 36.1 MiB) | 22.1 (21.5-22.5) MiB | met (22.1 MiB) | 27.5 | met (27.5 MiB) |
| Code search: bytes | large input (id 277, bytes) | whole-image scan in under 1 s, one call | 327 (315-339) ms | met (327.2 ms) | 299 | met (298.5 ms) |
| Code search: instructions, constants | large input (id 277, instructions) | one call, under 2 s | 4.44e+03 (4.42e+03-4.49e+03) ms | NOT met (4439.7 ms; answer not complete: partial) | 5.96e+03 | NOT met (5961.8 ms; answer not complete: partial) |
| Code search: instructions, constants | large input (id 277, constants) | one call, under 2 s | 4.83e+03 (4.77e+03-4.9e+03) ms | NOT met (4829.5 ms; answer not complete: partial) | 6.73e+03 | NOT met (6727.9 ms; answer not complete: partial) |
| Data flow: value_origin, value_uses | warm (value_origin) | under 50 ms | 0.434 (0.397-0.629) ms | met (0.43 ms) | 0.37 | met (0.37 ms) |
| Data flow: value_origin, value_uses | cold (value_origin) | under 300 ms | 419 (403-442) ms | NOT met (418.9 ms) | 384 | NOT met (384.0 ms) |
| Data flow: value_origin, value_uses (value_origin) | peak RSS | at most reference (reference median 36.1 MiB) | 33.2 (32.9-33.6) MiB | met (33.2 MiB) | 39.5 | met (39.5 MiB) |
| Data flow: value_origin, value_uses | warm (value_uses) | under 50 ms | 0.465 (0.369-0.504) ms | met (0.46 ms) | 0.538 | met (0.54 ms) |
| Data flow: value_origin, value_uses | cold (value_uses) | under 300 ms | 427 (412-444) ms | NOT met (427.1 ms) | 374 | NOT met (373.8 ms) |
| Data flow: value_origin, value_uses (value_uses) | peak RSS | at most reference (reference median 36.1 MiB) | 33.3 (32.6-33.4) MiB | met (33.3 MiB) | 39.5 | met (39.5 MiB) |
| Data flow: caller_args, 32 call sites | warm (caller_args) | under 200 ms | 36.5 (32.4-39.1) ms | met (36.5 ms) | 36.8 | met (36.8 ms) |
| Data flow: caller_args, 32 call sites | cold (caller_args) | under 1 s | 806 (768-830) ms | met (805.6 ms) | 785 | met (785.2 ms) |
| Data flow: caller_args, 32 call sites (caller_args) | peak RSS | at most reference (reference median 36.1 MiB) | 46.9 (46.7-54.6) MiB | NOT met (46.9 MiB) | 53.6 | NOT met (53.6 MiB) |
| Comparing two binaries (ntdll-sized pair) | warm (summary) | under 100 ms | 9.99 (6.23-13.1) ms | met (9.99 ms) | 5.14 | met (5.14 ms) |
| Comparing two binaries (ntdll-sized pair) | warm (pair) | under 100 ms | 9.56 (6.41-10.8) ms | met (9.56 ms) | 10 | met (10.0 ms) |
| Comparing two binaries (ntdll-sized pair) | cold | whole diff under 2x the time of sweeping both (ratio < 2) | 0.0197 (0.0197-0.0197) ratio | met (0.020 ratio) | 0.0184 | met (0.018 ratio) |
| Comparing two binaries (ntdll-sized pair) | peak RSS | under 2x a one-worker sweep of the larger input (ratio < 2) | 1.04 (1.04-1.04) ratio | met (1.039 ratio) | 0.994 | met (0.994 ratio) |
| Emulation | warm | at least 5 million emulated instructions per second | 9.3 (6.62-9.59) M insn/s | met (9.30 M insn/s) | 8.91 | met (8.91 M insn/s) |
| Emulation | cold | first run under 300 ms | 113 (105-131) ms | met (113.1 ms) | 107 | met (106.8 ms) |
| Emulation | peak RSS | at most reference + 16 MiB (reference median 20.2 MiB, so <= 36.2 MiB) | 28.7 (28.6-28.9) MiB | met (28.7 MiB) | 35.1 | met (35.1 MiB) |
| RISC-V sweep | CPU per instruction | within 1.5x AArch64 | 0.772 (0.772-0.772) ratio | met (0.772 ratio) | 0.798 | met (0.798 ratio) |
| RISC-V sweep | peak RSS per function | within 1.2x AArch64 | 0.997 (0.997-0.997) ratio | met (0.997 ratio) | 0.998 | met (0.998 ratio) |
| Types and debug info: apply a PDB or DWARF set | load (DWARF big20.so (python3.12-sized, .debug_info 29 MB)) | load under 2 s | 0.901 (0.865-0.913) s | met (0.901 s) | 0.884 | met (0.884 s) |
| Types and debug info: apply a PDB or DWARF set | peak RSS while loading (DWARF big20.so (python3.12-sized, .debug_info 29 MB)) | at most reference + 32 MiB (reference 34.1 MiB, so <= 66.1 MiB) | 376 (376-376) MiB | NOT met (375.9 MiB) | 379 | NOT met (378.7 MiB) |
| Types and debug info: apply a PDB or DWARF set | load (PDB big.exe + big.pdb (42 MB, larger than ntdll's)) | load under 2 s | 2.43 (2.29-2.47) s | NOT met (2.428 s) | 2.39 | NOT met (2.389 s) |
| Types and debug info: apply a PDB or DWARF set | peak RSS while loading (PDB big.exe + big.pdb (42 MB, larger than ntdll's)) | at most reference + 32 MiB (reference 14.1 MiB, so <= 46.1 MiB) | 933 (933-933) MiB | NOT met (933.2 MiB) | 936 | NOT met (936.4 MiB) |
| IDA/Ghidra import or export | 10,000 names (import) | under 1 s | 0.0362 (0.0358-0.0367) s | met (0.036 s) | 0.0391 | met (0.039 s) |
| IDA/Ghidra import or export | peak RSS (import) | at most reference + 16 MiB (reference 22.4 MiB, so <= 38.4 MiB) | 25.3 (25-25.5) MiB | met (25.3 MiB) | 27.7 | met (27.7 MiB) |
| IDA/Ghidra import or export | 10,000 names (export idapython) | under 1 s | 0.0158 (0.0155-0.0166) s | met (0.016 s) | 0.0162 | met (0.016 s) |
| IDA/Ghidra import or export | peak RSS (export idapython) | at most reference + 16 MiB (reference 22.4 MiB, so <= 38.4 MiB) | 18.1 (17.9-18.2) MiB | met (18.1 MiB) | 20.3 | met (20.3 MiB) |
| IDA/Ghidra import or export | 10,000 names (export ghidra_script) | under 1 s | 0.0171 (0.0162-0.0175) s | met (0.017 s) | 0.0176 | met (0.018 s) |
| IDA/Ghidra import or export | peak RSS (export ghidra_script) | at most reference + 16 MiB (reference 22.4 MiB, so <= 38.4 MiB) | 19.4 (19.4-19.4) MiB | met (19.4 MiB) | 21.7 | met (21.7 MiB) |
| IDA/Ghidra import or export | 10,000 names (export map) | under 1 s | 0.0164 (0.0159-0.0171) s | met (0.016 s) | 0.0176 | met (0.018 s) |
| IDA/Ghidra import or export | peak RSS (export map) | at most reference + 16 MiB (reference 22.4 MiB, so <= 38.4 MiB) | 18.3 (18.1-18.4) MiB | met (18.3 MiB) | 20.6 | met (20.6 MiB) |
| IDA/Ghidra import or export | 10,000 names (export symbols) | under 1 s | 0.0152 (0.0148-0.0174) s | met (0.015 s) | 0.0158 | met (0.016 s) |
| IDA/Ghidra import or export | peak RSS (export symbols) | at most reference + 16 MiB (reference 22.4 MiB, so <= 38.4 MiB) | 18.2 (17.6-18.2) MiB | met (18.2 MiB) | 20.5 | met (20.5 MiB) |
| IDA/Ghidra import or export | 10,000 names (export csv) | under 1 s | 0.0157 (0.0155-0.016) s | met (0.016 s) | 0.0165 | met (0.017 s) |
| IDA/Ghidra import or export | peak RSS (export csv) | at most reference + 16 MiB (reference 22.4 MiB, so <= 38.4 MiB) | 18.1 (17.9-18.2) MiB | met (18.1 MiB) | 20.3 | met (20.3 MiB) |
| Library signatures (extra row; no SPEED-GOAL target) | warm (MCP) | none (track: warm 0.58 s) | 0.448 (0.433-0.457) s | no target | 0.454 | no target |
| Library signatures (extra row; no SPEED-GOAL target) | warm (CLI) | none (track: warm 0.58 s, 113 MB) | 0.512 (0.477-0.609) s | no target | 0.52 | no target |
| Library signatures (extra row; no SPEED-GOAL target) | cold | none (track: cold 0.73-1.05 s, 115 MB) | 0.719 (0.702-0.747) s | no target | 0.716 | no target |
| Library signatures (extra row; no SPEED-GOAL target) | peak RSS | none (track: about 115 MB) | 165 (165-165) MiB | no target | 171 | no target |


Not met, with the number and the reason as far as measured here:

- **Saved annotations, warm set: 11.4 ms** (target 10 ms; 12.0 on release). One `annotate` call writes and syncs a new revision of the annotation log (a durable publication); the development run of this harness read 5.3 ms. Owner: annotations.
- **Code search, large input (chrome.dll, id 277): instructions 4.44 s and constants 4.83 s, both `partial`** (target: one call under 2 s). One call scans its budget's worth and returns a cursor (`total_at_least` 95,782 for the instruction pattern) instead of the whole answer. The persistent index of `5db97b0a` serves the corpus binaries (warm instructions 8.8 ms against 132 ms in the development run before it); this row's call ran on a store without that index built. Owner: indexes and search.
- **Data flow, cold `value_origin` 419 ms and `value_uses` 427 ms** (target 300 ms): the cold call imports shell32 and builds its function and reference indexes inside the call. Owner: data flow and indexes.
- **Data flow, `caller_args` peak RSS 46.9 MiB against a 36.1 MiB reference**: one process decompiles the callers of the 32 call sites. Owner: data flow.
- **Types: DWARF load peak 376 MiB (limit 66 MiB), PDB load 2.43 s and 933 MiB (limits 2 s, 46 MiB)**, on the types track's synthetic large inputs (`big20.so` with 29 MB of `.debug_info`; `big.exe` with a 42 MB PDB, larger than ntdll's, since no real ntdll PDB is available offline). The loader holds the parsed debug information whole before applying it. Owner: types.

Met: every other cell, including emulation warm (9.3 M instructions/s; 4.6 in the development run before `5db97b0a`), `caller_args` cold (0.81 s; 2.37 before), code search warm and cold on shell32, the diff rows, the RISC-V rows, IDA/Ghidra import and export, annotation reads and decompile with annotations. Library signatures (extra row, no target): warm 0.45 s (MCP) and 0.51 s (CLI), cold 0.72 s, 108 to 110 MiB per CLI process and 165 MiB for an MCP process after two applications, against the libsig track's 0.58 s, 0.73-1.05 s and about 115 MB.

Cells the goal leaves blank are not measured (large input of the decompile, data-flow and later rows; RISC-V cold; types and interop cold).

## 6. Suites and fast gate

- `cargo fmt --check` clean.
- Linux full suite at `3e0bc53b` (`scripts/ltest.sh`, release, CPUs 0-7): 2,175 passed, 0 failed, 31 ignored (at `8b07e198`, before int8 `5db97b0a`: 2,169 / 0 / 31).
- Windows GNU full suite at `3e0bc53b` (`scripts/wtest.cmd`, affinity `FF`): 2,163 passed, 0 failed, 25 ignored. The run at `330905b5` had found one failure, this branch's new `the_version_shortcut_prints_what_clap_prints` (the debug command tree overflowed a test thread's 2 MiB stack on Windows); it now renders on an 8 MiB thread (`0b75a705`) and passes.
- Fast gate, `FAST_GHIDRA=0`, CPUs 0-7, one session (`scripts/final.sh`; `gate/`): plain int8 `5db97b0a` (release build, its own harness and `c780dec` baseline) and this branch at `3e0bc53b` (dist build, this branch's harness, whose baseline was then `befa26f8`'s). `scripts/gcmp.py`: 283 rows, **none changed** in status, winner or values (zword 89, Borer 15, ties 66 in both); all 2,086 facts in the same classes; verdict FAIL in both with the same five gate reasons (int8's own: the macho gofmt `find_by_string` agent task, 41 regressed rows, 7 regressed facts). The one difference is the speed guard: int8's run lists "speed guard: 1 binary regressed (pe-x64-notepad.exe)" (release build, 45,016 KiB against the held reference); this branch's reads `same` on all eight (notepad 39,784 KiB), so that reason is gone. The same pair at `1023d541` / `8b07e198` gave the same result.

## 7. Round 2 (after int8 `cb27ec82`): simplifier tables, chrome.dll searches, data flow

Commits `7f44efe5` to `67ac0b63` on top of int8 `cb27ec82` (this track's round 1 merged). Builds: dist profile, CPUs 0-7, `-j 8`. Experiments with temporary instrumentation (`scripts/bexp.sh`, patches never committed): `ZWEXP` counts of the simplifier's tables per large function, and `HWMUP` marks printing the stage that raised the process's peak RSS (`scripts/hwm.sh`). Load average 9 to 14 throughout (other tracks), so times below are high; instruction counts, peak RSS and row hashes are not affected.

### 7.1 The simplifier's equal-expression table (`dcd992f6`, `481cfcb6`)

The brief's plan was to size the table from a count of the values that get a key. Measured first (`ZWEXP`, round 1 of the largest functions): notepad's function has 46,427 values, 29,434 of them of a keyable kind, and the table ends with 15,053 entries in 32,768 buckets; shell32's largest 63,295 / 35,641 / 17,348 (32,768 buckets); sqlite3 sparcv9's 80,260 / 39,676 / 15,874. The keyable count is about twice the final entry count everywhere, so sizing from it would double every large table (65,536 buckets) instead of saving the growth step. Not done.

Instead each entry was made smaller, which shrinks the table, its growth step (old and new table live at once) and its hashing:

- An intrinsic key's operand list is interned (`arg_lists`), so the key holds a number instead of a `Box<[Operand]>` (16 bytes, 8-byte alignment).
- A key's candidate list (up to four values, 20 bytes) is kept inline when it has one value and in a side vector (`spilled`) otherwise; lookups expand it to the same list, so every comparison, order and replacement is unchanged.
- An entry is 56 bytes before and at most 36 after (a unit test holds the bound). The first version did an extra lookup per store and cost 0.5 to 0.96% instructions on every binary; storing through the entry API (`481cfcb6`) removed that.

Rows byte-identical on all eight gate binaries (`scripts/idf.sh`, against the int8 `a3c9ea75` release hashes of section 2) and on SPARC sqlite3 (v9 and v8), AArch64 sqlite3 and MIPS gofmt (mips64) (`scripts/expsweep.sh`, hashes in `data/exp-*.t`).

One-worker peak RSS, KiB, one run each in one session (`3e0bc53b` = round 1; `f89b8302` = round 2 with the discovery and PE metadata changes of 7.3):

| Input | functions | `3e0bc53b` | `f89b8302` | per function, ratio to the AArch64 counterpart, before / after |
|---|---:|---:|---:|---|
| pe-x64-notepad.exe | 523 | 39,480 | 38,904 | |
| pe-x64-ntdll.dll | 6,352 | 36,852 | 36,344 | |
| pe-x64-shell32.dll | 34,280 | 58,140 | 57,204 | |
| sqlite3 sparcv9 O2 | 1,551 | 43,696 | 42,364 | 1.81x / 1.81x (target 1.2x) |
| sqlite3 sparc O2 | 1,611 | 37,880 | 37,100 | 1.51x / 1.52x |
| sqlite3 AArch64 O2 | 2,281 | 35,556 | 34,460 | |
| gofmt mips64 | 3,153 | 35,116 | 34,700 | 1.34x / 1.31x (target 1.2x) |
| gofmt AArch64 (corpus) | 3,181 | 26,356 | 26,632 | |

- **notepad's guard row is met on the dist build**: three guard runs of `f89b8302` read 39,096, 39,272 and 39,016 KiB, three of the final `67ac0b63` 38,680, 39,464 and 39,304 (median of the six 39,184, -0.7% against the 39,460 reference; one of six is 4 KiB over). The new baseline therefore holds no reference any more (section 1).
- **SPARC and MIPS fall by 0.4 to 1.3 MiB but their per-function ratios do not move**: the AArch64 programs they are compared with gain the same (both run the same simplifier). Where their peaks are set (`HWMUP`): sqlite3 sparcv9 rises in SSA construction of its largest function (31.9 to 38.6 MiB: the value arena growing by doubling) and in simplification (to 42.2); sparc the same; gofmt mips64 in simplification of its largest functions (to 34.9). The indexes track's finding stands: 18 to 22 MB of every process is the floor, so a per-function ratio of 1.2x is out of reach for SPARC sqlite3 (it needs about 5 MB of heap above the floor where AArch64 needs 10) and needs about 4 MB less at the largest MIPS function. The value arena's doubling (SSA construction) is the next target for SPARC; the emitter's token strings, which the indexes track saw on mips64, did not set the peak in this build (simplification did).
- notepad's timeline (`data/exp-e3-pe-x64-notepad.exe.err`): graph analysis of 0x140013154 takes the peak from 23.3 to 34.9 MiB and gives most of it back (RSS 30.3 after), staging the graph takes it to 36.5, simplification to 38.2, the output to 39.1.
- Instructions (guard, three runs each against the `3e0bc53b` baseline): -0.15% to -0.41% on every binary for `f89b8302` and `67ac0b63`.

### 7.2 chrome.dll instruction and constant searches (`7f44efe5`)

What happened on a store without the search index: `index: auto` builds in the call only for code up to 16 MiB, so on chrome.dll (id 277, 314 MB) the call scanned until its 64 M-instruction bound and answered `partial` with a cursor after 4.4 to 4.8 s (round 1 table), over its own 2 s default budget; finishing one pattern by paging takes 409 calls and 13.8 s (indexes track). With the index built (9.8 s, one `index build` call) the same searches answer complete in 0.20 s and 0.03 s.

One call cannot build chrome's index under 2 s (9.8 s of work), so raising the auto limit alone does not make a cold call meet the row. Chosen: `auto` now builds the index across calls for code up to 1 GiB, within each call's budget, answering `status: preparing` with progress until it is done, as `index: build` already did; code over 1 GiB is still scanned unless `index: build` is asked for; code up to 16 MiB is unchanged. The answer, once given, is the indexed one (equal to the scan's, indexes track).

Both readings are in the table (dist `f89b8302`, CPU 7, MCP):

| chrome.dll | instructions (`sub rsp, imm; mov r64, mem`) | constants (`sha256_k`) |
|---|---|---|
| index built (second call in a process) | **0.195 s, complete**: met | **0.029 s, complete**: met |
| cold: fresh store, default budget, the call repeated while preparing | 9 calls, 20.1 s in total (function index, then search index), longest call 3.2 s, process peak 862 MiB; then complete | 10 calls, 20.0 s, longest 3.1 s, 918 MiB; then complete |
| before this change, cold | 4.4 s, `partial` (one call over its budget) | 4.8 s, `partial` |

The row "one call, under 2 s (needs a persistent index)" is met with the index built. The cold sequence is not one call: about ten calls of the 2 s default budget, of which one per sequence runs to 3.1 to 3.3 s (a search-index slice that overshoots the budget: a segment is flushed or merged after the deadline is seen, `src/search/index.rs`), and the process peak is the function index of chrome.dll (`callers` cold on chrome reads 804 MB in the indexes track).

### 7.3 Data flow cold and `caller_args` memory (`68046a55`, `3ba17fe3`; one change reverted)

Profile of a cold `value-origin` on shell32 (`scripts/vo.sh`, `vo2.sh`: perf with DWARF call graphs on a dist build with line tables): 70% of the call is building the function index (whole-binary discovery: `Traversal::traverse` 49%, decode 32%), 18% the callee name table (library signature matching 5.8%, vtable slots, delay imports), 7% the PE exception kind index; data flow itself is a few percent. Two costs were not work:

- SipHash of the discovery's code-chunk cache keys, three lookups per decoded instruction: 7.4% of the call. The cache map now uses a one-multiply hasher (`68046a55`).
- The PE metadata reader's 64 KiB `BufReader`, refilled on every jump between descriptor tables, names and thunk tables: the `read` calls and most of the 12.6% `memmove`. It now reads through 16 cached 4 KiB pages (`3ba17fe3`), same bytes.

Cold `value-origin` (CLI, three runs): 3.75 G to 3.07 G instructions (-18%), user 0.29 to 0.25 s. In the table (MCP harness, five runs, loaded host): value_origin cold 419 to **342 ms**, value_uses 427 to **365 ms** (target 300 ms: **not met**); caller_args cold 806 to 738 ms. The remaining cold time is the shell32 function index (whole-binary discovery, shared with every cold one-call tool: CLI `callers` cold takes as long) and the callee name table; under 300 ms needs discovery itself faster, or the function index built before the first question.

`caller_args` warm peak RSS: **46.6 MiB against the 36.3 MiB reference: not met.** Heap profile of the warm call (`scripts/ca.sh`): 22.3 MiB live at the peak, of which the whole reference index read into memory 6.2 MiB (`quick_refs::load`, as `callers` also does), the PE exception kind index about 4.2 MiB, image tables about 3 MiB, the callee name table about 2.4 MiB, the function index 1.1 MiB. The reference `callers` only reads the reference index; `caller_args` must decompile its callers in process, which opens the image and those tables. A first change (release each caller's analysis after its last site and keep callers out of the process cache, `ba7d8ae6`) moved nothing measurable (42.7 MiB warm CLI with it, 42.9 before) and was reverted (`67ac0b63`). Meeting the row needs the PE exception kind index built per function instead of per image (memory-batch9 section 6 item 3) or a reference index read by target.

### 7.4 Final build `67ac0b63`

- Rows byte-identical (7.1). Guard: `same` on all eight (data in section 1's new baseline, `data/baseline-d67ac.json`).
- `cargo fmt --check` clean. Linux suite: 2,176 passed, 0 failed, 31 ignored. Windows GNU suite: 2,164 passed, 0 failed, 25 ignored.
- Fast gate, `FAST_GHIDRA=0`, CPUs 0-7, one session: plain int8 `cb27ec82` (release build, its own harness) and this branch at `67ac0b63` (dist build): 283 rows, **none changed**; 2,086 facts in the same classes; the same verdict FAIL with the same five gate reasons (int8's own). This branch's guard: `same` on all eight against the `3e0bc53b` baseline its tree carried (instructions -0.17% to -0.37%, notepad 39,320 KiB). int8's guard reads `not comparable` on all eight because its gate measured a release build against the dist baseline that `cb27ec82` already carries: the profile rule of section 1 working as intended (`gate/comparison-int8-cb27ec82-vs-67ac0b63.txt`).
- Floor (`data/floor-d67ac.txt`): `--version` 4,156, inspect 7,168, import 9,976, sweep-prepare 14,956, sweep-run 25,640 KiB (medians of 5).

### 7.4b After merging int8 `fb0e8f47` (read-time track) as `c4418da8`

int8 moved again while round 2 was being written up; it is merged (no conflict) and the checks were run again on `c4418da8`:

- Guard, three runs against the committed `67ac0b63` baseline: `same` on all eight, instructions -0.09% to +0.05%; notepad 39,220, 39,140, 39,112 KiB. The baseline is kept.
- Linux suite: 2,181 passed, 0 failed, 31 ignored. Windows GNU suite: 2,169 passed, 0 failed, 25 ignored.
- Fast gate, one session, plain int8 `fb0e8f47` (release) and `c4418da8` (dist): 283 rows, none changed; 2,086 facts in the same classes; the same five gate reasons; this branch's guard `same` on all eight (notepad 39,040 KiB). `gate/comparison-int8-fb0e8f47-vs-c4418da8.txt`.
- The SPEED-GOAL table below was measured before this merge; the read-time track's rows (types) are that track's and are not re-measured here.

### 7.5 SPEED-GOAL table, round 2

dist `f89b8302` (the round 2 source, with the caller_args change that `67ac0b63` reverts), CPU 7, five runs per figure, 22:35 to 22:40, load average 11 to 12; the release column is round 1's (int8 `5db97b0a`, CPU 5, three runs). The data-flow rows were measured again on the final `67ac0b63` (23:06, load 9 to 13): value_origin warm 0.35 ms, cold 342 ms; value_uses warm 0.47 ms, cold 365 ms; caller_args warm 36.0 ms, cold 738 ms, peak 46.6 MiB; value_origin and value_uses peaks 33.4 and 33.3 MiB.

| Feature | Cell | Target | dist `f89b8302`, median (min-max), unit | verdict | release int8 `5db97b0a`, median | verdict |
|---|---|---|---|---|---|---|
| Saved annotations: read and set | warm (read) | under 10 ms | 0.316 (0.252-0.389) ms | met (0.32 ms) | 0.445 | met (0.45 ms) |
| Saved annotations: read and set | warm (set) | under 10 ms | 4.96 (4.53-5.27) ms | met (4.96 ms) | 12 | NOT met (12.0 ms) |
| Saved annotations: read and set | cold (read) | under 50 ms | 5.22 (4.64-6.15) ms | met (5.22 ms) | 6.2 | met (6.20 ms) |
| Saved annotations: read and set | cold (set) | under 50 ms | 27.9 (27-29.9) ms | met (27.9 ms) | 45.5 | met (45.5 ms) |
| Saved annotations: read and set (read) | peak RSS | at most reference + 2 MiB (reference median 36.5 MiB, so <= 38.5 MiB) | 15.6 (15.4-15.6) MiB | met (15.6 MiB) | 19.1 | met (19.1 MiB) |
| Saved annotations: read and set (set) | peak RSS | at most reference + 2 MiB (reference median 36.5 MiB, so <= 38.5 MiB) | 15.6 (15.5-15.7) MiB | met (15.6 MiB) | 19.2 | met (19.2 MiB) |
| Saved annotations: read and set | large input (id 277) | 1,000 listed in under 50 ms | 1.74 (1.44-2.45) ms | met (1.74 ms) | 1.72 | met (1.72 ms) |
| Decompile with annotations applied | warm | at most 5% slower than without (ratio <= 1.05) | 1.03 (0.977-1.04) ratio | met (1.033 ratio) | 0.97 | met (0.970 ratio) |
| Decompile with annotations applied | cold | at most 5% slower (ratio <= 1.05) | 0.995 (0.995-0.995) ratio | met (0.995 ratio) | 0.942 | met (0.942 ratio) |
| Decompile with annotations applied | peak RSS | at most reference + 2 MiB (reference median 36.5 MiB, so <= 38.5 MiB) | 36.5 (36.2-36.5) MiB | met (36.5 MiB) | 43.1 | met (43.1 MiB) |
| Code search: bytes | warm (bytes) | under 50 ms | 9.32 (9.1-10.2) ms | met (9.32 ms) | 8.92 | met (8.92 ms) |
| Code search: bytes | cold (bytes) | under 200 ms | 33 (29.1-37.7) ms | met (33.0 ms) | 32.6 | met (32.6 ms) |
| Code search: bytes (bytes) | peak RSS | at most reference (reference median 36.3 MiB) | 18.5 (18.1-18.6) MiB | met (18.5 MiB) | 23 | met (23.0 MiB) |
| Code search: instructions, constants | warm (instructions) | under 200 ms | 8.67 (8.22-9.05) ms | met (8.67 ms) | 10.6 | met (10.6 ms) |
| Code search: instructions, constants | cold (instructions) | under 1 s | 252 (242-282) ms | met (252.2 ms) | 259 | met (258.9 ms) |
| Code search: instructions, constants (instructions) | peak RSS | at most reference (reference median 36.3 MiB) | 21.1 (21.1-32.7) MiB | met (21.1 MiB) | 26.3 | met (26.3 MiB) |
| Code search: instructions, constants | warm (constants) | under 200 ms | 2.94 (2.58-3.4) ms | met (2.94 ms) | 2.92 | met (2.92 ms) |
| Code search: instructions, constants | cold (constants) | under 1 s | 235 (235-265) ms | met (235.4 ms) | 243 | met (242.8 ms) |
| Code search: instructions, constants (constants) | peak RSS | at most reference (reference median 36.3 MiB) | 22.1 (21.6-22.2) MiB | met (22.1 MiB) | 27.5 | met (27.5 MiB) |
| Code search: bytes | large input (id 277, bytes), index built | whole-image scan in under 1 s, one call | 333 (315-382) ms | met (333.2 ms) | n/a | n/a |
| Code search: instructions, constants | large input (id 277, instructions), index built | one call, under 2 s | 195 (191-235) ms | met (195.2 ms) | n/a | n/a |
| Code search: instructions, constants | large input (id 277, constants), index built | one call, under 2 s | 29.1 (27.8-29.6) ms | met (29.1 ms) | n/a | n/a |
| Code search: instructions, constants | large input (id 277, instructions), cold: total until answered | one call, under 2 s | 2.01e+04 (1.99e+04-2.01e+04) ms | NOT met (20058.0 ms) | n/a | n/a |
| Code search: instructions, constants | large input (id 277, instructions), cold: longest single call | each call within its 2 s budget | 3.2e+03 (3.11e+03-3.22e+03) ms | NOT met (3199.0 ms) | n/a | n/a |
| Code search: instructions, constants | large input (id 277, constants), cold: total until answered | one call, under 2 s | 2e+04 (1.97e+04-2.04e+04) ms | NOT met (20048.0 ms) | n/a | n/a |
| Code search: instructions, constants | large input (id 277, constants), cold: longest single call | each call within its 2 s budget | 3.08e+03 (3.01e+03-3.35e+03) ms | NOT met (3075.0 ms) | n/a | n/a |
| Data flow: value_origin, value_uses | warm (value_origin) | under 50 ms | 0.403 (0.344-0.499) ms | met (0.40 ms) | 0.37 | met (0.37 ms) |
| Data flow: value_origin, value_uses | cold (value_origin) | under 300 ms | 348 (339-404) ms | NOT met (348.3 ms) | 384 | NOT met (384.0 ms) |
| Data flow: value_origin, value_uses (value_origin) | peak RSS | at most reference (reference median 36.3 MiB) | 33.4 (33-33.6) MiB | met (33.4 MiB) | 39.5 | met (39.5 MiB) |
| Data flow: value_origin, value_uses | warm (value_uses) | under 50 ms | 0.415 (0.383-0.438) ms | met (0.42 ms) | 0.538 | met (0.54 ms) |
| Data flow: value_origin, value_uses | cold (value_uses) | under 300 ms | 352 (339-385) ms | NOT met (352.2 ms) | 374 | NOT met (373.8 ms) |
| Data flow: value_origin, value_uses (value_uses) | peak RSS | at most reference (reference median 36.3 MiB) | 33.2 (33-33.4) MiB | met (33.2 MiB) | 39.5 | met (39.5 MiB) |
| Data flow: caller_args, 32 call sites | warm (caller_args) | under 200 ms | 33.6 (33.5-35.9) ms | met (33.6 ms) | 36.8 | met (36.8 ms) |
| Data flow: caller_args, 32 call sites | cold (caller_args) | under 1 s | 739 (716-796) ms | met (739.0 ms) | 785 | met (785.2 ms) |
| Data flow: caller_args, 32 call sites (caller_args) | peak RSS | at most reference (reference median 36.3 MiB) | 47.1 (46.9-53.2) MiB | NOT met (47.1 MiB) | 53.6 | NOT met (53.6 MiB) |
| Comparing two binaries (ntdll-sized pair) | warm (summary) | under 100 ms | 8.96 (5.76-10.9) ms | met (8.96 ms) | 5.14 | met (5.14 ms) |
| Comparing two binaries (ntdll-sized pair) | warm (pair) | under 100 ms | 9.76 (6.45-10.6) ms | met (9.76 ms) | 10 | met (10.0 ms) |
| Comparing two binaries (ntdll-sized pair) | cold | whole diff under 2x the time of sweeping both (ratio < 2) | 0.0175 (0.0175-0.0175) ratio | met (0.018 ratio) | 0.0184 | met (0.018 ratio) |
| Comparing two binaries (ntdll-sized pair) | peak RSS | under 2x a one-worker sweep of the larger input (ratio < 2) | 1.04 (1.04-1.04) ratio | met (1.043 ratio) | 0.994 | met (0.994 ratio) |
| Emulation | warm | at least 5 million emulated instructions per second | 9.11 (8.08-9.66) M insn/s | met (9.11 M insn/s) | 8.91 | met (8.91 M insn/s) |
| Emulation | cold | first run under 300 ms | 99.8 (97.9-132) ms | met (99.8 ms) | 107 | met (106.8 ms) |
| Emulation | peak RSS | at most reference + 16 MiB (reference median 20.2 MiB, so <= 36.2 MiB) | 28.5 (28.3-28.8) MiB | met (28.5 MiB) | 35.1 | met (35.1 MiB) |
| RISC-V sweep | CPU per instruction | within 1.5x AArch64 | 0.807 (0.807-0.807) ratio | met (0.807 ratio) | 0.798 | met (0.798 ratio) |
| RISC-V sweep | peak RSS per function | within 1.2x AArch64 | 0.996 (0.996-0.996) ratio | met (0.996 ratio) | 0.998 | met (0.998 ratio) |
| Types and debug info: apply a PDB or DWARF set | load (DWARF big20.so (python3.12-sized, .debug_info 29 MB)) | load under 2 s | 0.98 (0.88-1.12) s | met (0.980 s) | 0.884 | met (0.884 s) |
| Types and debug info: apply a PDB or DWARF set | peak RSS while loading (DWARF big20.so (python3.12-sized, .debug_info 29 MB)) | at most reference + 32 MiB (reference 34.3 MiB, so <= 66.3 MiB) | 376 (376-376) MiB | NOT met (375.9 MiB) | 379 | NOT met (378.7 MiB) |
| Types and debug info: apply a PDB or DWARF set | load (PDB big.exe + big.pdb (42 MB, larger than ntdll's)) | load under 2 s | 2.53 (2.49-2.76) s | NOT met (2.533 s) | 2.39 | NOT met (2.389 s) |
| Types and debug info: apply a PDB or DWARF set | peak RSS while loading (PDB big.exe + big.pdb (42 MB, larger than ntdll's)) | at most reference + 32 MiB (reference 14.1 MiB, so <= 46.1 MiB) | 933 (933-933) MiB | NOT met (933.0 MiB) | 936 | NOT met (936.4 MiB) |
| IDA/Ghidra import or export | 10,000 names (import) | under 1 s | 0.0406 (0.0397-0.0438) s | met (0.041 s) | 0.0391 | met (0.039 s) |
| IDA/Ghidra import or export | peak RSS (import) | at most reference + 16 MiB (reference 22.3 MiB, so <= 38.3 MiB) | 25.5 (25-25.5) MiB | met (25.5 MiB) | 27.7 | met (27.7 MiB) |
| IDA/Ghidra import or export | 10,000 names (export idapython) | under 1 s | 0.0176 (0.0155-0.0606) s | met (0.018 s) | 0.0162 | met (0.016 s) |
| IDA/Ghidra import or export | peak RSS (export idapython) | at most reference + 16 MiB (reference 22.3 MiB, so <= 38.3 MiB) | 18.1 (17.9-18.1) MiB | met (18.1 MiB) | 20.3 | met (20.3 MiB) |
| IDA/Ghidra import or export | 10,000 names (export ghidra_script) | under 1 s | 0.0175 (0.0172-0.0186) s | met (0.017 s) | 0.0176 | met (0.018 s) |
| IDA/Ghidra import or export | peak RSS (export ghidra_script) | at most reference + 16 MiB (reference 22.3 MiB, so <= 38.3 MiB) | 19.4 (19.4-19.4) MiB | met (19.4 MiB) | 21.7 | met (21.7 MiB) |
| IDA/Ghidra import or export | 10,000 names (export map) | under 1 s | 0.0178 (0.0165-0.0189) s | met (0.018 s) | 0.0176 | met (0.018 s) |
| IDA/Ghidra import or export | peak RSS (export map) | at most reference + 16 MiB (reference 22.3 MiB, so <= 38.3 MiB) | 18.4 (18.1-18.4) MiB | met (18.4 MiB) | 20.6 | met (20.6 MiB) |
| IDA/Ghidra import or export | 10,000 names (export symbols) | under 1 s | 0.0162 (0.0154-0.0176) s | met (0.016 s) | 0.0158 | met (0.016 s) |
| IDA/Ghidra import or export | peak RSS (export symbols) | at most reference + 16 MiB (reference 22.3 MiB, so <= 38.3 MiB) | 18.1 (17.9-18.1) MiB | met (18.1 MiB) | 20.5 | met (20.5 MiB) |
| IDA/Ghidra import or export | 10,000 names (export csv) | under 1 s | 0.0173 (0.0167-0.0182) s | met (0.017 s) | 0.0165 | met (0.017 s) |
| IDA/Ghidra import or export | peak RSS (export csv) | at most reference + 16 MiB (reference 22.3 MiB, so <= 38.3 MiB) | 18.1 (17.9-18.1) MiB | met (18.1 MiB) | 20.3 | met (20.3 MiB) |
| Library signatures (extra row; no SPEED-GOAL target) | warm (MCP) | none (track: warm 0.58 s) | 0.504 (0.503-0.508) s | no target | 0.454 | no target |
| Library signatures (extra row; no SPEED-GOAL target) | warm (CLI) | none (track: warm 0.58 s, 113 MB) | 0.578 (0.55-0.608) s | no target | 0.52 | no target |
| Library signatures (extra row; no SPEED-GOAL target) | cold | none (track: cold 0.73-1.05 s, 115 MB) | 0.731 (0.684-0.795) s | no target | 0.716 | no target |
| Library signatures (extra row; no SPEED-GOAL target) | peak RSS | none (track: about 115 MB) | 165 (165-165) MiB | no target | 171 | no target |

Against round 1: annotations warm set now reads 4.96 ms (met; 11.4 in round 1 on a more loaded CPU: the call is one durable publication, and its time follows the host's I/O load); chrome.dll searches with the index built met (7.2); data flow cold 342 to 365 ms (not met, 7.3); caller_args peak (not met, 7.3); the types rows are the readtime track's and unchanged.

## State and next steps

Round 2 is done; final source `c4418da8` (`67ac0b63` with int8 `fb0e8f47` merged), later commits are notes and data.

Met in round 2: notepad's guard row on the dist build (median 39,184 KiB of six runs against 39,460), so the baseline holds no reference any more; chrome.dll searches with the index built (0.20 and 0.03 s); `auto` now builds a large index across calls instead of scanning one budget's worth.

Not met, with cause (section 7): SPARC and MIPS per-function ratios (1.81x, 1.52x, 1.31x against 1.2x: the floor and the largest function's SSA arena and simplifier); chrome.dll cold (about ten 2 s calls and 20 s, one call per sequence overshooting to 3.2 s); data flow cold 342 to 365 ms against 300 (the function index of shell32 built in the call); caller_args warm peak 46.6 against 36.3 MiB (the tables any in-process decompilation opens). The types rows belong to the readtime track.

Next steps, most valuable first:

1. Build the PE exception kind index per function from an index of file offsets (about 4 MiB on shell32; it is in caller_args' peak, every PE one-call decompilation and the shell32 sweep).
2. Make an index-build slice stop at the budget: flush and merge segments in bounded steps, so no chrome.dll call runs to 3.2 s.
3. Grow the SSA value arena from a count of the function's instructions instead of by doubling (SPARC's largest function rises 6.7 MiB there).

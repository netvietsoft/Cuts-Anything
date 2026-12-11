# zword versus Borer gate, batch 11 rebaseline (int8 `3a7c67b8`, dist build)

Borer is measured and published as information only (owner decision of 2026-11-25). The comparison that counts for goal 1 is Ghidra, radare2/rizin and angr: [`../ghidra-compare-3`](../ghidra-compare-3/NOTES.md) and [`../mainstream-compare-3`](../mainstream-compare-3/NOTES.md). This run is the gate's new published baseline (the newest `borer-compare-batch<N>`, so `summarize.py`'s self-check and the fast gate compare with it).

Generated tables: [`summary.md`](summary.md) and `summary.json`; raw records under `raw/`.

## Result

Tally: **zword 201, Borer 6, tie or not comparable 68, informational 8** (batch 12 update below; it was Borer 7, tie 67) (the eight "finished without a partial flag" rows, which no longer count; `../../replay/borer-compare/README.md`, "Informational rows"). zword wins every timing and resource row on all eight binaries (whole-binary CPU 3.6 to 6.8 times less, peak RSS 3.0 to 8.3 times less, first answer 4.2 to 53.6 times faster, live read 2.5 to 4.2 times faster).

Every row zword does not win:

| # | binary | row | zword | Borer | cause |
| ---: | --- | --- | ---: | ---: | --- |
| 2 | macho-arm64-BootabilityBrain | metric 4 share with named call targets | 96.5% | 100.0% | corrected cause (batch 12): none of zword's call targets in the sample is a `sub_` or a raw address. In 6 functions, the only call is an authenticated tail branch (`braaz`) through a pointer loaded from a structure. zword prints it as a tail call and the parser counts it as unnamed; Borer prints `goto`, which the parser does not count as a call, so these functions leave Borer's denominator. One more function counts Borer's `rev16` macro as a named call. No table of the file names these targets (`../losses-batch12`) |
| 3 | elf-x64-tar | metric 4 lines per instruction (median) | 0.58 | 0.56 | zword prints slightly more lines per instruction |
| 4 | pe-x64-ntdll.dll | metric 4 lines per instruction (median) | 0.58 | 0.57 | same |
| 5 | macho-arm64-gofmt | metric 4 lines per instruction (median) | 0.66 | 0.66 (0.657) | same; equal at two decimals |
| 6 | macho-arm64-BootabilityBrain | functions discovered | 13,905 | 13,952 | different discovery rules. Batch 12 checked each of the 47 starts Borer lists and zword does not: 46 are verified inline data (42 dispatch tables, 4 literal pools), and 1 is a branch target inside zword's AES assembly function (`../losses-batch12`) |
| 7 | elf-a64-gofmt | metric 4 share with named call targets | 99.4% | 99.5% | one function, `runtime.getpid`: `mov x8, #0xac; svc #0` is a system call. Borer prints `getpid()`, taking the name from the system call number; zword prints the `svc` |

Native replay, functions passing: zword 606 / 597 (seeds 20261119 / 20261120), Borer 465 / 453; structured and passing zword 415 / 395, Borer 263 / 245.

## Conditions

| | |
|---|---|
| zword | int8 `3a7c67b8`, `git -c core.autocrlf=false archive` (tar SHA-256 `6f2542f8…a538`) built in WSL with `ZWORD_BUILD_COMMIT=3a7c67b8 cargo build --profile dist --locked --offline -j 8` on CPUs 16-19 and 28-31 (rustc 1.100.0). `zword` SHA-256 `d1ad7214…98e8`, `zword-mcp` `bd9a72bd…9f3f`, `zword-bench` `a10ab13f…0573`; `zword --version` reports `commit 3a7c67b8` |
| Shipped build | `scripts/pgo-build.sh` (dist + PGO, packed relative relocations) of the same commit, 6 jobs on CPUs 18-19 and 28-31, 23:45 to 00:09 +07: `zword` `99d97ac8…b50d`, `zword-mcp` `565d1876…f1c0`; its fixture check reports the rows of all 11 fixtures identical to the plain build. Not used for this table (the dist build is the measured primary) |
| Borer | v0.3.0, SHA-256 `7c160f4d…cf6a` |
| Harness | this branch at `566237c2` (int8 `3a7c67b8` plus the informational-row change `a56fe5ed`) |
| Correctness steps | `run_gate.sh manifest m1_sweep inventory m4_quality m6_agent m5_replay summarize` with `COMPETITOR_CACHE=~/zword-bench/competitor-cache` (Borer's inventory, metric 4 and metric 5 outputs from the cache), 2026-11-25 23:45 to 00:09 +07, `BENCH_CPU=16`, load average 8.3 to 5.0 (this track's Ghidra and mainstream runs on other CPUs) |
| Timed steps | `m1_sweep` three times (`SWEEP_RUN_LABEL=r2`, `r3`; the table takes each tool's fastest complete run, all three listed in the notes of `summary.md`, spread at most 2.5% for zword and 1.5% for Borer), then `m2_first` (11 rounds), `m3_warm` (21 rounds), `m6_agent`, `summarize`: 2026-11-26 00:22 to 00:52 +07. Every timed process pinned to CPU 16 with its SMT sibling 17 idle; the driver on CPU 18 |
| Load average (1 min) | 2.4, 6.1, 5.8, 4.3, 4.2, 4.2 before the six timed steps ([`timed-load.log`](timed-load.log), recorded before each step with the busiest processes). All of it was this track's own mainstream comparison: GhidraMCP and its decompiler processes pinned to CPUs 24 and 26 (python3.12 and shell32), two decompiler processes per CPU. No other job ran on the host (the integrator confirmed no other engine track was running) |
| Corpus | the eight binaries of `corpus.json`, SHA-256 as pinned |

## Same output as int8 `fb0e8f47`

The correctness steps ran first on int8 `fb0e8f47` (dist build `996137d2…234b`, 21:31 to 21:56 +07), and the Ghidra comparison and the mainstream comparison of this batch read that run's targets, samples and texts. After int8 moved to `3a7c67b8`, the gate was run again on the new build and compared:

- all 171 non-timing summary rows have equal values and winners;
- `targets.json` is equal;
- every inventory, every metric 4 text file (`raw/m4-quality/*.texts.json.gz`), every agent-task verdict and zword's and Borer's native-replay texts (`native-replay/<binary>/texts.json.gz` in both work directories) are byte-identical;
- the metric 5 per-function records differ only in the replay's own instruction counters of the executed runs (`native_instructions`, `tools/zword/instructions`, `max_completed_instructions`: by one instruction on some functions) and its timings.

So the sampled functions, targets and zword texts that the other two comparisons used are those of `3a7c67b8`.

## Competitor cache

Seeded after the `fb0e8f47` correctness run (`borer_cache.py seed`, harness `a56fe5ed` read from a git bundle of this branch, tree check clean): `m1_sweep.borer_index` 8, `inventory.functions` 8, `inventory.pick_string` 8, `m4_quality.decompile` 1,600, `m5_native.decompile` 800; none refused. Metric 6 answers are not seedable from a gate run (the gate stores 300 characters); the first fast gate records them. The Borer outputs of the `3a7c67b8` run are the same requests with the same keys (Borer and its inputs did not change).

## Fast gate baseline

`fast_gate.py` now compares with this directory and `../ghidra-compare-3` by default. The speed guard baseline was taken on the same dist build (`../../replay/fast-gate/speed-baseline.json`, three runs; every binary read `same` against the `67ac0b63` baseline it replaces).

## Fast gate against the new baselines

`fast_gate.sh` (harness `f09f4f32`, CPUs 16-23, 02:25 to 02:28 +07, Ghidra rows from the cache seeded above) on the same dist build: **PASS**. Gate: 171 rows `same`, 112 not measured (timing), winners equal (zword 89, Borer 7, ties 66, informational 8), 2,181 of 2,182 facts equal (one "other" fact changed, none of zword's). Ghidra comparison: 192 rows `same`, 1,128 of 1,128 facts equal. Speed guard: `same` on all eight binaries. Summary in [`fast-gate-3a7c67b8/`](fast-gate-3a7c67b8/fast-gate-summary.md).

## The shipped build: dist + PGO

The tables above measure the `dist` build (the primary published figures; the speed guard measures the same profile). The shipped build is `dist` + PGO (`scripts/pgo-build.sh`, packed relative relocations), built from the same commit (`zword` `99d97ac8…b50d`). Whole-binary one-worker sweep (`import`, `sweep-prepare`, `sweep-run --all --workers 1`), both builds alternating, three repetitions each, pinned to CPU 28 (sibling idle), 2026-11-26 04:01 to 04:08 +07, load average 1.8 to 4.3 (this track's mainstream replay on CPUs 20-23). Medians ([`pgo-vs-dist.tsv`](pgo-vs-dist.tsv), script [`pgo-vs-dist.sh`](pgo-vs-dist.sh)):

| binary | dist CPU s | dist+PGO CPU s | change | dist peak RSS MiB | dist+PGO peak RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 0.44 | 0.41 | -6.8% | 38.1 | 36.1 |
| elf-x64-tar | 1.13 | 1.05 | -7.1% | 25.5 | 23.0 |
| macho-arm64-gofmt | 3.36 | 3.21 | -4.5% | 26.8 | 25.5 |
| elf-a64-gofmt | 3.42 | 3.28 | -4.1% | 25.9 | 24.6 |
| pe-x64-ntdll.dll | 6.50 | 6.12 | -5.8% | 35.8 | 33.5 |
| elf-x64-python3.12 | 13.42 | 12.65 | -5.7% | 34.2 | 32.0 |
| macho-arm64-BootabilityBrain | 9.37 | 8.93 | -4.7% | 44.7 | 43.1 |
| pe-x64-shell32.dll | 20.33 | 19.13 | -5.9% | 55.9 | 54.6 |

The PGO build uses 4.1 to 7.1% less CPU and 1.3 to 2.5 MiB less peak memory; its result rows are identical to the plain build's on the 11 fixtures `pgo-build.sh` checks. Every comparison in this batch uses the dist build, so the shipped build is somewhat faster than the published figures.

## Scripts and logs

`logs/`: `gate-a.log` (correctness steps on `fb0e8f47`), `gate-b.log` (correctness steps on `3a7c67b8`), `q-timed-gate.log` (timed steps), `gate.sh` (the wrapper that set the environment), `ident.py` and `texts-ident.sh` (the identity check between the two builds), `guard.sh` and `mkbase.sh` (the speed guard runs and the baseline), `borer-seed-report.json` (the cache seeding). `timed-load.log`: load average and busiest processes before every timed step of this batch (gate, Ghidra comparison, mainstream).

## State and next steps

- Done: full gate on the final int8 (`3a7c67b8`), Ghidra comparison 3, mainstream comparison 3, both caches seeded, fast gate PASS against the new baselines, speed guard baseline rewritten, README comparison section updated.
- Open: zword's `find_string` misses text deeper than 256 bytes into a string run (Go string blobs); fixing it would turn the one agent-task loss shared by every comparison. The mainstream competitors' timings were taken with the eight binaries in parallel (upper bounds); a fully serial competitor run takes about 18 hours.

## Batch 12 update: `find_by_string` on macho gofmt

The batch 12 losses track ([`../losses-batch12`](../losses-batch12/NOTES.md)) changed `find_string`. It now finds `allowmultiple` 10,339 bytes into its Go string blob. It lists the two functions that reach the string through the `internal/godebugs.All` table and its slice header: `runtime.initMetrics` and `internal/godebug.lookup`. The gate's reference finds no code site for the string, so it judges any non-empty answer as correct; it did so for zword in all three modes.

Rerun:
- `run_gate.sh m1_sweep m6_agent` with `BENCH_ONLY=macho-arm64-gofmt` and `BENCH_CPU=4`, on a copy of this directory.
- Build: dist build of `e03e7e3f` (`zword` `4754e0b6…6792`, `zword-mcp` `6d73e23a…f280`), `COMPETITOR_CACHE` as before.
- 2026-11-26 05:37 +07, load average 5.3 (another track was building).
- Only `raw/m6-agent/macho-arm64-gofmt.json` and its competitor-cache record were taken over. The published metric 1 record stays.
- `summarize.py` was then run over all eight binaries.

Results:
- Row 1 above, the `find_by_string` loss, is gone: it is now a tie.
- zword's `find_by_string` cold CLI call takes 132.9 ms per call, with Borer's CLI at 220.6 ms.
- The other five tasks were measured again with them; zword's figures moved by 0.2 to 16 ms.
- The summary's self-check now compares with this directory itself, the newest committed batch, and reports no failure. Before, it compared with batch 6, which asked about another string, and reported 3 failures.
- The fast gate on `e03e7e3f` reads PASS. Its only changed row is this one, "improved".

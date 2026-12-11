# cuts-only fast gate

The fast gate runs every correctness row of the Borer gate (`../borer-compare`) and of the Ghidra comparison (`../ghidra-compare`). Only cuts runs. The jobs run in parallel on a CPU list. Borer's and Ghidra's raw outputs come from the competitor-output cache (`../competitor-cache`) under its proof rules. Everything is rescored with the current scoring code. The result is one summary against baselines you supply:

- the winner of every row against Borer and against Ghidra;
- every loss;
- every row that changed against the baseline cuts, regressions first;
- every timing and resource row, marked `not measured: fast gate`.

The historical proof run used `bbf46c8`. Generate the Borer and Ghidra baseline directories using the [fresh-run procedure](../../../docs/benchmark-results.md#inputs-and-replay-procedure), or use locally available equivalent records. Supply a compatible cache populated by those runs.

## Run it

In WSL or Linux, with local ext4 scratch:

```sh
CUTS_BIN="$CANDIDATE_BIN_DIR/cuts" CUTS_MCP_BIN="$CANDIDATE_BIN_DIR/cuts-mcp" \
CUTS_SRC="$CANDIDATE_SOURCE" BORER_BIN="$BORER_BIN" \
BORER_BASELINE="$BENCH_OUT" GHIDRA_BASELINE="$GC_OUT" \
FAST_OUT="$FAST_RESULTS" FAST_CPUS="$BENCH_CPUS" bash benchmarks/replay/fast_gate.sh
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `CUTS_BIN`, `CUTS_MCP_BIN`, `CUTS_SRC`, `BORER_BIN`, `FAST_OUT` | required | the build under test, its source tree, Borer (its SHA-256 is part of every Borer key), and the results directory |
| `FAST_CPUS` | `3-10` | CPUs for the jobs. Each job is pinned with `taskset` to one CPU, and one job runs per CPU. The driver (store copies, merging, summaries, the comparison) is pinned to the whole list, so nothing of the run uses other CPUs |
| `COMPETITOR_CACHE` | `~/cuts-bench/competitor-cache` | the cache |
| `BORER_BASELINE`, `GHIDRA_BASELINE` | paths from an earlier evidence checkout if available | locally available Borer and Ghidra baseline results |
| `FAST_GHIDRA` | `1` | `0` leaves out the Ghidra comparison. The summary's Ghidra baseline reads `NOT RUN`, the Ghidra section says so, and the verdict is at best `PARTIAL PASS` |
| `FAST_WORK` | `~/cuts-bench/work/fast-<label>` | scratch, cleared at the start |
| `FAST_SPEED` | `1` | `0` leaves out the instruction-count guard (below). Its section reads `NOT RUN` and the verdict is at best `PARTIAL PASS` |
| `FAST_PERF` | found | the `perf` binary. By default the first of `perf` on `PATH` and `/usr/lib/linux-tools/*/perf` that counts `instructions:u` here |
| `FAST_SPEED_CUTS`, `FAST_SPEED_PROFILE` | `CUTS_BIN`, read from the build | the `cuts` the guard measures (a `dist` profile build, see below), and a declared profile for an executable whose profile cannot be read |
| `FAST_SPEED_BASELINE`, `FAST_SPEED_THRESHOLD`, `FAST_RSS_THRESHOLD` | `speed-baseline.json`, the baseline's (3), the baseline's (10) | the guard's baseline and its thresholds in percent |
| `FAST_ONLY` | all | comma-separated corpus names. The other binaries' rows are `not run: FAST_ONLY`, the all-binaries rows are `not comparable: FAST_ONLY ran a subset`, neither counts in the tallies, and the verdict is at best `PARTIAL PASS`. Use it to debug one binary, not as a batch gate |

The gate's own knobs apply as in `run_gate.sh`: `BENCH_CORPUS`, `SWEEP_BUDGET_S`, `CUTS_PREPARE_ARGS`, `BENCH_SEED`, `M5_EXTRA_SEEDS`, `REPLAY_SAMPLE` and `QEMU_AARCH64`.

`fast_gate.sh compare <dir>` writes the comparison of an existing run again, for example after a change to the comparison code.

Exit status:

- 0: `PASS`. Every correctness row equals the baseline or improves on it, no cuts check stopped holding, no competitor value changed with unchanged inputs, nothing is missing, the gate self-check passed and every job ran.
- 4: `PARTIAL PASS`. The same, for a run that covered less than the baseline (`FAST_ONLY`, `FAST_GHIDRA=0`). The summary says what was left out.
- 3: `FAIL`. The reasons are at the top of `fast-gate-summary.md`.
- 1: a job failed. See `logs/`.

## What runs

Per corpus binary there are ten jobs (`fast_gate.py build_jobs`): the nine below and `speed`, each with its own copy of the metric 1 store where it reads one:

| Job | What runs | Competitor side |
| --- | --- | --- |
| `m1` | `m1_sweep.py`. cuts: `import`, `sweep-prepare`, `sweep-run --all --workers 1`, the gate's command on one CPU | Borer's `index` record, from the cache |
| `inv` | `inventory.py`. cuts's sweep rows; the seeded sample, the target, the named function and the string | Borer's function listing and `pick_string`, from the cache |
| `ghidra-cache` | `ghidra_cache.py materialize` | Ghidra's whole-binary counts, texts for every sampled entry, inventory and agent-task entries, and Borer's sandboxed index record, from the cache |
| `m4` | `m4_quality.py`. cuts's text for the 200 sampled functions | Borer's texts, from the cache. Both are parsed by the current rules |
| `m5` ×2 | `native-replay/replay.py`, one job per seed (20261119, 20261120). cuts's texts and the original runs execute, every original run twice (`../native-replay/README.md`, "Reproducible original runs") | Borer's texts, from the cache. Borer's and Ghidra's replay results come from the cache when the text, the original run's record and the context are identical; otherwise they are replayed from the cached texts |
| `m2` | `m2_first.py` with `BENCH_FAST=1`: cuts's routes once each, untimed, on fresh stores. Read: whether every route answered, its line count, and whether the bounded preview is the whole function | not run: Borer's metric 2 routes are timing rows only |
| `m3` | `m3_warm.py` with `BENCH_FAST=1`: cuts's warm routes, one read each after the unrecorded first one. Read: whether every read answered, and its line count | not run |
| `m6` | `m6_agent.py` with `BENCH_FAST=1`: one run per route, every verdict judged against the gate's reference | Borer's CLI and MCP answers and its own timings, from the cache. A refused `indexed` request gets `borer index` in its state first, as metric 1 leaves it in the full gate |

A tenth job per binary, `speed`, is the instruction-count guard (`speed_guard.py`, next section).

One more job, `m5-fixture`, runs the 97-function AArch64 fixture. cuts captures and reopens, and both tools are scored with `score.py` and `score_c.py`. Borer's capture comes from the cache.

After the jobs, the driver merges their raw outputs into `FAST_OUT/raw` and runs `summarize.py` with `BENCH_FAST=1`. It then builds `FAST_OUT/ghidra-compare` from:

- cuts's metric 1 counts;
- the cached Ghidra and Borer records;
- `compare.py quality`, which parses cuts's, Borer's and Ghidra's texts;
- the merged three-tool replay;
- cuts's and Borer's agent verdicts.

It runs `ghidra-compare/summarize.py` with `GC_FAST=1` and finally compares both with the baselines (`compare_baseline.py`).

Not run: Borer's metric 2 and 3 routes, every timing of metrics 2 and 3, and the optional multi-CPU sweep. The rows of metrics 2 and 3 are all timing rows. What cuts's routes answer is compared as facts, and a route that stops answering, or a preview that stops covering the function, fails the gate.

## Instruction-count guard

The fast gate reports no timing, but it does report one speed metric that does not depend on the host's load: the user-mode instructions (`perf stat -e instructions:u`) of metric 1's one-worker whole-binary sweep, per binary, with its peak RSS.

- The `speed:<binary>` job runs metric 1's commands again on a fresh store, each under `perf stat`, on the job's CPU: `import`, `sweep-prepare` with `CUTS_PREPARE_ARGS`, `sweep-run --all --workers 1`. It writes `raw/speed/<binary>.json`: instructions per step and in total, peak RSS (GNU time over perf and cuts), the sweep's counts, the perf version and the load average.
- `speed-baseline.json` holds the baseline per binary: the median of three runs, their spread and the sweep counts.
- A binary is `REGRESSED` (the gate FAILs) when its instructions exceed the baseline's by more than 3%, or its peak RSS by more than 10%. It is `improved` when it needs more than 3% fewer instructions, `same` otherwise. A row whose sweep counts differ from the baseline's says so (`sweep counts` column): a build that finishes more functions may need more instructions. Such a change is accepted by writing a new baseline, on purpose, in the same commit.
- Without a perf that counts `instructions:u` (none installed, a kernel without the PMU, many VMs) every row is `not measured: perf unavailable (...)` with the reason, and the verdict is at best `PARTIAL PASS`. Nothing is guessed from wall or CPU time.
- The guard measures a `cargo build --profile dist` build (fat LTO, one codegen unit, system allocator, no PGO). Since batch 11 (`../../results/speed-batch11-floor`); before, it measured the plain release profile, whose 16 codegen units moved counts by several percent when unrelated code changed how rustc split and inlined the crate (`../../results/batch9-integration/SPEED-GOAL.md`, "Measuring builds"). A PGO build is not used: its counts depend on its training run. The guard measures `FAST_SPEED_CUTS` if set, else `CUTS_BIN`, and records the build's profile in each record (`build_profile`): from a `build-info.json` next to the executable (`scripts/pgo-build.sh` writes one), else from the cargo target directory it is in (`target/dist/cuts`), else from `FAST_SPEED_PROFILE` (a declaration, recorded as such). The baseline records its profile; a run of another profile (a release build, a copy outside `target/`, `dist + PGO`) reads `not comparable` and the verdict is at best `PARTIAL PASS`. So: build `cargo build --profile dist --locked --offline` and pass `target/dist/cuts` as `CUTS_BIN` (results rows are identical across profiles), or keep a release `CUTS_BIN` and set `FAST_SPEED_CUTS=<tree>/target/dist/cuts`. Published speed numbers come from the shipped build (`dist` + PGO, `scripts/pgo-build.sh` with `PGO_INSTALL_DIR`, see `docs/install.md`), and each harness manifest records which build it measured (`build_info`).
- The counts depend on the build and on the host's CPU features (glibc's memcpy and the SHA-256 code pick instruction-set variants at run time), so the baseline belongs to the benchmark host. Write a new one when the host, the toolchain or `CUTS_PREPARE_ARGS` changes; a baseline taken with other prepare arguments reads `not comparable`.
- Cost: metric 1's sweeps once more, about 120 CPU-seconds over the eight binaries, in parallel with the other jobs. The first gate with the guard, on `62bf972`, took 165 s of wall on CPUs 3-10.

Why 3%: three repeats of all eight sweeps at once on CPUs 3-10, with the host's other CPUs loaded, and a fourth inside a full fast gate run, spread by at most 0.17% (shell32; the other binaries 0.03 to 0.11%), and peak RSS by at most 2%. 3% is 17 times that spread. It catches each of the larger batch 5 and 6 steps on its own (+3.5 to +10.8%), and smaller ones once they add up, because the baseline stays fixed until it is rewritten on purpose. See `../../results/speed-profile-1`.

Writing a baseline from finished runs (three fast gate runs, or `speed_guard.py run` jobs laid out as `<dir>/jobs/<binary>/speed/speed.json`):

```sh
python3 benchmarks/replay/fast-gate/speed_guard.py baseline <run 1> <run 2> <run 3> --commit <c> --note "<conditions>"
python3 benchmarks/replay/fast-gate/speed_guard.py compare <fast gate results dir>   # the comparison alone
```

The current baseline is `3a7c67b8` (batch 11 rebaseline track, `../../results/borer-compare-batch11`): the dist build of the final int8 engine merge, three runs two at a time on CPUs 28 and 30; every binary read `same` against the `67ac0b63` baseline (instructions within 0.06%, peak RSS within 4.5%), sweep counts unchanged. Before it: `67ac0b63` (batch 11, floor track: `../../results/speed-batch11-floor`), of the `dist` profile (`build_profile: dist`), with every reference the new build's median: notepad, ntdll and shell32 are all under the `3d3c83b` peak RSS references they had held since batch 9 (notepad 39,304 KiB against 39,460; ntdll 36,364 against 43,812; shell32 57,312 against 60,308), so none is held any more. Before it: `3e0bc53b` (dist, notepad still held), and before that `c780dec` (batch 9, memory track, plain release profile, `../../results/memory-batch9`). The dist build retires 3.0 to 3.4% fewer instructions than the release build of the same source and peaks 5.1 to 6.2 MiB lower. The thresholds are unchanged.

## Outputs

| File | Content |
| --- | --- |
| `fast-gate-summary.md`, `.json` | the one summary. It has the verdict, run conditions (start, end, wall, CPUs, load average at start and end) and per-section row statuses. It says where every cached competitor value came from: per step, the import or run that stored it and when. It also has winner tallies of the non-timing rows now against the baseline, regressions first, every loss, every timing row as not measured, and the correctness facts compared value by value. Further parts are timing-dependent outcomes and per-job CPU and seconds |
| `summary.md`, `summary.json` | the Borer gate's own summary in fast mode |
| `ghidra-compare/summary.md`, `.json` | the Ghidra comparison's summary in fast mode |
| `raw/speed/<binary>.json` | the instruction-count guard's record per binary; the summary's "Speed guard" section compares it with `speed-baseline.json` |
| `raw/competitor-reuse.json.gz` | the proof record: every cache reuse, refusal and store of every job, with every key component's value |
| `raw/...` | the gate's raw results, as `run_gate.sh` writes them |
| `logs/`, `fast-gate-run.json` | per-job logs; conditions and job table |

Row statuses:

| Status | Meaning |
| --- | --- |
| `same` | the values and the winner are unchanged |
| `improved` | cuts's value is better and the winner did not move away from cuts |
| `REGRESSED` | cuts is worse, or the winner moved away from cuts (alone, then tied, then behind). cuts's side is judged first, so a row is `REGRESSED` even when a competitor value moved too (the table says so) |
| `COMPETITOR CHANGED` | cuts is unchanged or better, but a competitor's value differs while its inputs did not: the cache served a different output, or the competitor side is not deterministic. A fault |
| `competitor changed with cuts's sample` | a competitor value of a sampled row (metrics 4 to 6, and the Ghidra rows drawn from the same sample) differs, and cuts's sample or targets for that binary differ from the baseline's. Metric 4 samples entries both tools report and the replay draws from the inventory, so a build that changes discovery changes the competitor's sample too. Not a fault; cuts's own value is still judged |
| `not run: FAST_ONLY`, `not comparable: FAST_ONLY ran a subset` | rows of binaries `FAST_ONLY` left out, and the all-binaries rows of such a run |
| `MISSING`, `new row` | the row is absent now, or absent in the baseline |
| `not measured: fast gate` | a timing or resource row. Its value is not reported |
| `not measured: Ghidra output not cached` | Ghidra rows of a binary whose Ghidra items the cache lacks, for example a build whose sample needs entries Ghidra never exported |

The correctness facts cover:

- every metric 1 count and status;
- the inventory overlap, the sample hash, the target, named function and string;
- every metric 4 aggregate of both tools, branching subset included;
- every replay count;
- the SHA-256 of the set of passing functions, per tool, seed and binary;
- what the native replay set aside because its original run is not reproducible, per seed and binary: the functions, the inputs and which ones, the functions left without an input, and the budget that ended the runs (`instructions` or `cpu-time`). The summary's section "Native replay: original runs set aside" lists them with their reasons;
- the fixture counts;
- every agent-task verdict per mode and tool, every reference check, and whether a one-call answer was truncated or needed a prebuilt index;
- for cuts's metric 2 and 3 routes: whether every trial answered, the line counts, and whether the preview is the whole function;
- the SHA-256 of each native replay sample;
- every non-timing Ghidra comparison value.

A cuts fact that held and no longer does (a verdict or check from true to false, a sweep from complete to anything else) fails the gate even when no row changed. Other cuts fact changes are listed.

## When the fast gate is enough, and when the full timed gate is required

- **Every batch**: the fast gate. It answers whether any correctness row regressed against the baseline cuts, and which rows cuts wins, ties or loses on correctness against Borer and Ghidra.
- **Published speed or RAM claims, and any release**: the full gate. `run_gate.sh` pins every timed process to one CPU, one at a time; `run_ghidra.sh` is the Ghidra comparison's version. They are unchanged by the cache and still run both tools for every timed row. With `COMPETITOR_CACHE` set, `run_gate.sh` takes Borer's outputs from the cache for the non-timing steps (inventory, metric 4, metric 5) and still runs Borer for metric 1 and metric 6, whose rows are Borer's timings. It records those outputs. The next fast gate reuses the metric 1 records and the metric 6 CLI answers. It does not reuse the metric 6 MCP answers: their keys hold the request's position in its session, and the full gate asks each live request six times per session, the fast gate twice. The fast gate never reports a timing. Its cuts processes run on several CPUs at once, so its timings would not be comparable.
- **After a change to the harness code that produces a competitor's output**: the next run refuses the affected cache entries, and the refusal names the changed function. Those competitor outputs are produced again by running the competitor:
  - Borer runs automatically in `reuse` mode;
  - Ghidra must be rerun with `run_ghidra.sh`, then imported with `ghidra_cache.py seed`, because the fast gate never starts Ghidra.

## Determinism

The correctness rows do not depend on how many CPUs or which ones ran them:

- every cuts process of a job runs on that job's CPU;
- the metric 1 sweep uses one worker, as the gate does;
- each job has its own store copy and work directory.

Outputs that depend on time by design are listed in the summary with each occurrence in the run:

- a sweep that exhausts `SWEEP_BUDGET_S`;
- a replay run that ends at its CPU-time or wall limit. With an instruction counter, which the benchmark host has, no run of the corpus does. The original runs of some functions in tar, both gofmt binaries, notepad, ntdll and BootabilityBrain loop on some inputs; each ends at the budget of 8,000,000,000 instructions, the same point in every run and under any load, and is not listed. An original run that ends at the CPU-time or wall limit instead is set aside for every tool and listed. On a host without an instruction counter the budget is 2 s of CPU time and every timeout is listed;
- a one-call answer that still says it is preparing (budget 600 s);
- Ghidra's own decompile timeouts. They are cached as Ghidra recorded them, marked `timing_dependent`, and each one the run reuses is listed. A competitor replay result whose run ended at the CPU-time or wall limit is never stored: it is replayed again in every run.

Until batch 9 the native replay's original runs were not reproducible on BootabilityBrain (13 and 15 of 100 sampled functions per seed) and shell32 (1 and 3): the rows of metric 5 could differ by one function between two runs of the same build. `../../results/replaydet-batch9` has the causes and the proof runs.

Borer prints a per-session request counter in a comment at the end of each MCP answer. The Borer keys include the request's position in its session, so the cached text is exactly what Borer printed there.

## Cost

On `bbf46c8`, with CPUs 3-10 and a 1-minute load average of 9 to 12 from other jobs on the host's other CPUs:

| Run | Cache | Wall |
| --- | --- | --- |
| Proof run (73 jobs, metrics 2 and 3 included) | warm | 158 s |
| First run with only the published batch 6 and ghidra-compare-2 outputs in the cache | also replayed Borer's and Ghidra's texts (3,199 replay results) and recorded Borer's 188 agent-task answers | 351 s |
| Warm run on 4 CPUs (12-15) | warm | 268 s |

A full batch is 8 to 12 hours. The longest jobs are the native replays of BootabilityBrain (about 108 s per seed), of both gofmt binaries and of shell32. The critical path is BootabilityBrain: metric 1 (22 s), the inventory, then the replay.

Since batch 9 (`9697be7`, CPUs 10-17, load average 6 to 14; durations from `/proc/uptime`):

| Run | Cache | Wall |
| --- | --- | --- |
| The harness before the change, same CPUs | warm | 116 s |
| First run with the changed replay harness | Borer's 1,600 replay results refused and replayed once | 165 s |
| Second and third run | warm | 130 s, 130 s |

Every original run of the native replay now executes twice, which is 160 s of job time over the sixteen replay jobs. The replay jobs take 62 s (BootabilityBrain, 73 s before), 56 s (shell32, 49 s before), 52 s (notepad seed 20261119, 26 s before: a `lock cmpxchg` spin runs to the instruction budget four times, 6.8 s each) and 48 s (python3.12, 40 s before). A run that loops ends at the instruction budget and not after 30 s: before the change it ended after 2 s of CPU time, which this section used to describe as 30 s timeouts.

## Seeding the cache from a finished run

Set `CUTS_CHECKOUT` to the checkout containing the benchmark revision history.

```sh
# Borer outputs of a finished Borer gate. The producers are read from the commit the manifest
# records (--git-dir); a --harness-src tree is checked against it. BORER_BIN or --borer must be
# the binary the manifest hashed.
BORER_BIN=~/cuts-bench/peers/borer-v0.3.0/borer \
python3 benchmarks/replay/borer-compare/borer_cache.py seed --cache ~/cuts-bench/competitor-cache \
  --baseline benchmarks/results/borer-compare-batch6 --git-dir "$CUTS_CHECKOUT/.git" \
  [--harness-src ~/cuts-bench/src-bbf46c8] \
  --replay-texts <gate work>/native-replay [--replay-texts <work of another seed>/native-replay] \
  --fixture-work <gate work>/behaviour-replay
# Ghidra outputs of a finished Ghidra comparison: the reuse proof's checks first
# (archives against the published hashes, trees against the archives, corpus, JVM).
python3 benchmarks/replay/ghidra-compare/ghidra_cache.py seed --cache ~/cuts-bench/competitor-cache \
  --results benchmarks/results/ghidra-compare-2 --gate benchmarks/results/ghidra-compare-2/gate-bbf46c8 \
  --git-dir "$CUTS_CHECKOUT/.git" --harness-src git:735a22b \
  --m1-harness-src git:6e65485 --m1-harness-src git:105ab11 --m1-harness-src git:a756b8d --m1-harness-src git:3fa7bdd
```

What a finished gate cannot provide is recorded by the first fast gate, which runs Borer once per missing request in `reuse` mode. Batch 6, for example, stores only the first 300 characters of Borer's agent answers.

Tests:

- `python3 -m unittest test_fast_gate` here: row statuses, timing rows not measured, the fast-mode summary on batch 6, and the speed guard (thresholds, not measured without perf, baselines);
- `test_borer_cache` in `../borer-compare`;
- `test_competitor_cache` in `../competitor-cache`.

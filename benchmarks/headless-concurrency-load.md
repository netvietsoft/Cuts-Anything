# HTTP MCP load and recovery

Sixteen simultaneous sweep clients completed a shared 193-function sweep and recovered identical results after restarting the server. The median sweep rate rose from 24.33 to 27.55 functions per second compared with a single client. At 16 clients, the load generator retried thousands of requests after the server returned a structured `status: busy`.

| Sweep clients | Sweep wall, median | Functions per second | Peak RSS, maximum | Busy responses per trial |
|---|---:|---:|---:|---:|
| 1 | 7.932 s | 24.33 | 14,820 KiB | 0 |
| 16 | 7.006 s | 27.55 | 16,528 KiB | 2,307–2,940 |

Three alternating trials per condition used fresh ext4 stores, WSL2 Linux 6.18.58.1, and an AMD Ryzen 9 9950X3D. The release binary ran with `--jobs 4` on logical CPUs 2, 4, 6, and 8 on separate physical cores. This build supported two active and eight admitted sweep requests with four jobs. The release SHA-256 was `0e29d3cc961e41741c4dc375ba94d5934da61f5cd4d877ff91fb912142474d50`.

The loopback HTTP clients opened persistent connections and started together. Two additional connections handled setup and concurrent warmed reads. Each sweep call requested up to 16 candidates. Clients waited 10–32 ms after a busy response, using their local connection port to stagger retries. The 16-client trials made 27–35 successful slice calls and took 6.937–7.464 s. Sweep wall time ends when every sweep client sees zero pending candidates. Peak RSS covers the initial server process from start through graceful shutdown. Single supplemental runs at 2, 4, and 8 clients took 7.145, 6.905, and 7.230 s, respectively, with zero busy responses. These measurements describe this build, fixture, retry policy, and storage environment.

The 69,864-byte x86-64 ELF contained one entry loop and 192 arithmetic leaf functions. After SIGINT and restart with the same store, a fresh client checked all 193 completed candidates and 12,673 pseudocode instruction starts against LLVM symbol and disassembly output. The normalized digest of coverage, artifact IDs, pseudocode, and ranges matched across all runs, including the supplemental runs.

## Real executables

A separate burst used the installed x86-64 ELF binaries `ls`, `true`, `cat`, and `uname`. The client selected their entry addresses from `readelf -hW`. Sixteen distinct HTTP connections issued four concurrent analysis requests per executable, then four decompilation requests per resulting graph. Requests for each entry agreed on graph and pseudocode artifact IDs. All four entries returned an explicit `partial` status. After SIGINT and restart, a fresh client retrieved identical sampled graph and pseudocode pages using those IDs.

The single analysis burst took 26.2 ms and the decompilation burst took 39.7 ms, with zero busy responses and 15,104 KiB peak initial-server RSS. This test used `--jobs 4` pinned to CPUs 10, 12, 14, and 16. The real-artifact checks cover concurrent entry analysis and page persistence. The synthetic run provides the whole-image throughput and instruction-start checks.

## Configurable sweep workers

With eight slice clients and a separate interactive client, raising the sweep worker limit from two to five cut median sweep time by 58%. Both conditions used `--jobs 6`, a slice budget of 16, and the same 193-function ELF and HTTP driver. Each condition ran three times, alternating order and using fresh ext4 stores pinned to logical CPUs 22, 24, 26, 28, 30, and 0 on separate physical cores. All six runs reproduced the same coverage and artifact digest after restart. No client received a busy response in this test.

| Sweep workers | Sweep wall | Functions per second | Server CPU | Peak RSS | Pinned read p95 |
|---|---:|---:|---:|---:|---:|
| 2 | 6.944 s | 27.80 | 1.13 s | 15.52 MiB | 0.736 ms |
| 5 | 2.917 s | 66.17 | 1.09 s | 17.16 MiB | 0.771 ms |

Sweep wall, CPU, and peak RSS are medians. Pinned read latency pools requests to one warmed function during the sweep. The eight slice clients submitted 33–116 slice calls with two workers and 188–245 with five workers. The historical driver repolls immediately on zero-work slices. The [agent workflow](../docs/agent-workflow.md) describes how to back off in that case. These trials establish the effect of the two tested sweep limits on this fixture.

The tested release SHA-256 was `69e06dc69673072dd270966d629f61fb29e92576a4fb2645776ad5a422ab60bb`. The full trial data and fixture are in `/tmp/cuts-parallel-tuning-4hotya1x` in WSL. To repeat the comparison, use the harness below with executable wrappers that forward all arguments to the same release server and append `--sweep-jobs 2` or `--sweep-jobs 5`. Set `--baseline` and `--current` to those wrappers, `--jobs 6 --agents 8 --cpus 22,24,26,28,30,0`, and use fresh output paths. Compare the eight-client trials.

In a separate recovery test, the harness terminated the five-worker server with SIGKILL after it had reported 25 complete candidates while eight clients were submitting slices. All eight connections were interrupted. After restart all 25 completions remained visible, and the clients finished the same sweep with all 193 candidates and 12,673 instruction starts verified. The artifact and coverage digest matched the uninterrupted runs. The replay left temporary staging files from the interrupted writes. The recovery result is in `/tmp/cuts-mcp-interrupt-vpayso04/result.json`.

## Shared sweep plans

MCP reuses a compact projection of an immutable sweep manifest for slice execution and progress requests. A read still observes result files published by other processes. Six clients each issued 100 progress requests on a 4,001-candidate sweep with no completed results. Three rounds alternated the baseline and the candidate with fresh stores, using the same server settings and CPU affinity as the five-worker trial above. Every response matched the initial progress for its sweep.

| Build | Progress batch wall | Server CPU | Peak RSS | Progress request p95 |
|---|---:|---:|---:|---:|
| Baseline | 0.492 s | 1.10 s | 18.96 MiB | 5.343 ms |
| Shared plan | 0.242 s | 0.18 s | 13.96 MiB | 3.428 ms |

Server CPU and RSS cover the process from startup through shutdown. Batch wall excludes import and preparation. These values use medians for wall, CPU, and RSS and pool request latencies for p95. A separate eight-client replay with 20 ms backoff on zero-work slices finished the 193-function fixture in a median 3.025 s on the baseline and 2.886 s on the candidate, with overlapping trial ranges. Both builds verified all 12,673 instruction starts and returned identical pinned artifacts across the six fresh stores. Two separate MCP server processes also completed a single shared store sweep and verified the same 193 functions after restart.

The candidate release SHA-256 was `75dd1c049422f2eeb3c793a36cef7d2415d0bf9b8e650ff11bda4e66a9698b95`. The benchmark used the baseline from the configurable worker comparison. Results are in `/tmp/cuts-shared-plan-3hbglwlq/results.json` in WSL. To replay, run `python3 /tmp/cuts-sweep-cursor-bench/replay.py BASELINE CURRENT` with the two release executables.

## Replay

The WSL replay harness and fixture generator extend the [earlier HTTP concurrency replay](headless-concurrency.md). The modified client reads the structured result from `run_sweep_slice`. On `status: busy`, it records the elapsed time, sleeps for `0.010 + (local_port % 23) / 1000` seconds, and retries with the same sweep ID. A successful response enters the normal pending-count loop.

```sh
python3 /tmp/cuts-load-nov19/retry.py \
  --baseline /tmp/cuts-load-nov19/cuts-mcp \
  --work /tmp/cuts-load-nov19/replay \
  --output /tmp/cuts-load-nov19/replay.json \
  --rounds 3 --agents 16 --functions 192 --cpus 2,4,6,8
```

The original WSL measurements are in `/tmp/cuts-load-nov19/retried.json`, with the supplemental trials in `/tmp/cuts-load-nov19/knee/results.json`. The real entry check and its report are in `/tmp/cuts-load-nov19/real.py` and `/tmp/cuts-load-nov19/real/report.json`.

## Four-worker default

With `--jobs 4`, three sweep workers finished the 193-function fixture 33% sooner than two. Eight HTTP clients submitted slices of up to 16 while an interactive client read one pinned graph. Each setting ran three times in alternating order using the same release binary, fresh WSL2 ext4 stores, and logical CPUs 22, 24, 26, and 28. No clients received a busy response. All trials reopened the store and verified the same 193 entries, 12,673 instruction starts, and artifact IDs.

| Sweep workers | Median sweep wall | Functions per second | Median server CPU | Median peak RSS | Pinned read p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 2 | 7.355 s | 26.24 | 1.13 s | 15.69 MiB | 0.845 ms |
| 3 | 4.920 s | 39.23 | 1.03 s | 16.61 MiB | 0.799 ms |

The tested server SHA-256 was `e948e21c4248bf35bfe0dc160b34c569c0de32e2686a6227638644933fa4a75f`. The three-worker default reserves one worker for other jobs and still supports explicit overrides. See `/tmp/cuts-fast-20261119/sweep-workers.py` for the WSL replay and `/tmp/cuts-default-sweeps-wbb2lpzk/results.json` for the trials.

### Installed GNU ls

Three alternating rounds compared the previous and updated MCP releases with their default worker limits on the same four logical CPUs and fresh ext4 stores. Eight clients requested slices of up to 32. A ninth client verified a pinned graph page during the sweep. The workload used the stripped `ls` from the [separate function-entry inventory comparison](real-utility-comparison.md).

| Build | Median sweep wall | Median server CPU | Median peak RSS | Pinned read p95 |
| --- | ---: | ---: | ---: | ---: |
| Previous, 2 sweep workers | 17.94 s | 2.73 s | 29.09 MiB | 1.17 ms |
| Updated, 3 sweep workers | 12.46 s | 2.69 s | 33.05 MiB | 1.31 ms |

All six trials returned identical candidate records and graph and decompilation IDs for the 402 candidates. Two completed and 400 reported partial coverage, with zero failed or pending candidates. No clients received a busy response. Wall time ends when the sweep clients see zero pending candidates. Server CPU and RSS cover startup through shutdown. Pinned read latency uses the median of trial p95s. This measures the combined changes to decoder overhead, persistence, MCP read sharing, and the default sweep worker count.

The updated server SHA-256 was `10495a74fc8afdc191314a5f4a7738561a87141f816d86b320fb7d8f4c471953`. The replay and results are in `/tmp/cuts-fast-20261119/ls-parallel.py` and `/tmp/cuts-real-parallel-tmnon9z8/report.json` in WSL.

## Shared pinned page reads

Synchronized bursts with 16 clients read the same pinned page of `libc.so.6`'s `getaddrinfo`. Each trial included 100 bursts per case, and three rounds alternated fresh baseline and candidate servers with four jobs on WSL2 ext4. The driver also ran an eight-client mixed-page case across the libc function and the `ls` entry. Every response matched its expected pinned page.

| Read workload | Baseline median batch wall | Shared reads median batch wall | Baseline request p95 | Shared reads request p95 |
| --- | ---: | ---: | ---: | ---: |
| Same graph page, 16 clients | 0.480 s | 0.319 s | 3.673 ms | 1.968 ms |
| Same pseudocode page, 16 clients | 0.476 s | 0.214 s | 3.273 ms | 1.412 ms |
| Mixed pages, 8 clients | 0.229 s | 0.261 s | | |

The p95 column uses the median of the three per-trial p95s. Shared-page bursts produced zero busy responses with coalescing. The baseline produced 464–508 for graph pages and 256–285 for pseudocode pages. Mixed-page trial ranges overlapped. Whole-server median CPU for all three workloads was 1.84 s before and 1.12 s after. Median peak RSS was 21,344 KiB before and 21,712 KiB after. In free-running trials without synchronized bursts, shared-page wall times overlapped. The server deduplicates work while a read is in flight. Subsequent requests verify their stored pages again.

The driver and raw data are at `/tmp/cuts-mcp-read-sol/burst.py` and `/tmp/cuts-mcp-read-sol/run-5vtpqto4/report.json` in WSL. The free-running trials are in `/tmp/cuts-mcp-read-sol/run-i7e_hgzq/report.json`.

## Decoder and persistence

Sequential decoding can skip overlap lookups once the current address is beyond the decoded ranges. The benchmark timed already-open images with two warmups and 12 timed calls in release builds pinned to logical CPU 28. Five alternating rounds produced byte-identical graph and discovery JSON. An additional AArch64 fixture passed the same equality check without timing.

| Input | Discovery before → after | Graph analysis before → after |
| --- | ---: | ---: |
| 200,001-instruction straight-line ELF | 33.227 → 12.822 ms | 112.836 → 90.273 ms |
| ELF with 8,000 branch diamonds | 4.187 → 2.252 ms | 12.555 → 10.870 ms |
| Installed `ls` | 3.702 → 3.498 ms | 6.88 → 6.72 µs at entry |
| Installed `cat` | 0.511 → 0.466 ms | 7.96 → 7.83 µs at entry |

The persistence writer reuses its pseudocode row buffer and hashes buffered writes. Saving precomputed output for a 1,501-instruction ELF function with 3,017 pseudocode lines took 5.305 ms before and 4.367 ms after. Both builds produced identical file hashes and artifact IDs in seven alternating rounds with 25 timed saves per trial. That run used fresh tmpfs destinations and excludes decode, lifting, and disk latency. The WSL timing files and replay scripts are in `/tmp/cuts-frontier-bench`.

## Packed semantic persistence

The updated build saves each function's IR, SSA, diagnostics and pseudocode in one file. Each pack retains the original manifest and member digests. The comparison ran three alternating pairs on the same installed stripped `ls`, with fresh WSL2 ext4 stores on the Ryzen 9 9950X3D host. Both servers ran on logical CPUs 22, 24, 26, and 28 with four shared workers and three sweep workers. Eight HTTP clients requested slices of up to 32 candidates. A separate client verified a pinned pseudocode page at roughly 5 ms intervals during the sweep.

| Metric | Separate files | Packed |
| --- | ---: | ---: |
| Median sweep wall | 12.11 s | 6.95 s |
| Median server CPU | 3.31 s | 2.21 s |
| Median peak server RSS | 34,132 KiB | 34,260 KiB |
| Pinned pseudocode read p95 | 0.925 ms | 0.917 ms |
| Retained files | 6,615 | 3,222 |
| Allocated regular-file bytes | 104,108,032 | 96,198,656 |
| Logical regular-file bytes | 88,486,967 | 88,524,435 |

Wall time covers the sweep interval. CPU and RSS cover server startup through shutdown. Read latency uses the median of trial p95s. Disk figures count regular files, including the input snapshot, function graphs, sweep results and lookup records. Allocated bytes exclude directories and filesystem metadata. Across six trials, restarted servers returned identical records for all 402 sweep candidates, including 2 complete and 400 partial, the same 242,673 pseudocode lines, and the same exact IR and SSA document bytes for five sampled functions.

The previous and packed releases had SHA-256 digests `10495a74fc8afdc191314a5f4a7738561a87141f816d86b320fb7d8f4c471953` and `dc8c0ab8e61856818562800677a593cb8fa1bd6c7365fc0f3b3c92af8a166a39`. Replay is at `/tmp/cuts-pack-bench-20261119/replay.py` and the WSL results are in `/tmp/cuts-pack-bench-20261119/results-t6imh4wg/report.json`. In a separate check, two independent servers targeting one store simultaneously decompiled the installed libc's `getaddrinfo`. Both returned the same artifact ID and pseudocode page, the store contained one pack, and a third server reopened the same result from disk.

The packed build reopened all 402 artifacts from a store written by the previous build. A separate check reopened both a previously saved loose artifact and a new packed artifact for the same address after restart. The interruption trial sent SIGKILL during an outstanding slice after one result had been saved. The restarted server read the pinned page, saw the one durable result and 401 pending candidates, and finished with identical results. One unpublished sweep staging file remained. The mixed-layout report is in `/tmp/cuts-pack-bench-20261119/results-hw_0lz6e/mixed.json`.

## Packed graph persistence

Graph blocks and their manifest now share one file. Cold writes skip syncing a lookup generation when the locked function has no lookup records. The timed build comparison kept the packed semantic store and used three alternating pairs on the same `ls` input, WSL2 ext4, four shared workers, three sweep workers, and eight HTTP sweep clients. The server ran on logical CPUs 22, 24, 26, and 28. A separate client read a small pinned graph page and a pinned pseudocode page while the sweep ran.

| Metric | Separate graph files | Packed graphs |
| --- | ---: | ---: |
| Median sweep wall | 6.96 s | 5.08 s |
| Median server CPU | 2.74 s | 2.18 s |
| Median peak server RSS | 33,776 KiB | 33,948 KiB |
| Pinned graph read p95 | 0.823 ms | 0.792 ms |
| Pinned pseudocode read p95 | 0.962 ms | 0.910 ms |
| Retained files | 3,222 | 2,418 |
| Allocated regular-file bytes | 96,198,656 | 93,265,920 |
| Logical regular-file bytes | 88,524,435 | 88,507,805 |

CPU and RSS cover server startup through shutdown. Read latency uses the median of trial p95s. Reopened stores reproduced the same results for all 402 candidates, including 2 complete and 400 partial. The replay compared all 11,861 graph blocks, 54,645 graph instructions, 242,673 pseudocode lines and 804 IR and SSA documents. An independent PE32+ check at `version.dll` entry `0x180001430` reproduced the graph and semantic IDs and pinned pages. Its graph covers 32 blocks and 125 instructions.

The previous and updated server SHA-256 digests were `dc8c0ab8e61856818562800677a593cb8fa1bd6c7365fc0f3b3c92af8a166a39` and `d101ac84f4d992ab37ae42d596fe822c3d356b1e62d61b010a4dcd9840aae27e`. The driver and measurements are at `/tmp/cuts-graph-pack-bench-20261119/replay.py` and `/tmp/cuts-graph-pack-bench-20261119/results-mwr4s2kz/report.json` in WSL.

The new release reopened the baseline store and read both graph layouts at the same address after restart. An independent disk check verified every block checksum across all 403 graph generations, including the extra graph used by the read probe. Building the native reference index from either store produced the same 13,729 records and byte-identical output. A forced interruption recovered two persisted results and 400 pending candidates, then reproduced the uninterrupted results. A separate test let two independent MCP servers analyze the installed libc's `getaddrinfo` concurrently in one store. They returned identical pinned pages and left one graph pack. A third server reopened it from disk.

## Batched sweep results

Three alternating trials per build swept the installed stripped `ls` from fresh WSL2 ext4 stores on the Ryzen 9 9950X3D host. The server used four jobs, three sweep workers, and logical CPUs 22, 24, 26, and 28. Eight HTTP clients requested up to 32 candidates per slice. A separate client verified pinned graph and pseudocode pages during the sweep. The v13 run used 13 result files for the 402 candidates.

| Metric | v12 per-result files | v13 batched results |
| --- | ---: | ---: |
| Median sweep wall | 4.863 s | 4.043 s |
| Median server CPU | 2.19 s | 1.95 s |
| Median peak server RSS | 34,496 KiB | 31,084 KiB |
| Pinned graph read p95 | 0.792 ms | 0.819 ms |
| Pinned pseudocode read p95 | 0.922 ms | 0.900 ms |
| Retained files | 2,418 | 2,029 |
| Allocated regular-file bytes | 93,265,920 | 91,774,976 |
| Logical regular-file bytes | 88,507,805 | 88,510,522 |

Wall time covers the sweep. CPU and peak RSS cover startup through shutdown. Read latencies are medians of the trial p95s. The two profiles produce separate sweep IDs. All six reopened stores agreed on candidate records, statuses, graph and semantic IDs, 11,861 blocks, 54,645 instructions, 242,673 pseudocode lines, and all 804 IR and SSA documents. The status counts were two complete and 400 partial, with zero failed or unsupported. The reference indexes built from the two profiles contained the same 13,729 byte-identical reference records and all 402 graph pins.

The new server reopened the completed v12 store and resumed a separate v12 sweep after the old server committed 32 results. A v13 server interrupted with SIGKILL during a 32-candidate slice reopened the preceding committed row and finished the other 401 candidates with identical output. Two independent v13 servers sharing a store published 210 and 192 results respectively, with all 402 verified after reopening. A native Windows smoke test used `where.exe` and read back 32 results from one batch with a 440-character full path.

The timed MCP builds had SHA-256 digests `f528d285c95584f214198d5b2fb9e6009783dd296e56f67288ebdef21c9de729` and `c31ceb3a43bac8e59e25d578fdb13473574708532ec7fbfab2aa1826162f8785`. The WSL replay, reference check, and full report are in `/tmp/cuts-sweep-batch-bench-20261119`, with trial data in `results-7bu9fk2s/report.json`.

## Faster durable sweeps

The writer commits each semantic pack before publishing its advisory cache pointer and skips the additional directory flush for that pointer. IR and SSA writers share one buffer for their full-file and page hashes. The lifters decode fixed-width instruction records into stack buffers. Progress and slice execution scan result filenames without building the candidate-to-file mapping required for paged reads.

Five alternating pairs per installed ELF ran on WSL2 Linux 6.18.58.1 and a Ryzen 9 9950X3D using release Rust 1.100.0 builds, warm page caches, and fresh ext4 stores. Each server used four workers on logical CPUs 22, 24, 26, and 28, with three sweep workers. Eight HTTP MCP clients ran slices of up to 32 candidates, with the driver pinned to CPU 30. Values are medians. Sweep CPU uses process accounting for the sweep interval. Peak server RSS uses GNU time from startup through the subsequent read phase and shutdown.

| Fixture | Sweep wall before → after | Sweep CPU before → after | Peak RSS before → after |
| --- | ---: | ---: | ---: |
| `ls`, 402 candidates | 3.967 → 3.319 s | 1.28 → 1.31 s | 29.46 → 28.46 MiB |
| `cat`, 137 candidates | 1.537 → 1.346 s | 0.43 → 0.43 s | 24.27 → 24.04 MiB |

Every run produced the same candidate records, unexplored ranges, and graph and pseudocode artifact IDs for its input, with zero busy or failed responses. Both fixtures had two complete candidates. `ls` had 400 partial results and `cat` had 135. Eight-client pinned pseudocode p95 was 0.754 → 0.768 ms on `ls` and 0.828 → 0.741 ms on `cat`. Mixed-page p95 moved in opposite directions on the two binaries.

A separate process interruption trial killed the server during a slice after one result had committed. The reopened store found 401 pending candidates. It reproduced the uninterrupted baseline's 402 artifacts, 11,861 blocks, 54,645 instructions, 242,673 pseudocode lines, and all 804 IR and SSA documents. Two independent servers also saved the same pinned semantic artifact for libc's `getaddrinfo`. A third server reopened the pinned page after removal of the advisory cache pointer, then rebuilt the pointer via an unpinned decompilation. The WSL checks are `interruption.py` and `cache_recovery.py` in `/tmp/cuts-nov19-speed-bench`.

The baseline server SHA-256 was `b0a476674b1d86a75efedda68ae9ccca51666c08e4c61ec245eef24e26260667` and the final server SHA-256 was `ccb99b1700c3e5c64f267f46b4e57b4dd5d3fe4a3adfeeed4c896c1dbe58f218`. Input digests were `2726eb35864608ff34969fbf45ef4afcbba95eefed5ce5653c9c0124c4cd26cf` for `ls` and `0d5c6788b9e87eb2f6672ae7dd1fb1fc9e4d13b930d988f28e4c040ff5b79c19` for `cat`. The WSL replay driver is `/tmp/cuts-nov19-speed-bench/bench.py` and the report is in `run-kh5tfw8b/report.json` in the same directory.

```sh
python3 /tmp/cuts-nov19-speed-bench/bench.py \
  --baseline /tmp/cuts-speed-baseline-20261119/cuts-mcp \
  --candidate /tmp/cuts-speed-final-20261119/cuts-mcp \
  --images /bin/ls /bin/cat --rounds 5 --sweep-jobs 3 \
  --server-cpus 22,24,26,28 --driver-cpus 30
```

### Progress on a populated sweep

Six HTTP clients each requested progress 100 times on a 20,000-candidate ELF sweep. The driver seeded 624 valid batch files carrying 19,968 synthetic unsupported rows and left 32 candidates pending. Five alternating pairs used the same baseline and final releases on WSL2 ext4. Servers used logical CPUs 10, 12, 14, and 16. The driver used CPU 18. The workload measures progress polling on an already populated store.

Median batch wall fell from 0.266 to 0.173 s, and the median of trial p95s fell from 2.79 to 2.04 ms. Median server CPU, including setup and shutdown, fell from 0.61 to 0.48 s. Median lifetime peak RSS rose from 26.07 to 29.60 MiB, with overlapping trial ranges. All progress and sampled page digests matched. Each trial also verified that one new result published by a second MCP server was immediately visible to the first server.

The WSL replay is `taskset -c 18 python3 /tmp/cuts-sweep-status-scan.py BASELINE CURRENT 10,12,14,16 5`. The raw timings and digest checks are in `/tmp/cuts-sweep-status-scan-j8f62ddu/report.json`.

## Unix decompilation lookup hints

The semantic writer commits each graph and decompilation pack before publishing the advisory hint. New Unix hints store the digest in a compact symlink target, which removes one file sync per saved semantic artifact. Existing regular hints take precedence. An older server can still read a pinned artifact and can republish a regular hint on a subsequent decompilation.

Five alternating pairs per fixture compared release builds on WSL2 Linux 6.18.58.1, an AMD Ryzen 9 9950X3D, and fresh ext4 stores. Each server used four job slots and three sweep workers on CPUs 12, 14, 16, and 18. Eight HTTP MCP clients requested slices of up to 32 candidates. The client driver ran on CPU 20. Wall and CPU cover the sweep interval, and peak RSS covers the server lifetime including the read phase. Values are medians.

| Fixture | Candidates | Sweep wall before → after | Sweep CPU before → after | Peak RSS before → after |
| --- | ---: | ---: | ---: | ---: |
| `ls` | 402 | 3.471 → 2.896 s | 1.35 → 1.30 s | 28.46 → 29.75 MiB |
| `cat` | 137 | 1.346 → 1.095 s | 0.42 → 0.38 s | 22.33 → 23.42 MiB |

All 20 runs matched the expected coverage, unexplored ranges, artifact IDs, and sampled pinned pages for their fixture. No sweep request returned busy. The `ls` runs returned 13 complete and 389 partial candidates. The `cat` runs returned three complete and 134 partial. Both had zero failed and pending candidates at the end. Median pinned pseudocode p95 changed from 0.847 to 0.930 ms for `ls` and 0.934 to 0.840 ms for `cat` during the eight-client read phase.

A separate `ls` trial killed the server with SIGKILL during a slice. The restarted server observed 401 pending candidates and resumed the sweep. Its coverage, 402 graph and decompilation IDs, 54,645 decoded instructions, 237,152 pseudocode lines, and 804 IR and SSA documents matched the uninterrupted baseline. Two independent servers also published the same pinned pack for libc's `getaddrinfo`. A server using the earlier build reopened that pack. The updated build reused its regular hint, then reconstructed the compact hint after removal of both hints.

The baseline server SHA-256 was `042eec55c9b3a12ace328ff839f8ae813e220381f57475aa600f333b51707874` and the updated server SHA-256 was `48b3f81f80e26a0d30617248b5994f963a80bf70493618c18d7d79bcd2f1859e`. The installed ELF SHA-256 values are listed in the earlier durable sweep comparison. The WSL trial report is `/tmp/cuts-nov19-speed-bench/run-xp5bwsri/report.json`, with interruption evidence at `/tmp/results-3up13yjo/recovery.json`. The timing harness is `/tmp/cuts-nov19-speed-bench/bench.py`.

## Verified warm artifact reads

The updated build reuses decoded manifest indexes when the current pack has identical manifest bytes and payload length. It still verifies blocks, pseudocode chunks, and IR and SSA pages on each read. MCP computes the escaped result size from the compact JSON it already generates for the text block.

Five alternating pairs of fresh WSL2 ext4 stores compared release builds on a Ryzen 9 9950X3D. The server ran with four job slots on logical CPUs 12, 14, 16, and 18. Eight independent HTTP client processes on CPUs 20, 22, 24, 26, 28, and 30 made 256 requests each per workload. The inputs were the GNU `ls` entry, libc's `getaddrinfo`, and a generated branch-heavy ELF function, with 4, 467, and 1,025 graph blocks. Stable reads repeated distinct request keys, nearby reads varied offsets in local ranges, and mixed reads rotated artifacts and views. The other workloads isolate graph pages or semantic pages. Setup and equality checks were outside the timed request phases.

| Warm read workload | Median wall before → after | Median server CPU before → after | Median request p95 before → after |
| --- | ---: | ---: | ---: |
| Stable keys | 0.256 → 0.229 s | 0.73 → 0.56 s | 1.137 → 0.953 ms |
| Nearby offsets | 0.272 → 0.221 s | 0.70 → 0.54 s | 1.113 → 0.944 ms |
| Mixed artifacts and views | 0.212 → 0.184 s | 0.64 → 0.50 s | 1.176 → 0.989 ms |
| Graph pages | 0.406 → 0.286 s | 1.09 → 0.64 s | 1.682 → 1.229 ms |
| Pseudocode, IR, and SSA pages | 0.179 → 0.160 s | 0.55 → 0.45 s | 0.896 → 0.830 ms |

Median server lifetime peak RSS, including setup, was 26,916 → 25,684 KiB. Tail latency varied across trials. No timed request returned busy. All ten runs matched the same structured responses across 5,463 distinct page requests per run and verified complete graph, pseudocode, IR, and SSA pagination. Reanalysis with lower limits published a second generation while the original pins still returned their original pages. After warming each cache, live changes to manifest and payload bytes produced explicit integrity errors for the affected reads, including when file modification times were restored. Unaffected neighboring pages and restored data remained readable.

A separate run opened a baseline store containing Windows `version.dll` at PE32+ entry `0x180001430`. Four HTTP clients reproduced all 89 pages for its 32 graph blocks, 125 instructions, 417 pseudocode lines, and complete saved IR and SSA.

The baseline server SHA-256 was `48b3f81f80e26a0d30617248b5994f963a80bf70493618c18d7d79bcd2f1859e`, and the updated server SHA-256 was `2902fb88a2893698b2600afe2ce3c3cde9c9f1b1a98a41569e7c5d1db8e73c1e`. The WSL report is `/tmp/cuts-packed-read-oracle-NOV19/run-g9r7x0ht/report.json`. The driver is `/tmp/cuts-packed-read-oracle-NOV19/replay_process.py` with options `--baseline BASELINE --candidate CURRENT --rounds 5 --calls 256`.

## Cached sweep inventory pages

The server reuses a parsed native sweep inventory after rereading the manifest and comparing its current bytes with the validated copy. The single retained entry has a 12 MiB budget for encoded and decoded allocations. Candidate pages continue to read the current result records, including results published by other processes.

Six HTTP MCP clients each read 100 pages per view with a limit of 16 rows. Three alternating pairs per input used fresh WSL2 ext4 stores on the Ryzen 9 9950X3D host. The server used four jobs on logical CPUs 12, 14, 16, and 18. The driver ran on CPUs 22 and 24. The table shows trial medians.

| Input and view | Batch wall before → after | Server CPU before → after | Request p95 before → after |
| --- | ---: | ---: | ---: |
| Installed libc, 3,826 candidates | 0.59 → 0.20 s | 1.27 → 0.23 s | 6.79 → 3.25 ms |
| Installed libc, 3,430 unexplored ranges | 0.57 → 0.20 s | 1.21 → 0.20 s | 6.68 → 2.91 ms |
| Synthetic ELF, 20,000 candidates | 2.47 → 0.22 s | 5.03 → 0.40 s | 31.41 → 3.02 ms |
| Synthetic ELF, empty unexplored ranges | 2.43 → 0.15 s | 4.92 → 0.28 s | 30.68 → 2.51 ms |

Median peak RSS across setup and reads was 24,964 → 22,364 KiB for libc and 49,024 → 44,188 KiB for the synthetic ELF. Across all 12 trials, the complete inventory digests matched. A second server published a pinned result that both builds observed immediately and reopened after restart. The libc and synthetic ELF digests were `755a371e86cc9f564ab54f66140747700fb0a103f698f659f2060f707897e09a` and `a36f2e9afc02cf3732649fdcb0b181f2c76c47f332dff8504147afc56a7d4545`. The WSL driver is `/tmp/cuts-native-sweep-page-replay.py` and the raw report is `/tmp/cuts-sweep-page-replay-l203rj4y/report.json`.

## Native SSA construction and complete sweeps

SSA stores block state as contiguous definition IDs in sorted variable order and reuses a buffer for writes that become visible together. The isolated benchmark lifts each input once, then measures SSA construction and disposal. Seven alternating release pairs ran on logical CPU 26 with 20 warm-ups and 400 timed iterations per trial for libc, or 300 for the generated function. The full SSA debug representation matched byte for byte for both inputs.

| Function | Blocks | Instructions | Definitions | Median SSA time before → after |
| --- | ---: | ---: | ---: | ---: |
| libc `getaddrinfo` at `0x15aa20` | 467 | 1,851 | 7,256 | 2.247 → 1.551 ms |
| Generated ELF with 512 branch diamonds and 15 registers | 1,537 | 2,561 | 10,768 | 4.952 → 2.682 ms |

Five alternating complete sweep pairs used eight MCP clients, three sweep workers, and four shared worker slots on CPUs 2, 4, 6, and 8. Each trial used a fresh ext4 store and slices of up to 32 candidates. Coverage and pinned artifact IDs matched, including 13 complete and 389 partial candidates for `ls` and three complete and 134 partial for `cat`. Both inputs finished with zero failed, unsupported, or pending candidates.

| Input | Median sweep wall before → after | Median server CPU before → after | Median peak RSS through sweep before → after |
| --- | ---: | ---: | ---: |
| GNU `ls` | 2.939 → 2.895 s | 1.40 → 1.48 s | 30,792 → 31,392 KiB |
| GNU `cat` | 1.084 → 1.050 s | 0.38 → 0.41 s | 23,176 → 23,276 KiB |

The sweep timings overlap across trials. The larger gains apply to SSA construction and repeated inventory reads. Both workloads used builds `e176da73a6ddbf1a9020215138e3239a127f7a4c3220da55c209b8e3c3d90459` and `48546120ce1162b719b7b3abec86fd0fe11d99968f79ea9f21b72a569f78a439`. The isolated driver, assembly, and results are under `/tmp/cuts-next-perf-baseline`. The sweep report is `/tmp/cuts-next-perf-sweeps/run-4wsr8j7w/report.json` and its driver is `/tmp/cuts-nov19-speed-bench/bench.py`.


## Parallel sweeps of stripped Go binaries

Three alternating pairs on the same Ryzen 9 9950X3D WSL2 host swept the 3,228-function Linux x86-64 `gofmt` from fresh ext4 stores. Two HTTP MCP servers shared each store and ran on CPUs 2/4/6/8 and 10/12/14/16. Each slice requested up to 32 candidates. Each server reserved one shared worker for other requests. There were as many independent slice clients as sweep workers. Results are trial medians.

| Server settings | Clients across both servers | Sweep wall | Server CPU | Higher of the two server peak RSS values |
| --- | ---: | ---: | ---: | ---: |
| `--jobs 4 --sweep-jobs 3` | 6 | 11.002 s | 9.83 s | 28,904 KiB |
| `--jobs 7 --sweep-jobs 6` | 12 | 9.732 s | 11.10 s | 38,116 KiB |

All six runs completed without busy replies or failed, unsupported, or pending candidates. Every result row and all 6,456 graph and semantic packs were byte-identical. The higher-concurrency wall times ranged from 6.239 to 9.803 s. CPU time covers both servers during the sweep. Peak RSS is sampled at sweep completion. The measured Cuts Anything MCP SHA-256 was `8ea5dc6a8de4cf46371f3de11a9f055dd13caf3851538ed16f95fb48e6c60ca7`.

A separate three-pair test isolated semantic pack writing with two servers and eight total clients, using the same native IR v11 on both builds. Concrete JSON writers and direct writes of completed pseudocode chunks preserved all 6,456 pack bytes. Wall time was 10.783 → 11.115 s, CPU was 9.86 → 9.74 s, and the median of the higher per-server RSS values was 30,804 → 29,392 KiB. Trial wall times overlapped. This test did not establish a cold sweep speedup from the writer changes. The WSL reports `go-tuning-report.json` and `go-perf-report.json` are in `/tmp/cuts-x86-vectors-20261119`.


The final release ran the 12-client setup in 6.791 s in a separate replay. It reopened the first page of every Cuts Anything artifact after restart with the source and snapshot moved aside. All 3,228 Go graph and semantic pack pairs matched the earlier v22 run byte for byte. Twelve clients also read the saved pages from one restarted server. The replay client supported bounded retries for MCP backpressure. No retries were needed in the recorded run. The replay report is `/tmp/cuts-go-runtime-20261119/go-sweep-kxvc2xwx/report.json`.

## Buffered native graph reads

Graph pages and full graph loads use one buffered file reader across adjacent blocks. Single-block reads use the same direct read path without allocating a prefetch buffer. Each requested block retains its length bound, digest check, and address validation. A modified block in a prefetched region is rejected when requested. Unaffected pages remain readable.

Five alternating pairs ran eight independent HTTP MCP clients with 128 requests per client per page size. Each workload used varying pinned offsets into `getaddrinfo` (467 blocks) and a generated function (1,025 blocks). One server ran with four jobs on CPUs 12/14/16/18 and the client processes shared CPUs 20/22/24/26/28/30. Both builds produced identical structured pages. The corruption checks ran outside the timed interval. Wall time is the median of whole batches. Request p95 and server CPU are medians across trial values.

| Requested blocks per page | Batch wall before → after | Server CPU before → after | Request p95 before → after |
| --- | ---: | ---: | ---: |
| 1 | 0.0960 → 0.0967 s | 0.24 → 0.23 s | 1.054 → 0.980 ms |
| 8 | 0.1287 → 0.1319 s | 0.34 → 0.36 s | 1.358 → 1.429 ms |
| 16 | 0.1907 → 0.1581 s | 0.50 → 0.45 s | 1.783 → 1.682 ms |

For 16-block requests, the median peak server RSS was 26,296 → 27,604 KiB including setup. A separate whole-graph test rebuilt the stripped `gofmt` reference index in seven alternating pairs on logical CPU 10 using a warm OS cache and the same verified store. Median wall time fell from 0.243 to 0.212 s and CPU time fell from 0.22 to 0.19 s. Both builds returned the same index ID with 3,228 graphs, 291,180 instructions, and 57,509 references.

MCP SHA-256 was `8ea5dc6a8de4cf46371f3de11a9f055dd13caf3851538ed16f95fb48e6c60ca7` before and `01fb4428003415ed46fdf31bc4e04e4cd63993e43af0c244d9114b207b00d2e9` after. The WSL `graph-paired-9dcy7_ui/report.json` and `xref-ship-times/reports.json` are under `/tmp/cuts-x86-vectors-20261119`.


## Local reservations for concurrent sweep claims

A native sweep runner reserves candidates already selected by other requests in the same process. An independent runner or process still uses the on-disk claims. Workers check for newly completed rows before starting analysis. They release their file locks and local reservations when they exit the slice.

Three alternating pairs per filesystem ran the 3,228-function `gofmt` sweep. Twelve HTTP clients used two server processes with `--jobs 7 --sweep-jobs 6` per server and requested slices of up to 32 candidates. The servers ran on CPUs 2/4/6/8 and 10/12/14/16 on a Ryzen 9 9950X3D WSL2 host. Every run used a fresh store, and both filesystems used the same source and options. CPU and wall cover the sweep interval. The RSS column is the median of the higher server peak at sweep completion.

| Store | Median wall before → after | Median CPU before → after | Peak RSS before → after |
| --- | ---: | ---: | ---: |
| ext4 | 7.562 → 6.696 s | 11.23 → 10.44 s | 39,108 → 37,260 KiB |
| tmpfs | 0.590 → 0.603 s | 3.23 → 3.38 s | 38,996 → 39,664 KiB |

Ext4 wall times ranged from 6.785 to 10.105 s before and 6.381 to 6.740 s after. All twelve runs produced identical result rows and 6,456 byte-identical graph and semantic packs. Every sweep finished with zero failed, unsupported, pending, or busy responses.

For recovery, the driver suspended one server while it held 47 verified OS locks across four live slice requests. A second process published 32 other candidates while those locks were held. After the driver killed the suspended server, independent clients finished the sweep. The resulting rows and packs matched the uninterrupted reference byte for byte. A restarted server reopened 102 pinned pages, including those for all 47 interrupted claims, after the input and its captured snapshot were moved away.

The baseline MCP SHA-256 was `01fb4428003415ed46fdf31bc4e04e4cd63993e43af0c244d9114b207b00d2e9`, and the updated SHA-256 was `f55fa5f089924b315f47a194cdc771c9ad417408ec16e2d0d8d991b34095ceb1`. The WSL `claim_benchmark.py`, `claims-benchmark.json`, `recovery.py`, and `sweep-recovery-ruu7bhml/report.json` are under `/tmp/cuts-delay-import-20261119`.


## x86 lifting dispatch and register names

The scalar lifter dispatches to the vector lifter only for relevant mnemonics. It uses fixed register names instead of formatting and lowercasing each operand. Seven alternating pairs compared the same native IR v12 with and without these two changes, using logical CPU 10 on the Ryzen 9 9950X3D WSL2 host. The harness loaded and decoded each input graph outside timing, then measured lifting and disposal with 20 warm-up iterations. Both builds emitted byte-identical complete IR representations.

| Workload | Instructions | Median lifting time before → after |
| --- | ---: | ---: |
| 32 stripped `gofmt` functions | 5,619 | 1.528 → 1.319 ms |
| glibc `getaddrinfo` | 1,851 | 0.428 → 0.386 ms |

A separate same-profile replay ran three alternating pairs on each filesystem with two server processes, 12 HTTP MCP clients, and the unchanged v22 plan for all 3,228 stripped `gofmt` functions. All 6,456 packs and all result rows were byte-identical. Median wall and CPU on ext4 were 8.670 → 6.336 s and 11.65 → 10.92 s. The ext4 trial wall ranges overlapped. On tmpfs the medians were 0.691 → 0.702 s and 3.97 → 4.11 s. Peak RSS for the larger of the two servers was 37,112 → 37,972 KiB on ext4 and 40,300 → 38,120 KiB on tmpfs.

The isolated harness and raw timings are in `/tmp/cuts-x86-bitmul-20261119/lift_measure.rs`, `lift_compare.py`, and `lift-performance.json`. The full-sweep replay uses `performance.py` with report `v22-performance.json` in the same directory.


## Go call evidence sweeps

The v24 runner shares one bounded Go argument-liveness index across slices opened from the same verified image. Each slice uses its own file handle. Call SSA binds possible Go argument registers already tracked by the function, so the calling convention alone does not introduce new variables.

Three alternating pairs per filesystem ran v23 and v24 on stripped Linux amd64 `gofmt` using 12 HTTP clients and two servers on CPUs 2/4/6/8 and 10/12/14/16. Each server used `--jobs 7 --sweep-jobs 6`. Both profiles used 3,228 candidates, 293 complete and 2,935 partial. All result rows matched after removing versioned artifact IDs, and the 6,456 graph and semantic packs were byte-identical across repetitions of each build. No slices returned busy replies. The separate [instruction comparison](native-call-abi.md#go-register-abi-evidence) verified the same code and statuses and counted both Go call summary classes.

| Store | Median wall v23 → v24 | Median server CPU v23 → v24 | Higher server peak RSS v23 → v24 |
| --- | ---: | ---: | ---: |
| ext4 | 7.312 → 6.719 s | 11.26 → 10.58 s | 38,072 → 37,668 KiB |
| tmpfs | 0.627 → 0.572 s | 3.26 → 3.24 s | 38,832 → 39,604 KiB |

Wall and CPU cover the sweep interval. RSS is the median of the larger peak per pair of servers. Ext4 wall ranged from 6.809 to 10.207 s in v23 and from 6.519 to 6.739 s in v24. These are timings for the whole change and include output generation and filesystem writes. They do not isolate the metadata cache. The benchmark used release MCP SHA-256 values `4864bffaecd6e0b26bd7d90196f203a6a2bb342db5b851abb5e987eb21af72a5` and `c1bdbdb743b0f1d07b07cec4b116388248ed4c27a8beff2a2d93afcf6bb1e3a1`. The driver `final_go_perf.py` and report `go-final-performance.json` are under `/tmp/cuts-go-abi-20261119` in WSL.

## Warm pinned pseudocode pages

The reader caches decoded chunks and each requested row's encoded length. A cache hit requires the same bytes from the current pack. The cache retains up to 24 chunks and 2 MiB of encoded bytes plus decoded rows.

Five alternating pairs ran with six HTTP clients and 2,304 requests per page size. The workload used the `ls` entry and libc `getaddrinfo`, varying pinned offsets and repeating them across clients. Each server used four jobs on CPUs 18 and 20. The driver used CPUs 24 and 26 on the same WSL2 host. Every run returned identical pins and complete structured and text replies. A byte modification with restored file size and modification time failed verification, and the restored bytes produced the original reply.

| Lines requested | Median wall before → after | Median server CPU | Median request p95 |
| ---: | ---: | ---: | ---: |
| 4 | 0.648 → 0.627 s | 0.62 → 0.54 s | 2.747 → 2.811 ms |
| 16 | 0.727 → 0.664 s | 0.69 → 0.57 s | 3.009 → 2.898 ms |
| 64 | 1.013 → 1.078 s | 0.87 → 0.86 s | 4.467 → 5.039 ms |

The 64-line trial ranges overlap in all three metrics. Median peak server RSS was 23,084 → 23,296 KiB. A separate three-pair scan requested 16 lines from each of 3,228 distinct `gofmt` chunks with fresh servers and no decoded chunk reuse. Median CPU was 1.00 → 1.01 s, wall was 1.082 → 1.057 s, and peak RSS was 14,388 → 16,704 KiB. Replies matched in every run.

The baseline and candidate MCP SHA-256 values were `f1cae16588a43d1b488fd57660f42ccf0ffc45e6983a1b773d0f40823b7c605a` and `550a502cbb7fac37a53eb58eed8d07a95e0de3496d5db8f12c8eb1c183003924`. The WSL reports are `/tmp/cuts-line-cache-oracle-fmndzehy/report.json` and `/tmp/cuts-line-cache-cold-zv8rbx5r/report.json`. The drivers are `/tmp/cuts-line-cache-oracle.py` and `/tmp/cuts-line-cache-cold-check.py`.

## Warm sweep graph reuse

The sweep consumes the verified graph manifest and open pack handle from cache selection. It checks the same per-block digests and load limits. The separate selection and load steps previously reopened the pack and read the manifest again.

Twelve HTTP clients across two servers replayed `gofmt` with fresh result batches and previously saved graph packs. One configuration had all 3,228 semantic packs available. The other rebuilt every semantic pack. Both servers used `--jobs 7 --sweep-jobs 6` on CPUs 2/4/6/8 and 10/12/14/16. Three alternating pairs per configuration and filesystem finished with identical result rows, 293 complete and 2,935 partial, and byte-identical final graph and semantic packs. All runs had zero failures and busy replies.

| Saved packs | Store | Median wall before → after | Median server CPU |
| --- | --- | ---: | ---: |
| Graph and semantic | ext4 | 0.279 → 0.322 s | 1.11 → 1.22 s |
| Graph and semantic | tmpfs | 0.206 → 0.193 s | 0.94 → 0.83 s |
| Graph only | ext4 | 3.667 → 3.716 s | 5.03 → 4.95 s |
| Graph only | tmpfs | 0.497 → 0.495 s | 2.91 → 2.81 s |

Five extra graph-and-semantic ext4 pairs with copied packs measured 0.310 → 0.274 s wall and 1.05 → 1.02 s CPU. Linux process IO counters showed 49,926 → 43,436 read syscalls, approximately two reads removed per saved graph. Three more pairs reading the same immutable pack inodes through hard links measured 0.299 → 0.282 s wall, 1.04 → 1.03 s CPU, and 49,892 → 43,462 read syscalls. Both controls recorded zero physical read bytes during the timed intervals. Wall time varied across ext4 series.

The baseline and candidate MCP SHA-256 values were `f1cae16588a43d1b488fd57660f42ccf0ffc45e6983a1b773d0f40823b7c605a` and `d1c152ad98249707a6283d7cf079062927e3796e41cb4406a04f91f37121a1b6`. The WSL report, repeat measurements and drivers are under `/tmp/cuts-warm-graph-20261119`.

## Native pseudocode rendering allocations

The renderer reuses the statement and inferred stack access vectors across instructions in each block. Seven alternating pairs on logical CPU 18 measured rendering only, after decoding and lifting the graphs. Both builds produced identical full render outputs, including instruction provenance, coverage, and diagnostics.

| Workload | Instructions | Median render time before → after | Median bytes requested from allocator per render |
| --- | ---: | ---: | ---: |
| 32 stripped `gofmt` functions | 5,619 | 7.877 → 7.235 ms | 11,789,017 → 10,735,193 |
| libc `getaddrinfo` | 1,851 | 3.212 → 3.098 ms | 6,388,794 → 6,072,698 |

A crafted case exercised no-op, unknown, stack-access, and multi-statement effects and produced identical lines and diagnostics. Five whole sweep pairs on tmpfs used six HTTP clients against one server with `--jobs 4 --sweep-jobs 3`. The server used CPUs 18 and 20 and the driver used 24 and 26. All 804 graph and semantic packs for `ls` and all 274 for `cat` were byte-identical. Median wall and server CPU for `ls` were 0.363 → 0.368 s and 0.57 → 0.56 s. For `cat` they were 0.104 → 0.103 s and 0.09 → 0.09 s. Whole sweep timings overlapped.

The renderer candidate MCP SHA-256 was `c0648b4d192f60234cee7e5280940c16e0aaf8b49e7bfaf3c655815eb621f838`. The WSL render measurements and pack checks are under `/tmp/cuts-render-scratch-20261119`, and the sweep report is `/dev/shm/cuts-render-scratch-ab/run-pgoifqc3/report.json`.

## Cold durable sweeps on ext4

A file sync probe measured a fresh 3,228-function stripped `gofmt` sweep with ten clients across two servers. The 7.743-second run had 14.49 accumulated worker seconds in 3,228 graph file syncs, 16.10 seconds in 3,228 semantic file syncs, 30.68 seconds in 6,559 directory syncs, and 0.48 seconds in 101 result-file syncs. The sums overlap across workers. Three paired trials replacing only regular graph, semantic, and result file `fsync` with `fdatasync` in the probe gave 7.642 → 7.917 s median wall and 11.42 → 11.49 s CPU. The shipping path retains both payload and directory flushes. [Linux file and directory sync semantics](https://man7.org/linux/man-pages/man2/fdatasync.2.html)

Nine uninstrumented runs used a fresh WSL2 ext4 store per run and the same stripped input. The servers used CPUs 2/4/6/8 and 10/12/14/16. The driver used 22/28. The configured number of sweep clients matched the worker count, with one additional heavy worker on each server and slices of up to 32 candidates. Each configuration ran three times in interleaved order. All 3,228 result rows matched exactly across runs, with 293 complete, 2,935 partial, and zero failures or busy replies.

| Sweep clients across two servers | Per-server flags | Median wall | Median CPU | Higher server peak RSS |
| ---: | --- | ---: | ---: | ---: |
| 10 | `--jobs 6 --sweep-jobs 5` | 7.529 s | 10.39 s | 36,524 KiB |
| 16 | `--jobs 9 --sweep-jobs 8` | 5.623 s | 10.49 s | 43,832 KiB |
| 24 | `--jobs 13 --sweep-jobs 12` | 4.328 s | 11.04 s | 53,616 KiB |

The wall ranges were 7.352–7.928 s, 5.337–9.848 s, and 4.307–4.384 s. CPU sums both server processes during the sweep. RSS is the trial median of the larger server peak at completion.

In two pairs on the renderer build, each server also serviced a client fetching the same pinned eight-line page at up to 50 Hz while the sweep ran. One identical target was seeded before timing in each fresh store. The 10-sweep-client runs finished in 12.187–12.365 s and served 2,369 reads. The 24-sweep-client runs finished in 3.965–4.169 s and served 789 reads. Median trial p95 was 1.324 → 3.396 ms. There were no busy replies and every interactive reply matched the pin. All four runs returned the same 3,228 rows and 6,456 byte-identical packs. After restarting both servers with the source and snapshot offline, 24 clients reopened all 3,228 first pages with zero busy replies.

The uninstrumented tuning build was `d1c152ad98249707a6283d7cf079062927e3796e41cb4406a04f91f37121a1b6`. The input SHA-256 was `518f96ddcc5d9457808450135942fbe61b72aadfea5b0bb99ade8739f9e0e243`. The profiler, timed runs, mixed-load pack hashes, and offline check are under `/tmp/cuts-cold-sweep-20261119` in WSL.

## Native Windows semantic pack hints

Windows can publish an advisory hard link to an already-flushed semantic pack. It obtains the candidate digest from a bounded manifest read and verifies the canonical artifact, graph pin, semantic profile, and payload. Existing regular and symlink hints retain precedence. The fallback writes a regular hint when hard-link publication is denied or unsupported. Older builds can read pinned packs directly and may rebuild an advisory hint when using an unpinned workflow.

Three alternating pairs ran on native Windows and NTFS using the same stripped Windows amd64 `gofmt`. Each run used ten HTTP clients across two MCP servers with `--jobs 6 --sweep-jobs 5` and slices of up to 32 candidates. The fresh-store series builds both packs per function. The seeded series started new processes with the graph and semantic packs already present and new claims and result batches. CPU sums user and kernel time across both servers during the sweep. Working set is the larger lifetime peak per pair of servers, sampled at sweep completion.

| Store state | Median wall before → after | Median server CPU | Median slice p95 | Higher server peak working set |
| --- | ---: | ---: | ---: | ---: |
| Fresh | 8.801 → 5.468 s | 22.234 → 20.109 s | 964 → 636 ms | 27.125 → 27.090 MiB |
| Packs seeded | 5.303 → 3.573 s | 7.750 → 7.078 s | 565 → 427 ms | 25.481 → 26.266 MiB |

Cold wall ranged from 8.432 to 8.807 s before and from 5.408 to 5.770 s after. The seeded ranges overlapped. All 3,311 result rows matched across trials. The first cold and seeded pair verified all 6,622 graph and semantic pack SHA-256s. The Windows tests covered malformed hints, regular hint precedence, denied hard links, simultaneous writers, and canonical pack verification. A separate delay-import fixture check verified that the new hint and canonical pack reference the same NTFS file and that both builds reopened all 50 saved pseudocode lines from each other's stores without the original input or snapshot.

The input SHA-256 was `671468c576a187c00e61f5b17b7ac721b99f5319c43e7bbaec23ba2bb6b00c01`. The baseline and candidate MCP SHA-256 values were `dfb52dd0c5ebd8b7675f76a71dbd1c1cf56221a3f6cfa4adee10ebe7a557ebb2` and `5b7f908aca6569ded7dcb7b9c38773d79a0d69d4c8c06e3968f478a386797021`. Raw timings and the native harness are in `%TEMP%\zw-win-hint`. The cross-version check is in `%TEMP%\zw-ntfs-resource`.

## Packaged Linux sweep recovery

Two extracted `0.1.0-beta.1` Linux MCP servers ran the same v28 sweep of a stripped AArch64 `gofmt` on WSL2 ext4. Each server used four pinned logical CPUs, `--jobs 9 --sweep-jobs 8` and slices of up to 32 candidates. Six interactive clients fetched pre-pinned graph, pseudocode, and IR pages from one server alongside 16 sweep clients. In the recovery run, the other server was suspended while it owned 32 confirmed file locks. The live server published 16 independent candidates. The suspended server was killed, its active request disconnected, and the OS released all 32 locks. A replacement server joined the survivor and finished the sweep.

| Run | Sweep phase wall time | Successful interactive reads | Interactive p95 | Busy replies |
| --- | ---: | ---: | ---: | ---: |
| Uninterrupted | 4.821 s | 2,688 | 1.764 ms | 0 |
| Stop and resume | 5.456 s | 3,045 | 1.756 ms | 0 |

The recovery wall time includes the pause and restart. All 3,181 result rows and all 6,362 graph and semantic pack SHA-256 values matched. Every first pseudocode page reopened with both the original binary and captured snapshot offline. This paired run verified process interruption and restart on one fixture.

The ZIP SHA-256 was `26d494d25a78b72c77a8d447e52f610d70c260f35824b3ab3d40ba906ec1600f`, the extracted server SHA-256 was `27f1e32e0e88b3b5786debce5cb6ab8a64e2dfa1b8c89eb03b48dfffdbcc9fc6`, and the input SHA-256 was `40e4f006b0a87e478583b2248ccfabffa63ad97f0ba1885ea3ccff95059e8900`. The report is at `/tmp/cuts-beta-recovery-asty_n0x/report.json` in WSL.

## Packaged beta.2 mixed-client soaks

Each run verified the beta.2 archive digest and executed its extracted MCP server. Clients overlapped pinned reads and durable sweep work on ordinary local artifacts. The three runs exercised different workloads and ran in overlapping time windows on the same Ryzen 9 9950X3D host. All three timed workloads saw zero busy replies and zero unexpected request failures.

| Workload | Duration | Checked pinned reads | Published sweep rows | Read p95 | Peak server memory |
| --- | ---: | ---: | ---: | --- | ---: |
| Linux native, three stripped ELFs | 180.219 s | 44,069 | 791,190 across 354 plans | 4.374 ms | 105,752 KiB RSS |
| Linux managed, JMOD and Wasm, with DEX pins | 180.215 s | 78,101 | 51,052 new JVM and Wasm rows | 1.363 ms JVM, 1.272 ms Wasm | 36,332 KiB RSS |
| Windows native, real PE DLLs | 185 s | 17,343 | 10,148 | 24.69 → 24.01 ms, first and last 30 s | 46.57 MiB working set |

The Linux native server used CPUs 2/4/6/8, seven shared workers, six sweep workers, and eight independent clients rotating 48 pinned graph, pseudocode, IR, and data-reference queries. The inputs were the installed GNU `ls` and x86-64 and AArch64 builds of `gofmt`. The first completed plans built the remaining uncached artifacts for 6,705 distinct candidates. Later plans reused those artifacts and published fresh result batches. Every result batch passed its digest check, and every plan for a given input produced identical rows. A restarted server reopened all 48 sampled queries and reported zero pending rows on all 354 plans with all originals and captured inputs offline. First-minute read p95 was 3.385 ms and last-minute p95 was 5.051 ms. Sampled RSS rose from 23,548 KiB after seeding to 102,260 KiB at the end. Server CPU during the run was 282.17 s. Its final descriptor count was 11. The RSS series rose during this run, so the measurements establish a peak for this interval. The log, samples, and report are in `/tmp/cuts-beta2-native-soak-63w4oqq4` in WSL.

The Linux managed server used CPUs 20/22/24/26. Six pinned-read clients overlapped two JVM JMOD sweep clients and one Wasm client, which prepared distinct benign modules using custom sections. Of 79,835 successful measured calls, 78,101 were pinned reads. It published 31,212 JVM rows and 19,840 Wasm rows during the run. Three plans had 2,611 pending rows at the timed stop, with zero failed rows. Server CPU was 75.54 s, RSS rose from 16,936 to 35,244 KiB, and the descriptor count returned to 11. With originals and 4,148 snapshots offline, a fresh process reproduced progress and result pages for all 63 plans and unchanged hashes across 138,865 retained files and symlink targets. Further offline audits verified every stored result batch and reproduced 961 sampled pseudocode pins, including all 15 complete DEX pins. Reports are under `/tmp/cuts-beta2-managed-soak-adh96krv` in WSL.

The Windows server used CPUs 12/14/16/18, four shared jobs, and three sweep workers. Four sweep clients and four pinned readers overlapped work on PE DLLs. Working set increased from 35.79 MiB at 30 s to 36.74 MiB at 180 s. A separate utility sweep pass used the same four logical CPUs during the first part of the sustained run. A restarted server verified all 10,148 committed DLL rows and reopened four sampled real pins with their originals and snapshots offline. The utility pass also finished all 25 plans, verified 12,126 rows including the owned fixture, and reopened four sampled ELF and PE pins offline. In a separate bounded ten-client replay, seven busy replies were retried and all 160 expected result rows were committed exactly once. Logs are under `%TEMP%\cuts-beta2-windows-verify`.

## In-flight IR and data-reference reads

The candidate shares one immutable HTTP tool router and coalesces concurrent reads of identical pinned IR, SSA, and function data-reference pages. Requests use the full artifact and page coordinates, including document kind. Three alternating pairs compared the packaged beta.2 server with the candidate on WSL2 ext4, with server affinity on CPUs 2/4/6/8 and no writers. Both read an existing stripped x86-64 `gofmt` store. Each trial issued 48 synchronized groups per workload. The shared IR group requested the same 64 KiB byte page with 16 clients. The shared data group queried the same 16-block reference page with 16 clients. The distinct workload used eight different IR and SSA slices. Every successful result matched the same serial response on both builds.

| Request workload | Median server CPU per trial, beta.2 → candidate | Median group p95, beta.2 → candidate | Busy across all trials, beta.2 → candidate |
| --- | ---: | ---: | ---: |
| Shared IR page | 0.36 → 0.31 s | 12.31 → 11.77 ms | 5 → 0 |
| Shared data-reference page | 0.30 → 0.22 s | 8.91 → 10.02 ms | 0 → 0 |
| Distinct IR and SSA slices | 0.12 → 0.12 s | 4.50 → 4.84 ms | 0 → 0 |

Group p95 ranges overlapped for all three workloads. Median process peak RSS through all three workloads was 18,312 → 16,932 KiB. A separate packaged-baseline and candidate probe used installed GNU `sha256sum` and exactly matched 108 replies per build, covering diagnostics, IR and SSA, differing offsets, data references, and duplicates. The candidate SHA-256 was `17b9b5e76910ed22bb3a003693a0b88de5e7382b309e9c413a196040f18ad09e`. The paired report is in `/tmp/cuts-read-sharing-n9wuh87s` in WSL.

## Paging several native sweep plans

The candidate keeps up to eight recently used decoded inventories under one 12 MiB cache budget, including encoded bytes and decoded allocations. Each lookup reads the current file and compares its bytes. Identical sweep settings can produce the same sweep ID across images, so the cache matches both the binary ID and the sweep ID. Published result batches are still read separately from the inventory.

Six alternating pairs ran on the same warm WSL2 ext4 store on a Ryzen 9 9950X3D with kernel `6.18.58.1`. The inputs were installed OpenSSL and Python 3 and a stripped x86-64 `gofmt`. The three plans had identical sweep settings, distinct binary IDs, and 3,642, 4,096, and 3,229 candidates, respectively. Sixteen rows had been published for each plan. The server used four jobs on CPUs 12/14/16/18, and request drivers used CPUs 10/11. Single-session runs requested eight rows at a time, issuing 360 requests per tool for grouped runs and 360 for alternating runs. The concurrent run issued 720 mixed requests through six independent clients. The table shows medians of trial summaries.

| Workload | Request p50, prior → candidate | Request p95, prior → candidate | Server CPU per trial, prior → candidate |
| --- | ---: | ---: | ---: |
| Alternating candidate pages | 1.847 → 0.536 ms | 2.951 → 0.709 ms | 0.695 → 0.145 s |
| Alternating executable ranges | 1.834 → 0.472 ms | 2.930 → 0.566 ms | 0.680 → 0.125 s |
| Alternating integrity pages | 1.880 → 0.529 ms | 2.950 → 0.651 ms | 0.690 → 0.140 s |
| Concurrent mixed | 4.029 → 1.423 ms | 5.679 → 2.690 ms | 1.115 → 0.240 s |

All 34,560 timed tool replies and all 288 warmup replies matched. Mixed trial wall time was 0.516 → 0.194 s and median process peak RSS was 30,442 → 22,728 KiB. Idle RSS after the cache warmup was 17,506 → 18,504 KiB. Grouped request p50 stayed between 0.47 and 0.55 ms. Grouped range p95 rose from 0.582 to 0.630 ms, and grouped range wall time rose from 0.178 to 0.208 s. The measurements cover paging saved sweep data.

In a separate recovery check, six clients returned 180 exact replies from two binaries sharing one sweep ID. A separate CLI process published two rows per plan after the server had cached both inventories. The new rows appeared on the next request. An incomplete manifest copy returned errors in all three page tools while the other binary's reads succeeded, and restoring the original bytes restored the exact replies. A fresh process reopened all six saved pages with both original and captured inputs offline. The Windows and Linux test suites also passed, including budget and eviction checks.

The prior and candidate MCP SHA-256 values were `17b9b5e76910ed22bb3a003693a0b88de5e7382b309e9c413a196040f18ad09e` and `52a45b1056144e52c6d7109f88fe6a2e21815884ecd4bedd4c7ecc3afd59acd7`. The timing report is `/tmp/cuts-manifest-lru-ab/trials.jsonl` and the recovery report is `/tmp/cuts-sweep-inventory-integrity-b74mlotk/report.json` in WSL.

### Native allocator diagnostic

A separate WSL2 run used the prior MCP build, glibc 2.39, copied saved native packs, and six sweep clients on four pinned server cores. This workload repeatedly published plans with cached graph and semantic artifacts and no concurrent pinned readers. The first 129 plan IDs and counts matched between the default run and an experimental two-arena allocator run, covering 288,315 rows. Fifteen seconds after the workloads stopped, RSS was 48,408 KiB by default and 30,288 KiB with two arenas. Anonymous RSS was 34,948 and 16,784 KiB, respectively. Both measured 11 descriptors, three threads, and zero swap. The timed runs took 97.12 and 109.54 server CPU seconds for 132 and 129 plans, respectively. On the matched 126 plans after the first three, median three-plan cycle time was 0.976 and 1.077 s.

After 66 plans in a separate default-allocator run, a diagnostic idle `malloc_trim(0)` returned 20,252 KiB of anonymous resident memory. At the same instant, glibc's in-use allocations stayed at 6,502,896 bytes. This reproducer confirms allocator retention in the warm sweep workload. The share of resident growth attributable to allocator retention in the longer mixed-read soak remains unmeasured. The allocation controls and idle trim were applied in scratch processes. The traces are under `/tmp/cuts-rss-ab-va17edpz` and `/tmp/cuts-rss-ab-z2tzcc8_/default_trim` in WSL.

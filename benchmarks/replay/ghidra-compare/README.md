# cuts versus Borer versus Ghidra

Measures cuts against Ghidra's decompiler on the Borer gate's eight real binaries, with the gate's method (`../borer-compare`, batch 4 results in `../../results/borer-compare-batch4`): the same targets, samples, seeds, oracle and rules. cuts and Borer are measured again through the same sandbox and wrapper as Ghidra, on the same CPU. The scripts are Python 3 standard library, bash and two Ghidra scripts in Java. They download nothing.

Results of the first run (cuts batch 4): `../../results/ghidra-compare-1`. Second run (cuts int6 at bbf46c8, against that build's own gate run): `../../results/ghidra-compare-2`.

## Running it against another cuts build

`GC_GATE` names the Borer gate results of the build under test (`run_gate.sh` with the same `CUTS_BIN`); targets, samples, inventories, metric 4 texts and agent-task verdicts come from there. `GC_GATE_LABEL` and `GC_CUTS_COMMIT` label it. `GC_TEXTS_FROM=` (empty) makes the replay capture cuts's and Borer's texts itself. `GC_PREVIOUS` adds a table against an earlier comparison to `summary.md`.

Ghidra's measurements do not depend on the cuts build. `compare.py reuse` takes over Ghidra's whole-binary runs with default and speed-tuned analysis (and the saved default projects) from an earlier comparison (`GC_REUSE_OUT`, `GC_REUSE_WORK`) only after proving the same inputs and configuration: the corpus SHA-256s recorded then; the Ghidra zip and JDK hashes recorded then and published; the installed Ghidra and JDK trees equal to those archives file by file; the recorded JVM arguments, heap sizes and analyzer lists equal to this harness's; and each reused run's recorded process argv equal to the argv this harness builds now. Any failed check stops it, and nothing is copied (`raw/reuse.json`). `texts_identical` then compares Ghidra's texts exported again from the saved projects with the earlier export, record by record (`raw/ghidra-texts-identical.json`). Every other Ghidra step is run again.

## Competitor-output cache and the fast gate

`ghidra_cache.py` stores Ghidra's raw outputs once, in the competitor-output cache ([`../competitor-cache/README.md`](../competitor-cache/README.md)). It stores the Ghidra comparison's Borer record too. Four kinds of output are cached:

- the whole-binary counts with default analysis (`ghidra_m1.counts`: functions, decompiled, timeouts, failures);
- the text and sidecar of every exported entry, plus the inventory (`ghidra_texts`);
- the agent-task entries (`ghidra_m6`);
- Borer's sandboxed index record (`peers_m1.borer`).

Ghidra's identity in every key is the verified install:

- the zip and JDK tarball SHA-256;
- the content hash of the installed `ghidra_12.2_PUBLIC/` and `jdk/` trees.

The rest of each key is:

- the corpus SHA-256;
- the step and item;
- the settings: for the whole-binary run, the exact process argv this harness builds (`whole_argv`) with heap and JVM arguments; for texts and agent tasks, the saved project those runs produce, plus the address delta, task argument, reference target and reference string;
- for a text, its list context. `ZwBench.java list` decompiles the whole address list in one transaction, and it creates a function at every entry Ghidra has none at. A text therefore depends on the earlier entries of the same list that the saved project lacked: a call to one prints as `FUN_<b>` instead of `func_0x<b>`, and its signature applies. The key holds those entries (`list_contexts`). A build whose sample adds such an entry before an address refuses that address's text;
- the producer: the ZwBench.java methods (every overload), the fields they read and the Python functions that produce the output. For the counts this includes the helpers that format them (`mapJson`, `q`, `hex`, `trim`, `clock`).

The Ghidra texts that are a time limit's outcome are not Ghidra's output. In ghidra-compare-2 there is one, a decompile of `pe-x64-notepad.exe` 0x140013154 that ran 31.5 s against the 30 s default. They are cached, because the fast gate never runs Ghidra. Each is marked `timing_dependent`, and the fast gate lists it among the timing-dependent outcomes of its run.

`ghidra_cache.py seed` imports a finished comparison and refuses on any failed check. Its checks are:

- the reuse proof's checks: archives equal to the published hashes, trees equal to the archives file by file, corpus, JVM arguments, heap;
- the Borer hash;
- for the texts, that the stored file keeps the list's order and that every entry Ghidra created a function at is one its inventory lacks. Otherwise the list context does not describe the run, and none of that binary's texts is seeded.

The harnesses are named `git:<commit>` with `--git-dir`, so the producers are read from the commits themselves. A plain directory is accepted too, and the report lists it as unverified.

The whole-binary runs that ghidra-compare-2 reused do not record which ZwBench.java revision ran them. Their counts are seeded only because the counting methods (`run`, `decompileAll`, `decompile`, `status`, ...) hash identically in every revision from 6e65485 to 3fa7bdd and in this checkout. The cold agent answers that the same process prints are not cached: only timing rows read them.

The fast gate (`../fast_gate.sh`) materializes these files per binary (`ghidra_cache.py materialize`). It then runs `compare.py quality`, the three-tool native replay, and `summarize.py` with `GC_FAST=1`. In fast mode every wall, CPU, RSS, disk and latency row is `not measured: fast gate`. Ghidra's agent-task verdicts are the cached verdicts, because ghidra-compare-2 stored only the first 400 characters of Ghidra's replies. If a run stores the full replies as `raw/ghidra-m6/<binary>.replies.json.gz`, `seed` imports them and the fast gate judges them again with the current judge code. Changing `step_ghidra_agent` to store them changes the producer. That refuses the old entries, as it should.

Published speed and RAM numbers still need `run_ghidra.sh` with every timed step.

## Ghidra under test

| | |
|---|---|
| Release | Ghidra 12.2 PUBLIC, build 20261016, the latest release on github.com/NationalSecurityAgency/ghidra/releases |
| Zip | `ghidra_12.2_PUBLIC_20261016.zip`, SHA-256 `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67`. That is the value the release notes publish, and the GitHub asset digest. `compare.py setup` checks it again |
| Source | https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip |
| Java | Ghidra 12.2 requires Java 25. Temurin 25.0.5.1+2, SHA-256 `760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0`, which matches Adoptium's published `.sha256.txt` |
| Tree | `$GHIDRA_ROOT` (default `~/cuts-bench/peers/ghidra-official`): `ghidra_12.2_PUBLIC/` and `jdk/jdk-25.0.5.1+2/`, both extracted from the verified archives |

The 12.1.4 tree another agent fetched (`peers/rbinmcp/bin/ghidra_12.1.4_PUBLIC`) is not used. Its zip is not on the machine, so the tree cannot be checked against the published hash, and 12.2 is newer.

## Configuration, chosen in Ghidra's favour

- **Launch.** The JVM is started the way `support/analyzeHeadless` starts it: `ghidra.Ghidra ghidra.app.util.headless.AnalyzeHeadless`, with the `launch.properties` VM arguments and analyzeHeadless's `-XX:ParallelGCThreads=2 -XX:CICompilerCount=2 -Djava.awt.headless=true`. The launcher script is skipped. `launch.sh` would first start three short JVMs (LaunchSupport) to find the JDK and read `launch.properties`, so skipping it only removes time from Ghidra's rows.
- **Heap.** `-Xmx4G` for inputs under 3 MiB and `-Xmx8G` for the others. The analyzeHeadless default is 2G. The heap per binary is recorded in `manifest.json`.
- **Analysis.**
  - *Default:* analyzeHeadless with Ghidra's default auto-analysis. Quality rows use this configuration.
  - *Speed-tuned:* the same run with these analyzers off (`ZwOptions.java` pre-script): Decompiler Parameter ID, WindowsResourceReference, Function ID, Embedded Media, Stack, ASCII Strings, Scalar Operand References, Variadic Function Signature Override, Condense Filler Bytes, and Create Address Tables - One Time. None of them is needed to find function bodies, call targets, switch tables or types for the decompiler.
  - *Fast* (review rerun, `compare.py ghidra_fast`): the tuned set plus Decompiler Switch Analysis. On python3.12 that analyzer alone took 4,618 of 4,847 s of analysis; without it the listing lacks the switch flow it would add, but the decompiler still recovers jump tables while decompiling.

  The whole-binary speed rows take the fastest of the three configurations; their note lists all three CPU times and the function counts of the run used.
- **One-request processes.** The first answer, the warm CLI read and the agent-task CLI rows add `-XX:TieredStopAtLevel=1` (client JIT only): 6.0 s to 3.7 s per process on one CPU. `-XX:+UseSerialGC` and `-Xshare:auto` changed nothing measurable. Long runs and the live process keep the default JIT.
- **Decompiler.** DecompInterface with the program's default options (`grabFromProgram`), simplification style `decompile`, the default per-function timeout (30 s). A timeout counts as a failure and is reported in its own column.
- **Durable store.** Ghidra's own project database, saved after analysis. Retained disk is the project directory. Ghidra keeps no decompiled C in it, so the exported C (gzip JSON lines) is reported beside it.

## Sandbox and measurement

Every measured process of all three tools runs as:

```
taskset -c $GC_CPU bwrap <sandbox> /usr/bin/time -f '%e %U %S %M' -o /out/tmp/<file> <tool argv>
```

- **Sandbox** (`ghidra_adapter.sandbox`, the peer benchmark's): `--unshare-all` without `--share-net` (no network), read-only `/usr` and corpus (`/corpus`), the tool's files read-only (`/ghidra`, `/scripts`, `/zw`, `/borer`), one private writable directory (`/out`), a tmpfs `/tmp` and a cleared environment.
- **Where GNU time runs.** It sits inside the sandbox, directly above the tool. Under `--unshare-pid` bwrap's pid-1 helper reaps the tool, so a GNU time outside bwrap sees none of its CPU time or memory. The first trial read 0.0 s CPU and 2 MiB for a 250 s Ghidra run.
- **Peak memory** is the larger of two figures. GNU time's `%M` is the largest single process. A 10 ms sampler sums the resident size of every process in the sandbox. Ghidra runs a JVM and a native `decompile` process side by side, so `%M` alone would report only the larger of the two. cuts and Borer are measured the same way.
- **Pinning.** Everything is pinned to CPU 28 (`GC_CPU`). The host was shared with other agents on other CPUs. Each timing is repeated `GC_ROUNDS` = 3 times (one extra unrecorded warm-up for the first-answer and warm-read routes) and the median is reported. CPU time and peak RSS are steadier than wall time.

## Steps (`run_ghidra.sh [step ...]`, implemented in `compare.py`)

| Step | What runs | Output under `GC_OUT/raw` |
|---|---|---|
| `setup` | copies the Ghidra scripts to `GC_WORK/scripts`, checks both archive hashes, records tool hashes and conditions | `../manifest.json` |
| `ghidra_m1` | per binary, one process with default analysis: `-import`, auto-analysis, then `ZwBench.java all`, which first answers the six agent tasks for the gate's target (the cold route of metrics 2 and 6, with a timestamp, CPU and RSS after each) and then decompiles every non-external function. The project is saved, then the function inventory is exported | `ghidra-m1/<bin>.default.json` |
| `ghidra_tuned` | the same with the speed-tuned analyzers, without the cold answers | `ghidra-m1/<bin>.tuned.json` |
| `ghidra_texts` | `ZwBench.java list` on the saved project (read-only): Ghidra's C and a sidecar for every entry of the metric 4 sample and both metric 5 samples. Where Ghidra has no function at an entry, the export creates one, as a user would, in a transaction that is never saved, and records `created` | `ghidra-texts/<bin>.json.gz`, `<bin>.inventory.json.gz` |
| `quality` | metric 4 on the gate's 200 entries; Ghidra's C parsed by `m4_quality.analyze_ghidra`, cuts's and Borer's batch 4 texts re-parsed by the same code | `m4-quality/<bin>.json` |
| `replay` | metric 5: `native-replay/replay.py` with Ghidra as a third tool, both seeds (20261119, 20261120), 100 functions each | `m5-native-seed<seed>/<bin>.json` |
| `ghidra_first` | metric 2, Ghidra's fastest cold route: `-import -noanalysis -readOnly` and `ZwBench.java one <target>` (create the function, decompile it) | `ghidra-m2/<bin>.json` |
| `ghidra_warm` | metric 3: a new analyzeHeadless process on the saved project (`-process -noanalysis -readOnly`, decompile the target), then a long-lived analyzeHeadless process running `ZwBench.java serve` (one request per stdin line) for live reads | `ghidra-m3/<bin>.json` |
| `ghidra_agent` | metric 6: each task as one warm CLI process and as live requests; the cold answer comes from `ghidra_m1`; every answer judged by the gate's rules and `reference.py` | `ghidra-m6/<bin>.json` |
| `peers_m1`, `peers_first`, `peers_warm`, `peers_agent` | cuts (`import`, `sweep-prepare`, `sweep-run --all --workers 1`; one-call `decompile`, `find-function`, ...; `cuts-mcp`) and Borer (`index`, `decompile`, ...; Borer MCP) through the identical wrapper | `peers-m*/<bin>.json` |
| `summarize` | `summary.md` and `summary.json`: one table per axis, the winner of every row, the rows Ghidra wins | |

In the committed results under `benchmarks/results`, the pseudocode and disassembly texts of the proprietary inputs (notepad, ntdll, shell32, BootabilityBrain) are removed or redacted and kept in a private archive; see `../../results/RIGHTS-AUDIT.md`. Every count, timing and verdict stays.

Addresses: Ghidra loads a position-independent ELF (tar, python3.12) at 0x100000, not at the link address 0 that the gate, cuts and Borer use. Every address passed to Ghidra is shifted by that difference and every address Ghidra returns is shifted back (`compare.expected_delta`, checked by `ghidra_delta` against the function listings).

## What each metric means for Ghidra

- **1 whole binary.** Functions found: Ghidra's non-external functions, thunks included. Decompiled: functions whose decompilation completed. Timeouts and failures are counted separately and never dropped.
- **2 first answer.** The full C of the gate's fixed function, cold, in one process. There are two routes:
  - without auto-analysis: `import -noanalysis`, create the function and decompile it;
  - with default auto-analysis: read from the metric 1 process.

  The second route's CPU and RSS are what that process had used when the answer was printed.
- **3 warm read.** Ghidra keeps no decompiled C in its project. A warm read therefore re-decompiles the function from the saved, analysed project, in a fresh process (CLI) or in a process that stays alive (live).
- **6 agent tasks.** All six tasks are measured three ways:
  - one analyzeHeadless process with `ZwBench.java query` (CLI warm);
  - live requests to one process;
  - cold, from the metric 1 process.

  The answers are judged as for cuts and Borer:
  - find by name: the symbol-table address is listed;
  - find by address: the sampled function start is returned;
  - decompile: complete C;
  - xrefs, callers and find by string: `reference.py`'s third-party disassembly and image metadata, with the gate's judge functions.

  cuts's and Borer's correctness are the batch 4 verdicts for the same builds. Their timings are re-measured here.
- **4 and 5.** These follow the gate's definitions. Ghidra's own markers of code it could not express are `halt_baddata()`, `halt_unimplemented()` and `UNRECOVERED_JUMPTABLE`. Native replay compiles Ghidra's C against `native-replay/shims/ghidra.h` with the sidecar's facts; the rules are listed in `../native-replay/README.md`.

## Limits

- One run of each whole-binary configuration per binary (not three).
- The review rerun (fast configuration, first answer, warm and agent rows, texts, quality, replay) ran on CPU 29; the first run, including all cuts and Borer timings, on CPU 28 (same host and CPU model).
- The Ghidra cold rows of metrics 2 (with analysis) and 6 are read inside the metric 1 process. They are one measurement each, not a median. Their CPU counts the JVM and the decompiler processes alive at the answer, so it is a lower bound. Their wall time and RSS are exact.
- The whole-binary Ghidra runs use GNU time's 10 ms resolution. They took minutes, and `timer.py` was added for the short processes afterwards.
- Live rows are timed by the Python driver (`perf_counter` around each request), not inside the sandbox. Pin the driver to idle CPUs: in ghidra-compare-2 a driver on CPUs another job kept busy added about 4 ms to every cuts and Borer live reply (those rows were rerun with the driver on idle CPUs).
- Ghidra's live process reads one request per stdin line. cuts's and Borer's live servers answer full JSON-RPC MCP requests, so the live rows do not use the same transport.
- cuts and Borer agent-task correctness is taken from the batch 4 gate, not judged again. Their outputs are deterministic for the same build and input.

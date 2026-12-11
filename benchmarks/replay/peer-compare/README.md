# cuts versus Borer and every built peer

Measures cuts, Borer v0.3.0 and every peer tool that has an adapter in [`adapters/`](adapters/README.md) and a built `bin/` under `/root/cuts-bench/peers/<tool>/`, on the eight corpus binaries of [`../borer-compare/corpus.json`](../borer-compare/corpus.json), with the method of [`../borer-compare`](../borer-compare/README.md) and through one sandbox wrapper for every tool.

Results: `benchmarks/results/peer-compare-2` (cuts `bbf46c8`; the first run, `peer-compare-1`, with the measurement defects `peer-compare-2/NOTES.md` lists).

## Run it

Inside WSL as root (the peer directories are under `/root`), from any directory:

```sh
bash benchmarks/replay/peer-compare/run_peers.sh                      # everything: prepare, run, judge, quality, replay, summarize
bash benchmarks/replay/peer-compare/run_peers.sh --tools cuts,borer,sleuthre --binaries elf-x64-tar
python3 benchmarks/replay/peer-compare/summarize.py                   # tables only, from the raw results
cp -r /root/cuts-bench/results/peers-1 benchmarks/results/peer-compare-<n>
```

### cuts only (a batch)

The competitors do not change between cuts batches, so a batch reruns cuts alone and rescoring is cheap:

```sh
export COMPETITOR_CACHE=/root/cuts-bench/competitor-cache-units CUTS_SRC=/root/cuts-bench/src-<commit>
PEERS_OUT=<new results dir> PEER_CPU=11 python3 peers.py run --cuts-only --binaries pe-x64-notepad.exe,elf-x64-tar,macho-arm64-gofmt,elf-a64-gofmt,pe-x64-ntdll.dll
PEERS_OUT=<same> PEER_CPU=2 python3 peers.py run --cuts-only --binaries elf-x64-python3.12     # one run per lane CPU:
PEERS_OUT=<same> PEER_CPU=1 python3 peers.py run --cuts-only --binaries macho-arm64-BootabilityBrain
PEERS_OUT=<same> PEER_CPU=0 python3 peers.py run --cuts-only --binaries pe-x64-shell32.dll
PEERS_OUT=<same> python3 summarize.py
```

`<new results dir>` needs `targets.json`, `samples.json` and `raw/inventory/` (`peers.py prepare`, or copied from the last run). Every competitor unit comes from the unit cache ([`../competitor-cache/README.md`](../competitor-cache/README.md)); if one is missing, nothing runs and each missing unit is named with the key components that differ. cuts must run on the CPU the competitors' units of that binary ran on, because cost rows rank only within one CPU. `PEERS_M5=0` skips replay there; `peers.py replay --binaries <b>` then scores it on any CPU. A full run records every finished competitor unit in the cache; `peers.py seed` imports a published run; `peers.py rerun-step` reruns one step after an adapter fix.

A finished tool/binary pair is not rerun; `--force` reruns it. The full run on one CPU takes many hours, because several peers re-analyse the whole binary on every call. For a long run, copy the three benchmark directories (`borer-compare`, `native-replay`, `peer-compare`) and `include/` to ext4 first, because every unit is a fresh Python process that re-imports the code.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PEERS_OUT` | `/root/cuts-bench/results/peers-1` | results |
| `PEERS_WORK` | `/root/cuts-bench/work/peers-1` | cuts stores, Borer state, replay scratch |
| `PEER_CPU` | `11` | the one logical CPU every measured process is pinned to |
| `PEER_REPEAT` | `3` | repetitions behind every median |
| `UNIT_TIMEOUT_S` | `1800` | limit for each of a tool/binary pair's two child processes |
| `SWEEP_BUDGET_S` | `540` | whole-binary budget per repetition, passed to every adapter that has one |
| `CALL_TIMEOUT_S` | `600` | per call or per process, passed to every adapter |
| `TEXT_SAMPLE`, `TEXT_BUDGET_S` | `20`, `600` | functions in the quality/replay sample, time allowed to collect their texts |
| `CUTS_SRC` | required | cuts build under test (`target/release` is mounted at `/tool`). There is no default: without it, or `CUTS_BIN_DIR`, every cuts unit fails with that reason. The version recorded is what `cuts --version` reports |
| `BORER_DIR` | `/root/cuts-bench/peers/borer-v0.3.0` | Borer |
| `BATCH3_RESULTS` | `/root/cuts-bench/results/batch3` | targets and inventory reused from the batch-3 gate |
| `PEERS_M5` | `1` | `0` skips native replay |

## The sandbox

Every process of every tool, cuts and Borer included, runs as

```
taskset -c $PEER_CPU bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
  --proc /proc --dev /dev --tmpfs /tmp --ro-bind <corpus> /corpus --ro-bind <tool bin> /tool --bind <tool out> /out \
  --clearenv --setenv HOME ... --unshare-all --die-with-parent /usr/bin/time -f '%e %U %S %M' -o /out/time/... <tool>
```

No network, no write access outside the tool's own `out/` directory, and GNU time inside the sandbox. A GNU time outside bwrap cannot see the tool's rusage through the PID namespace. cuts and Borer use [`sandbox.py`](sandbox.py). The peer adapters build the same command themselves; a few add read-only binds that their tool needs, such as `/etc/alternatives`, and each adapter's docstring lists them. In native replay, every harness run (original code and compiled tool text) also executes inside an offline bwrap. GNU time reports seconds to 10 ms, so `summarize.py` treats times within 0.01 s as ties.

## What is measured (per binary and tool)

| Axis | How | Same as borer-compare |
| --- | --- | --- |
| 1 whole-binary analysis | adapter `analyse`: wall, CPU, peak RSS (medians of 3), retained disk, functions found, functions decompiled, status | m1. cuts: `import` + `sweep-prepare` + `sweep-run --all --workers 1` + `prepare --wait` (the indexes its tasks use), disk measured after the index build, `decompiled` = complete + partial. Borer: `index` |
| 2 first answer | adapter `first_answer` for the batch-3 target function on an empty cache: wall, CPU, RSS, pseudocode lines | m2 (cuts's one-call `decompile` route) |
| 3 warm read | adapter `warm_read` for the same function on the persisted analysis: a fresh process **of the tool itself**. A tool that keeps no cache and has no reader for what it persisted (kuna, admiralgrace) answers from a fresh process again; a read of its export files by `sh`, `dd` or `cat` is recorded (`export_file_read`) and shown `nc`, never ranked. Plus `live` repeat reads on one server where the tool has one: only the round trip is timed (request written to matching reply read), with no thread start inside it ([`test_live_timing.py`](test_live_timing.py)); [`retime_live.py`](retime_live.py) re-times every live client back to back on one CPU and `summarize.py` uses its figures when `raw/<binary>/live-retime.json` exists | m3 |
| 6 agent tasks | `find_by_name`, `find_by_string`, `find_by_address`, `decompile`, `xrefs_to`, `callers` with the batch-3 targets, 3 repetitions: answer, calls needed, median cost | m6. Correctness is judged by the m6 oracle (`../borer-compare/reference.py`), with the same rule for every tool |
| 4 quality | 20 seeded functions per binary (native-replay's sample rule, seed 20261119), the same addresses for every tool: [`quality.py`](quality.py), one parser and one fallback-marker list for every tool | m4 metrics. The denominator for lines per instruction is Borer's instruction count for every tool |
| 5 native replay | the same 20 functions through `native-replay/replay.py:replay_texts` | m5. Ranked with identical rules: every tool's text, cuts's and Borer's included (`cuts@generic`, `borer@generic` in `replay.json`), goes through `translate.generic_unit`. The dialect tables (cuts and Borer through their own batch-3 translators, peers through the generic one) follow as `5b` and are not an identical check |

The cuts and Borer adapters record tasks on the persisted analysis (`warm`) and keep the cold figure (a new empty store or state per call) in `cost_detail.cold`. Peer adapters state their own task mode in their docstrings. So that no peer is held to a slower setup than it documents, mosura's tasks run on the session its `analyse` persisted (`MOSURA_TASK_MODE=warm`, as cuts's and Borer's do), and admiralgrace's tasks are measured both as fresh CLI processes and on a running `ag mcp` server (`task@mcp:<task>` in the raw record); `summarize.py` ranks each tool's better answer (`ALT_TASK_MODES` in `peers.py`).

Cost figures rank only between units that ran on the same logical CPU as cuts's unit for that binary (`+` marks the others): the first run had units of one binary on CPUs of both CCDs of the 9950X3D.

## States, never dropped

- `unsupported`: the adapter's `supports()` said so, or the step raised `NotImplementedError`.
- `failed`: the step raised, or the child process exited during the step. The error and traceback are recorded.
- `timeout`: the child was killed at `UNIT_TIMEOUT_S`. Steps that never ran are recorded as `timeout` too.
- `n/a`: the batch-3 targets have no target for that task on that binary (no string on `elf-a64-gofmt`).
- A partial analysis, a text flagged `approximate`, or a wrong answer is shown with `*` and does not count for a winner.

## Files

| File | Purpose |
| --- | --- |
| `run_peers.sh` | whole run |
| `peers.py` | `prepare` (targets, inventory, samples), `run` (per binary: every tool's two units, then `judge`, `quality`, `replay`), and `unit` (one child) |
| `sandbox.py` | the bwrap + GNU time wrapper, plus a stdio MCP client, for cuts and Borer |
| `adapters/cuts.py`, `adapters/borer.py` | the two tools under the shared adapter interface (`adapters/README.md`) |
| `quality.py` | metric 4 for every tool |
| `retime_live.py` | live repeat reads of every tool with a live client, back to back on one CPU |
| `test_live_timing.py` | no request starts a thread inside its timed window |
| `summarize.py` | `summary.md` / `summary.json`: one table per axis, a row per binary, a column per tool, the winner per row, and every row where cuts loses |

Raw results: `raw/<binary>/<tool>.analyse.json`, `<tool>.ask.json`, `judged.json`, `quality.json`, `replay.json`, `texts/<tool>.target.txt`, `texts/<tool>.sample.json.gz`; unit logs in `logs/`.

In the committed results under `benchmarks/results`, the pseudocode and disassembly texts of the proprietary inputs (notepad, ntdll, shell32, BootabilityBrain) are removed or redacted and kept in a private archive; see `../../results/RIGHTS-AUDIT.md`. Every count, timing and verdict stays.

## Limits

- The analyses are not equivalent. Some tools decompile every function, others only discover them. The analysis tables mark analyses that decompiled at least half of the functions they found with `d` and give two winners: among those, and among every complete analysis.
- Task answers come from each adapter's own mode (warm cache, live server or cold process), as each adapter's docstring states. The calls column counts calls after any setup that the adapter documents.
- `find_by_name` uses the batch-3 named function. On notepad that is `__chkstk`, a name Borer infers from a helper signature, not a symbol, so tools without helper recognition cannot find it.
- The host is shared, so wall times are inflated. Compare CPU time and counts.
- Run one measured job at a time, and start it only when its CPU and that CPU's SMT sibling are idle. On this host the siblings are adjacent pairs (0-1, 2-3, 10-11, 30-31), so the BootabilityBrain lane (CPU 1) and the shell32 lane (CPU 0) share a core and must not run together. A compiler or test suite elsewhere on the host has raised cuts's CPU time 1.3 to 2.1 times with byte-identical outputs (`mainstream-compare-2/NOTES.md`).
- The text sample and the task targets are entries that both cuts and Borer list (batch-3 rule). A peer that did not discover such an entry can still be asked for it by address, but the selection is not neutral towards peers.
- AArch64 replay needs `qemu-aarch64` (`QEMU_AARCH64`, default `~/cuts-bench/tools/qemu-aarch64`). Without it `peers.py replay` refuses the binary (`replay.json` says `failed`, the tables show `fail`); peer-compare-1 scored 0 of 20 for every tool instead.
- ura's MCP task mode is not used: its adapter charges the whole server process (open and analysis included) to every task. paranoia's and sleuthre's MCP servers hold an opened binary in memory, but their adapters have no MCP task path, so their tasks are CLI processes that re-analyse the file.

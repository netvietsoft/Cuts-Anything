# cuts versus the mainstream tools

Measures cuts, Borer v0.3.0, radare2 (r2ghidra, r2dec, r2mcp), rizin (rz-ghidra, rizin-mcp), GhidraMCP (Ghidra 12.1.4 headless behind its MCP server), angr and RetDec on the eight gate binaries of [`../borer-compare/corpus.json`](../borer-compare/corpus.json). It uses the gate's own targets and samples, the adapter interface of [`../peer-compare/adapters/README.md`](../peer-compare/adapters/README.md), and one sandbox rule set for every tool. Plain Ghidra headless (`analyzeHeadless`) is measured separately by the Ghidra comparison and is not repeated here.

Results: `benchmarks/results/mainstream-compare-2` (cuts `bbf46c8`, a cuts-only rerun with the warm-read and live-read fixes); the first run is `mainstream-compare-1`. The first full run measured cuts 9eb9aa2 (batch 4); cuts's side was then rerun on bbf46c8 against the batch 6 gate, and every tool rescored (`NOTES.md`).

Fairness review: [`scripts/fairness_review.py`](scripts/fairness_review.py) re-measures on CPU 31 the figures the review found measured unlike the other tools. Its results go in `$MS_OUT/fairness-review/*.json`, and `summarize.py` uses them only for the rows they cover:
- angr's live read is now timed at the client;
- cuts's and radare2/rizin's analysis rows on tar, ntdll, python3.12 and shell32 were measured side by side;
- cuts's decompile bytes come from its `--text` route;
- each Borer caller name now costs a counted lookup.

Separately, `runner.py` now reads rizin-mcp's decompile text. The hand-written notes in `$MS_OUT/run-notes.md` are appended to `summary.md`.

## Run it

Inside WSL as root, from the repository checkout:

```sh
export CUTS_SRC=/root/cuts-bench/src-bbf46c8                         # the cuts build under test (required)
bash benchmarks/replay/mainstream-compare/run.sh                       # prepare, every tool and binary, summarize
bash benchmarks/replay/mainstream-compare/run.sh --tools cuts,radare2 --binaries elf-x64-tar
bash benchmarks/replay/mainstream-compare/run.sh --no-post             # measurements only; then:
python3 -I /root/cuts-bench/mainstream-run/src/benchmarks/replay/mainstream-compare/runner.py judge
python3 -I .../runner.py quality ; python3 -I .../runner.py replay ; python3 -I .../summarize.py
```

cuts only (a batch): the competitors come from the unit cache ([`../competitor-cache/README.md`](../competitor-cache/README.md)), refused with each missing unit named when one is absent:

```sh
export COMPETITOR_CACHE=/root/cuts-bench/competitor-cache-units CUTS_SRC=/root/cuts-bench/src-<commit>
export PEER_REPEAT=3 SWEEP_BUDGET_S=900 FUNC_TIMEOUT_S=60 TEXT_BUDGET_S=1200 CALL_TIMEOUT_S=900 LONG_RUN_S=300 RETDEC_ANALYSE_BUDGET_S=3600   # the published run's settings: part of every key
MS_OUT=<new results dir> PEER_CPU=30 python3 -I runner.py run --cuts-only          # needs targets.json, samples.json, manifest.json, raw/inventory/
for what in cuts-phases cuts-text live; do MS_OUT=<same> FR_OUT=<same>/fairness-review FR_CUTS_ONLY=1 PEER_CPU=31 python3 -I scripts/fairness_review.py $what; done
MS_OUT=<same> python3 -I summarize.py
```

`FR_CUTS_ONLY=1` keeps angr's cached live rows and measures cuts's. `runner.py seed` imports a published run and `runner.py rerun-step` reruns one step after an adapter fix.

`run.sh` copies `borer-compare`, `competitor-cache` (imported by native-replay's sampler; inactive unless `COMPETITOR_CACHE` is set), `native-replay`, `peer-compare`, `mainstream-compare` and `include/` to ext4 (`MS_RUN_ROOT`, default `/root/cuts-bench/mainstream-run`) and runs from there. A finished tool/binary/phase is not rerun; `--force` reruns it.

Prerequisites: the installs under `/root/cuts-bench/mainstream/<tool>/` made by [`install/`](install) and [`scripts/`](scripts) (pinned official sources, hashes recorded in `benchmarks/results/mainstream-compare-1/<tool>/`), Borer v0.3.0, the cuts build under test (`CUTS_SRC` with `target/release`, or `CUTS_BIN_DIR`; there is no default, and without one every cuts unit fails with that reason; the manifest and every cuts unit record `cuts --version`), the Borer gate results of that build (`GATE_RESULTS`, for targets, inventory and samples; the inventory's cuts listing also feeds native replay), and for metric 5 `clang`, `ld.lld` and `qemu-aarch64` (`QEMU_AARCH64`).

| Variable | Default | Meaning |
| --- | --- | --- |
| `MS_OUT` | `/root/cuts-bench/results/mainstream-1` | results |
| `MS_WORK` | `/root/cuts-bench/work/mainstream-1` | cuts stores, Borer state, replay scratch (mainstream tools keep their state under their own `out/`) |
| `PEER_CPU` | `30` | the one logical CPU every measured process is pinned to |
| `PEER_REPEAT` | `3` | repetitions behind every median |
| `LONG_RUN_S` | `300` | a first run longer than this (CPU, else wall) is not repeated, for every tool alike |
| `SWEEP_BUDGET_S` | `1200` | whole-binary decompile budget per tool and binary, after the analysis |
| `RETDEC_ANALYSE_BUDGET_S` | `3 x SWEEP_BUDGET_S` | RetDec's whole-program run (analysis and decompilation are one process) |
| `FUNC_TIMEOUT_S` | `60` | per-function decompile limit in a sweep, CPU seconds; a timeout is a failure |
| `CALL_TIMEOUT_S` | `900` | per call or process outside the sweep |
| `TEXT_BUDGET_S` | `1800` | time allowed per tool and binary to decompile the sampled functions the sweep did not reach |
| `CUTS_SRC` / `CUTS_BIN_DIR` | none (required) | the cuts build under test |
| `GATE_RESULTS` | `/root/cuts-bench/results/borer-compare-batch6` | gate run of that build whose targets, inventory and samples are used (batch 6 for bbf46c8; same targets and samples as batch 4) |
| `M5_SEEDS` | `20261119,20261120` | metric 5 seeds (the gate's two) |
| `MS_M5` | `1` | `0` skips native replay |

## The sandbox

Every process of every tool runs through `taskset -c $PEER_CPU bwrap ...` with read-only `/usr`, the tool's install read-only at `/tool`, the corpus read-only at `/corpus`, only the tool's own `out/` writable at `/out`, `--unshare-all` without `--share-net`, and GNU time inside the sandbox around the tool. cuts and Borer use [`../peer-compare/sandbox.py`](../peer-compare/sandbox.py); each mainstream adapter builds the same command and lists any extra read-only bind its tool needs (GhidraMCP: `/etc/alternatives` and the JDK's security files; it also samples the JVM's process tree from `/proc`, because Ghidra's decompile helpers are not always reaped). The native-replay harness runs (original code and every tool's compiled text) also run in an offline bwrap.

## Axes

| Axis | What | Source of the inputs |
| --- | --- | --- |
| 1 whole-binary analysis and decompile-all | analysis from an empty state (medians of up to 3), then one decompile of every function the tool listed (budget, per-function limit): functions found, decompiled, failed/timeouts/not reached, wall, CPU, peak RSS, retained disk, CPU per decompiled function | each adapter's `analyse`, plus the sweep below |
| 2 time to first decompile | the gate's fixed m2 function from an empty state, fresh process, each tool's fastest documented route; counted when pseudocode for that function came back | gate `targets.json` |
| 3 warm read | the same function from a fresh process **of the tool itself** on the persisted state (RetDec: `retdec-decompiler --select-decode-only` over the extent its persisted `config.json` gives; a read of a tool's output files by another program is shown `nc`, never ranked), and per-call latency in a live session (MCP, one r2/rizin process, angr Python session): only the round trip is timed, and `../peer-compare/retime_live.py` re-times every live client back to back on one CPU (`raw/<binary>/live-retime.json`) | adapter `warm_read` |
| 4 agent tasks | the six m6 tasks, correctness by the m6 oracle (`../borer-compare/reference.py` through `peer-compare/peers.py judge_binary`), calls needed, median CPU of 3 | gate `targets.json` |
| 5 agent cost | for each m6 task (including decompile one function): calls, bytes returned, approximate tokens, complete in one call | see below |
| 6 quality | the m4 proxy on the gate's 200-function sample per binary, one parser for every tool (`../peer-compare/quality.py`) | gate `targets.json` `sample` |
| 7 native replay | m5 on the gate's two 100-function samples per binary (both seeds), `native-replay/replay.py:replay_texts` | gate `raw/m5-native*/` |

Sweeps. radare2 and rizin: `aaa` + project, then `pdg` per listed non-import function in one process that reloads the project, with a CPU watchdog per function and a restart after it (the adapters' own sweep). angr: Decompiler per function from the pickled project (`decompile_sweep`). GhidraMCP: `decompile_function_by_address` per listed function on one server over the saved project. cuts (`sweep-run --all`), Borer (`index`) and RetDec (its default whole-program pipeline) decompile everything in their analysis already. The texts a sweep printed for sampled functions are kept and used for axes 6 and 7; sampled functions it did not reach are decompiled afterwards through the tool's cheapest batch route (`af; pdg` per function in one radare2/rizin process, one angr session, one GhidraMCP server, one cuts/Borer CLI process each, RetDec's whole-program C) within `TEXT_BUDGET_S`. A text counts for a sampled entry only when the tool's answer is for that entry (GhidraMCP and RetDec report the function they answered; containing-function answers are dropped).

Task modes. Each tool runs the tasks in its adapter's default mode on the state its analysis persisted: cuts and Borer one CLI process per task (the cold figure, a new empty store per call, is kept in `cost_detail.cold`), radare2 and rizin one process per task on the saved project, angr one Python process on the pickled project, RetDec one read of its own output files, GhidraMCP one fresh MCP server per task (server start and open are setup, not counted as calls). Two more rows use the MCP servers of radare2 and rizin (`radare2-mcp`, `rizin-mcp`): one session per binary, `open_file` plus analysis as setup.

## Agent cost (axis 5)

Measured the same way for every tool by [`agentcost.py`](agentcost.py), which wraps `subprocess.Popen` in the runner process before any adapter is loaded:

- **bytes returned**: every byte the task's processes printed on stdout (CLI) or replied on the server's stdout (MCP JSON-RPC reply lines) during the task, medians of 3 repetitions. A cuts or Borer task's second, cold copy (the adapters' extra figure) is excluded, as is Borer's function listing that its adapter uses to map caller names to entries. GhidraMCP's figure is its adapter's per-call reply bytes, which leave out the server's setup replies, as every MCP row does.
- **approximate tokens**: bytes / 4. No tokenizer is installed and none can be fetched offline, so no model-specific count is claimed.
- **calls**: the adapter's `calls_needed` (CLI processes or MCP requests after setup).
- **complete in one call**: the first call's answer is correct by the m6 oracle, untruncated, and needed no follow-up (calls = 1).
- RetDec and angr have no query surface: their task answers are printed by a short script over the tool's own output files or Python API (the adapters' documented route), so their bytes are a script's answer, not raw tool output; they are marked `s`.

## Native replay for the mainstream tools (axis 7)

native-replay itself is not changed. cuts and Borer keep their dialect rules. Every other tool's text goes through `translate.generic_unit`, the one rule set native-replay already has for any other tool (compiled against `shims/generic.h`). [`replay_ext.py`](replay_ext.py) adds, per tool, only exact definitions of that tool's own helper conventions:

| tool | prelude | spelling rules (names only; what a name refers to is what the tool printed) |
| --- | --- | --- |
| radare2 (`pdg`), rizin (`pdg`) | [`prelude/ghidra_family.h`](prelude/ghidra_family.h): Ghidra's `in_FS_OFFSET`/`in_GS_OFFSET` (the thread pointer), 128-bit `CONCAT`/`SUB`/`ZEXT`, `LOCK`/`UNLOCK`, barriers; trap helpers (`swi`, `software_bkpt`) stop the run like cuts's `__opaque` | calling-convention annotations (`MSABI`, `__fastcall`) dropped; `sym.imp.<lib>_<name>`, `(*_sym.imp.<lib>_<name>)` -> the import; `fcn.<hex>` -> function at that address; `sym.`/`dbg.`/`obj.` prefixes dropped; `_global.0x<hex>` -> memory at that address; `_DAT_<hex>` -> `DAT_<hex>` |
| GhidraMCP | the same prelude | `_DAT_`, `thunk_FUN_`; ELF PIE: FUN_/DAT_ addresses minus the load bias GhidraMCP's adapter uses for every answer |
| radare2-pdd (r2dec) | [`prelude/r2dec.h`](prelude/r2dec.h): nothing (r2dec prints undeclared machine registers as variables; no width aliasing is invented for it) | the radare2 rules |
| angr | [`prelude/angr.h`](prelude/angr.h) | none |
| RetDec | [`prelude/retdec.h`](prelude/retdec.h) | `g<N>` -> the width-named memory at the address the RetDec C file's global table gives |

Rules applied to every mainstream tool's text: a function header printed over several lines is joined (whitespace only); a statement that begins with an address-named global (`DAT_<hex> = ...`) gets the name parenthesised, because generic_unit's declaration check would otherwise read the assignment as a declaration and leave the name undeclared; Go receivers `.(*T).` and called names containing `.` or `/` are spelled the way native-replay's `sanitize` spells the symbol. Further Ghidra-family rules: `v._<off>_<size>_` (Ghidra's piece of a variable) is the `<size>` bytes at byte `<off>` of `v`; `PTR_<target>_<hex>` is the pointer cell at `<hex>`; `&<Type>_<hex>` is that address; `FUN_<hex>` or `fcn_<hex>` used as a value is the function's address; `register0x00000008` (AARCH64 register space offset 8) is the entry `sp`. angr: its `unsigned long`/`long` are 64-bit and are written as fixed-width types; the struct typedefs it prints before the function are compiled with it; `g_<hex>` is the memory at that address. RetDec: its own structure definitions (minus duplicates and tags the shims already define) and its address-less globals are compiled with the function.

Known conventions that are not given a meaning, so such texts fail for that tool, as any undefined construct would: r2ghidra/rz-ghidra dereferencing an integer-typed variable (`*arg4`) and using an array in integer arithmetic (the width is not in the text); Ghidra's multi-register return types (`undefined1 [16] f(...)`, Go functions); angr's `_INSERT(base, offset, value)` and two-argument `CONCAT` (the value's width is not printed); r2dec's undeclared machine registers.

The prelude's names are given to the translator as shim names, so a helper a prelude defines is compiled as that definition and never recorded as a call. The comparison itself (calls, arguments, return value, memory) is native-replay's and is the same for every tool.

## States, never dropped

`unsupported` (the adapter said so or raised `NotImplementedError`), `failed` (raised or the child exited, with the error), `timeout` (killed at the unit limit, or a per-function limit inside a sweep), `not_reached` (a budget ran out first), `n/a` (the gate has no target for that task on that binary). A partial sweep, a missing text or a wrong answer is shown with `*` and does not count for a winner.

## Files

| File | Purpose |
| --- | --- |
| `run.sh` | whole run |
| `runner.py` | `prepare` (gate targets, inventory, samples, tool manifest with SHA-256), `run` (per binary: every tool's `analyse`, `ask` and `texts` units as child processes), `judge`, `quality`, `replay`, `unit` |
| `mtools.py` | the tool registry, the sweeps and the batch text routes on top of the adapters |
| `agentcost.py` | bytes returned per task |
| `replay_ext.py`, `prelude/` | per-tool preludes for native replay |
| `summarize.py` | `summary.md` / `summary.json`: one table per axis, winners, conditions, every row cuts loses |
| `adapters/` | radare2, rizin, GhidraMCP, angr, RetDec adapters (peer adapter interface) |
| `install/`, `scripts/` | pinned installs, smoke and support scripts |

Raw results: `raw/<binary>/<tool>.analyse.json`, `.ask.json`, `.texts.json`, `judged.json`, `quality.json`, `replay-<seed>.json`, `texts/<tool>.sample.json.gz` (every sampled text), `texts/<tool>.sweep.json.gz`; unit logs in `logs/`.

In the committed results under `benchmarks/results`, the pseudocode and disassembly texts of the proprietary inputs (notepad, ntdll, shell32, BootabilityBrain) are removed or redacted and kept in a private archive; see `../../results/RIGHTS-AUDIT.md`. Every count, timing and verdict stays.

## Limits

- One CPU for everything: whole-binary sweeps that need more than `SWEEP_BUDGET_S` are reported `partial` with their throughput, not run to the end; repetitions longer than `LONG_RUN_S` are single runs. Both rules apply to every tool.
- The analyses are not equivalent: each tool lists functions by its own rules. Coverage rows show each tool's own count; the sample-based axes use the same addresses for every tool.
- Task answers come from each tool's default task mode; the calls column counts calls after the setup each adapter documents.
- CPU 30 may be shared with other jobs on this host; `load_average_1m` is recorded per unit. CPU time and RSS are the robust figures, but not immune: CPUs 30 and 31 are SMT siblings, and a compiler and a test suite running elsewhere on the host raised cuts's CPU time 1.3 to 2.1 times with byte-identical outputs (`mainstream-compare-2/NOTES.md`). Run one measured job at a time and start it only when its CPU and the sibling are idle.

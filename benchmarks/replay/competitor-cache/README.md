# Competitor-output cache

`competitor_cache.py` stores a competitor's raw output once and gives it back only for the exact same request. Raw output means texts, inventories, replay results, agent answers and the competitor's own timings. Competitors include Borer, Ghidra, the Rust peers, rizin and radare2. The competitor binaries do not change between cuts batches, so a batch does not need to run them again. Scoring always reruns on the cached raw outputs. A change to a scoring rule therefore costs seconds, not a competitor rerun.

The module is Python 3 standard library only. Tests: `python3 -m unittest test_competitor_cache` in this directory.

It is used by:

- the Borer gate: `../borer-compare/borer_cache.py`;
- the Ghidra comparison: `../ghidra-compare/ghidra_cache.py`;
- the fast gate: `../fast-gate`, `../fast_gate.sh`;
- the peer and mainstream comparisons: `unit_cache.py` (below), through `../peer-compare/peers.py` and `../mainstream-compare/runner.py`.

## The key

```
key = sha256(canonical JSON of {schema, tool, input_sha256, step, item, settings, producer})
```

| Component | What it is | Example |
| --- | --- | --- |
| `tool` | SHA-256 of the competitor binary. For a tool that is a directory tree, the content hash of the tree (`tree_sha256`), plus any recorded archive hashes | Borer: `{"name": "borer", "binary_sha256": "7c160f4d..."}`. Ghidra: zip and JDK tarball SHA-256 and `tree_sha256` of `ghidra_12.2_PUBLIC/` plus `jdk/` |
| `input_sha256` | SHA-256 of the corpus file the tool read | `468ffe12...` (notepad) |
| `step` | the harness step that asks | `m4_quality.decompile`, `m6_agent.cli`, `ghidra_texts` |
| `item` | the one output within the step | a function address, a task, `whole` |
| `settings` | the exact argv and settings the harness gives the tool, with stable placeholders for paths (`<input>`), plus any context the output depends on | `{"route": "CLI", "argv": ["decompile", "<input>", "0x140009798"], "state": "...", "timeout_s": 120}` |
| `producer` | SHA-256 of each part of the harness code that **produces** the raw output (the functions that start the tool and read its answer, never the scoring code), and of all parts together | `{"sha256": ..., "parts": {"borer-compare/tools.py::py:Borer.decompile": ...}}` |

Producer parts are named with selectors, so a change to an unrelated function in the same file does not invalidate anything:

- `py:Name` or `py:Class.method`: a Python definition or module-level assignment;
- `java:method`: every declaration of a Java method (all overloads);
- `java-field:name`: a Java field or constant; `java-fields:`: every field of the file;
- no selector: the whole file.

`producer(specs, read=...)` can hash another revision without checking it out. For example, `read` can return `git show <commit>:<path>` or read a `git archive` tree. That is how a finished run's outputs are imported under the producer that actually ran them. `git_reader(git_dir, commit)` is that `read`, and `verify_tree(specs, tree_read, commit_read)` lists the parts in which a tree differs from the commit it claims to be, so a seed can prove its harness instead of taking a directory on trust.

`tree_sha256` hashes every file's relative path, size and SHA-256, and every link target. Its memo file keeps the result under a stamp of every file's path, size, mode, mtime, ctime, inode and device. The Ghidra tree (5,723 files, about 1.3 GB) is therefore hashed only when it changed, and `from_memo` says so. The ctime is what makes the stamp safe: a same-size edit whose mtime is put back (`cp -p`, `rsync -a`, tar extraction, `os.utime`) keeps path, size and mtime, but the kernel always sets a new ctime and no user call can set it back. `file_sha256_memo` memoizes one file's hash the same way (the Ghidra zip and JDK tarball).

## Refusal

A lookup whose key is not stored raises `CacheRefusal`. Its `mismatches` list names each key component that differs from the newest entry stored for the same slot. A slot is the same tool, step, input and item. For example:

- `tool.binary_sha256: cached 7c16..., now f00d...`;
- `settings.budget_s: cached 900.0, now 899.0`;
- `producer.parts.borer-compare/tools.py::py:Borer.decompile: ...`.

The refusal can also say that nothing is stored for the slot. A changed corpus file or step is a different slot, so it reads "not cached". An object whose stored components do not match its key is refused as corrupt. Tests cover each kind of mismatch.

## API

```python
import competitor_cache as CC

tool = CC.tool_identity("borer", binary="/path/to/borer")                    # or tree=[...], memo=...
prod = CC.producer([("borer-compare/tools.py", ["py:borer_cli"]),
                    ("borer-compare/common.py", ["py:run_measured"])])      # paths relative to benchmarks/replay
key = CC.make_key(tool, input_sha256, "m6_agent.cli", "decompile 0x140009798",
                  {"argv": ["decompile", "<input>", "0x140009798"], "timeout_s": 120.0}, prod)

cache = CC.Cache("/root/cuts-bench/competitor-cache", mode="reuse", label="m6_agent")
run = cache.fetch(key, lambda: actually_run_the_tool(), provenance={"cpu": 12},
                  keep=lambda r: not r.get("timed_out"))                    # a timeout is returned, never stored
cache.write_proof("raw/competitor-cache/m6_agent.json")                      # every event, every component
```

| Mode | `fetch` |
| --- | --- |
| `off` | always runs `produce()`; reads, stores and logs nothing (no cache directory given) |
| `record` | always runs `produce()` and stores the output. Use it for a timed step, which must run the tool |
| `reuse` | returns the stored output. On refusal it logs the refusal, runs `produce()` and stores the output |
| `require` | returns the stored output, or raises the refusal |

Other calls:

- `fetch(..., keep=predicate)`: a produced payload the predicate rejects (a timed-out or failed run, which is timing-dependent, not the tool's output) is returned but never stored, and logged as `not_stored`.
- `defer()` holds stores in memory until `flush()`. A timed step can then record outputs without writing files inside the timed region. `record_deferred(key_fn, payload)` keeps an output the caller produced; without `defer()` it stores at once.
- `lookup(key)` returns `(payload, provenance)` or raises. The provenance holds `stored_unix`, when the entry was stored.
- `store(key, payload, provenance)` writes one entry. Every entry records `stored_by` (the cache's label) and `run` (the `run` argument or `COMPETITOR_CACHE_RUN`; the fast gate sets it).
- `merge_proofs([...])` joins the proofs of parallel processes, and adds `reuse_sources`: per step, where the reused outputs came from (`source_label`) and when they were stored.

## Proof record

`proof()` and `write_proof(path)` list every event of a process:

- the step, item, key and full settings;
- the input SHA-256;
- the tool identity and producer, by hash, with the full value in the record's `tools` and `producers` tables;
- for a refusal, the reason and each mismatched component with its cached and current values;
- for a reuse, the stored entry's provenance (the import or run that stored it) and its date.

The fast gate merges these into `raw/competitor-reuse.json.gz`. This plays the role that `raw/reuse.json` plays in ghidra-compare.

## Layout

```
<cache>/objects/<k[:2]>/<key>.json.gz   key, components, slot, payload, provenance
<cache>/slots/<s[:2]>/<slot>.json       every key stored for one slot, with its components (refusal diagnostics)
<cache>/memo/                           tree-hash memo files
```

Writes are atomic: a temporary file followed by `os.replace`. Slot index updates are locked with `fcntl.flock`, so parallel jobs can share one cache.

## The peer and mainstream comparisons: `unit_cache.py`

`peer-compare` and `mainstream-compare` run every tool as child processes, one per tool, binary and phase (`analyse`, `ask`, `texts`). `unit_cache.py` stores a competitor unit's files (`raw/<binary>/<tool>.<phase>.json` and the texts it wrote) under one key and restores them byte for byte. Tests: `python3 -m unittest test_unit_cache`.

| Component | For a unit |
| --- | --- |
| `tool` | peers: content hash of `PEER_ROOT/<tool>/bin` and the adapter's `VERSION`; Borer: its binary's SHA-256; mainstream tools: the file hashes `manifest.json` records |
| `step`, `item` | `<harness>.<phase>`, `<binary> <tool>` |
| `settings` | every environment variable the adapter reads (paths and the CPU excepted), unit limits, the binary's targets and sample, and the SHA-256 of the earlier unit records the unit ran on (an `ask` unit runs on its `analyse` unit's state) |
| `producer` | one part per top-level definition of the adapter, plus the runner functions that run a unit. An `analyse` unit leaves out the entry points only `ask` calls, so a change to `warm_read()` refuses the `ask` units and nothing else |

Commands, in `peers.py` and `runner.py` alike (set `COMPETITOR_CACHE`):

```sh
python3 peers.py run --cuts-only [--binaries a,b]     # competitors from the cache, cuts run, then judge, quality, replay
python3 peers.py seed --source <published results> --git-dir <.git or a `git archive <commit>` tar> --commit <c>     --harness-src <run copy of the harness> [--tree-since <unix>] [--accept-unverified] --report seed.json
python3 peers.py rerun-step --tools kuna --binaries elf-x64-tar --step warm_read --reason "..."
```

- `run` without `--cuts-only` always runs the tools (their rows are timings) and records each finished unit.
- `--cuts-only` looks up every competitor unit first. If one is missing it runs nothing, changes nothing in the results directory, and prints each missing unit with the components that differ (`raw/competitor-cache/cuts-only-refused.json`).
- `seed` reads the producers from the commit, checks a run copy of the harness against it part by part, and stores a unit that ran before that run copy existed only with `--accept-unverified`, marked `harness_verified: false`. A published unit that hit a time limit is stored marked `timing_dependent`. Every cuts-only run lists both kinds (`raw/competitor-cache/cuts-only-reuse.json`).
- `rerun-step` reruns one step of finished `ask` units after an adapter fix and records the unit again; the old step is kept under `reruns`.

## Adopting it in another harness

To adopt the cache, a harness:

1. Keeps its runner code unchanged and wraps the call site. A `borer_cache.py`-style module per harness should hold: one settings builder per kind of request, shared by the live lookup and by an import (`seed`) of a finished run; a `PRODUCERS` table naming the runner functions; and `fetch` around each tool invocation. Wrapping keeps the runner functions, which are the producer, byte-identical. Outputs recorded before the cache existed then stay valid.
2. Puts into `settings` everything the output depends on:
   - the argv with path placeholders;
   - environment variables that matter;
   - time budgets;
   - for stateful tools, the state the request meets. Borer's MCP answers end with a per-session request counter (`# evidence: <n>-<hash>`), so `borer_cache.CachedBorer` keys each request by its position in the session and the requests before it. On a refusal it first gives a new server those requests.
3. Never stores a timed-out or failed run (`Cache.fetch(..., keep=...)`). Such a run is timing-dependent, not an output. A competitor output that is a time limit's outcome but cannot be produced again by the harness (Ghidra's decompile timeouts, since the fast gate never runs Ghidra) is stored marked `timing_dependent` in its provenance, and listed by every run that reuses it.
4. Uses `record` mode, not `reuse`, for rows that are the tool's timings. It reuses only in a run that reports no timings (the fast gate).
5. Imports finished runs with a `seed` command. The command checks the tool binary or tree against the run's manifest and reads the producers from the harness commit that ran (`git_reader`), checking any tree it is given against that commit (`verify_tree`). It refuses whatever it cannot prove.
6. Keys an output by everything a stateful tool's earlier work in the same process leaves behind. `ZwBench.java list` creates functions for earlier entries of its list, so a Ghidra text is keyed by those entries (`ghidra_cache.list_contexts`).
7. Keys a stored comparison by the record it was compared with, and makes that record reproducible first. A competitor's native replay result is a comparison of its text with the original run. Its key holds what the original run observed on every compared input (`native-replay/replay.py`, `competitor_result`: `original_sha256`), and an input on which two executions of the original run differ is compared for no tool. Until batch 9 the key held only the statuses of the original run, and a result stored against one record was served against another.

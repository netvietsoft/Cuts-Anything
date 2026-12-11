# Robustness sweep

Runs cuts over hundreds of real files it has never seen and reports every
crash, panic, hang, timeout, runaway memory use and silent wrong result.
The historical run named `robustness-1` was the first sweep. The private archive also identifies it as `benchmarks/results/robustness-1/` (first sweep) and
`benchmarks/results/robustness-2/` (the same 632 inputs after relocatable
object support and explicit unsupported states) and
`benchmarks/results/robustness-3/` (batch 6: the 632 inputs plus 154 objects,
archives and unsupported objects from `add_objects.py`, with a rerun of the
189 object inputs after the integration repair) and
`benchmarks/results/robustness-4/` (int6 bbf46c8: all 786 inputs of robustness-3
again plus 39 IPSW-derived inputs from `add_apple_inputs.py`) and
`benchmarks/results/robustness-5/` (int8 10682c5 over the robustness-4 corpus) and
`benchmarks/results/robustness-6/` (batch 12, int8 8c154c94: the robustness-4
corpus, 979 batch 10 inputs from `add_batch10_inputs.py`, and the one-call tools
with `run_onecall.py`).
All scripts are Python 3 standard library and run inside WSL (Ubuntu) as the
user that owns `~/cuts-bench`. Nothing is downloaded; source files are only
read and copied.

| script | does |
| --- | --- |
| `classify.py` | header classification (format, architecture, loader features) from the PE/COFF, ELF, Mach-O, JVM, wasm and DEX layouts, independent of cuts |
| `extract_apple.py CUTS IPSW OUT` | opens the IPSW with cuts (`ipsw-inventory`, `materialize`, `decode-img4-payload`, `materialize-img4-payload`) and writes the payloads to `OUT/apple-extracted` |
| `build_manifest.py OUT` | enumerates Windows (`/mnt/c`), WSL and extracted Apple files, picks a size-stratified sample per stratum, skips duplicate SHA-256, copies the picks to `OUT/files` and writes `OUT/manifest.json` |
| `make_hostile.py OUT` | adds synthetic malformed inputs derived from sampled files (truncations, corrupted counts and offsets, overlapping sections, sparse giants) |
| `add_views.py CUTS OUT [N]` | adds N kexts of the kernelcache fileset (pinned with `fileset-select` at run time) and the dyld cache main file |
| `run_sweep.py ...` | the run: per file a fresh store, inspect, import, sweep-prepare, `sweep-run --all --workers 1 --time-budget`, sweep-progress, warm reads in new processes; the MCP route for a stratified subset; one JSON line per file |
| `independent_counts.py MANIFEST RESULTS` | function-count floors from `.pdata` and ELF symbol tables against cuts's candidate counts |
| `summarize.py MANIFEST DEST TRIAGE BEFORE [FINAL]` | writes `manifest.json`, `results.json`, `results-before.json` and `summary.md` |
| `gate_compare.py BASE NEW [LABEL]` | cuts's gate m1_sweep and inventory rows of two gate result directories side by side |
| `restore_corpus.py copy\|verify COMMITTED OUT` | rebuilds a corpus from a committed manifest (source paths and SHA-256): copies the real files, then `make_hostile.py` and `add_views.py` append the rest; `verify` checks every id against the committed manifest |
| `add_objects.py CUTS ROBUSTNESS_DIR FIXTURES_DIR OUT` | appends relocatable objects, ar archives and their members, demo.c cross-compiled for supported and unsupported targets, and hostile objects and archives to `OUT/manifest.json` (robustness-3) |
| `add_apple_inputs.py CUTS IPSW DSC_DIR OUT [N]` | appends dyld cache images pinned with their subcaches (`dyld-cache <main> select`), raw boot-chain and coprocessor firmware pinned with `firmware select`, IM4P wrappers as the IPSW stores them, and the IPSW itself (robustness-4) |
| `add_batch10_inputs.py OUT MUTATE_PY TAG=DIR...` | a separate manifest (ids from 2000) of every ELF, PE and Mach-O file under the DIRs whose header names a batch 10 processor (RISC-V, PowerPC, MIPS by byte order, SPARC, SPARC V9, AVR, Xtensa), or that comes from a `cpp` DIR, or carries DWARF; plus fixed header corruptions and `mutate.py` mutants of two files per stratum (robustness-6) |
| `run_onecall.py ...` | the one-call tools (search, data flow, emulation, classes, annotations, types, signatures, diff, patch) through `cuts-mcp` on a stratified subset of one or more manifests, each call under a hard wall limit and the server under a memory cap; one JSON line per file |
| `summarize_onecall.py RESULTS` | per tool: calls by class, times and reply sizes; every defect; the distinct refusal messages |
| `compare_runs.py BEFORE AFTER MANIFEST [COUNTS]` | outcome totals, transitions, changed files with their explicit state, relocatable objects against their symbol floor, and the new state of every earlier failed_explicit input |

Order used for robustness-1 (OUT = `~/cuts-bench/work/robustness/corpus`):

Export `CUTS_CORPUS` as the directory containing your `ipsw` and `apple-work` folders. Export `CUTS_BENCH_WORKSPACE` as the directory containing your benchmark tools and inputs. To use a separate dyld cache, export `CUTS_DYLD_CACHE_MAIN` with the main cache file path.

```sh
python3 -I extract_apple.py $CUTS "$CUTS_CORPUS/ipsw/<ipsw>" $OUT
python3 -I build_manifest.py "$OUT" --workspace "$CUTS_BENCH_WORKSPACE"
python3 -I make_hostile.py $OUT
python3 -I add_views.py $CUTS $OUT 24
taskset -c 3-10 python3 -I run_sweep.py --cuts $CUTS --cuts-mcp $CUTS_MCP \
  --manifest $OUT/manifest.json --work ~/cuts-bench/work/robustness/run-final \
  --out ~/cuts-bench/results/robustness/results-final.jsonl --cpus 3-10 \
  --wall-s 1200 --rss-gib 4 --mcp-subset 60 --label final
```

`run_sweep.py` resumes: files already in the output JSON lines are skipped.
Each job is pinned to one CPU of `--cpus`; wall-clock numbers depend on what
else runs on the host, CPU seconds less so.

By default the manifest builder looks for WebAssembly inputs under `/usr`
and the benchmark workspace.
Use `--wasm-root DIR` for an additional input directory. The manifest and
selected files contain local inputs and their original paths.

To repeat an exact historical corpus, set `HISTORICAL_RESULTS` to your authorized local results directory. A fresh sweep can use the corpus creation steps above.

Order used for robustness-2 (same manifest, OUT = `~/cuts-bench/work/relocatable/corpus`):

```sh
python3 -I extract_apple.py $CUTS "$CUTS_CORPUS/ipsw/<ipsw>" $OUT
python3 -I restore_corpus.py copy "$HISTORICAL_RESULTS/robustness-1/manifest.json" $OUT
python3 -I make_hostile.py $OUT
python3 -I add_views.py $CUTS $OUT 24
python3 -I restore_corpus.py verify "$HISTORICAL_RESULTS/robustness-1/manifest.json" $OUT
taskset -c 3-10 python3 -I run_sweep.py ... --manifest $OUT/manifest.json --label final
python3 -I independent_counts.py $OUT/manifest.json results-final.jsonl > independent-counts.json
python3 -I compare_runs.py "$HISTORICAL_RESULTS/robustness-1/results.json" results-final.jsonl $OUT/manifest.json \
  independent-counts.json > comparison.md
```

Order used for robustness-4 (OUT = `~/cuts-bench/work/rob4/corpus`; the
scripts run from a copy of `benchmarks/robustness` inside a tree whose
`tests/` is the built source's, so restore_corpus.py finds the fixture
inputs; FIXTURES is `tests/fixtures/relocatable` of 313c5b7, the fixture set
robustness-3 was built from, so every id names the same input):

```sh
python3 -I extract_apple.py $CUTS "$CUTS_CORPUS/ipsw/<ipsw>" $OUT
python3 -I restore_corpus.py copy "$HISTORICAL_RESULTS/robustness-1/manifest.json" $OUT
python3 -I make_hostile.py $OUT
python3 -I add_views.py $CUTS $OUT 24
python3 -I restore_corpus.py verify "$HISTORICAL_RESULTS/robustness-1/manifest.json" $OUT
MINGW_ROOT=/path/to/mingw64 python3 -I add_objects.py $CUTS . $FIXTURES $OUT
python3 -I restore_corpus.py verify "$HISTORICAL_RESULTS/robustness-3/manifest.json" $OUT
python3 -I add_apple_inputs.py $CUTS "$CUTS_CORPUS/ipsw/<ipsw>" \
  "$CUTS_CORPUS/apple-work/dsc" $OUT 12
taskset -c 3-10 python3 -I run_sweep.py ... --manifest $OUT/manifest.json --label final
```

Order used for robustness-6 (the robustness-4 corpus as it is, then a second
corpus EXT = `~/cuts-bench/b12-checks-ext/corpus` from the batch 10 tracks'
inputs; the directories are listed in `robustness-6/README.md` in the historical results):

```sh
taskset -c 12-19 python3 -I run_sweep.py ... --manifest ~/cuts-bench/work/rob4/corpus/manifest.json \
  --cpus 12-19 --wall-s 1200 --rss-gib 4 --mcp-subset 60
python3 -I add_batch10_inputs.py $EXT "$HISTORICAL_RESULTS/xrefhang-batch10/fuzz/mutate.py" riscv=<dir> ... cpp=<dir> dwarf=<dir>
taskset -c 12-19 python3 -I run_sweep.py ... --manifest $EXT/manifest.json --cpus 12-19 --wall-s 1200 --rss-gib 4 --mcp-subset 60
taskset -c 12-19 python3 -I run_onecall.py --cuts-mcp $CUTS_MCP --manifest ~/cuts-bench/work/rob4/corpus/manifest.json \
  --manifest $EXT/manifest.json --work W --out onecall.jsonl --cpus 12-19 --files 120 --call-s 120 --file-s 900
python3 -I compare_runs.py "$HISTORICAL_RESULTS/robustness-5/results.json" results.jsonl ~/cuts-bench/work/rob4/corpus/manifest.json
python3 -I summarize_onecall.py onecall.jsonl
```

`run_sweep.py` select kinds: `fileset` (import the kernelcache, then
`fileset-select`), `dyld` (import the cache and named companions, then
`dyld-select`), `dyld_path` (`dyld-cache <main> select --image I`, which
imports the subcaches beside the main file) and `firmware`
(`firmware select <path>`).

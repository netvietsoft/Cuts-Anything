# cuts versus Borer gate

A repeatable comparison of a cuts build against Borer v0.3.0 on the same host, the same real binaries and the same function addresses. The scripts are benchmark drivers only (Python 3 standard library and bash). They never download anything.

The baseline run for commit `e2c7ac3` is in `benchmarks/results/borer-compare-baseline`.

## Rerun the whole gate

Run inside WSL or Linux on local ext4, from the repository root. The three tool paths are the only required inputs besides the output directory:

```sh
CUTS_BIN=/path/to/cuts CUTS_MCP_BIN=/path/to/cuts-mcp BORER_BIN=$HOME/cuts-bench/peers/borer-v0.3.0/borer BENCH_OUT=$HOME/cuts-bench/results/<label> bash benchmarks/replay/borer-compare/run_gate.sh
```

Then copy the results next to the baseline: `cp -r $HOME/cuts-bench/results/<label> benchmarks/results/borer-compare-<label>`.

Two optional extras were part of the baseline and can be repeated after the main run (same environment variables as above, run from this directory):

```sh
SWEEP_RUN_LABEL=repeat python3 m1_sweep.py                                               # second single-CPU sweep; summarize.py then reports each tool's fastest complete run
BENCH_SWEEP_CPUS=12,14,16,18,20,22,24,26 CUTS_SWEEP_WORKERS=8 python3 m1_sweep.py        # eight CPUs for both tools, eight concurrent cuts sweep-run loops
python3 summarize.py
```

`run_gate.sh` accepts step names to run a subset, for example `run_gate.sh m2_first m3_warm summarize`. Steps after `m1_sweep` reuse the stores and caches it left under `BENCH_WORK`. `BENCH_ONLY=name1,name2` restricts every step to some corpus entries.

Build the cuts under test in an ext4 clone, not in the Windows checkout:

Set `CUTS_CHECKOUT` to the path to your source checkout.

```sh
git clone "$CUTS_CHECKOUT" ~/cuts-bench/src-<commit> && cd ~/cuts-bench/src-<commit> && git checkout <commit> && cargo build --release --locked --offline
```

## What must already be on the machine

| Needed | Used by | Baseline location |
| --- | --- | --- |
| Borer v0.3.0 Linux x86-64, SHA-256 `7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a` | everything | `~/cuts-bench/peers/borer-v0.3.0/borer` |
| The eight corpus files in `corpus.json` (SHA-256 pinned) | everything | `~/cuts-bench/corpus/` |
| `python3`, `taskset` | everything | system |
| `qemu-aarch64` user mode 8.2.2, `clang`, `ld.lld`, `llvm-objdump`, `readelf` | metric 5 only | QEMU is not installed system-wide; the baseline used a static copy at `~/cuts-bench/tools/qemu-aarch64` (set `QEMU_AARCH64`) |
| `cuts-bench` beside `CUTS_BIN` | metric 5 only | built by `cargo build --release` |

`manifest.py` copies a missing corpus file from its recorded origin when that path still exists and fails on a SHA-256 mismatch. Metric 5 records the missing prerequisites and is reported as not run when any is absent.

## Environment knobs

| Variable | Default | Meaning |
| --- | --- | --- |
| `CUTS_BIN`, `CUTS_MCP_BIN`, `BORER_BIN`, `BENCH_OUT` | required | tools under test and result directory |
| `CUTS_SRC` | unset | source tree of the cuts build; records its commit and supplies the metric 5 replay scripts |
| `BENCH_CORPUS` | `~/cuts-bench/corpus` | corpus copies |
| `BENCH_WORK` | `~/cuts-bench/work/<label>` | cuts stores, Borer caches, scratch; must be local ext4 |
| `BENCH_CPU` | `12` | logical CPU every timed process is pinned to with `taskset` |
| `CUTS_SWEEP_SLICED` | unset | `1` forces the earlier loop of 32-candidate `sweep-run` processes for metric 1 |
| `BENCH_SWEEP_CPUS`, `CUTS_SWEEP_WORKERS` | `BENCH_CPU`, `1` | optional multi-core sweep: CPUs given to both tools and the number of cuts sweep worker threads (concurrent `sweep-run` loops in sliced mode). Results go to `raw/m1-sweep-<N>w` and leave the single-CPU stores untouched |
| `SWEEP_RUN_LABEL` | unset | stores an extra metric 1 run under `raw/m1-sweep-<label>` with its own work directory |
| `SWEEP_BUDGET_S` | `900` | per-binary, per-tool time budget for metric 1. A cuts sweep that runs out is recorded as `budget_exhausted` with coverage and throughput; a Borer index that runs out is a `timeout` |
| `CUTS_PREPARE_ARGS` | unset | extra arguments for `sweep-prepare`. Unset, the build's own discovery limits apply (on int6, 1,048,576 candidates, 134,217,728 instructions, 512 MiB scanned; batch 6, ghidra-compare-1 and -2 ran so). This row used to show `--max-candidates 20000 --max-instructions 250000 --max-scan-bytes 67108864`, which no gate script sets; with those limits current builds stop discovery early (shell32: 20,000 of 34,280 candidates, speed-profile-1) |
| `CALL_TIMEOUT_S` | `120` | timeout of one CLI call or MCP request outside metric 1 |
| `BENCH_SEED`, `BENCH_SAMPLE` | `20261119`, `200` | random sample of function entries for metric 4 |
| `FIRST_ROUNDS`, `WARM_ROUNDS` | `11`, `21` | recorded rounds for metrics 2 and 3 (one extra unrecorded warm-up round each) |
| `QEMU_AARCH64` | `~/cuts-bench/tools/qemu-aarch64` when present | QEMU for metric 5 |
| `COMPETITOR_CACHE` | unset | competitor-output cache directory (see "Competitor-output cache and the fast gate" below). Unset: every step runs Borer as before |
| `COMPETITOR_CACHE_MODE` | `reuse` | `reuse`, `record`, `require` or `off`. Timed steps (`m1_sweep`, `m6_agent`) always run Borer and record its output unless `BENCH_FAST=1` |
| `BENCH_FAST` | unset | `1` only inside the fast gate (`../fast-gate`): `m6_agent.py` runs each route once and skips the extra RSS and default-budget runs; `summarize.py` reports every timing and resource row as `not measured: fast gate` |

## Steps and what they measure

Every timed process starts through `taskset -c $BENCH_CPU`. Wall time is measured around the process; CPU time and peak RSS are the kernel's `wait4` rusage for the process and its waited descendants, the numbers GNU `time -v` prints. An answer that needs several processes sums their wall and CPU and takes the largest RSS. That `wait4` RSS has a floor: Linux folds the forking process's own high-water mark into the child's at exec, so `peak_rss_kib` never reads below the resident size of the Python driver that started the process (tens of MiB, more once a large inventory is loaded). It is exact only for processes larger than the driver. `m6_agent.py` therefore also records `peak_rss_kib_gnu_time` for the one-call rows and the Borer CLI rows: one extra, untimed run of the same command under `/usr/bin/time`, whose own resident size is about 1 MiB. Use that field when comparing small processes. Inputs are read once before timing so the page cache is warm. Borer runs with `BORER_NO_UPDATE_CHECK=1` and its `XDG_*_HOME` and `HOME` redirected into the run directory.

| Step | Output | Content |
| --- | --- | --- |
| `manifest.py` | `manifest.json` | corpus paths, sizes, SHA-256, tool hashes and versions, kernel, CPU, filesystem, settings |
| `m1_sweep.py` | `raw/m1-sweep/<binary>.<tool>.json` | Whole-binary durable sweep. cuts: `import`, `sweep-prepare`, then one `sweep-run --all --workers $CUTS_SWEEP_WORKERS` process that sweeps to completion (`sweep_mode: all`). A build without `--all`, or any build with `CUTS_SWEEP_SLICED=1`, uses the earlier loop of fresh `sweep-run --max-candidates 32` processes (`sweep_mode: sliced`), so old and new builds stay comparable; complete, partial, unsupported, failed and pending counts; discovery limits and warnings. Borer: `index`; functions indexed, decompiler panics on stderr. Both: wall, CPU, peak RSS, retained bytes |
| `inventory.py` | `targets.json`, `raw/inventory/<binary>.json.gz` | Function entries of both tools, their overlap, the seeded sample (`common.stable_sample`: the lowest SHA-256 ranks of `gate-sample:<seed>:<address>`, so a changed listing moves only the entries that changed), and the fixed target function, named function and string used by metrics 2, 3 and 6 |
| `m2_first.py` | `raw/m2-first/<binary>.json` | Time to first answer for the fixed function on an empty store or cache, rotating the routes per round: cuts CLI (`analyze`, `decompile-id`, `read-decompilation` pages), cuts MCP durable chain, cuts MCP `preview_native_function` (one call, at most 128 lines), Borer CLI `decompile`, Borer MCP `load_binary` + `decompile`. With a build that has the one-call `decompile`, three more routes: `cuts_cli_onecall` (`cuts decompile <path> <address>`, one process), `cuts_cli_onecall_entry` (the same with `--assume-entry`), and `cuts_mcp_onecall` (one `decompile` tool call with the path on a fresh server) |
| `m3_warm.py` | `raw/m3-warm/<binary>.json` | Warm read of the same function: fresh CLI processes against the persisted store or index cache, and repeat calls on a live stdio MCP server. cuts's baseline routes page by artifact pin; `cuts_cli_onecall` and `cuts_mcp_onecall_live` read the whole function in one `decompile` call by binary ID and address |
| `m4_quality.py` | `raw/m4-quality/<binary>.json`, `.texts.json.gz`, `samples/<binary>/*.txt` | Mechanical quality proxy on the sample, the full text of both tools for every sampled function, and five matched side-by-side samples |
| `m6_agent.py` | `raw/m6-agent/<binary>.json` | Six agent tasks: whether one CLI or MCP call answers each, the command, its latency and whether the answer was right. cuts has two rows per task: `cuts` (the baseline route) and `cuts_one_call` (`find-function`, `find-string`, `function-at`, `decompile`, `xrefs`, `callers` given only the path), timed as `cli_cold` (a new empty store per run), `cli_warm` (a fresh process on a prepared store) and `mcp_live` (repeat calls by binary ID). Borer gets a matching `cli_cold` row with a new empty state directory per run. Each cuts one-call answer is checked against the symbol table address, the sampled function start, or Borer's answer for the same question; the compared sets are stored under `cuts_one_call_checks` |
| `m5_replay.py` | `raw/m5-replay/replay.json` | Reruns the oracle-based behaviour replay of the 97-function AArch64 fixture for both tools. Both tools' text is compiled as C and run on the oracle vectors by `score_c.py`. cuts's C-like profile is first checked for instruction evidence: its lines (read with their tokens) and the provenance document must account for every instruction of every routine. A legacy export (the SSA listing) is still executed from its IR and SSA |
| `summarize.py` | `summary.json`, `summary.md` | Gate self-check (below), per-binary table, winner per row, cuts losses ranked by gap, unmeasured items |

In the committed results under `benchmarks/results`, the pseudocode and disassembly texts of the proprietary inputs (notepad, ntdll, shell32, BootabilityBrain) are removed or redacted and kept in a private archive; see `../../results/RIGHTS-AUDIT.md`. Every count, timing and verdict stays.

## Gate self-check

`summarize.py` turns a broken step into an explicit FAILED row instead of a silent loss. The same rules apply to both tools:

- **No evidence.** A tool produced no instruction evidence on the fixture or passed none of its vectors. A tool had no function with output or none passing in a binary's native replay. A tool had no output in a binary's quality sample, or found no function in its sweep.
- **A fixture passed before.** A tool passed fixture vectors in the previous committed batch, and now it passes none or the replay did not run.
- **An answer turned wrong.** An agent-task answer (each mode: cuts `cli_cold`, `cli_warm`, `mcp_live`; Borer `cli`, `cli_cold`, `mcp_live`) was judged correct in the previous committed batch and is judged wrong now, or has no judged answer although that binary's agent tasks ran (a crash before judging or a dropped mode). The row says whether the question itself changed, for example a different sampled name. A binary whose agent tasks did not run this time (`BENCH_ONLY`) is not compared.

The previous batch is the newest `benchmarks/results/borer-compare-batch<N>` with a `summary.json` in the source tree (`CUTS_SRC`, else this checkout). `BENCH_PREVIOUS=<dir>` names another directory. `BENCH_PREVIOUS=none` turns the comparison off, and the summary says so.

FAILED rows come first in `summary.md`, are listed under `self_check` in `summary.json` and are counted as `failed_self_checks` in the tally. If any check fails, `summarize.py` exits with status 3, so `run_gate.sh` reports the step as failed. The rules are tested in `test_summarize.py` (`python3 -m unittest test_summarize`). That test includes the committed batch 3 and batch 4 results, where the rules flag cuts's fixture export without evidence and shell32's `find_function_by_name`. They also flag Borer's tar `callers`, which batch 4's gate reference judged wrong.

## Competitor-output cache and the fast gate

Borer's binary does not change between batches. With `COMPETITOR_CACHE` set, every Borer request of the gate goes through `borer_cache.py`. That module wraps the unchanged runner code (`tools.Borer`, `tools.borer_cli`, `m1_sweep.borer_index`, `inventory.pick_string`, the fixture's `capture_competitor.py`). Each output is stored under a key made of:

- Borer's SHA-256;
- the corpus file's SHA-256;
- the step;
- the item (address or task);
- the exact argv and settings, including, for MCP answers, the request's position in its session and its time limits (`CALL_TIMEOUT_S`, the `load_binary` limit);
- the SHA-256 of exactly those runner functions.

An MCP answer that Borer gave in the gate's own session (a seeded one) is valid under that producer. An answer that came from a server the cache started for a refused request is stored under a producer that also hashes the code that prepares that server (`CachedBorer.real`, `CachedBorer._catch_up`, `ensure_index`). Before that server answers, it is given every earlier request of the session, including the ones answered from the cache. A state keyed as indexed gets `borer index` first when metric 1's index was taken from the cache. A lookup accepts either producer.

Any mismatch refuses the entry, names the differing component, and runs Borer for real. The competitor's native replay results are cached the same way (`native-replay/replay.py competitor_result`). Their key adds the text's SHA-256, the original run, the image, the names and the toolchain by content hash (clang, ld.lld, libgcc, QEMU). Their producer is the translator, the image reader (`image.py`), the shim and the harness. A result whose run timed out is never stored. Scoring (`m4_quality.py`, `summarize.py`, the reference judges) always reruns on the cached outputs. The key, refusal and API are described in [`../competitor-cache/README.md`](../competitor-cache/README.md).

- **`run_gate.sh` is unchanged** and remains the gate for published speed and RAM numbers and for releases. With the cache set it reuses Borer's outputs for inventory, metric 4 and metric 5, and it still runs Borer for metrics 1 and 6, whose rows are Borer's timings. It records those outputs. A later fast gate reuses the metric 1 records and the metric 6 CLI answers. It cannot reuse the metric 6 MCP answers: the full gate asks each live MCP request six times in one session and the fast gate twice, so the session positions in the keys differ. The first fast gate after a change records its own.
- **The fast gate** (`../fast_gate.sh`, [`../fast-gate/README.md`](../fast-gate/README.md)) runs only cuts, in parallel, for every correctness row. It covers:
  - metric 1 counts and complete share;
  - the inventory;
  - metric 4;
  - metric 5 on both seeds and the fixture;
  - metric 6 verdicts;
  - the Ghidra comparison's correctness rows.

  It rescores everything with the current code, compares with batch 6 and ghidra-compare-2, and reports every timing row as `not measured: fast gate`. Use it for every batch, and the full gate for timing claims.
- `python3 borer_cache.py seed` imports a finished gate's Borer outputs into the cache. The Borer binary (`--borer` or `BORER_BIN`) is checked against the run's manifest. The producers are read from the manifest's recorded commit in the repository (`--git-dir`). A `--harness-src` tree given as well is checked part by part against that commit. Without `--git-dir` a tree is refused unless `--unverified-harness` says to accept it, and then every stored entry says so.
- Tests: `python3 -m unittest test_borer_cache`.

## Definitions that matter when reading the numbers

- **Sample domain.** Metric 4 samples function entries that both tools report. Borer's default listing leaves out import thunks and exception funclets, so those are never sampled. The same addresses go to both tools.
- **Structured.** A function counts as structured when its code lines contain `if`, `while`, `for`, `switch` or `do`, contain no `goto`, and contain no raw fallback. Fallback markers are `unknown_effects`, `unknown_continuation`, `unsupported*` and `opaque*` for cuts and `/* asm */` for Borer. cuts at the baseline starts every function with `goto L_<entry>;`, so its strict share is zero; the summary also reports the share when that single entry jump is ignored. `token_audit` in each quality file lists the tokens seen so the marker lists can be reviewed. Only the function's own body is read: Borer's `extern` prototypes and the `static inline` definitions of small callees it prints above the body (its CLI listing counts them among the declarations) are left out, so a callee's `if` does not make a straight-line caller structured. Before batch 6 they were counted; on the batch 5 samples this moves Borer's metric 4 structured count by at most 2 of 200 per binary, in both directions.
- **Lines per instruction.** Code lines after comments are removed, divided by the instruction count the same tool reports for that function. The two tools can disagree on a function's extent.
- **Named call targets and call arguments.** Among the sampled functions whose text contains at least one call, the share with at least one call whose callee is named, and the share with at least one call that shows an argument. Both tools' C-like text goes through the same parser and the same vocabulary (`c_calls` in `m4_quality.py`, rule 2 from batch 6 on; see "Call rule 2" below). Names inferred from vtable slots count as named for both tools: Borer's `class_<hex>::vfunc_<n>` and cuts's `vtable_<hex>::vfunc_<n>` (or `<Class>::vfunc_<n>` when MSVC RTTI names the class).

### Call rule 2 (batch 6 and later)

The question the row asks is: when the binary transfers control to other code, does the text tell the reader where it goes? So a "call" is a transfer of control to code the binary calls, and it is "named" when the text spells its target with a name rather than an address, a register or a variable. Both tools print things with call syntax that are not transfers of control; rule 1 (up to batch 5) treated those differently for the two tools. Rule 2 applies one definition to both:

1. **Not code.** String and character literals, comments, GCC `__attribute__((...))` lists and Objective-C `@selector(...)`, `@protocol(...)`, `@encode(...)` are removed before parsing (comments are found after literals are blanked, so a literal holding `//` or `/*`, such as the authored `L"example://fixture/*test"`, keeps its line and its call), and helper definitions a text carries for its own operations (lines starting `static inline`, Borer's `static inline uint64_t smulhi64(...) { ... }`) are skipped. Rule 1 read `%s(` inside a format string as a call to `s`, `vector_size(16)` / `aligned(16)` in Borer's vector type declarations as two named calls, and `@selector(init)` as a named call to `selector`.
2. **Balanced parsing.** A call's argument list is matched to its closing parenthesis at any depth. Rule 1 matched two levels only, so a call whose arguments nest deeper (cuts's casts make this frequent: `RecordBinding(anchor, (uint32_t)((entry + (bits & 5)) ^ high), 11)`) was not a call at all.
3. **Calls through pointers count, without a name.** `(*p)(args)`, `((T (*)(...))p)(args)`, a loaded pointer such as `(**(uint32_t*)(rdi + 0x68))(rsi ^ 1, v)`, a cast pointer such as `((uint32_t (*)(uint32_t))(a1->field_0x54))(a2 + 3)`, `p->vtable[20](args)`, `table[n](args)`, `obj->method(args)`, a call to a number (`0x61004100()`), and a call through a variable, parameter or register (`a2(x)`, `var5(x)`, `v3(x)`, `rcx(x)`) are calls whose target the text does not name. Rule 1 missed Borer's `->vtable[n](...)` form entirely, matched `(*...)(...)` only without nested parentheses (so it missed cuts's indirect calls through a loaded pointer), and counted `g64_<hex>()` (a call through a global pointer) as named. cuts prints an indirect tail jump as `__jump_indirect(x)` where Borer prints `return x();`; it is a transfer of control whose target the text does not name, so it counts as a call without a name despite its `__` spelling (point 4). The exception is a jump whose operand is a load from a table indexed by a scaled value (for example, `*(uint32_t*)(v8 * 4 + 0x1100) + 0x4000`): that is a switch whose table was not recovered, for which Borer prints no call, so it is an operation.
4. **Operations spelled as calls are not calls, for either tool.** cuts spells every operation without a C operator `__name(...)` (`__x86_system_syscall`, `__shift_arithmetic_right64`, `__opaque`); Borer spells some `__builtin_*`/`__interrupt` and many without the prefix: instruction mnemonics and their width variants (`syscall`, `bsr64`, `bsf32`, `lzcnt`, `rbit`, `bswap`, `rotl`/`rotr`, `cmpxchg32`, `xadd32`, `atomic_add32`/`_sub`/`_and`/`_or`/`_xor`, `rdtsc`, `stmxcsr`, `movhps`, `pextrw`, `fcvtzs64`), arithmetic helpers (`mulhi64`, `smulhi32`, `uaddo64`, `saddo32`, `ssubo64`, `smulo32`, `umin`, `umax`, `min`, `max`, `align_up`), a C99 macro (`isunordered`), a Windows SDK macro (`HRESULT_FROM_WIN32`) and the inline TEB accessor `NtCurrentTeb()` (`winnt.h` defines it as a read of `gs:[0x30]`; no call instruction exists). The list is `OPERATION` in `m4_quality.py`: the families above, collected from every callee spelling in the committed batch 5 texts of both tools that is not a symbol of its binary (plus a few mnemonics of the same families such as `tzcnt`, `rdrand`, `cpuid`). Of all eight binaries' symbols only `syscall` matches it, as a libc import of tar and python3.12; by point 5 a `syscall(...)` there is a named call for both tools, while in ntdll (no such symbol) it is the instruction. Neither tool's helper names a call target, and counting one tool's helpers but not the other's measured spelling, not naming.
5. **A symbol of the binary is always a call target.** The binary's own import, export and symbol-table names (`llvm-readobj --coff-imports --coff-exports` for PE, `llvm-nm -D`/`llvm-nm` for ELF and Mach-O, stored as `raw/m4-quality/<binary>.symbols.json.gz`) win over rule 4: `__stack_chk_fail`, `__errno_location`, `__memcpy_chk`, `__cxa_throw`, ntdll's `__isascii` are calls and named for both tools, where rule 1 dropped every `__` name of both. So are the MSVC run-time routines a PE image links statically and therefore lists no symbol for (`__chkstk`, `__security_check_cookie`, `__report_gsfailure`, `__GSHandlerCheck`, `__C_specific_handler`, `__CxxFrameHandler3`/`4`; `RUNTIME_ROUTINE` in `m4_quality.py`): `call __chkstk` is a call instruction, which Borer names.
6. **A dispatcher is not the target.** A call through the Control Flow Guard dispatcher (`_guard_dispatch_icall`, `__guard_dispatch_icall_fptr`, the XFG variants) jumps to a target held in RAX; the dispatcher's name says nothing about that target, so such a call is a call without a name for either tool (Borer prints the dispatcher as `sub_<hex>()`, cuts as `_guard_dispatch_icall(...)`; cuts names the call by its target when RAX holds a constant or an import slot, which then counts as named). `_guard_check_icall` is a real call to the check routine and is named. A structured exception filter, Borer's `__except (F::__filter_0())`, is not a call the function makes: the exception dispatcher runs the filter funclet through the unwind data (`__C_specific_handler`), and cuts prints nothing for it. The whole `__except (...)` condition is removed before parsing (point 1), whether `F` is a symbol (`inspectSample::__filter_2`) or the function's own placeholder (`sub_2840::__filter_1`).
7. **Placeholders are not names.** `sub_`, `fn_`, `loc_`, `func_`, `j_`, `nullsub_`, `thunk_`, `unk_`, `code_` followed by hex (with Borer's `__<reg>` suffix), `g<bits>_<hex>`, `data_<hex>`, variables (`a<n>`, `v<n>`, `var<n>`, `arg<n>`, `param_<n>`, `local_*`, `home_*`, `stack_*`, `field_*`) and register names, unless the spelling is a symbol of the binary (BootabilityBrain has a function `local_part_ok`).
8. **Casts, prototypes and type definitions are not calls.** A parenthesised group that is a cast's type, including the parameter list of a function-pointer type inside the cast (rule 1 counted Borer's `(uint64_t (*)(uint64_t, uint64_t))` as a call with arguments), is never a call or an argument list, and neither is an `extern` prototype, a `typedef` line or a definition (`static inline void f(void) { ... }`, `uint64_t sub_2400(uint64_t rdx) {`). A statement keyword or a variable before `*` is code, not a pointer return type: `return *sub_1234(x);` and `v3 * GetFoo(a);` are calls. A callee spelled as one of C's own type words (`uint64_t (*)(...)`) is a type; a name that only looks like a typedef (`\w+_t`, all capitals) is a type only when a function-pointer declarator follows it (`DWORD (*)(...)`). A parenthesised type that the text itself declares with `typedef` (Borer's `u64x2`, `u8x16`) is a cast: `(u64x2)(x)` is not a call through a pointer. (A first rule 2 draft took every `\w+_t` and all-capitals spelling for a type and so dropped real calls of both tools, `PyLong_FromSsize_t(...)` in python3.12 and `OUTLINED_FUNCTION_0(...)` in BootabilityBrain, and read Borer's vector casts as calls.)

Everything else spelled as a callee is a name: imports, exports, symbols, demangled C++ (`DirectUI::Element::GetAdjacent`), Go functions, including Borer's spelling of a Go method with its package path and receiver (`go/printer.(*printer).print(...)`, `runtime.(*fixalloc).alloc(...)`), cuts's DLL-qualified ordinal imports from before batch 6 (`Sample.Records_ordinal_77(x)`; Borer prints the same call as `sample_records_ord77(x)`), C++ names with template arguments and ABI tags read as one callee (`example::array<...>::reserveSlot[abi:sample2]()`), Objective-C stubs (`objc_msgSend$count`), Borer's variants such as `RtlAllocateHeap__rdx`, and names either tool infers. Inferred names count: Borer's role names (`class_<hex>::ctor_or_dtor`, `pool_alloc`, `refcounted_release`) and recognised idioms (`wcslen` for an inlined string-length loop) count as named, as do cuts's inferred `main` and vtable-slot names. The rule does not judge whether an inferred name is right. A dotted callee is a qualified name unless its first part is a variable placeholder (point 7): `var1.fn(x)` and `a1->f.g(x)` are calls through a field, and so is any callee after `->`. A cast before the name does not change this: `(uint32_t)Sample.Records_ordinal_10(0x10)` is a named call, `(uint64_t)var1.fn(2)` one through a field. (The batch 6 tracks first drew this line differently: one read every name after `.` as a qualified name, the other only spellings with a `/` or a `.(*T)` part. On the batch 5 texts neither tool prints a call through a struct value's member, so the union of the two is the rule.)

`python3 m4_quality.py --rescore <results dir> [out.json]` recomputes metric 4 from a finished run's stored texts under both rules without running either tool (WSL with the LLVM tools, or with `raw/m4-quality/*.symbols.json.gz` present). Each quality file also keeps the rule 1 numbers (`*_rule1` keys). The parser is `call_sites` and `c_calls` in `m4_quality.py`, tested in `test_m4_quality.py` (`python3 -m unittest test_m4_quality`), with expected calls and counts worked out by hand from authored examples. To inspect recorded text locally, regenerate metric 4 using the matching corpus digests in `corpus.json` and rescore the resulting directory.

Batch 5 texts rescored (`benchmarks/results/borer-compare-batch5`, seed 20261119, 200 functions per binary), share with named call targets among functions with calls, cuts / Borer:

| binary | rule 1 | rule 2 | functions with calls, rule 1 | rule 2 |
| --- | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 70.6 / 68.2 | 64.8 / 64.3 | 177 / 176 | 182 / 182 |
| pe-x64-ntdll.dll | 76.1 / 85.8 | 74.4 / 74.6 | 113 / 169 | 125 / 126 |
| pe-x64-shell32.dll | 54.8 / 60.3 | 46.6 / 53.4 | 186 / 184 | 191 / 191 |
| elf-x64-tar | 86.1 / 82.4 | 85.9 / 85.9 | 180 / 182 | 184 / 185 |
| elf-x64-python3.12 | 86.0 / 82.3 | 83.6 / 80.3 | 171 / 175 | 177 / 178 |
| elf-a64-gofmt | 100.0 / 100.0 | 100.0 / 100.0 | 176 / 180 | 176 / 176 |
| macho-arm64-BootabilityBrain | 99.4 / 100.0 | 99.4 / 100.0 | 161 / 152 | 162 / 153 |
| macho-arm64-gofmt | 100.0 / 100.0 | 100.0 / 100.0 | 173 / 175 | 173 / 173 |

Rule 2 lowers cuts's shares too (shell32 54.8 to 46.6: its `_guard_dispatch_icall` calls are no longer names), and it removes most of Borer's ntdll lead, which came from `NtCurrentTeb()` and `syscall()` in functions whose only "call" was one of them (Borer had 169 functions with calls on ntdll under rule 1 against 126 under rule 2). The call-argument share uses the same parser; rescored batch 5, cuts / Borer, rule 1 then rule 2: notepad 96.0/94.3, 96.2/90.7; ntdll 100.0/95.3, 96.8/95.2; shell32 98.9/97.3, 99.0/95.8; tar 87.8/88.5, 88.6/88.6; python3.12 99.4/96.0, 99.4/95.5; elf gofmt 100.0/98.9, 100.0/98.9; BootabilityBrain 100.0/93.4, 100.0/87.6; macho gofmt 100.0/98.9, 100.0/98.3. The rule 2 numbers are from the reviewed parser (point 8, the Go method spelling, `@selector` and `static inline` helpers, the MSVC run-time routines); the first draft had tar 85.9/85.0, gofmt 100.0/99.4 (ELF) and 100.0/98.9 (Mach-O), BootabilityBrain 96.8/96.6, and tar call arguments 88.6/88.8; the reviewed names-track parser alone, before the qualified-name union (shell32 cuts 45.5 instead of 46.6: `Windows.Storage_ordinal_850(...)` was a call through a field) and the C++ names with template arguments and ABI tags (BootabilityBrain Borer 99.3 instead of 100.0: `...::__throw_out_of_range[abi:...]()` was a call through an array element), had shell32 45.5/53.4 and BootabilityBrain 99.4/99.3. The batch 6 repair of the integration (cuts's `__jump_indirect(x)` counted as a call without a name unless it is an unrecovered switch, `__except (...)` filters not counted, literal-aware comment stripping, a cast before a qualified name, keywords before `*`) moved notepad Borer from 64.5 to 64.3 (183 to 182 functions with calls) and its call arguments from 90.2 to 90.7, ntdll from 75.0/75.4 to 74.4/74.6 (124 to 125 cuts functions with calls) and python3.12 cuts from 84.6 to 83.6 (175 to 177); no other share changed (`--rescore` in WSL with the corpus symbols). These rows describe the batch 5 build; the batch 6 gate measures the build that names more call targets (see the results' notes).
- **Informational rows.** "Share of functions finished without a partial/failed/panic flag" (metric 1) is published with its values, its note and the tool ahead (`leader`), but its winner is `informational` and it counts as neither a win nor a loss in the tally (`tally.informational`), here and in the fast gate (owner decision of 2026-11-25). Borer has no partial state, so its value is 100% by construction. The row "... AND passing replay" (metric 5) carries the comparison and still counts. The fast gate judges an informational row on cuts's value alone. Tests: `test_summarize.Informational`, `test_fast_gate`.
- **Functions discovered.** cuts's number is sweep candidates, Borer's is indexed functions including import thunks and funclets. They follow different discovery rules; the overlap is in `targets.json`.
- **First answer.** The full pseudocode of the function. cuts's one-call preview only counts when it returned every line.
- **One call.** Metric 6 asks for an answer from a single CLI command or MCP request given only the binary and the query. A route that needs earlier setup calls (a sweep and `xref-build` for cuts's `xref-to`) is recorded as needing setup, with the setup cost.

## Limits

- Wall time of the cuts sweep is mostly waiting, not computing: in the baseline its CPU time was 20 to 45 percent of its wall time on one CPU, and two runs of the same sweep differed by up to 4.9 times while the Windows side of the host was busy. Repeat metric 1 and read the spread before comparing two builds.
- All timings share the host with whatever else is running. `load_average_1m` is stored with every result, but work on the Windows side of a WSL host does not show up there; the baseline also kept a host CPU log (`host-load.csv`).
- Metric 5 checks behaviour for one compiler-generated AArch64 fixture. The real corpus has no oracle, so metric 4 is a proxy for readability and says nothing about correctness.
- The AArch64 ELF class is represented by a Go toolchain binary because no other real AArch64 ELF was on the machine.

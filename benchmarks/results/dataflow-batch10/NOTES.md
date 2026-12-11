# Batch 10, dataflow track: data-flow questions an agent can ask

Branch `dataflow-batch10`, started from int8 `0b605dd`. Track CPUs 7-9.

## State and next steps

- [x] Design (this file).
- [x] `src/onecall/dataflow.rs`: function loading, backward slice, forward uses, caller arguments (written by the first agent, committed unbuilt as 426ec9a; compiles).
- [x] CLI commands `value-origin`, `value-uses`, `caller-args` and MCP tools `value_origin`, `value_uses`, `caller_args` (also in the `core` tool group). Docs: `docs/agent-workflow.md` (section "Data-flow questions") and one README row.
- Resumed 2026-11-25 by a second agent after a usage-limit stop.
- [x] Unit tests on fixtures (`src/onecall/dataflow_tests.rs`: SysV backward/forward/caller, Windows x64 string argument, clobbered register says unknown, hostile arguments, truncated and junk code) and one MCP test (`data_flow_tools_answer_by_path_and_reject_bad_arguments`).
- [x] Real-binary demonstration, independent check of 88 call sites (86 agree, 2 honest not_found), time and RSS: sections below.
- [x] int8 (`0b605dd`) is already an ancestor (nothing to merge). `cargo fmt --check` clean. Full Linux suite (WSL, release, CPUs 7-9) on `ba10a54f`: 1,817 passed, 0 failed, 25 ignored (int8: 1,810 / 0 / 25; +7 new tests). Full Windows GNU suite: 1,805 passed, 0 failed, 23 ignored (int8: 1,798 / 0 / 23). Fast gate: identical to plain int8 row by row and fact by fact (section below). Track finished; next steps at the end.

## Design

### What it answers

Three questions, each one CLI command and one MCP tool, by path or binary ID:

| CLI | MCP tool | Question |
|---|---|---|
| `zword value-origin <target> <at> --what <what>` | `value_origin` | Backward, inside one function: where does this value come from? |
| `zword value-uses <target> <at> --what <what>` | `value_uses` | Forward, inside one function: where does this parameter or call result go? |
| `zword caller-args <target> <function> --arg N` | `caller_args` | One level up: what does each direct call site pass as argument N of this function? |

`at` is an instruction address (hex); the function is the indexed function that contains it. `what`:

- `value-origin`: `arg:N` (argument N, 1 is the first, of the call at `at`), `target` (the destination of the indirect call at `at`), `return` (the value in the integer return register at the return at `at`, or at every return of the function when `at` is not a return), `store` (the value the instruction at `at` stores to memory; `store-address` for the address it stores to), `reg:NAME` (the register as the instruction at `at` reads it).
- `value-uses`: `param:N` (parameter N of the function containing `at`), `result` (the integer result of the call at `at`).

### Where the values come from

Nothing new is stored. For each function needed the tool:

1. loads the function's stored graph (a swept binary, or a graph a previous one-call tool saved), or analyses the function from the image and saves the graph in the existing graph format, as `decompile` does;
2. runs the decompiler pipeline of the current profile on that graph in memory (`decompile::pipeline::run_owned_with`) and keeps the simplified SSA function (`hir::Function`), the recovered call table and the function summary. The stored semantic documents do not hold SSA values (the `ssa` slot of an emitted function holds the provenance document), so this is computed at read time; the cost is measured below;
3. for `reg:NAME` only, builds the unsimplified SSA of the same IR with reads recorded (`ssa_build::build`, `record_bindings`), because the simplified function no longer says what a register held at an instruction.

The pipeline output is not saved by this tool and the decompiler's output does not change.

### The slice

Backward from a value, the walk passes through: phi (every input), zero and sign extension, truncation, bit insertion, select (both arms), and arithmetic (every operand; the operator is recorded on the path). It stops at a source:

| `kind` | Meaning |
|---|---|
| `constant` | An immediate or folded constant; with `string` (observed bytes of a read-only string at that address), `symbol` (a data symbol) or `function` (a function start) when the image names it |
| `parameter` | The function's own incoming argument N: the entry value of an argument register of the assumed convention, or a load of an incoming stack slot |
| `entry_register` | The entry value of a register that is not an argument register (a callee-saved register, the stack pointer) |
| `call_result` | What the call at `call_site` left in its return register; with the callee |
| `load` | A value read from memory, with its address as an expression and, when the address is a constant, the symbol there; `through_memory` says why the walk did not continue |
| `stack_address` | The address of a slot of the function's own frame (entry stack pointer plus an offset) |
| `unknown` | With `reason`: an unmodelled instruction, a register a call clobbers, a limit of this walk |

A load is followed to the stored value only when the store chain before it proves it: the nearest earlier store on the same memory state chain to the same address expression (same base value and constant offset, same width), with every store between them to the same base at a disjoint offset. Stack slots (base = entry stack pointer) are in addition followed across calls and stores through other pointers under the stated assumption `frame slot not written through another pointer`, which the answer lists per source. Everything else through memory ends as `load`.

Limits, all reported when hit: 64 sources, 512 values visited, depth 48, 32 defining instructions per answer, 256 store-chain steps per load.

Forward from a value, the walk follows the same transparent operations to the sinks: `call_argument` (call site, callee, argument number), `call_target`, `store_value`, `store_address`, `load_address` (dereferenced), `compare` (with the other operand when it is a constant), `branch_condition`, `return`. A value that reaches a store is not followed through memory; the answer says so.

### Across calls

`caller-args` reads the direct call sites of the function from the reference index (the one `callers` uses: direct calls, tail jumps, calls through a named import slot), pages them (`offset`, `limit` 1..=32 call sites, default 8), and answers the backward question for argument N at each site. A site whose caller cannot be analysed within the call's budget is a row with its own status. `parameter` sources name the caller's own parameter, so the agent repeats the question one level up. No fixpoint, no summaries of callees, no whole-program claim.

### Observed and inferred

Observed: instruction addresses (`at`, `defined_at`, `call_site`), string bytes, symbol and import names from the image's tables. Inferred: everything else: the function boundary, the graph, the lifted semantics, the assumed calling convention, the argument count of a call, every source and sink. The reply carries `inferred` and `observed` lists and `limits` (the model's limits as fixed text plus what this answer hit).

### Status

- `complete`: every path of the slice ended at a source other than `unknown`, the function's graph and SSA are complete, nothing was cut.
- `partial`: anything else that still has an answer, with `partial_reasons` (graph partial, lifted form partial, an `unknown` source, a limit hit, reference index partial for `caller-args`). An under-approximated slice is never `complete`.
- `not_found`: no function contains `at`; no call, store or return at `at`; no such argument.
- `unsupported`: the image or architecture has no native analysis; the pipeline fell back to the legacy SSA (no value graph).
- `failed`: the analysis of the function failed.
- `preparing`: the function index or reference index is still being built (the existing protocol).

### Reply shape

`detail=brief` (default): `status`, `question`, `function`, `sources` (or `uses`, or `call_sites`), `summary` (one line per distinct source kind), `partial_reasons`, `inferred`, `next_offset`. `detail=full` adds `defined_at` per source, the path of operators, the convention and its basis, graph and SSA status, `limits` text, timing of the read-time analysis.

### Left out

- Floating-point and vector argument registers; struct arguments split across registers; variadic float counts.
- Memory other than the proved store-to-load cases above; no points-to analysis; no heap modelling.
- Indirect calls as call sites of a function (`caller-args` lists only statically encoded direct calls and named import slots).
- Values through callee side effects (out-parameters): a pointer passed to a callee and loaded afterwards ends as `load`.
- Go register ABI results beyond the first, Objective-C message send selectors as callee identity.
- Legacy-profile functions and architectures the native pipeline does not build (answer `unsupported`).

## As built (head `ba10a54f`)

The design above is what was built, with these additions found while checking:

- A load reached on several paths is one source row; `not_followed_because` lists each reason (was one row per reason).
- A call site the reference index gives a function whose recovered graph never reaches it (python3.12: split cold parts entered by a jump) answers `not_found` with `reason: outside_recovered_graph` (in `caller_args` rows) or `not_in_recovered_graph` (`value_origin`, `value_uses`), and says nothing is known about it. Before, `caller_args` called these "No call instruction".
- MCP calls run in the heavy lane (a memo key per question), and their answers are not put in the server's result cache; the process keeps the last 16 analysed functions (each under 60,000 SSA values) in memory.

Shared-file edits (registration only): `src/onecall.rs` (`pub mod dataflow;` before the tests module), `src/main.rs` (three `Command` variants at the end of the enum, three match arms at the end of `run`), `src/bin/zword-mcp.rs` (three request structs before `detail_argument`, three tools after `cancel_sweep`, three names at the end of the `core` tool group, one test at the end of the tests module), `docs/agent-workflow.md` (subsection before "Brief and full answers"), `README.md` (one row at the end of the tool-call table).

### Commands, one example each (trimmed replies, WSL release build)

```
$ zword value-origin elf-x64-tar 0x1f432 --what arg:1
{"expression":"0x5572f","place":"rdi","sources":[{"kind":"constant","value":"0x5572f","string":"TAR_UNAME"}],"status":"complete"}

$ zword value-uses pe-x64-ntdll.dll 0x18000c420 --what param:1        # RtlSetThreadPreferredUILanguages
{"place":"rcx","status":"complete","total":14,"use_kinds":{"branch_condition":3,"call_argument":3,"compare":8},
 "uses":[{"against":"ne 0x0","at":"0x18000c44d","derived":true,"kind":"compare"},...,
         {"argument":1,"at":"0x18000c494","callee":"sub_18000bfd4","kind":"call_argument"},...]}

$ zword caller-args pe-x64-ntdll.dll RtlAllocateHeap --arg 3 --limit 3
{"call_sites":[{"call_site":"0x1800029fb","caller":{"name":"LdrQueryImageFileKeyOption",...},
   "expression":"phi([entry_sp+0x28]+0xc, [entry_sp-0x468])",
   "sources":[{"index":5,"kind":"parameter","place":"stack+0x28"},{"kind":"constant","value":"0xc"},
              {"address":"entry_sp-0x468","frame_slot":true,"kind":"load",
               "not_followed_because":"the call at 0x180002883 may have written the memory; the call at 0x1800029cd may have written the memory"}],
   "assumptions":["a lower stack address is handed out: writes through it are assumed to stay inside its own object"],
   "status":"partial"},...],"next_offset":3,"status":"partial"}

$ zword caller-args elf-x64-tar open --arg 2
{"call_sites":[{"call_site":"0x1248e","place":"rsi","sources":[{"kind":"constant","value":"0x0"}],"status":"complete"},
  {"call_site":"0x12774","sources":[{"kind":"constant","value":"0x42"}],"status":"complete"},...],"next_offset":8,"status":"partial"}
```

MCP equivalents: `value_origin {"path":"tar","at":"0x1f432","what":"arg:1"}`, `value_uses {"binary_id":"...","at":"0x18000c420","what":"param:1"}`, `caller_args {"binary_id":"...","name":"RtlAllocateHeap","arg":3}`.

### Independent check (`check_sites.py`, report `check-sites-ba10a54.json`)

`llvm-objdump` 18 (Intel syntax on x86-64) is parsed. For each direct call, the last write of the argument register (arguments 1 and 2: rdi/rsi SysV, rcx/rdx Win64, x0/x1 AArch64) is found by a backward scan inside straight-line code (it stops at branch targets, call targets, padding and branches). Classes with a known expectation: `constant` (mov imm, xor self, AArch64 mov #imm), `address` (rip-relative lea, adrp+add), `call_result` (mov rdi, rax right after a call; AArch64 x0 untouched since a bl), `load` (a global load through rip), `clobbered` (x86: the last write is an earlier call, so the answer must not be complete). Four sites per class per binary, chosen by a hash of the address; zword is asked `value-origin --detail full`.

| ABI | binaries | sites | agree, complete | agree, partial | differ |
|---|---|---|---|---|---|
| SysV x86-64 | elf-x64-tar, elf-x64-python3.12 | 36 | 28 | 6 | 2 |
| Windows x64 | pe-x64-notepad.exe, pe-x64-shell32.dll | 40 | 17 | 23 | 0 |
| AArch64 (Apple AAPCS) | macho-arm64-BootabilityBrain | 12 | 12 | 0 | 0 |

"Agree, partial": the sources are exactly the expected ones and the status is `partial`, mostly because the function's decompiled form is partial (`inferred_call_abi`). All 14 answered `clobbered` sites say `unknown` with status `partial` (cases that must say unknown). The 2 differences are python3.12 call sites (0x432a53, 0x4b44cd) after a call whose next instruction the containing function's recovered graph never reaches: zword answers `not_found` with `not_in_recovered_graph` (function_at also reports the ownership unresolved); no wrong source is given. The checker's first version scanned across a function start; that was fixed before these numbers. The AArch64 sample has no `load` or `clobbered` class (the checker does not classify AArch64 loads, and a bl defines x0). Go binaries are not checked.

### Time, peak RSS, reply size (`measure.py`, `measure-ba10a54.json`)

One process per command, pinned to CPU 7, under `/usr/bin/time`. Cold = fresh store (import, function index and reference index inside the call); warm = same command, new process, same store (graphs are saved; the SSA is recomputed each process).

| command | s | peak RSS MiB | reply bytes | status |
|---|---|---|---|---|
| python3.12 `callers PyErr_SetString`, cold (reference) | 0.28 | 36.8 | 3,883 | partial |
| python3.12 `caller-args PyErr_SetString --arg 2`, cold | 0.47 | 36.7 | 4,881 | partial |
| same, warm | 0.05 | 28.7 | 4,696 | partial |
| same, warm, `--limit 32 --offset 8` | 0.89 | 31.1 | 14,907 | partial |
| python3.12 `value-uses param:1`, warm | 0.01 | 21.9 | 1,298 | complete |
| shell32 `callers CoCreateInstance`, cold (reference) | 0.49 | 66.8 | 2,980 | partial |
| shell32 `caller-args CoCreateInstance --arg 1`, cold | 1.47 | 66.8 | 5,493 | partial |
| same, warm | 0.19 | 45.0 | 5,308 | partial |
| same, warm, `--limit 32 --offset 8` | 1.50 | 56.4 | 14,628 | partial |
| shell32 `value-origin 0x180051cbe --what arg:1`, cold | 0.58 | 53.4 | 1,538 | partial |
| same, warm, brief / full | 0.10 / 0.11 | 28.8 / 28.7 | 1,353 / 1,990 | partial |
| shell32 `value-origin 0x180051b40 --what return`, warm | 0.10 | 28.8 | 3,008 | partial |
| ntdll `caller-args RtlAllocateHeap --arg 3`, cold | 0.53 | 30.0 | 7,604 | partial |
| same, warm, `--limit 32 --offset 8` | 1.56 | 32.6 | 20,709 | partial |
| ntdll `value-origin 0x18000c7e4 --what arg:3`, cold / warm | 0.18 / 0.03 | 28.8 / 22.7 | 2,055 / 1,872 | complete |

Peak RSS of each data-flow command is at or below the `callers` reference on the same binary. The cost is the in-memory pipeline, about 50 ms per caller function on shell32 (32 sites in 1.5 s). The python3.12 `value-origin` row the script picked is outside its function's graph (`not_found`), so it is not listed. Replies are bounded: at most 64 sources, 32 sites or 256 uses per page.

### Fast gate against plain int8 (same session, CPUs 7-9, `FAST_GHIDRA=0`)

Base: int8 `0b605dd` (`~/zword-bench/b10-dataflow-base`), run 04:06-04:13; head `ba10a54f`, run 04:13-04:21 (+0700), back to back, both against the published Borer baseline. Results in WSL `~/zword-bench/b10-dataflow-results/fast-{base,ba10a54}`.

- Both verdicts are the same `FAIL` with the identical 11 reasons (python3.12 `callers` agent task, gofmt Mach-O `find_by_string`): these are int8's own, present in the base run.
- All 283 rows are identical between base and head (status, winner, values); tallies equal (zword 88, tie 65, Borer 16, n/a 2); facts identical.
- Speed guard, head vs base sweep instructions: +0.11% (gofmt ELF), +0.12% (python3.12), +0.02% (tar), +0.19% (BootabilityBrain), +0.14% (gofmt Mach-O), +0.18% (notepad), +0.06% (ntdll), +0.15% (shell32), all within 1%; no sweep code changed. Peak RSS head vs base: -2.2%, +0.5%, -4.2%, +2.9%, -4.1%, -3.6%, -1.4%, -2.5% (the one rise, BootabilityBrain +2.9%, is inside the run-to-run spread the other rows show in both directions). Neither run has a speed-guard reason.

## What is not done

- Floating-point and vector arguments, struct arguments split across registers; Go register ABI (gofmt binaries are not checked).
- Memory beyond proved store-to-load pairs: no aliasing or points-to; out-parameters and callee side effects end as `load`.
- Indirect callers (vtables, function pointers) are not call sites of `caller_args`.
- Call sites outside the containing function's recovered graph (split cold parts) get no answer.
- Answers are not kept in the MCP result cache.

## Next steps (most valuable first)

1. Answer call sites in split cold parts: analyse the part from its jump-in entry (the reference index knows the jump), so `caller_args` covers python3.12's error paths.
2. Expand a `call_result` one level into the callee's `return` slice in the same reply, so a chain of wrappers resolves without extra calls.
3. Checker classes for AArch64 loads and frame-slot round trips, and a Go-ABI convention so the gofmt binaries can be checked.

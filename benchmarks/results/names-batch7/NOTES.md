# Names, batch 7

Track: NAMES. The target rows were the named-call-target shares that zword lost on `bbf46c8`, plus two related items: library-function identification for statically linked code, and printing a function's own table name in its definition.

The results below come from the fast gate (`benchmarks/replay/fast_gate.sh`) on commit `ce3e901`, on CPUs 12-15. See "Fast gate" for its conditions. The commit after it adds only this directory.

## What zword left unnamed, and why

The per-function texts of `borer-compare-batch6`, `ghidra-compare-2` and `mainstream-compare-1` were compared call site by call site. The scripts are in `scripts/`:
- `diff_calls.py`: the functions where the other tool names a call and zword names none;
- `unnamed_callees.py`: the callees of zword's functions whose calls are all unnamed.

Both use `m4_quality`'s own parser (rule 2).

| Loss | Cause found in the texts | Fixed here? |
| --- | --- | --- |
| notepad vs Ghidra (64.8 / 71.1) | Four statically linked MSVC run-time routines that zword printed as `sub_<hex>`: `atexit` (5 sampled callers), sized `operator delete` (4, Ghidra's `_o_free`), `_vsnwprintf` (2, Ghidra's `FID_conflict:_vsnprintf`), and MSVC delay-load thunks (4). Ghidra's lead in `0x1400030d0` (`AcquireSRWLockExclusive`) is an extent difference: zword prints a one-jump thunk there | yes, except the extent case |
| shell32 vs Borer (46.6 / 53.4) | In 8 of the 17 functions Borer names and zword does not, the call is to MSVC's sized `operator delete` (Borer calls it `pool_alloc`). Four are delay-load thunks. The rest are Borer's role guesses (`class_<hex>::ctor_or_dtor`, `refcounted_release`) and its `wcslen` idiom for an inlined loop | the delete calls and the thunks |
| ntdll vs Borer (74.4 / 74.6) | One function: Borer's `wcslen` idiom for an inlined loop (`0x180141bac`). That is idiom recognition in the structure track, not a call target | no |
| tar vs Borer (85.9 / 85.9, one call site) | `0x10950`: Borer's `memset` idiom for an inlined `rep stos`. `0x487c0`: Borer prints `obstack_alloc_failed_handler()` for a call through tar's own (stripped, gnulib-internal) function-pointer variable at `0x6ae28`. That variable is not an import: its slot has an `R_X86_64_RELATIVE` relocation, so no table of the binary names it | no. Calls through an imported variable are now named (see below), but this one is not imported |
| tar and python3.12 vs Ghidra (`__stack_chk_fail`) | Not a naming gap. zword's text omits the stack-canary check by design: the condense track prints `the stack canary at fs:0x28 is intact: its copy in the frame and its checks are not shown`, and Borer does the same. Ghidra prints the check and its `__stack_chk_fail()` call, which the rule counts as a named call | no; it belongs to the condense track |
| notepad vs GhidraMCP (64.8 / 75.8) | The same causes as notepad vs Ghidra | yes |
| tar vs r2dec (84.2 / 90.2), python3.12 vs r2dec (83.1 / 85.3), ntdll vs radare2 (74.4 / 86.2) | These come from the mainstream scorer, which calls `c_calls` without the binary's symbol list. Three things result. (1) Every `__`-prefixed import zword prints counts as an operation: `__vsnprintf_chk`, `__sprintf_chk`, `__cxa_finalize`. radare2's spellings drop the underscores (`vsnprintf_chk`) and count as named. (2) radare2's ghidra-plugin helpers (`swi`, `CONCAT71`, `LOCK`, `SUB168`) count as named calls; 42 of radare2's 54 ntdll leads are `swi(0x2e)` in system-call stubs. (3) Most other leads are functions whose extent differs, where radare2 decompiled a neighbour (python3.12 `0x44bb76`: zword's 5 instructions, radare2's `PyErr_SetString` call) | no. These are scorer and extent effects. Changing the scoring rules was out of bounds for this track |

## What changed

### Names from the tables, through thunks (observed)

All of this is in `src/decompile/callees.rs`.

- **Jump-thunk chains.** A start whose first instruction is `jmp rel32` to a named start takes that start's name. The named start can be an import thunk, an export, or another such jump. Chains are followed to a fixed point, at most four hops. notepad's sized `operator delete` (`0x140001c84`) is `jmp 0x1400025e0`, which is `jmp` to the `_o_free` import thunk. Before, only one hop was followed. The new source `NameSource::JumpThunk` ranks below a library rule (next section), so a routine identified from its own code keeps its own name. The E9 edges are kept as a sorted flat vector, not a hash map of vectors.
- **MSVC delay-load thunks.**
  - The linker emits `lea rax, [__imp_X]; jmp __tailMerge_<dll>` for each delay-loaded import. A thunk is named after the import whose delay-load row it loads, but only after the routine it jumps to has been decoded as that module's tail merge (`tail_merge_descriptor`). On one straight path, that routine must set rdx from rax, set rcx to the address of the descriptor whose row the thunk loads, make one direct call, not write rax after it, and end with `jmp rax`.
  - A call to the thunk is printed under the import's name, with `/* via sub_<thunk> */`.
  - The thunk's own tail call is printed `GetOpenFileNameW(rcx) /* via sub_<tail merge> */`.
  - Checked against conpty's PDB, whose `__imp_load_napi_*` thunks the rule names: see "Precision".
- **Calls through an imported variable.** On ELF, a `STT_OBJECT` import slot holds the variable's address. `(**slot)()` is a call through the function pointer the variable holds, and is now printed `variable()`, the C spelling of that call. This has no effect on the corpus; tar's case is not an import (see the table above).

### Library routines identified from their code (inferred)

The rules are in `src/libid.rs`, with tests in `src/libid_tests.rs`.

zword ships no signature database, so there is no signature data and no data provenance to record. Each rule is code written from the routine's published source shape:
- MSVC's `utility.cpp`, `delete_scalar_size.cpp` and `delayimp.h`;
- the UCRT headers `corecrt_wstdio.h` and `corecrt_stdio.h`;
- `TraceLoggingProvider.h`;
- GCC's `crtstuff.c`.

No other tool's output or signature files were used. Each rule checks what the decoder reads:
- the imports each call reaches, through the image's own import table and thunks;
- the constants the routine passes;
- its length.

A shape that several library routines share is named only when the operands decide which routine it is. Ghidra's `FID_conflict` cases are the example.

| Rule | Names | What must hold |
| --- | --- | --- |
| `msvc_onexit` | `_onexit` | At most 40 instructions. Exactly two calls, to `_crt_atexit` and `_register_onexit_function`; the UCRT's private `_o_` exports count. A `cmp qword [rip+x], -1` sentinel test. No `sbb` |
| `msvc_atexit_inlined` | `atexit` | The same, with the `neg; sbb` conversion to 0 / -1. This is atexit with `_onexit` inlined, the shape found in rustfmt.exe's PDB, where it is atexit |
| `msvc_atexit` | `atexit` | At most 12 instructions. One transfer, to the identified `_onexit`, and the `sbb` conversion |
| `ucrt_vsnprintf` | `_vsnwprintf` / `_vsnprintf` | Two calls. The first goes to a getter whose whole body is `lea rax, [rip+x]; ret`. The second goes to `__stdio_common_vswprintf` / `__stdio_common_vsprintf`, with `(*getter() \| 1, a0, a1, a2, NULL, a3)` traced symbolically through registers and stack slots, and `cmovs` clamping to -1. Other option bits, another argument order, or a locale argument name nothing (tested) |
| `ucrt_printf_options` | `__local_stdio_printf_options` | The getter above |
| `msvc_sized_delete` | `operator delete` | Called from at least 3 functions that have the scalar deleting destructor's flags test (`test r8, 1; jcc` around `mov edx, <size>; mov rcx, <object>; call`) and do not also test bit 1 (vector deleting destructors). Its body is one `jmp rel32` |
| `msvc_delete_forward` | `operator delete` | The target of that jump |
| `tracelogging_write_transfer` | `_tlgWriteTransfer_EventWriteTransfer` | At most 48 instructions. One transfer, to `EventWriteTransfer`. Stores of descriptor types 2 and 1 at offsets 0xc and 0x1c (provider and event metadata) |
| `gcc_crtstuff` | `deregister_tm_clones`, `register_tm_clones`, `__do_global_dtors_aux`, `frame_dummy` | Decoded from the routines that follow an x86-64 ELF entry point. `deregister_tm_clones` and `register_tm_clones` load `_ITM_deregisterTMCloneTable` / `_ITM_registerTMCloneTable` from the GOT and `jmp rax`. `__do_global_dtors_aux` calls only `__cxa_finalize` and `deregister_tm_clones`. `frame_dummy` is `[endbr64;] jmp register_tm_clones` |

These names are marked as inferred everywhere:
- `NameSource::Identified` is inferred. It labels the function only: no tail-call or start decision follows from it.
- A call record carries `inferred: "libid:<rule>"` (vtable and entry-argument names now carry `vtable_slot` / `entry_argument` too).
- The function's own line reads `// name: atexit (inferred)`.
- Every text that calls one says so on its `// assumes:` line, with the address: `callee identified from its code: atexit = sub_140001c64`.

An identified routine's parameter count comes from its C declaration (`libid::parameters`), so a call to it shows the declared arguments.

The pass decodes each declared function start (PE exception directory, symbols, unwind data) once, in batches of 256 bodies. Holding every body at once raised shell32's sweep peak RSS by 47% in the first run, so the rules keep only small summaries between batches.

### The function's own name in its definition

Item 3, dogfood-1 F6. When a table names the function itself, the definition is printed under that name: `void RtlInitUnicodeString(uint64_t rcx, uint64_t rdx) {` where it used to be `void sub_180097240(...)` with a `// name:` line above. The tables that count are a symbol, an export, Go's function table, Objective-C metadata and the load configuration (`CalleeSource::defined_name`). The name is spelled as a C identifier, so every scorer's definition pattern still matches it.

Some names stay as `sub_<entry>` with the `// name:` line, as before:
- a stub's or a thunk's forwarded name;
- an inferred name.

### Recorded answers

`src/decomp_store.rs`, owned by the store track; the change is the minimum needed. A stored decompilation keeps the callee answers it was rendered with and is re-rendered from them. The new answers are now recorded too:
- `defined_name`;
- `name_evidence`;
- `data_slot_name`;
- `delay_thunk`;
- `delay_target`.

They go in an extension section after the inferred names, written only when one is present. A log without any keeps its encoding byte for byte; this is tested.

The first gate run failed for the lack of this. The Mach-O decompile agent task found 88 lines on the re-rendered route, where the one-call route had 87.

`CALLEE_NAMES_VERSION` is now `callee-names-v7`. That moves every profile 36 artifact ID, and the 31 `PROFILE_36_PINS` were regenerated. Profile 36 is unreleased. Legacy profiles do not use callee names.

### Harness

Each change was needed to read zword's new spellings, and none changes a scoring rule:
- `native-replay/translate.py`:
  - The definition may carry a name. Only the definition is renamed, to `zw_self_function`. A call the body makes under the function's own name stays a recorded call, as it was when the definition was `sub_<entry>`. A first version also renamed those calls, which turned them into real recursion and crashed 4 Go functions.
  - Callees the text binds to an address are replayed against that address: `callee identified from its code: NAME = sub_<hex>`, and `NAME(...) /* via sub_<hex> */`. The replay compares calls by the function the original reaches, so a name the binary's tables do not hold could not be resolved: the first gate run lost 6 notepad and 6 shell32 functions this way.
- `aarch64-whole/score.py`: the fixture's header pattern accepts a named definition.
- `fast-gate/compare_baseline.py`: `one_call_truncated` records a defect, so its regression is False to True (`DEFECT_FACTS`; tested in `test_fast_gate.py`). The gate used to count every True-to-False change as a check that stopped holding. On the previous commit, that flagged the m6 preview of tar and BootabilityBrain as regressed when the preview went from truncated to whole. The preview is now complete because it matches the durable route line for line: the `// name:` line both lacked or held differently is gone.

`m4_quality.py`, `peer-compare/quality.py` and every other scorer are unchanged.

## Precision

Every routine the rules named was checked against ground truth. `cargo test --lib list_identified_routines -- --ignored` lists the routines the rules name in stored binaries (`callees_tests.rs`). The ground truth came from three sources: PDBs, symbol tables of unstripped originals, and Ghidra's Function ID names.

The listing of the final build and every check's output are in `precision/`:
- `libid-listing.txt`, with `binary-ids.txt` mapping each ID to its file;
- `pdb.txt`, `delay-thunks.txt`, `elf.txt` and `ghidra.txt`.

The binaries themselves are not copied: they are the machine's own toolchain and application files, and the ELF set rebuilds with `scripts/make_elf_set.sh`.

### MSVC binaries with a PDB on this machine

Ten MSVC-linked x86-64 binaries ship with their PDBs on this machine:
- 7 Rust toolchain executables (cargo, clippy-driver, rustdoc, rustfmt, lld-link, wasm-component-ld, rust-analyzer-proc-macro-srv);
- NVIDIA's FvSDK_x64.dll;
- node-pty's conpty.node and conpty_console_list.node.

`scripts/pdb_truth.py` maps each named address to the PDB's public and procedure symbols (`llvm-pdbutil`, demangled with `llvm-undname`):

| Binary | Routines the rules named | Agree with the PDB | Wrong |
| --- | ---: | ---: | ---: |
| FvSDK_x64.dll | 4: `_onexit`, `atexit`, sized and unsized `operator delete` | 4 | 0 |
| conpty.node | 2: sized and unsized `operator delete` (the PDB folds the sized one with `operator delete[]` and the nothrow form: identical code) | 2 | 0 |
| 7 Rust toolchain executables | 0 | | 0 |
| **Delay-load thunks** (`scripts/delay_check.sh`: zword's `// name:` at every `__imp_load_<import>` of the PDB) | conpty.node 40, conpty_console_list.node 32 | 72 | 0 |

The Rust executables link the CRT statically. Their `_crt_atexit` is an internal function and none of them has a deleting destructor, so no rule applies, and none fired. That was also checked: rustfmt.exe's PDB `atexit` (an inlined `_onexit`) led to the `msvc_atexit_inlined` rule. Without that rule, the `_onexit` rule would have named that routine `_onexit` in an MSVC /MD executable of the same shape.

### Stripped ELF binaries

`scripts/make_elf_set.sh` builds a small C and a small C++ program with gcc and clang (`-O0`, `-O2`, `-no-pie`, `-static`), keeps each unstripped, and strips a copy. `scripts/elf_truth.py` compares each name in the stripped copy with the original's `nm`:

| Build | Named in the stripped copy | Agree with `nm` | Wrong |
| --- | ---: | ---: | ---: |
| C, gcc -O0, gcc -O2, clang -O0, clang -O2 | 4 each | 4 each | 0 |
| C++, g++ -O2, clang++ -O2 | 4 each | 4 each | 0 |
| C, gcc -O2 -no-pie | 0 (the shape has no GOT load; missed, not wrong) | | 0 |
| C, gcc -O2 -static | 0 | | 0 |
| **Total** | 24 | 24 | 0 |

The corpus tar gets the same four names (`0xdff0`, `0xe020`, `0xe060`, `0xe0a0`, the addresses its disassembly shows), python3.12 none.

### notepad, shell32 and ntdll against Ghidra

These have no PDB here, so Ghidra 12.2's Function ID names (`ghidra-compare-2` inventories) are the only independent reference.

`scripts/ghidra_truth.py` gives this:

| Binary | Named | Same name as Ghidra | Ghidra has no name | Ghidra names it differently |
| --- | ---: | ---: | ---: | ---: |
| notepad | 7 | 2 (`_onexit`, `atexit`) | 2 (`_tlgWriteTransfer_EventWriteTransfer`, `__local_stdio_printf_options`) | 3 |
| shell32 | 8 | 4 (`_onexit`, `atexit`, `_vsnwprintf`, `_vsnprintf`) | 4 | 0 |
| ntdll | 0 | | | |

The three notepad differences are:
- Sized and unsized `operator delete`, which Ghidra calls by what their jump chain reaches (`_o_free`). In FvSDK and conpty, the same rule's routines are `operator delete` in the PDB.
- `_vsnwprintf`, which Ghidra calls `FID_conflict:_vsnprintf`. It calls `__stdio_common_vswprintf`, the wide routine, and Ghidra names the identical code in shell32 `_vsnwprintf`.

Ghidra's own Function ID names are not all right. In shell32 it names 57 functions, among them 12 `_AfxBindHost::Release`, 4 `CAudioMediaType::Release` and 2 `Concurrency::details::UMSSchedulerProxy::Release`: MFC and ConcRT routines that shell32 does not contain. zword's rules name fewer routines, and none of them is wrong in this check.

## Results

### Share of functions with named call targets (m4, rule 2, symbols of the binary)

From the fast gate on the final commit, with zword's texts rescored by the gate's own `m4_quality`. Borer and Ghidra are the published values, unchanged, from the competitor cache:

| binary | zword before (batch 6) | zword after | Borer | Ghidra |
| --- | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 64.8 (118/182) | **76.4 (139/182)** | 64.3 (117/182) | 71.1 (128/180) |
| pe-x64-ntdll.dll | 74.4 (93/125) | 74.4 (93/125) | 74.6 (94/126) | 57.4 |
| pe-x64-shell32.dll | 46.6 (89/191) | **57.1 (109/191)** | 53.4 (102/191) | 37.2 |
| elf-x64-tar | 85.9 (158/184) | 85.9 (158/184) | 85.9 (159/185) | 86.6 (161/186) |
| elf-x64-python3.12 | 83.6 (148/177) | 83.6 (148/177) | 80.3 (143/178) | 83.7 (149/178) |
| elf-a64-gofmt | 100.0 (176/176) | 100.0 | 100.0 | 17.1 |
| macho-arm64-BootabilityBrain | 100.0 (162/162) | 100.0 | 100.0 | 92.5 |
| macho-arm64-gofmt | 100.0 (173/173) | 100.0 | 100.0 | 98.8 |

Two rows change hands:
- notepad: now won from Ghidra in the Ghidra comparison; zword already led Borer there.
- shell32: now won from Borer, in both comparisons.

The other rows are unchanged, and their causes are in the first table:
- ntdll and tar against Borer;
- tar and python3.12 against Ghidra.

The same texts under the mainstream comparison's scorer (`scripts/mainstream_rescore.py`, peer-compare `quality.py`). Rescoring batch 6's texts reproduces the published zword values exactly (64.8, 84.2, 74.4, 83.1, 46.6):

| binary | zword before | zword after | best other tool (published) |
| --- | ---: | ---: | --- |
| notepad | 64.8 | **76.4** | GhidraMCP 75.8 |
| shell32 | 46.6 | **57.1** | Borer 53.4 |
| tar | 84.2 | 84.2 | r2dec 90.2 |
| ntdll | 74.4 | 74.4 | radare2 86.2 |
| python3.12 | 83.1 | 83.1 | r2dec 85.3 |
| gofmt (ELF, Mach-O), BootabilityBrain | 100.0 | 100.0 | Borer 100.0 |

This is zword's side only, computed from the gate's texts. The mainstream comparison was not rerun.

### Fast gate

**Verdict: PASS**: every correctness row equals the baseline or improves on it. The summary is in `fast-gate-ce3e901/`.

Conditions:
- **Build:** commit `ce3e901`, from `git archive`, built in WSL with `cargo build --release --locked --offline -j 4` pinned to CPUs 12-15.
- **Run:** 2026-11-21 21:43-21:48 (+07), 289.4 s wall. All 81 jobs and the driver were pinned to CPUs 12-15. Other tracks ran on the other CPUs.
- **Load average:** 6.1 / 7.7 / 12.0 at the start, 8.2 / 8.8 / 11.4 at the end.
- **Competitors:** all from the competitor cache; zero Borer or Ghidra values changed.

| | Borer gate | Ghidra comparison |
| --- | --- | --- |
| Rows | improved 2, same 161, regressed 0 (112 timing rows not measured) | improved 2, same 190, regressed 0 (240 not measured) |
| Winners of the non-timing rows, now / baseline | zword 83 / 82, Borer 11 / 12, tie 68 / 68 | zword 105 / 103, Borer 3 / 4, Ghidra 8 / 9, ties unchanged |
| Correctness facts | 2,086 compared: 2,006 equal, 80 zword changes, 0 regressed | 1,128 compared: 1,119 equal, 9 zword changes, 0 regressed |

The improved rows are the notepad and shell32 named-call shares. The 80 zword fact changes, apart from the m4 shares, are these:
- **Line counts.** m2, m3 and m6 line counts of the named functions are one lower (for example tar 68 to 67, macho gofmt 88 to 87): the `// name:` line is gone because the definition carries the name.
- **Preview.** The m6 bounded preview of tar and BootabilityBrain is now the whole function: `one_call` False to True, `one_call_truncated` True to False. The preview reads the image without the store's tables and so printed no `// name:` line. It now matches the durable route line for line.
- **Replay.** Native replay: 592 / 596 passing (structured 403 / 398) on the two seeds, equal to the baseline function by function.

Instruction-count guard (`perf stat -e instructions:u` of the one-worker sweep, against `speed-baseline.json`):

| binary | instructions | delta | peak RSS KiB | delta |
| --- | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 4,598,821,553 | +0.20% | 39,560 | +0.49% |
| pe-x64-ntdll.dll | 75,830,618,603 | +0.30% | 43,828 | +0.04% |
| pe-x64-shell32.dll | 215,150,242,906 | +0.20% | 61,888 | +2.65% |
| elf-x64-tar | 17,209,731,833 | +0.12% | 30,184 | +2.28% |
| elf-x64-python3.12 | 165,304,039,512 | +0.19% | 44,548 | +2.16% |
| elf-a64-gofmt | 42,153,799,330 | +0.11% | 29,840 | +1.66% |
| macho-arm64-BootabilityBrain | 113,273,783,781 | +0.10% | 49,248 | +0.85% |
| macho-arm64-gofmt | 40,900,747,323 | +0.17% | 31,488 | +1.09% |

Earlier runs on this branch, for the record:
- `b744d73`: FAIL.
  - 12 replay functions lost: inferred names the replay could not resolve.
  - Two Mach-O agent decompile tasks wrong: callee answers not recorded.
  - shell32 peak RSS +47%: every body held at once.
- `2f66458`: FAIL. Four Go functions crashed in replay: named self-calls renamed in translation.
- `383f7ff`: FAIL only on the two `one_call_truncated` facts that improved.

## Tests

| Suite | Result |
| --- | --- |
| `cargo +stable-x86_64-pc-windows-gnu test --release -j 4`, pinned to CPUs 12-15. Run on `383f7ff`, whose `src/` equals `ce3e901`'s | 1,363 passed, 0 failed, 19 ignored (the sum of every test binary's result line) |
| `cargo fmt --check` | clean |
| Harness tests (WSL, on the `ce3e901` tree) | `test_m4_quality`, `test_manifest`, `test_summarize`: 41 OK; `test_native_replay`, `test_replay_cache`: 59 OK; `test_fast_gate`: 25 OK |

New tests:
- `libid_tests.rs`:
  - the `_vsnwprintf` forwarding check, and its refusal of other options and of swapped arguments;
  - body decoding past forward branches;
  - the deleting-destructor caller pattern, and its refusal of vector deleting destructors;
  - the `_o_` names;
  - the rules' parameter counts.
- `decomp_store.rs`: the round trip of the v7 callee answers, and the byte-identical encoding of a log without them.
- `test_fast_gate.py`: the direction of a defect fact.

The listing test `list_identified_routines` is `#[ignore]`d, because it reads stored binaries named by environment variables.

## Not done

- **Losses that remain.** These rows are still losses:
  - ntdll vs Borer and tar vs Borer: idioms and a stripped internal variable;
  - tar and python3.12 vs Ghidra: the condensed canary check;
  - tar, python3.12 and ntdll vs radare2 / r2dec: the mainstream scorer's symbol-less rule and helper spellings, and extent differences.
  The causes are in the first table.
- **Calls through CFG dispatch.** These are still unnamed where the target is a vtable slot: 13 sampled functions in notepad and about 20 in shell32. Naming them needs the object's type, which zword does not infer.
- **No rule yet.** These routines have no rule:
  - `__security_init_cookie`, `__scrt_*`, `__GSHandlerCheck*`. Their names start with `__`, which the m4 rule counts as operations.
  - glibc, musl and Go runtime routines in static binaries. The static gcc binary of the ELF set gets no names.
  - The `-no-pie` crtstuff shape, which loads the `_ITM_*` symbols as immediates, not from the GOT.
- **No signature generator.** Signatures were not generated from libraries on this machine. The rules above were the more precise path for the routines the losses involved. A generator, with its data's provenance, is still open.
- **AArch64.** Thunk chains and the library rules are x86-64 only.

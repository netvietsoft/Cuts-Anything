# Batch 10, emu track: run a function in a bounded emulator

Branch `emu-batch10`, started from int8 `37d0f14d`. Track CPUs 7-9 (Windows affinity mask `380`, WSL `taskset -c 7-9`, `-j 3`). Windows scratch `C:\zb10-emu`, WSL scratch `~/zword-bench/b10-emu*`.

## State and next steps

- [x] Design (this file).
- [x] Engine `src/emulate.rs` (+ `src/emulate/`): memory, evaluator of zword's lifted IR, calls and stubs, result.
- [x] One-call glue `src/onecall/emulate.rs`; CLI `emulate`, `emulate-until`; MCP `emulate_function`, `emulate_until` (also in the `core` group).
- [x] Unit tests on hand-encoded code (x86-64 SysV and Windows x64, AArch64), hostile limits (11 in `src/emulate/tests.rs`) and one MCP test (`emulator_tools_run_by_path_and_reject_bad_arguments`). Next: real binaries in WSL.
- [x] Hand-written examples (`examples/`) built in WSL (gcc x86-64 ELF, clang AArch64 ELF, mingw x86-64 PE; -O2 and -O0) with Python reference results: x86-64 ELF and PE 14/14 each; AArch64 9/14 (-O2) and 12/14 (-O0) at e7443f38 (self-bound PLT recursion fixed since; vector `cmhi`/`ldrsb` register-offset are lifter gaps). Rerun at `243fa6f6`: AArch64 -O2 10/14, -O0 13/14; the remaining failures stop at lifter gaps (`cmeq v2.4s, v2.4s, #0`, `cmhi v3.8b`, `ldrsb w12, [x10, w12, uxtw]`, `ldrsb w8, [x8, x10]`), each named in the answer. Report `examples/check-243fa6f6.json`.
- [x] Native-replay agreement on tar, python3.12, notepad, BootabilityBrain at 8e11219a (`replay/`, section below). Fixes for what it found are in the next commit: jump-to-next-instruction tail calls, Mach-O stub names in either spelling, `--reg rflags|nzcv`, eight arguments (register then stack) in call rows. Rerun on `243fa6f6` (all four binaries): section below.
- [x] Measurements (section below).
- [x] int8 (`44002dbb`) merged (`fb4beb9f`); `cargo fmt --check` clean. Windows GNU full suite on `fb4beb9f`: 1,854 passed, 2 failed, 23 ignored: `the_core_tool_list_is_the_documented_one` (the quick start's core line lacked the two new tools; fixed in `964a92c1`) and `a_spent_budget_returns_preparing_and_the_server_finishes_in_the_background` (timing under load: expected stage `reference_scan`, got `function_index`; passes alone; it touches no emulator code).
- [x] Linux full suite (WSL, release, CPUs 7-9) on `964a92c1`: 1,868 passed, 0 failed, 25 ignored. Fast gate against plain int8: identical (section below). Track finished.

## Design

### What it does

Runs one function of an image on inputs the agent gives, by interpreting the lifted IR zword already produces for the decompiler (`ir::lift_function_for_schema` at the native profile's schema, the same effects `x86_core`, `aarch64_ir` and the other lifters emit). No byte of the image is ever executed on the host. Code is obtained by the analyzer (`analysis::analyze_function`) from the address execution reaches: the function's own graph first, then a fragment graph from any address the run reaches that no graph analysed so far contains (a jump-table target, a callee, code after a call the graph did not follow). The instructions of every graph are kept by address for the run.

Architectures: x86-64 (ELF, PE, Mach-O) and AArch64 (ELF, Mach-O, PE). Every other architecture zword lifts answers `unsupported` with the reason: the evaluator does not implement their control effects (MIPS delay slots, ARM32 conditions, PPU, SPU) yet.

### Tools

| CLI | MCP tool | Question |
|---|---|---|
| `zword emulate <target> <function> [--arg A]... [options]` | `emulate_function` | Run this function with these arguments: why it stopped, return value, calls, memory written |
| `zword emulate-until <target> <function> --until 0xADDR [--hit N] [--show SPEC]... [options]` | `emulate_until` | Run until this address (the Nth arrival) and show registers and memory there |

`<function>`: a name (resolved like `decompile`: function index, imports, exports) or `0x` address (any executable address; not being an indexed function start is reported).

### Inputs (bounded; a malformed input is an error before anything runs)

- `args` (at most 16), by the image's calling convention (SysV AMD64 for ELF and Mach-O x86-64, Microsoft x64 for PE x86-64, AAPCS64 for AArch64; integer and pointer classes only):
  - an integer: `42`, `-1`, `0x7f`;
  - a buffer the caller supplies, placed in emulator memory and passed as a pointer: `str:TEXT` (UTF-8 plus a NUL), `wstr:TEXT` (UTF-16LE plus a NUL), `hex:00ff..`, `buf:N` (N zero bytes). At most 1 MiB each, 4 MiB together. Each buffer is its own region of exactly its size: a read or write past it is a `memory_fault`.
- `registers`: initial values of named registers (`rbx=0x10`), at most 64.
- `patch`: initial memory writes (`0xADDR=HEX` or `0xADDR=str:TEXT`), at most 64, 1 MiB together. A patch in image memory writes the emulator's copy; a patch outside any region maps a new writable region of its size.
- `stubs` (at most 256): a function by name or address, a return value (integer or `arg:N`, the call's argument N) and optional memory writes (`at` = `0xADDR`, `arg:N` or `arg:N+0xOFF`; bytes as hex or `str:`). A stub applies wherever execution arrives at that function (call or tail jump), in the image or an import.
- `builtin_stubs` (default on): memcpy, memmove, memset, memcmp, strlen, strcmp, strncmp, strcpy, malloc, calloc, free (also with Mach-O's leading underscore and ELF version suffixes), applied to imports and to image functions of those names when no caller stub names them. malloc/calloc allocate from a bounded emulator heap (zero-filled, 16-byte aligned, each block its own region, free makes it unreadable); a request over the heap's remaining size returns 0 and says so.
- `unknown_calls`: `stop` (default) or `return:V` (record the call and return V; with `max_depth 0` this is the native-replay harness's recorder semantics).
- Limits: `max_instructions` (default 1,000,000; at most 50,000,000), `max_depth` (emulated call depth, default 16; at most 64), `max_written` (distinct bytes written, default 4 MiB; at most 64 MiB), `heap` (default 16 MiB; at most 256 MiB), `stack` (default 1 MiB; at most 16 MiB), `trace` (last N instructions with the registers each wrote, default 0; at most 256).
- `emulate-until` only: `until` (an instruction address), `hit` (stop at the Nth arrival, default 1, at most 1,000,000), `show` (at most 16 memory views: `0xADDR:LEN`, `reg:NAME:LEN`, `arg:N:LEN`; LEN at most 4,096).

### The emulated machine

- Memory is regions with exact bounds, backed by 4 KiB pages created on first touch:
  - the image's readable segments at their preferred addresses, bytes read from the stored (verified) input; bytes past a segment's file size are zero. Read-only segments fault on write; executable ones accept writes (self-modifying code) in the emulator's copy, but **the lifted code does not change**: the result lists `code_written` ranges, and an executed instruction whose bytes were overwritten adds the partial reason `stale_code_executed`;
  - loader effects applied when a page is first read: ELF `R_*_RELATIVE` relocations (DT_RELA), Mach-O rebases and binds, import slots (ELF GOT, Mach-O pointer sections, PE IAT) pointed at synthetic import addresses (16 readable zero bytes each, in a reserved region) that name their import;
  - the stack (fixed top 0x7ff000000000), argument buffers, the heap, a thread block (Linux `fs` / AArch64 `tpidr_el0`: zeroed, its first word points to itself; Windows `gs`: a zeroed TEB whose self pointer is at 0x30 and PEB pointer at 0x60, and a zeroed PEB), the synthetic imports. None of these overlap the image (checked; overlap answers `unsupported`).
  - Anything else is unmapped: an access is a `memory_fault` naming the address, the access width, read/write/execute, and the instruction.
- Registers start at zero except the stack pointer, the arguments, the return address (pushed on x86-64, `x30` on AArch64) and the thread pointers; x86 flags and AArch64 NZCV start clear, DF clear, MXCSR 0x1f80. The return address is a sentinel; arriving there is `returned`.
- Every effect of an instruction reads the state before the instruction; writes commit together (the IR's contract). A flag the IR declares undefined is undefined in the emulator: a condition that reads it stops the run (`undefined_value`).
- No file, network, time, randomness or system: `syscall`/`svc`, `cpuid`, `rdtsc`, traps (`int3`, `ud2`, `brk`, fast-fail) stop the run with their own reason.
- Pointer authentication (sign, authenticate, strip) is the identity on the emulator's unsigned pointers; an exclusive store succeeds. Both are stated in `assumptions` when used.

### Calls

A call (or a tail jump to another indexed function's start) is handled at the target:

1. a caller stub for that address or name: writes, return value, return to the caller (`kind: stub`);
2. a built-in stub for the name (`kind: builtin`);
3. a synthetic import or an address that is not code in the image: `stopped_at_call` with the call site, target, name when known, and argument values (with a string preview when an argument points into mapped memory); or with `unknown_calls return:V`, recorded and V returned (`kind: unknown_return`);
4. otherwise the callee is emulated if `depth < max_depth` (`kind: emulated`), else stop `call_depth_limit` (or `unknown_calls` as in 3).

A stubbed call changes only the return register (rax / x0), the stack pointer as a return does, and the memory its writes name; that is an assumption, stated. The trace of calls lists at most 256 rows (then a count).

### Result

`status`: `complete` (returned, or reached for `emulate-until`, with no partial reason), `partial` (any other stop, or a partial reason), `not_found` (no such function), `unsupported` (architecture or format the evaluator does not run, or a layout overlap), `failed` (the entry could not be analysed), `preparing` (the function index is being built).

- `stop`: `{reason, at, ...}` with `reason` one of `returned`, `reached`, `instruction_limit`, `unmodeled_instruction` (address, bytes, lift status and the lifter's reason), `stopped_at_call` (call site, target, name, arguments), `memory_fault` (address, width, access), `bad_stub` (which stub and why), `call_depth_limit`, `memory_limit` (written bytes over `max_written`), `undefined_value`, `trap`, `system_call`, `code_not_found` (the analyzer has no instruction at the address).
- `return`: the integer return registers (rax and rdx, or x0 and x1) in hex and signed decimal, with a string preview when the value points into mapped memory; the low 64 bits of xmm0 / v0.
- `instructions`: executed count; `calls`: the trace; `memory_written`: ranges of bytes written (final contents), coalesced, each with its region (`buffer arg:2`, `heap`, `image .data`, `thread block`; stack ranges are counted, not listed, unless `include_stack`), hex bytes (256 per range brief, 4,096 full) and a text decoding (ASCII or UTF-16LE) when the bytes are text; paged by `offset`, `limit` (default 16, at most 64), `next_offset`. Paging reruns the same deterministic run.
- `registers` (emulate-until, and `detail full`), `memory` views (emulate-until), `trace` (last N), `code_written`, `assumptions`, `partial_reasons`.
- `inferred`: every value is the result of emulating zword's lifted model of the code, not of running it; `observed`: the image bytes mapped, the names from the image's tables, instruction addresses.

Deterministic: the same inputs give the same result (no host state, `BTreeMap` ordering, fixed addresses).

### Left out

- Floating-point arithmetic beyond what the integer core moves (SSE scalar arithmetic and AArch64 FP arithmetic stop as `unmodeled_instruction` unless implemented later); float arguments and returns are not set from inputs.
- Struct arguments by value; variadic float counts; Apple arm64's packed stack arguments (stack arguments are 8-byte slots).
- DT_RELR packed relocations; PE base relocations (the image runs at its preferred base, which needs none).
- x87, AVX (ymm), AES and other instructions the lifters leave opaque stop the run.
- Results are not stored; paging reruns the run.
- Threads, signals, exceptions and unwinding (a C++ throw stops at the call to the runtime).

## Native-replay agreement (engine 8e11219a; driver `replay/emu_replay.py`, per-vector results `replay/results-*.json`)

Oracle: the unchanged native-replay harness (each vector run twice, set-aside rule, 8e9 instruction budget, qemu `-seed 20261119`). Sample: the fast gate's (seed 20261119, 100 functions per binary; matched the gate record address for address). The emulator gets the harness's initial state: the 8 arguments, the other general registers as `entry_registers` sets them (not SP/x30), the four 16 KiB buffers, TEB/PEB, TLS and goroutine blocks as patches at the harness's addresses, controlled-globals fills as patches where they fit (python3.12's 1.55 MB does not), and the harness's call semantics (`max_depth 0`, `unknown_calls return:<call_return>`, built-ins off, `stop` stubs for noreturn callees, `keep` for MSVC's cookie check). Comparison: callee identity in order through `replay.Names`, register arguments at 64 bits, rax/x0 at 64 bits, changed bytes in the harness's compared regions; stack addresses equivalent on both sides.

| binary | sampled | with a defined vector | defined vectors | compared | emulator stopped | return agree | calls agree | args agree | memory agree | all agree |
|---|---|---|---|---|---|---|---|---|---|---|
| elf-x64-tar | 100 | 84 | 371 | 371 | 0 | 371 | 371 | 369 | 371 | 369 |
| elf-x64-python3.12 | 100 | 56 | 220 | 160 (vectors 5/7 not: patch limit) | 0 | 160 | 160 | 160 | 160 | 160 |
| pe-x64-notepad.exe | 100 | 88 | 513 | 513 | 0 | 513 | 512 | 513 | 513 | 512 |
| macho-arm64-BootabilityBrain | 100 | 92 | 600 | 600 | 7 | 584 | 572 | 540 | 589 | 519 |

Negative control: vector k+1's inputs against vector k's original agree on only 42/371 (tar) and 113/513 (notepad) vectors.

Every difference, by cause:
- Emulator bug (fixed after this run): a jump to the next instruction that starts another indexed function was not a tail call (BootabilityBrain `0x1defec` `b 0x1df004`, `0x195520` `b 0x195524`; 15 vectors: 13 call, 9 return, 4 memory differences, 3 later stops).
- Unmodeled AArch64 instructions (4 stops): `ld4 {v0.16b-v3.16b}, [x2]` at 0x12abd0, `tbl v30.16b, {v30.16b}, v18.16b` at 0x11a3a4 (`gcmEncrypt`). No other emulator stop anywhere.
- Initial flags (BootabilityBrain `0x24a258`, 8 vectors): `b.ne` reads NZCV right after the recorded (not run) `OUTLINED_FUNCTION_3`, which does the cookie compare; the harness never seeds NZCV (Z happens to be set), the emulator starts clear. `--reg nzcv=` now exists.
- Layout: the harness's import trap addresses vs the emulator's synthetic imports (42 argument rows), and loads from an import cell (brk words vs zeros, 16 rows) — BootabilityBrain.
- Pointer authentication (22 rows): `paciza` results carry a code natively; the emulator's PAC is the identity (stated in `assumptions`).
- CFG dispatch (notepad `0x140023d8c` vector 7): the harness records the target of `_guard_dispatch_icall`'s `jmp rax`, the emulator the trampoline.
- Data import (tar `0x470f0`, vectors 5/7): the harness fills its data-import cell, the emulator's synthetic import stays zero.
- Unexplained: none.
### Rerun on `243fa6f6` (after the fixes; results in `replay/243fa6f6/`)

| binary | compared | all agree | return differ | calls differ | arguments differ | memory differ | emulator stopped |
|---|---|---|---|---|---|---|---|
| elf-x64-tar | 371 | 369 | 0 | 0 | 2 | 0 | 0 |
| elf-x64-python3.12 | 160 (+60 not compared) | 160 | 0 | 0 | 0 | 0 | 0 |
| pe-x64-notepad.exe | 513 | 500 | 0 | 1 | 12 | 0 | 0 |
| macho-arm64-BootabilityBrain | 600 | 535 | 0 (8 outcome) | 8 | 53 | 0 | 4 |

The jump-to-next tail-call differences are gone (BootabilityBrain 519 to 535 all-agree; no memory difference left). Every remaining difference has a cause: BootabilityBrain import addresses (42 rows) and import cell contents (16), pointer-authentication signatures (22), initial NZCV in `0x24a258` (8 vectors; the driver does not seed `nzcv`, the harness's Z is whatever its own code left), unmodeled `ld4`/`tbl` (4 stops); tar's unfilled data import (2); notepad's CFG dispatch trampoline (1). New with eight arguments per call row (stack slots are now compared too): notepad arguments 5 and 7 (12 vectors, 26 rows) differ in stack slots the caller never wrote, or wrote only the low 32 bits of (`mov [rsp+0x20], eax`): the low halves agree, the rest is each stack's previous contents (harness `0x3e..` vs emulator `0x7fef..`). These are not values the code computes.
## Real-binary demonstrations (WSL release build `243fa6f6`, CPU 7; trimmed replies)

```
$ zword emulate pe-x64-ntdll.dll RtlComputeCrc32 --arg 0 --arg str:123456789 --arg 9
{"status":"complete","stop":{"reason":"returned"},"instructions":131,"return":{"rax":"0xcbf43926",...}}
   independent check: Python zlib.crc32(b"123456789") = 0xcbf43926 (agree); 4 KiB of 0..255: 0xa2912082 both;
   60 KiB: 0x31e5b541 both (439,375 instructions)
$ zword emulate-until pe-x64-ntdll.dll RtlComputeCrc32 --arg 0 --arg str:123456789 --arg 9 --until 0x1800eda3d --show arg:2:9 --show reg:rsp:16
{"status":"complete","stop":{"reason":"reached","at":"0x1800eda3d","hit":1},"registers":{"rax":"0xcbf43926",...},
 "memory":[{"address":"0x7fd001000000","region":"buffer arg:2","text":"123456789"},{"region":"stack",...}]}
$ zword emulate elf-x64-python3.12 PyOS_mystrnicmp --arg str:HeLLo --arg str:hello --arg 5
{"status":"partial","stop":{"reason":"stopped_at_call","name":"__ctype_tolower_loc","target":"0x4217d0",
 "arguments":[{"index":1,"points_to":{"region":"buffer arg:1","text":"HeLLo"}},...]}}
$ zword emulate elf-x64-python3.12 PyOS_mystrnicmp --arg str:HeLLo --arg str:hello --arg 5 \
    --patch 0x10000000=<pointer to a 384-entry int32 tolower table> --stub __ctype_tolower_loc=0x10000000
{"status":"complete","stop":{"reason":"returned"},"return":{"rax":"0x0"}}        ("help": low32 0xfffffffc = -4)
$ zword emulate pe-x64-shell32.dll ILGetSize --arg hex:0500414243050044454600000000
{"status":"partial","stop":{"reason":"stopped_at_call","name":"ILGetSize","tail_call":true,...}}   (shell32's ILGetSize jumps through its import of the same name)
$ zword emulate-until elf-x64-tar 0x1f400 --until 0x1f432
{"status":"partial","stop":{"reason":"unmodeled_instruction","at":"0x1f400","instruction":"(bad)","why":"source bytes do not decode to the recorded instruction"}}   (0x1f400 is not an instruction start)
```

MCP equivalents: `emulate_function {"path":".../pe-x64-ntdll.dll","name":"RtlComputeCrc32","args":[0,"str:123456789",9]}`, `emulate_until {...,"until":"0x1800eda3d","show":["arg:2:9"]}`.

Time and peak RSS (one process per command, `/usr/bin/time`):

| command | s | peak RSS MiB | reply bytes |
|---|---|---|---|
| shell32 (largest PE) `emulate ILGetSize`, cold store (import + function index) | 0.44 | 52.6 | 2,532 |
| same, warm | 0.13 | 35.6 | 2,529 |
| python3.12 `emulate _Py_HashBytes "hello"`, cold | 0.19 | 26.4 | 1,841 |
| ntdll `RtlComputeCrc32` 9 bytes, cold / warm | 0.15 / 0.03 | 26.4 / 20.5 | 2,186 |
| ntdll `RtlComputeCrc32` 60 KiB (439,375 instructions), warm | 0.12 | 21.3 | small |
| same with `--max-instructions 100000` (stops at the limit) | 0.05 | 20.8 | small |

Throughput on that loop: about 5 million instructions per second (one core). The native-replay check emulated 1,644 vectors in 1.6-3.3 s per x86-64 binary. Replies are bounded: at most 256 call rows, 64 written ranges per page, 4,096 bytes per range (256 brief), 16 views of 4,096 bytes, 256 trace rows.
## As built

The design above was built, with these additions found while checking: stub values `keep` (leave the return register; MSVC's cookie check) and `stop` (end the run there, for noreturn callees); `--reg rflags=`/`nzcv=`/`fs_base=`/`gs_base=`; an ELF import slot that names a function the image defines itself points at that function (no other object interposes); a call to a linker stub (PLT entry, Mach-O stub, PE thunk) of an import is reported at the call instruction, not at the stub's jump; a jump to another indexed function's start, even to the next instruction, is a tail call; stops name the instruction by the decoder's text; call rows list eight integer arguments (registers, then stack slots).

Architectures: x86-64 ELF/PE/Mach-O and AArch64 ELF/Mach-O/PE run; every other lifted architecture answers `unsupported`. Tested: x86-64 SysV and Windows x64 and AArch64 on hand-encoded code (12 unit tests), on compiled examples (gcc, clang, mingw) and on four corpus binaries against native runs.

Shared-file edits (registration only): `src/lib.rs` (`pub mod emulate;` at the end), `src/onecall.rs` (`pub mod emulate;` after `pub mod dataflow;`), `src/main.rs` (two `Command` variants at the end of the enum, two match arms at the end of `run`), `src/bin/zword-mcp.rs` (two names at the end of the `core` tool group, two request structs before `detail_argument`, two tools before `run_coalesced`, one test at the end of the tests module), `docs/agent-workflow.md` (subsection before "Brief and full answers"), `docs/quickstart-agents.md` (the core tool line: 26 tools), `README.md` (one row at the end of the tool-call table). No sweep profile, analyzer, pack or store format changed; nothing is stored.

## What is not done

- Lifter gaps stop the run (honestly, naming the instruction): AArch64 vector compares (`cmeq`, `cmhi`), `ld4`, `tbl`, `ldrsb` with a register offset, x87, AVX, AES and the other opaque instructions. Closing them is lifter work (shared with the decompiler), not done here.
- Floating-point arguments and returns are not set from inputs (the low 64 bits of xmm0/v0 are reported); struct arguments by value; Apple arm64's packed stack arguments.
- Go functions: no Go register-ABI argument placement.
- DT_RELR packed relocations; PE base relocations are not needed at the preferred base. Pointer authentication is the identity (stated).
- Results are not stored; paging reruns the deterministic run. MCP answers run in the heavy lane and are not cached.
- Other architectures zword lifts (i386, ARM32, MIPS, PPU, SPU, R5900) answer `unsupported`.
- The batch 11 speed goal for emulation (5 M instructions/s, first run under 300 ms, RSS at most reference + 16 MiB): about 5 M/s on one ntdll loop; a cold first call on shell32 is 0.44 s including the import and function-index build. Not yet measured as the goal prescribes (median of 5, the reference in the same session).

## Next steps (most valuable first)

1. Lift the AArch64 instructions the checks stopped at (vector compares, `tbl`, `ld4`, register-offset sign-extending loads): each is a stop today on real Apple and Linux code.
2. Go register-ABI argument placement and float/vector arguments, so Go and numeric code can be run with inputs.
3. Keep a run's result for paging (persist large written-memory answers by request hash) and an in-process cache for MCP, then measure the batch 11 speed goal properly (register file by index instead of a name map).
## Fast gate against plain int8 (same session, CPUs 7-9, `FAST_GHIDRA=0`)

Base: `~/zword-bench/int8-5f6d9fd0` (the Rust tree of int8 `44002dbb`), run 06:14-06:20; head `964a92c1`, run 06:20-06:26 (+0700), back to back. Summaries in `fast-gate/`.

- Both verdicts `FAIL` with the identical 8 reasons (macho-arm64-gofmt `find_by_string` agent task self-checks): int8's own, present in the base run.
- Every row, both tallies and every fact of the gate section are identical between base and head (a field-by-field walk found no difference); the `partial` section is identical.
- Speed guard, head vs base sweep instructions: gofmt ELF -0.06%, python3.12 -0.09%, tar +0.03%, BootabilityBrain -0.12%, gofmt Mach-O -0.12%, notepad -0.10%, ntdll -0.12%, shell32 -0.05% (all within 1%; no sweep code changed). Peak RSS head vs base: -4.7%, -6.0%, -4.0%, -2.1%, -3.0%, -2.3%, -4.0%, -2.8% (none higher).
- Windows full suite rerun note: of the two failures on `fb4beb9f`, the core-list test is fixed in `964a92c1` and the budget test passes alone (timing under load); both passed when rerun.
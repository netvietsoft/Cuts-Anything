# Batch 10b, debug track: a connection to a live debugger

## State and next steps

- State: built and merged with int8 `9e22c516` (merge `ec7e9341`). Five MCP
  tools and `zword debug`; tested against a scripted server (hostile input)
  and against a real debug server (QEMU 8.2.2 user-mode gdbstub, AArch64,
  socket and pipe forms) on a test program with known values, and on the
  corpus binary elf-a64-gofmt. Windows suite 2,014 / 0 / 24, Linux 2,026 / 0 /
  27; fast gate identical to plain int8 row by row and fact by fact (end of
  this file).
- Round 2 (int8 `a312c357`, with the owner's gdbserver 15.1 and
  lldb-server 18.1.3 installed): x86-64 tested against both, pipe and
  socket forms, static, PIE and a shared library in a dynamic program
  (`module`, svr4). Four fixes followed (section "Round 2" at the end).
  Suites rerun; results at the end.
- Next: see "Next steps".

## Files

- `src/debugger.rs`: connections, the registry of an MCP session, stop
  records, the pipe allow-list.
- `src/debugger/rsp.rs`: packet framing, checksums, run-length encoding,
  binary escape, hex (bounded; hostile-input unit tests).
- `src/debugger/link.rs`: pipe and Unix-socket transports, reader thread
  with a bounded queue, deadlines, refusal of `host:port`.
- `src/debugger/client.rs`: handshake, requests and resends, registers,
  memory, Z/z breakpoints, resume (`c`/`s`/`C`/`S`/`vCont`), stop replies,
  qXfer, auxv / svr4 / qOffsets.
- `src/debugger/tdesc.rs`: target description XML (quick-xml, bounded),
  built-in x86-64 and AArch64 layouts.
- `src/debugger/tests.rs`: an in-process scripted server, good and hostile.
- `src/onecall/debugger.rs`: the actions, slide, mapping to zword's
  function and pseudocode line, step-over, signal passing, the CLI.
- `src/bin/zword_mcp/debugger.rs`: MCP requests.
- `prog/`: the test program (`target.c`, `build.sh`) and `bridge.py` (the
  `socat - UNIX-CONNECT:` a user would run, for the pipe form).

Shared-file edits (registration only, appended): `src/lib.rs` (`pub mod
debugger`), `src/onecall.rs` (`pub mod debugger`), `src/main.rs` (`Debug`
command and its match arm), `src/bin/zword-mcp.rs` (the `debug_tools`
module, five tool methods and `debug_call` after `emulate_until`, a `debug`
field on `Zword` set in its three constructors, `for_session` and the HTTP
session factory calling it so each HTTP MCP session has its own
connections, a `debug` tool group at the end of `TOOL_GROUPS`, two tests at
the end), `README.md` (one row), `docs/agent-workflow.md` (one section).
No sweep profile, analyzer id, store or pack format changed; nothing is
persisted.

## Design

### What it does

zword attaches, as a client of the GDB remote serial protocol (RSP), to a
debug server the user started: `gdbserver`, `lldb-server gdbserver`, or
QEMU's gdbstub (`qemu-aarch64 -g PATH`, `qemu-system-* -gdb unix:PATH`).
It reads registers and memory, sets and clears software and hardware
breakpoints, continues, single-steps, and reports each stop with the
registers, the instruction at the program counter, the zword function that
holds it and the pseudocode line of that address, mapping the run-time
address to the stored binary through the load address the debug server
reports (ASLR slide included).

zword makes no network connection and never starts the program to debug.
Two transports only:

- `pipe`: the standard input and output of a command the user gives, in the
  `target remote | gdbserver - ./prog` style (`gdbserver - ./prog`,
  `socat - UNIX-CONNECT:/tmp/gdb.sock`, `wsl gdbserver - ./prog`). zword
  runs exactly that argument vector (no shell) and talks RSP over its
  stdin/stdout. The command, not zword, starts the program. Over MCP this is
  off unless the server was started with the environment variable
  `ZWORD_DEBUG_COMMANDS` listing the allowed program names (for example
  `gdbserver,lldb-server,socat,wsl`): an MCP client cannot otherwise make the
  server run a program. The CLI runs the command the user typed.
- `socket`: a Unix-domain socket path the debug server listens on
  (`qemu-aarch64 -g /tmp/q.sock`, `lldb-server gdbserver unix:///tmp/l.sock`).
  Unix and Linux only; on Windows the answer is `unsupported` (Rust's
  standard library has no Unix sockets there; use `pipe` with `wsl ...`).

TCP (`host:port`) is not offered: that would be a network connection.

### Tools (MCP) and command (CLI)

Every tool takes the binary by `path` or `binary_id`, like the one-call
tools. One MCP session holds at most one connection per binary.

| Tool | Does |
| --- | --- |
| `debug_open` | Connect (`pipe` argv or `socket` path), handshake, read the target description and the load address; report the first stop. `slide` / `load_address` override what the server reports; `module` names the shared object when the binary is a library in the process. |
| `debug_read` | `what`: `stop` (the last stop again, with a fresh mapping), `registers` (all, or `names`), `memory` (`address`, `length` up to 64 KiB, hex + text, or `static_address`/`function`, translated by the slide), `breakpoints`, `state`. |
| `debug_breakpoint` | `action` set or clear; `kind` software (default) or hardware; `address` (run-time), `static_address` or `function` (zword's view, translated by the slide). |
| `debug_run` | `action` continue, step, wait (poll a running target), interrupt (send ^C, then wait). Every call waits at most `timeout_ms` (default 2000, at most 30000); a target still running answers `state: running` and is polled with `wait`. A stop answers the stop report. |
| `debug_close` | Detach (default) or kill, end the connection, stop the pipe command. |

CLI: `zword debug <target> (--socket PATH | -- CMD ARG...) --do ACTION ...`
runs the actions in order on one connection and prints one JSON answer with
a row per action (a CLI process cannot hold a connection between commands).
Actions: `stop`, `regs`, `mem:ADDR:LEN`, `smem:STATIC:LEN`,
`break:ADDR|NAME|s0xSTATIC`, `hbreak:...`, `clear:...`, `continue[:MS]`,
`step`, `wait[:MS]`, `interrupt`, `kill`, `detach`.

### Reply shape

```
{ "status": "complete" | "partial" | "unsupported" | "failed" | "busy" | "lost",
  "binary_id", "connection": {"state": "stopped"|"running"|"exited"|"lost"|"closed",
                              "transport", "server": {features...}},
  "observed": {          // read from the running process at that moment
     "stop": {"signal", "reason": "breakpoint"|"hardware_breakpoint"|"step"|
              "signal"|"exited"|"killed"|"watchpoint", "thread", "exit_code"},
     "pc", "registers": {name: "0x.."}, "instruction": {"address", "bytes"},
     "memory": {"address", "length", "hex", "text"}, "console_output" },
  "decoded": {"instruction": "mov rax, ..."},   // zword's decoding of observed bytes
  "mapping": {           // inferred: zword's static view
     "status": "mapped"|"unmapped"|"preparing"|"outside_image",
     "slide", "slide_source": "auxv_entry"|"svr4"|"qoffsets"|"user"|"none",
     "static_address", "stored_bytes_match": true|false,
     "function": {"name","address","offset"}, "line": {"index","text","match": "exact"|"preceding"} },
  "inferred": ["decoded", "mapping"],
  "partial_reasons": [...], "next": "..." }
```

`status` is `complete` only when the protocol step succeeded and the
mapping is complete; `partial` with `partial_reasons` when the stop was
read but the mapping is missing or preparing; `unsupported` when the server
declines a packet (empty reply) or a transport is unavailable on the host;
`failed` for protocol or I/O errors; `lost` when the connection ended (the
reader saw end of file or the pipe command exited), kept until `debug_close`.

### Limits (all input from the debug server is untrusted)

- Packet payload: at most 1 MiB after run-length expansion; a longer packet,
  a bad checksum (after 3 resends), a malformed reply, a run-length count
  that overflows: protocol error, the request fails, the connection is kept
  only if framing recovered.
- Bytes before `$`: at most 64 KiB of noise per reply.
- Every request waits at most its deadline (handshake 5 s; reads 2 s; run
  calls `timeout_ms`); a server that never answers gives `failed` with
  `timeout`, not a hang.
- Target description XML: 1 MiB in all, include depth 4, 64 files, 1,024
  registers, register width at most 2,048 bits (QEMU describes the SVE `z`
  registers at 2,048 bits; the first real run failed on a 512-bit bound).
- Memory read: 64 KiB per call, read in chunks of the server's PacketSize.
- Registers: the `g` reply is cut to the described layout.
- Console output kept per stop: 4 KiB.
- Connections: 8 per MCP session, 32 per process.
- Breakpoints: 64 per connection.

### Observed and inferred

Observed: every byte and register read from the process, the stop packet,
the server's feature list, auxv/svr4/qOffsets load data. Inferred: the
decoded instruction text, the slide's application to zword's addresses, the
function and the pseudocode line (zword's static analysis), and whether the
stored bytes at the mapped address match the process (both sides observed,
the correspondence inferred from the slide).

### Resuming (as built)

- Resuming at a pc that holds one of our breakpoints first steps over it
  (remove, single-step, reinsert), as GDB does; without this, `continue`
  stopped on the same breakpoint again (found against QEMU).
- Signals: a stop with a signal GDB passes silently by default (GDB
  numbering 14 SIGALRM, 16 SIGURG, 20 SIGCHLD, 22 SIGPOLL, 23 SIGIO, 26
  SIGVTALRM, 27 SIGPROF, 28 SIGWINCH) is delivered (`C`/`S` packet) and the
  wait continues, at most 100,000 per call; the answer lists them under
  `observed.passed_signals`. Any other signal stop is reported (`reason:
  signal`) and its signal is delivered on the next resume
  (`observed.stop.delivered_on_resume`), as GDB's default `pass` does.
  SIGTRAP and SIGINT (the debugger's own) are never delivered. Found on
  gofmt: Go's preemption SIGURG stopped every continue.
- Pseudocode line: `exact` when the line's instruction (or a call it
  renders) covers the address, `preceding` for the last earlier line,
  `following` when no line comes before it (a prologue instruction at a
  function entry, which the pseudocode folds away).
- Names: an ARM mapping symbol (`$x`, `$x.0`, `$d`) is not shown as the
  function's name when the index lists a real alias.

### Left out

Non-stop mode, multi-process (`vRun`/`vAttach`: zword never starts or
attaches to a process itself), watchpoints (the stop is reported if one
fires), writing registers or memory, thread selection beyond the stopped
thread, `vFile`, reverse execution, Windows targets (no RSP server for
Windows processes is common), TCP.

## Tools and commands as built (one example each)

| Tool | Example |
| --- | --- |
| `debug_open` | `{"path":"a64-pie","socket":"/tmp/q.sock"}`, or `{"path":"prog","pipe":["gdbserver","-","./prog"]}` (server started with `ZWORD_DEBUG_COMMANDS=gdbserver`) |
| `debug_breakpoint` | `{"path":"a64-pie","function":"add3"}`; `{"binary_id":"..","static_address":"0x10254","kind":"hardware"}`; `{"binary_id":"..","action":"clear","address":"0x7c28dabd0244"}` |
| `debug_run` | `{"path":"a64-pie","action":"continue","timeout_ms":10000}`; `"step"`, `"wait"`, `"interrupt"` |
| `debug_read` | `{"path":"a64-pie","what":"memory","address":"0x7c28dabd0235","length":11}`; `"registers"` with `names`; `"stop"`; `"breakpoints"`; `"state"` |
| `debug_close` | `{"path":"a64-pie"}`; `"kill":true` |
| CLI | `zword debug a64-pie --socket /tmp/q.sock --do break:add3 --do continue --do regs:x0,x1,x2 --do step --do kill` or `zword debug prog --do break:main --do continue -- gdbserver - ./prog` |

Statuses: `complete`; `partial` with `partial_reasons` (the pc is outside
the stored binary, its function index is preparing, no pseudocode line, a
short memory read, the entry bytes do not match the stored binary);
`running` (no stop within `timeout_ms`; not a stop); `unsupported` (a
packet the server declines, Unix sockets on Windows, a pipe command not
allowed over MCP); `failed`; `lost`; `busy` (another call holds the
connection).

## Proof

### Scripted server (unit tests, both hosts)

`src/debugger/tests.rs` and the unit tests of `rsp`, `client`, `tdesc` and
`link` (22 tests): a whole session (handshake with no-ack mode, builtin
layout, auxv, registers, a memory read cut short, an unsupported hardware
breakpoint, a software breakpoint hit with console output, step, a continue
that times out as still running, refused reads while running, interrupt);
a server that never answers (handshake times out, about 5 s); checksum
errors (bounded resends, then an error); a packet over 1 MiB (lost); a
noise flood over 64 KiB (lost); malformed stop replies (`zzzz`, `T`, odd
register hex, `W`); malformed `g` replies (`zz`, a run-length count byte
0x7f, a bare `*`); a target description with a bad bitsize, a
self-including description (depth bound), path-like include names, 1,025
registers, register numbers past the bound; an endless qXfer (1 MiB bound);
a server that hangs up during `continue` (lost, and every later request
says so); one connection per binary in a registry; the pipe allow-list.
MCP test `debug_tools_refuse_bad_and_unopened_requests`: no connection
(failed, `connection.state: none`), `host:port` and `tcp://` refused, a
missing socket (failed on Linux, unsupported on Windows), a pipe command
not on the allow-list (unsupported), both pipe and socket, an unknown run
action, a timeout over 30 s.

### Real debug server: QEMU 8.2.2 user mode, AArch64 (WSL)

Ignored MCP test `debug_tools_against_qemu_user` (env `ZWORD_DEBUG_QEMU`,
`ZWORD_DEBUG_PROG`, `ZWORD_DEBUG_BRIDGE`, `ZWORD_DEBUG_COMMANDS=python3`),
run on both `a64-pie` (static PIE, QEMU loads it at a random base) and
`a64-static`, each over the Unix socket and through the pipe command
(`python3 bridge.py SOCKET`): open (first stop at `_start`, slide from auxv
AT_ENTRY, `entry_bytes_match` and `stored_bytes_match` true), break at
`add3` by name, continue (stop `breakpoint`, x0=1, x1=2, x2=3, function
`add3` offset 0, a pseudocode line), break at `checksum`, continue (x1=11,
memory at x0 reads `zword-debug`), step (pc moves, reason `step`), clear
both, continue to the exit (exit code (14 + checksum("zword-debug")) & 0x7f
as computed in the test). Passes for all four (`test result: ok`).

The known values all agree with the program source. For a64-pie the slide
was a different random base each run (0x720da2230000, 0x7cad0af00000,
0x72c402610000, ...), and the static addresses equal `nm`'s (`add3`
0x10244, `checksum` 0x10254, `_start` 0x10288).

Bugs the real server found, fixed and recorded above: SVE registers of
2,048 bits; continuing from a breakpoint stopped on it again (step-over);
the prologue at a function entry has no pseudocode line (`following`);
ARM mapping symbols as names.

### Corpus binary: elf-a64-gofmt under QEMU (CLI, release build, CPU 31)

`zword debug elf-a64-gofmt --socket S --do break:main.main --do continue
--do clear:main.main --do break:os.Exit --do continue --do regs:x0 --do kill`
on a fresh store: first stop at `_rt0_arm64_linux` (exact line `return
_rt0_arm64(...)`), `main.main` reached after passing 7 to 31 SIGURG
(Go's preemption; the count varies run to run), the stop's line is the Go
stack check `while (sp <= *(uint64_t*)(x28 + 0x10)) {` (exact), `os.Exit`
reached with x0 = 0. Trimmed stop answer:

```json
{"action":"continue","status":"complete",
 "observed":{"stop":{"reason":"breakpoint","signal":5,"sequence":2},
   "pc":"0x135720","instruction_bytes":"900b40f9",
   "registers":{"x0":"0x135720","x28":"0x633f883401e0","sp":"0x633f8842aea0","pc":"0x135720"},
   "passed_signals":{"count":7,"signals":[16,16,16,16,16,16,16]}},
 "decoded":{"instruction":"ldr x16, [x28, #0x10]","length":4},
 "mapping":{"status":"mapped","slide":"0x0","slide_source":"auxv_entry","entry_bytes_match":true,
   "static_address":"0x135720","stored_bytes_match":true,
   "function":{"name":"main.main","address":"0x135720","offset":0},
   "line":{"status":"exact","index":3,"text":"    while (sp <= *(uint64_t*)(x28 + 0x10)) {"}},
 "inferred":["decoded","mapping"]}
```

Before the signal fix, every `continue` on gofmt stopped at the next
SIGURG (`reason: signal`) and the plain `c` dropped the signal; a step-over
that received SIGURG reported a false `step`; QEMU answers `S<sig>` with
an empty reply (now `vCont;S`, and an empty reply to a resume is
`unsupported`, not a parse error). A Go function can stop twice at its
entry: SIGURG lowers the stack guard and `morestack` re-enters the function
(seen at `main.main`; real behavior, as GDB shows too).

### Reply sizes, time and peak RSS (release, CPU 31, WSL)

| Run | Wall | Peak RSS | Answer |
| --- | --- | --- | --- |
| test program, 12 actions, fresh store | 0.06-0.11 s | 20 MiB | 9.0 KB |
| gofmt, 8 actions, fresh store (function index built in the call) | 0.25-0.80 s | 25 MiB | 5.9 KB |
| gofmt, 6 actions, warm store | 0.14-0.35 s | 18-23 MiB | 7.0 KB |
| gofmt, `--detail full`, 5 actions, warm | 0.03-0.05 s | 23 MiB | 7.0 KB |

Brief stop answers are 1.4-1.9 KB; full ones about 3 KB (every register
the layout lists; QEMU's `g` covers the core registers). The times include
QEMU running the program, the protocol round trips and zword's mapping. No
row of SPEED-GOAL.md covers a debugger; for comparison, the `callers`
reference budget there is per call, and one debugger action here costs
under 0.1 s warm. The largest corpus binary was not used: a debugger run
needs the program running under a server here, and only AArch64 Linux
binaries run under the installed QEMU (gofmt is the AArch64 ELF of the
corpus).

## What is not done

- `qemu-system -gdb` (whole-system targets) untested.
- Watchpoints, register and memory writes, thread selection, non-stop.
- A scripted-server test at the one-call level (step-over and signal
  passing are covered by the QEMU run and the gofmt demonstration only).
- Pipe mode on Windows with `wsl gdbserver - ./prog` is designed for but
  not exercised.

## Next steps (most valuable first)

1. Thread awareness (`qfThreadInfo`, `Hg`, per-thread registers) for
   multi-threaded programs such as Go binaries.
2. Watchpoints (`Z2`-`Z4`) and register/memory writes, reported as the
   caller's changes, distinct from observed state.
3. Breakpoints that wait for a library (set by name before the library is
   loaded, inserted at the loader's svr4 notification), so `module` works
   for libraries loaded with dlopen after the program's entry.

## Test suites (after merging int8 `9e22c516`)

- Windows GNU, release, CPUs 30-31, merge `ec7e9341` (same sources as
  `6c1cbcaf` apart from notes): 2,014 passed, 0 failed, 24 ignored.
- Linux (WSL), release, CPUs 30-31, `6c1cbcaf`: 2,026 passed, 0 failed, 27
  ignored (one new ignored test: `debug_tools_against_qemu_user`, Unix
  only, which passed when run with its environment).
- `cargo fmt --check`: clean on the new modules (rustfmt run on every file
  this track touched).

## Fast gate against plain int8 (same session, CPUs 30-31, `FAST_GHIDRA=0`)

Base: int8 `9e22c516`, run 09:23-09:31 (+0700); head `6c1cbcaf`, run
09:31-09:39, back to back, load average 7-10 on the machine (other
tracks). Summaries in `fast-gate/`.

- Both verdicts `FAIL` with the identical reasons: the 6 macho-arm64-gofmt
  `find_by_string` agent task self-checks, 44 rows and 4 facts, all present
  in the plain int8 run (int8's own, as other tracks recorded).
- A field-by-field walk of the two summary JSON files: every row, tally,
  fact and partial-state entry is identical; the 182 differing leaves are
  timings, CPU assignments, run labels, paths and the speed guard.
- Speed guard, head against base: sweep instructions elf-a64-gofmt +0.08%,
  elf-x64-python3.12 +0.02%, elf-x64-tar +0.17%,
  macho-arm64-BootabilityBrain +0.17%, macho-arm64-gofmt +0.11%,
  pe-x64-notepad.exe +0.20%, pe-x64-ntdll.dll +0.10%, pe-x64-shell32.dll
  +0.19% (all within 1%). Peak RSS -0.09%, +0.93% (356 KiB), -0.25%,
  -0.06%, -0.67%, +0.17%, +0.44%, +0.14%. No sweep, store or analysis code
  changed in this track (the new code runs only in the five debugger tools
  and `zword debug`), so these are run-to-run spread under load; the
  python3.12 RSS figure is the largest and is recorded as measured.

## Round 2: gdbserver and lldb-server on x86-64 (int8 `a312c357`)

Servers: GNU gdbserver 15.1 (Ubuntu), lldb-server 18.1.3 (LLVM 18),
installed by the owner. Programs (`prog/build.sh`): `x64-static`,
`x64-pie` (freestanding, as before) and `x64-dyn`, a glibc program that
calls `add3` and `checksum` in `libzd.so` (`zdlib.c`, `dynmain.c`), for a
session on the library with `module: "libzd.so"`.

Forms: gdbserver over the pipe (`["gdbserver", "-", PROG]`, run by zword,
allowed by `ZWORD_DEBUG_COMMANDS=gdbserver`); gdbserver over a Unix socket
through `listen_bridge.py` (what `socat UNIX-LISTEN:PATH EXEC:'gdbserver -
PROG'` does; socat is not installed); lldb-server on its own Unix socket
(`lldb-server gdbserver unix-accept:///PATH -- PROG`); lldb-server over a
pipe (`python3 bridge.py PATH`, the `socat - UNIX-CONNECT:` of a user).

### What they exposed, and the fixes

1. gdbserver aborted (internal assertion in `tdesc_get_features_xml`, exit
   1) when asked for `target.xml` before `?`: it selects its current thread
   on `?`. The handshake now asks for the stop first, as GDB does. The
   answer to a failed handshake now carries the pipe command's exit status
   and the end of its standard error, which is how this was found.
2. lldb-server's `g` packet is not in register-number order: its target
   description gives each register a byte `offset` (rax at 80, r15 at 0),
   so registers read in order were wrong (rsp read 0). Offsets are now read
   (bounded) and used when present; `rflags` (lldb's name) counts as a
   general register.
3. lldb-server numbers signals as Linux does (`native-signals+`): its launch
   stop is SIGSTOP 19, and SIGURG is 23, not GDB's 16. The quiet and
   debugger signal sets now follow the server's numbering, and the reply
   says which (`observed.stop.signal_numbering`: `gdb` or `target`).
4. A launch stop's signal (SIGSTOP from lldb-server) was kept to be
   delivered on the first resume. The first stop's signal is never
   delivered now.
5. A session on a shared library (`module`) starts in the dynamic loader,
   before the library is mapped, so the svr4 list does not name it and a
   breakpoint by name had no slide. `debug_open` now runs such a session to
   the program's entry (auxv AT_ENTRY, a temporary breakpoint removed
   after), reads the list again, and says so in
   `advanced_to_program_entry` (the first stop it reports is that one,
   `reason: program_entry`, its pc outside the library: `mapping.status:
   outside_image`, answer `partial`).

### Tests

Ignored, Unix-only MCP test `debug_tools_against_x86_64_servers` (env
`ZWORD_DEBUG_X64_DIR`, `ZWORD_DEBUG_SCRIPTS`,
`ZWORD_DEBUG_COMMANDS=gdbserver,python3`): 3 programs x 4 forms = 12
sessions, each: open (static and PIE: first stop `_start`, auxv slide,
entry bytes match; library: advanced to the program entry, slide
`svr4_l_addr`), break at `add3` by name, continue (rdi=1, rsi=2, rdx=3,
function `add3` offset 0, stored bytes match, line `exact` or `following`),
break at `checksum`, continue (rsi=11; memory at rdi is `zword-debug`),
step (pc moves, still in `checksum`), clear both, continue to exit code 88
((14 + checksum("zword-debug")) & 0x7f), close. The QEMU test now shares
the same steps. Both pass (`test result: ok. 2 passed`), on the merge with
int8 `a312c357`.

### CLI (release, CPU 31)

`zword debug x64-pie --do break:add3 --do continue --do regs:rdi,rsi,rdx
--do break:checksum --do continue --do step --do clear:add3 --do
clear:checksum --do continue -- gdbserver - x64-pie`:

| Form | Program | Wall | Peak RSS | Answer | Result |
| --- | --- | --- | --- | --- | --- |
| gdbserver pipe | x64-pie | 0.08 s | 22 MiB | 8.3 KB | complete; add3 line `return rdx + rdx * 2 + (rdi + rsi * 2);` exact; exit 88 |
| lldb-server socket | x64-static | 0.04 s | 22 MiB | 8.2 KB | complete; same stops at 0x201170 / 0x201180; exit 88 |
| gdbserver pipe, `--module libzd.so --detail full` | libzd.so in x64-dyn | 0.04 s | 22 MiB | 47 KB (full: every x86 register incl. vector halves, 12 answers) | partial (first stop at the program entry, outside the library); then slide 0x7ffff7fb7000 from svr4 (4 libraries listed), add3 at 0x7ffff7fb85d0 exact, exit 88 |

gdbserver disables address randomization by default (PIE at
0x7ffff7ffb000); the slide is still read from the server, not assumed.

### Suites (round 2, on int8 `a312c357`)

- Windows GNU, release, CPUs 30-31: 2,029 passed, 1 failed, 25 ignored on
  `7fbb36d4`. The failure was this track's own scripted test whose server
  did not answer `?`, which the reordered handshake now sends first; fixed
  in `9ee138bf` and rerun: the 23 debugger tests pass, so 2,030 passed, 0
  failed, 25 ignored.
- Linux (WSL), release, CPUs 30-31, fresh tree of `9ee138bf`: 2,042 passed,
  0 failed, 29 ignored. Then the ignored real-server tests on the same
  build: `debug_tools_against_qemu_user` (a64-pie and a64-static, socket and
  pipe) and `debug_tools_against_x86_64_servers` (12 sessions) pass.
- `cargo fmt --check` clean.
- No fast gate this round: the changes are inside the debugger modules and
  its tests (`src/debugger*`, `src/onecall/debugger.rs`, the test module of
  `src/bin/zword-mcp.rs`), which no sweep, gate row or other tool runs.

## Round 3 design: threads, watchpoints and writes, library breakpoints

### Threads

- `debug_read {"what":"threads"}` lists the process's threads
  (`qfThreadInfo` / `qsThreadInfo`, at most 64 pages and 4,096 threads, ids
  checked as protocol thread ids: hex, optionally `pPID.TID`, 1 to 40
  bytes), paged with `offset`/`limit` (default 64, at most 256); each row
  has the thread id, whether it is the stop's thread, and with
  `detail: "full"` its pc (one `Hg` + `p` each, only for the rows of the
  page). All observed.
- `thread` (optional) on `debug_read` registers/stop and on `debug_run`
  step: registers of that thread (`Hg`), a step of that thread only
  (`vCont;s:TID`, others stay stopped; `Hc` + `s` where vCont lacks `s`).
  Without `thread` the stop's thread is used: zword sends `Hg` for the
  stop's thread before reading registers after every stop.
- Every stop reports `observed.stop.thread` and `observed.threads` (the
  count, when the server lists threads). An unknown thread id is an
  argument error; a thread that exited between calls is the server's
  error, reported as `failed`.

### Watchpoints

- `debug_breakpoint {"kind": "write" | "read" | "access", "length": N}`:
  `Z2`/`Z3`/`Z4` with length 1, 2, 4 or 8 (the server may refuse others:
  `unsupported`). Kept apart from code breakpoints, at most 16. A stop on
  one is `reason: watchpoint` with `observed.stop.watch: {kind, address}`
  from the stop packet. Where a watchpoint stops before the access
  (AArch64), resuming removes the watchpoints, steps one instruction and
  puts them back, as for a breakpoint.

### Writes (the caller's own changes)

- New tool `debug_write` (CLI `--do wmem:LOC:HEX`, `--do wreg:NAME=VALUE`):
  `what: "memory"` (`address`, `static_address` or `function`; `hex` or
  `text`; at most 4,096 bytes) through `M`; `what: "register"` (`name`,
  `value`; the stopped thread or `thread`) through `P`, or `G` with the
  whole register file where `P` is unsupported.
- Writes go only to the debugged process through its debug server: no
  file, store or stored binary is written; nothing is written while the
  target runs or after it exits.
- The answer separates what the caller did from what was observed:
  `caller_change` (what was asked to be written), `observed.before` and
  `observed.after` (read back from the process before and after). The
  connection keeps a log of the caller's changes (at most 256), listed by
  `debug_read state`, and every later stop answer has
  `caller_changes: N` so a value the caller wrote is not mistaken for the
  program's own behaviour.

### Breakpoints that wait for a library (svr4 `r_brk`)

- A breakpoint by `function` or `static_address` on a `module` connection
  whose library is not mapped yet is kept as pending
  (`breakpoint.state: pending`) instead of failing.
- zword finds the dynamic loader's notification address as GDB does,
  from process memory only: auxv AT_PHDR gives the program headers, their
  PT_DYNAMIC the dynamic section, its DT_DEBUG the `r_debug` structure,
  whose `r_brk` the loader calls on every change of the library list
  (bounded reads: 64 program headers, 512 dynamic entries). An internal
  breakpoint goes there.
- When the process stops at `r_brk` with `r_state` RT_CONSISTENT, zword
  reads the svr4 list again; when the module is now mapped it takes the
  slide (`svr4_l_addr`), inserts the pending breakpoints, and resumes;
  these internal stops are not reported as stops. The next stop answer
  lists them under `observed.library_events` (bounded) and the pending
  breakpoints that were placed.
- The internal breakpoint is stepped over like any other, and removed
  when no breakpoint is pending.

### Tests (ignored, Unix-only, gdbserver and lldb-server)

- A pthread program (x86-64): breakpoint in the worker; the stop's thread,
  the thread list, registers of another thread, a step of one thread.
- A Go x86-64 program under gdbserver and lldb-server, and elf-a64-gofmt
  under QEMU: the thread list and stops with their thread.
- Watchpoints: a write watchpoint on a global the program writes; read
  and access where the server supports them.
- Writes: a memory write the program then reads (its exit code changes),
  and a register write (an argument register at a breakpoint), each
  reported as `caller_change`.
- dlopen: a program that loads libzd.so with `dlopen` after its entry; a
  pending breakpoint on `add3` in the library is placed at load and hit
  with the known arguments.

## Round 3 as built and proved (int8 `70c5aa5a`)

### As built

As designed above, plus:
- Threads: after every stop zword selects the stop's thread (`Hg`) before
  reading registers, and lists the threads (`observed.threads` is the
  count). A step steps the stop's thread only (`vCont;s:TID`); `thread`
  steps another. Resuming steps over a breakpoint on the stepped thread's
  own pc.
- CLI actions: `threads`, `regs@THREAD[:NAMES]`, `step:THREAD`,
  `watch:LOC:LEN`, `rwatch:LOC:LEN`, `awatch:LOC:LEN`, `unwatch:LOC`,
  `wmem:LOC:HEX`, `wreg:NAME=VALUE`.
- MCP: `debug_read` gains `what: "threads"`, `thread`, `offset`, `limit`;
  `debug_breakpoint` gains `kind` write/read/access and `length`;
  `debug_run` gains `thread`; new tool `debug_write` (in the `debug` tool
  group, not in `core`).
- lldb-server reports a watchpoint stop as `reason:watchpoint` with the
  address in a hex-encoded description and no kind; the kind is taken from
  the watchpoint zword set there.
- The loader hook is set when a `module` session reaches the program's
  entry without the library mapped (`advanced_to_program_entry.loader_hook:
  "set"`) and when a pending breakpoint is made; it is removed once nothing
  waits for a library.

### Proof

Test programs (`prog/`): `threads.c` (three pthreads call
`worker_step(1|2|3)`; `main` stores 42 into `watched`; exit 6 + `bias`),
`dlmain.c` (loads `libzd.so` with `dlopen` after the entry; exit 88),
`gothreads/main.go` (Go 1.x, `work(7)` from main then four goroutines; exit
18), built by `build.sh` (or `build-progs.sh` from WSL scratch). Expected
exit codes checked by running each program alone: 6, 88, 18.

Ignored, Unix-only MCP tests, run on WSL against gdbserver 15.1 (pipe
form) and lldb-server 18.1.3 (socket form), release build of `d1abe934`'s
sources:
- `debug_tools_round3_x86_64`:
  - threads: break at `worker_step`; the stop's thread, at least 2 threads,
    rdi in {1, 2, 3}, function `worker_step`; the thread list (with pcs, one
    stop thread); registers of another thread, then the stop thread's again
    (unchanged); a one-thread step (same thread, reason `step`).
  - writes and watchpoint: a memory write of `bias` = 5 (`caller_change`,
    before 0, after 5), a write watchpoint on `watched` (stop `watchpoint`,
    kind `write`, in `main`, `caller_changes: 1`), exit 11.
  - a register write: rdi = 10 at `add3` in x64-static (before 0x1, after
    0xa), exit ((10 + 4 + 9) + checksum) & 0x7f.
  - dlopen: `module: libzd.so` on x64-dlopen; open sets the loader hook; a
    breakpoint on `add3` is `pending`; continue stops at `add3` with rdi=1,
    rsi=2, rdx=3, slide from the svr4 list, `library_events` naming the
    placed breakpoint; exit 88.
  - Go: break at `main.work`, rax = 7 (Go's register ABI), a thread, at
    least 2 threads in the list, the computed exit code (18).
- `debug_tools_threads_on_gofmt_under_qemu`: elf-a64-gofmt under QEMU to
  `main.main` (the function index built in the call, budget 60 s), the
  stop's thread in the thread list, a one-thread step.
- The earlier real-server tests (`debug_tools_against_qemu_user`,
  `debug_tools_against_x86_64_servers`) and the refusals test still pass:
  5 passed, 0 failed.

Scripted hostile tests (both hosts): a thread list that never ends (page
bound), an invalid thread id in a list, no list, an empty list; invalid ids
refused before anything is sent; writes of 0 bytes, over 4,096 bytes, past
the address space, and refused by the server; an unsupported watchpoint
(`unsupported`) and an invalid watchpoint kind.

CLI (`prog/demo-r3.sh`, release, CPU 31; trimmed rows):

| Server | Program | Steps and what they showed | Wall | Peak RSS |
| --- | --- | --- | --- | --- |
| gdbserver pipe | x64-threads | break `worker_step` (thread 65101, 3 threads, rdi 0x1); threads (3); step (same thread); `wmem` bias (before 0, after 5, caller_changes 1); `watch` watched: stop `watchpoint` kind write at `main`; exit 11 | 0.14 s | 23 MiB |
| gdbserver pipe | libzd.so in x64-dlopen | open at the program entry (hook set); `break:add3` pending; continue: 2 library events, stop at `add3` 0x7ffff7fb85d0 with 1/2/3; `wreg rdi=10` (before 0x1, after 0xa); exit 97 | 0.11 s | 23 MiB |
| gdbserver pipe | go-threads | break `main.work` (rax 0x7, 3 threads); exit 18 | 0.28 s | 25 MiB |
| lldb-server socket | the same three | the same results; Go stop with 5 threads and 1 SIGURG passed | | 20 MiB |

(`/usr/bin/time` printed 0.01 s for the lldb-server rows, which cannot be
zword's own time with the program running; those wall times are not
reported.)

### Not done (round 3)

- QEMU-aarch64 watchpoints (the step-over for watchpoints that stop before
  the access is written for AArch64 but not exercised: the AArch64 tests
  set none).
- Watchpoints on lldb-server for read/access kinds (only write tested).
- dlclose: breakpoints in an unloaded library are not removed or re-pended.
- Non-stop mode; thread names (`qThreadExtraInfo`).

### A race the real servers exposed (round 3)

On the threaded program, two workers can reach the `worker_step`
breakpoint at once. The server reports one; it keeps the other thread's
hit pending and reports it on the next `continue`, after the caller removed
the breakpoint (seen with gdbserver: a stop at `worker_step`, `swbreak`,
no breakpoint there, in 1 of 6 runs). zword now does as GDB does with its
"moribund locations": a SIGTRAP at the address of a breakpoint the caller
removed within the last 64 stops, with no breakpoint there now, is not a
stop; zword resumes (at most 4,096 per call) and the next stop answer
counts them in `observed.stale_breakpoint_hits`. After the fix the threads
case passed 20 runs of 20 against gdbserver and lldb-server.

### Suites (round 3, final `9ae46e03` on int8 `70c5aa5a`)

- Windows GNU, release, CPUs 30-31: 2,081 passed, 0 failed, 25 ignored.
- Linux (WSL), release, CPUs 30-31, fresh tree: 2,093 passed, 0 failed, 31
  ignored; then on the same build every debugger MCP test with its real
  server (`--include-ignored`): QEMU (a64-pie, socket and pipe), the x86-64
  servers (12 sessions), round 3 on gdbserver and lldb-server, gofmt
  threads under QEMU, and the refusals: 5 passed, 0 failed.
- `cargo fmt --check` clean. No fast gate: all changes are in the debugger
  modules, their MCP registration (one new tool, `debug_write`, in the
  `debug` group) and tests.
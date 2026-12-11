# Windows language handlers (batch 9)

The candidate `e2ba425` marked a third of the functions of Windows x64 binaries partial with one graph warning, "Windows exception metadata: unsupported PE x64 language handler". This track makes the exception reader identify the handlers that Windows binaries really name, decode the data those handlers define, and leave a function partial only for an exception path that is not modelled, with a reason.

**Read the last two sections first.** "Sweeps switched to the by-kind reader" is the current state: profile v92 is applied on `int8`. "Review fixes", before it, records a soundness review that found a hang, a panic and wrong complete verdicts on crafted images, and the fixes. Each later section supersedes the earlier ones where they differ.

## Result

Partial functions of a whole-image sweep (Windows GNU builds, see Conditions):

| Binary | Functions | Batch 7 integration (`int7`) | Starting commit `3670f17` | After | Control: this code, exception metadata not read |
|---|---:|---:|---:|---:|---:|
| shell32 | 34,280 | 420 | 10,849 | 686 | 420 |
| notepad | 523 | 15 | 90 | 19 | 15 |
| ntdll | 6,352 | 345 | 1,077 | 468 | 344 |

The control is the same source with the two calls that read exception metadata switched off, so it flags nothing and recovers nothing, as `int7` did. It reproduces `int7`'s counts (ntdll differs by one function, from other work since). Every function that is partial after and complete in the control is partial because of exception metadata and for no other reason. They are listed by reason under "What is still partial". No function is complete after and partial in the control.

**The branch alone does not change what a sweep stores.** Sweeps reach the analysis through a sweep profile, and the released profiles must keep producing what they produced. The new reader is therefore used by direct analysis (`AnalysisProfile::Current`) and by a new sweep profile, v92. Adding a profile means editing `src/sweep.rs` and `src/store.rs`, which belong to another track of this batch, so those edits are not on the branch. They are in [`integration/sweep-profile-v92.patch`](integration/sweep-profile-v92.patch) (14 hunks, +29 −4 lines). Every "after" number in this document was measured on the branch with that patch applied; the fast gate and the Linux suite were run both with and without it.

## Conditions

| | |
|---|---|
| Date | 2026-11-24, 18:15 to 21:45 (+07) |
| Host | AMD Ryzen 9 9950X3D, Windows 11 Pro 10.0.26300 and WSL2 Ubuntu 24.04. Two other tracks ran builds and benchmarks on other CPUs throughout. This track used CPUs 0 to 9 (`start /affinity 3FF`, `taskset -c 0-9`) |
| Toolchain | Rust 1.100.0 on both hosts. Windows: `stable-x86_64-pc-windows-gnu` with MinGW-w64 GCC 16.2.0. Plain `--release`, no PGO |
| Starting commit | `3670f17` (`int8` when the track began), built on Windows as `zword-base.exe` |
| Commits measured | Everything in this document: `f4180c1`, this track merged with `int8` `1f5d9ff`. "After" is that commit plus `integration/sweep-profile-v92.patch`. The control is the same tree with the two exception-reading calls in `src/analysis.rs` prefixed by `false &&`. "Starting commit" is `3670f17`, where this track began |
| Sweeps | `zword import`, `zword sweep-prepare`, `zword sweep-run --all`, one fresh store per binary and build, default limits, 31 workers pinned to the 10 CPUs |
| Corpus | `pe-x64-shell32.dll`, `pe-x64-notepad.exe`, `pe-x64-ntdll.dll` from `/root/zword-bench/corpus` |
| Controls | Seven files copied from `C:\Windows\System32` of this host: `kernel32.dll` 10.0.26100.9549, `cmd.exe` 10.0.26100.1, `d3d11.dll` 10.0.26100.9711 (C++, FH4), `msvcp140.dll` 14.51.36231.0 (C++ runtime, a newer toolset's handler shapes), `jscript9.dll` 11.00.26100.8457 (C++, FH3), `drivers\ntfs.sys` 10.0.26100.1 (a driver), `ucrtbase.dll` 10.0.26100.9711 (hosts the handlers). SHA-256 of each in `files.sha256` |
| Counting | Partial causes: the ignored test `partial_causes_of_a_stored_sweep` (`causes/`). Exception evidence per function: the ignored test `exception_evidence_of_a_stored_sweep`, tabulated by `scripts/eh_report.py` and `scripts/notes_tables.py` (`reports/`) |
| Cross-check | `scripts/eh_crosscheck.py`, Python standard library, reads the PE file only. zword's side is the ignored test `exception_evidence_of_a_real_image` (`crosscheck/`, `handlers/`) |

## What the unwind data names

Owners are `.pdata` rows whose own (unchained) unwind record has a handler flag. `baseline-e2ba425/scripts/handlers.py` also counts the chained fragments of those functions, which is why it reports 10,644 for shell32 and 1,208 for ntdll where this table has 10,597 and 787.

Per handler: what the file says it is (`scripts/eh_crosscheck.py survey`), what the by-kind reader identifies it as, and what the earlier reader did with its owners. Full output for every binary is in `handlers/` and `survey/`.

### shell32.dll, 10,597 owners

| Handler RVA | Owners | What it is | Earlier reader |
|---|---:|---|---|
| `0x1f3230` | 5,844 | `__GSHandlerCheck`, 29 bytes: calls `__GSHandlerCheckCommon` (`0x1f3254`), returns 1 | refused 5,839 as unsupported handler, 5 as malformed owner |
| `0x5d621c` | 2,700 | `__GSHandlerCheck_EH4`, 127 bytes: the cookie check, then the `__CxxFrameHandler4` thunk with the original arguments | refused, unsupported handler |
| `0x1f32fa` | 2,035 | import thunk, `api-ms-win-crt-private-l1-1-0.dll!__CxxFrameHandler4` | refused, unsupported handler |
| `0x1f32ee` | 12 | import thunk, `...!__C_specific_handler` | accepted 7, made no record for 5 (`__finally` rows only) |
| `0x5d62a4` | 4 | `__GSHandlerCheck_SEH`, 133 bytes, in front of that thunk | no record for 2, refused 2 as malformed owner |
| `0x1f34e8` | 2 | import thunk, `...!__CxxFrameHandler3` | accepted 1, refused 1 (FuncInfo shape) |

### notepad.exe, 78 owners

| Handler RVA | Owners | What it is | Earlier reader |
|---|---:|---|---|
| `0x27314` | 73 | `__GSHandlerCheck` | refused, unsupported handler |
| `0x288c` | 2 | import thunk, `__C_specific_handler` | accepted |
| `0x29b8` | 2 | import thunk, `__CxxFrameHandler3` | accepted 1, refused 1 (FuncInfo shape) |
| `0x2739c` | 1 | `__GSHandlerCheck_SEH` | accepted |

### ntdll.dll, 787 owners

| Handler RVA | Owners | What it is | By kind | Earlier reader |
|---|---:|---|---|---|
| `0x12b74c` | 534 | `__GSHandlerCheck` | cookie check | refused 513 as unsupported handler, 21 as malformed owner |
| `0x124b00` | 193 | the module's own export `__C_specific_handler` | C scope, by export name | refused, unsupported handler |
| `0x161820` | 51 | `__GSHandlerCheck_SEH` in front of that export | C scope, cookie record after the table | refused 46 as unsupported handler, 5 as malformed owner |
| `0x124950` | 4 | `cmp [rcx],0xc0000006; je` return 1, else `int 0x29` | continue-search only | refused, unsupported handler |
| `0x123fc0` | 1 | `mov ecx,0x35; int 0x29` | continue-search only | refused, unsupported handler |
| `0x165bd0` | 1 | calls a system-call stub (`0x1657b0`) while unwinding, returns 1 | not identified | refused, unsupported handler |
| `0x165ce0` | 1 | the user-callback dispatcher's handler: loops on a status after `RtlRaiseStatus` | not identified | refused, unsupported handler |
| `0x166470` | 1 | stores into the dispatcher context, returns 2 (nested exception) | not identified | refused, malformed owner |
| `0x1664c0` | 1 | copies the dispatcher context, returns 3 (collided unwind) | not identified | refused, malformed owner |

### Why the earlier reader refused them

- **`__GSHandlerCheck`**. Its 29 bytes are the earlier template's. The proof then needed `__GSHandlerCheckCommon`, `__security_check_cookie`, `__report_gsfailure` and two more routines to equal, byte for byte, the bodies of one statically linked CRT, with their `kernel32` imports. In the system DLLs the common routine is 91 bytes, not 96 (`and eax,0xfffffff0` where the template has `mov ecx,0xfffffff0; and rax,rcx`), the kernel build calls the cookie check and returns instead of jumping to it, a newer toolset (msvcp140) inlines the common routine into the handler, and the failure routine differs everywhere (in `acpi.sys` it is `mov ecx,2; int 0x29`).
- **`__GSHandlerCheck_EH4`, `__GSHandlerCheck_EH`**. The FH4 proof accepted the wrapper only in front of the statically linked `__CxxFrameHandler4`, matched as ten routine templates. Here the delegate is an import thunk. There was no proof for the FH3 wrapper.
- **`__CxxFrameHandler4` by import**. The name was accepted only from `vcruntime140_1.dll`. System DLLs import it from `api-ms-win-crt-private-l1-1-0.dll` or `msvcrt.dll`.
- **Exports** (`ntdll`, `ucrtbase`, `msvcrt`, `vcruntime140`, `ntoskrnl`). A module that implements the handler has no import record for it. The local C proof was a SHA-256 of one 535-byte dispatcher that calls `kernel32!RtlUnwindEx`.
- **`__CxxFrameHandler3`**. The name was accepted, but the FuncInfo only in one shape (one catch-all around one call, two states). In jscript9 that refuses 3,240 of 3,240 owners.
- **"Malformed owner"**. Before looking at the handler, the earlier reader required the owner's unwind record to be version 1 with unwind codes from its list. ntfs.sys has no such owner (all 1,410 refused), ntoskrnl has 16 of 5,092, ntdll lacks 28.

## What changed

Files: `src/image/pe_eh.rs` and `src/image/pe_eh/` (`handler_flow.rs`, `handler_kind.rs`, `kinds.rs`, new; `fh3.rs`, `fh4.rs`, extended; `handler_fixtures.rs`, `sparse_tests.rs`, tests), `src/image.rs` (one table in `ImageTables`, shared by the handles of a capture, and two accessors), `src/analysis/pe_seh.rs` (`append_by_kind`), `src/analysis.rs` (which reader a profile gets). The earlier reader is still there, unchanged, for profiles up to v91.

**Identification** (`handler_kind.rs`). A handler is one of:

1. *Named.* An import thunk (`jmp [slot]`), an import slot called directly, or an export of the module itself, whose name is `__C_specific_handler`, `__C_specific_handler_noexcept`, `__CxxFrameHandler`, `__CxxFrameHandler2`, `__CxxFrameHandler3` or `__CxxFrameHandler4`, in a runtime module: `ntdll.dll`, `ntoskrnl.exe`, `kernel32.dll`, `msvcrt.dll`, `ucrtbase.dll`, `api-ms-win-crt-private-l1-1-0.dll`, `vcruntime<N>[_1][d].dll`, `msvcr<N>.dll`. For an export the module name is the one in the image's own export directory. This is observed metadata, recorded as such: the stored witnesses are the thunk or entry bytes, the import slot, and the name and library strings of the import or export record, each with its address and file offset, and `handler_slot_address` is the slot. Nothing is claimed about the handler's code.
2. *A continue-search routine.* The routine is decoded and every path through it is followed (`handler_flow.rs`, below). It qualifies when every path returns with RAX = 1 (`ExceptionContinueSearch`) or ends in `int 0x29`, nothing is stored outside its own frame, and every transfer is a call to a checked cookie routine. Such a handler selects no continuation in its owner. With a cookie check it is kind `gs_cookie_check`.
3. *A cookie wrapper.* The same, except that some paths pass the four original arguments to a named handler and return its result (or jump to it with the entry stack restored). The address the wrapper hands to the cookie helper fixes where the cookie record is: `HandlerData + 4` (EH, EH4) or `HandlerData + 4 + 16 * count` (SEH). It must fit the delegate.

The cookie routines are checked the same way. The comparison (`__security_check_cookie`) must start `cmp rcx,[rip+x]` with `x` in writable data, return, or jump to one local routine, with no call and no store. The common routine must read only, then transfer exactly once, to that comparison. **The mismatch arm (the CRT's failure report) is recorded by address and entry bytes and is not followed.** That is the trust boundary of kind 2 and 3: a routine reached only when the cookie comparison fails is assumed not to resume the owner.

A handler that is none of these is tried against the earlier byte templates (statically linked CRT), and otherwise the owner is partial with "language handler at 0x… is not identified (…); expected an import or export named …, or a stack-cookie check". The reason in brackets says what the check met: a store outside the frame, a transfer to an unidentified routine, an instruction outside the subset, a path that returns something else.

**Symbolic paths** (`handler_flow.rs`). Values are expressions over the entry state: the four arguments, the entry stack pointer plus a displacement, constants, sums, shifts by a constant, and loads. A result the module does not model becomes a fresh opaque value that equals nothing else, so an unmodelled computation can only fail a check. Every conditional branch is followed both ways, so no flag has to be understood. Budgets: 128 instructions per path, 64 paths, 2,048 instructions per routine. The same code therefore accepts the system DLLs' handlers, the kernel build's, msvcp140's inlined and tail-jumping ones and mshtml's (which calls the delegate through the import slot), with no template per build.

**Owners and data** (`kinds.rs`). The index holds one small row per owner (under 64 bytes) and one identification per distinct handler. An owner's scope table, FuncInfo or FuncInfo4 is decoded when its function is analysed and returned by value, so a sweep holds no decoded tables. Against the earlier reader:

- the owner's extent is its own `.pdata` row, and unwind versions 1 and 2 are accepted, since the handler word's position depends only on the unwind code count;
- C scope tables: `__finally` callbacks are records for every C handler (the earlier reader dropped them for import-named handlers);
- FH3: a general FuncInfo reader (`parse_general`): unwind map actions and the catch funclet of every HandlerType. A catch funclet returns its continuation address, and that is not decoded, except in the earlier single-catch shape;
- FH4: unwind records that name a destructor and a frame object (types 1 and 2) are read as actions. An unwind map of 128 rows or more is read: the cross-check found that a row leading to state −1 points to the start of the map, which is the byte before the first row only while the row count takes one byte (two msvcp140 functions);
- a wrapper's rows are not narrowed by the phase bits of its cookie record: the wrapper may call its delegate in either phase, and the branch on those bits is followed both ways, not interpreted. This can only keep more rows;
- an exception directory that cannot be indexed (unsorted rows, more than 65,536 rows, ambiguous section mappings) flags every function with the reason. The earlier reader flagged none.

**When a function is partial** (`append_by_kind`). Handler metadata adds two different things to a function:

- *A continuation inside the owner*: a C `__except` body, a catch continuation. It is code of this function that only an exception reaches, with an entry state nothing models. Its blocks are decoded detached and the graph is partial ("Windows exception continuation entry state is unmodeled"). This is unchanged.
- *A callback outside the owner*: a `__finally` or cleanup funclet, a filter, a catch funclet, a destructor. It is another routine that the runtime calls and that returns to the runtime. It is recorded with its original record bytes. The owner's graph stays as its ordinary traversal left it when every funclet is accounted for: it starts a `.pdata` row of its own (it is a function of the sweep in its own right), or it is the thunk of an imported routine (`__std_terminate` at a `noexcept` boundary, 1,766 shell32 functions), or it is a frameless veneer of at most eight straight-line instructions, decoded here to its jump or return.

**This second rule is a decision, and it is where most of the recovered functions come from.** The earlier reader made every FH4 function partial ("Windows FH4 exception entry state is unmodeled") and every locally proved C function with a `__finally`. It also dropped `__finally`-only owners of an import-named C handler without a record, which left them complete. On x64 a funclet is never inside its owner's range, so the owner's own code is fully traversed without it. If the owner should instead be partial whenever it names any callback, the numbers are in the last table: shell32 would have 4,395 (of them 677 FH4 owners that name no unwind action at all) more partial functions, notepad none, ntdll 107.

A function is also partial, with the reason, when its handler is not identified, its data does not decode, a funclet is not accounted for, an FH4 catch names no continuation address, or an FH3 owner has a catch.

**A continue-search handler without a cookie** (two in ntdll, five owners) adds nothing to its owner, and the stored evidence kinds have no name for it (`store.rs` validates the kind string). Such an owner gets no evidence record. The handler was decoded, not skipped: it is listed in `handlers/`.

## Results per binary

### Partial functions

| Binary | Functions | Starting commit | Control: no exception metadata read | After | After minus control |
|---|---:|---:|---:|---:|---:|
| pe-x64-shell32.dll | 34280 | 10849 | 420 | 686 | 266 |
| pe-x64-notepad.exe | 523 | 90 | 15 | 19 | 4 |
| pe-x64-ntdll.dll | 6352 | 1077 | 344 | 468 | 124 |

### Starting commit: partial functions that carry a Windows exception warning, by warning

| Warning | pe-x64-shell32.dll | pe-x64-notepad.exe | pe-x64-ntdll.dll |
|---|---:|---:|---:|
| unsupported PE x64 language handler | 10551 | 72 | 759 |
| unsupported or malformed PE x64 exception owner | 7 | 0 | 28 |
| Windows exception continuation entry state is unmodeled | 8 | 4 | 0 |
| FH3 parent stack allocation does not match HandlerType | 1 | 1 | 0 |
| Windows exception continuation: <a warning of the detached traversal> | 1 | 0 | 0 |

### After: partial functions that carry a Windows exception warning, by warning

| Warning | pe-x64-shell32.dll | pe-x64-notepad.exe | pe-x64-ntdll.dll |
|---|---:|---:|---:|
| Windows exception continuation entry state is unmodeled | 240 | 4 | 131 |
| Windows FH4 metadata: FH4 catch has no explicit continuation address | 43 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no verified protected state interval | 34 | 0 | 0 |
| Windows exception continuation: <a warning of the detached traversal> | 3 | 0 | 1 |
| handler not identified | 0 | 0 | 4 |
| Windows FH3 catch continuations are not decoded | 1 | 1 | 0 |
| Windows exception callback at <address> has no unwind row of its own and is not a decoded frameless veneer (N such callbacks) | 1 | 0 | 0 |

### After: functions partial for exception metadata alone (complete in the control), by the warnings they carry

| Warnings | pe-x64-shell32.dll | pe-x64-notepad.exe | pe-x64-ntdll.dll |
|---|---:|---:|---:|
| Windows exception continuation entry state is unmodeled | 187 | 3 | 119 |
| Windows FH4 metadata: FH4 catch has no explicit continuation address | 34 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no verified protected state interval + Windows exception continuation entry state is unmodeled | 34 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no explicit continuation address + Windows exception continuation entry state is unmodeled | 7 | 0 | 0 |
| handler not identified | 0 | 0 | 4 |
| Windows exception continuation entry state is unmodeled + Windows exception continuation: <a warning of the detached traversal> | 2 | 0 | 1 |
| Windows FH3 catch continuations are not decoded | 1 | 1 | 0 |
| Windows exception callback at <address> has no unwind row of its own and is not a decoded frameless veneer (N such callbacks) | 1 | 0 | 0 |
| **Total** | **266** | **4** | **124** |

Complete after but partial in the control: {'pe-x64-shell32.dll': 0, 'pe-x64-notepad.exe': 0, 'pe-x64-ntdll.dll': 0}

### After: functions with exception evidence, by handler kind

| Binary | gs_cookie_check | c_scope | fh3_catch | fh4 | handler not identified | data does not decode |
|---|---:|---:|---:|---:|---:|---:|
| pe-x64-shell32.dll | 5844 | 16 | 2 | 4735 | 0 | 0 |
| pe-x64-notepad.exe | 73 | 3 | 2 | 0 | 0 | 0 |
| pe-x64-ntdll.dll | 534 | 244 | 0 | 0 | 4 | 0 |

### After: complete functions that name a callback outside the owner

These are complete because every callback is accounted for. Under the earlier rule (any FH4 owner, and any owner with a `__finally` callback, is partial) they would be partial.

| Binary | Complete with FH4 evidence | ...of those, with at least one unwind action | Complete C scope owners with a `__finally` callback | Complete with FH3 evidence | Sum |
|---|---:|---:|---:|---:|---:|
| pe-x64-shell32.dll | 4388 | 3711 | 7 | 0 | 4395 |
| pe-x64-notepad.exe | 0 | 0 | 0 | 0 | 0 |
| pe-x64-ntdll.dll | 0 | 0 | 107 | 0 | 107 |

### After: continuations and callbacks

| Binary | Functions with a continuation inside the owner | Continuation addresses | Detached blocks decoded | ...detached traversal complete (functions) | `__finally` callbacks | ...complete functions | Filter funclets | ...complete | Unwind actions | ...complete functions | ...decoded veneers | ...other | Catch funclets | ...complete |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| pe-x64-shell32.dll | 240 | 267 | 246 | 237 | 8 | 8 | 11 | 11 | 8699 | 8514 | 185 | 0 | 262 | 262 |
| pe-x64-notepad.exe | 4 | 4 | 7 | 4 | 0 | 0 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| pe-x64-ntdll.dll | 131 | 166 | 190 | 130 | 178 | 178 | 77 | 77 | 0 | 0 | 0 | 0 | 0 | 0 |

### Controls

#### Partial functions

| Binary | Functions | Starting commit | Control: no exception metadata read | After | After minus control |
|---|---:|---:|---:|---:|---:|
| kernel32.dll | 2724 | 320 | 32 | 89 | 57 |
| cmd.exe | 917 | 154 | 20 | 28 | 8 |
| d3d11.dll | 9199 | 4200 | 294 | 997 | 703 |
| msvcp140.dll | 1932 | 602 | 87 | 178 | 91 |
| jscript9.dll | 18345 | 4206 | 695 | 2989 | 2294 |
| ntfs.sys | 5281 | 1689 | 617 | 765 | 148 |
| ucrtbase.dll | 6194 | 1334 | 541 | 562 | 21 |

#### Starting commit: partial functions that carry a Windows exception warning, by warning

| Warning | kernel32.dll | cmd.exe | d3d11.dll | msvcp140.dll | jscript9.dll | ntfs.sys | ucrtbase.dll |
|---|---:|---:|---:|---:|---:|---:|---:|
| unsupported PE x64 language handler | 239 | 127 | 3975 | 135 | 333 | 0 | 857 |
| unsupported FH3 FuncInfo shape | 0 | 0 | 0 | 0 | 2376 | 0 | 0 |
| unsupported or malformed PE x64 exception owner | 0 | 0 | 1 | 3 | 13 | 1410 | 12 |
| PE FH3 record lacks an exception handler flag | 0 | 0 | 0 | 0 | 701 | 0 | 0 |
| Windows FH4 exception entry state is unmodeled | 0 | 0 | 0 | 434 | 0 | 0 | 0 |
| Windows exception continuation entry state is unmodeled | 57 | 8 | 88 | 132 | 15 | 0 | 0 |
| Windows FH4 cleanup body extent is unsupported or overlaps existing code | 0 | 0 | 0 | 291 | 0 | 0 | 0 |
| Windows FH4 metadata: FH4 object or pointer destructor actions are unsupported | 0 | 0 | 0 | 289 | 0 | 0 | 0 |
| unsupported FH3 try-state interval | 0 | 0 | 0 | 0 | 145 | 0 | 0 |
| unsupported FH3 catch type or parent frame | 0 | 0 | 0 | 0 | 14 | 0 | 0 |
| Windows exception continuation: <a warning of the detached traversal> | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| FH3 parent stack allocation does not match HandlerType | 0 | 1 | 0 | 0 | 3 | 0 | 0 |
| Windows FH4 metadata: invalid FH4 unwind state backpointer | 0 | 0 | 0 | 2 | 0 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no explicit continuation address | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| unsupported FH3 protected call and normal skip | 0 | 0 | 0 | 0 | 1 | 0 | 0 |

#### After: partial functions that carry a Windows exception warning, by warning

| Warning | kernel32.dll | cmd.exe | d3d11.dll | msvcp140.dll | jscript9.dll | ntfs.sys | ucrtbase.dll |
|---|---:|---:|---:|---:|---:|---:|---:|
| Windows FH3 catch continuations are not decoded | 0 | 1 | 0 | 0 | 2291 | 0 | 0 |
| Windows exception continuation entry state is unmodeled | 57 | 8 | 500 | 132 | 15 | 204 | 22 |
| Windows FH4 metadata: FH4 separated IP-to-state maps are unsupported | 0 | 0 | 289 | 0 | 0 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no verified protected state interval | 0 | 0 | 89 | 0 | 0 | 0 | 0 |
| Windows exception continuation: <a warning of the detached traversal> | 4 | 0 | 39 | 0 | 0 | 35 | 5 |
| Windows FH4 metadata: FH4 catch has no explicit continuation address | 0 | 0 | 54 | 1 | 0 | 0 | 0 |
| PE C protected range is outside its exception owner | 0 | 0 | 0 | 0 | 0 | 25 | 1 |
| handler not identified | 0 | 0 | 0 | 0 | 1 | 0 | 1 |
| Windows exception callback at <address> has no unwind row of its own and is not a decoded frameless veneer (N such callbacks) | 0 | 0 | 1 | 0 | 0 | 0 | 0 |

#### After: functions partial for exception metadata alone (complete in the control), by the warnings they carry

| Warnings | kernel32.dll | cmd.exe | d3d11.dll | msvcp140.dll | jscript9.dll | ntfs.sys | ucrtbase.dll |
|---|---:|---:|---:|---:|---:|---:|---:|
| Windows FH3 catch continuations are not decoded | 0 | 1 | 0 | 0 | 2279 | 0 | 0 |
| Windows exception continuation entry state is unmodeled | 53 | 7 | 398 | 90 | 14 | 111 | 15 |
| Windows FH4 metadata: FH4 separated IP-to-state maps are unsupported | 0 | 0 | 173 | 0 | 0 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no explicit continuation address | 0 | 0 | 51 | 1 | 0 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no verified protected state interval + Windows FH4 metadata: FH4 separated IP-to-state maps are unsupported + Windows exception continuation entry state is unmodeled | 0 | 0 | 37 | 0 | 0 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no verified protected state interval + Windows FH4 metadata: FH4 separated IP-to-state maps are unsupported + Windows exception continuation entry state is unmodeled + Windows exception continuation: <a warning of the detached traversal> | 0 | 0 | 34 | 0 | 0 | 0 | 0 |
| Windows exception continuation entry state is unmodeled + Windows exception continuation: <a warning of the detached traversal> | 4 | 0 | 0 | 0 | 0 | 19 | 5 |
| PE C protected range is outside its exception owner | 0 | 0 | 0 | 0 | 0 | 18 | 0 |
| Windows FH4 metadata: FH4 catch has no verified protected state interval + Windows exception continuation entry state is unmodeled | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no explicit continuation address + Windows FH4 metadata: FH4 separated IP-to-state maps are unsupported | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| handler not identified | 0 | 0 | 0 | 0 | 1 | 0 | 1 |
| Windows exception callback at <address> has no unwind row of its own and is not a decoded frameless veneer (N such callbacks) | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no explicit continuation address + Windows exception continuation entry state is unmodeled | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| **Total** | **57** | **8** | **703** | **91** | **2294** | **148** | **21** |

Complete after but partial in the control: {'kernel32.dll': 0, 'cmd.exe': 0, 'd3d11.dll': 0, 'msvcp140.dll': 0, 'jscript9.dll': 0, 'ntfs.sys': 0, 'ucrtbase.dll': 0}

#### After: functions with exception evidence, by handler kind

| Binary | gs_cookie_check | c_scope | fh3_catch | fh4 | handler not identified | data does not decode |
|---|---:|---:|---:|---:|---:|---:|
| kernel32.dll | 239 | 129 | 0 | 0 | 0 | 0 |
| cmd.exe | 127 | 17 | 2 | 0 | 0 | 0 |
| d3d11.dll | 142 | 94 | 0 | 3833 | 0 | 0 |
| msvcp140.dll | 47 | 6 | 0 | 525 | 0 | 0 |
| jscript9.dll | 288 | 33 | 3297 | 0 | 1 | 0 |
| ntfs.sys | 390 | 995 | 0 | 0 | 0 | 25 |
| ucrtbase.dll | 239 | 570 | 58 | 0 | 1 | 1 |

#### After: complete functions that name a callback outside the owner

These are complete because every callback is accounted for. Under the earlier rule (any FH4 owner, and any owner with a `__finally` callback, is partial) they would be partial.

| Binary | Complete with FH4 evidence | ...of those, with at least one unwind action | Complete C scope owners with a `__finally` callback | Complete with FH3 evidence | Sum |
|---|---:|---:|---:|---:|---:|
| kernel32.dll | 0 | 0 | 71 | 0 | 71 |
| cmd.exe | 0 | 0 | 9 | 0 | 9 |
| d3d11.dll | 3065 | 424 | 5 | 0 | 3070 |
| msvcp140.dll | 377 | 328 | 3 | 0 | 380 |
| jscript9.dll | 0 | 0 | 18 | 960 | 978 |
| ntfs.sys | 0 | 0 | 552 | 0 | 552 |
| ucrtbase.dll | 0 | 0 | 548 | 32 | 580 |

#### After: continuations and callbacks

| Binary | Functions with a continuation inside the owner | Continuation addresses | Detached blocks decoded | ...detached traversal complete (functions) | `__finally` callbacks | ...complete functions | Filter funclets | ...complete | Unwind actions | ...complete functions | ...decoded veneers | ...other | Catch funclets | ...complete |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| kernel32.dll | 57 | 59 | 58 | 53 | 84 | 84 | 53 | 53 | 0 | 0 | 0 | 0 | 0 | 0 |
| cmd.exe | 8 | 8 | 13 | 8 | 11 | 11 | 6 | 6 | 0 | 0 | 0 | 0 | 0 | 0 |
| d3d11.dll | 500 | 649 | 604 | 461 | 6 | 6 | 89 | 89 | 1698 | 1519 | 179 | 0 | 552 | 552 |
| msvcp140.dll | 132 | 140 | 138 | 132 | 4 | 4 | 3 | 3 | 1592 | 895 | 441 | 256 | 137 | 137 |
| jscript9.dll | 15 | 22 | 20 | 15 | 21 | 21 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 |
| ntfs.sys | 204 | 295 | 2249 | 169 | 1014 | 977 | 263 | 263 | 0 | 0 | 0 | 0 | 0 | 0 |
| ucrtbase.dll | 22 | 23 | 21 | 17 | 555 | 555 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 |

In the callbacks tables, "complete functions" counts a callback that is a sweep function with status complete, "decoded veneers" one decoded into its owner's graph, and "other" a callback that is a partial sweep function, an import thunk or an object destructor that is not a sweep row. FH3 owners' callbacks are in their witnesses and not in these columns.

### What is still partial because of exception metadata

From the tables above, "functions partial for exception metadata alone":

- **A continuation inside the owner** (shell32 230, notepad 3, ntdll 120): the function has a C `__except` body or a catch continuation. The blocks are decoded. Their entry state is not modelled, so the function's pseudocode does not cover them. This is the honest remainder the target allowed for.
- **FH4 catch without a continuation address** (shell32 34, and 7 more that also have a continuation): the handler map stores none, so the catch funclet returns it, and that is not decoded.
- **FH3 catch** (shell32 1, notepad 1, jscript9 2,279): the same, for every FH3 try block outside the single-catch shape. "FH3 FuncInfo not decoded" no longer applies, since the FuncInfo is decoded. What is not decoded is the address the catch funclet returns. In jscript9 this is the largest group.
- **Handler not identified** (ntdll 4, jscript9 1, ucrtbase 1): the four ntdll routines in the table above, a jscript9 routine that calls `terminate` after an imported check, and ucrtbase's `__GSHandlerCheck_SEH_noexcept`, which writes through a pointer it gets from a call.
- **A callback that is not accounted for** (shell32 1, d3d11 1): a veneer that ends in a jump through an import slot.
- **FH4 separated IP-to-state maps** (d3d11 173 alone, 246 with the functions that carry other warnings too): functions split into hot and cold parts. The existing FH4 reader does not support them and says so.
- **A C scope row outside the owner's range** (ntfs 18 alone, 25 in all; kernelbase 15 and ntoskrnl 63 in the survey): the function has chained fragments and the row protects code in one of them.

## Cross-check

`scripts/eh_crosscheck.py` reads the PE with the standard library: imports, exports, `.pdata`, unwind records, and its own decoders for the C scope table, the FH3 FuncInfo and the compressed FH4 FuncInfo4. It names a handler without a disassembler: an import thunk by its import, an export by its name, the `__GSHandlerCheck` family by fixed byte prefixes and by the direct calls inside the routine's unwind extent. zword decodes the routines and follows their paths. The two share no code and no method.

`compare` takes zword's per-owner evidence and checks, for every owner, the handler kind and each set of targets: `__except` targets, `__finally` callbacks, unwind actions, catch funclets and catch continuations.

| Binary | Owners with a handler | Kind agrees | Script cannot name the routine, data decoded as zword's kind | zword: reason given | zword: continue-search only | Targets named by the script | by zword | by both | Differences |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| pe-x64-shell32.dll | 10597 | 10597 | 0 | 0 | 0 | 6975 | 6975 | 6975 | 0 |
| pe-x64-notepad.exe | 78 | 78 | 0 | 0 | 0 | 5 | 5 | 5 | 0 |
| pe-x64-ntdll.dll | 787 | 778 | 0 | 4 | 5 | 344 | 344 | 344 | 0 |
| kernel32.dll | 368 | 368 | 0 | 0 | 0 | 143 | 143 | 143 | 0 |
| cmd.exe | 146 | 146 | 0 | 0 | 0 | 20 | 20 | 20 | 0 |
| d3d11.dll | 4069 | 4069 | 0 | 0 | 0 | 2695 | 2695 | 2695 | 0 |
| msvcp140.dll | 578 | 578 | 91 | 0 | 0 | 1802 | 1802 | 1802 | 0 |
| jscript9.dll | 3619 | 3618 | 0 | 1 | 0 | 17798 | 17798 | 17798 | 0 |
| ntfs.sys | 1410 | 1385 | 0 | 25 | 0 | 1309 | 1309 | 1309 | 0 |
| ucrtbase.dll | 869 | 867 | 0 | 2 | 0 | 599 | 599 | 599 | 0 |

All ten binaries agree on every owner and every target. The script cannot name msvcp140's 91-owner `__GSHandlerCheck_EH4` (its common routine is a leaf with no unwind row). For those owners it decodes the data as the kind zword gives and the targets agree. During the work the cross-check found three zword defects, all fixed: catch funclets without a continuation were not recorded, the single-catch FH3 shape hid its catch funclet, and unwind maps of 128 rows or more were rejected.

## Tests

- `handler_kind`: five tests over the original bytes of the handler routines of shell32, ntdll, acpi.sys, msvcp140, mshtml and jscript9 (`handler_fixtures.rs`, written by `scripts/extract_fixtures.py` with each file's SHA-256, RVAs and file offsets). They cover `__GSHandlerCheck` in four builds, `__GSHandlerCheck_EH4` in two, `__GSHandlerCheck_SEH` in three, `__GSHandlerCheck_EH`, the three import thunks, the ntdll export and the two continue-search handlers. Each accepted routine is also changed in one byte or one record and must then be refused: `mov eax,1` to `mov eax,0`, the cookie record displacement, the delegate's dispatcher argument, a library that is not a runtime module, a cookie that is not writable data, an export without its module name. Two real ntdll handlers must be refused as they are.
- `fh4`, `fh3`: the FuncInfo4 of a shell32 function (destructor records, a catch with a continuation), a 130-row unwind map of msvcp140 and the FuncInfo of a jscript9 function must decode to the targets the independent decoder reads from the same bytes.
- `sparse_tests`: a PE32+ file assembled around the real shell32 routines, thunks and FuncInfo4 at their original RVAs is opened as an image and read end to end through `analyze_function`: a cookie-only owner is complete with its evidence, an owner with an `__except` body is partial with its detached block and its `__finally` record, a `__finally`-only owner is complete, an owner whose handler returns 0 is partial with the warning that names it, and the FH4 owner gives the real function's actions, catch funclet and continuation. A second file with unsorted `.pdata` must flag its functions.
- `handler_flow`: four tests of the path explorer.

- `pe_eh`: the per-owner slot of the earlier reader must stay at or under 160 bytes.

| Suite | Result |
|---|---|
| Linux, `cargo test --release --locked --offline --no-fail-fast`, CPUs 0-9, merged branch `f4180c1` | 1,776 passed, 0 failed, 24 ignored |
| Linux, the same with the patch applied | 1,776 passed, 0 failed, 24 ignored |
| Windows GNU, the same command, merged branch `f4180c1` | 1,764 passed, 0 failed, 22 ignored |

The Linux baseline at `e2ba425` is 1,747 passed, 0 failed, 22 ignored. This track adds 17 tests and 2 ignored measurements. The rest of the difference came in with `int8`.

Before the merge the Windows suite on this branch had three failures (`bootstrap_policy_is_visible_only_inside_the_live_private_draft`, `damaged_pending_spool_falls_back_to_checked_export`, `artifact_byte_pages_read_only_verified_snapshots`). Each failed the same way three times out of three at the starting commit `3670f17`. `int8` fixed them (`wintests-batch9`). On Linux one run of the unmerged branch failed `a_whole_sweep_recovers_four_result_batches_sharing_one_container` (`tests/batch_publication.rs:207`, step `ContainerLinked`: `prune_staging` kept four staging files as recent). Run alone it failed once in 8 runs on the branch and once in 24 at the starting commit.

## Fast gate

`benchmarks/replay/fast_gate.sh`, `FAST_CPUS=0-9`, `FAST_GHIDRA=0`, three runs in one session: plain `int8` `1f5d9ff`, the merged branch `f4180c1`, and the merged branch with the patch. Each tree was extracted from `git archive` into its own directory and built with its own Cargo target directory. Summaries are in `fast-gate/`, compared by `scripts/gate_diff.py`. The verdict is FAIL in all three, as in the baseline, for the regressions other tracks own. With `FAST_GHIDRA=0` the best possible verdict is PARTIAL PASS.

**Merged branch with the patch, against `baseline-e2ba425/fast-gate-summary.json`.** 8 of 283 rows differ and none is worse. Winners of the non-timing rows: zword 90, Borer 13, ties 67 (baseline 89, 14, 67). Native replay passes 594 / 597 over the two seeds (baseline 594 / 596), structured and passing 415 / 410 (baseline 415 / 410). The three sweep rows and the three replay-sample rows are this track's. The two "compiles as C" rows came in with `int8`. The sweep counts equal the Windows ones: shell32 686 partial, notepad 19, ntdll 468.

| row | zword reference | zword new | winner reference | winner new | status reference | status new |
|---|---:|---:|---|---|---|---|
| 1 sweep / pe-x64-notepad.exe / share of functions finished without a partial/failed/panic flag | 0.8279158699808795 | 0.9636711281070746 | borer | borer | REGRESSED | REGRESSED |
| 1 sweep / pe-x64-ntdll.dll / share of functions finished without a partial/failed/panic flag | 0.8304471032745592 | 0.9263224181360201 | borer | borer | REGRESSED | REGRESSED |
| 1 sweep / pe-x64-shell32.dll / share of functions finished without a partial/failed/panic flag | 0.6835180863477246 | 0.9799883313885648 | borer | borer | REGRESSED | improved |
| 5 native replay / elf-a64-gofmt / functions whose text compiles as C | 99 | 100 | zword | zword | REGRESSED | same |
| 5 native replay / macho-arm64-BootabilityBrain / functions whose text compiles as C | 99 | 100 | zword | zword | REGRESSED | competitor changed with zword's sample |
| 5 native replay / pe-x64-notepad.exe / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.79 | 0.84 | zword | zword | new row | new row |
| 5 native replay / pe-x64-ntdll.dll / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.57 | 0.65 | zword | zword | new row | new row |
| 5 native replay / pe-x64-shell32.dll / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.58 | 0.81 | borer | zword | new row | new row |

**Merged branch with the patch, against plain `int8` in the same session.** 6 of 283 rows differ, the six of this track, and none is worse. Native replay passes 594 / 597 and 415 / 410 in both runs.

| row | zword reference | zword new | winner reference | winner new | status reference | status new |
|---|---:|---:|---|---|---|---|
| 1 sweep / pe-x64-notepad.exe / share of functions finished without a partial/failed/panic flag | 0.8279158699808795 | 0.9636711281070746 | borer | borer | REGRESSED | REGRESSED |
| 1 sweep / pe-x64-ntdll.dll / share of functions finished without a partial/failed/panic flag | 0.8304471032745592 | 0.9263224181360201 | borer | borer | REGRESSED | REGRESSED |
| 1 sweep / pe-x64-shell32.dll / share of functions finished without a partial/failed/panic flag | 0.6835180863477246 | 0.9799883313885648 | borer | borer | REGRESSED | improved |
| 5 native replay / pe-x64-notepad.exe / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.79 | 0.84 | zword | zword | new row | new row |
| 5 native replay / pe-x64-ntdll.dll / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.57 | 0.65 | zword | zword | new row | new row |
| 5 native replay / pe-x64-shell32.dll / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.58 | 0.81 | borer | zword | new row | new row |

**Merged branch alone.** 0 of 283 rows differ from plain `int8`, and 0 from the `e2ba425` baseline apart from the two rows `int8` brought. Sweeps are unchanged by design. 14 correctness facts differ: metric 4 decompiles its 200 sampled functions by direct analysis, which uses the new reader, so its statuses move (shell32 196 complete of 200 against 126, ntdll 182 against 155).

Speed guard, one-worker sweep, plain `int8` against the merged branch with the patch:

| binary | instructions reference | instructions new | change | peak RSS reference (KiB) | peak RSS new (KiB) | change |
|---|---:|---:|---:|---:|---:|---:|
| elf-a64-gofmt | 35760596165 | 35526270436 | -0.66% | 31820 | 32296 | +1.50% |
| elf-x64-python3.12 | 143056742980 | 142268166035 | -0.55% | 43724 | 44188 | +1.06% |
| elf-x64-tar | 12170331547 | 12100695637 | -0.57% | 30336 | 30608 | +0.90% |
| macho-arm64-BootabilityBrain | 91340327941 | 90788399396 | -0.60% | 48964 | 48896 | -0.14% |
| macho-arm64-gofmt | 35120170850 | 34876806270 | -0.69% | 33136 | 33316 | +0.54% |
| pe-x64-notepad.exe | 4394860672 | 4425246019 | +0.69% | 51136 | 51544 | +0.80% |
| pe-x64-ntdll.dll | 66356958812 | 66442710361 | +0.13% | 48136 | 48828 | +1.44% |
| pe-x64-shell32.dll | 181962379031 | 185344472864 | +1.86% | 78608 | 74284 | -5.50% |

Plain `int8` against the merged branch alone:

| binary | instructions reference | instructions new | change | peak RSS reference (KiB) | peak RSS new (KiB) | change |
|---|---:|---:|---:|---:|---:|---:|
| elf-a64-gofmt | 35760596165 | 35711525579 | -0.14% | 31820 | 32004 | +0.58% |
| elf-x64-python3.12 | 143056742980 | 142938202970 | -0.08% | 43724 | 42956 | -1.76% |
| elf-x64-tar | 12170331547 | 12153998234 | -0.13% | 30336 | 30612 | +0.91% |
| macho-arm64-BootabilityBrain | 91340327941 | 91339756342 | -0.00% | 48964 | 49372 | +0.83% |
| macho-arm64-gofmt | 35120170850 | 35070243934 | -0.14% | 33136 | 33128 | -0.02% |
| pe-x64-notepad.exe | 4394860672 | 4392353564 | -0.06% | 51136 | 51028 | -0.21% |
| pe-x64-ntdll.dll | 66356958812 | 66308441203 | -0.07% | 48136 | 48200 | +0.13% |
| pe-x64-shell32.dll | 181962379031 | 181950956687 | -0.01% | 78608 | 77788 | -1.04% |

Instructions: with the patch the three PE sweeps need 0.7% (notepad), 0.1% (ntdll) and 1.9% (shell32) more instructions than plain `int8`, because the reader now decodes what the earlier one refused. All are inside the guard's 3%. The five other binaries need 0.6 to 0.7% fewer in that run and are within 0.2% in the run of the merged branch alone, so differences of that size are between runs, not between builds. Without the patch nothing moves.

Peak RSS, measured again outside the gate (`fast-gate/wsl-rss*.txt`): the guard's three commands under GNU time, one job per CPU, three rounds of three runs per build. Median in KiB, with the number of runs and their range:

| Binary | Plain `int8` `1f5d9ff` | Merged branch | Merged branch with the patch | Control: no exception metadata read |
|---|---:|---:|---:|---:|
| notepad | 50,712 (9 runs, 49,612 to 51,212) | 50,636 (3 runs) −0.1% | 51,372 (9 runs, 50,584 to 51,624) **+1.3%** | 50,540 (3 runs) −0.3% |
| ntdll | 48,080 (9 runs, 47,944 to 48,448) | 48,292 (3 runs) +0.4% | 48,364 (9 runs, 48,248 to 48,640) **+0.6%** | 47,604 (3 runs) −1.0% |
| shell32 | 78,380 (9 runs, 78,048 to 78,820) | 77,480 (3 runs) −1.1% | 74,248 (9 runs, 73,800 to 74,500) **−5.3%** | 72,524 (3 runs) −7.5% |

With the patch shell32 falls by 4.1 MiB. **notepad and ntdll rise by 0.6 and 0.3 MiB.** That is inside the range of single runs of one build, but the medians are above `int8`'s in two of the three rounds, so it is reported as a rise and the rule "peak RSS must not rise on any binary" is not met for those two with the patch. The cause is not identified. One guess was tested and rejected: staging evidence-only graphs in the compact container instead of the indexed one did not lower it (`wsl-rss3.txt`, tree `idx`). The speed guard's own flag for the three PE binaries compares with the `3d3c83b` values and reads REGRESSED for every build, plain `int8` included.

## Memory

The memory track measured the PE exception scope index at 5.6 MiB on shell32 and suggested decoding a function's scope table on demand. The by-kind reader already works that way: its index holds one row under 64 bytes per owner and one identification per distinct handler, and an owner's table is decoded when its function is analysed and dropped with the graph. It lives in `ImageTables`, so the handles of one capture share it. It applies to profile v92, that is, with the patch. Without the patch a sweep still builds the earlier index. Its per-owner slot went from 248 to 160 bytes on this branch (the FH3 and FH4 tables are boxed).

## Sweep profile and store format

- The branch changes no sweep profile and no store format. v91 sweeps keep the earlier reader. Stores written by `e2ba425` are read unchanged (the "starting commit" rows of this document were read from such stores by the patched build).
- Direct analysis of a PE x64 function now stores graphs with the new evidence under the existing analyzer id `+reachable-disassembly-v25`, because the id is assigned in `store.rs`. A store that already holds a v25 graph of a function serves that one.
- The patch adds sweep profile **v92** for PE32+ x64 (new sweeps use it, v91 sweeps stay writable and keep their behaviour) and analyzer id **`+reachable-disassembly-v31`** for graphs analysed by kind, and lists the new id where stored graphs of earlier analyzers are reopened. Without that last hunk the patched build could not read v91 stores. The measurement caught it. The patch applies to `src/sweep.rs` and `src/store.rs` as they are after the merge with `int8` `1f5d9ff`.
- No evidence field was added. `PeExceptionScopeEvidence` is unchanged.

## Not done

- The patch is not applied on the branch (see Result). Until it is, sweeps are unchanged.
- Explicit evidence fields for the handler's name and for FH3 callbacks. They would need edits in `analysis/macho_cleanup.rs` and in test fixtures of `store.rs` and `graph_codec.rs`. The information is stored as witnesses.
- Catch continuations of FH3, and of FH4 catches that store none. They need the value the catch funclet returns.
- Modelling the entry state of a continuation inside the owner. Until then those functions stay partial.
- FH4 separated IP-to-state maps, and C scope rows that protect a chained fragment.
- A veneer that ends in a jump through an import slot (two functions in ten binaries).
- Images with more than 65,536 unwind rows are now flagged whole. Reading them needs a larger row table.
- The seven controls were swept on Windows only and are not part of the gate.
- Ghidra was not run (`FAST_GHIDRA=0`), as instructed.

## Review fixes

An independent soundness review of this track, after it was merged into `int8` as `43a847d`, found a hang and a panic reachable from image bytes, several ways to a wrong "complete" on a crafted image, and one integration fault. This section records each finding, what was done about it and what it cost. Where it disagrees with the sections above, this section is the current state: in particular the "Result" numbers, the paragraph on the trust boundary of the cookie check, the sentence that a continue-search handler gets no record of any kind, and the statement that direct analysis uses the new reader on the branch are superseded.

zword reads hostile binaries. The rule the fixes follow: a crafted image gets a refusal or a partial verdict with a reason that names the address, never a hang, a panic or a complete verdict that rests on something the image merely says about itself, unless the stored function says so in words.

### Conditions

| | |
|---|---|
| Date | 2026-11-24 22:30 to 2026-11-25 00:10 (+07) |
| Host, toolchains | As above. CPUs 0 to 9 for builds, tests and Windows sweeps, `FAST_CPUS=0-7` for the gate |
| Before | `int8` `43a847d`. Its handler code is that of `f4180c1` (`git diff f4180c1 43a847d` is empty for `src/image/pe_eh`, `src/analysis/pe_seh.rs`, `src/analysis.rs`, `src/image.rs`), so "before" sweeps are the ones measured above on `f4180c1` with the patch |
| After | `6f384d0`, and for sweeps that commit with `integration/sweep-profile-v92.patch` applied in a scratch copy |
| Raw output | `review/`: `before/` (the review's patterns run on the code of `43a847d`), `causes/`, `reports/`, `crosscheck/`, `handlers/`, `fast-gate/` |

### The eleven findings

Every finding was confirmed by reading the code and by running the reviewer's pattern on the code of `43a847d` (`review/before/before.txt`, from a scratch copy of that commit with one added probe test, and for findings 7 to 9 on the image files the new tests assemble). None was refuted.

| # | Finding | On `43a847d` | Now | Test |
|---|---|---|---|---|
| 1 | Hang: operand ordering compared a shared expression tree with itself | no result after 60 seconds, then stopped | refused at the sixth instruction: "the routine builds an expression beyond the tracked size" | `handler_flow::a_doubling_chain_is_refused_instead_of_compared` |
| 2 | Panic: unbounded frame displacement | the store is accepted and the routine "returns" a frame address of `i64::MIN`. With one tracked slot in the frame map: panic in the map's range lookup | refused: "the routine writes memory outside its own frame" | `handler_flow::frame_displacements_are_bounded_before_any_arithmetic` |
| 3 | Wrong complete: the cookie check's failure arm was never looked at | accepted as `gs_cookie_check` | refused unless the arm ends the process on every path | `handler_kind::a_cookie_failure_routine_must_end_the_process_on_every_path` |
| 4 | Wrong complete: a self-named export identified a handler with no look at its code, and the stored evidence did not say what an identification rested on | accepted as `fh3_catch`, named by export `msvcrt.dll!__CxxFrameHandler3` | refused. Only `__C_specific_handler` is accepted from an own export, with a scan of its code, and every covered function says in a stored warning what its handler's identification rests on | `handler_kind::a_self_named_export_is_accepted_only_with_the_dispatchers_shape`, `sparse_tests::owners_are_read_by_handler_kind_...` |
| 5 | Wrong complete: a 16-bit push modeled as eight bytes | accepted: one path, returns 1 | refused: "unsupported push operand size" | `handler_flow::pushes_pops_and_transfers_with_an_operand_size_prefix_are_refused` |
| 6 | Wrong complete: cookie routines could change nonvolatile registers or the caller's stack slots and so forge the delegate's arguments | shell32's `__GSHandlerCheck_SEH` over a common routine changed to overwrite RDI: accepted as `c_scope`. A slot in the callee's frame read back as R9 after the call. A call with no home space: accepted | refused. Every checked routine must return the nonvolatile registers unchanged, a call owns everything below the caller's home space, and a call needs that home space | `handler_kind::cookie_routines_must_return_the_nonvolatile_registers_unchanged`, `handler_flow::a_call_owns_everything_below_the_callers_home_space` |
| 7 | Silent "no handler" for unreadable unwind information, entries inside an owner, chained fragments and continue-search handlers | complete, no warning, in all eight cases | each is a state of its own: partial with a reason that names the row, or a stored note | `sparse_tests::rows_that_are_not_read_as_expected_say_so_and_name_the_address` |
| 8 | Callbacks accounted for without a look at where they are | a `__finally` callback that is a chained fragment of its owner: complete, no warning. An FH4 destructor record or a veneer that leads into the owner: no warning about it (that function is partial before and after, for its catch continuation) | a callback inside its owner or a fragment chained to it, and a veneer that jumps there, leave the function partial with the address | `sparse_tests::a_callback_inside_its_owner_is_not_accounted_for` |
| 9 | Handler bytes read from writable code and under relocations. C and FH3 tables without the immutability check FH4 has | complete, no warning, in all three cases | handler routines, unwind rows, unwind records and all handler data are read only from mappings that are not writable and that no loader write reaches | `sparse_tests::handler_bytes_and_tables_the_loader_can_change_are_not_evidence` |
| 10 | A move to a segment, control or debug register was dropped. FH4 evidence status is always partial | accepted: one path, returns 1 | the move is refused. The status is explained below | `handler_flow::writes_to_segment_control_and_debug_registers_are_refused` |
| 11 | Direct analysis and v91 sweeps share one analyzer id, and one served the other's graphs | confirmed by reading `store.rs` and `sweep.rs`, see below | on the branch `Current` uses the earlier reader again. The patch gives the by-kind reader its own analyzer id and turns it on in the same step | `sparse_tests::the_by_kind_reader_has_an_analyzer_id_of_its_own` |

The tests of findings 1, 2, 5 and 10 are the reviewer's byte sequences. The tests of 3, 4 and 6 are the reviewer's shapes written out as code, and the same faults introduced by changing one instruction of the real shell32 and ntdll routines. The tests of 7, 8 and 9 are PE files with the table shapes the review names.

The full output of the run on `43a847d` is `review/before/before.txt`, and the probe that printed it is `review/before/probe_tests.rs`.

### What changed

- **`handler_flow.rs`** (findings 1, 2, 5, 6, 10). A tracked expression has at most 64 nodes, counted with a walk that stops at the budget, and a routine that builds a larger one is refused. Frame displacements are bounded to 64 KiB below the entry stack pointer before any arithmetic on them. A push or pop that does not move the stack pointer by eight bytes is refused, and so is a branch, call or return with an operand-size prefix. A write to a register outside the general set is refused. A call needs 32 bytes of home space below the entry stack pointer (otherwise the callee's home space is the routine's own return address), and after a call every tracked slot below the caller's home space is forgotten. Each path reports whether the nonvolatile registers hold their entry values at its exit. `int3` ends a path as a trap. A RIP-relative address is an image address (`Value::Image`), distinct from an immediate, and `explore_with` accepts stores to image ranges its caller allows. `imul r, r, imm` of a known value is folded: the unoptimized failure report indexes its arrays that way.
- **`handler_scan.rs`** (new). A control-flow scan that visits every reachable instruction once. `handler_flow` follows paths and cannot read a routine with a data-dependent loop. The scan lists what leaves the routine (direct targets, RIP-relative slots, computed calls), what it writes (image addresses, writes through a pointer), and whether it keeps a plain stack discipline. It makes no claim about values.
- **`handler_kind.rs`** (findings 3, 4, 6). The failure arm, self-named exports and the provenance text, below.
- **`kinds.rs`** (findings 7, 9). Row states, chained fragments, entries inside an owner, immutability, below.
- **`pe_seh.rs`** (findings 8, 11). Callbacks inside the owner, the provenance warning, the reader switch.
- **`analysis.rs`, `image.rs`, `pe_eh.rs`**: plumbing. **`decompile/pipeline.rs`**: one line, the provenance warning is evidence and not a gap.

### Finding 3: the failure arm

A cookie comparison is `cmp rcx,[rip+cookie]`, a return, and a jump to a failure routine. The comparison is now accepted only when the failure routine **ends the process on every path**:

- a path ends in `int 0x29`, or
- it transfers to `TerminateProcess` with the handle `GetCurrentProcess` returned (or the constant -1), or to `KeBugCheckEx`, or to a local routine that itself ends the process on every path;
- before that it may call `IsProcessorFeaturePresent`, `RtlCaptureContext`, `RtlLookupFunctionEntry`, `RtlVirtualUnwind`, `SetUnhandledExceptionFilter`, `UnhandledExceptionFilter`, `IsDebuggerPresent` and `GetCurrentProcess`, and local helpers that transfer only to those, write only their own frame and the image's writable data, keep a plain stack discipline and hand out no pointer below their home space;
- it stores only into its own frame and the image's writable data, and passes no pointer below its stack pointer;
- a path that returns, or jumps anywhere else, refuses the routine, and with it the comparison and every handler that uses it.

The named routines are imports from `kernel32.dll`, `kernelbase.dll`, `ntdll.dll`, `ntoskrnl.exe` or an `api-ms-win-core-*` contract, or, in a module whose export directory names one of the first four, the module's own exports (an own export named `NtTerminateProcess` must also be a system-call stub). That these routines behave as documented is an **assumption**. It is not kept quietly: the provenance warning of every function under such a handler says "assuming the named system imports it calls behave as documented" or "assuming the own exports it calls are the system routines they are named after", and the witnesses hold the terminating import's slot, name and library.

The real failure routines, in the ten binaries and the fixtures:

| Shape | Where | What the proof rests on |
|---|---|---|
| `mov ecx,2; int 0x29` | kernel builds (ntfs.sys, acpi.sys), the VS 2022 runtime (msvcp140, vcruntime140) | the code alone |
| capture the context, then `__raise_securityfailure`, which ends in `TerminateProcess(GetCurrentProcess(), ...)`. In shell32 this comes after `IsProcessorFeaturePresent(0x17)` and `int 0x29`. jscript9 and mshtml have no fast-fail arm | system DLLs (shell32, notepad, kernel32, cmd, d3d11, ucrtbase, jscript9, and kernelbase, mshtml, msvcrt in the survey) | named system imports |
| the context capture and `NtTerminateProcess(-1, ...)` through the module's own exports | ntdll | own export names, and the system-call stub's shape |

All of them are accepted, so this fix costs no owner on the ten binaries. **The choice for the owner** is whether the two assumptions are acceptable. The table "functions by what their handler's identification rests on" below gives, per binary, the complete functions that would become partial if "assumes named system imports" or "assumes own exports" were refused: on shell32 8,350, on notepad 71, on ntdll 908. Refusing them is a one-line change each (`system_role` and `own_export` in `handler_kind.rs`).

Outside the ten binaries, in the survey copies: ntoskrnl's failure routine is `KeBugCheckEx(0xf7, ...)` through its own export and is accepted on that name (3,902 owners), and kernelbase, mshtml, msvcrt, vcruntime140 and acpi.sys have one of the shapes above (`review/handlers/`).

### Finding 4: what an identification rests on, and self-named exports

Every function a handler covers now carries one graph warning that starts with `Windows language handler provenance: `. It is stored with the graph, shown wherever warnings are shown, and it is evidence and not a gap: a complete function carries it too, and the decompiler's accounting of warnings lists it next to the callee summaries. The texts, from the real binaries:

- `0x1801f32fa is named by the import api-ms-win-crt-private-l1-1-0.dll!__CxxFrameHandler4, slot 0x180635f48 (observed metadata; its code is in that module and is not examined)`. This is also what an app-local `vcruntime140.dll` gets: a name from the import table, stated as that.
- `0x1801f3230 is identified by its code: every path returns ExceptionContinueSearch or ends in int 0x29 and stores nothing outside its frame; a cookie mismatch goes to 0x1801f2170, which ends the process on every path, assuming the named system imports it calls behave as documented`.
- `0x1805d621c is a cookie wrapper, by its code, in front of the import ...; a cookie mismatch goes to ...`.
- `0x180124b00 is named by this image's own export ntdll.dll!__C_specific_handler #2346 (a name the loader does not check), whose code has the dispatcher's shape, which is not a proof (calls RtlUnwindEx by name, 2 computed calls with unproved targets)`.
- `... identified by its code: its bytes equal a statically linked runtime body the earlier reader audited` for the template proofs.

A stored warning holds at most 512 bytes. The longest in the ten binaries is 498 bytes with its prefix, and a longer one is cut with ` [...]`, never dropped.

**Self-named exports.** An image's export directory can carry any module name, and the loader ignores it. A handler named only by the image's own export is therefore accepted in one case: the name is `__C_specific_handler`, and a scan of the routine finds the documented dispatcher's shape:

- it has an unwind row of its own and every reachable instruction decodes inside it, with no computed jump;
- it calls the unwinder by name (the image's own export `RtlUnwindEx`, or that import from a system module);
- every other direct call goes to a checked cookie comparison or to a routine that transfers only to routines like itself and writes only its frame and the image's writable data;
- its other calls are computed (the filter and termination callbacks);
- it writes only its stack and one DWORD at offset 0x48 of a pointer, the dispatcher context's scope index.

What this distinguishes: the image of the review (it names itself `msvcrt.dll` and exports any routine as `__CxxFrameHandler3`) is refused, and so is any routine under the name `__C_specific_handler` that does not unwind through `RtlUnwindEx`, stores into the dispatcher context, or calls into unknown code directly. What it does not distinguish: a routine with that shape whose computed calls go somewhere hostile, or that reads rows the scope table does not have. No bounded check can, because the documented dispatcher itself calls addresses it takes from the table. The text says "which is not a proof".

What it costs, and the stricter alternative. ntdll's own `__C_specific_handler` (193 and 51 owners) and ucrtbase's (521 and 5) pass the scan. vcruntime140's passes too. Refused with a reason: every own export of `__CxxFrameHandler3`, `__CxxFrameHandler4` and `__C_specific_handler_noexcept` (ucrtbase: 58 and 45 owners), and the dispatchers of msvcrt.dll and ntoskrnl.exe, which call into larger local routines (not among the ten binaries: 161 and 1,150 owners in the survey copies). If no self-named export is to be accepted at all, the complete functions that become partial are the row "own export name and a scan" of the table below: ntdll 107, ucrtbase 508.

### Finding 7: rows that are not read

The index has a state for every row now.

- **Unwind information that cannot be read as expected**: the unwind RVA is zero or unaligned, the record is not in immutable read-only data, its version is not 1 or 2, a chain is longer than 32 or names no row. The function is partial: "PE x64 unwind information RVA is zero or unaligned: the unwind row 0x..0x.. with unwind information at 0x.., so the language handler of this code, if it has one, is not read".
- **A chained fragment** of an owner, and **an entry inside an owner** that is not its start. The owner's handler covers that code. When the owner's data names no continuation the function gets the owner's provenance warning with "; this code is a chained fragment of the function at 0x.., whose handler data names no continuation". When it names one, or has catch continuations that are not decoded, the function is partial: continuations are decoded into the function that starts at the owner's entry and nowhere else.
- **A continue-search handler with no cookie** still has no stored evidence kind (`store.rs` validates the kind string), so the function gets the provenance warning and no record. It is no longer indistinguishable from a function with no handler.
- **The loader's write ranges cannot be read**: the directory is not indexed and every function of the image says so.

The sweep analyses chained fragments as functions of their own, so these rows matter. Rows that are not owners themselves, per binary (`review/handlers/`, "other rows"):

| Binary | Fragment with a note (no continuation) | Fragment of a function with a continuation: partial | Fragment of a function whose catch continuations are not decoded: partial | Fragment of a function whose handler or data is not read: partial |
|---|---:|---:|---:|---:|
| pe-x64-shell32.dll | 47 | 0 | 0 | 0 |
| pe-x64-notepad.exe | 0 | 0 | 0 | 0 |
| pe-x64-ntdll.dll | 421 | 0 | 0 | 0 |
| kernel32.dll | 15 | 0 | 0 | 0 |
| cmd.exe | 31 | 0 | 0 | 0 |
| d3d11.dll | 23 | 83 | 206 | 0 |
| msvcp140.dll | 34 | 0 | 0 | 0 |
| jscript9.dll | 9 | 0 | 0 | 0 |
| ntfs.sys | 179 | 44 | 0 | 25 |
| ucrtbase.dll | 256 | 0 | 0 | 17 |

### Finding 8: callbacks

A callback is accounted for only when its address is outside its owner and outside every fragment chained to the owner. That holds for `__finally` callbacks, FH4 and FH3 unwind actions, FH4 object destructors (which were accounted for with no check) and catch funclets. A veneer's jump may not lead into the owner or its fragments either. `store.rs` already refused a decoded veneer inside its owner. A callback inside the owner makes the function partial: "Windows exception callback at 0x.. lies inside its owner 0x..0x.. or a fragment chained to it: it is code of this function that only an exception reaches".

The owner's own entry is the one exception: a callback there is a call of that function. The first sweep of jscript9 with these fixes flagged 1,867 functions, and every one was an FH3 funclet, whose unwind row carries its parent's FuncInfo, which names the funclet itself (`6f384d0`). With that, no function of the ten binaries has a callback inside its owner.

### Finding 9: bytes the loader can change

Handler routines are read through one reader that requires an executable mapping that is not writable and that no loader write (relocation, import, bound import, load configuration) reaches. The unwind row, the unwind record up to the handler word, the handler word, the cookie record, the C scope table and the FH3 FuncInfo with its maps now get the check that only FH4 data had. A handler in writable code is "not identified (the routine has no original executable bytes)". A relocated table is "the C scope table at 0x.. is not immutable read-only data inside its unwind record". On the ten binaries this refuses nothing.

### Finding 10

`mov` to a segment, control or debug register is refused, as is any other write to a register outside the general set (the scan refuses them too).

An FH4 evidence record has status partial while the function's graph can be complete. The two say different things. The graph status is about the function's ordinary traversal. The record's status is about the exception paths: the funclets an FH4 record names are functions of their own and are not traversed in this graph. `store.rs` accepts an FH4 record with no other status (`cleanup.status != Partial` is rejected), so changing it would be a store change. It is explained in the code where it is set and left as it is.

### Finding 11: one analyzer id, two readers

Traced in the code of `43a847d`:

- `store.rs`, `analyzer_version`: for `pe` and `x86_64`, `AnalysisProfile::Current` returns `+reachable-disassembly-v25`. Sweep profile v91 maps to `PreXbeKernelImports`, which is rewritten to `Current` first and returns the same string.
- `store::cached_function` looks a graph up by that string. The MCP server (`zword-mcp.rs`), the CLI (`main.rs`) and `lookup::reusable_graph` use it.
- `sweep.rs`: before it analyses a function, a sweep asks `cached_graph_with_profile` (or `cached_graph_with_exact_limits`) for a stored graph of its profile's analyzer.

So on `43a847d`, where `Current` read handlers by kind and v91 did not, both directions happened. A function analysed directly was stored by the new reader under v25, and a later v91 sweep of that binary reused it instead of running the earlier reader, so a v91 sweep was no longer a function of the binary and the profile. A function swept first was served to direct analysis as the earlier reader left it. Nothing in the stored row said which reader made it.

The fix is one switch, `analysis::pe_seh::HANDLER_KINDS_IN_CURRENT`.

- **Without the patch (the branch as committed)** the switch is `false`. `Current` reads PE x64 handlers with the earlier reader, exactly as `int8` did before this track. Every stored graph, sweep or direct, is the earlier reader's. The by-kind reader is compiled and tested, and nothing routes to it. This is the safe state.
- **With the patch** (`integration/sweep-profile-v92.patch`, now 15 hunks in three files, +30 and -5 lines) the switch is `true`, `Current` on PE x64 has its own analyzer id `+reachable-disassembly-v31`, and new PE32+ x64 sweeps use profile v92. v91 sweeps keep `PreXbeKernelImports`, the earlier reader and v25. The two ids never match one lookup. This is the other safe state.
- **Half of the patch** is not a safe state, and the test `the_by_kind_reader_has_an_analyzer_id_of_its_own` fails on it either way: it stages one graph under `Current` and under `PreXbeKernelImports` and requires the two artifact ids to differ exactly when the switch is on.

Stores written by a build of `int8` between `43a847d` and this fix can hold by-kind graphs under v25 where a function was analysed directly. The fast gate's metric 4 does that in its own work directory. Such stores should not be kept.

### Numbers after the fixes

Sweeps on Windows (GNU build, the commit with the patch), as above. "Before the fixes" is the "After" of the sections above.

### Partial functions before and after the fixes

| Binary | Functions | Control: no exception metadata read | Before the fixes | After the fixes | Change | complete to partial | partial to complete | After minus control |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| pe-x64-shell32.dll | 34280 | 420 | 686 | 692 | +6 | 6 | 0 | 272 |
| pe-x64-notepad.exe | 523 | 15 | 19 | 19 | +0 | 0 | 0 | 4 |
| pe-x64-ntdll.dll | 6352 | 344 | 468 | 468 | +0 | 0 | 0 | 124 |

### Functions that were complete before the fixes and are partial after, by the warnings they now carry

| Warnings | pe-x64-shell32.dll | pe-x64-notepad.exe | pe-x64-ntdll.dll |
|---|---:|---:|---:|
| this code is inside the exception owner that starts at <address>, whose handler data names the continuation <address>; continuations are decoded at that function's entry and not here | 5 | 0 | 0 |
| this code is inside the exception owner that starts at <address>, whose handler data has catch continuations that are not decoded | 1 | 0 | 0 |

### After the fixes: functions partial for exception metadata alone (complete in the control), by the warnings they carry

| Warnings | pe-x64-shell32.dll | pe-x64-notepad.exe | pe-x64-ntdll.dll |
|---|---:|---:|---:|
| Windows exception continuation entry state is unmodeled | 187 | 3 | 119 |
| Windows FH4 metadata: FH4 catch has no explicit continuation address | 34 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no verified protected state interval + Windows exception continuation entry state is unmodeled | 34 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no explicit continuation address + Windows exception continuation entry state is unmodeled | 7 | 0 | 0 |
| this code is inside the exception owner that starts at <address>, whose handler data names the continuation <address>; continuations are decoded at that function's entry and not here | 5 | 0 | 0 |
| Windows exception continuation entry state is unmodeled + Windows exception continuation: <a warning of the detached traversal> | 2 | 0 | 1 |
| Windows FH3 catch continuations are not decoded | 1 | 1 | 0 |
| handler not identified: the routine writes memory outside its own frame | 0 | 0 | 2 |
| Windows exception callback at <address> has no unwind row of its own and is not a decoded frameless veneer (N such callbacks) | 1 | 0 | 0 |
| this code is inside the exception owner that starts at <address>, whose handler data has catch continuations that are not decoded | 1 | 0 | 0 |
| handler not identified: it transfers to 0x1801657b0, which is neither a named runtime handler nor a stack-cookie check | 0 | 0 | 1 |
| handler not identified: the routine exceeds the path exploration budget | 0 | 0 | 1 |
| **Total** | **272** | **4** | **124** |

Complete after the fixes but partial in the control: {'pe-x64-shell32.dll': 0, 'pe-x64-notepad.exe': 0, 'pe-x64-ntdll.dll': 0}

### After the fixes: functions by what their handler's identification rests on

Every function a handler covers carries one provenance warning. A function counts once in every row whose basis its handler uses. Each cell is complete / partial functions. If a basis is not accepted, the complete functions of its row become partial.

| Basis | pe-x64-shell32.dll | pe-x64-notepad.exe | pe-x64-ntdll.dll |
|---|---:|---:|---:|
| import name (observed metadata, code in another module) | 4397 / 356 | 0 / 5 | 0 / 0 |
| own export name and a scan of its code for the dispatcher's shape | 0 / 0 | 0 / 0 | 107 / 137 |
| code: every path continues the search | 5821 / 49 | 71 / 1 | 897 / 64 |
| code: cookie wrapper in front of a named handler | 2529 / 175 | 0 / 1 | 15 / 36 |
| failure report: assumes named system imports behave as documented | 8350 / 224 | 71 / 2 | 0 / 0 |
| failure report: assumes own exports are the system routines they are named after | 0 / 0 | 0 / 0 | 908 / 98 |
| the code is a chained fragment or an inner entry of the owner | 48 / 1 | 0 / 0 | 395 / 27 |
| any handler provenance warning | 10218 / 405 | 71 / 6 | 1004 / 201 |

### After the fixes: functions with exception evidence, by handler kind

| Binary | gs_cookie_check | c_scope | fh3_catch | fh4 | provenance note only | handler not identified | unwind information or data not read | fragment or inner entry of an owner with a continuation |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| pe-x64-shell32.dll | 5844 | 16 | 2 | 4735 | 49 | 0 | 0 | 7 |
| pe-x64-notepad.exe | 73 | 3 | 2 | 0 | 0 | 0 | 0 | 0 |
| pe-x64-ntdll.dll | 534 | 244 | 0 | 0 | 427 | 4 | 0 | 2 |

Where the changes come from:

- **shell32, +6.** Six entries that lie inside another function's unwind row. That owner has a catch continuation (five) or catch continuations that are not decoded (one). Before the fixes such an entry got no warning (finding 7).
- **notepad and ntdll, no function changes status.** ntdll's 421 chained fragments are swept as functions of their own. They and its five continue-search owners now carry a provenance warning. ntdll's failure report and its dispatcher are accepted, on the assumptions the table states.
- **No function became complete**, and the handler kinds per function are the ones before the fixes.
- **What the three binaries now rest on.** shell32: 8,350 complete functions are under a handler whose failure report is assumed to end the process through named system imports, and 4,397 under a handler named by an import. ntdll: 908 complete functions rest on its own exports being the system routines they are named after, and 107 on its own `__C_specific_handler` export and the scan of it. notepad: 71 on named system imports.

The seven controls:

### Partial functions before and after the fixes

| Binary | Functions | Control: no exception metadata read | Before the fixes | After the fixes | Change | complete to partial | partial to complete | After minus control |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| kernel32.dll | 2724 | 32 | 89 | 89 | +0 | 0 | 0 | 57 |
| cmd.exe | 917 | 20 | 28 | 28 | +0 | 0 | 0 | 8 |
| d3d11.dll | 9199 | 294 | 997 | 1344 | +347 | 347 | 0 | 1050 |
| msvcp140.dll | 1932 | 87 | 178 | 178 | +0 | 0 | 0 | 91 |
| jscript9.dll | 18345 | 695 | 2989 | 3009 | +20 | 20 | 0 | 2314 |
| ntfs.sys | 5281 | 617 | 765 | 821 | +56 | 56 | 0 | 204 |
| ucrtbase.dll | 6194 | 541 | 562 | 649 | +87 | 87 | 0 | 108 |

### Functions that were complete before the fixes and are partial after, by the warnings they now carry

| Warnings | kernel32.dll | cmd.exe | d3d11.dll | msvcp140.dll | jscript9.dll | ntfs.sys | ucrtbase.dll |
|---|---:|---:|---:|---:|---:|---:|---:|
| this code is a chained fragment of the function at <address>, whose handler data has catch continuations that are not decoded | 0 | 0 | 198 | 0 | 0 | 0 | 0 |
| this code is a chained fragment of the function at <address>, whose handler data names the continuation <address>; continuations are decoded at that function's entry and not here | 0 | 0 | 80 | 0 | 0 | 29 | 0 |
| this code is inside the exception owner that starts at <address>, whose handler data names the continuation <address>; continuations are decoded at that function's entry and not here | 0 | 0 | 68 | 0 | 2 | 8 | 0 |
| handler not identified: it is this image's own export ucrtbase.dll!__C_specific_handler_noexcept #32 (a name the loader does not check); a self-named export is accepted only for __C_sp | 0 | 0 | 0 | 0 | 0 | 0 | 41 |
| handler not identified: it is this image's own export ucrtbase.dll!__CxxFrameHandler3 #37 (a name the loader does not check); a self-named export is accepted only for __C_specific_hand | 0 | 0 | 0 | 0 | 0 | 0 | 32 |
| this code is inside the exception owner that starts at <address>, whose handler data has catch continuations that are not decoded | 0 | 0 | 1 | 0 | 18 | 0 | 0 |
| this code is a chained fragment of the function at <address>: PE C protected range is outside its exception owner | 0 | 0 | 0 | 0 | 0 | 19 | 0 |
| this code is a chained fragment of the function at <address>: language handler at <address> is not identified (it is this image's own export ucrtbase.dll!__CxxFrameHandler3 #37 (a name the loader does not check); a self-named export is accepted only for __C_specific_handler, after a scan of its code); expected an import or export named __C_specific_handler, __CxxFrameHandler3 or __CxxFrameHandler4, or a stack-cookie check | 0 | 0 | 0 | 0 | 0 | 0 | 13 |
| this code is a chained fragment of the function at <address>: language handler at <address> is not identified (it is this image's own export ucrtbase.dll!__C_specific_handler_noexcept #32 (a name the loader does not check); a self-named export is accepted only for __C_specific_handler, after a scan of its code); expected an import or export named __C_specific_handler, __CxxFrameHandler3 or __CxxFrameHandler4, or a stack-cookie check | 0 | 0 | 0 | 0 | 0 | 0 | 1 |

### After the fixes: functions partial for exception metadata alone (complete in the control), by the warnings they carry

| Warnings | kernel32.dll | cmd.exe | d3d11.dll | msvcp140.dll | jscript9.dll | ntfs.sys | ucrtbase.dll |
|---|---:|---:|---:|---:|---:|---:|---:|
| Windows FH3 catch continuations are not decoded | 0 | 1 | 0 | 0 | 2279 | 0 | 0 |
| Windows exception continuation entry state is unmodeled | 53 | 7 | 398 | 90 | 14 | 111 | 11 |
| this code is a chained fragment of the function at <address>, whose handler data has catch continuations that are not decoded | 0 | 0 | 198 | 0 | 0 | 0 | 0 |
| Windows FH4 metadata: FH4 separated IP-to-state maps are unsupported | 0 | 0 | 173 | 0 | 0 | 0 | 0 |
| this code is a chained fragment of the function at <address>, whose handler data names the continuation <address>; continuations are decoded at that function's entry and not here | 0 | 0 | 80 | 0 | 0 | 29 | 0 |
| this code is inside the exception owner that starts at <address>, whose handler data names the continuation <address>; continuations are decoded at that function's entry and not here | 0 | 0 | 68 | 0 | 2 | 8 | 0 |
| Windows FH4 metadata: FH4 catch has no explicit continuation address | 0 | 0 | 51 | 1 | 0 | 0 | 0 |
| handler not identified: it is this image's own export ucrtbase.dll!__C_specific_handler_noexcept #32 (a name the loader does not check); a self-named export is accepted only for __C_sp | 0 | 0 | 0 | 0 | 0 | 0 | 45 |
| Windows FH4 metadata: FH4 catch has no verified protected state interval + Windows FH4 metadata: FH4 separated IP-to-state maps are unsupported + Windows exception continuation entry state is unmodeled | 0 | 0 | 37 | 0 | 0 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no verified protected state interval + Windows FH4 metadata: FH4 separated IP-to-state maps are unsupported + Windows exception continuation entry state is unmodeled + Windows exception continuation: <a warning of the detached traversal> | 0 | 0 | 34 | 0 | 0 | 0 | 0 |
| handler not identified: it is this image's own export ucrtbase.dll!__CxxFrameHandler3 #37 (a name the loader does not check); a self-named export is accepted only for __C_specific_hand | 0 | 0 | 0 | 0 | 0 | 0 | 32 |
| Windows exception continuation entry state is unmodeled + Windows exception continuation: <a warning of the detached traversal> | 4 | 0 | 0 | 0 | 0 | 19 | 5 |
| this code is inside the exception owner that starts at <address>, whose handler data has catch continuations that are not decoded | 0 | 0 | 1 | 0 | 18 | 0 | 0 |
| this code is a chained fragment of the function at <address>: PE C protected range is outside its exception owner | 0 | 0 | 0 | 0 | 0 | 19 | 0 |
| PE C protected range is outside its exception owner | 0 | 0 | 0 | 0 | 0 | 18 | 0 |
| this code is a chained fragment of the function at <address>: language handler at <address> is not identified (it is this image's own export ucrtbase.dll!__CxxFrameHandler3 #37 (a name the loader does not check); a self-named export is accepted only for __C_specific_handler, after a scan of its code); expected an import or export named __C_specific_handler, __CxxFrameHandler3 or __CxxFrameHandler4, or a stack-cookie check | 0 | 0 | 0 | 0 | 0 | 0 | 13 |
| Windows FH4 metadata: FH4 catch has no verified protected state interval + Windows exception continuation entry state is unmodeled | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no explicit continuation address + Windows FH4 metadata: FH4 separated IP-to-state maps are unsupported | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| Windows exception callback at <address> has no unwind row of its own and is not a decoded frameless veneer (N such callbacks) | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| Windows FH4 metadata: FH4 catch has no explicit continuation address + Windows exception continuation entry state is unmodeled | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| handler not identified: a path does not return the nonvolatile registers unchanged | 0 | 0 | 0 | 0 | 1 | 0 | 0 |
| handler not identified: the routine writes memory outside its own frame | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| this code is a chained fragment of the function at <address>: language handler at <address> is not identified (it is this image's own export ucrtbase.dll!__C_specific_handler_noexcept #32 (a name the loader does not check); a self-named export is accepted only for __C_specific_handler, after a scan of its code); expected an import or export named __C_specific_handler, __CxxFrameHandler3 or __CxxFrameHandler4, or a stack-cookie check | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| **Total** | **57** | **8** | **1050** | **91** | **2314** | **204** | **108** |

Complete after the fixes but partial in the control: {'kernel32.dll': 0, 'cmd.exe': 0, 'd3d11.dll': 0, 'msvcp140.dll': 0, 'jscript9.dll': 0, 'ntfs.sys': 0, 'ucrtbase.dll': 0}

### After the fixes: functions by what their handler's identification rests on

Every function a handler covers carries one provenance warning. A function counts once in every row whose basis its handler uses. Each cell is complete / partial functions. If a basis is not accepted, the complete functions of its row become partial.

| Basis | kernel32.dll | cmd.exe | d3d11.dll | msvcp140.dll | jscript9.dll | ntfs.sys | ucrtbase.dll |
|---|---:|---:|---:|---:|---:|---:|---:|
| import name (observed metadata, code in another module) | 71 / 58 | 10 / 10 | 3074 / 857 | 380 / 151 | 978 / 2352 | 611 / 456 | 0 / 0 |
| own export name and a scan of its code for the dispatcher's shape | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 508 / 18 |
| code: every path continues the search | 245 / 9 | 157 / 1 | 160 / 6 | 81 / 0 | 264 / 33 | 470 / 29 | 406 / 88 |
| code: cookie wrapper in front of a named handler | 9 / 11 | 5 / 5 | 245 / 214 | 79 / 12 | 45 / 12 | 163 / 141 | 3 / 2 |
| failure report ends in int 0x29 on every path (proved) | 0 / 0 | 0 / 0 | 0 / 0 | 160 / 12 | 0 / 0 | 633 / 170 | 0 / 0 |
| failure report: assumes named system imports behave as documented | 254 / 20 | 162 / 6 | 405 / 220 | 0 / 0 | 309 / 45 | 0 / 0 | 409 / 90 |
| the code is a chained fragment or an inner entry of the owner | 14 / 1 | 32 / 0 | 26 / 2 | 34 / 0 | 7 / 2 | 157 / 24 | 215 / 41 |
| any handler provenance warning | 316 / 67 | 167 / 11 | 3234 / 863 | 461 / 151 | 1242 / 2385 | 1081 / 485 | 914 / 106 |

### After the fixes: functions with exception evidence, by handler kind

| Binary | gs_cookie_check | c_scope | fh3_catch | fh4 | provenance note only | handler not identified | unwind information or data not read | fragment or inner entry of an owner with a continuation |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| kernel32.dll | 239 | 129 | 0 | 0 | 15 | 0 | 0 | 0 |
| cmd.exe | 127 | 17 | 2 | 0 | 32 | 0 | 0 | 0 |
| d3d11.dll | 142 | 94 | 0 | 3833 | 28 | 0 | 0 | 359 |
| msvcp140.dll | 47 | 6 | 0 | 525 | 34 | 0 | 0 | 0 |
| jscript9.dll | 288 | 33 | 3297 | 0 | 9 | 1 | 0 | 20 |
| ntfs.sys | 390 | 995 | 0 | 0 | 181 | 0 | 25 | 77 |
| ucrtbase.dll | 239 | 525 | 0 | 0 | 256 | 104 | 1 | 17 |

- **d3d11, +347**: 278 chained fragments and 69 inner entries of C++ functions that have a catch continuation or catch continuations that are not decoded. d3d11 is split into hot and cold parts, and each cold part is a chained fragment that the sweep analyses as a function.
- **ntfs.sys, +56**: 29 fragments and 8 inner entries of functions with an `__except` body, and 19 fragments of functions whose scope rows protect a fragment.
- **ucrtbase, +87**: its own exports of `__C_specific_handler_noexcept` (41 owners and 1 fragment) and `__CxxFrameHandler3` (32 owners and 13 fragments) are refused (finding 4).
- **jscript9, +20**: inner entries. Its FH3 funclets carry their parent's FuncInfo and were partial with it before and after. That over-counts: 1,867 of jscript9's FH3 owners are funclets whose own code has no catch.
- **kernel32, cmd, msvcp140**: no change.

### Cross-check after the fixes

`scripts/eh_crosscheck.py compare`, unchanged, on zword's per-owner rows from the fixed code (`review/crosscheck/`):

| Binary | Owners with a handler | Kind agrees | Script cannot name the routine, data decoded as zword's kind | zword: reason given | zword: continue-search only | Targets named by the script | by zword | by both | Differences |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| pe-x64-shell32.dll | 10597 | 10597 | 0 | 0 | 0 | 6975 | 6975 | 6975 | 0 |
| pe-x64-notepad.exe | 78 | 78 | 0 | 0 | 0 | 5 | 5 | 5 | 0 |
| pe-x64-ntdll.dll | 787 | 778 | 0 | 4 | 5 | 344 | 344 | 344 | 0 |
| kernel32.dll | 368 | 368 | 0 | 0 | 0 | 143 | 143 | 143 | 0 |
| cmd.exe | 146 | 146 | 0 | 0 | 0 | 20 | 20 | 20 | 0 |
| d3d11.dll | 4069 | 4069 | 0 | 0 | 0 | 2695 | 2695 | 2695 | 0 |
| msvcp140.dll | 578 | 578 | 91 | 0 | 0 | 1802 | 1802 | 1802 | 0 |
| jscript9.dll | 3619 | 3618 | 0 | 1 | 0 | 17798 | 17798 | 17798 | 0 |
| ntfs.sys | 1410 | 1385 | 0 | 25 | 0 | 1309 | 1309 | 1309 | 0 |
| ucrtbase.dll | 869 | 764 | 0 | 105 | 0 | 533 | 533 | 533 | 0 |

All ten binaries agree on every owner and every target. On ucrtbase 105 owners now have a reason in place of a table (its own FH3 and noexcept exports), so 533 targets are compared where 599 were.

### Tests

| Suite | Result |
|---|---|
| Linux, `cargo test --release --locked --offline --no-fail-fast`, CPUs 0-9, `6f384d0` | 1,793 passed, 0 failed, 25 ignored |
| Linux, the same with the patch applied | 1,793 passed, 0 failed, 25 ignored on the second run. First run: 1,791 passed, 2 failed, see below |
| Windows GNU, the same command, `6f384d0` | 1,781 passed, 0 failed, 23 ignored |

`int8` `43a847d` has 1,776 passed, 0 failed, 24 ignored on Linux. This follow-up adds 17 tests (7 of the path explorer, 2 of the scan, 4 of the identification on real routines, 4 over the assembled PE file) and one ignored test that writes the fixture images. The first run of the patched tree had two failures, both at `tests/batch_publication.rs:207` (`a_kill_at_every_publication_step_keeps_published_work_and_loses_nothing` and `a_whole_sweep_recovers_four_result_batches_sharing_one_container`): `store::prune_staging(root, Duration::ZERO)` kept staging files as recent. The second run of the same tree passed everything. That test file alone, repeated: 1 failed run of 20 on the branch, 1 of 20 with the patch, 0 of 30 on plain `int8` `43a847d`, and 1 of 24 at this track's starting commit (first part). Its fixture is an ELF and it reads no PE code. It is intermittent, it belongs to the sweep and store track, and it is reported here, not explained.

### Fast gate

`FAST_CPUS=0-7`, `FAST_GHIDRA=0`, each tree extracted from `git archive` into its own directory with its own Cargo target directory. Compared with the coordinator's gate of `int8` `43a847d` (`review/fast-gate/fast-gate-summary-int8-43a847d.json`).

**Branch alone (`6f384d0`) against `int8` `43a847d`.** 0 of 283 rows differ. Winners of the non-timing rows: zword 89, Borer 14, ties 67. Native replay: 594 / 597 passing over the two seeds, 415 / 410 structured and passing. 14 correctness facts differ, all of metric 4 on the three PE binaries:

```
m4/pe-x64-notepad.exe/branching/zword/statuses: (as published) -> {"complete":105,"partial":33}
m4/pe-x64-notepad.exe/zword/statuses: (as published) -> {"complete":163,"partial":37}
m4/pe-x64-ntdll.dll/branching/zword/mean_lines_per_instruction: 0.6317134769213947 -> (as published)
m4/pe-x64-ntdll.dll/branching/zword/statuses: {"complete":141,"partial":17} -> {"complete":114,"partial":44}
m4/pe-x64-ntdll.dll/branching/zword/total_instructions: 12177 -> (as published)
m4/pe-x64-ntdll.dll/zword/mean_lines_per_instruction: 0.677910473785913 -> (as published)
m4/pe-x64-ntdll.dll/zword/statuses: {"complete":182,"partial":18} -> {"complete":155,"partial":45}
m4/pe-x64-ntdll.dll/zword/total_instructions: 12521 -> (as published)
m4/pe-x64-shell32.dll/branching/zword/mean_lines_per_instruction: 0.4432700767998126 -> (as published)
m4/pe-x64-shell32.dll/branching/zword/statuses: {"complete":126,"partial":2} -> {"complete":56,"partial":72}
m4/pe-x64-shell32.dll/branching/zword/total_instructions: 8698 -> (as published)
m4/pe-x64-shell32.dll/zword/mean_lines_per_instruction: 0.5650906435390337 -> 0.5651444069798939
m4/pe-x64-shell32.dll/zword/statuses: {"complete":196,"partial":4} -> {"complete":126,"partial":74}
m4/pe-x64-shell32.dll/zword/total_instructions: 9131 -> (as published)
```

Metric 4 decompiles 200 sampled functions by direct analysis. On `43a847d` that used the by-kind reader under the shared analyzer id. On the branch it uses the earlier reader again (finding 11), so these facts are back at the values of `e2ba425`: shell32 126 complete of 200 where `43a847d` had 196, ntdll 155 where it had 182. That is a loss on these facts against `43a847d`, and it is the price of the safe state until the patch is applied.

Speed guard, one-worker sweep, `int8` `43a847d` against the branch alone:

| binary | instructions reference | instructions new | change | peak RSS reference (KiB) | peak RSS new (KiB) | change |
|---|---:|---:|---:|---:|---:|---:|
| elf-a64-gofmt | 35728293246 | 35694810765 | -0.09% | 31684 | 31704 | +0.06% |
| elf-x64-python3.12 | 142925729997 | 142731013455 | -0.14% | 44160 | 43844 | -0.72% |
| elf-x64-tar | 12153703987 | 12140647229 | -0.11% | 30768 | 30216 | -1.79% |
| macho-arm64-BootabilityBrain | 91348978229 | 91243448749 | -0.12% | 48872 | 48960 | +0.18% |
| macho-arm64-gofmt | 35080314745 | 35037233944 | -0.12% | 32900 | 33268 | +1.12% |
| pe-x64-notepad.exe | 4391895142 | 4386247922 | -0.13% | 51196 | 50692 | -0.98% |
| pe-x64-ntdll.dll | 66302178093 | 66194037261 | -0.16% | 48264 | 48016 | -0.51% |
| pe-x64-shell32.dll | 181965445445 | 181655572721 | -0.17% | 77376 | 76832 | -0.70% |

**Branch with the patch against `int8` `43a847d`.** 6 of 283 rows differ, none worse. Winners of the non-timing rows: zword 90, Borer 13, ties 67. Native replay: 594 / 597 passing over the two seeds, 415 / 410 structured and passing. 6 correctness facts differ, the sweep counts of the three PE binaries:

```
m1/pe-x64-notepad.exe/zword/complete: 433 -> 504
m1/pe-x64-notepad.exe/zword/partial: 90 -> 19
m1/pe-x64-ntdll.dll/zword/complete: 5275 -> 5884
m1/pe-x64-ntdll.dll/zword/partial: 1077 -> 468
m1/pe-x64-shell32.dll/zword/complete: 23431 -> 33588
m1/pe-x64-shell32.dll/zword/partial: 10849 -> 692
```

| row | zword reference | zword new | winner reference | winner new | status reference | status new |
|---|---:|---:|---|---|---|---|
| 1 sweep / pe-x64-notepad.exe / share of functions finished without a partial/failed/panic flag | 0.8279158699808795 | 0.9636711281070746 | borer | borer | REGRESSED | REGRESSED |
| 1 sweep / pe-x64-ntdll.dll / share of functions finished without a partial/failed/panic flag | 0.8304471032745592 | 0.9263224181360201 | borer | borer | REGRESSED | REGRESSED |
| 1 sweep / pe-x64-shell32.dll / share of functions finished without a partial/failed/panic flag | 0.6835180863477246 | 0.9798133022170362 | borer | borer | REGRESSED | improved |
| 5 native replay / pe-x64-notepad.exe / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.79 | 0.84 | zword | zword | new row | new row |
| 5 native replay / pe-x64-ntdll.dll / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.57 | 0.65 | zword | zword | new row | new row |
| 5 native replay / pe-x64-shell32.dll / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.58 | 0.81 | borer | zword | new row | new row |

Speed guard, `int8` `43a847d` against the branch with the patch:

| binary | instructions reference | instructions new | change | peak RSS reference (KiB) | peak RSS new (KiB) | change |
|---|---:|---:|---:|---:|---:|---:|
| elf-a64-gofmt | 35728293246 | 35752315272 | +0.07% | 31684 | 31836 | +0.48% |
| elf-x64-python3.12 | 142925729997 | 142881101095 | -0.03% | 44160 | 43844 | -0.72% |
| elf-x64-tar | 12153703987 | 12159522702 | +0.05% | 30768 | 30796 | +0.09% |
| macho-arm64-BootabilityBrain | 91348978229 | 91300503419 | -0.05% | 48872 | 49004 | +0.27% |
| macho-arm64-gofmt | 35080314745 | 35093750483 | +0.04% | 32900 | 33368 | +1.42% |
| pe-x64-notepad.exe | 4391895142 | 4457680097 | +1.50% | 51196 | 52984 | +3.49% |
| pe-x64-ntdll.dll | 66302178093 | 66803320176 | +0.76% | 48264 | 48668 | +0.84% |
| pe-x64-shell32.dll | 181965445445 | 186456751002 | +2.47% | 77376 | 75664 | -2.21% |

Peak RSS, measured again outside the gate (`review/fast-gate/wsl-rss.txt`): the guard's three commands under GNU time, one job per CPU, five runs per build, and all three builds made in this session, plain `int8` `43a847d` included. Median in KiB, with the range:

| Binary | `int8` `43a847d` | Branch alone | Branch with the patch |
|---|---:|---:|---:|
| notepad | 51,060 (50,200 to 51,508) | 50,796 (50,168 to 51,288) -0.5% | 52,112 (52,048 to 52,416) **+2.1%** |
| ntdll | 48,584 (48,420 to 48,660) | 47,952 (47,844 to 48,296) -1.3% | 48,580 (48,404 to 48,752) 0.0% |
| shell32 | 77,816 (77,336 to 78,428) | 76,848 (76,612 to 76,884) -1.2% | 75,188 (74,888 to 75,408) **-3.4%** |

The branch alone raises peak RSS on none of the three. With the patch notepad rises by about 1 MiB: every run with the patch is above every run of `int8`. ntdll is level and shell32 falls by 2.6 MiB. The rule "peak RSS must not rise on any binary" is met on the branch and is not met for notepad with the patch. The cause is not identified. The first part of this track measured +0.6 MiB on notepad, in another session.

Instructions with the patch: +1.5% on notepad, +0.8% on ntdll, +2.5% on shell32, inside the guard's 3%. The branch alone is within 0.2% on all eight binaries.

### Not done, and limits that stay

- The patch is still not applied on the branch. `src/sweep.rs` and `src/store.rs` belong to another track and the decision is the owner's.
- The provenance is a graph warning, not a field of the evidence record. A field needs an edit of test fixtures in `store.rs`.
- The dispatcher scan is not a proof (finding 4). The failure report's named routines are assumed (finding 3). Both are said in the stored text, and both can be refused in one line each.
- Own exports of `__CxxFrameHandler3`, `__CxxFrameHandler4` and `__C_specific_handler_noexcept`, and the dispatchers of msvcrt.dll and ntoskrnl.exe, are refused: their owners are partial with the reason.
- An FH3 funclet carries its parent's FuncInfo, so it is partial whenever the parent has a catch, although its own code has none. That over-counts and is unchanged by this follow-up.
- A chained fragment or an inner entry of an owner with a continuation is partial as a whole. Deciding per fragment whether a continuation can reach it needs the continuation's blocks.
- Everything in "Not done" above still holds.

## Sweeps switched to the by-kind reader (profile v92, 2026-11-25)

The owner approved switching sweeps to the by-kind reader. This section supersedes what the sections above say about the patch not being applied: `integration/sweep-profile-v92.patch` is applied (in `949143e7`, adapted to `int8` `a312c357`) and removed.

### What changed

- **`src/sweep.rs`**: sweep profile **v92** (`PE_X64_HANDLER_KIND_SWEEP_PROFILE`) is the default for new sweeps of PE32+ x64 inputs, which v98 made before. Its key is v98's with its own name: v98's readable dispatcher (`with_readable(x86_vex_extract())`), IR schema, limits and batched results. It maps to `AnalysisProfile::Current`, so its graphs read language handlers by kind. It is sealed, batched and writable, and it is listed first among the earlier plans a store is asked for. ELF x86-64 stays on v98.
- **`src/store.rs`**: `Current` on PE x64 stores its graphs under its own analyzer id, `+reachable-disassembly-v31`. The id is in both lists that reopen graphs of earlier analyzers (without it a v92 build could not read v91 or v98 stores).
- **`src/analysis/pe_seh.rs`**: `HANDLER_KINDS_IN_CURRENT` is `true`. Direct analysis of PE x64 uses the by-kind reader too, under v31.
- **Unchanged**: v98, v91 and every earlier profile keep `PreXbeKernelImports`, the earlier reader and analyzer v25. The soundness fixes of the review round are unchanged.
- Test: `sweep::tests::v92_is_the_default_for_pe_x64_and_is_v98_with_handler_kinds` (a PE32+ x64 input gets v92, PE32 keeps the earlier default, v92 is v98's key with its own name and a different sweep id, sealed, readable). `sparse_tests::the_by_kind_reader_has_an_analyzer_id_of_its_own` now runs with the switch on and checks the two ids differ.

### Conditions

| | |
|---|---|
| Date | 2026-11-25, 11:30 to 13:00 (+07) |
| Commits | branch `949143e7` (`int8` `a312c357` merged as a fast-forward, then the switch); plain `int8` `a312c357` |
| CPUs | 0 to 5 (`start /affinity 3F`, `taskset -c 0-5`, `FAST_CPUS=0-5`); one cargo build at a time; WSL builds from `git archive` trees in `~/zword-bench`, each with its own target directory |
| Windows sweeps | GNU builds of both commits, ten binaries, as in the sections above |
| Raw output | `v92/` (causes, cross-check, handler listings, gate summaries, RSS runs, v98 identity) |

### v98 stays byte-identical

A v98 plan made by plain `int8` in a fresh store and run to completion by the branch build stores the same results as the same plan run by `int8` itself: every graph and decompilation artifact id is equal (notepad 1,046 ids, 433 complete and 90 partial; ntdll 12,704 ids). The plan id is the one `int8`'s own sweep has. Asked to prepare on such a store, the branch makes a new v92 plan for new work and leaves the v98 plan as it is, as v98 did over v91 (`v92/v98-identity.txt`).

### Partial functions against plain `int8` (Windows sweeps)

| Binary | Functions | `int8` `a312c357` (v98) complete / partial | Branch (v92) complete / partial | Complete share, `int8` → branch |
|---|---:|---:|---:|---:|
| shell32 | 34,280 | 23,431 / 10,849 | 33,588 / 692 | 68.35% → 97.98% |
| notepad | 523 | 433 / 90 | 504 / 19 | 82.79% → 96.37% |
| ntdll | 6,352 | 5,275 / 1,077 | 5,884 / 468 | 83.04% → 92.63% |
| kernel32 | 2,724 | 2,404 / 320 | 2,635 / 89 | |
| cmd | 917 | 763 / 154 | 889 / 28 | |
| d3d11 | 9,199 | 4,999 / 4,200 | 7,855 / 1,344 | |
| msvcp140 | 1,932 | 1,330 / 602 | 1,754 / 178 | |
| jscript9 | 18,345 | 14,139 / 4,206 | 15,336 / 3,009 | |
| ntfs.sys | 5,281 | 3,592 / 1,689 | 4,460 / 821 | |
| ucrtbase | 6,194 | 4,860 / 1,334 | 5,545 / 649 | |

The branch's numbers are exactly those of the review round (with the patch, in scratch), and `int8`'s are those of this track's starting commit: neither the readable text nor the merges since change a graph status. The per-binary partial causes are in `v92/causes/`.

### Cross-check

`scripts/eh_crosscheck.py compare` on zword's per-owner rows of the branch: 0 differences on all ten binaries.

| Binary | Owners with a handler | Kind agrees | Script cannot name the routine, data decoded as zword's kind | zword: reason given | zword: continue-search only | Targets named by the script | by zword | by both | Differences |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| pe-x64-shell32.dll | 10597 | 10597 | 0 | 0 | 0 | 6975 | 6975 | 6975 | 0 |
| pe-x64-notepad.exe | 78 | 78 | 0 | 0 | 0 | 5 | 5 | 5 | 0 |
| pe-x64-ntdll.dll | 787 | 778 | 0 | 4 | 5 | 344 | 344 | 344 | 0 |
| kernel32.dll | 368 | 368 | 0 | 0 | 0 | 143 | 143 | 143 | 0 |
| cmd.exe | 146 | 146 | 0 | 0 | 0 | 20 | 20 | 20 | 0 |
| d3d11.dll | 4069 | 4069 | 0 | 0 | 0 | 2695 | 2695 | 2695 | 0 |
| msvcp140.dll | 578 | 578 | 91 | 0 | 0 | 1802 | 1802 | 1802 | 0 |
| jscript9.dll | 3619 | 3618 | 0 | 1 | 0 | 17798 | 17798 | 17798 | 0 |
| ntfs.sys | 1410 | 1385 | 0 | 25 | 0 | 1309 | 1309 | 1309 | 0 |
| ucrtbase.dll | 869 | 764 | 0 | 105 | 0 | 533 | 533 | 533 | 0 |

### Fast gate, same session

Plain `int8` `a312c357` and the branch, `FAST_CPUS=0-5`, `FAST_GHIDRA=0`, run one after the other (`v92/fast-gate/`). Both verdicts are FAIL for the same reasons, which this track does not touch: the gate self-check on macho-arm64-gofmt's Borer `find_by_string` and the speed guard's held RSS reference.

- 7 of 283 rows differ, none worse. Winners of the non-timing rows: zword 89, Borer 14, ties 66 (`int8`: 88, 15, 66).
- **Native replay: 606 / 597 passing, 415 / 395 structured and passing, in both runs. No drop.**
- 18 correctness facts differ: the m1 sweep counts of the three PE binaries, and the m4 statuses of their 200 sampled functions (direct analysis now uses the by-kind reader): shell32 127 → 195 complete of 200, ntdll 164 → 186, notepad 166 → 198. ntdll's median lines per instruction moves 0.5862 → 0.5833 (more decompiled text per function, rows above count it as improved).

| row | zword reference | zword new | winner reference | winner new | status reference | status new |
|---|---:|---:|---|---|---|---|
| 1 sweep / pe-x64-notepad.exe / share of functions finished without a partial/failed/panic flag | 0.8279158699808795 | 0.9636711281070746 | borer | borer | REGRESSED | REGRESSED |
| 1 sweep / pe-x64-ntdll.dll / share of functions finished without a partial/failed/panic flag | 0.8304471032745592 | 0.9263224181360201 | borer | borer | REGRESSED | REGRESSED |
| 4 quality / pe-x64-ntdll.dll / lines per instruction (median) | 0.5862068965517241 | 0.5833333333333334 | borer | borer | improved | improved |
| 1 sweep / pe-x64-shell32.dll / share of functions finished without a partial/failed/panic flag | 0.6835180863477246 | 0.9798133022170362 | borer | borer | REGRESSED | improved |
| 5 native replay / pe-x64-notepad.exe / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.76 | 0.87 | zword | zword | new row | new row |
| 5 native replay / pe-x64-ntdll.dll / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.58 | 0.67 | zword | zword | new row | new row |
| 5 native replay / pe-x64-shell32.dll / share of the replay sample finished without a partial/failed/panic flag AND passing replay | 0.62 | 0.84 | borer | zword | new row | new row |

### Instructions and peak RSS

Speed guard of the two gate runs (one-worker sweeps):

| binary | instructions reference | instructions new | change | peak RSS reference (KiB) | peak RSS new (KiB) | change |
|---|---:|---:|---:|---:|---:|---:|
| elf-a64-gofmt | 36226617840 | 36239073519 | +0.03% | 29860 | 30924 | +3.56% |
| elf-x64-python3.12 | 141319653784 | 141350161694 | +0.02% | 37704 | 40416 | +7.19% |
| elf-x64-tar | 12027569112 | 12031146883 | +0.03% | 30188 | 30804 | +2.04% |
| macho-arm64-BootabilityBrain | 92611101231 | 92613773505 | +0.00% | 49660 | 50572 | +1.84% |
| macho-arm64-gofmt | 35599782958 | 35593848363 | -0.02% | 31404 | 32392 | +3.15% |
| pe-x64-notepad.exe | 4318575060 | 4379127227 | +1.40% | 43100 | 44536 | +3.33% |
| pe-x64-ntdll.dll | 65079868739 | 65645007552 | +0.87% | 40656 | 40996 | +0.84% |
| pe-x64-shell32.dll | 178797092867 | 183356987924 | +2.55% | 64592 | 62948 | -2.55% |

Instructions: notepad +1.4%, ntdll +0.9%, shell32 +2.6%, inside the guard's 3%; the five other binaries within ±0.03%. The peak RSS column of a single gate run moves +2% to +7% on the ELF and Mach-O binaries, whose code path is identical in both builds, so a single run does not decide RSS. Repeated (`v92/rss/`, GNU time, one job per CPU, five rounds, both builds in one session, medians in KiB):

| Binary | `int8` `a312c357` (v98) | Branch (v92) | Branch running a v98 plan |
|---|---:|---:|---:|
| notepad | 42,864 (42,616 to 42,988) | 44,124 (43,656 to 44,400) **+2.9%** | 43,712 (43,276 to 44,044) +2.0% |
| ntdll | 40,156 (39,796 to 41,084) | 41,136 (40,628 to 41,476) **+2.4%** | 40,932 (40,872 to 41,496) +1.9% |
| shell32 | 64,540 (63,964 to 64,996) | 62,744 (62,252 to 63,180) **-2.8%** | 65,964 (65,204 to 66,184) +2.6% |

The third column is the branch build running a v98 plan that `int8` prepared: the earlier reader and the same stored output as `int8`, so none of the by-kind code runs. Its `int8` run in the same rounds had medians 43,184, 40,436 and 64,300.

**Where notepad's rise stands.** It is still there: about +1.2 MiB, every v92 run above every `int8` run. It splits into two parts:

- About 0.5 MiB (notepad, ntdll) to 1.6 MiB (shell32) appears when the branch build does exactly `int8`'s work. It is not the reader. The likely cause is the larger executable (34.08 MB against 33.81 MB on Linux, more text pages touched), but that is not shown.
- About 0.4 MiB on notepad and 0.2 MiB on ntdll is the by-kind reader itself: the v92 run against the branch's own v98 run. On shell32 the reader saves 3.2 MiB, because the earlier reader's per-owner index is not built.

The rule "peak RSS must not rise on any binary" is not met for notepad and ntdll. shell32 falls.

### Suites

| Suite | Result |
|---|---|
| Linux, `cargo test --release --locked --offline --no-fail-fast`, CPUs 0-5, branch `949143e7` | 2,042 passed, 0 failed, 28 ignored |
| Linux, the same, plain `int8` `a312c357` | 2,041 passed, 0 failed, 28 ignored |
| Windows GNU, the same command, branch `949143e7` | 2,030 passed, 0 failed, 25 ignored (`int8`: 2,029 passed) |

The branch adds one test to `int8`'s.

### Not done

- notepad's and ntdll's peak RSS rise (above) is measured and split, not removed.
- Everything in "Not done" of the review section still holds, apart from the patch, which is applied.

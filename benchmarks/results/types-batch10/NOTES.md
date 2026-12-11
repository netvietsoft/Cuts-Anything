# Batch 10, track 2 (`types`): types and debug info

Branch `b10-types`, started from `int8` at `5bb4f454`.

## State and next steps

- Done: model (`src/types/model.rs`); C parser, layout and built-ins (`c.rs`, `layout.rs`, `builtin.rs`, sub-agent); DWARF reader (`dwarf.rs`, sub-agent); PDB reader (`pdb.rs`, sub-agent); store form (`store.rs`); read-time application (`present.rs`, merged into the annotation layer's line rewrite); tools (`tools.rs`), debug loading (`debug.rs`), CLI (`cli.rs`, five commands), MCP (five tools, group `types`).
- Real-program proof done (sqlite 3 amalgamation, gcc -O0 -g, separate debug file onto the stripped library): see Results. Large DWARF and PDB load measured.
- int8 merged at `a59f15c7` (interop, RISC-V, diff): conflicts in registration lists only.
- Suites at the merge (`8af07b3a` code): Windows GNU 1,991 passed, 0 failed, 24 ignored; Linux (WSL, CPUs 0-5) 2,003 passed, 0 failed, 26 ignored.
- Fast gate against plain int8 `a59f15c7`, same session: no non-timing row and no fact changed (Results).
- Not done: speed goal for peak memory while loading (404 MB for the python3.12-sized DWARF, 918 MB for a 42 MB PDB: not met), PDB locals mapped to frame slots, type flow through assignments, the decompiler's data flow using applied signatures, structs over 64 KiB stored form, Mach-O dSYM, split DWARF, a separate `--debug-file` search beside the binary (only explicit paths).
- Three most valuable next steps: (1) stream debug-info conversion into the revision writer, and keep large imports out of every CLI process's annotation load (a per-binary types index cached by revision), to meet the memory goal; (2) type flow through assignments and copies (`v1 = p->next; v1->x`) and PDB frame slots from `S_FRAMEPROC`, which most -O2 code needs; (3) feed applied signatures to the decompiler's call-site arity and return types (`src/decompile/protos/`) as a new, versioned profile so stored pseudocode stays byte-identical for the existing one.
- WSL builds kept under `~/zword-bench/b10-types-*` without cargo intermediates.

## Design

### What a type is to zword

A type is an annotation (`src/annotations.rs`): it shares the annotation set's durability, history, export and import. Nothing is stored outside that set. Every type entry says where it came from in its value:

- `source: "declared"`: C text an agent or user gave (`define_types`); the layout is computed by zword for the binary's ABI from that text (`layout: "computed"`).
- `source: "debug_info"`: read from a debug file (`load_debug_info`); the layout is the file's (`layout: "observed"`), and the entry names the file (`debug_file`: its SHA-256, which keys a `type.debug_file` entry holding path, size, SHA-256, format, build ID or PDB GUID and age, match result).
- `source: "builtin"`: the built-in library (Windows SDK and POSIX basics). Built-ins are not stored: they are always available, are shadowed by a stored type of the same name, and are marked `builtin` wherever they appear.

zword never infers a type in this track; nothing here is marked inferred.

### Kinds and keys

| kind | key | value |
|---|---|---|
| `type.struct`, `type.union` | the tag name | `{source, layout, size, align, pack?, fields: [{name, type, offset, bits?}], decl, debug_file?}` |
| `type.enum` | the tag name | `{source, size, underlying?, enumerators: [[name, value]], decl, debug_file?}` |
| `type.typedef` | the typedef name | `{source, type, decl, debug_file?}` |
| `type.function_signature` | `0x<entry>` (`address_key`) | `{source, name?, return, params: [{name, type, location?}], variadic, calling_convention?, decl, end?, locals?: [{name, type, location}], debug_file?}` |
| `type.variable` | `0x<entry>/<identifier>` (`variable_key`) | `{source, type, pin?}`: the type of one parameter or local as the pseudocode prints it |
| `type.global` | `0x<address>` | `{source, type, name?, decl, debug_file?}` |
| `type.debug_file` | SHA-256 of the file | `{path, size, sha256, format, version, build_id?, pdb_guid?, pdb_age?, match, forced, counts, partial, problems}` |

Type expressions inside values (`type`, `return`, field types) are stored as a structured JSON form of `model::Ty` (see `src/types/store.rs`) next to a C spelling for reading (`c`). The structured form is the one read back, so nothing depends on re-parsing C.

### The type language

`define_types` takes C declarations: struct, union, enum (with values), typedef, pointers, arrays, bitfields, function pointer types, function prototypes, `const`/`volatile`, and `#pragma pack(n)` / `#pragma pack()` / `__attribute__((packed))` as an explicit packing option (also the request field `pack`). The parser is a small hand-written recursive-descent parser (no crates) with bounds on input size (256 KiB), declarations (4,096), nesting (32) and members (4,096). Preprocessor lines other than `#pragma pack` are refused with their line. Layout follows the binary's ABI (`model::Abi`: System V x86-64, Win64, AAPCS64, Apple ARM64, Win32, System V i386, AAPCS32): natural alignment, struct size rounded to the alignment, bitfields allocated in their declared unit as GCC and MSVC do (MSVC rule under Windows ABIs). The reply reports every field's offset and size and the struct's size and alignment.

A prototype `int f(struct conn *c, int n)` in `define_types` defines nothing by itself; it is applied with `apply_type` to a function address. A declaration `struct conn *g;` likewise only checks.

Built-in library (`src/types/builtin.rs`): for PE binaries the Windows basics (`BYTE`, `WORD`, `DWORD`, `QWORD`, `BOOL`, `HANDLE`, `HMODULE`, `PVOID`, `LPVOID`, `LPCSTR`, `LPCWSTR`, `SIZE_T`, `ULONG_PTR`, `NTSTATUS`, `GUID`, `UNICODE_STRING`, `ANSI_STRING`, `LIST_ENTRY`, `LARGE_INTEGER`, `OBJECT_ATTRIBUTES`, `IO_STATUS_BLOCK`, `CRITICAL_SECTION`, `SECURITY_ATTRIBUTES`, ...); for ELF and Mach-O the C and POSIX basics (`size_t`, `ssize_t`, `off_t`, `int8_t`..`uint64_t`, `intptr_t`, `FILE` as an opaque struct, `struct stat` (per ABI), `struct timespec`, `struct timeval`, `struct iovec`, `struct sockaddr`, `struct sockaddr_in`, `pid_t`, `uid_t`, ...). `<stdint.h>` names are known on every platform.

### Applying

`apply_type` sets one of:

- a function signature at a function entry: return type, parameter names and types, calling convention (from a prototype, `int f(struct conn *c)`);
- the type of a parameter or local, by the identifier the pseudocode prints (`rcx`, `v3`), pinned to the decompilation artifact like a variable name;
- the type of a global or data address (with an optional name).

Read time, in `decompile` (stored artifacts are never rewritten): after the annotation layer, each returned line is scanned from its tokens. A memory access `*(T*)(p + 0xN)` or `*(T*)p`, where `p` is a parameter or local token whose type is known to be a pointer to a struct or union, and `0xN` is the offset of a field whose size equals `sizeof(T)` (descending into nested structs, unions and arrays to find the exact member: `p->a.b[2]`), is printed as `p->field`. `*(T*)0xADDR` and `*(T*)(0xADDR + 0xN)` where the address lies in a typed global print as `g.field` (or `g` for the whole object). A signature names parameters: the header line's parameter tokens are renamed in order and their declared types printed, and the return type shown. Anything that does not match exactly (an offset inside a field, a size that differs, an index register, an unknown type) is left as printed. Lines are never added or removed, so paging is unchanged. The reply gets `types`: `applied: true`, the substitutions made (`shown`, `was`, `kind`: `field`, `signature`, `global`), the types used and their sources (`declared`, `debug_info`, `builtin`), and a note that they were supplied by a user, an agent or a debug file, not inferred by zword. `types: false` (CLI `--no-types`) returns the text without types.

Debug-info function names: a `type.function_signature` from debug info carries the function's name; the header and call tokens show it when no `function_name` annotation exists (the annotation wins), marked as `debug_info`.

### Debug info

`load_debug_info` reads a file the caller names by path; nothing is fetched.

- DWARF (`src/types/dwarf.rs`): from the ELF itself, or from a separate file (`.debug`, `--only-keep-debug` output). Units of version 2 to 5, `.debug_info`, `.debug_abbrev`, `.debug_str`, `.debug_line_str`, `.debug_str_offsets`, `.debug_addr`, `.debug_rnglists`/`.debug_ranges` (for function ranges), compressed sections (`SHF_COMPRESSED` zlib) inflated with a size bound. Reads functions (name, linkage name, low/high pc), parameters and locals (types; locations when a single `DW_OP_reg*`, `DW_OP_fbreg`, `DW_OP_breg*` or `DW_OP_addr` expression), struct, union, class, enum, typedef definitions, globals with `DW_OP_addr` locations. `.debug_types` units (DWARF 4) and type units (DWARF 5) are read for definitions.
- PDB (`src/types/pdb.rs`): MSF 7.0 container, PDB info stream (GUID, age), TPI (LF_STRUCTURE, LF_CLASS, LF_UNION, LF_ENUM, LF_POINTER, LF_ARRAY, LF_MODIFIER, LF_PROCEDURE, LF_MFUNCTION, LF_ARGLIST, LF_FIELDLIST, LF_MEMBER, LF_ENUMERATE, LF_BITFIELD), DBI (age, modules, section headers), module symbol streams (S_GPROC32/S_LPROC32, S_REGREL32, S_BPREL32, S_REGISTER, S_LOCAL, S_GDATA32/S_LDATA32), and the global and public symbol streams for globals.
- Identity check: the build ID of the ELF and of the debug file (or the PE's CodeView RSDS GUID and age against the PDB's) must match. A mismatch or a missing identifier is refused (`status: "refused"`, both identities in the reply) unless `force: true`, and a forced import says so in its `type.debug_file` entry and every reply that uses it.
- Import is one annotation revision (atomic). Existing entries from user or agent sources are kept (debug info never overwrites a `declared` entry; it says so in `skipped`), unless `replace: true`.
- Hostile input: every count, offset and size is checked; recursion (type chains, DIE nesting) is bounded; record and item counts are bounded (`model::DebugLimits`); a malformed unit or stream is skipped with a reason and the result is `partial`. Never a panic or a hang.

### Tools

| MCP tool | CLI | does |
|---|---|---|
| `define_types` | `zword types-define <target> (--c TEXT \| --file F) [--pack N] [--replace]` | parse C declarations, compute layout for the binary's ABI, store them (or `check: true` to only report the layout) |
| `types` | `zword types <target> [--name N] [--kind K] [--query Q] [--address A] [--builtin] [--offset] [--limit] [--full]` | list, search and read types (with layout), signatures, applied variable and global types |
| `apply_type` | `zword types-apply <target> --address A (--signature PROTO \| --variable V --type T \| --global --type T [--name N])` | apply a signature, a variable type or a global type |
| `load_debug_info` | `zword types-load <target> PATH [--force] [--replace] [--dry-run]` | read DWARF or PDB, check identity, import |
| `remove_types` | `zword types-remove <target> (--name N --kind K \| --address A [--variable V] \| --debug-file SHA \| --all-from-debug-info)` | remove entries (one revision) |

`decompile` takes `types` (default true); the CLI takes `--no-types`.

### Replies and states

`status`: `applied`, `unchanged`, `checked` (layout only), `rejected` (parse errors with line and column; nothing stored), `refused` (debug file identity mismatch), `partial` (debug info read in part: the reasons and counts), `unsupported` (a debug format or ABI zword does not read), `failed`. Lists page with `offset`, `limit`, `next_offset`; `detail` brief/full.

### Limits

C text 256 KiB per call; 4,096 declarations per call; one type entry value at most 64 KiB (the annotation bound; a larger struct is refused with its size); debug import at most 400,000 items and one annotation revision of at most 64 MiB (a larger import is cut and marked partial, the most useful items first: types used by functions, then functions, then globals).

### Left out (planned)

- Wiring applied signatures into the decompiler's own data flow (the stored pseudocode is computed without them); see "As built".
- C++ classes beyond their data members (no methods, vtables, templates as such), Objective-C and Swift types, DWARF location lists (reported as `Complex`), PDB type server (`/Zi` with an external TPI) and `S_DEFRANGE` live ranges.

## As built

The design above is built, with these changes:

- Stored values: type expressions use short strings for the common cases (`void`, `base <size> <encoding> <name>`, `struct <name>`, `union <name>`, `enum <name>`, `typedef <name>`) and objects for the rest (`ptr`, `array`, `fn`, `qual`, `unknown`). Debug-info entries are packed: `source`, `name`, `linkage_name` and `debug_file` (the first 16 hex digits of the file's SHA-256) stay outside; everything else is one JSON string in `packed` (one allocation per entry in the annotation set's memory instead of a tree). Their C text (`decl`) is rendered when read, not stored. Declared entries are plain objects with `decl`.
- Debug-info signatures carry `slots` (frame variables converted to offsets from the stack pointer at entry, which is what the pseudocode prints: `rsp - 0x20`), `locals_count`, `end`, `linkage_name`, parameter `location`s. Other locals (registers, location lists) are counted, not listed.
- Frame conversion: the canonical frame address always (x86-64 entry `rsp` = `cfa - 8`, i386 `cfa - 4`, AArch64 and ARM `cfa`); the frame pointer (`rbp`, `ebp`) assuming the standard prologue, stated in the entry (`slots_assume`). PDB `S_REGREL32` offsets are relative to the stack pointer after the prologue, whose size the reader does not give, so PDB locals are not mapped to slots.
- Import order under the size bound: functions, then globals, then types (a cut import keeps names and prototypes). The bound is the annotation revision's: 56 MiB of edits; beyond it the reply says `truncated` and the status is `partial`.
- One value is at most 64 KiB (the annotation bound). A struct whose stored form is larger (sqlite's `sqlite3_api_routines`, 85 KB: hundreds of function-pointer members) is not stored and is listed as a problem.
- Read time: types are applied inside the annotation layer's line rewrite (`annotations::present::finish_with(.., types, ..)`; `finish` behaves as before, types on). The type layer produces byte-range edits per stored line; the annotation layer merges them with its token renames (an annotated variable name wins inside a field access). `annotations: false` returns the stored text (no names, no types); `types: false` keeps annotations, drops types, and says `types.applied: false`.
- Names: `decompile`, `callers`, `callees`, `xrefs` accept a function name from a saved signature (debug info or declared) when the image's tables have none (`annotation_match.name_kind: type.function_signature`, with `source`); `find_function` lists such names in `annotated_matches`.
- Signatures name parameters by the ABI's integer argument registers (System V `rdi, rsi, rdx, rcx, r8, r9`; Win64 positional `rcx, rdx, r8, r9`, a float takes its slot; AArch64 `x0..x7`); a struct passed by value stops the mapping. The header line is replaced by the prototype only when the pseudocode's parameter count equals the signature's; otherwise only parameter names change.
- Not wired: the decompiler's own data flow and the callee-signature machinery (`src/decompile/protos/`) do not use applied signatures. Stored artifacts are computed without them; using them would change stored pseudocode, which this track keeps byte-identical. What is wired is read-time only (prototype, parameter names, pointer-parameter types).
- Types do not flow through assignments: in `v1 = *(uint64_t*)(rsp - 8); *(uint64_t*)(v1 + 0x48)`, `v1` is not typed. Accesses through a typed parameter, typed stack slot, typed variable (`apply_type`) and nested accesses of these (`p->pBt->pageSize`) are.
- The interop track's exporter writes `type.*` entries that hold `decl` or `c`; packed debug-info entries have neither, so they are not exported to IDA/Ghidra scripts.

### Tools and commands

| MCP tool | CLI | Example |
|---|---|---|
| `define_types` | `zword types-define <target> (--c TEXT \| --file F) [--pack N] [--replace] [--check]` | `define_types {"binary_id":"<id>","c":"struct item { struct item *next; long id; int tag[4]; unsigned f : 3; };"}` gives size 40, fields at 0, 8, 16, 32 (bits 0..3) |
| `types` | `zword types <target> [--name] [--kind] [--query] [--address] [--builtin] [--offset] [--limit] [--full]` | `types {"binary_id":"<id>","name":"node","detail":"full"}` |
| `apply_type` | `zword types-apply <target> --address A (--signature P \| --variable V --type T [--name N] \| --global --type T [--name N])` | `apply_type {"binary_id":"<id>","address":"0x1175","signature":"int process(struct item *items, int count, const char *label)"}` |
| `load_debug_info` | `zword types-load <target> [PATH] [--force] [--replace] [--dry-run]` | `load_debug_info {"path":"sqlite_O0.stripped.so","debug_path":"sqlite_O0.debug"}` |
| `remove_types` | `zword types-remove <target> (--kind K --name N \| --kind K --address A [--variable V] \| --debug-file SHA \| --all-debug-info)` | `remove_types {"binary_id":"<id>","debug_file":"6cfc18b4..."}` |

`decompile` takes `types` (default true); the CLI takes `--no-types` (on every one-call target). MCP group `types`: `find_function`, `decompile` and the five tools.

### Shared-file edits

- `src/lib.rs`: `pub mod types;` at the end.
- `src/main.rs`: `OneCallTarget.no_types`; `run_with` calls `finish_with(.., !self.no_types, ..)`; five `Command` variants and their handlers at the end.
- `src/bin/zword-mcp.rs`: one sentence at the end of `SERVER_INSTRUCTIONS`; `mod types_tools`; group `types` after `core`; `DecompileOneCallRequest.types`; `decompile` passes `types: false`; `one_call` reads `arguments["types"]` and calls `finish_with`; five tool methods at the end of the tool impl.
- `src/annotations/present.rs`: `finish_with` (additive), `rewrite_decompilation` and `rewrite_line` take the type edits, `Summary.types`, the answer's `types` object; `by_name` and `find_function` also look in saved signatures.
- `src/annotations.rs`: `AnnotationSet::insert_for_tests` (`#[cfg(test)]`).

## Results

### Real program: sqlite 3 with DWARF 5, separate debug file

Input: the sqlite 3 amalgamation built by gcc 13.3 with `-O0 -g -shared` (DWARF 5, x86-64); `objcopy --only-keep-debug` gives `sqlite_O0.debug`, `strip --strip-debug` gives `sqlite_O0.stripped.so` (`proof/prep.sh`, `proof/toolchain.txt`: both build ID `82419009...0351`). `zword types-load sqlite_O0.stripped.so sqlite_O0.debug`: `match`, 2,629 functions, 103 globals, 549 types, 15,324 variables; read 28 ms, whole call 313 ms (Windows release). Status `partial` for one reason: `struct sqlite3_api_routines` (85,205 bytes stored) exceeds the 64 KiB entry bound.

`proof/compare_dwarf.py` compares `zword annotations-export` with `llvm-dwarfdump --debug-info` (LLVM 18.1.3) of the unstripped library (`proof/compare.json`):

| | llvm-dwarfdump | zword | agree |
|---|---|---|---|
| functions with code (entry address and name) | 2,629 | 2,629 | 2,629 |
| parameter names, in order | 2,629 functions | | 2,629 |
| parameter types (C spelling, struct/union/enum keyword ignored) | 2,629 functions | | 2,629 |
| named struct and union definitions (size, member names, offsets, bitfield offsets and widths) | 232 | 231 | 231 |

The one difference is `struct sqlite3_api_routines`, not stored (bound above).

### Five functions before and after (sqlite, `proof/*.txt`)

| function | substitutions | field accesses that appeared |
|---|---|---|
| `sqlite3_column_count` | 7 | `pVm->nResColumn` |
| `sqlite3VdbeMemRelease` | 7 | `p->flags`, `p->szMalloc` |
| `sqlite3_errcode` | 13 | `db->mutex` (twice), `db->mallocFailed`, `db->errMask`, `db->errCode` |
| `pcache1Unpin` | 31 | `pCache->pGroup`, `pGroup->nMaxPage`, `pGroup->nPurgeable`, `pPage->pLruPrev`, `pPage->pLruNext`, `pPage->pLruNext->pLruPrev`, `pCache->nRecyclable` |
| `sqlite3BtreeGetPageSize` | 4 | `p->pBt->pageSize` |

`sqlite3BtreeGetPageSize` before: `return (uint64_t)*(uint32_t*)(*(uint64_t*)(*(uint64_t*)(rsp - 0x10) + 8) + 0x34);`; after: `return (uint64_t)p->pBt->pageSize;` under the header `int sqlite3BtreeGetPageSize(Btree *p) {`. Left as printed where not exact: `ppFirst = pGroup + 0x40;` (an address computation), `*(uint32_t*)(v3 + 0x34)` (`v3` is an untyped temporary). A parameter's spill to its home slot reads `p = p;` (register and slot share the name).

### PDB

Fixtures (clang 18 + lld-link; x64, x86, ARM64; C and C++) agree with `llvm-pdbutil` on every checked fact (the reader's tests). Matching third-party PE + PDB pairs exist on this machine (NVIDIA FrameView SDK, Steam's `SteamStreamingMicrophone.sys`, rustup's `cargo.exe`, `rustdoc.exe`, `rustc_driver` DLL; GUID and age match; reader 7 to 119 ms). Through zword: `types-load t64.exe t64.pdb` gives `match`; a PDB of another build gives `refused` with both GUIDs; `decompile t64.exe helper` (a name only the PDB has) gives `int __cdecl helper(int x, struct Node *n)`; `main` shows `g_root.callback = ...`, `g_root.color = 5`, `g_pair.a = ...`.

### Load time and peak memory (Windows release, one CPU, `proof/measure.py`)

Large DWARF: `big20.so` (sqlite gcc -O2 linked 20 times with prefixed symbols; 100 MB, `.debug_info` 29.0 MB: python3.12-sized), store already holding the binary's index. Large PDB: a generated 42 MB PDB (144,001 types, 36,001 functions, 36,025 globals; many times ntdll's type count) with its PE.

| | time | peak working set |
|---|---|---|
| reference: `callers`, warm, big20 store | 34 ms | 20 MB |
| `types-load big20.so --dry-run` (read, check, convert) | 0.82 to 1.61 s | 271 MB |
| `types-load big20.so` (31,700 signatures, 1,960 globals, 548 types; revision 20.3 MB) | 1.30 s | 404 MB |
| `types-load big.exe big.pdb --dry-run` | 1.79 to 1.83 s | 435 MB |
| `types-load big.exe big.pdb` (cut at the 56 MiB bound: all functions and globals, 63,215 of 144,001 types) | 3.29 s | 918 MB |
| `decompile` on the big20 store, new CLI process | 0.18 to 0.26 s | 81 MB |
| `decompile` on the big PDB store, new CLI process | 1.0 to 1.3 s | 265 MB |

Against `SPEED-GOAL.md` (load under 2 s for python3.12- or ntdll-sized debug info; at most reference + 32 MiB while loading): the python3.12-sized DWARF loads in 1.3 s (met); the 42 MB PDB in 3.3 s (not met; far larger than ntdll's). Peak memory is not met: 404 MB and 918 MB against about 52 MB. The cost is holding the input, the reader's whole model, the edits and the revision text at once; streaming the conversion into the revision writer is the fix. Before packing entries the DWARF load took 4.3 s and 1.8 GB.

A new CLI process on a store with a large import pays the annotation set's load (every one-call tool reads the set: 0.15 to 1 s). The MCP server caches the set and revalidates it with one file lookup per call.

### Fast gate against plain int8, same session

WSL, CPUs 0-5, `FAST_GHIDRA=0`, release builds from `git archive` under `~/zword-bench/b10-types-<commit>`: plain int8 `a59f15c7` at 08:07 (192.3 s) and this branch at `8af07b3a` (the merge of int8 plus the documentation commit; the code of the branch head) at 08:11 (224.0 s). Both `FAIL` with the same eight reasons (int8's own state against the batch-6 baseline: the macho gofmt `find_by_string` self-checks and the regressed-row count). `fast-gate/gate-compare-8af07b3a.txt` (the annotation track's `compare.py`):

- rows: 283 and 283; non-timing rows whose values or winner differ: **0**;
- facts: zword regressed 4/4, changed 532/532, competitor changed 0/0, other changed 71/71, missing 4/4, new 96/96: each set identical;
- tallies identical (zword 88, borer 15, tie 66, n/a 2); native replay passes identical (606/597, structured 413/392);
- sweep instructions -0.39% to -0.61% on all eight binaries (the sweep runs no code of this track);
- speed-job peak RSS: within +0.3 MiB on six binaries, ntdll +1.0 MiB, python3.12 -0.9 MiB: inside int8's own run-to-run spread (the annotation track measured 3.4 MiB, `annot-batch10/fast-gate/rssab.txt`).

### MCP session

`proof/mcp_session.py` drives `zword-mcp` over stdio on the DWARF fixture (`proof/mcp_session.txt`, Windows release, warm after the first `decompile`): `define_types` 6.3 ms (layout of `struct item`: 40 bytes, fields 0/8/16/32), `apply_type` signature 7.9 ms, `decompile` with the prototype 3.5 ms, `load_debug_info` dry run 2.2 ms and import 6.8 ms (the declared signature kept: `skipped_declared: 1`), `decompile` with `types: false` 2.8 ms (`types.applied: false`, stored header), `types` 1.2 ms, `remove_types` 7.7 ms. Every reply is under 3 KB.

### Tests

- Unit (cargo, release): `types::store`, `types::present` (exact members, nested access, arrays, globals, stack slots, non-matches unchanged, header, hostile lines), and the sub-agents' `types::c`, `types::layout`, `types::builtin` (36), `types::dwarf` (16: llvm-dwarfdump facts, every prefix, deep nesting, self-references, 6,000 mutations), `types::pdb` (14: llvm-pdbutil facts, every prefix, 4,000 mutations, crafted MSF faults).
- Integration (`tests/types.rs`): DWARF of the binary loaded and applied, line count unchanged, `--no-types` equals the stored text, a mismatched debug file refused then forced, removal restores the text; declared types laid out and a signature applied; a PDB matched by GUID and age, another PDB refused, names resolved.

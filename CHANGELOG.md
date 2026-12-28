# Changelog

The entries below are grouped by development batch for the `0.1.0` preview. The comparison batches used Borer v0.3.0 and the same eight input binaries. [Benchmark methods and selected results](docs/benchmark-results.md)

Older stores retain their saved artifacts and IDs. Sweep profiles v46 and v47 and semantic profile 36 can still change output before the first release. Pinned printed text and stored documents remain readable. Regeneration of an affected, unstored IR, SSA or HIR document can return `stale` when it would differ from the saved artifact. A new sweep uses the current analysis profile. The signed-comparison update resumed a previous ARM64 sweep with all 11 result pins matching and reopened the saved graph and semantic pages after input removal.

## [4.0.0]

Ultimate Suite — whole-program cross-layer lifting, solver-backed cleanup, compressed Apple asset decoding, JS source recovery, and four new clean-room analysis modules (`docs/CUTS_V4_ULTIMATE_SUITE_SPEC.md`).

### Added
- **Whole-program stripped struct & vtable synthesizer (`src/struct_synth.rs`):** `cuts struct-synth` and MCP `struct_synth` infer merged struct layouts and vtables across `.c` sources and native binaries with cross-call parameter propagation, explicit `_pad_0x...` gaps, and `synthesized_structs.h` export.
- **AST-level semantic patch diff (`src/semantic_diff.rs`):** `cuts semantic-diff` and MCP `semantic_diff` compare `.apk`/`.xapk`/`.dex`, `.NET`/IL2CPP, `.pyc`, `.js`/`.asar`, `.c`/source, and native binaries with security-sensitive change tags, `SEMANTIC_PATCH_DIFF.md`, and unified `changes.diff`.
- **`.wxapkg` mini-app unpacker (`src/wxapkg.rs`):** `cuts wxapkg-unpack` and MCP `wxapkg_inspect` unpack `0xBE..0xED` mini-app bundles (`app-config.json`, `game.json`, JS assets via `js_deobf_unpack`) while honestly reporting encrypted `V1MMWX` archives without decryption.
- **Deterministic equivalence harness generator (`src/harness_gen.rs`):** `cuts harness-gen --lang c|rust` emits self-contained C (`CMakeLists.txt`, `target_fn.c`, `verify_runner.c`) or Rust (`Cargo.toml`, `src/lib.rs`, `tests/vectors.rs`) functional-equivalence harnesses with 16 SplitMix64 vectors.
- **Cuts 4.0 · Ultimate Suite Studio (`src/studio_server.rs`):** expands the capability catalog to `28` rows and `16` filters (`struct`, `diff`, `miniapp`, `harness`).

### Changed
- **Cross-layer `ffi-stitch` (`src/ffi_stitcher.rs`):** adds `--app-only` and `--decompile-bodies`, expands container scanning from `12` to `64` DEX/`.so` entries, sorts resolved `register_natives_dynamic` / `static_jni_export` entries before applying `--limit`, and lifts matched native VAs into `stitched_implementations.c`.
- **Solver-backed `clean-emit` & automatic debug headers (`src/decompile/clean_code.rs`, `src/project_emitter.rs`):** wires `bv_solver` to prune `unsat` opaque branches (`opaque_branches_pruned`) and simplify verified MBA assignments, and auto-loads `pdb_dwarf_bridge` headers into `<out_dir>/include/` (`debug_types_auto_loaded`).
- **Compressed `Assets.car` pixel decoding (`src/apple_car_nib.rs`):** decodes `CELM`/`MLEC` renditions compressed with `LZFSE`, `LZVN`, `Zlib`, and `ASTC` into stride-aware PNG (`ARGB`/`BGRA`/`GA8`), keeping FairPlay `cryptid != 0` strictly reported as encrypted.
- **SourceMap recovery & Webpack 5 splitting (`src/js_deobf_unpack.rs`, `src/electron_kit.rs`):** recovers sanitized file trees from external `.js.map` and inline base64 `sourceMappingURL` data into `<out_dir>/sourcemap_src/`, splits `webpackChunk*.push` modules with import comments, and scans `.map` files during `electron-unpack`.

## [3.0.0]

Cross-layer stitching, desktop/Electron 1-touch unpacking, Apple `Assets.car`/`.nib` inspection, `.pdb`/DWARF v5 C header export, and pure-Rust MBA/bitvector solving (`docs/CUTS_V3_CROSS_LAYER_AND_SOLVER_SPEC.md`).

### Added
- `cuts ffi-stitch` / MCP `ffi_stitch` (`src/ffi_stitcher.rs`) unifying Android JNI (`ACC_NATIVE`, static `Java_*`, dynamic `RegisterNatives`), .NET `[DllImport]`, Node N-API, and Dart FFI.
- `cuts electron-unpack` (`src/electron_kit.rs`) and lifted 7z pack caps + `kArchiveProperties` handling in `src/desktop_installer.rs`.
- `cuts ipa-project-unpack` / MCP `apple_car_inspect` (`src/apple_car_nib.rs`) for `BOMStore` `Assets.car` and compiled `NIBArchive` (`.nib`) inspection.
- `cuts debug-types-export` / MCP `debug_types_export` (`src/pdb_dwarf_bridge.rs`) for MSF 7.0 `.pdb`, PE `RSDS`, and compressed DWARF v2–v5 headers.
- `cuts mba-simplify`, `cuts solve-guards`, and `ai-query` `solve`/`mba` verbs (`src/bv_solver.rs`, `src/ai_query.rs`) verified across 64 SplitMix64 vectors.
- Studio 3.0 synchronized 4-pane `VA ↔ AST` function selector (`#wb-sync-fn-select`) and `22` catalog rows / `12` filters.

### Changed
- IL2CPP post-pass idiom cleanup in `src/csharp_ast.rs`, Rust panic-registry crate SBOM recovery in `src/ai_model_inspect.rs`, and `is_go` guard in `src/go_resym.rs`.

## [2.0.0]

Clean-room open-source distillation update (`docs/CUTS_BIG_UPDATE_OSS_DISTILLATION_SPEC.md`).

### Added
- Surgical `ai-query`, JS `js-webcrack`, stripped Go `go-resym`, Flutter/Dart `flutter-audit`, UE4/5 `ue-sdk-dump`, Unity `il2cpp-dump`, Android `android-audit` & `dex-obf-audit`, AI/ML `model-inspect`, declarative `hex-struct`, `binsync-export`, read-only `trace-gen`, and 6-tier `check-rebuild`.
- Compact agent skill playbook (`integrations/cuts-agent-skill/SKILL.md`) and `tests/big_update_v2.rs`.

## Unreleased

### Added (Wave 7–8 Deep Decoders, Batch 26+ AArch64 Strict Soundness & Windows/FFI Hardening)
- **Flutter / Dart 2.17–3.7 `FullAOT` Clustered Snapshot & `ObjectPool` deserializer (`src/dart_aot.rs`, `src/dart_ast.rs`):** two-phase `ReadAlloc`/`ReadFill` binary stream decoder recovering real `Library`, `Class`, `PatchClass`, `Function`, `ClosureData`, `Code`, `OneByteString`/`TwoByteString`, and `ObjectPool` (`PP`: ARM64 `x27`, ARM32 `r5`) entries across VM and Isolate snapshots (32-bit compressed and 64-bit pointers), Dart `SPREG = x15` ARM64 prologues, `> 32 KiB` `add + ldr` pool loads, inline `[PP+0x...]` literal/callee annotations, and `dart:*` / `package:flutter/*` filtering under `--app-only`.
- **V8 10–13 Bytenode `.jsc` `SnapshotByteSource` deserializer (`src/js_vm.rs`):** tag-driven `SerializedCodeData` stream decoder (`kNewObject`, `kBackref`, `kReadOnlyHeapRef`, `kRootArray`, `kFixedRawData`, `kVariableRawData`, `kFixedRepeat`, `kVariableRepeat`, `SharedFunctionInfo`, `BytecodeArray`, and function-scoped `FixedArray` `ConstantPool` for 32-bit pointer-compressed and 64-bit snapshots) lifting Ignition bytecode with `status = "complete"` without `heuristic_fallback`.
- **Pure-Rust 4-stream 7z `BCJ2` & unencrypted Inno Setup 5.x/6.x stream extraction (`src/desktop_installer.rs`):** adaptive 258-context range-coded `BCJ2` (`[0x03, 0x03, 0x01, 0x1b]`) x86 `CALL`/`JMP`/`Jcc` filter, multi-stream `SevenZFolder` bind-pair DAG evaluation, and CRC32-chunked Inno Setup header + `zlb\x1a` / `lzm\x1a` / `raw\x1a` file extraction in RAM while keeping password-protected/encrypted archives `status = "partial"`; added `fuzz_desktop_installer` and `fuzz_aab_and_xamarin_blob` fuzz harnesses.
- **AArch64 decompiler strict-soundness upgrades (`src/decompile/calls.rs`, `src/decompile/xmm_results.rs`, `src/decompile/itanium_sig.rs`, `src/aarch64_intrinsic.rs`, `src/aarch64_simd_ir.rs`, `src/aarch64_pe_gaps_ir.rs`):** `Op::Select` (`fcsel`) scalar floating-point lane preservation; 128-bit SIMD vector load/extension return and ordered-float argument recovery; `arg.spare` floating-point call argument retention when `float_argument_upper_bound` proves callee consumption; constant-folded `.data.rel.ro` C++ vtable target symbol plumbing into Itanium signature analysis; Clang 64-bit `movn xD, #imm, lsl #32` + partial FPR suffix `vK..v7` `va_start` save-area recognition; expanded non-HFA Itanium C++ standard library type classification (`std::filesystem::path`, `std::locale`, `std::any`, `std::thread`, `std::future`, `std::promise`, `std::shared_mutex`, `std::basic_regex`, `std::span`, `std::bitset`, `std::error_code`); signed-saturating scalar/vector `SQABS` & `SQNEG`; and Armv8.5-A MTE `STG`/`STZG`/`ST2G`/`STZ2G` tag-store and zeroing semantics.
- **Windows ACL long-path hardening, `undocumented_unsafe_blocks = "deny"`, and multi-session soak verification:** canonicalized Windows paths (`\\?\`) before `icacls.exe` ACL checks across `store`, `decomp_store`, `batch_pack`, and `sweep`; filtered dotted 4-part file-version strings from IPv4 IOC extraction in `src/malware_triage.rs`; documented every OS/FFI `unsafe` block with `// SAFETY:` invariants and enabled `clippy::undocumented_unsafe_blocks = "deny"` workspace-wide; and added concurrent multi-session `onecall::Session` + cross-version store reopen durability tests.

### Added (Batch 30 AArch64 Soundness, Multi-Engine Game Wave 3, VM/Nuitka/ConfuserEx/Swift AST & 2-Way Studio Workbench)
- **AArch64 decompiler soundness (Batch 30):** constant `Terminator::IndirectJump` folding into direct jumps in SCCP; loop-joined `X30` and `SP` PAC authentication stripping across `Phi` nodes; exact bit-slice demanded-bits propagation across `Effect::Aarch64Float*` eliminating unused upper 64-bit `V8..V15` unknowns after calls; transitive coinductive `CallerIndex::aarch64_callers_ignore_float` (depth `<= 6`) proving `float_returns_nothing` and excusing non-written `FloatReturnNotRendered`; and balanced negative-stack Get-PC link-reader thunk resolution in CFG tracking and outlined code lifting.
- **Multi-Engine Game Extraction Wave 3 (`src/game_formats.rs`):** pure-Rust Godot `.gdc` (`GDSC` v11–v14 & v100) -> `.gd` decompiler (`cuts gdc-dump`, MCP `decompile_godot_gdc`, and automatic `.pck` lifting); Flash `.swf` `DoABC` (AVM2) -> ActionScript 3 `scripts/as3/*.as` decompiler and `DefineShape` (`2, 22, 32, 83`) -> `vectors/*.svg` vector exporter; Ren'Py `RPA-3.0`/`2.0` archive unpacker and `.rpyc` (`RENPY RPC2`) -> `.rpy` AST lifter (`cuts renpy-unpack`); Spine 2D binary `.skel` -> `.json` converter (`cuts spine-json`, MCP `convert_spine_skel`, and `cuts web-slim` integration); and GameMaker IFF `FORM` (`data.win`/`game.unx`/`game.droid`) asset unpacker + GML VM bytecode -> `.gml` decompiler (`cuts gamemaker-unpack`, MCP `inspect_gamemaker_form`).
- **De-obfuscation, .NET ConfuserEx, Nuitka & Apple Swift Reflection AST:** static VM bytecode dispatcher & indirect handler-table analyzer (`analyze_vm_dispatcher`) and Nuitka C-compiled Python module/constant inspector (`cuts nuitka-inspect`, MCP `inspect_nuitka_binary`) in `src/deobfuscate.rs`; ConfuserEx constant-XOR/`sizeof`/proxy-call post-lift deobfuscation pass in `src/csharp_ast.rs`; and idiomatic Swift `enum` case reconstruction (`indirect case` & associated values), `apple/swift/Protocols.swift` emission (`__swift5_proto`), and protocol conformance witness-table extensions (`__swift5_conform`) in `src/apple_bundle.rs`.
- **2-Way Interactive `cuts studio` Workbench & Windows PGO script:** upgraded `cuts studio` (`src/studio_server.rs`) with Light/Dark themes, full `VI`/`EN` bilingual UI, clickable symbol cross-references with Back/Forward navigation, persistent 2-way symbol renames and audit notes (`GET/POST /api/annotations` -> `diagnostics/studio-annotations.json`), zoomable 4-diagram Mermaid SVG inspector, CNSA 2.0 Post-Quantum readiness matrix, live Behavioral Twin request builder, and `--export-html <FILE>` offline `file:///` snapshot export; added `scripts/pgo-build.ps1` for Windows PowerShell `dist` and PGO builds.

### Added (Unity WebGL, IL2CPP v39 & HTML5 port kit)
- Transparent Brotli and Gzip decompression (`brotli-decompressor`) plus `UnityWebData1.0` container inspection, materialization (`ArtifactKind::UnityWebData`), and `cuts webgl-unpack` CLI support for `.wasm.br`, `.wasm.gz`, `.wasm.code.unityweb`, `.data.br`, `.data.gz`, and `.data.unityweb`.
- Raised WebAssembly module input cap from 64 MiB to 256 MiB (`wasm` and `wasm_store` snapshots, including compressed `.wasm` payloads) and raised Unity serialized asset cap to 256 MiB (512 MiB bundles).
- Unity 6000.3+ IL2CPP metadata v38–v39 support (`12`-byte `(offset, size, count)` headers and packed 30B method / 76B type / 36B image / 10B parameter & field records), WebGL `.wasm` method table recovery (`wasm_table_slot -> wasm_func_index` handling `i32.const`, `global.get`, and `wasm-ld` zero-initialized linear-memory gaps), C/JS-like WASM pseudocode lifting with resolved IL2CPP C# and WASM import callee names, and `--assembly` (`user` / DLL name) + `--types` filters in `cuts il2cpp-inspect` and MCP `recover_il2cpp_metadata`.
- Pure-Rust Unity asset extraction (`cuts unity-assets` and MCP `inspect_unity_assets`): `Texture2D` to RGBA8 PNG across uncompressed, Half/Float, DXT1/DXT5, BC4–BC7, ETC1/ETC2/EAC, PVRTC, ATC, ASTC 4x4..12x12, and Unity Crunch formats (`texture2ddecoder`); `Sprite` atlas slicing with `spritesheet.json`; `AudioClip` export (`.m4a`/`.ogg`/`.mp3`/`.wav` including FMOD `FSB5 FADPCM` -> `.wav`); `TextAsset`, `Font` (`.ttf`/`.otf`/`.ttc`/`.woff`/`.woff2`), and 3D `Mesh` (`.obj` + binary glTF 2.0 `.glb`).
- One-shot `cuts unity-html5-kit` CLI command and read-only MCP `inspect_unity_html5_kit` to auto-discover WebGL build files and export textures, cropped sprites, audio, text assets, fonts, meshes, scene hierarchy, filtered user assembly indices, and optional batch-decompiled gameplay pseudocode.

AArch64 ELF, on the libraries of the second application: a prologue that functions share moves their stack pointer as it does on the machine, and more jump tables are recovered and printed as `switch`. [Root causes, measurements and what remains](docs/dev-partial-handling-guide.md)

The C++ and C projects that `cpp-ast`, `reconstruct` and `pipeline` write show the decompiler's text for every function, filed under the class or namespace its symbol names, and no longer show code the decompiler did not produce.

The decompiled text calls a library's functions by their names, a C++ function by its qualified name, and states once what its `// assumes:` line says. Android's stack canary is left out as Darwin's is.

### Changed (generated C and C++ projects)
- `cpp-ast` decompiles every function by default (`--max-functions 0`; the limit was 128 on the command line and 2,048 in `pipeline`). Each function is filed under the scope its own symbol names: one header and one source per class or namespace, the functions outside any scope in `free_functions.hpp` and sources of 256 functions each, and a `README.md` that says how to read them. On the ARM64 `libc++_shared.so` of the second application all 2,172 functions have a body, 2,126 of them `complete`. The earlier output decompiled 128 functions, and 190 of its 234 sources had at most two lines.
- Each definition is the decompiler's whole text for the function, its declaration line included, with names demangled. The declaration line keeps the types the decompiler found, which the body's arithmetic and indexing are written for. `this` replaces the object's register only where the file proves that the function is a non-static member, on an ABI that passes the object in that register: by its symbol, a constructor, a destructor, a `const`, `volatile` or ref-qualified member, an assignment operator, `operator->` or a conversion function (C++ allows these only as non-static members); or a function in a vtable that RTTI or a symbol describes. The header declares each member with its symbol's parameter types (and a function template's return type), `virtual` for a slot of such a vtable, and `override` where the primary base's table holds another function in the same slot. On AArch64, where the convention fixes the register of a parameter, the declaration names it as the definition does (`at(unsigned long x1) const`).
- A scope is declared a class only when RTTI, a symbol's vtable, a member only a class can have (one of those above) or template arguments in its name prove it, and a namespace when its name is one (`std`, `__cxxabiv1`, an anonymous namespace). A class in such a namespace is declared inside it. Any other scope is written as a namespace with a note that the symbols do not say which it is. The earlier output made every scope a class and took the writer of an inferred vtable for a constructor.
- A function without a symbol in a vtable is `Class::slot_N`, or `vtable_<address>::slot_N` for a table no class describes: the name its calls show in `cuts decompile`. The STL's inline namespaces are collapsed and its string types spelled by their typedefs (`std::wstring`, `std::u16string_view`).
- `pipeline` writes the C++ files of each native library under `cpp/include/<library>/` and `cpp/src/<library>/`, so two libraries no longer overwrite each other's files.
- In the C project of `reconstruct` and `pipeline`, `functions.h` declares each function as its pseudocode does, after declarations of the `struct` types it names, in place of `uint64_t name(uint64_t arg0, ..., uint64_t arg3)`. Each function's text is read whole, page by page, where it was cut at 64 KiB.

### Changed (decompiled text)
- A PLT entry of a symbol the library itself exports is named after the symbol, as the stub of an import is (x86-64, i386 and AArch64 ELF; function index `function-index-v14-elf-plt-exports`, which rebuilds an index built before). Calls through it print the symbol's name, and `cpp-ast` leaves it out as it leaves out import stubs: 217 of the 2,172 functions of `libc++_shared.so` above were such entries, each a `sub_…` of one jump. The other 1,955 keep their status, 1,909 of them `complete`.
- A call of an Itanium C++ symbol prints it demangled: its qualified name without parameters, spelled as an identifier (`std::string::append`, `std::vector_int_std_allocator_int_::push_back`, `operator_new`, `Foo::operator_assign`). Overloads print alike, as in C++. A special name (a vtable, type information, a thunk that adjusts `this`) keeps its symbol. With the PLT names, the bodies of `libc++_shared.so` call a `sub_…` 2,250 times where they did 6,748 times.
- Under the use-types layer a call that the `// assumes:` line counts among the calls with inferred arguments is no longer also marked `/* arguments inferred */` (8,749 marks on `libc++_shared.so`); the call's provenance still says which calls had their argument count inferred. A system register read prints `__mrs_tpidr_el0()`, without the `.x8` of the register it writes, and a bit field of an 8- or 16-bit value prints with C's shift and mask (`(v >> 3) & 1`, `(uint8_t)(v >> 4)`) in place of `__extract8_1_at3(v)` (1,198 on `libc++_shared.so`).
- Android's stack canary, Bionic's guard at `tpidr_el0 + 0x28`, is folded as Darwin's is where every check of the function fails into a call of `__stack_chk_fail`: its copy in the frame, its checks, their calls and the reads of `tpidr_el0` that served them are left out, and the `// assumes:` line states `the stack canary at tpidr_el0+0x28 is intact`. Another C library may keep a thread-local variable in that word, so a check that fails into any other call folds nothing. On `libc++_shared.so` 324 functions state the assumption. The calls of `__stack_chk_fail` went from 1,114 to 283 and the reads of `tpidr_el0` from 373 to 49. Those 49 reads and 149 of the calls are in the 49 functions whose checks the rule does not recognise (one spills the thread pointer to the frame and reloads it), which keep their canary printed. The other 134 calls are in folded functions, on paths that reach the failure call after a call the analysis does not prove to be noreturn.
- A floating-point value left in `v0`..`v7` (`xmm0`..`xmm7`) at a call, jump or return in a block that cannot run, such as a folded check's call of `__stack_chk_fail`, is no value the text leaves out (use-types layer). Without this rule two functions of `libc++_shared.so`, `std::stold` among them, became `partial`.
- In `cuts decompile` the declaration line takes the parameter types of the function's C++ symbol only for the parameters its body does not use by their type. Where the body computes with, indexes or dereferences a parameter (`*(uint64_t*)(rdi + 8)`, which C would scale by the size of a class), the declaration keeps the decompiler's type and gives the symbol's as a comment (`uint64_t rdi /* Animal const* */`), and the parameter's row says `declaration_keeps`.
- Scorecard metrics version 5 counts `anonymous_callees`, the share of calls whose callee has no name, in the composite.

### Changed (AArch64 decompiler)
- On the 155 ARM64 libraries of the second application (165,710 functions) 9,094 functions are `partial` where 0.2.2 left 9,998, and none is `failed`. Compared function by function, 955 became `complete` and 51 became `partial`. Each of those 51 calls a shared prologue helper that moves the stack pointer, which 0.2.2 read as a call under the convention: its text named the stack slots after the call at the wrong offsets. The text now names them from the stack pointer the function was entered with. What keeps those functions `partial` is a reason 0.2.2 already gives elsewhere, in 50 of them a value left in V0 that may be a floating-point result.
- A leaf routine whose instructions move the stack pointer is recorded and read in place of its call (AArch64 ELF), as one that keeps it is. Neither the `bl` nor the `ret` reads or writes the stack pointer, so the instructions move the caller's as they would standing in place of the `bl`. A shared prologue (`mov x9, x30; bl H; mov x30, x9`, with `H` = `stp x20, x19, [sp, #-0x20]!; …; ret`) and its shared epilogue print as the caller's own saves and restores. This resolves the known issue of 0.2.2: of the 335 functions it counted, 265 are `complete`, and none of their texts calls such a helper. A call that stays a call to a routine that moves the stack pointer makes the function `partial` with the reason "call of an outlined routine is not read in place".
- A jump table is recovered when its bounds comparison is the last instruction of a routine the function calls just before the branch (`bl R; b.hi default`, where `R` is `sub w9, w8, #0x58; cmp w9, #0x3; ret`). Such a routine is up to 16 instructions that run straight to `ret` without writing X30, and it is read where it is called.
- A guard may branch to the dispatch and fall through to the default (`cmp w8, #N; b.ls dispatch`). The table is kept only when no other edge enters the dispatch.
- The analysis now accepts instructions its own decoder does not know: in a dispatch, when the lifter shows that the instruction continues at the next one and writes no register the dispatch still needs (`fadd s0, s8, s10`, `mul w8, w8, w9`); and between a comparison and its branch, when it writes neither the flags nor the compared register (`fmov s5, wzr`, `ldr x1, [x28, w2, sxtw #3]`).
- A row may be read through an `adr` that an earlier block set (the linker's `nop; adr` form of `adrp; add`). The table's page may come from an `adrp` earlier in the guard block or in a dominating block, completed by an `add` in the guard block. When a path leads from the guard block back to it without passing that `adrp`, the guard block may not write the register either: an `add` there would add again on the next pass.
- The index of a row read with a 64-bit register may be zero-extended in one of three ways: by its last write, when the lifter shows that it writes the W register or a value whose upper half is zero (`ror w8, w9, #1`, `and x9, x8, #0x7`); by an AND whose mask keeps every value the guard admits (`and x8, x8, #0xffffffff`); or by an AND that repeats the mask the guard took the selector with (`and w8, w22, #0xff; cmp w8, #0x4; b.hi …; and x8, x22, #0xff`).
- The decompiler prints a `switch` in three more cases: where the row address reads what the guard's selector was computed from (`sub x8, x22, #1; cmp x8, #6` with a row at `x22 + table - 1`), where it reads a narrower value that the selector extends (a byte compared at 32 bits and extended to 64 in the address), and where a loop keeps the table base. Each case is still evaluated from the table's bytes.

### Fixed
- `cuts unity-project` now sanitizes each dot-separated `MonoScript` namespace path segment to prevent Windows `os error 123` failures on generated `.cs.meta` paths, and accepts `UnityWebData1.0` (`.data`/`.br`/`.unityweb`) directly.
- A function the decompiler gave no text for got a made-up body in generated C projects (`return arg0 ^ arg1;`). It now gets a comment that says why, followed by its first instructions.
- Generated C projects ran the control-flow unflattening and MBA simplification passes on every function, and the MBA pass read a cast as a variable: `(uint64_t)&g_e14d8` became `uint64_t & g_e14d8`. The projects now keep the decompiler's text, and the pass no longer takes a parenthesized type name for an operand.
- An instruction of a dispatch that overwrote the row just loaded, or the target just computed, could leave the analysis reading the earlier value. Such a dispatch is now refused.
- When the guard block was the function's first block and one other block jumped back to it, what that block wrote was read as what the guard always receives: an index with its upper half cleared, or a copy of the selector. The caller enters the first block too, so the search through earlier blocks now stops there.

## 0.2.2

AArch64 ELF again, on the libraries of the second application: more calls that cannot return end their block, and code that LLVM's machine outliner moved out of its functions is read where it is called. [Root causes, measurements and what remains](docs/dev-partial-handling-guide.md)

### Changed
- On the 155 ARM64 libraries of the second application (165,710 functions) 9,998 functions are `partial` where 0.2.1 left 14,101, and none is `failed`. Compared function by function, 4,663 became `complete` and 560 became `partial`. Each of those 560 calls an outlined routine that 0.2.1 read as a function of the calling convention, so its text left out what the routine does to the registers, flags and frame of its caller, the arguments of the call after it among them. The text now shows that work and names the values it cannot derive, or says that a call of the routine is not read in place. With the application's 14 libraries above 3 MB and its inner library (755,989 functions in all), 41,068 functions are `partial` where 0.2.1 left 75,461.
- Code the machine outliner moved out of a function is read in place of its call (AArch64 ELF). A routine that is one run of instructions up to its `ret`, that names the link register nowhere and leaves the stack pointer as it is, does in its caller what those instructions would do in place of the `bl`; the decompiler reads them there, each at its own address, and assumes nothing. A comparison in a routine and the `b.ne` after its `bl` print as `if (x0 != x1)`.
- A routine is recorded (`outlined callee:` in the function graph) only when its own code shows that it is no function of the convention: it reads its caller's flags or a register the convention passes nothing in, writes a register the convention preserves, or leaves a value where the convention returns nothing. A getter, a setter and a wrapper stay calls. See "Outlined code" in `docs/pseudocode-semantics.md`.
- A routine that ends in a jump to a function is read before a call of that function, which may be another routine (at most eight one after another). The call then shows the arguments the routine set.
- The record of what callees preserve counts the registers the recorded routines name and the functions they jump on to, so a value kept in X9 over a call between two routines is followed.
- A routine with Advanced SIMD instructions (`cnt v0.8b, v0.8b; uaddlv h0, v0.8b`) is recorded and read in place as any other. The registers such an instruction reads and writes were not known before, and the routine stayed a call.
- A routine with a frame of its own (`str x30, [sp, #-0x10]!` … `ldr x30, [sp], #0x10`, then `ret` or `b`) and calls inside it is read in place when every instruction between the push and the pop leaves the saved link alone. Its calls are calls of the function, each returning to the instruction after it. A routine with a call that cannot return is not recorded.
- A routine with calls of its own is read in place only in a function that reaches it once, as the pipeline names a call by the address of its instruction. A call left to a recorded routine whose code writes memory or a register the convention preserves makes the function `partial` with the reason "call of an outlined routine is not read in place": 0.2.1 printed such a function as `complete` without that write.
- Under the use-types layer the stack pointer of an indirect jump may come to it through joins, as after a loop one turn of which pushes and pops: the jump is a tail call when every way into each join brings the entry value.
- An indirect jump at the end of a function without a frame is a tail call when a direct tail jump stands beside it. The direct jump made the stack pointer a variable after the function was built, and the indirect one was refused for not observing it.
- More calls that cannot return end their block. The traversal that looks for a return path in a callee covers 512 instructions in 128 blocks (256 in 64 before), which holds the routine every Rust panic ends in. A jump into the import stub of a function that does not return (`mov w0, #1; b exit@plt`) ends a path as a call of that function does.
- Names declared `noreturn` are recognised for the const members of libc++ (`std::__ndk1::__vector_base_common<true>::__throw_length_error() const`), for `std::rethrow_exception` and for CPython's `Py_FatalError` family. The name of an ELF import is read up to 128 bytes; at 64 the longest of those names were cut.
- A routine whose returns leave through an exception-return epilogue (`add sp, sp, x4` with a value it loaded, as in an `_Unwind_Resume` that is linked into the image without a name) does not return to its caller's frame. That proof ends a block only where the call site shows that nothing was meant to run after the call.
- A 0.2.2 build rebuilds the cached analyses of a store written by 0.2.1, as every version does.

### Known issues
- A call of a shared prologue helper that moves the stack pointer (`mov x1, x30; bl H; mov x30, x1`, where `H` is `stp x28, x27, [sp, #-0x60]!; …; ret`) is read as a call under the convention, which keeps the stack pointer. The stack slots the function uses after it print at the wrong offset (`sp + 0x58` for a slot at `sp - 8`), and the function stays `complete` under the `aapcs64` assumption its `// assumes:` line states, although the helper's own code contradicts it. 335 functions in 12 of the 155 libraries call such a helper, 271 of them `complete`. 0.2.1 reads them the same way.

## 0.2.1

AArch64 decompilation under the strict soundness rule: a function is `complete` only when everything it prints is proved from the binary. Batches 24 to 26 lower the share of `partial` functions without a `failed` one. [Root causes, measurements and what remains](docs/dev-partial-handling-guide.md)

### Changed
- On 45 Android ARM64 libraries (215,878 functions) Batch 26 leaves 16,094 functions `partial` where Batch 25 left 17,025, measured with the first three changes below. On the 155 ARM64 libraries of a second application (165,710 functions) all of them leave 14,101 where Batch 25 left 16,215. Compared function by function, none that was `complete` became `partial`.
- A variadic function with a stack protector keeps its `va_start` save area out of the parameters: the analysis reads the registers of `mrs`, `ccmp`, `udiv` and the other effects it had no answer for.
- The order of integer and floating-point parameters follows the Itanium C++ name when the body reads fewer registers than the name declares, where every layout the name allows (with and without `this`) gives the same order.
- A call to a function that cannot return ends its block on AArch64 ELF too: `.eh_frame` is read for the return column 30 and the data alignments -4 and -8, and a callee that no handler covers grounds the proof. The proof follows eight callees instead of two, the length of a Rust panic.
- Compressed AArch64 jump tables are recovered when up to three instructions that keep the flags stand between the bounds comparison and its branch, and when the `ADRP` of the table and its `ADD` are separated.
- GCC's AArch64 dispatch is recovered: the row is extended in the `ADD` (`add x1, x3, w1, sxtb #2`), signed rows carry the encodings `aarch64_pc_relative_i8_scaled4` and `aarch64_pc_relative_i16_scaled4`, and the index may be a `mov Xd, Xn` copy of the bounded register.
- A function with more than 128 warnings keeps its jump tables when every warning past the limit names a transfer (a noreturn call, an unresolved indirect call or branch, an interrupt). The marker then reads `additional warnings omitted after limit: each is a noreturn call, an unresolved indirect call or branch, or an interrupt or exception`.
- A 0.2.1 build rebuilds the cached analyses of a store written by 0.2.0, as every version does.
- The sources are formatted with `cargo fmt`.
## 0.2.0

The first update after the public `0.1.0` preview. It answers the outside tester's report, five community pull requests (#1, #3, #5, #8, #13) and nine issues (#2, #4, #6, #7, #9, #12, #14, #21, #28), removes the Windows setup blockers, and makes the pseudocode easier to read.

### Added
- Raw Cortex-M flash dumps (PR #5, with Teal Bauer): `cuts firmware inspect|select <flash.bin> --arch cortex-m --base <address>` reads the initial stack pointer and the Thumb reset vector from the vector table, and every halfword-aligned flash address decodes as Thumb without a sweep. A mapping that is refused names the value and the reason. See `docs/cli-reference.md`.
- Android and the BSDs (issue #6): Cuts Anything builds for `aarch64-linux-android`, FreeBSD and NetBSD, and runs on Unix systems other than Linux and macOS through portable POSIX calls where the Linux-only ones (prctl, `/proc`, cgroups, `O_PATH`) are absent. Continuous integration type-checks those three targets with warnings denied and runs the whole test suite on the portable paths.
- 32-bit Windows programs: import names, named calls through import thunks, and `fastcall` arguments read from the entry registers.
- A binary's own DWARF debug information loads on the first decompile; frame slots it describes are named, array elements included.
- Itanium C++ classes are recovered from statically linked MinGW programs, and Go function tables on Windows are kept through four more limits.
- C++ classes are recovered from 32-bit Windows programs, from MSVC RTTI and from MinGW typeinfo. Every reference is checked against the base relocations when the image has them. Tables the linker merged into an executable section are read too, and that model is `partial` with the reason.
- The command line's `decompile` takes the entry selectors of the MCP tool, and `find_function` lists the names its index does not cover.
- The Windows executables carry the project icon and version information.

### Changed
- Floating-point values are reported honestly (tester report, H1). System V x86-64 and AArch64 functions show their `float` and `double` results. A function with a floating-point argument or result that the text cannot show is `partial` and says why, instead of a complete `void` or integer-only answer. Register thunks, `va_start` save areas and calls of integer-only callees are proved free of hidden values and stay complete. On GNU tar 1,002 of 1,038 functions are complete (1,009 before, when the hidden values were not reported) and on Python 3.12 11,106 of 12,247 (11,478 before).
- A return value that no caller reads is no longer dropped in silence (tester report, H2): the text states that the value is not shown and how many call sites overwrite it.
- Applied types and imported names show in the text (issue #2). An applied type or prototype stays consistent with the pseudocode, the reply says whether it changed the text, struct members are named on indexed and address uses of a typed pointer, typed pointer steps print in elements, saved global names show on inferred globals, a duplicate imported name is kept with a suffix, and Ghidra namespaces are joined with one separator.
- More readable pseudocode: globals and byte tables are named by their data symbols, frame and stack slots are recovered and named (Microsoft x64 home space and cookie-protected frames included), a tail shared by both ways out of an `if` prints once, guard clauses join into one condition, calls are typed from documented declarations, and redundant casts on bit fields, shifts and narrow call results are gone. Against Ghidra 12.2 on the 105-function scorecard Cuts Anything now wins 65 functions, ties 22 and loses 17 (53, 18 and 33 before), with 352 fewer casts and 198 fewer lines; its 874 casts are fewer than Ghidra's 934.
- Stack objects print as local structures. A frame address given to a callee that is not one slot is declared as one local of a structure the function defines (`struct s_18740_1 local_208;`, `local_208.field_70 = v1;`, `&local_208`), sized by the callee's prototype where it declares a structure. Stores of 0 that span several fields print as a store to each, and 128-bit frame slots are `uint128_t` locals. See "Frame objects of several fields" in `docs/pseudocode-semantics.md`.
- PE x64: a frame that MSVC allocates through the stack probe (`mov eax, N; call __chkstk; sub rsp, rax`) is an ordinary fixed frame with named locals. The probe is recognised by its code, not its name, and a call with a constant size is not printed. `__security_check_cookie`, `__GSHandlerCheckCommon` and the `__GSHandlerCheck` handlers are named from the exception directory.
- Mach-O: a load of a `__got` entry bound to an import prints as the import's address with the entry's address after it (`&kCFAllocatorDefault /* 0x3e3e38, import pointer */`), Darwin's stack canary check folds like the one at `fs:0x28`, and loads of constant data in `__TEXT` fold to their constants.
- A global that only ever holds functions' addresses is declared `code_ptr_t` and stored to without a cast (`g_1400353a0 = sub_140005460;`).
- 15 more documented Core Foundation and IOKit declarations type their calls (`CFRetain`, `CFRelease`, `CFDataCreate`, `CFDictionaryCreateMutable`, `IOObjectRelease` and their neighbours).
- Mach-O sweeps and verification do less work (PR #3, with Antoine Bollengier), and PE sweeps are faster.
- Whole-binary decompilation does less work: at one worker a sweep executes 7% to 10% fewer instructions than 0.1.0 on GNU tar, Python 3.12 and an arm64 Mach-O, with the new readability rules included.
- `serde_json` is 1.0.157 (PR #1, with Teal Bauer).
- `SECURITY.md` names one security contact without conditions: GitHub's private vulnerability reporting for the repository (issue #21).
- `(x & y) + (x | y)` prints as `x + y` when both operations read the same two values of one width (PR #8 and issue #7, with M.H). New sweep plans carry the rule; existing plans keep their text.
- A 0.2.0 build reads a store written by 0.1.0 but rebuilds its cached analyses, because the package version is part of every cached artifact's name.
- macOS: the command line's `patch-write --out`, `interop-export --out` and `libsig-build --output` refuse an output directory that another local user can change (an access-control entry that grants a change, an owner other than you or root, group or other write access without the sticky bit, or a volume that is not local APFS), as the MCP `patch_write` already did. A refusal of an output directory by the macOS path trust check names the directory and its role (`generated output directory /path ...`) before the reason.
- MCP replies: a truncated `call_sites` list is marked in `callers`, `callees` and the call graph note, the HTTP body limit equals the stdio line limit, the reply budget is carried on the session, `cancel_sweep` waits for the job it cancelled, and the count of unmodeled instructions is always reported.

### Changed (Windows store and output folder check; see `docs/install.md`)
- Cuts Anything works in an ordinary folder of a stock Windows installation (issue #9 and PR #13, with James Alan Nguyen). Before, `cuts decompile` and every other command that writes stopped with `Windows path grants replacement rights to another principal` unless the store and every folder above it admitted only the user, SYSTEM, Administrators and TrustedInstaller. Windows itself grants `Authenticated Users` modify rights on the root of every drive but the system drive, so that refused most folders outside the user profile. Now a parent that another account can change is not a reason to refuse: Cuts Anything prints one note on standard error and goes on.
- The store folder, the state folder and an output folder Cuts Anything creates are created with an access list of the user, SYSTEM and Administrators that inherits nothing, so a grant on the drive root does not reach inside. A store folder that already holds files and whose own owner or access list lets another principal in is still refused, and so is a link anywhere in the path.
- A store folder swapped for another is refused. For a store with a parent that others can change, Cuts Anything records the folder's volume serial number and file ID in its state folder and requires the same folder on every later run; while it runs it holds the folder open, so Windows refuses to rename or delete it or a folder above it.
- New `--strict-path-trust` (`cuts`, `cuts-mcp`, `cuts-mcp setup`) and `CUTS_STRICT_PATH_TRUST=1` keep the earlier behaviour: any parent that an untrusted principal can change is refused. Use it on a computer that other people log on to; `SECURITY.md` states what the default leaves possible there. Programs the debugger launches are checked this way in every mode.
- A profile copied from another Windows installation no longer blocks Cuts Anything. An access list entry for an account-form SID (`S-1-5-21-...`) that maps to no account, on a computer in no domain and no Entra tenant, is ignored with one note on standard error: no logon there can hold that SID. Unresolved SIDs of other forms, any unresolved SID on a joined computer, and an untrusted owner are still refused.
- A refusal now names the exact folder, the SID with its account name (or "no account on this computer has this SID"), the rights it holds, and the commands that resolve it: removing the entry (`icacls /remove`, or a PowerShell line for a SID with no account, which `icacls` leaves in place), an owner-only folder for `--store` and `CUTS_STATE_DIR`, or the override. `cuts-mcp` prints it at start-up and `cuts-mcp setup` before it configures a client; an MCP client is told that the check failed and that the operator must fix it, in place of "local data I/O failed".
- New operator override: `cuts-mcp --trust-windows-sid <SID>` (repeatable, passed to workers, accepted by `setup`) and `CUTS_TRUST_WINDOWS_SIDS` for `cuts` and `cuts-mcp` treat exact SIDs as trusted principals. Broad groups are refused, the setting is fixed once at start-up and announced on standard error, and no MCP request can set it.

### Fixed
- `sweep-run` no longer ends with a stack overflow on a large Mach-O (issue #4): a region copy that returns to its own blocks stops, and the function is laid out without that layer. A sweep candidate whose analysis ends the process is recorded as failed with its reason, and the sweep goes on.
- A Windows sweep no longer slows down as it goes (issues #12 and #14). Before every claim it checked the access lists of every result file published so far, so the cost grew with the square of the number of functions. Each result file is now checked once per run; the results folder is still checked on every scan. On the test computer `sweep-export` of `shell32.dll` took 1,692 s with 0.1.0 and takes 18 s.
- PE exception directories are read in the loader's order, and a continuation ends where the next one starts.
- A PLT thunk and a lone `ret` report the status their text supports.
- An internal launch checklist is no longer in the tree, and the install guide and the architecture notes no longer link to it (issue #28).
- The HTTP listener closes an answered connection that then stays silent for 60 seconds in every case. A connection whose request was already waiting when the server first read, or whose request took longer than 10 seconds to answer, kept its place among the 64 until the client closed it.
- The HTTP listener no longer cuts an answer that takes more than 60 seconds to write. The idle limit counted from the first byte of an answer; it now counts silence, so a client that keeps reading receives the whole answer, and one that stops reading is still ended by the write limit.

## Unreleased

The private `e2ba425` distribution candidate qualified the Linux x64 and Windows x64 packages for selected install, upgrade, replay, Android JNI, and iOS entry workflows.

### Changed (security; see `SECURITY.md`)
- `cuts-mcp` has no default `--import-root`: without it every tool that takes a file path is refused (binary IDs still work). Files of the store are never inputs, also when the store sits inside the import root. `--import-root` is repeatable: a path inside any of the roots is admitted by the same rules, and a refusal names every root.
- The MCP debugger tools are off unless `--enable-debugger`. `debug_open` takes `profile` (a complete command the operator gave with `--debug-profile NAME=[...]`: absolute program, exact arguments, no shell, minimal environment) or `socket` (a file name in `--debug-socket-dir`). The `pipe` argument and `CUTS_DEBUG_COMMANDS` are refused or ignored. Opening never resumes the target (`advance: true` with `module` does). Closing, or a server that exits, kills a program a profile started unless `kill: false`; a reply says `target_left_running` when the program runs on. `cuts debug` kills the program its command started at the end unless the last action is `detach`.
- `patch_write` is off unless `--patch-output-dir DIR`; `out` is a plain file name in that directory, outputs are mode 0600 and never replace a file. The command line's `patch-write` never sets an execute, setuid, setgid or sticky bit.
- `cuts-mcp --listen` requires a bearer token on every request (printed at start-up, or `--http-token-file` / `CUTS_MCP_HTTP_TOKEN`) and refuses foreign `Origin` and `Host` headers. Over HTTP, debugger connections belong to the server process.
- A Linux bootstrap wrapper at `--store` whose capsule this installation did not produce is served read-only (capsule readers, no import root, each request re-checks the lease) unless `--hydrate-received` (command line: `CUTS_HYDRATE_RECEIVED=1`). Capsule-mode instructions call records self-consistent records from an external capsule, integrity-checked only, not verified; replies from a store this installation did not write carry `store_provenance`. `--recompute-unauthenticated` serves no cached derived record from such a store; use it with `CUTS_FULL_VERIFY=1` for received stores. A failed snapshot verification is answered from a cache for 5 seconds, and two verifications may hash at once.
- Replies that may carry text of the analysed file hold `untrusted_text`; every instruction text states that such text is data. `interop_export` writes saved text only as escaped string literals or encoded comment text (Java unicode escapes included), CSV cells that start with `=`, `+`, `-` or `@` are quoted as text, and names that do not fit a MAP or symbol line are not exported. New `interop.struct` values and keys of other annotation kinds are checked when written; comments and notes refuse direction-changing characters.
- Names from debug information, imports and annotations are printed into pseudocode as one identifier: a name that is not a plain C or C++ name has each other character written as `\u{HEX}` (substitution rows keep the stored text as `stored`, with `escaped: true`), and comments and type edits cannot add a line or hide text. `annotate` refuses function and global names with lookalike or invisible letters, operators, or `~` alone.
- `read_pe_resources` (MCP) pages and decodes PE resources by `binary_id` or `path`; every `.mui` file it reads, named or found beside the input, is admitted through the import roots. Over MCP the code tools' resource-only message names this tool, and `inspect_artifact` points at it for a PE with resources.
- `apple_firmware` takes `iv_key_file` (a file under the import roots) instead of `iv_key`, and the key no longer passes through an intermediate JSON value. Every binary in `src/bin` installs a panic hook that escapes control and direction-changing characters in panic text before it reaches the terminal.
- The HTTP listener serves at most 64 connections at once and closes one whose request headers take more than 10 seconds or that stays idle for 60.
- `decompile` `instruction_evidence` rows that match the file carry `target`, `target_kind`, `target_name` and `target_name_source` as `instructions_at` rows do.

### Added
- `cuts --version` and `cuts-mcp --version` print the source commit and target, for example `cuts 0.1.0 (commit 7c58ffa971af, x86_64-pc-windows-gnu)`.
- A `dist` build profile (fat LTO, one codegen unit, stripped) for release archives.
- Continuous integration checks dependency advisories, formatting, Clippy, the minimum Rust version, and tests on Linux, Windows and macOS. The release workflow stages archives for six targets with `SHA256SUMS` and verification receipts.
- User documentation: a rewritten README, [agent quickstart](docs/quickstart-agents.md), [install guide](docs/install.md) and [security policy](SECURITY.md).
- Kernelcaches: `cuts kernel`, `cuts kernel-sweep` and the `kernelcache` and `kernelcache_select_kext` MCP tools read IM4P, raw and fileset kernelcaches, list kexts, decode kernel fixups and name functions from sysent, Mach traps, MIG subsystems, OSMetaClass and vtables. One-call commands accept `--kext`.
- Dyld shared caches: `cuts dyld-cache` and the `dyld_cache` MCP tool read split caches with `.symbols` files, slide info v1-v5, cross-image stubs and calls, and ObjC tables. One-call commands accept `--image` (not together with `--kext`).
- Boot-chain firmware: `cuts firmware` and the `apple_firmware` MCP tool inspect iBoot, SecureROM, SEP, DeviceTree, trust caches and IM4M, infer a load base with evidence, and select images for analysis. Keybag IM4P payloads are decrypted only with a user-supplied IV and key.
- Apple platform: `cuts apple` and the `apple_platform` MCP tool read APFS OS volumes (sealed volumes, snapshots, firmlinks, decmpfs including LZVN and LZBITMAP), pbzx, xz, Apple Archive and AEA containers, and RTKit firmware. AEA profile 1 is decrypted only with a user-supplied key, after every segment is verified.
- Snapshot inputs now carry `.verify` records (version 2) next to `input*.bin` in the store.
- One-call answers say where a name comes from. `named_by` on the rows of `find_function` and `function_at` and on the `function` of a `decompile` answer lists the tables of the file that name the start (`symbol`, `pe_export`, `go_runtime_function`, `objc_metadata`, `swift_metadata`, `import_table`), so one call answers whether a PE function is exported. A name cuts inferred carries `name_inferred_from` wherever it is shown: in the brief `decompile` answer, on the rows of `callers`, `callees`, `xrefs` and `find_string` and on their subject; `import_thunk` marks a thunk named after its import there. Full `find_function` rows carry `evidence`.
- A `decompile` answer names the instructions whose semantics are not modeled: `decompilation.unmodeled_instructions` (the first four, address and disassembly) and `unmodeled_instruction_count`.
- A name spelled as pseudocode prints it (`main_gofmtMain`, `main___reporter__Write`) is found by every one-call tool; `find_function` answers with `match: "pseudocode_spelling"`.
- `callers` and `callees` list conditional branches that leave a function (`via: "conditional_branch"`), the way a function enters a block the compiler split out of it, beside calls and tail jumps; a row whose sites transfer in more than one way has `via_counts`, and `subject.fragment_of` names the function a split-off block belongs to.
- `cuts-mcp setup` prints the number of tools and the bytes of tool descriptions it configures, offers `--tools core`, and refuses a `--tools` list the server would refuse.
- Selecting an image of a dyld shared cache reports what the store holds and what the call copied: `image_selection.store_copy` over MCP, `cache_files`, `cache_bytes` and `imported_bytes` from `dyld-cache select`, and `select_copies_into_store` from `dyld-cache info`, which copies nothing.

### Changed
- ARM64 call analysis retains the guarded write in the documented `codesign` method and reports `partial` where the stored error value remains uncertain. The signed-comparison rules recover a direct signed comparison from the corresponding ARM64 addition flags. [Observed case](docs/benchmark-results.md#arm64e-conditional-store-regression) · [Matched results](docs/benchmark-results.md#matched-signed-comparison-builds)
- Updated the XML and P-256 dependencies to versions that resolve the reported RustSec advisories.
- DEX sweeps record a retry attempt for every method already processed in a batch, even when more than one method encounters a temporary error.
- Source snapshot reads on macOS use kernel flags to guard against final-component symbolic links and blocking special files. AEA key readers enforce byte limits while reading and accept raw 32-byte key files that happen to be valid UTF-8.
- Over MCP, `decompile` returns 32 KiB of pseudocode unless `max_bytes` asks for more (it was 256 KiB, more than MCP clients accept as one tool result), and the decompilations attached to one `callers`, `callees`, `xrefs` or `find_string` answer hold 48 KiB together unless `decompile_bytes` is given. Text that is left is named by `next_call`, the exact `decompile` call that returns it. The CLI default is unchanged.
- `cuts sweep-run --all` no longer holds its whole input in memory. The snapshot (up to 8 MiB) is hashed once and then read from the store a 4 KiB page at a time; every page is checked against the SHA-256 the verification recorded for it, and at most 1 MiB of pages per worker stays in memory. A snapshot that changes during a run now ends the run with an error that names the page and the cause, instead of the run finishing from the bytes it had loaded. The same holds for a page that is cut short or fails three reads. Nothing analyzed after the failed read is recorded, those functions stay pending for the next run, and the rows recorded before it were computed from verified bytes only.
- The tables a sweep reads from an image (function extents, PE unwind owners and exception scopes, import slots, the Go function table, the PE import index) are read once per run instead of once per worker. Callee summaries no longer keep a copy of each callee's code, and string literals are read from the verified input when asked for. A publication group is bounded at 1 MiB of staged packs as well as at four result batches. Result rows and artifact IDs are unchanged.

### Fixed
- The `apple_firmware` MCP tool no longer fails when the client leaves out `limit`.
- Kernelcache names keep their confidence and source in `name_inferred_from` and `name_confidence` instead of the demangled text, so name searches no longer match them (function index v4). A panic-string name is given only to the one function that prints it.
- Dyld shared caches: calls through the Objective-C selector stubs outside every image resolve to `objc_msgSend$<selector>`.
- Decrypting an iBoot-family or SEP payload reports `iv_verified: false` and a `first_block_unverified` warning, and load-base inference no longer keeps registers that a load pair, call or ARM32 load overwrote.
- The text check records an `else if` line's hidden statements from its own arm, and the memory operand of one read-modify-write instruction (such as `lock cmpxchg`) is printed as one read.

## Batch 4

In that batch, cuts won 171 rows and Borer won 38. The remaining 66 were ties or lacked a comparable result. Native replay passed 543 and 549 of 800 sampled functions over two seeds, against Borer's 450 and 435.

### Added
- Mach-O loader fixups: chained fixups, including arm64e authenticated and tagged pointers, are decoded and used to resolve pointers in Objective-C and Swift metadata.
- Objective-C and Swift metadata: classes, categories, protocols, selectors, method implementations, Swift types, protocols and conformances, and Swift symbol demangling. Methods get names from the metadata, and `objc_msgSend` calls print with their selectors. New `metadata` command and MCP tool.
- Switch statements recovered from jump tables, and indirect tail calls.
- Stub, delay-load and Go runtime transfers are resolved; PE tail-jump, thunk and funclet entries are discovered.

### Changed
- Stored reads no longer need the original input: graphs and pseudocode reopen from the store alone after the input snapshot is gone.
- Shorter output: tail jumps to known function starts print as tail calls, call arguments are joined, and resolver thunks stay jumps.
- AArch64: return-address signing pairs, exclusive load/store loops and Go register results are modelled.
- MCP: whole-function decompilation pages, cancellation of abandoned calls, and callers found through chained unwind records.

### Known regressions
- shell32: `find_function_by_name` answered in one call but with the wrong function in the gate.
- The AArch64 fixture export omits instruction evidence, so the fixture replay scores 0 of 3,936 vectors although all 97 functions decompile complete.

## Batch 3

Gate: cuts wins 151 rows, Borer 55, 68 tie or not comparable.

### Added
- Call targets named from the binary's own tables (imports, exports, symbols, Go runtime tables) and an MSVC demangler.
- Native replay: decompiled C is compiled and run against the original machine code on the real corpus.
- More dispatch tables recovered; AArch64 pointer authentication, atomics and division are lifted.

### Changed
- The structured emitter produces far fewer `goto`s and prints condensed C.
- Sweep storage uses columnar batch containers with derived graphs and documents and compact line encoding, which cut retained disk.
- Finished one-call answers are served by ID from memory.

### Known regressions (fixed in batch 4)
- Stored v47 graphs were re-derived from the input snapshot, so reads failed once the input was removed.

## Batch 2

Gate: cuts wins 108 rows, Borer 64, 52 tie or not comparable.

### Added
- One-call tools: `find-function`, `function-at`, `decompile`, `xrefs`, `callers`, `callees` and `find-string` (MCP: `find_function`, `function_at`, `decompile`, `xrefs`, `callers`, `callees`, `find_string`) answer from a file path in one call, from a cold store, with no sweep.
- Native decompiler pipeline: calling-convention tables, an embedded prototype database, HIR and pruned SSA, branch-condition recovery and C-like pseudocode with recovered calls (semantic profile 36, sweep profile v47).
- Sweep profile v46: function discovery at whole-binary scale, sealed plans and a code index.
- Sweep results published in batch containers with one group commit per batch.

### Changed
- Code reads stop at ciphertext; damaged Mach-O tails stay openable; allocations are bounded.
- Return values survive stack-cookie checks; registers set up for a call are shown.

## Batch 1

Gate: cuts wins 84 rows, Borer 131 (baseline before batch 1: 94 and 137).

### Added
- Task-shaped navigation: string index and search, function lookup by name or address, symbol tables, store catalog, and one-call `decompile-at`.
- x86-64 core lifter coverage (IR schema 32, sweep profile v45).
- In-engine run-to-completion sweeps (`sweep-run --all`) with isolated candidates, so one bad function cannot stop a sweep.
- Hostile-input and store-corruption harnesses. Encrypted and unparseable native images are reported as such.

### Changed
- Sweep failures are classified; navigation tools are hardened against hostile inputs and mislabelled states.

## Beta 3 (baseline)

The starting point: content-addressed store, CLI and MCP server with concurrent clients, native analysis and decompilation for x86-64, i386, AArch64 and ARM32, managed and bytecode decompilers (CIL, DEX, JVM, WebAssembly), Rust source indexing, and container support for ZIP, IPSW, IMG4, UDIF, HFS Plus, APFS, Mach-O universal binaries, filesets and dyld shared caches.

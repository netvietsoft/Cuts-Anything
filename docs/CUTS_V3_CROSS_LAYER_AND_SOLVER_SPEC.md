# Cuts Anything `v3.0.0` — Cross-Layer, Apple Assets, PDB/DWARF Bridge & Pure-Rust Solver Spec

*(Clean-room Apache-2.0 specification · `unsafe_code = "deny"` · `0` new external crates · `0` network calls in core · `0` DRM/auth bypass or password cracking.)*

## 1. Objectives (`V3-01 → V3-08`)

`cuts 3.0.0` deepens cross-layer analysis across desktop, mobile, native, and obfuscated targets while fixing four empirical rough edges surfaced during `v2.0.0` testing:

| ID | Priority | Module / Files | Deliverable |
| :--- | :---: | :--- | :--- |
| **`V3-01`** | **P0** | [desktop_installer.rs](../src/desktop_installer.rs), [electron_kit.rs](../src/electron_kit.rs) | Remove the `4,096` pack/folder cap in 7z header parsing (bound safely by `hdr.len()`), handle `kArchiveProperties` (`0x02`), avoid early return on missing NSIS header before streaming `7z` scanning, and add 1-touch `cuts electron-unpack` (`NSIS`/dir/`.app`/`.asar` → `package.json`, `asar_src/`, `js-webcrack` cleaned JS). |
| **`V3-02`** | **P0** | [csharp_ast.rs](../src/csharp_ast.rs) | Post-pass IL2CPP body polish eliminating residual `Mem.Read(this.<field>)`, mapping `Mem.Read(this + 0xHH)` via resolved field offsets, inlining `g_<va>` string literals, and rewriting `sub_<va>(` generic calls. |
| **`V3-03`** | **P0** | [ai_model_inspect.rs](../src/ai_model_inspect.rs), [go_resym.rs](../src/go_resym.rs) | Recover Rust crate SBOMs from panic `/cargo/registry/src/.../<crate>-<ver>/` and `/rustc/<sha>/` paths when `.dep-v0` is absent; skip Go `types[]` scanning when `status == "not_go_binary"`. |
| **`V3-04`** | **P0** | [ffi_stitcher.rs](../src/ffi_stitcher.rs) | Cross-layer stitcher (`cuts ffi-stitch`, MCP `ffi_stitch`) unifying Android `ACC_NATIVE` + static `Java_*` exports + dynamic `JNI_OnLoad` `RegisterNatives` tables (typed `JNIEnv*` C prototypes + entry preview), .NET `[DllImport]` ECMA-335 `ImplMap`, Node N-API (`napi_register_module_v1`), and Dart FFI markers. |
| **`V3-05`** | **P1** | [apple_car_nib.rs](../src/apple_car_nib.rs) | 1-touch Apple unpacker (`cuts ipa-project-unpack`, MCP `apple_car_inspect`): clean-room `BOMStore` (`Assets.car` `CARHEADER` + `CSIHeader` `MTSC` PNG/JPEG/PDF/SVG/BGRA→PNG extraction), compiled `NIBArchive` (`.nib`) UI class/key inspector, plus `Info.plist`, Entitlements, ObjC/Swift AST & `Package.swift` (FairPlay `cryptid != 0` strictly reported, never decrypted). |
| **`V3-06`** | **P1** | [pdb_dwarf_bridge.rs](../src/pdb_dwarf_bridge.rs) | Direct debug-info header exporter (`cuts debug-types-export`, MCP `debug_types_export`) bridging standalone `.pdb` (MSF 7.0), PE CodeView `RSDS` sidecar `.pdb`, and ELF/Mach-O DWARF v2–v5 (including `.zdebug_*` zlib and `SHF_COMPRESSED` zlib/zstd) into `recovered_types.h` and `recovered_functions.h`. |
| **`V3-07`** | **P2** | [bv_solver.rs](../src/bv_solver.rs), [ai_query.rs](../src/ai_query.rs) | Pure-Rust 1..=4 variable linear & degree-2 polynomial MBA simplifier (`cuts mba-simplify`, MCP `mba_simplify`) with 64-vector SplitMix64 verification, plus bounded bitvector constraint solver (`cuts solve-guards`, MCP `solve_guards`) combining fixed-bit/algebraic contradiction detection with guided WalkSAT/boundary probing (`ai-query "solve ..."`). |
| **`V3-08`** | **P1** | [studio_server.rs](../src/studio_server.rs) | `cuts studio 3.0`: real workspace `VA ↔ AST` function extraction into `SYNC_FUNCTIONS` with interactive `<select id="wb-sync-fn-select">` inside the 4-Pane Synchronized Explorer (`Disasm | SSA/HIR | Clean C/C++17 | Native AST`) and updated `Big Update 3.0` capability filters (`ffi`, `apple`, `solver`, `electron`). |

## 2. Safety & Verification Gates

- Every archive, header, and solver loop is strictly bounded (size caps, element caps, evaluation caps).
- Zero untrusted code execution; zero DRM/TLS/password bypasses; zero GPL/LGPL/AGPL code copied.
- Required gates: `cargo fmt --all -- --check`, `tests/v3_strategic_suite.rs` (`8/8`), `tests/big_update_v2.rs` (`16/16`), `cargo build --offline --release` (`cuts 3.0.0`), read-only corpus smoke tests, Playwright `file:///` Studio v3 QA (`0` console/page errors, `0` horizontal overflow), and `scripts/publication_check.py --no-gz` (`0` unresolved findings).

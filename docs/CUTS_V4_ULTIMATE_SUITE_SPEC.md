# Cuts Anything `v4.0.0` — Ultimate Suite Spec

*(Clean-room Apache-2.0 specification · `unsafe_code = "deny"` · `0` new external crates · `0` network calls in core · `0` DRM/auth bypass, password cracking, or offensive exploit generation.)*

## 1. Objectives (`V4-01 → V4-09`)

`cuts 4.0.0` completes whole-program cross-layer analysis, compressed Apple asset decoding, JS source recovery, stripped struct synthesis, semantic patch diffing, mini-app inspection, and deterministic equivalence harness generation — all built strictly offline in pure safe Rust.

| ID | Priority | Module / Files | Deliverable |
| :--- | :---: | :--- | :--- |
| **`V4-01`** | **P0** | `Cargo.toml`, `Cargo.lock`, `README.md`, `CHANGELOG.md`, `integrations/cuts-agent-skill/SKILL.md` | Bump package version `3.0.0 → 4.0.0`, synchronize `v2.0.0`/`v3.0.0`/`v4.0.0` documentation, and refresh the compact agent playbook (`< 8 KB`). |
| **`V4-02`** | **P0** | [src/ffi_stitcher.rs](../src/ffi_stitcher.rs) | Add `FfiStitchOptions` (`--app-only`, `--decompile-bodies`), expand DEX/`.so` scanning from `12 → 64`, filter known Ad/framework classes when `--app-only` is set, sort resolved `register_natives_dynamic` / `static_jni_export` entries ahead of unmatched declarations before applying `--limit`, and lift matched native VAs via `onecall::decompile` + `clean_c_function` into `stitched_implementations.c`. |
| **`V4-03`** | **P0** | [src/decompile/clean_code.rs](../src/decompile/clean_code.rs), [src/project_emitter.rs](../src/project_emitter.rs) | Wire `bv_solver` into `clean_code.rs` (`opaque_branches_pruned` metric, `unsat` branch elimination, verified MBA assignment simplification) and auto-load `pdb_dwarf_bridge` headers into `<out_dir>/include/` (`debug_types_auto_loaded` field) inside `project_emitter.rs`. |
| **`V4-04`** | **P1** | [src/apple_car_nib.rs](../src/apple_car_nib.rs) | Upgrade `CELM`/`MLEC` rendition pixel extraction to decompress `LZFSE` (`bvx2`/`bvx-`), `LZVN` (`bvxn`), `Zlib` (`0x78`), and `ASTC` (`texture2ddecoder::decode_astc`), encoding stride-aware `ARGB`/`BGRA` and `GA8` surfaces to PNG. FairPlay `cryptid != 0` remains strictly reported as encrypted. |
| **`V4-05`** | **P1** | [src/js_deobf_unpack.rs](../src/js_deobf_unpack.rs), [src/electron_kit.rs](../src/electron_kit.rs) | Recover original file trees from external `.js.map` and inline base64 `sourceMappingURL` SourceMaps into `<out_dir>/sourcemap_src/` with strict path sanitization, split Webpack 5 `webpackChunk*.push([[...], {...}])` modules with import comments, and scan `.map` files during `electron-unpack`. |
| **`V4-06`** | **P0** | [src/struct_synth.rs](../src/struct_synth.rs) | Whole-program stripped struct & vtable synthesizer (`cuts struct-synth`, MCP `struct_synth`) across `.c` sources and native binaries, propagating field accesses across callees, emitting explicit `_pad_0x...` gaps, and writing `synthesized_structs.h`. |
| **`V4-07`** | **P0** | [src/semantic_diff.rs](../src/semantic_diff.rs) | AST-level semantic patch differ (`cuts semantic-diff`, MCP `semantic_diff`) comparing `.apk`/`.xapk`/`.dex`, `.NET`/IL2CPP, `.pyc`, `.js`/`.asar`, `.c`/source, and native binaries with security-sensitive change tags, `SEMANTIC_PATCH_DIFF.md`, and unified `changes.diff`. |
| **`V4-08`** | **P1** | [src/wxapkg.rs](../src/wxapkg.rs) | Clean-room `.wxapkg` mini-app unpacker (`cuts wxapkg-unpack`, MCP `wxapkg_inspect`) parsing `0xBE..0xED` envelopes, `app-config.json` / `game.json`, and JS bundles (auto-routed through `js_deobf_unpack`). Encrypted `V1MMWX` packages are reported honestly as `"encrypted"` without decryption or bypass. |
| **`V4-09`** | **P1** | [src/harness_gen.rs](../src/harness_gen.rs), [src/lib.rs](../src/lib.rs), [src/main.rs](../src/main.rs), [src/bin/cuts-mcp.rs](../src/bin/cuts-mcp.rs), [src/studio_server.rs](../src/studio_server.rs) | Local deterministic functional-equivalence harness generator (`cuts harness-gen --lang c|rust`) with 16 SplitMix64 vectors (non-offensive verification only), CLI/MCP wiring, and **Cuts 4.0 · Ultimate Suite** Studio workbench (`28` capability catalog rows, `16` filters). |

## 2. Safety & Verification Gates

- Strict `Apache-2.0` clean-room implementation, `unsafe_code = "deny"`, zero new crates (`--offline`), zero network calls in core.
- Zero DRM decryption, zero TLS/auth bypass hooks, zero password cracking, zero offensive exploit generation.
- Every archive parser, AST walk, SourceMap extractor, and solver loop enforces strict size/count bounds and path traversal sanitization.
- Required gates: `cargo fmt --all -- --check`, `cargo test --offline --test v4_ultimate_suite --test v3_strategic_suite --test big_update_v2`, `cargo build --offline --release` (`cuts 4.0.0`), read-only corpus smoke tests, Playwright Studio v4 HTML QA (`0` console/page errors, `0` horizontal overflow), and `scripts/publication_check.py --no-gz` (`0` unresolved findings).

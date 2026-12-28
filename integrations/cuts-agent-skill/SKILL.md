---
name: cuts-re-agent
description: Compact CLI-first & MCP evidence-grounded reverse engineering playbook for Cuts Anything (`cuts 4.0.0`).
---

# Cuts Anything 4.0 — Compact Agent Playbook

Stay feature-scoped. Ground every claim in `va`, `file_offset`, `sha256`, or explicit `unknowns` from `EvidenceEnvelope`. Zero bypasses, zero DRM decryption, zero network calls in core, zero offensive exploit generation.

## Fast Routing Table (CLI & MCP)

| Task / Artifact | CLI Command | MCP Tool |
| :--- | :--- | :--- |
| Surgical single-question query (`<= 20` lines) | `cuts ai-query <bin> "explain\|origin\|guards\|vtable\|solve\|mba ..." --json` | `ai_query` |
| Cross-layer FFI / JNI `RegisterNatives` / P/Invoke / N-API | `cuts ffi-stitch <target> [--app-only] [--decompile-bodies] -o out_ffi --json` | `ffi_stitch` |
| Whole-program stripped struct & vtable synthesis | `cuts struct-synth <bin\|src> [--max-functions 48] -o out_structs --json` | `struct_synth` |
| AST-level semantic patch diff + security tags | `cuts semantic-diff <old> <new> -o out_diff --json` | `semantic_diff` |
| Mini-app `.wxapkg` unpack (`V1MMWX` reported encrypted) | `cuts wxapkg-unpack <pkg.wxapkg> -o out_wx --json` | `wxapkg_inspect` |
| Deterministic C/Rust equivalence harness (16 vectors) | `cuts harness-gen <bin\|src> --lang c\|rust -o out_harness --json` | — |
| 1-touch Electron NSIS/`.app`/`.asar` + SourceMap/Webpack | `cuts electron-unpack <setup.exe\|app.asar\|dir> -o out_el --json` | — |
| Apple `.ipa`/`.app` + `Assets.car` (LZFSE/LZVN/ASTC) + `.nib` | `cuts ipa-project-unpack <app.ipa\|Assets.car\|file.nib> -o out_ios --json` | `apple_car_inspect` |
| `.pdb` / `RSDS` / compressed `DWARF v5` C headers | `cuts debug-types-export <bin\|file.pdb> -o out_hdrs --json` | `debug_types_export` |
| Clean C99 emit (`bv_solver` pruning + auto debug headers) | `cuts clean-emit <bin> --style hand-written --with-report -o out_c` | — |
| Pure-Rust MBA simplifier (1–4 vars, verified) | `cuts mba-simplify "(x ^ y) + 2*(x & y)" --bits 64 --json` | `mba_simplify` |
| Pure-Rust bitvector guard solver | `cuts solve-guards "(x ^ 0xdead) == 0x1234" --bits 64 --json` | `solve_guards` |
| JS bundle unpack, SourceMap tree & Webpack 5 split | `cuts js-webcrack <bundle.js> -o out_js --json` | `js_webcrack` |
| Stripped Go `pclntab`, `buildinfo`, `rtype` | `cuts go-resym <bin> --limit 256 --json` | `go_resym` |
| Flutter / Dart AOT & MASVS TLS inventory | `cuts flutter-audit <apk\|xapk\|so> --json` | `flutter_audit` |
| UE4/5 `FNamePool` scan & C++ SDK headers | `cuts ue-sdk-dump <exe\|pak\|utoc> -o out_sdk --json` | `ue_sdk_dump` |
| Unity IL2CPP `script.json` + `il2cpp.h` + `dump.cs` | `cuts il2cpp-dump <apk\|xapk\|so> [--metadata <dat>] -o out_il2cpp` | — |
| Android APK/XAPK/ART decompile & taint | `cuts dex-java <app.xapk> --app-only --mapping map.txt --normalize-names` | — |
| Android privacy/vuln API-chain & obf audit | `cuts android-audit <app.xapk> --json` / `cuts dex-obf-audit <app> --json` | `android_audit` / `dex_obf_audit` |
| .NET CIL / Single-File / NativeAOT / IL2CPP | `cuts csharp-ast <target> --class <Name>` | — |
| Python `.pyc` (3.6-3.14) & PyInstaller AST | `cuts python-ast <app.exe\|mod.pyc> -o out_py --json` | — |
| AI models (`GGUF`, `safetensors`, `TFLite`, Pickle) & Rust SBOM | `cuts model-inspect <file\|rust_bin> --json` | `model_inspect` |
| Declarative hex struct / BinSync TOML | `cuts hex-struct <bin> <schema.json> --json` / `cuts binsync-export <in> -o dir` | — |
| Read-only diagnostic trace script | `cuts trace-gen <bin\|apk> --format frida-log -o trace.js` | — |
| 6-tier rebuild proof & deterministic game tape | `cuts check-rebuild <orig> --rebuilt <dir> --why --json` | — |
| Interactive 4-pane Studio 4.0 workbench | `cuts studio <workspace_dir> --export-html studio.html` | — |

## Workflow Discipline

1. **Stitch & diff before guessing:** Run `ffi-stitch`, `struct-synth`, `semantic-diff`, `electron-unpack`, or `debug-types-export` before manual disassembly.
2. **Verify algebraic rewrites:** `mba-simplify` checks 64 deterministic vectors; `solve-guards` never claims `sat` unless all clauses evaluate true; `clean-emit` reports `opaque_branches_pruned`.
3. **Read-only & offline:** Never decrypt FairPlay or `V1MMWX`, bypass TLS/root checks, crack passwords, or generate exploits.

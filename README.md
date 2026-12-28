<p align="center">
  <img src="docs/assets/cuts-anything-banner.png" alt="Cuts Anything" width="560">
</p>

<p align="center">
  <strong>The reverse engineering engine built for AI agents.</strong><br>
  Decompile whole binaries in seconds. Every answer is backed by the original bytes.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-blue"></a>
  <img alt="Written in Rust" src="https://img.shields.io/badge/written%20in-Rust-orange">
  <img alt="MCP server" src="https://img.shields.io/badge/MCP-native-black">
  <img alt="Platforms" src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#use-it-from-your-agent">Agents</a> ·
  <a href="#use-it-from-the-terminal">Terminal</a> ·
  <a href="#what-it-reads">Formats</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="docs/huong-dan-su-dung.md">Tiếng Việt</a>
</p>

---

Cuts Anything reads executables, libraries, firmware and app packages. It finds their functions, follows every reference and decompiles machine code to clean, typed C. Point your agent at a binary and ask what it does. You get the function, its callers, its pseudocode and the evidence behind each answer, all in one call.

It ships as two binaries with no runtime to install: `cuts` for the terminal and scripts, and `cuts-mcp`, an MCP server that many agents can share at once.

## Why Cuts Anything

**⚡ Whole-binary speed.** Cuts Anything decompiles every function in a 12,000-function binary in under 7 seconds. Across five real-world binaries it turned 34,063 functions into pseudocode in 18 seconds, and not one failed.

**🧠 Built for agents from day one.** MCP is native here, not bolted on. Agents get one-call tools for find, decompile, callers, strings and diffs. Answers are compact and come back in pages, so even huge functions fit a model's context. Many agents can share one server, and an interrupted sweep picks up where it stopped.

**🔍 Answers you can trust.** Every answer says what was read directly from the file and what was inferred. Each function carries an explicit `complete` or `partial` status, and pseudocode cites the original instructions. On every gate run, more than 300 decompiled functions are recompiled and executed against the original binaries.

**📖 Pseudocode people actually read.** Measured function by function against Ghidra 12.2, Cuts Anything's output wins **53 to 33**, with 18 ties. It has 35% fewer `goto`s, 78% fewer unknown values and no `DAT_` placeholder names. It names imports, strings and globals, prints recovered struct definitions, and infers `void` returns.

**📦 Goes where the code lives.** Cuts Anything works inside IPSWs, kernelcaches, dyld shared caches, APKs, IPAs, disk images and console packages. It keeps each piece's original coordinates, so every answer points back to the exact bytes.

**🦀 One Rust binary.** No JVM, no Python and no project setup. Run it on Linux, macOS or Windows, on a laptop, in CI or in a container.

**🛡️ Integrated DFIR, Malware Triage & CTI Suite (v0.3.x).** Includes one-shot `malware-triage` with pure-Rust Shannon entropy, hashes (`MD5`/`SHA-1`/`SHA-256`/`imphash`/Rich/`TLSH`), Authenticode, IOC extraction, offline `.cuts-ioc` lookup (CC BY 4.0 attribution), and **OASIS STIX 2.1** bundle export; in-RAM password-protected ZIP handling (`--zip-password`); `api-hash-resolve`; `string-decode`; `yara-scan`; `capa-map` (MITRE ATT&CK); `dropper-triage`; `auto-unpack`; `config-extract`; `sim-index`/`sim-match`; clean-room `mem-triage` (`MDMP` & ELF Core); `taint-audit`; `uefi-triage`; `iot-fs`; and `deobfuscate --dse`.

**🔧 Safe-Rust Binary Builder, Authenticode & Clean Emitter (`Delta-1..3`).** Adds non-destructive `pe-add-section` (`--shift-headers`, overlay preservation), `pe-add-import` (`.cuts_imp`, clears Bound Import), `pe-rebuild-iat` (RAM-dump unmapping fix + OEP), offline pure-Rust `authenticode-inspect`/`verify`/`sign` (`p256` + `sha2` + clean-room DER/RSA, zero OpenSSL), `elf-add-needed`, `macho-add-dylib`, and the 7-pass `clean-emit --style hand-written --with-report` C99 project generator with automated `readability_report.json` KPIs.

**🚀 Tier-0 Pro Engine & Compiler-Verified Fidelity (`Wave 4.1..4.4`).** Adds branch-safe DSE, behavioral CRT startup filtering & `user_main` locating (`--include-crt`), whole-program struct/global/signature hoisting, OS/container fingerprinting (`IMAGE_DOS_HEADER`, `Vec<T>`, `std::string`), in-process `ra_ap_parser` Rust 2024 & `gcc -std=c99 -fsyntax-only` syntax gates (`--verify-compile` / `--verify-syntax`), FH4/LSDA `try/catch` folding, C++ `this`-adjustor thunks, `async/await` un-lowering, Windows `.sys` driver IOCTL/BYOVD auditing (`win-driver-audit`), semantic 1-Day patch & game-offset diffing (`patch-audit`), bounded pure-Rust E-graph MBA devirtualization (`vm-devirt`), backward crash slicing (`crash-slice`), and Studio Workbench v0.4 (`cuts-studio-v04.html`).

**🎮 Split-APK, IL2CPP v30, FlatBuffers & Native HIR-to-Rust (`Wave 5.1..5.4`).** Adds in-RAM virtual split-package merging (`xapk-inspect` for `.xapk`/`.apks`/`.aab`), disguised & index-shifted IL2CPP metadata recovery plus chunked ARM32/ARM64/PE `CodeGenModule` VA resolution (`il2cpp-recover`), ELF ARM32/Thumb-2 entry-mode inference with C99 `CutsJniEnv` synthesis, schema-less Google FlatBuffers decoding (`flatbuffers-recover` -> `.fbs` + JSON), Unity Addressables binary catalog decoding (`unity-addressables`), `SharedLayout_<N>` whole-program struct deduplication, native HIR-to-Rust lifting (`native_body_ratio`), `--app-only` filtering on `dex-java`/`kotlin-ast`, four read-only MCP tools (`inspect_split_apk`, `recover_il2cpp_container`, `recover_flatbuffers_schema`, `inspect_unity_addressables`), and Studio Workbench v0.5 (15 tabs, bilingual VI/EN, Light/Dark).

**🧩 Hand-Written IL2CPP C# AST & Full ARM32/Thumb-2/VFPv3 IR (`Wave 6.1..6.4`).** Decodes `Il2CppMetadataRegistration` (`Il2CppType`, properties, enum constants, interfaces, `fieldOffsets`), emits `interface`/`enum`/`struct`/`sealed`/`abstract` C# with auto-property folding (`--no-fold-properties` to disable) and structural syntax verification (`--verify-syntax`), eliminates nested C signatures and raw `arm_r*` register leaks, adds `O(1)` call/string maps, and lifts ARM32/Thumb-2/VFPv3 instructions (`movw`/`movt`, `mla`/`mls`/`sdiv`/`udiv`, `ubfx`/`sbfx`/`bfi`/`rbit`, `ldrd`/`strd`/`ldrb`/`strb`, `vldr`/`vstr`/`vmrs`/`vmov`/`vabs`/`vneg`, multi-slot `IT` guards).

**📱 Desktop Installers, Node Single-Exe & Mobile Super-Apps (`Wave 7.1..8.4`).** Adds read-only in-RAM unpacking for desktop installers (`installer-unpack`: `NSIS-3`, pure-Rust `7z` Copy/LZMA/LZMA2+BCJ x86, Squirrel `.nupkg`, Inno banner), Node single-executable runtimes (`node-pkg-unpack`: Vercel `pkg`, Node 20+ SEA, Bun standalone, Deno compile), V8 `.jsc` Ignition header/opcode decoding, `asar-extract` (filtering `monaco-editor` bloat by default), ES6 template URL normalization, Google Play `.aab` Protobuf decoding (`aapt.pb.XmlNode` & `aapt.pb.ResourceTable`), fast early-filtered multi-DEX `kotlin-ast --app-only`, Flutter/Dart 3.x `FullAOT` chunked `ObjectPool` scanning (`dart-ast --app-only`), direct `.xapk`/`.apks`/`.aab` Hermes `v84–v96` loading with literal buffer decoding (`hermes-dump --app-only`), Xamarin/MAUI `XABA`/`XALZ` LZ4 unpacking (`xamarin-unpack`), transparent `\x7fKOM` `.so` decompression inside `VirtualSplitContainer`, mobile protector/store-stub/on-device-AI auditing (`PairIP`, `DexGuard`, `SecNeo`, `LIAPP`, `SQLCipher`, `MMKV`, `.tflite`/`.onnx`/`.mnn`), four read-only MCP tools (`inspect_desktop_installer`, `inspect_node_single_exe`, `inspect_aab_bundle`, `audit_mobile_protectors`), and Studio Workbench v0.8 (17 tabs, bilingual VI/EN, Light/Dark).

**🏁 Field Perfection & Tier-0+ Endgame (`Wave 9.1..10.5`, `v1.0.0`).** Adds `RelocOverlay` (`DT_RELA`/`DT_REL`/`DT_RELR`/`APS2`) and `.rodata` `PF_R|PF_X` `fieldOffsets` recovery for Unity `v27`/`v31` & Unity 6 **`v39`**, single-APK `csharp-ast` routing, metadata encryption classification with loader xref scanning (`GMEV`/high-entropy), streaming `ZipArchive<File>` multi-DEX `kotlin-ast` (`std::thread::scope`, removing the 8,192-entry cap), single-APK `xapk-inspect`, pre-Authenticode PE `.rsrc` `7z`/`GZ` & sliced ZIP/zlib overlay scanning, pure-Rust `BCJ2` 4-stream + `BZip2` + `NSIS-3` solid/non-solid + Inno Setup `zlb\x1a` CRC32 chunk decoding, streaming OLE2 v3/v4 `.msi` + `MSCF` Cabinet (`MSZIP`/`LZX`) + WiX Burn (`.wixburn`) inspection (`msi-inspect`, `cab-unpack`), `RAR4`/`RAR5`/SFX listing (`rar-list`, honest `encrypted` status without cracking), Dart `2.17–3.7` clustered CID decoding, Cocos2d-x `CCZ!`/`CCZp` unpacking (`ccz-unpack`), atomic Live 2-Way C Retype (`retype` + `POST /api/retype` `< 150 ms` diff), 5-pass Apple Swift AST lifting with ARC elision, `async`/`throws` folding & `verify_swift_source` (`swift-ast`), C++ polymorphic `vtable` devirtualization & 6 STL container layouts (`shared_ptr`/`weak_ptr`/`unique_ptr`/`optional`/`variant`/`unordered_map`/`function`/`span`), concolic VM tracer options on `vm-devirt`, isolated pure-Rust `DalvikSandboxVm` string decryption (`dex-decrypt-strings`), 6 new MCP tools, 5 new fuzz targets, and **Cuts Studio v1.0** (Live C Retype modal, Swift AST & Archive Matrix views, bilingual VI/EN, Light/Dark).

**⚡ Cuts v2.0 Big Update & Complete IoT / Embedded MCU / Robotics Firmware Suite (`v1.3.0`).**
- **v2.0 Cross-Platform RE Upgrades**: Chromium/Electron DataPack `.pak` v4/v5 unpacker (`pak-unpack`), JavaScript/Webpack/Browserify deobfuscator (`js-deobf`), Flash SWF ActionScript 3 AVM2 ABC lifter (`swf-as3`), bounded pure-Rust symbolic execution (`symexec`), ImHex-style `.hexpat` binary template evaluator (`hexpat-eval`), Frida/C++/Zygisk hook generator (`hook-gen`), BinSync/AI-RE collaborative knowledge-pack sync (`binsync-export`/`import`), REA Markdown/JSON dossier generator (`rea-dossier`), and `.cutsproj` single-file project bundles.
- **ESP-IDF / Xtensa / RISC-V / ARM Cortex-M / AVR / Intel 8051 MCU Decompiler**: full **10-chip Espressif** (`ESP32`/`S2`/`S3`/`C2`/`C3`/`C5`/`C6`/`H2`/`P4`/`S31`) firmware image (`0xE9`) parser & bootloader splitter (`0x0`/`0x1000`/`0x2000`), XOR+SHA-256 verifier, in-place string patcher (`esp-patch`), ELF32 reconstructor (`esp-inspect --to-elf`), **Xtensa LX7 `salt`/`saltu`, `-mlongcalls`, jump tables, zero-overhead loops, `bf`/`bt` FP compare/convert & ESP32-S3 PIE (`ee.*`) lifting**, **ESP32/S3 Mask ROM (`esp32s3.rom.*.ld`) + whole-image SDK auto-namer (`esp_symbols`)**, **native Rust `g_42xxxxxx` DROM/ROM/SVD literal inliner & `std::string` SSO folder**, **ARM Cortex-M Auto-Base & Vector Table loader**, **1-shot `mcu-reconstruct`** (`--filter`, `--call-depth`, `--extract-web-ui`, ELF32 + C++ + SVD + PlatformIO), Intel HEX/S-Record/UF2 converter (`hex-convert`), CMSIS-SVD annotator (`svd-apply`), and **Intel 8051 / MCS-51** disassembler & C lifter (`mcs51-decompile`).
- **2-Way IoT Modding, 154-Board Xiaozhi Matrix, Edge-AI & Robotics Firmware RE**: 17 open-source IoT stack fingerprinter + 154-board Xiaozhi v2.5+ (`AfeAudioEngine`/`LiteAudioEngine`, `MQTT+UDP`, `glyph-push`) classifier + PlatformIO scaffolder (`iot-profile`), **Edge-AI / RL Policy weight extractor (`mcu-nn-extract` — TFLite Micro `TFL3` & static C `float32`/`int8` PPO/MLP policy weights + `recovered_policy_loader.py`)**, **Humanoid & Robotics firmware profiler & CRC binary packet dissector (`robotics-inspect`, `robotics-packet` — Dynamixel Protocol 2.0 CRC-16 + XL330/XM430 Control Table, MAVLink v1/v2 CRC-16, CRSF/ELRS 16-ch RC CRC-8, CAN/FOC, PWM servos, IMU/ToF sensors, Dual-Core FreeRTOS control loops)**, MicroPython `.mpy` v5/v6 decompiler (`mpy-decompile`), **2-way LVGL v8/v9 binary image ↔ PNG & Xiaozhi `cbin_font` PNG Glyph Atlas rasterizer** (`lvgl-decode`, `lvgl-encode`), **2-way `esp_mmap_assets`** (`esp-assets`, `esp-assets-pack`), **2-way LittleFS v2** (`littlefs-unpack`, `littlefs-pack`), SPIFFS (`spiffs-unpack`), **ESP-IDF `nvs.bin` editor** (`esp-nvs-edit`), ESP-SR `srmodels.bin` inspector (`esp-sr-inspect`), **lossless 2-way Xiaozhi `.p3` ↔ RFC 7845 `.opus`** (`p3-audio`, `p3-pack`), pure-Rust **SquashFS v4 (`none`/`gzip`/`zstd`/`xz`/`lzma`/`lz4`) + JFFS2 + UBIFS DENT/DATA + CramFS + FAT12/16/32 + U-Boot `uImage`/FIT + CrAU OTA** (`iot-fs`), semantic firmware diff (`fw-diff`), safe developer Hardware Bridge (`hw-probe`, `hw-dump`, `hw-flash`), and the interactive **Studio IoT / Robotics Workbench** tab (`GET /api/iot`, 21 tabs total).

**🏆 v1.4.0 Deep RE & v2.0.0 "99% Endgame" Suite (`P1 → P8`).**
- **P1 — Cross-Arch `libsig` (`Xtensa`, `RISC-V32`, `ARM32-Thumb`)**: ELF32 relocation bit-masking (`R_XTENSA_SLOT0_OP`/`l32r`, `R_RISCV_CALL`/`HI20`/`LO12`/`JAL`/`RVC`, `R_ARM_CALL`/`THM_CALL`/`MOVW`/`MOVT`), recursive SDK packer (`cuts libsig-pack-sdk`), stringless structural SDK recognizers (`cJSON_Is*`, `cJSON_GetObjectItem`, `std_string_dtor`), and `--libsig` matching inside `mcu-reconstruct`.
- **P2 — Full RISC-V32 / ARM Cortex-M Parity, DROM Vtables & Xtensa MAC16**: RISC-V32 (`auipc+addi`/`lui+addi`/`jal`/`c.jal`) and ARM Cortex-M (`LDR [PC, #imm]` + Thumb-2 `BL`) PC-relative string + call-graph parity, DROM C++ vtable recovery (`RecoveredVtable`), and Xtensa MAC16 IR lifting (`ldinc`/`lddec`/`umul`/`mula`/`muls`).
- **P3 — GCC `libstdc++` RAII, MCU `struct` Recovery & Compilable C++17 Gate**: GCC `__cxx11::basic_string` / `ESP_LOGE/W/I/D` / FreeRTOS `portMAX_DELAY` lifting, `this->m_u32_XX` MCU `struct` recovery, and compilable C++17 MCU emitter (`include/mcu_sdk_shims.hpp`, `src/reconstructed_firmware.cpp`, `CMakeLists.txt`) verified with host `clang++ -std=c++17 -fsyntax-only` (`mcu-reconstruct --verify-compile`).
- **P4 — Deepened Static Analysis Core**: `symexec` (symbolic stack slots `BTreeMap<i64, String>`, MBA simplification, compound `&&` interval witnesses, raw ESP32 routing), `js-deobf` (pure-Rust `parseInt` IIFE rotation solver, RC4 string-array decoder, CFF `split("|")` unrolling, `--unpack-dir` for Webpack 5 / Vite / esbuild), `hexpat` (`enum`, `bitfield`, `union`, `if`/`else`, arithmetic expressions, 6 `--builtin` templates), and `iot-fs` (pure-Rust LZ4 SquashFS, UBIFS extraction, CramFS, FAT12/16/32).
- **P5 & P6 — Whole-Binary Interprocedural Types, Embedded SDK Protos & Goto-Free Endgame C++17**: Multi-pass fixpoint type/struct propagation (`cJSON* -> valueint`/`valuedouble`/`valuestring`, `httpd_req_t*`, cross-callee return/param propagation) backed by Embedded SDK prototypes (ESP-IDF, FreeRTOS, cJSON, LVGL, STM32 HAL, mbedTLS, lwIP, libc), goto-free `for`/`do-while`/`&&` restructuring, inline `try/catch` LSDA/FH4 folding, and C++17 `[this](...)` lambda lifting.
- **P7 & P8 — Bit-to-Bit Differential Semantic Equivalence (`Xtensa` & `RISC-V32` + `x86-64` & `AArch64`) & Full MCP/Studio Parity**: Pure-Rust bounded Xtensa LX6/LX7 & RV32IMC concrete emulators (`src/mcu_emulate.rs`) wired into `cuts verify-equiv` / `verify-equivalence` and MCP `verify_function_equivalence`, plus read-only MCP tools `decode_robotics_packets`, `unpack_littlefs`, `unpack_spiffs`, and the **5-Axis 99% Endgame Scorecard** in Cuts Studio.

**⚡ Open-Source Distillation & Cross-Layer Intelligence (`v2.0.0` / `v3.0.0`).** `v2.0.0` distills clean-room workflows across binary, mobile, game, and AI analysis (`ai-query`, `js-webcrack`, `go-resym`, `flutter-audit`, `ue-sdk-dump`, `il2cpp-dump`, `android-audit`, `dex-obf-audit`, `model-inspect`, `hex-struct`, `binsync-export`, `trace-gen`, `check-rebuild`). `v3.0.0` adds full 7z/NSIS scanning with 1-touch `electron-unpack`, cross-layer `ffi-stitch` (Android JNI/`RegisterNatives`, .NET `[DllImport]`, Node N-API, Dart FFI), Apple `Assets.car`/`.nib` extraction (`ipa-project-unpack`), `.pdb`/`RSDS`/compressed DWARF v5 header export (`debug-types-export`), pure-Rust verified MBA simplification (`mba-simplify`) and bitvector guard solving (`solve-guards`), Rust panic-registry SBOM recovery, IL2CPP residual idiom polish, and synchronized 4-pane `VA ↔ AST` Studio navigation.

**👑 Ultimate Suite (`v4.0.0`).** Deepens `ffi-stitch` (`--app-only`, 64-container scan, resolved-first sorting, native C body lifting to `stitched_implementations.c`), integrates `bv_solver` opaque-branch pruning and MBA simplification directly into `clean-emit` (`opaque_branches_pruned`), auto-loads `pdb_dwarf_bridge` headers in `project_emitter` (`debug_types_auto_loaded`), decodes `CELM`/`MLEC` `LZFSE`/`LZVN`/`Zlib`/`ASTC` pixels in `Assets.car`, recovers original file trees from external/inline SourceMaps plus Webpack 5 `webpackChunk*.push` splitting, and adds four clean-room modules: whole-program stripped struct & vtable synthesis (`struct-synth`), AST-level semantic patch diffing (`semantic-diff`), `.wxapkg` mini-app unpacking (`wxapkg-unpack`, reporting `V1MMWX` honestly as encrypted), and deterministic C/Rust equivalence harness generation (`harness-gen`), all surfaced in **Cuts 4.0 · Ultimate Suite** Studio (`28` catalog rows, `16` filters).

## Benchmarks

<p align="center">
  <img src="docs/assets/cuts-anything-vs-ghidra.png" alt="Cuts Anything vs Borer 0.3 vs Ghidra 12.2, decompiling every function in eight binaries: Cuts Anything is 39 times faster than Ghidra and 5.4 times faster than Borer, with 41 times less memory than Ghidra and 4.9 times less than Borer" width="900">
</p>

The task was to analyse each binary and decompile every function in it. Across eight real binaries, Cuts Anything finished all of them in **61 seconds**. Ghidra 12.2, in its fastest headless configuration, took **39 minutes**. Cuts Anything never needed more than 57 MB of memory; Ghidra peaked at 2.9 GB. Both ran on the same machine, sandboxed and pinned to one CPU core. The full table is in [benchmarks/results/ghidra-compare-3](benchmarks/results/ghidra-compare-3/summary.md); those runs used the November 2026 build `3a7c67b8`, and measurements of the 0.2 releases are in progress.

The other open-source decompilers are slower still. Decompiling every function took radare2 and rizin between 34 seconds and 15 minutes of CPU time per binary; Cuts Anything took 0.4 to 20 seconds on the same binaries ([full comparison](benchmarks/results/mainstream-compare-3/summary.md)).

### Cuts Anything vs Borer vs Ghidra

<p align="center">
  <img src="docs/assets/cuts-anything-borer-ghidra.png" alt="Cuts Anything vs Borer 0.3 vs Ghidra 12.2 on eight binaries: wall time 61 s, 5 min and 39 min; peak memory 56 MB, 383 MB and 2.9 GB; first answer 90 ms, 363 ms and 6.3 s; 1,203, 918 and 974 decompiled functions that run correctly out of 1,600; 47, 47 and 37 agent questions answered correctly out of 47" width="900">
</p>

Same eight binaries, same machine, same sandbox, one core each. Cuts Anything decompiles every function **5.4 times faster than Borer and 39 times faster than Ghidra**, with **a fifth of Borer's memory and a fortieth of Ghidra's**. It also produces more correct code: when decompiled functions are recompiled and run against the original machine code, 1,203 of 1,600 of Cuts Anything's agree on every input, against Ghidra's 974 and Borer's 918. On the agent questions (find a function, follow cross-references, decompile), Cuts Anything answers all 47 correctly, each in a single call.

### What this changes in a real engagement

- **Triage a whole target before your coffee cools.** shell32.dll has 34,000 functions. Cuts Anything decompiles all of them in 21 seconds; Ghidra takes 11 minutes. Your first look at a new firmware image, app or malware family starts with every function already readable.
- **Answers while you're still thinking.** Cuts Anything answers its first question on a fresh binary in about a tenth of a second, with no project to create and no auto-analysis to wait for. An agent can ask hundreds of questions in the time a GUI tool spends loading.
- **Run it anywhere, many at once.** At about 60 MB a binary, a laptop runs dozens of analyses side by side, and a standard CI runner can check every build. Ghidra needs between half a gigabyte and 3 GB for each one.
- **Diff every release, not just the big ones.** Re-decompiling a new version takes seconds, so patch diffing and regression hunting can cover every build.
- **Lower bills at scale.** 39 times less CPU time means 39 times fewer machine-hours when you sweep thousands of samples in the cloud.

**Pseudocode readability against Ghidra 12.2.** The test set is 105 functions from five real binaries: GNU tar, Python 3.12, notepad.exe, ntdll.dll and an Apple arm64 Mach-O. Each function is scored on lines, `goto`s, casts, untyped declarations, raw addresses and unknown values.

| | Cuts Anything | Ghidra 12.2 |
| --- | ---: | ---: |
| **Functions won** | **53** | 33 |
| Ties | 18 | 18 |
| `goto` statements | **92** | 142 |
| Labels | **36** | 100 |
| Unknown values | **22** | 102 |
| `DAT_` placeholder names | **0** | 248 |
| Total nesting depth | **159** | 244 |
| Median function length (lines) | **17** | 21.5 |

**Whole-binary decompilation.** Every function, one command, timed end to end:

| Binary | Functions | Time | Failed |
| --- | ---: | ---: | ---: |
| GNU tar (ELF x64) | 1,038 | 0.96 s | 0 |
| notepad.exe (PE x64) | 522 | 0.61 s | 0 |
| ntdll.dll (PE x64) | 6,351 | 4.12 s | 0 |
| Python 3.12 (ELF x64, stripped) | 12,247 | 6.71 s | 0 |
| Apple Mach-O (arm64) | 13,905 | 5.94 s | 0 |

**Checked by execution.** On every gate run, decompiled functions from tar and notepad are recompiled and run against the original binaries: 311 of them pass.

These numbers come from the release-candidate build, measured on Linux with 32 CPUs. Method, metric definitions and the reproduction command are in [benchmarks/scorecard](benchmarks/scorecard/README.md). The evidence and corpus policy for published comparisons is in [Benchmarks](benchmarks/README.md).

## Quick start

**Download a prebuilt package.** There is one archive each for Linux, Windows and macOS, on x86-64 and ARM64, with `cuts`, `cuts-mcp` and the guides inside. [Pick your archive and verify it](docs/install.md#prebuilt-binaries), extract it, and put the folder on your `PATH`.

```sh
cuts-mcp setup          # adds Cuts Anything to Claude Code, Claude Desktop and Cursor
```

**Or install from a local clone with one command** (uses an existing release/target build or compiles with Cargo, installs `cuts` and `cuts-mcp` onto your `PATH`, and runs `cuts-mcp setup`):

```powershell
# Windows PowerShell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

```sh
# Linux / macOS
./scripts/install.sh
```

**Or build and install directly with Cargo.** This needs Rust 1.98 or newer. On Windows, use the Visual Studio C++ Build Tools or MinGW-w64. Every platform and option is covered in [docs/install.md](docs/install.md) ([Hướng dẫn Tiếng Việt](docs/huong-dan-su-dung.md)).

```sh
cargo install --locked --path . --bin cuts --bin cuts-mcp
cuts-mcp setup
```

Then ask your agent: *"What does the function that calls `CreateFileW` in app.exe do?"*

Not sure what a file is? [Start with an unfamiliar file](docs/quickstart.md#start-with-an-unfamiliar-file) shows how to inspect it before choosing an analysis tool.

## Use it from your agent

`cuts-mcp setup` finds the MCP clients installed on your machine. It creates a store (`~/cuts/store`) and a samples folder (`~/cuts/samples`), then registers Cuts Anything with each client. It never overwrites an existing entry without `--force`, it backs up any file it changes, and it never touches the network. `--print` previews the changes without writing anything.

To register Cuts Anything with Claude Code by hand:

```sh
claude mcp add cuts -- /abs/path/cuts-mcp --store /abs/path/cuts-store --import-root /abs/path/samples
```

**What your agent can ask**

| Question | Tool call |
| --- | --- |
| Where is a function, and is it exported? | `find_function {"path":"app.exe","name":"CreateFileW"}` |
| Which function contains this address? | `function_at {"path":"app.exe","address":"0x14000ca5c"}` |
| Decompile it | `decompile {"path":"app.exe","name":"main"}` |
| Who calls it, and what does each caller do? | `callers {"path":"app.exe","name":"CreateFileW","decompile_rows":2}` |
| What does each caller pass in? | `caller_args {"path":"app.exe","name":"CreateFileW","arg":1}` |
| Which code uses this string? | `find_string {"path":"app.exe","text":"usage:","decompile_rows":1}` |
| Objective-C or Swift classes | `metadata {"path":"App","kind":"classes"}` |
| C++ classes, vtables and virtual calls | `list_classes {"path":"app.exe"}`, then `read_class {"path":"app.exe","class":"CShellView"}` |
| A function inside an IPSW, kernelcache or dyld cache | `decompile {"path":"iPhone.ipsw","image":"kernelcache.release.v53!com.apple.kernel","name":"_read"}` |
| What changed between two versions? | `diff_binaries {"old_path":"app-1.0.exe","new_path":"app-1.1.exe","view":"changed"}` |
| Search bytes, instructions or constants | `search_bytes`, `search_instructions {"pattern":"call ->CreateFileW"}`, `search_constants {"name":"crc32"}` |
| Run a decoder on these bytes | `emulate_function {"path":"app.exe","name":"decode","args":["hex:1f2e3d","3","buf:64"]}` |
| Use my PDB, DWARF or struct definitions (embedded DWARF and a matching PDB load on first decompile; `debug_info: false` opts out) | `load_debug_info`, `define_types`, `apply_type` |
| Name library functions in a stripped static binary | `apply_signatures {"path":"server"}`, then `signature_matches` |
| Rename things and keep the names | `annotate {"path":"app.exe","edits":[{"kind":"function_name","address":"0x140001000","value":"parse_header"}]}` |
| Break on a function in the running program | `debug_open`, `debug_breakpoint {"function":"parse"}`, `debug_run` |

Answers are brief by default: the answer, its `status`, and what was `inferred`. Every name says where it came from: an export, a symbol table, a Go runtime table, a library signature or your own annotation. Add `"detail":"full"` for complete provenance, including evidence, artifact IDs, extents and every call site. Large answers stay within the size an MCP client accepts, and each one includes `next_call`, the exact call that fetches the next page.

**Share one server between many agents.** Run it over HTTP on loopback:

```sh
cuts-mcp --listen 127.0.0.1:8765 --store /abs/path/cuts-store --import-root /abs/path/samples
claude mcp add --transport http cuts http://127.0.0.1:8765/mcp
```

The setup command exposes a compact core catalog and lets agents discover specialist tools on demand. Use `--tools all`, or combine groups such as `--tools core,apple`.

[Agent quickstart](docs/quickstart-agents.md) · [Agent workflow guide](docs/agent-workflow.md)

## Use it from the terminal

Cuts Anything keeps its analysis in `./.cuts` (or `--store DIR`) and reuses it in later commands.

```sh
cuts find-function ./app parse_header        # where is it?
cuts callers ./app parse_header              # who calls it?
cuts decompile ./app parse_header --text     # what does it do?
cuts pyc-dump ./packed_app.exe --text        # Python / PyInstaller -> Python pseudocode
cuts lua-dump ./script.jsc --xxtea-key KEY   # Lua 5.1-5.4 / LuaJIT / Cocos .jsc -> Lua
cuts hermes-dump ./index.android.bundle      # React Native Hermes .hbc -> JavaScript
cuts il2cpp-decompile ./libil2cpp.so --metadata ./global-metadata.dat --method Update
cuts dart-inspect ./libapp.so --decompile 0x...   # Flutter Dart AOT + Object Pool
cuts unreal-dump ./Asset.uasset              # Unreal .pak & Kismet Blueprint VM
cuts upx-unpack ./packed.elf                 # static UPX (NRV2B/2D/2E/LZMA + CT) unpacker
cuts deobfuscate ./obf.elf --function sub_1000 --emulate-init   # OLLVM CFF/MBA + .init_array
cuts spirv-dump ./shader.spv                 # SPIR-V / DXBC -> GLSL 450
cuts evm-dump ./contract.bin                 # Ethereum EVM -> Solidity
cuts ebpf-dump ./xdp_filter.o                # Linux eBPF / Solana sBPF -> typed C
cuts legacy-dump ./win16.dll                 # Win16 16-bit NE & 16/32-bit LE/LX -> C
cuts find-string ./app 'usage:'              # who uses this string?
cuts sweep-export ./app --output app.tsv     # decompile everything
cuts arch-reconstruct ./app.apk --output ./ws --clean-unpacked   # 7-tier SAR workspace (Android/XAPK/Unity/Apple/Web)
cuts dex-java ./app.apk --output-dir ./src_java                  # DEX/APK -> javac-compilable Java + R.java + JNI links
cuts kotlin-ast ./app.apk --all-classes --output-dir ./src_kt    # Kotlin @kotlin.Metadata -> .kt sources
cuts cpp-ast ./libnative.so --output-dir ./src_cpp               # ELF (DT_RELR/Itanium)/PE/Mach-O -> .hpp/.cpp
cuts csharp-ast ./libil2cpp.so --metadata ./global-metadata.dat --output-dir ./src_cs
cuts unity-project ./app.apk --output ./ws_unity                 # UnityFS & SerializedFile -> .unity Scenes/.prefab
cuts apple-app ./App.ipa --output ./ws_ios                       # IPA/Mach-O -> Swift/ObjC/plists + FairPlay audit
cuts arch-diagnose ./ws                                          # integrity, Pairip VM & process health + 4 Mermaid diagrams
cuts verify-build ./ws                                           # synthesize SDK stubs & compile Java/Kotlin/C#/C++/Swift
cuts pqc-crypto scan ./app.exe                                   # NIST PQC (FIPS 203/204/205) & classical crypto audit
cuts gdc-dump ./player.gdc                                       # Godot 3.x/4.x .gdc bytecode -> GDScript .gd
cuts swf-unpack ./game.swf --output ./swf_out                    # Flash SWF -> ActionScript 3 .as, SVG vectors, PNG & MP3/WAV
cuts renpy-unpack ./archive.rpa --output ./renpy_out             # Ren'Py RPA-3.0/2.0 & .rpyc -> .rpy AST scripts
cuts spine-json ./hero.skel --output ./hero.json                 # Spine 2D binary .skel -> Spine .json
cuts gamemaker-unpack ./data.win --output ./gm_out               # GameMaker IFF FORM -> textures, audio & GML VM .gml
cuts nuitka-inspect ./compiled_py.exe                            # Nuitka C-compiled Python module & constant pool detector
cuts jsvm-dump ./app.jsc                                         # V8 bytenode .jsc & QuickJS bytecode -> JavaScript (.js)
cuts ue5-utoc ./pakchunk0.utoc --output ./ue5_out                # UE5 Zen IOStore (.utoc/.ucas) + Zen .uasset headers
cuts rgss-ruby ./Game.rgss3a --output ./ruby_src                 # RGSS3A / Ruby Marshal Scripts.rvdata2 / YARV -> .rb
cuts luau-dump ./script.luau.bc                                  # Roblox / Luau bytecode (v3-v6) -> typed .luau
cuts squirrel-dump ./mod.cnut                                    # Squirrel VM bytecode -> .nut
cuts hlsl-dump ./shader.dxbc                                     # DirectX DXBC (SM4/SM5) & DXIL (SM6) -> HLSL (.hlsl)
cuts metal-dump ./default.metallib                               # Apple metallib (MTLB + AIR) -> Metal (.metal)
cuts winscript-dump ./launcher.a3x                               # AutoIt v3 (.a3x/PE) & PS/Batch wrappers -> .au3/.ps1/.bat
cuts beam-dump ./Elixir.App.beam                                 # Erlang / Elixir BEAM -> .erl / .ex
cuts php-opcache ./script.bin                                    # PHP Zend OPcache -> .php (+ ionCube/SG detection)
cuts perltcl-dump ./script.tbc                                   # Perl B::Bytecode (PLBC) & TclPro .tbc -> .pl / .tcl
cuts move-dump ./coin.mv                                         # Sui / Aptos Move VM -> .move
cuts solana-anchor ./program.so --output ./anchor_out            # Solana SBF ELF -> Anchor .rs + idl.json
cuts cairo-dump ./contract.sierra.json                           # Starknet Sierra -> Cairo 2 .cairo
cuts go-ast ./server --output-dir ./go_src                       # Go native (gopclntab) -> .go packages + go.mod
cuts rust-ast ./cli --output-dir ./rs_src                        # Rust native (_R v0 & legacy) -> .rs + Cargo.toml
cuts delphi-ast ./app.exe --output-dir ./pas_src                 # Delphi PE (TPF0 .dfm + VMT) -> .pas + .dfm
cuts vb6-dump ./legacy.exe --output-dir ./vb6_src                # Visual Basic 6 (VB5! P-Code/Native) -> .vbp/.frm
cuts native-lang-ast ./bin --lang auto --output-dir ./src_out    # Zig, Nim, Dlang, OCaml, Haskell, Fortran -> native AST
cuts studio ./ws --port 8090                                     # interactive 2-way Web Workbench + Behavioral Twin + IoT tab
cuts studio ./ws --export-html ./studio-snapshot.html            # standalone offline clickable HTML workbench (file:///)

# IoT / Embedded MCU / Robotics & Edge-AI Firmware Suite (v1.3.0)
cuts esp-inspect ./firmware.bin --to-elf ./fw.elf --out ./esp    # ESP32/S2/S3/C2/C3/C5/C6/H2/P4/S31 image, partition-table, NVS -> ELF32
cuts mcu-reconstruct ./firmware.bin --filter "otto|servo" --call-depth 2 --extract-web-ui --out ./rebuilt
cuts mcu-nn-extract ./robot_fw.bin --out ./nn_weights            # extract TFLite Micro (TFL3) & static C float32 RL/MLP policy weights
cuts robotics-inspect ./robot_fw.bin --out ./robotics.json       # Dynamixel 2.0, CAN/FOC, PWM servos, IMU/ToF, Dual-Core tasks, RL policies
cuts iot-profile ./firmware.bin --scaffold-pio ./pio_project     # 17-ecosystem + 154-board Xiaozhi matrix fingerprinter + PlatformIO scaffolder
cuts esp-assets ./configured_assets.bin --out ./assets_dir       # unpack Espressif esp_mmap_assets (GIF/PNG/JSON/srmodels)
cuts esp-assets-pack ./assets_dir --out ./assets_repacked.bin    # repack edited assets with 0x5A5A magic + Espressif checksum
cuts esp-patch ./fw.bin --replace "old=new" --out ./fw_mod.bin   # safe in-place string patcher (recomputes XOR + SHA-256)
cuts esp-nvs-edit ./nvs.bin --set wifi:ssid=Lab --out ./nvs2.bin # edit NVS entries with IEEE CRC32 recomputation
cuts esp-sr-inspect ./srmodels.bin                               # inspect ESP-SR WakeNet/MultiNet wake-word models
cuts mpy-decompile ./module.mpy --out ./module.py                # MicroPython v5/v6 .mpy bytecode -> Python
cuts lvgl-decode ./icon.bin --out ./icon.png                     # LVGL v8/v9 binary image/font -> PNG
cuts lvgl-encode ./icon.png --format rgb565 --out ./icon.bin     # PNG -> LVGL v8/v9 binary image
cuts littlefs-unpack ./lfs.bin --out ./lfs_dir                   # unpack LittleFS v2 (inline + CTZ files)
cuts littlefs-pack ./lfs_dir --out ./lfs_repacked.bin            # pack directory -> LittleFS v2 image with CRC32C
cuts spiffs-unpack ./spiffs.bin --out ./spiffs_dir               # unpack SPIFFS image
cuts p3-audio ./voice.p3 --opus-out ./voice.opus --wav-out ./v.wav  # Xiaozhi .p3 -> lossless RFC 7845 .opus / WAV
cuts p3-pack ./voice.opus --out ./voice_mod.p3                   # RFC 7845 .opus -> Xiaozhi .p3
cuts hex-convert ./fw.hex --out ./fw.bin                         # Intel HEX / Motorola SREC / UF2 -> flat binary + base info
cuts svd-apply esp32s3 ./src/ --out ./src_annotated/             # annotate raw MMIO hex addresses via CMSIS-SVD
cuts mcs51-decompile ./appliance.hex --out ./appliance.c         # Intel 8051 / STC / Nuvoton -> C with named SFRs
cuts iot-fs ./router_fw.bin --out ./fs_out                       # SquashFS (gzip/zstd/xz/lzma), JFFS2, CPIO, uImage, FIT, CrAU OTA
cuts fw-diff ./fw_v1.bin ./fw_v2.bin                             # 4 KiB flash-page diff, segment/asset/endpoint/MQTT delta
cuts hw-probe                                                    # detect host esptool/probe-rs/openocd/stm32flash & COM ports
cuts hw-dump --tool esptool --port COM3 --chip esp32s3 --offset 0x0 --size 0x400000 --out ./dump.bin
cuts hw-flash --tool esptool --port COM3 --chip esp32s3 --offset 0x800000 --input ./assets_repacked.bin
```

**Bring your Ghidra and IDA work with you.** `cuts interop-import` reads names, comments and prototypes from a Ghidra XML export, an IDA `.idc` or `.map` file, `nm` output or CSV. `cuts interop-export` writes them back out as an IDAPython or Ghidra script. [Coming from Ghidra or IDA](docs/coming-from-ghidra.md)

**Name stripped library code.** `cuts libsig-build --system` builds signature sets from the static libraries on your machine, and `cuts libsig-apply` names the matching functions. [Library signatures](docs/library-signatures.md)

`cuts --help` lists every command, and the [command reference](docs/cli-reference.md) explains each one.

## What it reads

| Area | Supported |
| --- | --- |
| **Executables and libraries** | ELF and `.so`; PE/PE32+ `.exe`, `.dll`, `.sys`, `.efi` and friends; Mach-O thin, universal and fileset |
| **Instruction sets** | x86-64, i386, AArch64 (including arm64e), ARM32 and Thumb (including Cortex-M auto-base), RISC-V (RV32/RV64), **Xtensa (ESP32/S2/S3 windowed & call0 with `salt`/`saltu`, `-mlongcalls`, jump tables, loops, `s32c1i`/SR/FP/`bf`/`bt` & ESP32-S3 PIE `ee.*`)**, **AVR**, **Intel 8051 (MCS-51)**, PowerPC, MIPS32/64, R5900, Cell PPU and SPU |
| **IoT, MCU & Robotics firmware** | ESP-IDF 10-chip (`ESP32`..`ESP32-S31`, `0xE9`, `partition-table.bin`, `nvs.bin`, `esp_mmap_assets`, `srmodels.bin`, Mask ROM + SDK auto-namer), Intel HEX/SREC/UF2, CMSIS-SVD MMIO, **Edge-AI NN/RL weight extractor (`TFL3` + static C `float32` PPO/MLP)**, **Robotics profiler (Dynamixel 2.0, CAN/FOC, IMU/ToF, Dual-Core FreeRTOS)**, MicroPython `.mpy` v5/v6, LVGL v8/v9 images & Xiaozhi `cbin_font` ↔ PNG, LittleFS v2, SPIFFS, Xiaozhi `.p3` ↔ RFC 7845 `.opus`, SquashFS v4 (`none`/`gzip`/`zstd`/`xz`/`lzma`), JFFS2, UBIFS, CPIO, U-Boot `uImage`/FIT, CrAU OTA, 17-ecosystem + 154-board Xiaozhi profiler, `fw-diff`, safe Hardware Bridge |
| **Apple** | IPSW, kernelcaches, dyld shared caches with subcaches, chained fixups, Objective-C and Swift metadata, IMG4/IM4P, iBoot, SEP, RTKit, DeviceTree, APFS, OTA and cryptex archives |
| **Managed and bytecode** | .NET CIL, Android DEX/Multi-DEX, Python bytecode (`.pyc`, `PYZ`), Java class, JAR and JMOD, WebAssembly, Lua 5.1–5.4 / LuaJIT / Cocos `.jsc`, React Native Hermes `.hbc`, **V8 bytenode `.jsc` & QuickJS -> `.js`**, **Luau -> `.luau`**, **Squirrel `.cnut` -> `.nut`**, **Erlang/Elixir `BEAM` -> `.erl`/`.ex`**, **PHP OPcache -> `.php`**, **Perl `PLBC` / Tcl `.tbc`**, **AutoIt v3 `.a3x` & PS/Batch wrappers**, Unreal Kismet `.uasset`, **UE5 Zen IOStore `.utoc`/`.ucas`**, **RGSS/Ruby Marshal/YARV -> `.rb`**, Ethereum EVM, **Move VM `.mv` -> `.move`**, **Solana SBF -> Anchor `.rs` + `idl.json`**, **Starknet Sierra -> `.cairo`**, Linux eBPF / Solana sBPF, SPIR-V -> GLSL, **DirectX `DXBC`/`DXIL` -> `.hlsl`**, **Apple `metallib` -> `.metal`** |
| **Game & mobile engines** | Unity IL2CPP (`global-metadata.dat` + `libil2cpp.so`/`GameAssembly.dll`) & `UnityFS` Scenes/Prefabs, Godot `.pck` + `.gdc` (`GDSC` v11–v14 & v100 -> `.gd`), Adobe Flash `.swf` (**AVM1 ActionScript 1/2** + `DoABC` AVM2 -> `.as` & `DefineShape` -> `.svg`), Ren'Py `RPA-3.0`/`2.0` + `.rpyc` -> `.rpy`, Spine 2D `.skel` -> `.json`, GameMaker IFF `FORM` (`data.win`/`game.unx` + GML VM -> `.gml`), Defold `.arci`/`.arcd`, Split APKs (`.xapk`/`.apks`/`.apkm`), Android `res/layout` & Dagger/Hilt, Flutter/Dart AOT (`libapp.so` + `MethodChannel`), Cocos2d-x XXTEA+zlib Lua, Electron `app.asar`, Unreal Engine `.pak` + Blueprint VM + **UE5 Zen `.utoc`/`.ucas`**, **RPG Maker `.rgssad`/`.rgss2a`/`.rgss3a`** |
| **Native language AST lifters** | C++ (`.hpp`/`.cpp`), **Go (`.go` + `go.mod`)**, **Rust (`_R` v0 + `.rs` + `Cargo.toml`)**, **Delphi / Object Pascal (`.pas` + `TPF0` `.dfm`)**, **Visual Basic 6 (`VB5!` P-Code/Native `.vbp`/`.frm`)**, **Zig (`.zig`)**, **Nim (`.nim`)**, **D (`.d`)**, **OCaml (`.ml`)**, **Haskell GHC (`.hs`)**, **Fortran (`.f90`)** |
| **Unpacking & de-obfuscation** | Static UPX unpacker (`NRV2B`/`2D`/`2E`/`LZMA` + `CT` x86 unfilter), PyInstaller `CArchive` + `PYZ`, Nuitka C-compiled Python detector & constant extractor, ConfuserEx `.NET` constant-XOR/sizeof & proxy-call folder, Static VM dispatcher & indirect handler-table classifier, ByteDance Komprese (`\x7fKOM`), Pairip VM hook auditing, OLLVM/Hikari CFF dispatcher unflattener, Z_{2^64} MBA & opaque-predicate reducer, `.init_array` sandboxed string decryptor |
| **Containers & legacy binaries** | ZIP, IPA, APK/XAPK/APKS, ASAR, `.pak`, UDIF disk images, HFS+, APFS, static archives (`.a`, `.lib`), objects, Win16 16-bit `NE` & 16/32-bit `LE`/`LX` executables with import ordinal resolution |
| **Consoles** | PS1, PS2 and PS3 executables, original Xbox XBE, and PlayStation 1–5 disc and package formats |
| **Analysis & verification** | Whole-binary function discovery; typed C pseudocode with recovered structs, arrays, switches and loops; cross-references; callers and callees; strings and their users; imports and exports; C++ classes and vtables (including ELF `DT_RELR` + Itanium RTTI); Go runtime tables; MSVC, Itanium, Rust and Swift demangling; polyglot AST reconstruction + type-safe SDK stub build verification; NIST PQC (ML-KEM/ML-DSA/SLH-DSA) suite |

[Apple platform](docs/apple-platform.md) · [Kernelcache](docs/kernelcache.md) · [dyld shared cache](docs/dyld-shared-cache.md) · [Objective-C and Swift](docs/objc-swift-metadata.md)

## Documentation

[Install](docs/install.md) · [Hướng dẫn Tiếng Việt](docs/huong-dan-su-dung.md) · [ARM64 partial dev guide (VI)](docs/dev-partial-handling-guide.md) · [Quickstart](docs/quickstart.md) · [Agent quickstart](docs/quickstart-agents.md) · [Agent workflow](docs/agent-workflow.md) · [Command reference](docs/cli-reference.md) · [Pseudocode semantics](docs/pseudocode-semantics.md) · [Coming from Ghidra or IDA](docs/coming-from-ghidra.md) · [Apple firmware](docs/apple-firmware.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md)

## License

Cuts Anything is licensed under the [Apache License, Version 2.0](LICENSE). Third-party components keep their own licenses and notices. Release archives include `THIRD-PARTY-NOTICES.txt`.

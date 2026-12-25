# Đặc tả Kỹ thuật Hợp nhất: Nâng cấp Chiều sâu Tái tạo Ngôn ngữ gốc (3 Đợt Sâu) & Bộ Công cụ DFIR / CTI / Phân tích Mã độc Phòng thủ (Tier 1 → Tier 3)

> **Dự án:** Cuts Anything (`v0.2.2 → v0.3.x`, Rust Edition 2024, MSRV `1.98`, `unsafe_code = "deny"`)  
> **Trạng thái:** Implemented & Verified through Wave 10.5 (**v1.0.0 — Spec v3.0 — Master Unified Spec**)  
> **Tài liệu liên kết:** [WAVE12_NATIVE_STRIPPED_90_FIDELITY_SPEC.md](WAVE12_NATIVE_STRIPPED_90_FIDELITY_SPEC.md) (`Wave 12 / Native Stripped C/C++/Rust/Go/AOT/Delphi 90% Fidelity v1.1.0`) · [WAVE9_10_V1_ENDGAME_MASTER_SPEC.md](WAVE9_10_V1_ENDGAME_MASTER_SPEC.md) (`Wave 9–10 / Field Perfection & Tier-0+ Endgame v1.0.0`) · [WAVE7_8_DESKTOP_AND_MOBILE_SUPERAPPS_SPEC.md](WAVE7_8_DESKTOP_AND_MOBILE_SUPERAPPS_SPEC.md) (`Wave 7–8 / Desktop Software & Mobile Super-Apps`) · [WAVE6_IL2CPP_CSHARP_AND_ARM32_IR_SPEC.md](WAVE6_IL2CPP_CSHARP_AND_ARM32_IR_SPEC.md) (`Wave 6 / Hand-Written IL2CPP C# & ARM32 IR`) · [WAVE5_REALWORLD_GAME_AND_NATIVE_HIR_SPEC.md](WAVE5_REALWORLD_GAME_AND_NATIVE_HIR_SPEC.md) (`Wave 5 / Real-World Game & Native HIR`) · [TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md](TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md) (`Wave 4 / Tier-0 Pro`) · [DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md](DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md) · [MALWARE_ANALYSIS_TIER1_SPEC.md](MALWARE_ANALYSIS_TIER1_SPEC.md) · [CUTS_PRO_DISTILLATION_SPEC.md](CUTS_PRO_DISTILLATION_SPEC.md) · `Cargo.toml` · `deny.toml`  
> **Mục tiêu cốt lõi:** Chuyển đổi từ tái tạo **v1** sang **v2** (nâng AST có kiểu trực tiếp từ HIR/SSA, giải mã đặc tả nhị phân thật của trình biên dịch, kiểm chuẩn trên binary thực tế) và thống nhất hoàn chỉnh **chuỗi công cụ DFIR / CTI (STIX 2.1, Infoblox offline) / Auto-Unpack / Clean-Room Memory Forensics / 2 Sidecar Docker-IPC** theo lộ trình 6 Sprint (16 tuần).

---

## 0. Nguyên nhân Vấn đề, Khoảng cách v1 → v2 & Bất biến Kiến trúc

### 0.1 Ba lỗ hổng thực địa phát hiện trên binary `rustc` Windows PE thật

Kiểm thử thực tế trên `build_script_build.exe` (1,23 MB, PE64 phát sinh bởi `rustc`) với `cuts rust-ast` đã bộc lộ 3 lỗi kiến trúc mà bộ test giả lập (`tests/polyglot_all_languages_e2e.rs`) không bắt được:

1. **Bỏ sót hàm stripped, nhặt nhầm IAT import thunks:** Trong `src/rust_ast.rs`, điều kiện `if raw_name.is_empty() { continue; }` loại toàn bộ hàm ứng dụng đã bị strip trên Windows PE release (`sub_*`), khiến báo cáo chỉ còn các cầu nối import Win32 (`ProcessPrng`, `WriteFileEx`, `WaitForSingleObject`, `WideCharToMultiByte`).
2. **Chưa nâng chữ ký & thân hàm khỏi mã giả C:** Hàm sinh ra lồng nguyên dòng khai báo C `u64 sub_14009fbc0(LPCWSTR rcx) { ... }` bên trong vỏ rỗng `pub fn ...()`, chưa bóc danh sách tham số, kiểu trả về, hoặc biểu thức từ HIR / `emit::Tree`.
3. **Nhiễu đồ thị kế thừa `.NET`:** `LineageGraph::default()` trong `src/dev_polish.rs` gieo sẵn lớp gốc `System.Object` (`language: "csharp"`) vào báo cáo JSON của cả Rust và Go.

### 0.2 Ma trận Chuyển đổi Tổng quan

| Đợt | Trọng tâm | Trạng thái v1 (Hiện tại) | Mục tiêu v2 (Sau đợt sâu) |
|---|---|---|---|
| **Đợt sâu 1** | Ngôn ngữ mã máy (`Go`, `Rust`, `Delphi`, **`.NET NativeAOT (C#)`** + nền tảng `Zig/Nim/D/OCaml/Haskell/Fortran`) | Quét regex/string theo dòng trên mã giả C; bỏ qua hàm stripped; chưa đọc `runtime._type`, Rust `Location`/vtable, Delphi VMT/RTTI, `.NET NativeAOT` `RTR\0`/`MethodTable`/`FrozenObject` | Nâng trực tiếp từ `hir::Function` + `emit::Tree`; lọc IAT/CRT thunks; khôi phục `struct`/`interface`/ABI đa thanh ghi Go, `Location`/vtable/`Option`/`Result`/`&str` Rust, VMT/RTTI/`BorlandRegister`/`.dfm` Delphi, và **`RTR\0` + `DehydratedData` (.NET 8–10) + `MethodTable`/`GCDesc` + `FrozenObjectSegment` UTF-16 `System.String` + `StackTraceEmbeddedMetadata` + `RhpNewFast`/`RhpAssignRef` → C# `.cs`** |
| **Đợt sâu 2** | Shader đồ họa (`DXIL` SM6, Apple `metallib` AIR, `DXBC` SM4/SM5) | `DXIL`/`metallib` chỉ quét chuỗi intrinsic `dx.op.*`/`air.*`; `DXBC` hỗ trợ tập opcode cơ bản | Bộ đọc bitstream LLVM 3.7 thuần Rust (`src/llvm_bitcode.rs`); nâng đầy đủ SSA → HLSL SM6 (bao gồm Wave intrinsics, `cbuffer` member, gom `float4`) & Metal Shading Language; mở rộng `DXBC` lên >90 opcodes + CFG có cấu trúc |
| **Đợt sâu 3** | Game / VM thực tế (`UE5 Zen`, `V8 .jsc`, `YARV`, `Squirrel`, `VB6 PE`, `BEAM`) | Zen `.uasset` chỉ dựng khung tên `.hpp`; V8 `.jsc` quét `V8BC`/`0xA9` heuristic; `YARV`/`Squirrel`/`VB6` còn dựa marker giả (`YBC\0`, `SQOP`, `VBP1`); `BEAM` `Code` sơ khai | Đọc `FZenPackageSummary`/`ExportMap`/`ImportMap` + gọi lại `decompile_kismet_bytecode`; deserializer `SerializedCodeData` V8; parser chuẩn CRuby `ibf_header`, Squirrel `SQFunctionProto`, `VB5!` VA chain, và `BEAM` compact terms + `case/of` |
| **Đợt DFIR / CTI (`P0 → P1 → P2`, Tier 1–3)** | Phân tích mã độc phòng thủ, CTI & Forensics (`quarantine_zip`, `ioc_db`, `malware_triage`, `stix2_export`, `api_hash`, `string_decode`, `deobfuscate_dse`, `yara_scan`, `capa_map`, `dropper_triage`, `auto_unpack`, `config_extract`, `sim_index`, `mem_triage`, `taint_audit`, `uefi_triage`, `iot_fs`) | Mới có `strings`, `search`, `pe_header`, `emulate` 1 hàm rời rạc; chưa có triage 1-chạm, API hash, FLOSS, DSE, STIX 2.1, Infoblox offline DB, đọc `.zip` AES trong RAM, auto-unpack `W→X`, hay memory/UEFI/IoT forensics | **Tier 1 (`P0–P2`):** Quarantine ZIP, IOC DB CC BY 4.0, Triage, STIX 2.1 UUIDv5, API hash, FLOSS, DSE (học `triton-bn`), YARA-X, ATT&CK, Dropper · **Tier 2:** `auto-unpack`, `config-extract`, `sim-index`/`sim-match` · **Tier 3:** clean-room `mem-triage`, `taint-audit`, `uefi-triage`, `iot-fs` + 2 sidecar Apache-2.0 (`opencti-connector`, `triton-sidecar`) |
| **Phần bổ sung A (Delta)** | **Safe-Rust Binary Builder & Authenticode** (`pe_builder`, `authenticode`, `elf_macho_builder`) | Chỉ có `patch` in-place và cave `.cuts_tx` cơ bản trong `reconstruct.rs`; chưa thêm section tổng quát, chưa chèn import mới, chưa rebuild IAT cho dump RAM, chưa verify/ký Authenticode | Thêm section PE32/PE32+ (`--shift-headers`, bảo toàn overlay), chèn import `.cuts_imp` (xóa Bound Import), rebuild IAT trỏ `slot_rva` cũ + OEP (nối `auto_unpack.rs`), Authenticode inspect/verify/sign thuần RustCrypto (`0` OpenSSL), ELF `PT_LOAD`/`DT_NEEDED`, Mach-O `LC_LOAD_DYLIB`/`LC_CODE_SIGNATURE` |
| **Phần bổ sung B (Delta)** | **7-Pass Clean Hand-Written Code Emitter** (`decompile/clean_code`, `dev_polish` v2, `project_emitter`) | Đã có `condense.rs`, `dom.rs`, `lang_emit.rs` (Đợt 1) & `deobfuscate_dse.rs` (Sprint 2), nhưng chưa khử triệt để `goto`/offset thô, chưa đổi cờ Win32/POSIX, chưa tách multi-file project + KPI đo tự động | Pipeline 7 pass xuất project sạch như dev viết tay (`cuts clean-emit --style hand-written --with-report`) kèm `readability_report.json` (`goto_ratio < 2%`, `raw_offset_ratio < 5%`, `unnamed_temp_reduction >= 70%`, `emulate_equivalence = 100%`) |
| **Đợt sâu 4 (Tier-0 Pro)** | **True Hand-Written Fidelity, EH/`async`, `.sys` BYOVD, VM Devirt, Semantic Patch Diff & Studio v0.4** (`TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md`) | `clean_code` v1 & `rust_ast` v2 trên `build_script_build.exe` thật còn lọt CRT, lỗi DSE nhánh `if/else`, `temp_reduction = 0.0`, cú pháp C lồng trong `.rs`; chưa có kiểm toán driver `.sys` BYOVD, E-graph VM devirt, hay `patch-audit` 1-Day | Sửa DSE theo CFG, lọc CRT/`user_main`, HIR-native SCC type propagation + container recovery, AST-to-AST Rust + cổng `gcc -fsyntax-only` & `ra_ap_parser` `0` lỗi; FH4/LSDA `try/catch` + `async` un-lowering; `win-driver-audit`, `vm-devirt`, `patch-audit`, `crash-slice` & Studio v0.4 |
| **Đợt sâu 5 (Wave 5)** | **Split-APK, IL2CPP v30 ngụy trang, ARM32/Thumb-2, FlatBuffers, Addressables & Direct HIR-to-Rust** (`WAVE5_REALWORLD_GAME_AND_NATIVE_HIR_SPEC.md`) | Chưa đọc `.xapk`/`.apks` tách APK; bị chặn khi `global-metadata.dat` bị ngụy trang/dịch header; ARM32 bail code mode & lọt `arm_r13`; chưa giải mã FlatBuffers `.bytes`, Addressables `catalog.json`, `MonoBehaviour` stripped TypeTree; `rust-ast` còn comment fallback & trùng `struct s_*` | `VirtualSplitContainer` trực tiếp trên `.xapk`; `il2cpp-recover` đảo dịch header v30 & quét `Managed/Resources/*.dat`; suy luận ARM32/Thumb-2 + `clean-emit` đa ISA `0` lỗi GCC; `flatbuffers-recover` `.fbs`/`.json` + `unity-addressables`; Direct HIR-to-Rust (`>=90%` thân thật), gộp `struct` toàn cục, `dex-java --app-only` & Studio `v0.5` |
| **Đợt sâu 6 (Wave 6)** | **Hand-Written IL2CPP C# AST, `Il2CppMetadataRegistration` & Full ARM32/Thumb-2/VFP IR** (`WAVE6_IL2CPP_CSHARP_AND_ARM32_IR_SPEC.md`) | `csharp-ast` IL2CPP rơi về `class`/`object`, comment out `*(arm_r0 + 8)`, sót header C lồng nhau, quét VA `O(N*M)`, ARM32 `movw+movt`/`ldrd`/`strd`/VFP/`IT` sinh `__opaque` | Giải `Il2CppType` & `fieldOffsets` thật (`>=95%` kiểu thật), auto-property `{ get; set; }`, `this.<Field>`, `O(1)` lookup, cổng `--verify-syntax`, nâng đầy đủ ARM32/Thumb-2/VFP/`IT` & Studio `v0.6` |
| **Đợt sâu 7 (Wave 7 — Desktop Soft)** | **Installers, Node Single-Exe, V8 `.jsc` & Hybrid Electron–Python** (`WAVE7_8_DESKTOP_AND_MOBILE_SUPERAPPS_SPEC.md`) | Chưa bóc `ZIP → NSIS-3 → 7z`/Inno/Squirrel & Node `pkg`/SEA/Bun/Deno; V8 `.jsc` heuristic; thiếu `asar-extract`/Vite ESM/lọc backtick ES6; thiếu bản đồ lai Electron–Python `.pyd`/ONNX | `VirtualDesktopContainer` (7z thuần Rust `<= 512 MiB`), `node_sea_pkg`, V8 `SerializedCodeData`/Ignition, `asar-extract` + `SYSTEM_ARCHITECTURE.md` 4 phần (`IPC ↔ Python/PyInit_* ↔ API`) |
| **Đợt sâu 8 (Wave 8 — Mobile Super-Apps)** | **Flutter/Dart 3.x, Hermes `v94–v96`, `.aab` Protobuf, 74-DEX, MAUI & Protector Audit** (`WAVE7_8_DESKTOP_AND_MOBILE_SUPERAPPS_SPEC.md`) | Dart 3.x AOT `0` hàm; Hermes lỗi `.xapk` & literal buffer; `.aab` Protobuf lỗi; `kotlin-ast` `> 90s` trên 74 DEX; chưa bung `assemblies.blob`/`.so` `\x7fKOM`; thiếu cờ `PairIP`/stub/AI | Dart `FullAOT` + `PP` (`x27`/`r5`), Hermes `v94–v96`, `.aab` Protobuf, `kotlin-ast` `< 2.0s`, MAUI `XABA`/`XALZ`, `\x7fKOM` stream, `PairIP`/stub/AI audit & Studio `v0.8` |
| **Đợt sâu 9 (Wave 9 — Field Perfection)** | **Unity 6 `v39`/`DT_RELA`, `.rodata` `fieldOffsets`, Single-APK, Streaming Multi-DEX, Non-Electron Installers & `CCZ!`** (`WAVE9_10_V1_ENDGAME_MASTER_SPEC.md`) | `v31`/`v39` ARM64 `DT_RELA` zero-fill trả `0` VA; `res_offsets = 0` do `.rodata` `PF_X`; `csharp-ast` lỗi APK đơn; `kotlin-ast` cắt `8,192` entries; bỏ sót `.rsrc` `7z`/`GZ`, `BCJ2`, `BZip2`, `NSIS` native, `Inno`, `.msi`/`CAB`/`WiX Burn`, `RAR4/5`, `CCZ!`, Dart 3.x CID | `RelocOverlay` + `v35..v39` (`>=85%` VA), `fieldOffsets > 0`, `.so` `240 MB` `< 4s`, `GMEV`/xref report, streaming ZIP + `std::thread::scope` multi-DEX `< 2.0s`, bộ giải `BCJ2`/`BZip2`/`NSIS`/`Inno`/`MSI`/`CAB`/`WiX`/`RAR`/`CCZ!`, Dart 3.x CID |
| **Đợt sâu 10 (Wave 10 — Tier-0+ Endgame `v1.0`)** | **Live 2-Way Retype, `swift-ast`, C++ Vtable Devirt, Concolic VM & Dalvik String Sandbox** (`WAVE9_10_V1_ENDGAME_MASTER_SPEC.md`) | Chưa sửa struct/prototype re-decompile trực tiếp; chưa có `swift-ast` khử ARC/`async`; chưa devirt `vtable` đa kế thừa & STL nâng cao; `vm_devirt` chỉ E-graph tĩnh; thiếu sandbox giải chuỗi Dalvik | `POST /api/retype` atomic diff `< 150 ms` + `TypeCatalog` 6 ngôn ngữ; `swift_ast.rs` + `verify_swift_source`; `ClassId` lattice devirt + 6 STL layouts; concolic VM tracer + `DalvikSandboxVm`; `216` MCP tools & Studio `v1.0` (20 tab) |
| **Đợt sâu 11 (Wave 11 — Full Closure `v1.0.x`)** | **IL2CPP `v24/v39` Semantics, `15x` Shared Session C#, `O(N)` Dalvik Structurer, Streaming RAR/`>512 MiB` Triage & Real PE Extraction** (`WAVE9_10_V1_ENDGAME_MASTER_SPEC.md`) | `v24` `flags` lệch offset thành `interface`; `v38/v39` thiếu `fieldDefaultValuesData` zig-zag; `csharp-ast` chậm trên `.so` `> 120 MB`; `Structurer` nhân bản $2^D$ trên nhánh `throw` đa DEX gây OOM; RAR cắt 32 MiB; `malware-triage` dừng tại 512 MiB; thiếu `7z BCJ2`/substreams & Inno `Setup.1`/NSIS-3 `--out` | **`31/31` mẫu read-only verified** (`v24` class/body thật, `v39` enum/struct `0/65537/...` & `this.<field>`, `124 MB` `.so` `31.67s`, 18-DEX `kotlin-ast` **`1.38s`** / `0` OOM, RAR4 streaming `16/16`, `>512 MiB` streaming triage `3.46s`, `7z` `471` files, WiX Burn `+28` `33` files, NSIS-3/Inno `Setup.1` bóc `MZ=True` thật, OLLVM `if-else` CFF & static `JNINativeMethod`) |
| **Đợt sâu 12 (Wave 12 — Native Stripped 90% Fidelity `v1.1.0`)** | **Clean-Room `libsig` v2, HIR `ParamUsageLattice`/`sret`/Granlund–Montgomery, C++ `QMetaObject`/Members, Rust MSVC/`Location`, Go `ABIInternal`/`convT*`, `.NET 9 NativeAOT` & Delphi `XE3–12`** (`WAVE12_NATIVE_STRIPPED_90_FIDELITY_SPEC.md`) | Stripped C/C++/Rust/Go mới đạt `~35–55%` (rò `@plt`, thanh ghi `rdi`/`rax`, ASCII bias, `cpp-ast` `fields=0`, Rust MSVC `native_body_ratio=0.0`, Go `cmpbody`/value-recv/`r14`/`xmm15`/`convT*`, `.NET 9` `RTR v9.1` `types=0`, Delphi `XE3–12` `methods=0`) | **Implemented & Verified (`v1.1.0`):** C ELF `0` lỗi GCC (**`94.4%`**), C PE64 `-O2 -s` `0` lỗi GCC (**`95.89%`**), C++ `fields=3` & `virtual ~Animal()`, Rust MSVC & `napi-rs` **`9/10` native / `0` lỗi `ra_ap_parser` / `deps=78, 6` (`92.35%`)**, Go `1.26` & CGO **`0` lỗi / `cgo=4` (`87.85%`)**, `.NET 9 NativeAOT` **`362` & `257` types**, Delphi PE64 **`804` VMTs / `15` methods**, UPX pre-gate |

### 0.3 Bất biến Kiến trúc Cứng (Repository Invariants)

Mọi thay đổi trong cả 3 đợt **bắt buộc** tuân thủ:

- **100% Safe Rust:** Giữ nguyên `unsafe_code = "deny"`, `todo = "deny"`, `unimplemented = "deny"`. Không dùng FFI C/C++, không thêm crate ngoài, không sửa `Cargo.lock`.
- **Giới hạn tài nguyên rõ ràng (Bounded Parsing):** Mọi bộ giải mã nhị phân phải khai báo hằng số trần (`MAX_*_BYTES`, `MAX_DEPTH`, `MAX_RECORDS`, `MAX_ENTRIES`), dùng số học kiểm tra tràn (`checked_add`, `checked_mul`, `get()`), và không bao giờ `unwrap()` trên dữ liệu đầu vào.
- **Không phá vỡ DRM / Không đoán khóa:** Mọi container mã hóa (UE5 `.utoc`/`.ucas` AES, archive có cờ encrypted) bắt buộc nhận khóa tường minh từ người gọi (`--aes-key`). Với codec đóng độc quyền (Oodle Kraken/Leviathan) hoặc loader mã hóa thương mại (ionCube/SourceGuardian), trả về `status = "partial"` kèm chẩn đoán trung thực.
- **An toàn Phân tích Mã độc Phòng thủ (Zero Host Execution & Zero Disk Drop):** Mọi lệnh DFIR chỉ phân tích tĩnh hoặc chạy trong mảng RAM cô lập của `src/emulate.rs` (0 syscall, 0 nạp thư viện hệ điều hành, 0 kết nối mạng). Tùy chọn `--zip-password` giải mã mẫu **100% trong bộ nhớ RAM không thực thi**, tuyệt đối không ghi payload sống ra ổ đĩa hoặc thư mục tạm.
- **An toàn xuất bản (Publication Hygiene):** Chạy `python scripts/publication_check.py` phải đạt `exit code 0` — tuyệt đối không ghi đường dẫn tài khoản cục bộ, hostname, email hay tên binary hệ điều hành độc quyền trong fixture/tài liệu/code.
- **Fixture an toàn 100% (`tests/fixtures/malware_sim/`):** Tuyệt đối **không** commit mã độc thật hay hash sống nhạy cảm vào Git; chỉ dùng binary/tài liệu tổng hợp vô hại (dải IP tài liệu RFC 5737 `192.0.2.x`, chuỗi vô hại, packer đồ chơi).
- **Giữ tương thích ngược & Fuzzing:** Cập nhật `tests/fuzz_targets.rs` và `tests/common/checks.rs` cho mọi parser nhị phân mới (`llvm_bitcode`, `v8_snapshot`, `zen_uasset`, `delphi_vmt`, `go_typelinks`, `dotnet_nativeaot`, `fuzz_quarantine_zip`, `fuzz_dropper_triage`, `fuzz_mem_triage`, `fuzz_uefi_triage`).

#### Ma trận Bản quyền (License Matrix) & Tuân thủ `deny.toml`

| Thành phần | Vị trí | Giấy phép | Kết nối mạng? | Quy tắc cứng |
|---|---|---|---|---|
| **`cuts` Core Engine** (Rust) | `src/*.rs` → `cuts.exe` | **Apache-2.0** | **CẤM (0)** | Không gắn `#[allow(unsafe_code)]` ngoài 5 module OS file I/O + `isolation::os_limits` có sẵn trong `Cargo.toml`. |
| **Infoblox Offline Data Pack** | Build-time → `*.cuts-ioc` + `assets/yara/` | **CC BY 4.0** | **Không (offline)** | Nguồn `infobloxopen/threat-intelligence`; **bắt buộc** giữ chuỗi `attribution` trong header `.cuts-ioc`, `OfflineIocMatch`, STIX 2.1 `relationship.description`, và `THIRD-PARTY-NOTICES`. |
| **OpenCTI Enrichment Connector** | `integrations/opencti-connector/` | **Apache-2.0** | Chỉ tới OpenCTI nội bộ | Docker Python `pycti` tách rời, tải mẫu vào `tmpfs noexec,nosuid,nodev`. |
| **Triton + Bitwuzla Sidecar** | `integrations/triton-sidecar/` | **Apache-2.0** | **CẤM (0)** | Giao tiếp IPC `stdin/stdout` JSON tách rời; tham khảo `jonathansalwan/triton` & `ergrelet/triton-bn`. |
| **`Volatility 3` (`volatility3`)** | **NGOÀI REPO** | **VSL v1.0 (Copyleft)** | N/A | **CẤM tuyệt đối** port code hay đóng gói wrapper gọi `vol` vào `cuts`; thay bằng `src/mem_triage.rs` clean-room thuần Rust từ đặc tả công khai `MDMP` / ELF Core + `types` (PDB/DWARF). |

- **Rào chắn `deny.toml` (bắt buộc chạy `cargo deny --locked check advisories bans sources licenses`):**
  - Cấm **`chrono`** (`RUSTSEC-2026-0543`) → định dạng thời gian RFC 3339 trong `stix2_export.rs` viết thuần `std::time::SystemTime` (`YYYY-MM-DDTHH:MM:SS.000Z`).
  - Cấm **`openssl-sys`**, **`reqwest`**, và **`zopfli`** (`zip` chỉ dùng `deflate-flate2-zlib-rs`).
  - Lưu ý `deny.toml` bật `[graph] all-features = true` cho cả 7 target: mọi feature mới (`yara = ["dep:yara-x"]`, `iot-fs = ["dep:backhand"]`) đều phải **tắt mặc định** và qua đủ kiểm duyệt advisories/bans/sources/licenses; solver C++ (`z3-solver = ["dep:z3"]`) chỉ là opt-in ngoài default build (ưu tiên dùng `integrations/triton-sidecar/`).

### 0.4 Bản đồ Tái sử dụng Nội bộ (`cuts` Internals — không viết lại từ đầu)

| Module hiện có | API tái sử dụng | Dùng ở đợt |
|---|---|---|
| `src/decompile/pipeline.rs` | `pipeline::run` → thu được `hir::Function`, `emit::Tree`, `FunctionSummary`, `CallTable` | Đợt 1 |
| `src/decompile/hir.rs` | `hir::Function`, `Op`, `ValueId`, `BlockId`, `Terminator`, `IntrinsicDef`, `Target` | Đợt 1 |
| `src/decompile/emit.rs` | `emit::Tree`, `Node`, `Kind`, `Stmt`, `Cond`, `SwitchCase`, `VarIx` | Đợt 1 |
| `src/decompile/summary.rs` | `FunctionSummary`, `ParamPlace`, `Returns` | Đợt 1 |
| `src/decompile/calls.rs` | `CallTable`, `RecoveredCall`, `ArgPlace`, `CalleeKind` | Đợt 1 |
| `src/decompile/abi.rs` | `AbiModel`, `DataModel`, `DeclaredConvention`, `assign` | Đợt 1 |
| `src/pe_metadata.rs` | `PeImportTable`, `PeImportTarget` (lọc IAT import thunks) | Đợt 1, Đợt 3 |
| `src/types/model.rs` | `types::model` (ghép kiểu struct/enum từ DWARF/PDB khi có debug info) | Đợt 1 |
| `src/go_pclntab.rs` / `src/go_moduledata.rs` / `src/go_pe.rs` | Xác thực `pcHeader` & neo `moduledata.text` + mở rộng đọc `typelinks` | Đợt 1 |
| `src/decompile/go_recovery.rs` | Tái sử dụng nhận diện epilogue `runtime.deferreturn` trên ARM64 | Đợt 1 |
| `src/csharp_ast.rs` / `src/oss_resolver.rs` | Khung `Mode B/C` phát sinh `.cs`, `detect_dotnet_oss` (lọc BCL/NuGet), `DocStyle::CSharpXml` | Đợt 1 |
| `src/image/pe_eh.rs` / `src/decompile/pe_catch.rs` | Ranh giới hàm `.pdata` (`RUNTIME_FUNCTION`) & khối `try/catch/finally` SEH cho `.NET NativeAOT` x64 | Đợt 1 |
| `src/spirv.rs` | Quy ước đặt tên vector/swizzle và CFG cấu trúc hóa cho shader | Đợt 2 |
| `src/unreal.rs` | `decompile_kismet_bytecode(func_name, bytecode, names)` | Đợt 3 |
| `src/pe_header.rs` / `src/pe_metadata.rs` | Rich Header entries, Certificate Table offset/size, `PeImportTable`, phát hiện PE overlay | DFIR (`P0`–`P1`) |
| `src/strings.rs` / `src/string_runs.rs` / `src/search.rs` | Quét chuỗi ASCII/UTF-16 nền tảng và tìm hằng `search-const` trong mã máy/dữ liệu | DFIR (`P0`) |
| `src/emulate.rs` | Trình giả lập CPU thuần Rust có giới hạn bước cho vòng lặp giải mã chuỗi kiểu FLOSS | DFIR (`P0`) |
| `src/crypto_hash.rs` / `src/modern_crypto.rs` | Bảng hằng mã hóa (AES/ChaCha/RC4/SHA/MD5/CRC) và nguyên thủy nhận diện crypto | DFIR (`P0`–`P1`) |
| `src/decompile/library_types.rs` | Từ điển tên hàm/prototype sạch từ MinGW-w64 (`licenses/prototypes/MinGW-w64-14.0.0-header-notices.txt`) làm nền băm API | DFIR (`P0`) |
| `src/isolation.rs` (`os_limits`, `pool`, `worker`) | Chạy mọi lệnh triage/unpack/dropper/mem-triage/uefi trong worker cô lập (Windows Job Objects / `setrlimit`) | DFIR / Tier 1–3 |
| `src/upx.rs` / `src/deobfuscate.rs` | Unpack UPX tĩnh, `Z_2^64` MBA folding, gỡ OLLVM CFF, nền `VmDispatcherAnalysis` | Tier 1–3 |
| `src/annotations.rs` / `src/data_refs.rs` | Ghi chú tên API/kết quả `triton-sidecar` bền vững và backward slicing cho `config_extract` | Tier 1–3 |
| `src/mcp_json.rs` / `src/studio_server.rs` | `encode_addresses()` khóa địa chỉ hex `0x...` & giao diện CUTS Studio 2 chiều | Tier 1–3 |

---

## 1. ĐỢT SÂU 1 — Nâng AST Có Kiểu từ HIR & `emit::Tree` (`Go`, `Rust`, `Delphi`, `.NET NativeAOT` + 6 ngôn ngữ)

```mermaid
flowchart LR
    Bin["Binary PE / ELF / Mach-O"] --> Filter["Lọc IAT Thunk & CRT\n(pe_metadata + PLT)"]
    Filter --> Pipe["decompile::pipeline::run\n(HIR + SSA + emit::Tree)"]
    Pipe --> Meta["Metadata Đích:\nGo typelinks | Rust Location/VTable | Delphi VMT/RTTI | NativeAOT RTR/MethodTable/FrozenObject"]
    Pipe --> LangEmit["src/decompile/lang_emit.rs\n(TypedLangSignature + AST Walker)"]
    Meta --> LangEmit
    LangEmit --> Out[".go + go.mod | .rs + Cargo.toml | .pas + .dfm | .cs + .csproj | .zig/.nim/.d/.ml/.hs/.f90"]
```

### 1.1 Hạ tầng Chung: `src/decompile/lang_emit.rs` & sửa `src/dev_polish.rs`

#### A. Sửa `LineageGraph` (`src/dev_polish.rs`)
- Thêm constructor `LineageGraph::new_empty() -> Self` khởi tạo `classes: BTreeMap::new()` **không** gieo `System.Object` của C#.
- Cập nhật `go_ast.rs`, `rust_ast.rs`, `systems_func_ast.rs` chuyển từ `LineageGraph::default()` sang `LineageGraph::new_empty()`. Giữ nguyên `LineageGraph::default()` cho toàn bộ pipeline C#/.NET (bao gồm cả `CSharpMode::DotNetNativeAot`) để không phá vỡ test cũ.

#### B. Bộ lọc Thunk & CRT (`is_import_or_crt_thunk`)
```rust
pub fn is_import_or_crt_thunk(
    graph: &FunctionGraph,
    pe_imports: Option<&PeImportTable>,
    section_name: Option<&str>,
    raw_name: &str,
) -> bool
```
Loại bỏ hàm nếu thỏa **một** trong các điều kiện sau:
1. **PE IAT thunk:** Toàn bộ thân hàm có đúng 1 khối, 1 lệnh `jmp [rip + disp]` (x86_64) hoặc `jmp [imm]` (x86_32) trỏ vào slot có trong `pe_imports`.
2. **ELF PLT stub:** Nằm trong section `.plt`, `.plt.sec`, hoặc `.plt.got`.
3. **CRT boilerplate:** Tên hàm khớp danh sách `__scrt_*`, `__tmainCRTStartup`, `_CRT_INIT`, `mingw_*`, `_pei386_runtime_relocator`, `__security_check_cookie`, `__chkstk`, `_RTC_*`, `frame_dummy`, `register_tm_clones`, `deregister_tm_clones`.
4. **Giới hạn hàm trong `rust_ast`/`go_ast`:** Thống kê rõ `thunks_skipped: usize` và `crt_skipped: usize` trong JSON report để kiểm chứng minh bạch.

#### C. Mô hình Kiểu & AST Walker (`src/decompile/lang_emit.rs`)
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetLang {
    Go,
    Rust,
    CSharp,
    DelphiPascal,
    Zig,
    Nim,
    Dlang,
    Ocaml,
    Haskell,
    Fortran,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LangType {
    Unit,
    Bool,
    Int { bits: u16, signed: bool },
    Float { bits: u16 },
    Ptr { mutable: bool, inner: Box<LangType> },
    Slice { elem: Box<LangType>, has_cap: bool }, // Go []T / Rust &[T] or Vec<T>
    Str { owned: bool },                          // Go string / Rust &str or String
    Option(Box<LangType>),
    Result { ok: Box<LangType>, err: Box<LangType> },
    Error,                                        // Go error interface
    Named(String),
    Unknown,
}

#[derive(Debug, Clone)]
pub struct TypedLangSignature {
    pub name: String,
    pub receiver: Option<(String, String, bool)>, // (var_name, type_name, is_ptr)
    pub params: Vec<(String, LangType)>,
    pub returns: Vec<LangType>,
}

#[derive(Debug, Default)]
pub struct TypeCatalog {
    /// struct_name -> BTreeMap<byte_offset, (field_name, field_type)>
    pub struct_fields: BTreeMap<String, BTreeMap<u64, (String, LangType)>>,
    /// vtable/type VA -> class/struct name
    pub type_by_va: BTreeMap<u64, String>,
    /// function VA -> resolved name / signature override
    pub func_by_va: BTreeMap<u64, TypedLangSignature>,
}
```
Hàm lõi:
```rust
pub fn emit_target_lang_tree(
    hir: &hir::Function,
    tree: &emit::Tree,
    summary: &FunctionSummary,
    calls: &CallTable,
    types: &TypeCatalog,
    sig: &TypedLangSignature,
    dialect: TargetLang,
) -> String
```
- **Nguyên tắc thiết kế:** Duyệt trực tiếp cấu trúc cây `emit::Node` (`Seq`, `Basic`, `If`, `While`, `DoWhile`, `For`, `Loop`, `Switch`, `Return`, `Break`, `Continue`, `Goto`, `Label`) — **tuyệt đối không** parse chuỗi C giả từ `pseudocode`.
- **Thay thế định dạng C:** Không bao giờ phát sinh dòng header `u64 sub_XXXX(...)` lồng bên trong thân hàm.
- **Giải tham chiếu field struct:** Khi gặp `Op::Load` / `Op::Store` có địa chỉ dạng `base + const_offset` và `base` mang kiểu `Named(T)` hoặc `Ptr(Named(T))` có mặt trong `types.struct_fields[T]`, xuất trực tiếp:
  - Go / Rust / Zig / Nim / Dlang / Delphi: `base.<field_name>` (hoặc `self.<field_name>` / `Self.<field_name>`).
- **Hợp nhất cho 6 ngôn ngữ bổ sung (`src/systems_func_ast.rs`):** Chuyển `Zig`, `Nim`, `Dlang`, `Ocaml`, `Haskell`, `Fortran` sang gọi chung `emit_target_lang_tree` với bảng cú pháp riêng cho từng `TargetLang` (khai báo hàm, vòng lặp, nhánh `if/else`, gán biến, `return`).

---

### 1.2 Chuyên sâu Go (`src/go_ast.rs` + `src/go_moduledata.rs`)

#### A. Giải mã Nhị phân `runtime._type` & `moduledata.typelinks` (Go 1.16 – 1.24)
Mở rộng `src/go_moduledata.rs` để khi xác thực được `moduledata`, đọc thêm các trường sau (kiểm tra biên ảnh, hỗ trợ `width = 4 | 8`):
- `types: uintptr`, `etypes: uintptr`
- `typelinks: slice` (`ptr`, `len: int32 count`, `cap`) — mỗi phần tử `off: i32` tính địa chỉ kiểu tại `types + (off as u64)`.
- **Cấu trúc `runtime._type`:**
  | Offset (64-bit) | Offset (32-bit) | Trường | Ý nghĩa |
  |---|---|---|---|
  | `0x00` | `0x00` | `size: uintptr` | Kích thước kiểu (bytes) |
  | `0x08` | `0x04` | `ptrdata: uintptr` | Prefix chứa pointer |
  | `0x10` | `0x08` | `hash: u32` | Hash định danh kiểu |
  | `0x14` | `0x0C` | `tflag: u8` | Cờ (`tflagUncommon = 1`, `tflagExtraStar = 2`, `tflagNamed = 4`) |
  | `0x15` | `0x0D` | `align: u8` | Alignment |
  | `0x16` | `0x0E` | `fieldAlign: u8` | Field alignment |
  | `0x17` | `0x0F` | `kind: u8` | `kind & 0x1F` (`17=Slice`, `20=Interface`, `22=Ptr`, `24=String`, `25=Struct`, `26=UnsafePointer`) |
  | `0x28` | `0x1C` | `str: i32` (`nameOff`) | Offset tên kiểu tính từ `moduledata.types` (giải mã định dạng Go `name`: 1 byte flags + varint length + UTF-8; bỏ `*` đầu nếu có `tflagExtraStar`) |
  | `0x2C` | `0x20` | `ptrToThis: i32` | Offset kiểu con trỏ |

- **Với `kind == 25` (`StructType`):**
  - Ngay sau `_type` là `pkgPath: name` và `fields: slice<structfield>`.
  - Mỗi `structfield` gồm `{ name: *byte, typ: *_type, offsetEmbed: uintptr }` (`offset = offsetEmbed >> 1` từ Go 1.19+ hoặc giữ nguyên ở Go ≤ 1.18, nhận diện qua `go_version` trong `buildinfo`).
  - Đăng ký toàn bộ vào `TypeCatalog.struct_fields[type_name]` và sinh khối `type <Name> struct { ... }` có kiểu và comment offset thật.
- **Với `kind == 20` (`InterfaceType`):**
  - Đọc `methods: slice<imethod>` (`name: nameOff, typ: typeOff`) → sinh `type <Name> interface { ... }`.
- **Giới hạn an toàn:** `MAX_GO_TYPELINKS = 100_000`, `MAX_STRUCT_FIELDS = 2_048`, `MAX_TYPE_DEPTH = 16`.

#### B. Hợp nhất Thanh ghi Đa phần tử Go `ABIInternal`
Chạy pass phân tích trên `hir::Function` trước khi gọi `emit_target_lang_tree`:
- **Thanh ghi tham số Go `ABIInternal`:**
  - `amd64`: `rax, rbx, rcx, rdi, rsi, r8, r9, r10, r11` (9 int regs).
  - `arm64`: `x0..x15` (16 int regs).
- **Quy tắc gộp (coalesce):**
  1. **Go `string` `{ptr, len}`:** Cặp 2 thanh ghi liên tiếp chảy vào `runtime.concatstring2..5`, `runtime.memequal`, `runtime.stringtoslicebyte`, hoặc `runtime.convTstring` → gộp thành 1 biến `s: string` (đổi `len` thành `len(s)`).
  2. **Go `slice` `[]T` `{ptr, len, cap}`:** Bộ 3 thanh ghi liên tiếp chảy vào `runtime.growslice`, `runtime.makeslice`, hoặc `runtime.typedslicecopy` → gộp thành `sl: []T`, tự động biến `runtime.growslice(sl_ptr, sl_len, sl_cap, ...)` thành `sl = append(sl, ...)`.
  3. **Go `(T, error)`:** Hàm trả về 2 thanh ghi cuối dạng `(itab, data)` mà nhánh kiểm tra kiểm `itab != nil` → nâng chữ ký thành `(T, error)` và xuất chuẩn:
     ```go
     if err != nil {
         return zero, err
     }
     ```
  4. **Runtime idioms khác:**
     - `runtime.duffzero` → `var x T` (zero-value initialization).
     - `runtime.typedmemmove(typ, dst, src)` → `*dst = *src`.
     - `runtime.selectgo(cas0, order0, ...)` → khối `select { case ...: }`.

---

### 1.3 Chuyên sâu Rust (`src/rust_ast.rs`)

#### A. Khôi phục Hàm & Module trên Binary Rust Stripped (Windows PE / Linux ELF / Mach-O)
- **Gỡ bỏ điều kiện bỏ qua mù:** Khi `is_rust_binary == true`, không bỏ qua `raw_name.is_empty()` nữa; chỉ bỏ qua qua `is_import_or_crt_thunk(...)`.
- **Bộ quét `core::panicking::Location` trong `.rdata` / `.rodata`:**
  - Định dạng `Location<'a>` (`#[repr(C)]` hoặc layout ổn định của `rustc` — kiểm chứng chéo cả hai thứ tự pointer/len):
    - Layout 64-bit (24 byte): `{ file_ptr: u64, file_len: u64, line: u32, col: u32 }`.
    - Layout 32-bit (16 byte): `{ file_ptr: u32, file_len: u32, line: u32, col: u32 }`.
  - Tiêu chí xác thực chặt (tránh false positive):
    - `file_ptr` trỏ hợp lệ vào `.rdata`/`.rodata` với `4 <= file_len <= 512`.
    - Chuỗi UTF-8 đọc được kết thúc bằng `.rs`, chỉ chứa ký tự đường dẫn hợp lệ (`[A-Za-z0-9_./\\:-]`), có ít nhất 1 dấu `/` hoặc `\`.
    - `1 <= line <= 100_000` và `1 <= col <= 2_000`.
  - **Phân loại nguồn (Provenance):**
    - Nếu đường dẫn chứa `/rustc/`, `/rustlib/`, `/cargo/registry/`, `\cargo\registry\` → đánh dấu hàm tham chiếu tới `Location` này là `oss_or_stdlib = true` (bỏ qua dưới `OssPolicy::Auto`/`Skip`).
    - Nếu đường dẫn dạng `src/.../*.rs` hoặc `crates/<name>/src/.../*.rs` → gom hàm `sub_*` tham chiếu tới `Location` vào đúng tệp đích `rust/src/.../*.rs` kèm comment `// source: src/foo/bar.rs:142:9`.
  - **Truy vết tham chiếu ngược (Cross-reference):** Quét địa chỉ VA `Location` xuất hiện trong các operand LEA/ADRP+ADD/MOV của `FunctionGraph` (tái sử dụng `CallTable` / hằng địa chỉ trong `hir::Function`).
- **Bộ quét VTable `dyn Trait` trong `.rdata` / `.rodata`:**
  - Layout: `[drop_in_place: ptr, size: usize, align: usize, method_0: ptr, method_1: ptr, ...]`.
  - Điều kiện xác thực:
    - `drop_in_place` và mọi `method_i` trỏ vào section thực thi (`.text`), `drop_in_place` nằm trên biên bắt đầu hàm hợp lệ.
    - `align` là lũy thừa của 2 (`1..=4096`), `size % align == 0`, `size <= 0x10_0000`.
    - Có ít nhất 1 method hợp lệ sau `align` và chính VA của vtable được tham chiếu bởi ít nhất 1 lệnh nạp địa chỉ trong `.text`.
  - Sinh `impl DynTrait_0x<va> for Type_0x<va> { /* size = N, align = A */ ... }`.
- **Giới hạn an toàn:** `MAX_PANIC_LOCATIONS = 20_000`, `MAX_VTABLES = 4_096`, `MAX_VTABLE_METHODS = 256`.

#### B. Hạ kiểu Fat-Pointer & Enum Đại số Rust trên HIR
- **`&str` / `&[T]`:** Cặp 2 thanh ghi/slot liền kề `(ptr, len)` đi vào `core::str::from_utf8`, `core::fmt::Arguments::new`, `alloc::str::*`, hoặc trả về cùng nhau → gộp thành `s: &str` / `slice: &[T]`.
- **`Vec<T>` / `String`:** Bộ 3 word trên stack/sret (`{ptr, cap, len}` hoặc `{len, ptr, cap}` — phát hiện qua offset store/load trước khi gọi `alloc::raw_vec::RawVec::grow_amortized` hoặc `core::ptr::drop_in_place`) → gộp thành `Vec<T>` / `String`.
- **`Option<T>` / `Result<T, E>`:** Nhận diện mẫu trả về 2 word hoặc niche null-pointer:
  - Nếu 1 nhánh trả `(0, _)` (hoặc `ptr == 0`) và nhánh kia trả `(1, val)` (hoặc `ptr != 0`) → nâng kiểu trả về thành `Option<T>`, xuất `None` / `Some(val)`.
  - Nếu 1 nhánh chuyển tiếp giá trị lỗi và gọi `core::result::unwrap_failed` hoặc return discriminant `1` → xuất `Ok(val)` / `Err(err)` và mẫu Early-Return `let x = call()?;` khi caller kiểm tra tag lỗi rồi trả ngay.
- **Tái sử dụng demangle:** Tiếp tục dùng `demangle_rust_v0` (RFC 2603 `_R`) và `symbols::demangle` (legacy `_ZN`) để ưu tiên tên gốc khi binary không stripped.

---

### 1.4 Chuyên sâu Delphi / Object Pascal (`src/delphi_vb6_ast.rs` + `src/decompile/abi.rs`)

#### A. Bổ sung `BorlandRegister` ABI vào `src/decompile/abi.rs`
- Thêm variant `DeclaredConvention::BorlandRegister` (hoặc `AbiId::DelphiRegister32`):
  - **Quy tắc truyền tham số x86 32-bit (`register` mặc định từ Delphi 2–12):**
    - 3 tham số ordinal/con trỏ/method-self đầu tiên vào `eax`, `edx`, `ecx` (với method instance: `eax = Self`, `edx = Arg1`, `ecx = Arg2`; với constructor: `eax = ClassRef/Self`, `dl = AllocFlag`, `ecx = Arg1`).
    - Từ tham số thứ 4 trở đi: push trên stack **từ trái sang phải** (ngược với `__cdecl`/`__stdcall`).
    - `callee` dọn stack (`ret N`).
    - Tham số `string` / `WideString` / `Variant` / dynamic array trả về: dùng con trỏ ẩn `sret` ở thanh ghi trống kế tiếp hoặc slot stack.
    - Giá trị trả về: `eax` (≤32-bit), `edx:eax` (64-bit), `st(0)` (`Double`/`Single`/`Extended`).
  - Bổ sung unit test đối chiếu quy tắc này trong `src/decompile/abi.rs`.

#### B. Quét Nhị phân VMT & RTTI (Delphi 6 – 12, PE32 & PE64, hỗ trợ binary stripped 100%)
Quét các section dữ liệu chỉ đọc/khởi tạo (`.text`, `.rdata`, `.data`, `CODE`, `DATA`) để tìm các ứng viên `VMT_VA` thỏa **bất biến tự trỏ `vmtSelfPtr`**:

| Trường VMT | Offset PE32 (D6–D2007) | Offset PE32 (D2009–D12) | Offset PE64 (D2009–D12) |
|---|---|---|---|
| `vmtSelfPtr` | `-0x4C` | `-0x58` | `-0x98` / `-0xB0` |
| `vmtIntfTable` | `-0x48` | `-0x54` | `-0x90` / `-0xA8` |
| `vmtAutoTable` | `-0x44` | `-0x50` | `-0x88` / `-0xA0` |
| `vmtInitTable` | `-0x40` | `-0x4C` | `-0x80` / `-0x98` |
| `vmtTypeInfo` | `-0x3C` | `-0x48` | `-0x78` / `-0x90` |
| `vmtFieldTable` | `-0x38` | `-0x44` | `-0x70` / `-0x88` |
| `vmtMethodTable` | `-0x34` | `-0x40` | `-0x68` / `-0x80` |
| `vmtDynamicTable` | `-0x30` | `-0x3C` | `-0x60` / `-0x78` |
| `vmtClassName` | `-0x2C` | `-0x38` | `-0x58` / `-0x70` |
| `vmtInstanceSize` | `-0x28` | `-0x34` | `-0x50` / `-0x68` |
| `vmtParent` | `-0x24` | `-0x30` | `-0x48` / `-0x60` |

*Kiểm định 4 lớp chống false positive (mọi lớp phải đúng):*
1. `*(VMT_VA + off_self_ptr) == VMT_VA`.
2. `0 < vmtInstanceSize < 0x10_0000`.
3. `vmtClassName` trỏ trong biên ảnh tới Pascal `ShortString` có độ dài `1..=127`, toàn bộ byte in được ASCII `[A-Za-z0-9_]` và bắt đầu bằng chữ cái (hoặc `_`).
4. `vmtParent == 0` hoặc `vmtParent` trỏ tới con trỏ cấp 2 dẫn về một `VMT_VA` hợp lệ khác.

*Giải mã bảng chi tiết từ mỗi `VMT_VA`:*
1. **`vmtFieldTable`:** `count: u16`, `class_tab_ptr`, sau đó `count` bản ghi `{ offset: u32, class_index: u16, name: ShortString }` → ghi vào `TypeCatalog.struct_fields[class_name]`.
2. **`vmtMethodTable`:** `count: u16`, sau đó `count` bản ghi `{ entry_len: u16, code_va: u32/u64, name: ShortString }` → ánh xạ tên sự kiện (`BtnSaveClick`) sang địa chỉ mã máy thật `code_va`.
3. **`vmtDynamicTable`:** `count: u16`, mảng `msg_ids: [u16; count]`, mảng `code_vas: [ptr; count]` → nhận diện `WM_*` message handlers.
4. **`vmtTypeInfo`:** Đọc `TTypeKind` (`tkClass = 7`, `tkMethod = 8`), giải mã danh sách tham số method (cờ `var`/`const`/`out`, tên tham số, kiểu tham số).
5. **Khớp nối khép kín `.dfm` ↔ `VMT` ↔ `.pas`:** Với mỗi `DelphiEventBinding` lấy từ `TPF0` `.dfm` (`OnClick = BtnSaveClick`), tra `vmtMethodTable["BtnSaveClick"].code_va`, dịch ngược `code_va` bằng `BorlandRegister` (với `Self: TMainForm, Sender: TObject`), thay mọi `*(Self + field_offset)` thành `Self.<ControlName>`, xuất đầy đủ `unit <Name>; interface ... implementation ... end.`.

---

### 1.5 Chuyên sâu `.NET NativeAOT` (`src/dotnet_aot.rs` + `Mode C` trong `src/csharp_ast.rs`)

> **Bối cảnh:** Binary `.NET NativeAOT` (`<PublishAot>true</PublishAot>`, .NET 7–10) biên dịch thẳng C# sang mã máy `x86-64`/`ARM64` và **xóa sạch ECMA-335 CLI header cùng IL bytecode**. Tuy nhiên, runtime bắt buộc nhúng lại metadata trong các section dữ liệu — cho phép khôi phục cấu trúc hướng đối tượng, 100% hằng chuỗi và (khi không tắt `<StackTraceSupport>`) phần lớn tên Namespace/Class/Method thành mã `.cs`.

#### A. Nhận diện & Giải mã `ReadyToRunHeader` (`RTR\0`) + `DehydratedData` (.NET 7 – 10)
- **Điều kiện nhận diện NativeAOT:** Binary PE / ELF / Mach-O không có CLI `COM_DESCRIPTOR` chứa IL bytecode nhưng tồn tại ít nhất một trong các dấu hiệu:
  1. Bảng `ReadyToRunHeader` hợp lệ với magic `RTR\0` (`0x0052_5452` LE) và `MajorVersion >= 2`.
  2. Symbol hoặc section `DotNetRuntimeDebugHeader` / `NativeAOT` runtime exports (`RhpNewFast`, `RhpAssignRef`, `RhpThrowEx`, `RhInitialize`).
- **Đọc mục lục `ModuleInfoRow` (`SectionId: u32`, `Flags: u32`, `Start: u64`, `End: u64`):**
  | `SectionId` | Tên chuẩn NativeAOT | Mục đích giải mã |
  |---|---|---|
  | `100` | `CompilerIdentifier` | Xác định chính xác phiên bản runtime (.NET 7 / 8 / 9 / 10) |
  | `102` | `RuntimeFunctions` | Kết hợp PE `.pdata` (`RUNTIME_FUNCTION`) qua `src/image/pe_eh.rs` để lấy ranh giới hàm 100% chính xác |
  | `103` | `MethodDefEntryPoints` | Bảng ánh xạ entry point hàm managed |
  | `104` | `ExceptionInfo` | Bảng clause `try/catch/finally` (ghép với `src/decompile/pe_catch.rs`) |
  | `204` | `FrozenObjectRegion` | Vùng chứa toàn bộ `System.String` đóng băng UTF-16LE |
  | `305` | `BlobIdStackTraceEmbeddedMetadata` | Blob nén chứa tên Namespace/Class/Method/ParamTypes |
  | `306` | `BlobIdStackTraceMethodRvaToTokenMapping` | Ánh xạ RVA hàm native → token/offset trong blob `305` |
  | `309` | `DehydratedData` | Luồng lệnh nén metadata của .NET 8–10 (bắt buộc giải nén trước khi đọc `MethodTable`) |
- **Bộ thông dịch `DehydratedData` thuần Rust (.NET 8 – 10):**
  - Thực thi bounded stream các opcode tạo vùng nhớ hydrated trong RAM: `Copy`, `ZeroFill` (`ZeroPtr`), `RelPtr32`, `Ptr`, và `InlineData`.
  - Áp dụng giới hạn cứng `MAX_HYDRATED_BYTES = 128 * 1024 * 1024` và kiểm tra biên `checked_add` cho mọi `RelPtr32` / `Ptr` trước khi dereference.

#### B. Khôi phục Cây Class từ `MethodTable` (`EEType`), `GCDesc` & 100% Chuỗi từ `FrozenObjectSegment`
- **Giải mã `MethodTable` (`EEType`):**
  - Đọc `Flags` / `ComponentSize: u16` (với `System.String`, `ComponentSize == 2`; với mảng `T[]`, `ComponentSize > 0`), `BaseSize: u32`, `RelatedType` (con trỏ tới `BaseType` `MethodTable` → dựng cây kế thừa `class Child : Parent`), `NumVtableSlots: u16`, `NumInterfaces: u16`.
  - Trích xuất `VTable` slots (địa chỉ trực tiếp hoặc `RelPtr32` tới mã máy `x86-64`/`ARM64`) và `InterfaceMap` (danh sách interface `MethodTable*` được implement).
- **Giải mã `GCDesc` (`CGCDesc` / `CGCDescSeries`) ở offset âm ngay trước `MethodTable`:**
  - Khi cờ `HasPointers` bật, đọc `num_series: isize` tại `MT_VA - ptr_size` và các cặp `{ series_size, start_offset }`.
  - Phân loại chính xác từng offset field (`ptr_size .. BaseSize`):
    - Nằm trong phạm vi `GCDesc` → trường tham chiếu managed (`object` / class ref).
    - Ngoài phạm vi `GCDesc` → trường dữ liệu nguyên thủy/value type (`int`, `long`, `double`, `bool`, `struct`).
- **Trích xuất 100% hằng chuỗi C# từ `FrozenObjectSegment` (`SectionId 204`):**
  - Định vị `System.String` `MethodTable*` (`ComponentSize == 2` và cấu trúc header khớp chuỗi đóng băng đầu tiên).
  - Duyệt tuần tự từng object đóng băng theo bố cục `[pMethodTable: ptr | m_StringLength: i32 | utf16_chars: [u16; len]]` (căn chỉnh biên 8 byte trên x64, 4 byte trên x86).
  - Xây dựng bảng tra `frozen_va -> String` (bao gồm cả ô con trỏ gián tiếp trong `.data` trỏ vào `FrozenObjectSegment`) → thay thế trực tiếp mọi tham chiếu địa chỉ string literal trong thân hàm thành `"..."`.
- **Giới hạn an toàn:** `MAX_METHOD_TABLES = 100_000`, `MAX_FROZEN_STRINGS = 250_000`, `MAX_STRING_CHARS = 1_048_576`.

#### C. Khôi phục Tên Gốc từ `StackTraceEmbeddedMetadata` & Lọc BCL/NuGet
- **Giải mã `NativePrimitiveDecoder` (varint stream) trong Blob `305` & `306`:**
  - Giải nén bảng ánh xạ `MethodRvaToToken` (`RVA -> metadata_offset`) để gắn đúng `(Namespace, TypeName, MethodName, ParamTypes)` lên từng hàm native đã được `.pdata` phát hiện — kể cả khi không có `.pdb`.
- **Lọc thư viện chuẩn & NuGet:** Đưa danh sách tên class đã khôi phục qua `oss_resolver::detect_dotnet_oss` (`OssPolicy::Auto`/`Skip`) để tự động bỏ qua BCL (`System.*`, `Microsoft.*`, `Internal.Runtime.*`) và các gói NuGet chưa bị chỉnh sửa, chỉ xuất code logic chính của ứng dụng.
- **Chế độ dự phòng minh bạch khi `<StackTraceSupport>false</StackTraceSupport>`:**
  - Khi blob `305`/`306` không tồn tại hoặc bị cắt sạch, **không** báo lỗi mà chuyển sang chế độ `naming_mode = "synthetic_method_table"`: giữ nguyên cây kế thừa `Class_0x<mt_va> : Base_0x<parent_va>`, bảng hàm ảo `VSlot_<k>`, các field phân loại theo `GCDesc`, toàn bộ chuỗi `FrozenObject` UTF-16 và các import P/Invoke, đồng thời đặt `status = "partial"` kèm ghi chú rõ ràng.

#### D. Nâng Runtime Helpers (`Rhp*` / `Rh*`) & Tích hợp `CSharpMode::DotNetNativeAot`
Trong pass nâng HIR của `emit_target_lang_tree(..., TargetLang::CSharp)`:
| Runtime Helper / Pattern NativeAOT | Mã C# tái tạo |
|---|---|
| `RhpNewFast(mt)` / `RhpNewFinalizable(mt)` | `new <TypeName>()` |
| `RhpNewArray(mt, len)` | `new <ElemType>[len]` |
| `RhpAssignRef(&obj.field, val)` / `RhpCheckedAssignRef` / `RhpByRefAssignRef` | `obj.field = val;` *(loại bỏ nhiễu GC write-barrier)* |
| `RhpStelemRef(arr, idx, val)` | `arr[idx] = val;` |
| `RhpThrowEx(ex)` | `throw ex;` |
| `RhTypeCast_IsInstanceOfClass(mt, obj)` | `(obj is <TypeName>)` *(hoặc `as` khi gán thẳng vào biến)* |
| `RhTypeCast_CheckCastClass(mt, obj)` | `((<TypeName>)obj)` |

- **Điểm nối CLI / MCP / Artifact:**
  - Thêm `CSharpMode::DotNetNativeAot` vào `src/csharp_ast.rs` (giữ `LineageGraph::default()` cho C#).
  - Nối tự động nhận diện NativeAOT vào `src/artifact.rs`, `cuts csharp-ast`, `cuts reconstruct`, và công cụ MCP `decompile_csharp_ast`.
  - Xuất cây dự án `dotnet_aot/src/<Namespace>/<Class>.cs` kèm XML doc `DocStyle::CSharpXml` và `<Assembly>.csproj` (`<PublishAot>true</PublishAot>`).
  - Ghi rõ giới hạn thực tế trong metadata báo cáo: hàm quá ngắn đã bị RyuJIT inline không còn entry riêng, và `async/await` hoặc LINQ xuất dưới dạng state-machine `MoveNext()`.

---

## 2. ĐỢT SÂU 2 — Bộ giải mã Bitstream LLVM 3.7 Thuần Rust (`DXIL` SM6 & `metallib` AIR) + Hoàn thiện `DXBC` SM4/SM5

```mermaid
flowchart LR
    Cso["DXBC / DXIL (.cso)"] --> Magic{"Magic?"}
    Magic -- "DXBC + SHDR/SHEX" --> Dxbc["DXBC Decoder (>90 opcodes)\nRDEF/ISGN/OSGN + float4/int4"]
    Magic -- "DXIL / BC\\xc0\\xde" --> Llvm["src/llvm_bitcode.rs\n(Bitstream + Abbrev + LLVM 3.7 IR)"]
    Mtlb["Apple .metallib (MTLB)"] --> Llvm
    Llvm --> Coalesce["4-Channel Coalescing\n+ Dominator CFG Structuring"]
    Dxbc --> Hlsl[".hlsl (SM4/SM5)"]
    Coalesce --> Hlsl6[".hlsl (SM6 + Wave)"]
    Coalesce --> Metal[".metal (AIR vertex/fragment/kernel)"]
```

### 2.1 Module Mới `src/llvm_bitcode.rs` (100% Safe Rust Bitstream & LLVM 3.7 IR Reader)

#### A. Hằng số Giới hạn An toàn
```rust
pub const MAX_BITCODE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_BLOCK_DEPTH: usize = 16;
pub const MAX_RECORDS: usize = 500_000;
pub const MAX_TYPES: usize = 65_536;
pub const MAX_CONSTANTS: usize = 131_072;
pub const MAX_VALUES_PER_FN: usize = 131_072;
pub const MAX_ABBREVS_PER_BLOCK: usize = 4_096;
```

#### B. Bitstream Cursor & Abbreviation Engine
- Cấu trúc `BitCursor<'a>`: `bytes: &'a [u8]`, `bit_pos: usize`, hỗ trợ:
  - `read_bits(&mut self, width: u8) -> Result<u64>` (`width <= 64`, đọc LSB-first theo đặc tả LLVM Bitstream).
  - `read_vbr(&mut self, width: u8) -> Result<u64>` (`1 <= width <= 32`, có kiểm tra chống lặp vô hạn khi bit tiếp nối bật mãi).
  - `align_32(&mut self) -> Result<()>`.
  - `read_char6(val: u64) -> char` (`a-z`, `A-Z`, `0-9`, `.`, `_`).
- Hỗ trợ 2 định dạng wrapper:
  - **Raw LLVM Bitcode:** Magic `BC\xc0\xde` (`0x42, 0x43, 0xC0, 0xDE`).
  - **Apple Bitcode Wrapper:** Magic `0x0B17_C0DE` LE (`version`, `offset`, `size`, `cpu_type` → cắt đúng `&bytes[offset..offset + size]`).
- Xử lý đầy đủ 4 built-in abbrev IDs:
  - `END_BLOCK (0)`: `align_32()`, pop stack sub-block.
  - `ENTER_SUBBLOCK (1)`: đọc `block_id` (VBR8), `new_abbrev_len` (VBR4), `align_32()`, `block_len_words` (u32), kiểm tra không vượt biên khối cha.
  - `DEFINE_ABBREV (2)`: hỗ trợ tất cả encoding (`Literal`, `Fixed(n)`, `VBR(n)`, `Array(elem)`, `Char6`, `Blob`).
  - `UNABBREV_RECORD (3)`: đọc `code` (VBR6), `num_ops` (VBR6), và `num_ops` giá trị VBR6.
- Hỗ trợ `BLOCKINFO_BLOCK (0)`: `SETBID (1)`, `BLOCKNAME (2)`, `SETRECORDNAME (3)`, lưu abbreviation dùng chung theo `block_id` cho mọi sub-block cùng loại về sau.

#### C. Giải mã Các Khối LLVM 3.7 IR
Cấu trúc dữ liệu đầu ra công khai (`pub struct LlvmModule`):
- **`TYPE_BLOCK_ID_NEW (17)`:** `Void`, `Half` (`f16`), `Float` (`f32`), `Double` (`f64`), `Integer(bits)`, `Vector { elem, count }`, `Array { elem, len }`, `Struct { name, fields, packed }`, `Pointer { elem, addr_space }`, `Function { ret, params, vararg }`, `Metadata`.
- **`CONSTANTS_BLOCK_ID (11)`:** `INTEGER` (giải mã zig-zag signed VBR), `FLOAT` (`f16`/`f32`/`f64`), `NULL`, `UNDEF`, `AGGREGATE`, `DATA`, `WIDE_INTEGER`.
- **`VALUE_SYMTAB_BLOCK_ID (14)` & `STRTAB_BLOCK_ID (23)`:** ánh xạ `value_id -> symbol_name` cho hàm, biến toàn cục và basic block labels.
- **`FUNCTION_BLOCK_ID (12)`:** Đánh số giá trị tương đối theo quy tắc LLVM 3.7 (mỗi operand ID là `cur_val_id - rel_id`, hỗ trợ forward reference khi `rel_id == 0` hoặc từ `cur_val_id` âm):
  - `INST_BINOP (2)` (`add`, `sub`, `mul`, `udiv`, `sdiv`, `fadd`, `fsub`, `fmul`, `fdiv`, `shl`, `lshr`, `ashr`, `and`, `or`, `xor`, `frem`, `urem`, `srem`).
  - `INST_CAST (3)` (`trunc`, `zext`, `sext`, `fptoui`, `fptosi`, `uitofp`, `sitofp`, `fptrunc`, `fpext`, `bitcast`, `addrspacecast`).
  - `INST_RET (10)`, `INST_BR (11)`, `INST_SWITCH (12)`.
  - `INST_ALLOCA (19)`, `INST_LOAD (20)`, `INST_STORE (24)`, `INST_PHI (16)`, `INST_CALL (34)` (bao gồm calling conv, attributes, callee ID & operand list).
  - `INST_EXTRACTVAL (26)`, `INST_INSERTVAL (27)`, `INST_CMP2 (28)` (`icmp`/`fcmp` + predicate code), `INST_SELECT (29)`, `INST_GEP (43)` (LLVM 3.7 typed `getelementptr`).
- **`METADATA_BLOCK_ID (15)` & `METADATA_ATTACHMENT (16)`:**
  - Phân tích nút `!dx.entryPoints`, `!dx.resources` (cbuffers, SRVs, UAVs, samplers kèm `register` slot, `space`, `name`, `element_type`), `!dx.shaderModel`.
  - Phân tích metadata hàm AIR của Apple Metal (`air.vertex`, `air.fragment`, `air.kernel`, `air.arg_location_id`, `air.buffer`, `air.texture`, `air.sampler`, `air.thread_position_in_grid`).

---

### 2.2 Nâng `DXIL` (SM6) & Apple `metallib` (AIR) sang HLSL / Metal (`src/shader_ast.rs`)

#### A. Bảng ánh xạ DXIL Intrinsics (`@dx.op.*`)
Khi gặp `INST_CALL` gọi `@dx.op.*`, đọc hằng `i32` ở đối số đầu tiên (`dxil_op`):

| Nhóm | Mã `dxil_op` | Ánh xạ HLSL SM6 |
|---|---|---|
| I/O | `4` (`LoadInput`), `5` (`StoreOutput`) | `input.<Semantic>` / `output.<Semantic> = ...` |
| Toán học | `6..33` (`Unary`: `cos`, `sin`, `tan`, `exp`, `log`, `sqrt`, `rsqrt`, `abs`, `saturate`, `ddx`, `ddy`), `35..40` (`Binary`: `fmin`, `fmax`, `imin`, `imax`, `umin`, `umax`), `46..48` (`FMad`/`IMad`), `54..56` (`Dot2`/`Dot3`/`Dot4`) | `cos(x)`, `saturate(x)`, `ddx(x)`, `mad(a,b,c)`, `dot(a,b)` |
| Resource | `57` (`CreateHandle`), `217` (`CreateHandleFromBinding`), `216` (`AnnotateHandle`), `59` (`CBufferLoadLegacy`) | Tra tên thật từ `!dx.resources` / `RDEF` (vd: `g_MVP`, `cbPerFrame.Time`) |
| Texture / Buffer | `60..65` (`Sample`/`SampleLevel`/`SampleGrad`/`SampleCmp`), `66` (`TextureLoad`), `67` (`TextureStore`), `68..69` (`BufferLoad`/`Store`), `139..140` (`RawBufferLoad`/`Store`), `78..79` (`AtomicBinOp`/`AtomicCompareExchange`) | `Tex.Sample(Samp, uv)`, `Tex.Load(...)`, `Buf[idx]`, `InterlockedAdd(...)` |
| Compute / Wave | `80` (`Barrier`), `93..96` (`ThreadId`/`GroupId`/`ThreadIdInGroup`/`FlattenedThreadIdInGroup`), `110` (`WaveIsFirstLane`), `111` (`WaveGetLaneIndex`), `115` (`WaveActiveAllEqual`), `119` (`WaveActiveSum`), `122` (`WaveReadLaneFirst`) | `GroupMemoryBarrierWithGroupSync()`, `SV_DispatchThreadID`, `WaveIsFirstLane()`, `WaveActiveSum(v)` |

#### B. Pass Gom Vector 4 Kênh (4-Channel Vector Coalescing)
- Gom các nhóm `ExtractValue(res, 0..=3)` trên giá trị trả về kiểu `dx.types.ResRet.*` / `dx.types.CBufRet.*` thành **một biến vector duy nhất** `float4 tmpN = AlbedoTex.Sample(LinearSamp, uv);` và thay các lần sử dụng thành `tmpN.x`, `tmpN.y`, `tmpN.z`, `tmpN.w`.
- Áp dụng tương tự cho `StoreOutput` ghi liên tiếp vào 4 cột của cùng 1 `output_sig_id` → `output.Color = float4(r, g, b, a);`.

#### C. CFG Structuring (Dominator Tree cho BasicBlock LLVM)
- Dựng đồ thị khối cơ bản (CFG), tính dominator tree & natural loops để chuyển `br i1 %cond, label %then, label %else` và `switch` thành:
  - `if (cond) { ... } else { ... }`
  - `while (cond) { ... }` / `for (...) { ... }`
  - `switch (sel) { case K: ... break; default: ... }`
- Phát sinh `goto L_bbN;` **chỉ** cho các cạnh không rút gọn được (irreducible CFG), không bao giờ rớt mất lệnh.

#### D. Apple `metallib` (AIR → `.metal`)
- Kết hợp bảng thư mục `MTLB` hiện có (`NAME`, `TYPE`, `OFFT`, `MDSZ`) với `llvm_bitcode::parse_module` trên slice bitcode của từng hàm:
  - Xuất khai báo tham số chuẩn Metal: `vertex`, `fragment`, `kernel`, gắn đúng attribute `[[stage_in]]`, `[[buffer(n)]]`, `[[texture(n)]]`, `[[sampler(n)]]`, `[[thread_position_in_grid]]`, `[[position]]`.
  - Ánh xạ các intrinsic `@air.*`: `air.sample_texture_2d`, `air.read_texture_2d`, `air.write_texture_2d`, `air.dot`, `air.fma`, `air.clamp`, `air.fast_normalize`, `air.wg.barrier`.

---

### 2.3 Mở rộng `DXBC` (SM4/SM5) lên >90 Opcodes (`src/shader_ast.rs`)

- **Bổ sung declarations (`dcl_*`):** `dcl_thread_group` (`[numthreads(x, y, z)]`), `dcl_resource_structured`, `dcl_uav_typed`, `dcl_uav_structured`, `dcl_tgsm_raw`, `dcl_tgsm_structured` (`groupshared`), `dcl_temps` (suy kiểu `float4 r0; int4 r1;` theo tập opcode ghi/đọc từng thanh ghi).
- **Bổ sung instructions:** `sample_l`, `sample_c`, `sample_c_lz`, `sample_d`, `sample_b`, `gather4`, `ld`, `ld_ms`, `ld_structured`, `store_structured`, `ld_raw`, `store_raw`, `imm_atomic_iadd`, `imm_atomic_cmpxchg`, `deriv_rtx` (`ddx`), `deriv_rty` (`ddy`), `discard`, `switch`/`case`/`default`/`endswitch`, `ishl`, `ishr`, `ushr`, `ftoi`, `ftou`, `itof`, `utof`, `sincos`, `rcp`, `exp`, `log`, `lt`, `ge`, `eq`, `ne`, `ilt`, `ige`, `ieq`, `ine`, `ult`, `uge`.
- **Kiểm tra cân bằng ngoặc & thụt lề:** Chuẩn hóa bộ sinh khối `if`/`else`/`endif`/`loop`/`endloop`/`switch`/`endswitch` để tránh lệnh sai số dấu ngoặc khi gặp nested branch.

---

## 3. ĐỢT SÂU 3 — Giải mã Cấu trúc Thực tế (`UE5 Zen`, `V8 .jsc`, `YARV`, `Squirrel`, `VB6 PE`, `BEAM`)

```mermaid
flowchart TB
    subgraph UE5["UE5 Zen Pipeline"]
        Utoc[".utoc / .ucas"] --> Oodle["Kiểm tra Oodle Quantum Header\n(memcpy raw / báo codec chính xác)"]
        Oodle --> ZenPkg["FZenPackageSummary (5.0–5.5)\nNameMap + ImportMap + ExportMap"]
        ZenPkg --> Kismet["src/unreal.rs\ndecompile_kismet_bytecode"]
        Kismet --> UeOut[".hpp + .bp.cs"]
    end
    subgraph V8["V8 & QuickJS Pipeline"]
        Jsc[".jsc (0xC0DE****)"] --> Snap["V8SnapshotReader\n(32b ptr-comp / 64b)"]
        Snap --> Sfi["SharedFunctionInfo\n+ BytecodeArray + ConstantPool"]
        Sfi --> JsCfg["CFG Structuring\n(if/else/while/switch)"]
        JsCfg --> JsOut[".js sạch"]
    end
    subgraph NativeVM["Xoá bỏ marker giả"]
        Yarv["CRuby ibf_header (YARB)"]
        Squir["Squirrel SQFunctionProto::Load"]
        Vb6["VB6 VB5! VA Pointer Chain"]
        Beam["BEAM Compact Terms + case/of"]
    end
```

### 3.1 UE5 Zen Package (`.uasset` ZenStore) → Kismet Blueprint & C++ (`src/ue5_zen.rs`)

#### A. Parser Đầy đủ `FZenPackageSummary` (UE 5.0–5.2 & UE 5.3–5.5)
- Phát hiện phiên bản Zen từ `bHasVersioningInfo`, trường `HeaderSize`, `CookedHeaderSize` và sự khác biệt vị trí `ImportedPublicExportHashesOffset` / `DependencyBundleHeadersOffset` (5.3+) so với `GraphDataOffset` (5.0–5.2).
- Giải mã các bảng bắt buộc (có `checked_add` biên mảng):
  1. **Batch NameMap (`FSerializedNameHeader`):** `num_entries: u32`, `num_string_bytes: u32`, `hash_version: u64`, mảng `[u16; num_entries]` (bit 15 = UTF-16LE, 15 bit thấp = độ dài ký tự), sau đó nối chuỗi UTF-8/UTF-16LE liên tiếp.
  2. **`ImportMap` (`FPackageObjectIndex`, 8 byte/phần tử):** Giải mã 2 bit cao (`TypeMask`):
     - `0`: `ExportIndex`
     - `1`: `ScriptImport` (hash path engine class)
     - `2`: `PackageImport` (tham chiếu package khác)
     - `3`: `Null`
  3. **`ExportMap` (`FZenExportMapEntry`, 72 byte/phần tử):**
     - `CookedSerialOffset: u64`, `CookedSerialSize: u64`
     - `ObjectName: FMappedName` (`name_index: u32`, `extra_index: u32`)
     - `OuterIndex`, `ClassIndex`, `SuperIndex`, `TemplateIndex` (`FPackageObjectIndex` × 4)
     - `PublicExportHash: u64`, `ObjectFlags: u32`, `FilterFlags: u8`
- **Gắn kết với Kismet Decompiler có sẵn:**
  - Chuẩn hóa `CookedSerialOffset` theo `HeaderSize` để cắt đúng payload của từng export là `UFunction` hoặc `UBlueprintGeneratedClass`.
  - Xác định luồng `ScriptBytecodeSize` / bytecode kết thúc tại `EX_EndOfScript (0x53)` (chống tràn bằng `MAX_KISMET_BYTES = 1_048_576`).
  - Gọi trực tiếp **`crate::unreal::decompile_kismet_bytecode(&func_name, slice, &names)`** để sinh file `.bp.cs` và nhúng chữ ký hàm vào `.hpp`.

#### B. Kiểm tra Header Block Oodle trong `.utoc`/`.ucas`
- Khi `compression_method` chứa `"Oodle"`:
  - Đọc byte header quantum (`0x8C` / `0xCC` / nibble loại compressor):
    - Nếu quantum là **uncompressed memcpy block** (raw payload flag): giải nén thẳng ra dữ liệu gốc.
    - Nếu là quantum nén độc quyền (`Kraken`, `Mermaid`, `Selkie`, `Leviathan`): ghi rõ tên sub-codec vào trường chẩn đoán (`"skipped_oodle_kraken"`, `"skipped_oodle_leviathan"`) thay vì thông báo chung chung `"unsupported"`, và giữ nguyên `status = "partial"`. Không nhúng hoặc liên kết thư viện độc quyền.

---

### 3.2 V8 `.jsc` (`bytenode` / Electron / NW.js) Snapshot Deserializer (`src/js_vm.rs`)

- **Header `SerializedCodeData` (V8 8.x – 12.x):**
  - `magic: u32` (`0xC0DE_0000 ^ num_external_refs`), `version_hash: u32`, `source_hash: u32`, `flag_hash: u32`, `payload_length: u32`, `checksum: u32` (tự nhận diện bố cục header 6 word hay 5 word + reservation table theo `payload_length` khớp với `bytes.len()`).
- **Trình giải tuần tự hóa có giới hạn (`V8SnapshotReader`):**
  - Tự động phát hiện độ rộng slot: **pointer-compressed 4 byte** (Electron/Node x64 đời mới) hay **uncompressed 8 byte**.
  - Hỗ trợ tập opcode cốt lõi của `Serializer`/`Deserializer`: `kNewObject`, `kBackref`, `kRootArray`, `kFixedRawData`, `kVariableRawData`, `kRepeat`, `kHotObject`, `kSynchronize`, `kOffHeapBackingStore`.
  - Tái tạo đối tượng heap tối thiểu: `SeqOneByteString`, `SeqTwoByteString`, `ConsString`, `FixedArray` (`constant_pool`), `SharedFunctionInfo` (tên hàm, `formal_parameter_count`), `BytecodeArray` (`length`, `frame_size`, `parameter_size`, tham chiếu `constant_pool`).
  - **Giới hạn an toàn:** `MAX_V8_OBJECTS = 65_536`, `MAX_V8_DEPTH = 32`, `MAX_V8_BYTES = 64 * 1024 * 1024`.
- **Fallback minh bạch:** Nếu `version_hash` không khớp layout tự động hoặc snapshot bị hỏng, hạ cấp về bộ quét chuỗi/bytecode cũ **và** gắn `status = "partial"` + `mode = "heuristic_fallback"` (không giả vờ `complete`).
- **Liên kết Constant Pool & Cấu trúc hóa CFG (Ignition + QuickJS):**
  - Tra trực tiếp `constant_pool[idx]` cho `LdaGlobal`, `StaGlobal`, `GetNamedProperty`, `SetNamedProperty`, `LdaConstant`, `CreateClosure` (đệ quy tái tạo hàm lồng nhau & class method).
  - Bổ sung dominator-based CFG structuring cho cả V8 Ignition (`Jump`, `JumpIfTrue`, `JumpIfFalse`, `JumpLoop`, `SwitchOnSmiNoFeedback`) và QuickJS (`OP_if_false`, `OP_if_true`, `OP_goto`) → xuất `if (...) { ... } else { ... }`, `while (...) { ... }`, `switch (...) { ... }` sạch.

---

### 3.3 Xóa bỏ Toàn bộ Marker Giả ở `YARV`, `Squirrel`, `VB6 PE`, `BEAM`

#### A. Ruby YARV (`src/game_vm_extra.rs`)
- Giải mã chuẩn **`ibf_header`** của CRuby 2.6 – 3.4:
  - `magic: [u8; 4]` (`"YARB"`), `major_version: u32`, `minor_version: u32`, `size: u32`, `extra_size: u32`, `iseq_list_size: u32`, `global_object_list_size: u32`, `iseq_list_offset: u32`, `global_object_list_offset: u32`, `platform: u32`.
- Đọc bảng đối tượng (`T_STRING`, `T_SYMBOL`, `T_FIXNUM`, `T_ARRAY`, `T_HASH`, `T_REGEXP`) và `rb_iseq_constant_body` (`iseq_encoded`, `local_table`, `param`, `catch_table`).
- Chỉ giữ đường đọc `YBC\0` như nhánh legacy tương thích unit test cũ (đánh dấu `format = "yarb_synthetic_legacy"`).

#### B. Squirrel `.cnut` (`src/game_vm_extra.rs`)
- Giải mã chuẩn stream nhị phân **`SQFunctionProto::Load`**:
  - Magic `0xFAFA`, tag `"SQIR"` (`0x53514952`), chuỗi có độ dài `u32` (phát hiện 32-bit vs 64-bit `SQInteger`/`SQFloat` qua kiểm tra tag `OT_STRING`/`OT_INTEGER`/`OT_FLOAT` đầu tiên).
  - Thứ tự đọc: `_sourcename`, `_name`, `_nliterals`, `_nparameters`, `_noutervalues`, `_nlocalvarinfos`, `_nlineinfos`, `_ndefaultparams`, `_ninstructions`, `_nfunctions`, `_stacksize`, `_bgenerator`, `_varparams`.
  - Đọc mảng literals, local var names, `SQInstruction` (`arg1: i32, op: u8, arg0: u8, arg2: u8, arg3: u8`), đệ quy các hàm con `_functions`, xác thực footer `"RIQS"`.
  - Chỉ giữ đường đọc `SQOP` như nhánh legacy tương thích unit test cũ.

#### C. Visual Basic 6 `VB5!` PE (`src/delphi_vb6_ast.rs`)
- Theo chuỗi con trỏ VA thật từ PE32 (tự phát hiện `P-Code` vs `Native x86_32`):
  1. Tìm `"VB5!"` trong section thực thi/dữ liệu → `VBHeader` (`szProjectName`, `lpProjectInfo`, `lpGuiTable`, `lpExternalTable`).
  2. `ProjectInfo` → `lpObjectTable`, `lpNativeCode`, `dwCompileType`.
  3. `ObjectTable` → `wTotalObjects`, `lpObjectArray` gồm mảng `PublicObjectDescriptor` (`lpObjectInfo`, `lpszObjectName`, `dwMethodCount`, `lpMethodNames`).
  4. `ObjectInfo` & `OptionalObjectInfo` → danh sách control trên Form, bảng event handler, và địa chỉ entry point cho từng method (nếu là P-Code → đưa vào `decompile_vb6_pcode`; nếu là Native → gọi `onecall::decompile` dưới ABI `__stdcall` x86_32 với `Me: Form`).
- Giữ đường quét `VBP1` chỉ như fallback cho unit test cũ.

#### D. Erlang / Elixir `BEAM` (`src/backend_vm.rs`)
- Trong chunk `Code`, viết bộ giải mã đầy đủ **BEAM compact-term encoding**:
  - Tag 3-bit thấp: `0=u` (literal unsigned), `1=i` (signed int), `2=a` (atom index → tra `AtU8`/`Atom`), `3=x` (arg/temp reg `X0..`), `4=y` (stack slot `Y0..`), `5=f` (label), `6=c` (char), `7=z` (extended tag: `list`, `float_reg`, `alloc_list`, `literal` → tra `LitT`).
- Nâng cấu trúc lệnh chính: `label`, `func_info`, `allocate`/`deallocate`, `move`, `call`/`call_only`/`call_last`/`call_ext`/`call_ext_only`, `bif0..3`, `is_eq_exact`, `is_ne_exact`, `is_integer`, `is_atom`, `select_val`, `select_tuple_arity`, `put_tuple2`, `get_hd`/`get_tl`, `return`.
- Tái tạo cụm `select_val` / `select_tuple_arity` + chuỗi kiểm tra `is_*` thành câu lệnh `case ... of ... end` (Erlang) hoặc `case ... do ... end` (Elixir) có thụt lề chuẩn.

---

## 4. ĐỢT NÂNG CẤP DFIR, CTI, DEOBFUSCATION & FRONTIER AUDITING (Tier 1 `P0 → P1 → P2` → Tier 2 → Tier 3)

> **Đồng bộ hóa tên file chuẩn:** Toàn bộ tên module trong Mục 4–6 đã được thống nhất 100% với [DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md](DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md) và [MALWARE_ANALYSIS_TIER1_SPEC.md](MALWARE_ANALYSIS_TIER1_SPEC.md).

### Bảng Ưu tiên Triển khai theo Hiệu quả (ROI) & Tier

| Ưu tiên / Tier | Lệnh CLI | MCP Tool (`readOnlyHint=true`) | Module mới (tên chuẩn) | Giải quyết bài toán |
|---|---|---|---|---|
| **P0 (#1) · T1** | `cuts malware-triage` | `triage_malware` | `src/malware_triage.rs` | Báo cáo DFIR 1-chạm: Entropy/Overlay, Imphash/Rich/TLSH, Authenticode tĩnh, IOC + tra cứu offline `.cuts-ioc` |
| **P0 · CTI** | `cuts ioc-db-build` | *(CLI build-time)* | `src/ioc_db.rs` | Nén Infoblox CSV/JSON (**CC BY 4.0**) thành `.cuts-ioc` tra cứu `O(log N)` offline (giữ `attribution`) |
| **P0 · CTI** | `--export-stix2 <PATH>` | *(tham số chung)* | `src/stix2_export.rs` | Xuất **OASIS STIX 2.1 Bundle** (UUIDv5 tất định, RFC 3339 thuần `std::time` — **0 `chrono`**) |
| **P0 (#2) · T1** | `cuts api-hash-resolve` | `resolve_api_hashes` | `src/api_hash.rs` | Giải mã ROR13 / DJB2 / FNV-1a / CRC32 / SDBM / Murmur3_32 & gắn chú thích thẳng vào `.cuts` |
| **P0 (#3) · T1** | `cuts string-decode` | `decode_obfuscated_strings` | `src/string_decode.rs` | Kiểu FLOSS: stack strings, tight/emulated strings (`emulate.rs`), XOR / RC4 / Base64 / Hex |
| **P0 · Deobf** | `--dse` (cờ chung) | *(tham số decompile)* | `src/deobfuscate_dse.rs` | **Dead Store Elimination** thuần IR/SSA (học từ `ergrelet/triton-bn`, ghép với MBA folding) |
| **P1 (#4) · T1** | `cuts yara-scan` | `scan_yara` | `src/yara_scan.rs` | Engine YARA thuần Rust offline + signature pack + feature `yara = ["dep:yara-x"]` (tắt mặc định) |
| **P1 (#5) · T1** | `cuts capa-map` | `map_mitre_capabilities` | `src/capa_map.rs` | Rule engine TOML (`assets/capa_rules/`) ánh xạ MITRE ATT&CK v15/v16 kèm bằng chứng VA/API/String |
| **P1 (#6) · T1** | `--zip-password <PW>` | `zip_password` (tham số chung) | `src/quarantine_zip.rs` | Đọc & giải mã mẫu `.zip` (`ZipCrypto` & `WinZip AE-1/AE-2 AES`) 100% trong RAM, chặn zip-bomb `>100:1` |
| **P2 (#7) · T1** | `cuts dropper-triage` | `triage_dropper` | `src/dropper_triage.rs` | Office VBA (OLE2/OOXML/XLM), PDF JS/Stream, `.lnk`, `.msi`, `.hta`/`.vbs`/`.vbe`/`.wsf` |
| **Tier 2 · S4** | `cuts auto-unpack` | `unpack_sample` *(opt-in)* | `src/auto_unpack.rs` | Micro-emulation PE/ELF `W → X` OEP + Dump + IAT Reconstructor (`<= 60s`, `<= 128 MiB`) |
| **Tier 2 · S4** | `cuts config-extract` | `extract_config` | `src/config_extract.rs` | Backward slicing từ sink + `emulate.rs` nhả C2/URL/key/mutex JSON |
| **Tier 2 · S4** | `cuts sim-index` / `sim-match` | `match_similarity` | `src/sim_index.rs` | CFG + normalized IR 3-gram MinHash 128-lane + LSH (`16 × 8`) Family Attribution (`.cuts-sim`) |
| **Tier 3 · S5** | `cuts mem-triage` | `triage_memory_dump` | `src/mem_triage.rs` | **Clean-room thuần Rust** Windows `MDMP` & ELF Core (unbacked `RWX`, hook diff — **0 Volatility VSL**) |
| **Tier 3 · S6** | `cuts taint-audit` | `audit_taint` | `src/taint_audit.rs` | Inter-procedural summary-based `Source → Sink` taint (Blue Team) |
| **Tier 3 · S6** | `cuts uefi-triage` | `triage_uefi` | `src/uefi_triage.rs` | Quét EFI `_FVH` / FFS / DXE / SMM bootkit audit |
| **Tier 3 · S6** | `cuts iot-fs` | `extract_iot_fs` | `src/iot_fs.rs` | Feature `iot-fs = ["dep:backhand"]`: SquashFS v4 + JFFS2/UBIFS → `mips`/`riscv`/`arm32`/`xtensa` |

> **An toàn MCP & Địa chỉ hex:** Các công cụ read-only khai báo `readOnlyHint = true`, `destructiveHint = false`, `openWorldHint = false` và ghim cứng trong `destructive_open_world_and_read_only_tools_are_pinned_by_name` tại `src/bin/cuts-mcp.rs`. Mở rộng `encode_addresses()` trong `src/mcp_json.rs` để luôn xuất hex `0x...` cho các khóa mới: `"oep_address"`, `"iat_base"`, `"unbacked_start"`, `"unbacked_end"`, `"sink_address"`, `"source_address"`, `"dse_block_va"`.

```mermaid
flowchart LR
    Src["Mẫu thường hoặc\n.zip khóa mật khẩu\n(--zip-password infected)"] --> Zip["quarantine_zip.rs\n(ZipCrypto / WinZip AES-CTR\nRAM only, ratio <= 100:1)"]
    Zip --> Iso["isolation::worker\n(Job Objects / setrlimit)"]
    Iso --> Triage["P0: malware_triage.rs\n(Entropy / Imphash / Rich /\nTLSH / Authenticode / IOC)"]
    IocDb["ioc_db.rs\n(Infoblox CC BY 4.0\n.cuts-ioc O(log N))"] --> Triage
    Iso --> ApiHash["P0: api_hash.rs\n(ROR13 / DJB2 / FNV-1a / CRC32 / Murmur3)"]
    Iso --> Floss["P0: string_decode.rs\n(Stack / Emulate / XOR / RC4 / B64)"]
    Iso --> Dse["P0: deobfuscate_dse.rs\n(Backward Liveness DSE\n+ MBA folding)"]
    Iso --> Yara["P1: yara_scan.rs\n(Pure-Rust + feature yara-x)"]
    Iso --> Drop["P2: dropper_triage.rs\n(VBA / PDF / LNK / MSI / HTA / VBE)"]
    Triage & ApiHash & Floss & Yara --> Capa["P1: capa_map.rs\n(MITRE ATT&CK v15/v16)"]
    Triage & Capa & Yara --> Stix["stix2_export.rs\n(STIX 2.1 UUIDv5, 0 chrono)"]
    Stix --> OpenCti["Sidecar: opencti-connector\n(Apache-2.0, tmpfs noexec)"]
    Dse -.-> Triton["Sidecar: triton-sidecar\n(Apache-2.0, JSON IPC)"]
    Floss & ApiHash --> T2["Tier 2: auto_unpack / config_extract / sim_index"]
    T2 --> T3["Tier 3: mem_triage / taint_audit / uefi_triage / iot_fs"]
```

---

### 4.1 `[P0 — Ưu tiên #1]` `malware-triage`, `ioc-db-build` & `stix2_export` (`src/malware_triage.rs`, `src/ioc_db.rs`, `src/stix2_export.rs`)

- **Shannon Entropy (`0.00..=8.00` bits/byte):** Toàn file, từng section (`SectionEntropy`, cờ `suspicious: entropy >= 7.2`), và **PE Overlay** (tách riêng vùng `WIN_CERTIFICATE` Authenticode khỏi payload giấu sau đuôi file). Gắn cờ khi có magic nhúng (`MZ`, `PK\x03\x04`, `7z\xbc\xaf`, `Rar!`, `%PDF-`, `MSCF`).
- **Hợp đồng Rust (`src/malware_triage.rs` — tái sử dụng `pe_header.rs`, `pe_metadata.rs`, `crypto_hash.rs`, `strings.rs`):**
  ```rust
  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct HashBundle {
      pub md5: String,                 // RFC 1321 thuần Rust (chỉ dùng cho chuẩn DFIR)
      pub sha1: String,                // RFC 3174 thuần Rust
      pub sha256: String,              // crate sha2
      pub imphash: Option<String>,     // MD5(lowercase("dll.func,...")) từ pe_metadata.rs
      pub rich_hash: Option<String>,   // XOR-decrypt DanS..Rich từ pe_header.rs
      pub tlsh: Option<String>,        // Trend Micro T1... (70 hex chars, thuần Rust ~150 dòng)
  }

  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct SectionEntropy {
      pub name: String,
      pub virtual_address: u64,
      pub raw_size: u64,
      pub entropy: f64,
      pub suspicious: bool,            // >= 7.2
  }

  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct TriageReport {
      pub artifact_id: String,
      pub format: String,
      pub hashes: HashBundle,
      pub file_entropy: f64,
      pub overlay_bytes: u64,
      pub overlay_entropy: Option<f64>,
      pub sections: Vec<SectionEntropy>,
      pub signature_status: String,    // "unsigned" | "valid_digest_offline" | "digest_mismatch"
      pub iocs: IocSet,
      pub offline_matches: Vec<OfflineIocMatch>,
      pub risk_flags: Vec<String>,
      pub confidence: &'static str,    // "observed"
  }
  ```
- **Authenticode Tĩnh (0 kết nối mạng):** Đọc `WIN_CERTIFICATE` (`0x0002`) ASN.1 DER PKCS#7, trích `subject`/`issuer`/`serial`/`not_before`/`not_after`/timestamp, và xác thực **Authenticode PE Image Digest** (loại trừ `CheckSum`, DataDirectory `Certificate Table`, và bảng chứng chỉ).
- **Trình lọc IOC Tự động:** `ipv4` (loại `0.0.0.0` và version quad, gắn nhãn RFC1918), `ipv6`, `domains` (TLD hợp lệ, loại `.dll/.exe/.sys/.rs/.cs/.pdb`), `urls`, `mutexes`, `named_pipes`, `registry_persistence` (`Run`, `RunOnce`, `Services`, `Winlogon`, `IFEO`, `TaskCache`, `COM`), `crypto_wallets` (`BTC` Base58Check/Bech32, `ETH`, `XMR`, `TRX`).
- **Infoblox Offline IOC Database (`src/ioc_db.rs`, CC BY 4.0):**
  - `cuts ioc-db-build --input <infoblox-dir> --output <infoblox.cuts-ioc>`.
  - Chuẩn hóa lowercase/defang (`[.]` → `.`), sắp xếp mảng `(indicator_bytes, meta_offset)` để tra cứu binary search `O(log N)` không cần SQLite hay `unsafe` mmap.
  - Giữ `IocDbHeader { format_version: 1, source_name: "infobloxopen/threat-intelligence", license: "CC BY 4.0", attribution, built_at_unix, indicator_count }` và nhúng `attribution` vào mọi `OfflineIocMatch`.
- **Xuất OASIS STIX 2.1 (`src/stix2_export.rs`, cờ `--export-stix2 <PATH>`):**
  - Sinh **UUIDv5 tất định** dưới namespace OASIS STIX (`00abedb4-aa42-466c-9c01-fed23315a943`) băm `(object_type, canonical_key)` để OpenCTI không nhân bản object.
  - Ánh xạ: `file` (`hashes`, `x_cuts_imphash`, `x_cuts_tlsh`), `malware`, `url`/`ipv4-addr`/`domain-name`, `indicator` (`stix` & `yara`), `attack-pattern` (`mitre-attack`), và `relationship` (kèm `attribution` CC BY 4.0).
  - Format thời gian RFC 3339 thuần `std::time::SystemTime` — **tuyệt đối không dùng `chrono`**.
- **Giới hạn & Hiệu năng:** `MAX_TRIAGE_BYTES = 512 MiB`, `MAX_IOCS_PER_CATEGORY = 1_000`, mục tiêu `< 150 ms` / PE `10 MiB`.

---

### 4.2 `[P0 — Ưu tiên #2]` `api-hash-resolve` — Giải mã API Hashing (`src/api_hash.rs`)

- **Họ thuật toán:** `Ror13` (gồm biến thể Metasploit `uppercase_utf16_module + ror13(func)`), `Ror7`, `AddRor13`, `Crc32Ieee` (`0xEDB8_8320`), `Crc32C` (`0x82F6_3B78`), `Djb2 { seed: 5381 }` (`*33+c` & `*33^c`), `Sdbm`, `Fnv1a32`, `Fnv1a64`, `Murmur3_32`, `JenkinsOaat` (`exact` / `ascii_lowercase` / `ascii_uppercase` / `utf16le`, hỗ trợ `--ror-bits` & `--seed`).
- **Từ điển Export Sạch:** Nhúng bảng nén `assets/api_hashes/win_core.bin` (sinh offline bởi `tools/gen_api_hashes.py` từ bảng prototype sạch MinGW-w64 trong `src/decompile/library_types.rs` gồm mạng `wininet.dll`/`winhttp.dll`/`ws2_32.dll`, `advapi32.dll`, `bcrypt.dll`, `crypt32.dll`, và hệ thống cốt lõi) + hỗ trợ `--extra-dll <PATH>`.
- **Tự động phát hiện & Annotation:** Nhận diện vòng lặp duyệt PEB (`gs:[0x60]` / `fs:[0x30]`), quét `src/search.rs` immediate + bảng hằng `u32`/`u64` `.rdata`/`.data`, trả `ResolvedApiHash { address, algo, hash_hex, dll, function, confidence: "inferred" }`. Cờ `--apply-annotations` lưu thẳng vào `.cuts`.

---

### 4.3 `[P0 — Ưu tiên #3]` `string-decode` & `deobfuscate_dse` (`src/string_decode.rs`, `src/deobfuscate_dse.rs`)

- **`src/string_decode.rs` (3 engine kiểu FLOSS):**
  1. **Stack Strings:** Quét `Effect::Store` trong `src/ir.rs` theo `(base_reg, offset)` tăng dần (x86/x86-64/AArch64), gom cả ghi byte/word/dword/qword/XMM.
  2. **Tight Strings & Emulated Decoders:** Xếp hạng hàm giải mã nghi vấn và chạy `emulate::run_bounded()` (trần `50_000` lệnh/hàm, `MAX_CANDIDATE_DECODERS = 64`, 0 syscall).
  3. **Static Blob Scanner:** XOR 1 byte (`0x01..=0xFF`), rolling/repeating XOR 2/4/8 byte (crib + điểm tần suất), ADD/SUB 1 byte, RC4 KSA detector (`0..=255` swap loop), Base64 (chuẩn/URL-safe/double-Base64/UTF-16LE), và Hex. Tự động lọc lại IOC trên mọi chuỗi vừa giải mã.
- **`src/deobfuscate_dse.rs` (Dead Store Elimination thuần Rust học từ `ergrelet/triton-bn`, gắn cờ `--dse` trong `src/deobfuscate.rs`):**
  - Chạy **Backward Liveness Pass** trực tiếp trên `src/ir.rs` & `src/ssa.rs`: khởi tạo `live_regs` / `live_mem_slots` tại cạnh ra, duyệt ngược đánh dấu xóa mọi `Store`/`Assign` không còn live và không có side-effect (tối đa `8` vòng fixed-point).
  - Xen kẽ với pass `Z_2^64` MBA folding của `src/deobfuscate.rs`, kiểm định tương đương bằng differential test trên `emulate.rs`.
  - Trả `DseReport { block_va, removed_instructions, remaining_instructions, rounds, saved_to_annotation }`.

---

### 4.4 `[P1 — Ưu tiên #4]` `yara-scan` — Engine YARA / `yara-x` (`src/yara_scan.rs`)

- **Kiến trúc Dual-Backend:**
  1. **Backend mặc định thuần Rust (0 crate ngoài, chạy `--locked --offline`):** Hỗ trợ `meta`, `strings` (`ascii`, `wide`, `nocase`, `fullword`, `xor`, `base64`, hex wildcard `{ 4D 5A ?? [2-16] ( E8 | E9 ) }`, regex giới hạn), `condition` (`filesize`, `uint8/16/32`, `entrypoint`, `#a`, `@a[i]`, `$a at/in`, `any/all/N of`, `pe.*`, `math.entropy`), kèm signature pack packer/crypter sạch trong `assets/yara/` (`UPX`, `VMProtect`, `Themida`, `ASPack`, `MPRESS`, `Enigma`, `ConfuserEx`, `.NET Reactor`, `PyArmor`, `PyInstaller`, `Nuitka`, `Bytenode`, `AutoIt`, `NSIS`, `InnoSetup`).
  2. **Feature Cargo `yara = ["dep:yara-x"]` (tắt mặc định):** Biên dịch bằng `yara_x::Compiler` sau trait `YaraBackend`, trả `Vec<YaraMatch { rule, namespace, tags, strings, meta }>`, hỗ trợ `--emit-draft` sinh bản nháp luật YARA từ hằng đặc trưng.

---

### 4.5 `[P1 — Ưu tiên #5]` `capa-map` — Rule Engine MITRE ATT&CK (`src/capa_map.rs`)

- Parser TOML cho `assets/capa_rules/*.toml`, hỗ trợ toán tử `all` / `any` / `count >= N` và `scope = function | file`.
- Hợp nhất 5 nguồn: `pe_metadata` imports + `api_hash` + `strings`/`string_decode` + `crypto_hash`/`pqc_crypto` + `callers`/HIR (`cpuid`/`rdtsc`/`gs:[0x60]`/`RWX`/`syscall`).
- Bắt buộc đính kèm bằng chứng `{ function_va, matched_apis, matched_strings, matched_constants, confidence }` cho các kỹ thuật: `T1055` (Process Injection), `T1056.001` (Keylogging), `T1555` (Credential Access), `T1497` (Anti-VM/Anti-Debug), `T1486` (Ransomware), `T1547`/`T1053` (Persistence), `T1071`/`T1105` (C2/Download), `T1027`/`T1140` (Obfuscation).

---

### 4.6 `[P1 — Ưu tiên #6]` `quarantine_zip` — Đọc ZIP Mã hóa trong RAM (`src/quarantine_zip.rs`)

```rust
pub const DEFAULT_MAX_ZIP_ENTRY_BYTES: u64 = 256 << 20; // 256 MiB
pub const DEFAULT_MAX_COMPRESSION_RATIO: u64 = 100;

pub struct QuarantinedEntry {
    pub archive_sha256: String,
    pub entry_name: String,
    pub entry_sha256: String,
    pub bytes: Vec<u8>, // Không bao giờ ghi ra ổ đĩa dạng file thực thi
}

pub fn read_zip_entry_in_memory(
    zip_path: &Path,
    password: &str,
    entry_index: Option<usize>,
    max_bytes: u64,
    max_ratio: u64,
) -> Result<QuarantinedEntry>;
```
- **Tái sử dụng crate `zip` hiện có** (`deflate-flate2-zlib-rs`, không kéo `zopfli`) cùng bộ giải mã thuần Rust cho **PKWARE `ZipCrypto`** và **WinZip `AE-1`/`AE-2` (`AES-128/192/256` CTR + `HMAC-SHA1-80`)** qua `aes`, `ctr`, `flate2`.
- Chặn path traversal (`..`, absolute path, symlink), đọc bằng `Read::take(max_bytes + 1)` và chặn zip-bomb `> 100:1`. Thiếu mật khẩu trả `status = "encrypted_zip_requires_password"`. Tùy chọn chung `--zip-password <PWD>` áp dụng xuyên suốt mọi lệnh DFIR & MCP.

---

### 4.7 `[P2 — Ưu tiên #7]` `dropper-triage` — Tài liệu & File Mồi Nhử (`src/dropper_triage.rs`)

1. **Office VBA Macro (`OLE2` CFBF `D0 CF 11 E0 A1 B1 1A E1` & `OOXML` → `vbaProject.bin`):** Bộ đọc MS-CFB + giải nén **MS-OVBA RLE**, phát hiện Excel 4.0 XLM, đánh dấu `AutoOpen`/`Document_Open`/`Shell`/`WScript.Shell`/`powershell`/`CreateObject`/`URLDownloadToFile`, cảnh báo **VBA Stomping**.
2. **PDF Lure (`%PDF-1.x`):** Giải nén `/FlateDecode`, `/ASCIIHexDecode`, `/ASCII85Decode`, `/LZWDecode`; bóc `/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFiles`, `/RichMedia`, `/URI`.
3. **Windows Shortcut `.lnk` (`MS-SHLLINK`, `0x0000_004C`):** Giải `ShellLinkHeader`, `LinkInfo`, `StringData` (`COMMAND_LINE_ARGUMENTS`, `ICON_LOCATION`), `ExtraData` (`TrackerDataBlock`), cảnh báo LOLBin & độn khoảng trắng.
4. **Windows Installer `.msi` (`OLE2` CFBF):** Đọc `_StringPool`/`_StringData` → dump `CustomAction` (DLL/Script/EXE), `InstallExecuteSequence`, `Binary` streams, `.cab` (`MSCF`).
5. **Script & HTA (`.hta`, `.vbs`, `.vbe`, `.wsf`, `.js`):** Bóc `<script>` & ActiveX, giải mã thuần Rust **`VBScript.Encode` / `JScript.Encode` (`#@~^...^#~@`)**, rút gọn `Chr()`/`ChrW()` và gắn cờ `Execute`/`Eval`.

---

### 4.8 Tier 2 — `auto_unpack`, `config_extract` & `sim_index` (Sprint 4)

- **`src/auto_unpack.rs` (+ mở rộng `src/emulate/memory.rs` & `stubs.rs`):**
  - Whole-image PE/ELF mapper với quyền trang `R/W/X` và cờ **`written_by_emu`**.
  - Môi trường giả lập tối thiểu: `PEB`/`TEB`/`LDR_DATA_TABLE_ENTRY`, Export Directory giả, WinAPI unpacker stubs (`VirtualAlloc*`, `VirtualProtect`, `HeapAlloc`, `GetModuleHandleA/W`, `LoadLibraryA/W`, `GetProcAddress`, `IsDebuggerPresent` → `0`, `CheckRemoteDebuggerPresent` → `0`, `NtQueryInformationProcess`, monotonic tick counter + spin-loop skip).
  - Bắt chuyển trạng thái **`W → X`** tìm ứng viên **OEP**, dump ảnh RAM đã giải mã, quét con trỏ vùng `IMPORT_BASE` tái tạo **IAT**, xuất `UnpackReport` (OEP VA, số API khôi phục, entropy trước/sau). Ngân sách: `<= 60s`, `<= 128 MiB`.
- **`src/config_extract.rs`:**
  - Tìm sink mạng/webhook/crypto → **backward slicing** (`src/ssa.rs` + `src/data_refs.rs`) gom địa chỉ blob + key/IV + hàm giải mã → chạy cô lập trong `emulate.rs` → trích xuất cấu trúc JSON (`host:port`, `uri`, `campaign_id`, `mutex`, `bot_token`, `public_key`, `sleep_ms`).
- **`src/sim_index.rs` (`cuts sim-index` & `cuts sim-match`):**
  - Trích đặc trưng bất biến compiler (CFG topology + normalized IR 3-grams + constants + API calls) → **MinHash 128-lane** → **LSH bands (`16 × 8`)** lưu file `.cuts-sim`, đạt ngưỡng tương đồng `>= 0.70` giữa cùng nguồn compile `-O0` và `-O2`.

---

### 4.9 Tier 3 — Clean-Room `mem_triage`, `taint_audit`, `uefi_triage`, `iot_fs` & 2 Sidecars (Sprint 5–6)

- **`src/mem_triage.rs` (Clean-room 100% — KHÔNG dùng `Volatility 3` VSL v1.0):**
  - Đọc Windows Minidump (`MDMP`: `MemoryInfoList`, `ModuleList`, `Memory64List`) & Linux ELF Core (`PT_LOAD`, `NT_FILE`).
  - Tìm vùng `MEM_PRIVATE`/`RWX` không gắn file đĩa (`unbacked_start`..`unbacked_end`), diff `.text` giữa RAM vs đĩa (`--clean-sysroot`) để bắt inline hook (`jmp rel32`, `mov rax; jmp rax`) & indirect syscall, kiểm tra process hollowing.
- **`src/taint_audit.rs` (Blue Team):**
  - Phân tích **summary-based inter-procedural taint** bottom-up trên `callers`/`callees` + `ssa.rs`: `arg_i -> ret` / `arg_i -> sink_k` cho `memcpy`/`strcpy`/`system`/`sqlite3_exec`/`Runtime.exec`.
- **`src/uefi_triage.rs` & `src/iot_fs.rs`:**
  - UEFI SPI Flash: quét `_FVH`, FFS, PE32+ DXE/SMM driver & SMI handler nhạy cảm → chuyển thẳng sang `pe_metadata` + `decompile` + `taint_audit`.
  - IoT Firmware: `#[cfg(feature = "iot-fs")]` dùng `backhand` (SquashFS v4 thuần Rust) + parser JFFS2/UBIFS → chuyển vào `mips.rs`/`riscv.rs`/`arm32.rs`/`xtensa.rs`.
- **CUTS Studio (`src/studio_server.rs`):** Bổ sung 5 tab (**Triage/IOC**, **Entropy**, **MITRE ATT&CK**, **Similarity**, **Taint Path**) và nút xuất **STIX 2.1**.
- **2 Sidecar Docker/IPC tách biệt (Apache-2.0):**
  1. **`integrations/opencti-connector/`** (`INTERNAL_ENRICHMENT`, Python 3.12 + `pycti`): nhận `Artifact`, nạp bytes vào `tmpfs` (`noexec,nosuid,nodev`), gọi subprocess `cuts malware-triage --ioc-db /opt/cuts-data/infoblox.cuts-ioc --export-stix2 ...` (`timeout=120s`, `env={}`), đẩy qua `helper.send_stix2_bundle()`, xóa sạch file tạm trong `finally`.
  2. **`integrations/triton-sidecar/`** (Triton + Bitwuzla/Z3, `0` mạng): giao tiếp `stdin/stdout` length-prefixed JSON với 3 `op` (`solve_opaque_predicate`, `dse_block`, `collapse_vm_handlers`); `cuts` chỉ lưu kết quả vào `annotations.rs` (`source: "triton-sidecar"`), **không** tự sửa file gốc.

---

## 5. Ma trận Kiểm định Thực địa (Real-Binary Verification) & Definition of Done

### 5.1 Tệp tạo mới / chỉnh sửa theo đợt

| Đợt | File tạo mới | File chỉnh sửa |
|---|---|---|
| **Đợt 1** | `src/decompile/lang_emit.rs`, `src/dotnet_aot.rs` | `src/dev_polish.rs`, `src/go_moduledata.rs`, `src/go_ast.rs`, `src/rust_ast.rs`, `src/decompile/abi.rs`, `src/delphi_vb6_ast.rs`, `src/systems_func_ast.rs`, `src/decompile/mod.rs`, `src/csharp_ast.rs`, `src/artifact.rs`, `src/reconstruct.rs`, `tests/common/checks.rs`, `tests/fuzz_targets.rs`, `fuzz/Cargo.toml` *(fuzz target `dotnet_nativeaot`)* |
| **Đợt 2** | `src/llvm_bitcode.rs` | `src/lib.rs`, `src/shader_ast.rs`, `tests/common/checks.rs`, `tests/fuzz_targets.rs`, `fuzz/Cargo.toml` |
| **Đợt 3** | *(không cần file mới bắt buộc)* | `src/ue5_zen.rs`, `src/js_vm.rs`, `src/game_vm_extra.rs`, `src/backend_vm.rs`, `src/delphi_vb6_ast.rs`, `tests/polyglot_all_languages_e2e.rs` |
| **DFIR / CTI (S1–S6)** | `src/quarantine_zip.rs`, `src/ioc_db.rs`, `src/malware_triage.rs`, `src/stix2_export.rs`, `src/api_hash.rs`, `src/string_decode.rs`, `src/deobfuscate_dse.rs`, `src/yara_scan.rs`, `src/capa_map.rs`, `src/dropper_triage.rs`, `src/auto_unpack.rs`, `src/config_extract.rs`, `src/sim_index.rs`, `src/mem_triage.rs`, `src/taint_audit.rs`, `src/uefi_triage.rs`, `src/iot_fs.rs`, `assets/{api_hashes,capa_rules,yara}/`, `tools/{gen_api_hashes.py,validate_stix2.py}`, `integrations/{opencti-connector,triton-sidecar}/`, `tests/fixtures/malware_sim/`, `tests/dfir_suite_e2e.rs` | `Cargo.toml` *(feature tắt mặc định `yara`, `iot-fs`, `z3-solver`)*, `src/lib.rs`, `src/main.rs`, `src/mcp_json.rs`, `src/bin/cuts-mcp.rs`, `src/isolation/worker.rs`, `src/emulate/{memory,stubs}.rs`, `src/deobfuscate.rs`, `src/studio_server.rs`, `src/artifact.rs`, `tests/common/checks.rs`, `tests/fuzz_targets.rs`, `fuzz/Cargo.toml` *(`fuzz_quarantine_zip`, `fuzz_dropper_triage`, `fuzz_mem_triage`, `fuzz_uefi_triage`)* |
| **Bổ sung A & B (Delta)** | `src/pe_builder.rs`, `src/authenticode.rs`, `src/elf_macho_builder.rs`, `src/decompile/clean_code.rs`, `src/project_emitter.rs`, `tests/pe_builder_and_clean_emit_e2e.rs` | `Cargo.toml` *(giữ nguyên offline `Cargo.lock`: `p256` + `sha2` + DER/RSA thuần Safe Rust, 0 crate mới)*, `src/lib.rs`, `src/main.rs`, `src/mcp_json.rs`, `src/decompile.rs`, `src/dev_polish.rs` *(v2)*, `src/reconstruct.rs`, `src/auto_unpack.rs`, `src/apple_bundle.rs`, `tests/common/checks.rs`, `fuzz/Cargo.toml` *(`fuzz_pe_builder`, `fuzz_authenticode`)* |

### 5.2 Ngưỡng Nghiệm thu Định lượng (Acceptance Criteria — đo được, không cảm tính)

#### Đợt sâu 1
- Chạy `cuts rust-ast` trên chính binary Rust thật (vd: `build_script_build.exe` hoặc binary `rustc` stripped):
  - **0** dòng header `u64 sub_*(` lồng bên trong `pub fn`.
  - **0** lần xuất hiện `System.Object` trong JSON `lineage`.
  - **0** IAT import thunks xuất hiện trong danh sách `functions_lifted`.
  - Phát hiện và gộp được tối thiểu 1 `core::panicking::Location` trên binary `rustc` release có panic path.
- Chạy `cuts go-ast` trên fixture Go thật có `pclntab` + `moduledata` + `typelinks`:
  - Khôi phục đúng tên struct, field name, và byte offset từ `runtime._type` (`kind == 25`).
  - Gộp được `{ptr, len}` → `string`, `{ptr, len, cap}` → `[]T`, và `(T, error)` guard.
- Chạy `cuts delphi-ast` trên fixture PE32 có `TPF0` `.dfm` + `VMT` tự trỏ (`-0x4C` và `-0x58`):
  - Tìm đúng `vmtClassName`, `vmtFieldTable`, `vmtMethodTable`, khớp `OnClick` → `code_va`, dịch ngược với `BorlandRegister` (`EAX = Self`, `EDX = Sender`).
- Chạy `cuts csharp-ast` (`Mode C: DotNetNativeAot`) trên fixture PE64 NativeAOT (`RTR\0` + `DehydratedData` + `MethodTable`/`GCDesc` + `FrozenObjectSegment` + `StackTraceEmbeddedMetadata`):
  - Giải nén thành công `DehydratedData` (giới hạn `MAX_HYDRATED_BYTES`), dựng đúng cây kế thừa `MethodTable` và phân loại đúng offset tham chiếu từ `GCDesc`.
  - Khôi phục **100%** hằng chuỗi UTF-16LE từ `FrozenObjectSegment` thành string literal C# `"..."`.
  - Ánh xạ chính xác `RVA -> Namespace.Class.Method` từ blob `305`/`306`, lọc bỏ `System.*` BCL dưới `OssPolicy::Auto`, và nâng `RhpNewFast`/`RhpAssignRef`/`RhpThrowEx` thành `new T()` / gán field / `throw ex;`.
  - Kiểm thử nhánh dự phòng khi **không** có blob `305`/`306`: trả `status = "partial"`, `naming_mode = "synthetic_method_table"`, vẫn giữ cây class `Class_0x...`, `GCDesc` fields và 100% chuỗi `FrozenObject`.
- Unit tests cho `BorlandRegister` trong `src/decompile/abi.rs`, `dotnet_aot.rs`, và `lang_emit.rs` đạt **100% PASS**.

#### Đợt sâu 2
- `llvm_bitcode::parse_module` giải mã trọn vẹn ít nhất 1 bitstream `DXIL` thật (`BC\xc0\xde` có `TYPE_BLOCK_ID_NEW`, `CONSTANTS_BLOCK_ID`, `FUNCTION_BLOCK_ID`, `METADATA_BLOCK_ID` + `!dx.resources`) và 1 bitstream Apple AIR wrapper (`0x0B17_C0DE`) không báo lỗi và không panic.
- `decompile_directx_to_hlsl` tái tạo được cả biểu thức toán học (`mad`/`dot`/phép cộng nhân) lẫn `Sample`/`CBufferLoadLegacy` gom thành `float4` và khối `if/else`/`while` thật từ LLVM CFG.
- `decompile_metallib` phát sinh chữ ký có `[[stage_in]]` / `[[buffer(n)]]` / `[[texture(n)]]` / `[[thread_position_in_grid]]` kèm thân hàm từ AIR bitcode.
- `DXBC` parser nhận diện và dịch được **≥ 90 opcodes/declarations** (bao gồm compute `[numthreads]`, `groupshared`, `ddx`/`ddy`, `discard`, `switch`, `ld_structured`, `imm_atomic_*`).

#### Đợt sâu 3
- `ue5_zen` giải mã trọn vẹn fixture `FZenPackageSummary` (UE 5.0–5.2 & UE 5.3–5.5), `ImportMap`, `ExportMap` (72B), trích xuất Kismet bytecode và gọi thành công `crate::unreal::decompile_kismet_bytecode` để xuất thân hàm Blueprint thật; báo đúng tên sub-codec (`Oodle-Kraken`/`Oodle-Leviathan`) khi gặp block nén độc quyền.
- `js_vm` giải mã được snapshot `bytenode` `.jsc` thật (với `SharedFunctionInfo` + `BytecodeArray` + `FixedArray` constant pool) và cấu trúc hóa nhánh `if/else/while` trên cả Ignition và QuickJS; báo `status = "partial"` minh bạch khi `version_hash` không khớp.
- `game_vm_extra` & `delphi_vb6_ast` & `backend_vm` giải mã được fixture **chuẩn trình biên dịch gốc** cho CRuby `YARB` (`ibf_header`), Squirrel `.cnut` (`SQFunctionProto`), VB6 `VB5!` (VA chain tới `ObjectTable`), và Erlang `BEAM` (compact terms + `select_val` → `case ... of`).

#### Chuỗi DFIR & Phân tích Mã độc Phòng thủ (`P0 → P1 → P2`)
- **`P0 — malware-triage`:** Khớp **100%** vector chuẩn RFC cho `md5`/`sha1`/`sha256`, `imphash`, `rich_hash`, và `TLSH` (`T1...` 70 hex chars); phân biệt đúng PE overlay với `WIN_CERTIFICATE`; phát hiện `image_digest_matches = false` khi sửa 1 byte sau khi ký; lọc IOC không bị nhầm `.dll`/`.exe` thành domain hay version quad thành IP public.
- **`P0 — api-hash-resolve`:** Giải đúng **100%** bộ vector kiểm thử `ROR13`, `CRC32`, `DJB2`, `FNV1A_32`, `FNV1A_64`, `SDBM` (ASCII & UTF-16LE) từ từ điển `library_types.rs` và `--extra-dll`; ghi `--apply-annotations` vào `.cuts` và xác minh `cuts decompile` hiện tên hàm đã giải mã.
- **`P0 — string-decode`:** Khôi phục chuỗi từ cả 3 engine (stack string mov/xmm, decoder vòng lặp chạy qua `crate::emulate` 0 syscall, và blob XOR 1–8B / RC4 / Base64 / double-Base64); tự đẩy chuỗi mới tìm được qua bộ lọc IOC.
- **`P1 — yara-scan`:** Biên dịch & khớp đúng rule có text `wide`/`nocase`/`xor`, hex wildcard `{ 4D 5A ?? [2-8] ( E8 | E9 ) }`, điều kiện `pe.*` & `math.entropy`; gói `--builtin-rules` nhận diện chính xác mẫu UPX/PyInstaller/Bytenode/AutoIt; trait `YaraBackend` tách sạch để bật feature `yara-x` không phá CLI/MCP.
- **`P1 — capa-map`:** Phát hiện đúng các nhóm `T1055`, `T1056.001`, `T1555`, `T1497`, `T1486`, `T1547`/`T1053`, `T1071`/`T1105`, `T1027`/`T1140`, **100%** kết quả bắt buộc kèm `function_va` + bằng chứng cụ thể.
- **`P1 — --zip-password`:** Giải mã thành công cả `ZipCrypto` lẫn `WinZip AE-1/AE-2 AES-256` bằng `--zip-password infected` thẳng vào RAM; xác minh **0** file mới sinh ra trên thư mục tạm/ổ đĩa; từ chối sai mật khẩu và zip-bomb với thông báo rõ ràng.
- **`P2 — dropper-triage`:** Giải nén thành công `MS-OVBA` RLE trong `vbaProject.bin` + phát hiện VBA Stomping; giải `/FlateDecode` `/JS` + `/URI` trong PDF; bóc `COMMAND_LINE_ARGUMENTS` từ `.lnk`; đọc bảng `CustomAction` từ `.msi`; giải mã `#@~^...^#~@` trong `.vbe`/`.jse`.
- **Cổng MCP:** Tất cả 6 MCP tool DFIR vượt qua test `every_tool_declares_explicit_hints` và `destructive_open_world_and_read_only_tools_are_pinned_by_name`.

#### Cổng Kiểm tra Bắt buộc Cuối Mỗi Đợt & Definition of Done
1. `cargo check --all-targets` & `cargo check --all-targets --features "yara,iot-fs"` (khi có mạng/crates cache) — **0 lỗi**.
2. `cargo clippy --all-targets -- -D warnings` (trên CI) & `cargo test --locked --offline --lib` — **0 lỗi**, **0 cảnh báo** trên toàn bộ module sửa/tạo mới.
3. `cargo deny --locked check advisories bans sources licenses` — **PASS** (`0` `chrono`, `0` `openssl-sys`, `0` `reqwest`, `0` `zopfli`, `0` Volatility VSL v1.0).
4. `cargo test --locked --offline --test polyglot_all_languages_e2e` & `cargo test --locked --offline --test dfir_suite_e2e` & `python tools/validate_stix2.py` — **PASS**.
5. Differential equivalence test cho `deobfuscate_dse.rs` qua `emulate.rs` (không làm lệch ngữ nghĩa thực thi) & **100%** fixture trong `tests/fixtures/malware_sim/` là mẫu tổng hợp vô hại (IP RFC 5737 `192.0.2.x`).
6. `cargo test --locked --offline --test fuzz_targets` — **PASS** (chạy tối thiểu 5 phút không crash/OOM cho `fuzz_quarantine_zip`, `fuzz_dropper_triage`, `fuzz_mem_triage`, `fuzz_uefi_triage`).
7. `python scripts/publication_check.py` — **PASS (exit 0)** & cập nhật `THIRD-PARTY-NOTICES` kèm attribution **CC BY 4.0** (Infoblox) và **Apache-2.0** (sidecars).
8. `cargo build --locked --offline --release --bin cuts --bin cuts-mcp` — biên dịch thành công, chạy smoke check bằng `target/release/cuts.exe` trên binary thực tế.

---

## 6. Lộ trình Hợp nhất 2 Nhánh (6 Sprint CTI/Malware + 3 Đợt Ngôn ngữ Sâu) & Rủi ro Chính

### 6.1 Lộ trình 6 Sprint (16 Tuần) cho Nhánh DFIR / CTI / Deobfuscation

| Sprint | Tuần | Task & Module chính | Tiêu chí Nghiệm thu Nhanh |
|---|---|---|---|
| **Sprint 1** | 1–2 | `T1-1` `quarantine_zip.rs` · `T1-2` `ioc_db.rs` · `T1-3` `malware_triage.rs` · `T1-4` `stix2_export.rs` · `T1-5` `integrations/opencti-connector/` | Đọc ZIP AES (`infected`) RAM only; chặn zip-bomb `>100:1`; `.cuts-ioc` có `attribution` Infoblox; `<150 ms`/10 MiB PE; `tools/validate_stix2.py` `0` lỗi UUIDv5 |
| **Sprint 2** | 3–4 | `T2-1` `tools/gen_api_hashes.py` + `api_hash.rs` · `T2-2` `string_decode.rs` · `T2-3` `deobfuscate_dse.rs` | Giải `>=95%` ROR13/DJB2/FNV1a/CRC32/Murmur3; bóc stack/tight/XOR/RC4; DSE pass khớp differential test với `emulate.rs` |
| **Sprint 3** | 5–6 | `T3-1` `yara_scan.rs` · `T3-2` `capa_map.rs` + `assets/capa_rules/` · `T3-3` `dropper_triage.rs` | `yara-x` qua `cargo deny check`; `capa-map` bắt `T1055`/`T1497`/`T1486`/`T1555`; `dropper-triage` bóc VBA/PDF/`.lnk`/`.msi`/`.vbe` 0 panic |
| **Sprint 4** | 7–9 | `T4-1` `auto_unpack.rs` + `emulate/{memory,stubs}.rs` · `T4-2` `config_extract.rs` · `T4-3` `sim_index.rs` | Unpack fixture `W→X` (`<=60s`, `<=128 MiB`) + tái tạo IAT; nhả `http://192.0.2.1/beacon`; `sim-match >= 0.70` giữa `-O0` và `-O2` |
| **Sprint 5** | 10–12 | `T5-1` `integrations/triton-sidecar/` · `T5-2` `mem_triage.rs` (Clean-room `MDMP` & ELF Core) | Triton+Bitwuzla giải opaque predicate `<5s` qua JSON IPC; `mem-triage` bắt `unbacked RWX` + inline hook; **0 dòng code `volatility3`** |
| **Sprint 6** | 13–16 | `T6-1` `taint_audit.rs` · `T6-2` `uefi_triage.rs` · `T6-3` `iot_fs.rs` (`--features iot-fs`) · `T6-4` `studio_server.rs` UI tabs | `taint-audit` truy `recv → helper → system`; `uefi-triage` bóc `_FVH`/DXE; `iot-fs` bóc SquashFS v4 → `mips.rs`; CUTS Studio đủ tab + 0 lỗi console |

### 6.2 Rủi ro Chính & Biện pháp Giảm thiểu

| Rủi ro | Mức độ | Biện pháp giảm thiểu |
|---|---|---|
| Phiên bản nội bộ thay đổi giữa các bản compiler (`V8` 8..12, `Go` 1.16..1.24, `UE` 5.0..5.5, `Delphi` 6..12, **`.NET NativeAOT` 7 raw `MethodTable` vs 8–10 `DehydratedData`**) | Cao | Bắt buộc kiểm định cấu trúc + tự phát hiện offset qua magic/self-ptr/bounds check (và `CompilerIdentifier (100)` của `RTR\0`); gắn cờ `status = "partial"` khi fallback thay vì đoán mù |
| LLVM 3.7 bitcode relative value numbering & abbreviation scoping dễ lệch bit | Cao | Fuzz ngay từ đầu với `fuzz/fuzz_targets/llvm_bitcode.rs`, viết unit test độc lập từng primitive (`read_vbr`, `DEFINE_ABBREV`, `BLOCKINFO`, `FUNCTION_BLOCK`) trước khi ghép HLSL/Metal |
| Xung đột bản quyền hoặc vi phạm `deny.toml` (`chrono`, `Volatility 3` VSL v1.0, `openssl-sys`, `reqwest`, `zopfli`) | Cao | Tách sidecar Apache-2.0 (`opencti-connector`, `triton-sidecar`), viết RFC 3339 thuần `std::time`, tự cài clean-room `mem_triage.rs`, chạy `cargo deny --locked check` trên mọi PR |
| Thiếu mạng / `crates.io` khi build offline không tải được `yara-x` / `backhand` | Trung bình | Engine YARA thuần Rust mặc định trong `src/yara_scan.rs`; feature-gate `yara`, `iot-fs`, `z3-solver` **tắt mặc định** |
| Sai lệch / false positive khi quét IOC, API hash 32-bit hoặc chuỗi XOR ngắn | Trung bình | Kiểm chứng checksum (Base58Check/Bech32), loại trừ đuôi file `.dll/.exe/.rs`, dùng crib + thống kê ngôn ngữ cho XOR nhiều byte, gắn `confidence` rõ ràng |
| Nguy cơ zip-bomb hoặc treo emulator khi gặp mẫu mã độc đối kháng | Cao | Chặn cứng `DEFAULT_MAX_ZIP_ENTRY_BYTES = 256 MiB`, `ratio <= 100:1`, `Read::take`, `MAX_EMULATE_STEPS = 50_000`; cô lập qua `isolation::worker` RAM only |
| Thiếu compiler tại máy phát triển (hiện chỉ có `rustc` & `node.exe`, chưa có `go.exe`/`fxc.exe`/`dxc.exe`) | Trung bình | Đối chiếu byte-level theo đặc tả mở chính thức, đồng thời kiểm chuẩn trực tiếp trên binary `rustc` thật và synthetic fixtures an toàn |

**Thứ tự thi công khuyến nghị:**
1. **Nhánh DFIR / CTI:** **Sprint 1 (`quarantine_zip`, `ioc_db`, `malware_triage`, `stix2_export`, OpenCTI) → Sprint 2 (`api_hash`, `string_decode`, `deobfuscate_dse`) → Sprint 3 (`yara_scan`, `capa_map`, `dropper_triage`) → Sprint 4–6 (Tier 2 & Tier 3)**.
2. **Nhánh Tái tạo Ngôn ngữ Sâu:** **Đợt sâu 1 (`Go`, `Rust`, `Delphi`, `.NET NativeAOT`) → Đợt sâu 2 (`LLVM 3.7` / `DXIL` / `AIR` / `DXBC`) → Đợt sâu 3 (`UE5 Zen` / `V8 .jsc` / `YARV` / `Squirrel` / `VB6` / `BEAM`)**.
3. **Nhánh Delta Độc lập (Mục 7):** **`Delta-1` (`pe_builder`, `authenticode`) → `Delta-2` (`clean_code`, `dev_polish` v2) → `Delta-3` (`project_emitter`, `elf_macho_builder`, MCP Pass 7)**.
4. **Nhánh Đợt sâu 4 (Tier-0 Pro & True Hand-Written Fidelity):** xem [TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md](TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md) — **`Wave 4.1` (True Hand-Written Gate: DSE fix, CRT/`user_main`, HIR-native SCC types, AST-to-AST Rust, `gcc`/`ra_ap_parser`) → `Wave 4.2` (FH4/LSDA `try/catch`, `vbtable`, `async`) → `Wave 4.3` (`win-driver-audit` BYOVD, `patch-audit` 1-Day) → `Wave 4.4` (`vm-devirt`, `crash-slice`, Studio v0.4)**.
5. **Nhánh Đợt sâu 9 & 10 (Field Perfection → Tier-0+ Endgame `v1.0.0`):** xem [WAVE9_10_V1_ENDGAME_MASTER_SPEC.md](WAVE9_10_V1_ENDGAME_MASTER_SPEC.md) — **`Wave 9.1–9.4` (8 tuần: `RelocOverlay`/`v39`/`.rodata`/single-APK, streaming multi-DEX, `.rsrc`/`BCJ2`/`BZip2`/`NSIS`/`Inno`/`MSI`/`CAB`/`WiX`/`RAR`, Dart 3.x CID & `CCZ!`) → `Wave 10.1–10.5` (8 tuần: Live Retype, `swift-ast`, C++ vtable devirt, Concolic VM & `DalvikSandboxVm`, `216` MCP tools & Studio `v1.0`)**.

---

## 7. Phần Bổ Sung Độc Lập — Binary Builder (`LIEF`-Grade) & 7-Pass Clean Hand-Written Code Emitter (Delta)

> **Phạm vi:** Chỉ chứa phần **chưa có** trong 6 Sprint DFIR/CTI và 3 Đợt ngôn ngữ sâu đang chạy. Đặc tả chi tiết & ví dụ Before → After đặt tại [CUTS_PRO_DISTILLATION_SPEC.md](CUTS_PRO_DISTILLATION_SPEC.md). Tuân thủ tuyệt đối `Apache-2.0`, `#![forbid(unsafe_code)]`, `0` C/OpenSSL, `0` kết nối mạng (`deny.toml`).

### 7.1 Trụ cột A — Safe-Rust Binary Builder & Authenticode (`src/pe_builder.rs`, `src/authenticode.rs`, `src/elf_macho_builder.rs`)

Tái sử dụng nền bounds/header/checksum/certificate đã có trong `src/patch/layout.rs` và injection cave `.cuts_tx` trong `src/reconstruct.rs`.

| Lệnh CLI | Module | Hợp đồng kỹ thuật cốt lõi |
|---|---|---|
| `cuts pe-add-section <in> --name .cuts --data <blob> --perms rwx\|rx\|rw\|r --out <out>` | `src/pe_builder.rs` | Kiểm tra `DOS/NT/OptionalHeader` (`0x10B`/`0x20B`); kiểm slack bảng section (`--shift-headers` dịch toàn bộ `PointerToRawData`, Debug/Symbol & `DataDirectory[4]` khi thiếu chỗ); bảo toàn PE Overlay; căn chỉnh `FileAlignment`/`SectionAlignment`, cập nhật `SizeOfImage` & `NumberOfSections`; cảnh báo/gỡ `CertificateTable` cũ; tính lại `CheckSum` qua `patch::layout::pe_checksum()`. |
| `cuts pe-add-import <in> --dll <name.dll> --func <fn\|#ord> --out <out>` | `src/pe_builder.rs` | Out-of-place trong section `.cuts_imp` mới: sao chép `IMAGE_IMPORT_DESCRIPTOR` cũ, nối descriptor mới + terminator 20 byte 0; dựng `IMAGE_IMPORT_BY_NAME` / Ordinal thunks + cặp `ILT` (`OriginalFirstThunk`) & `IAT` (`FirstThunk`); cập nhật `DataDirectory[1]`, **xóa `DataDirectory[11]` (`BOUND_IMPORT`)** về `(0, 0)`, giữ nguyên `DataDirectory[12]` cũ; sinh trampoline hỗ trợ `@cuts_override` trong `reconstruct.rs`. |
| `cuts pe-rebuild-iat <dump.bin> --iat-map <map.json> --oep <0xva> --out <fixed.exe>` | `src/pe_builder.rs` | Nối thẳng từ `src/auto_unpack.rs`: gán `PointerToRawData = VirtualAddress` (unmapping fix cho RAM dump); gom các slot liền kề từ `{ slot_rva: "dll!func" }` và dựng `Import Directory` + `ILT` trỏ `FirstThunk` vào đúng `slot_rva` cũ; đặt `AddressOfEntryPoint = oep_rva`; tùy chọn `--disable-aslr`; tính lại `CheckSum`; xuất báo cáo `unresolved_slots`. |
| `cuts authenticode-inspect <file>` | `src/authenticode.rs` | Giải mã `WIN_CERTIFICATE` (align 8B, `wCertificateType = 0x0002`) → `SpcIndirectDataContent`, chuỗi X.509 (`Subject`, `Issuer`, `Serial`, `Validity`, `Thumbprint SHA-256`, `CodeSigning EKU 1.3.6.1.5.5.7.3.3`, cờ self-signed) & `RFC 3161 Timestamp`. Thuần RustCrypto (`der`, `spki`, `x509-cert`, `cms`, `sha2`). |
| `cuts authenticode-verify <file> [--trust-store <ca.pem>]` | `src/authenticode.rs` | **Microsoft PE Authenticode Digest chuẩn:** băm toàn bộ tệp **trừ 3 vùng** (`CheckSum` 4B, `DataDirectory[4]` 8B, khối `CertificateTable` ở EOF — **vẫn băm PE Overlay**); so khớp `computed_digest == signed_digest`; kiểm chữ ký RSA/ECDSA trên `SignedAttrs`; gắn nhãn trung thực `"trust_root": "custom_pem_only" \| "unverified_no_os_store"` (0 gọi CRL/OCSP online). |
| `cuts authenticode-sign <in> --cert <dev.pem> --key <key.pem> --out <out> [--digest sha256]` | `src/authenticode.rs` | Ký **chỉ bằng chứng chỉ/khóa hợp pháp do dev/doanh nghiệp cung cấp** (không giả mạo chứng chỉ bên thứ ba): tính `CheckSum` → băm Authenticode SHA-256 → tạo DER PKCS#7 `SignedData` (`rsa`/`p256`) → pad 8B + header `WIN_CERTIFICATE` (`wRevision = 0x0200`) → cập nhật `DataDirectory[4]` & `CheckSum`. |
| `cuts elf-add-needed` / `macho-add-dylib` | `src/elf_macho_builder.rs` | ELF: thêm `PT_LOAD` căn chỉnh page `0x1000`, chèn `DT_NEEDED` vào `.dynamic` + `.dynstr`, cập nhật `e_shoff`/`phnum`. Mach-O: mở rộng `LC_LOAD_DYLIB` & nối `LC_CODE_SIGNATURE` tái sử dụng `src/apple_bundle.rs`. |

*Khóa địa chỉ mới đăng ký trong `src/mcp_json.rs`:* `"new_section_va"`, `"import_dir_va"`, `"cert_table_offset"`, `"clean_func_va"`.

### 7.2 Trụ cột B — 7-Pass Clean Hand-Written Code Emitter (`src/decompile/clean_code.rs`, `src/dev_polish.rs` v2, `src/project_emitter.rs`)

Tái sử dụng trực tiếp các module đang/đã làm: `deobfuscate.rs` + `deobfuscate_dse.rs` (Sprint 2), `decompile/lang_emit.rs` (Đợt 1), `decompile/{condense,dom,inferred_types,library_types}.rs`, `string_decode.rs` (Sprint 2), `emulate.rs` và `annotations.rs`.

- **Pass 1 (De-obfuscate & DSE):** Gọi `deobfuscate.rs` + `deobfuscate_dse.rs` (+ tùy chọn `triton-sidecar`).
- **Pass 2 (ABI & Stack Noise Erasure):** Ẩn `rsp`/`rbp`/shadow space 32B Windows x64/callee-saved spills/`__security_check_cookie`; gộp biến tạm SSA chỉ dùng 1 lần.
- **Pass 3 (No-Goto Structuring — `src/decompile/clean_code.rs`):** Phân tích region/dominator trên `dom.rs` + `jump_table*.rs` chuyển back-edge → `for`/`while`/`do-while`, nhánh thoát sớm → guard clause (`if (!cond) return;`), bảng nhảy → `switch/case`.
- **Pass 4 (Struct / Enum / Win32-POSIX Flag Recovery):** Gom chuỗi offset `*(ptr + 0xNN)` thành `typedef struct ...`; đổi hằng cờ thô sang tên tượng trưng (`MEM_COMMIT | MEM_RESERVE`, `PAGE_EXECUTE_READWRITE`, `GENERIC_READ`); gấp magic-division (`mul 0xcccccccd; shr 3` → `x / 10`).
- **Pass 5 (String Inlining & Role Naming — `src/dev_polish.rs` v2):** Nhúng chuỗi `.rdata`/`string_decode` ngay tại call-site; đổi tên biến theo vai trò (`i`/`j`, `buf`/`src`/`dst`, `len`/`size`, `handle`/`ctx`/`status`, `is_*`).
- **Pass 6 (Multi-File Project Emitter — `src/project_emitter.rs`):** CLI `cuts clean-emit <file> --out <dir> --style hand-written --with-report`; phân cụm hàm theo RTTI/namespace/call-graph community thành `include/*.h` + `src/*.c|.cpp|.rs|.cs|.java|.kt`, sinh build file (`CMakeLists.txt`/`Cargo.toml`), format chuẩn 4-space cố định, sắp xếp `#include`, gắn `// VA: 0x...`.
- **Pass 7 (Verified MCP AI Polish):** AI duyệt bottom-up từ lá lên `main` qua `cuts-mcp` (`annotations.rs` + `types-define`), **bắt buộc** kiểm chứng lại qua `emulate.rs` (differential equivalence 100%) & `verify-build` để chống ảo giác/sai logic.

**Chỉ số nghiệm thu tự động (`readability_report.json`):**
- `goto_ratio < 2%` · `raw_offset_ratio < 5%` · `unnamed_temp_reduction >= 70%` · `magic_flag_symbolized >= 85%` · `emulate_equivalence = 100%` · `zero_stub_compilable = true` (cho mode `slice`/`static-c`).

### 7.3 Lộ trình 3 Đợt Ngắn Độc Lập (4–5 Tuần) & Cổng Kiểm thử

| Đợt Delta | Thời gian | Phạm vi file | Tiêu chí Nghiệm thu |
|---|---|---|---|
| **Delta-1** | Tuần 1–2 | `src/pe_builder.rs`, `src/authenticode.rs` | `pe-add-section` (gồm `--shift-headers` + bảo toàn overlay), `pe-add-import` (clear Bound Import), `pe-rebuild-iat` mở sạch bằng `pe_header.rs`/`pe_metadata.rs`; `authenticode-verify` bắt chính xác sửa 1 byte code hoặc overlay; `authenticode-sign` tạo chữ ký hợp lệ bằng key test tự sinh. |
| **Delta-2** | Tuần 3–4 | `src/decompile/clean_code.rs`, `src/dev_polish.rs` v2 | Đạt toàn bộ 5 KPI `readability_report.json` (`goto_ratio < 2%`, `emulate_equivalence = 100%`) trên fixture tổng hợp PE64/ELF64 & binary `rustc` thật. |
| **Delta-3** | Tuần 5 | `src/project_emitter.rs`, `src/elf_macho_builder.rs`, MCP Pass 7 | `clean-emit` xuất multi-file project biên dịch được (`verify-build`), ELF `DT_NEEDED` / Mach-O `LC_LOAD_DYLIB` qua parser check; `fuzz_pe_builder` & `fuzz_authenticode` chạy sạch 0 panic/OOM; `cargo deny --locked check` & `publication_check.py` PASS. |

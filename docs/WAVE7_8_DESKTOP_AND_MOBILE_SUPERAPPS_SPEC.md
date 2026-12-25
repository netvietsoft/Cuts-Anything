# Đặc tả Kỹ thuật Đợt 7 & Đợt 8 Hợp nhất (Wave 7–8) — Phần Mềm Desktop (Installer / JS-VM / Hybrid AI-Backend) & Siêu Ứng Dụng Di Động (Flutter / Hermes / `.aab` / MAUI / Protector Audit)

> **Dự án:** Cuts Anything (`v0.6.0 → v0.8.0`, Rust Edition 2024, MSRV `1.98`, `unsafe_code = "deny"`, `Apache-2.0`)  
> **Trạng thái:** Implemented & Verified (**v0.8.0 — Spec v2.8 — Unified Wave 7 & Wave 8**)  
> **Tài liệu liên kết:** [WAVE9_10_V1_ENDGAME_MASTER_SPEC.md](WAVE9_10_V1_ENDGAME_MASTER_SPEC.md) (`v3.0 — Wave 9 + Wave 10 tiếp nối lên v1.0.0`) · [DEEP_LANGUAGE_RECONSTRUCTION_SPEC.md](DEEP_LANGUAGE_RECONSTRUCTION_SPEC.md) (`v3.0`) · [WAVE6_IL2CPP_CSHARP_AND_ARM32_IR_SPEC.md](WAVE6_IL2CPP_CSHARP_AND_ARM32_IR_SPEC.md) (`v2.6`) · [WAVE5_REALWORLD_GAME_AND_NATIVE_HIR_SPEC.md](WAVE5_REALWORLD_GAME_AND_NATIVE_HIR_SPEC.md) (`v2.5`) · [TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md](TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md) (`v2.4`) · [CUTS_PRO_DISTILLATION_SPEC.md](CUTS_PRO_DISTILLATION_SPEC.md) · [DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md](DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md) · [MALWARE_ANALYSIS_TIER1_SPEC.md](MALWARE_ANALYSIS_TIER1_SPEC.md)  
> **Ràng buộc bất biến:** `0` `unsafe` mới · `0` kết nối mạng trong `cuts` core · `0` thêm crate ngoài (`Cargo.lock` giữ nguyên — tái dùng `flate2`, `brotli-decompressor`, `zip`, LZMA thuần Rust tại [upx.rs](../src/upx.rs), LZ4 thuần Rust tại [unity_fs.rs](../src/unity_fs.rs), Komprese tại [komprese.rs](../src/komprese.rs), và Protobuf wire reader tại [protocol_schema.rs](../src/protocol_schema.rs)) · `scripts/publication_check.py --no-gz` phải **PASS (`exit 0`)**.

---

## 0. Bằng chứng Thực nghiệm (11 Điểm mù Gốc: `D1..D5` Desktop & `M1..M6` Mobile)

Kiểm thử tĩnh trên bộ mẫu tổng hợp tương đương **phần mềm Desktop Windows (`95 MB – 1.21 GB`)** (`desktop_setup.exe`, `node_backend.exe`, `hybrid_ai_studio.exe`) và **gói ứng dụng di động / siêu ứng dụng (`11–74 DEX`, `.apk`/`.xapk`/`.apks`/`.aab`)** (`flutter_app.xapk`, `rn_hermes_app.xapk`, `play_release.aab`, `super_app.xapk`, `maui_app.apk`, `komprese_app.apk`, `store_stub.apk`) lộ rõ **11 điểm nghẽn gốc**:

| ID | Wave / Module | Hiện tượng & Nguyên nhân gốc (Verified) | Tác động |
| --- | --- | --- | --- |
| **D1** | W7 · Chưa có decoder | Chuỗi vỏ `ZIP → NSIS-3` (`0xDEADBEEF` `NullsoftInst`) `→ $PLUGINSDIR\app-64.7z` (`7z\xbc\xaf\x27\x1c`) `→ resources/app.asar`, **Inno Setup**, và **Squirrel `.nupkg`** chưa được bóc xuyên tầng. | `inspect`, `malware-triage` (`overlay: None`), `web-unbundle`, `protocol-extract`, `jsvm-dump` dừng ở stub 32-bit `160 KB` của `desktop_setup.exe`. |
| **D2** | W7 · [js_vm.rs](../src/js_vm.rs) | Bytecode **V8 Bytenode `.jsc`** (`0xc0de05a9` / `0xc0de063a`, V8 10–13 pointer-compression 32-bit) không khớp marker giả nên rơi về `heuristic_fallback`. | Sinh mã giả trượt byte sai hoàn toàn; mất `SharedFunctionInfo` & bảng hằng. |
| **D3** | W7 · Chưa có decoder | **Node.js single-exe** (**Vercel/`@yao-pkg/pkg`** `VIRTUAL_FILESYSTEM` + `PAYLOAD_POSITION`, `C:\snapshot\`), **Node 20+ `NODE_SEA_BLOB`/`NODE_SEA_FUSE`**, **`---- Bun! ----`**, **Deno `d3n0l4nd`**. | `node_backend.exe` (`35–51 MB`) bị nhận nhầm thành PE64 C++ thuần, mất cây JS/TS ảo. |
| **D4** | W7 · [asar.rs](../src/asar.rs) · [web_components.rs](../src/web_components.rs) · [protocol_schema.rs](../src/protocol_schema.rs) | `src/**/*.js` thô nằm sau vendor `monaco` lớn; Vite/Rollup ESM tách `0` React component; URL template ES6 lọt backtick (`` `/api/items/${id}`;let ``) & doc domains (`reactjs.org`, `radix-ui.com`). | Trả `0` module/endpoint trên `app.asar` không bundle; nhiễu OpenAPI server giả. |
| **D5** | W7 · [system_arch.rs](../src/system_arch.rs) | Ứng dụng lai **Electron + Python `3.11–3.13`** (`3,900+` `.py`/`.pyc`, `110+` `.pyd` Cython/pybind11, ONNX/Whisper/FastAPI) thiếu báo cáo kiến trúc 4 phần hợp nhất. | `hybrid_ai_studio.exe` thiếu bản đồ `IPC ↔ tiến trình con ↔ bảng Method/Path/Auth/Model`. |
| **M1** | W8 · [dart_aot.rs](../src/dart_aot.rs) · [dart_ast.rs](../src/dart_ast.rs) | **Flutter/Dart 3.x AOT Clustered Snapshot** (`libapp.so`, `FullAOT` `0xf5f5dcdc`, `PP` `x27`/`r5`, compressed pointers) báo `0 discovered functions` (`class main {}`); từ chối `.xapk`/`.apks`. | `flutter_app.xapk` mất toàn bộ class/method, chuỗi và pool hằng Dart. |
| **M2** | W8 · [hermes.rs](../src/hermes.rs) | **Hermes `v94–v96`** từ chối mở trực tiếp `.apk`/`.xapk`/`.apks`; phát comment `// NewObjectWithBuffer` / `// HbcExt` thay vì giải buffer literal. | `rn_hermes_app.xapk` phải tách thủ công và mất cấu trúc object/array JS. |
| **M3** | W8 · [android_axml.rs](../src/android_axml.rs) · [android_resources.rs](../src/android_resources.rs) | Gói **Google Play `.aab`** dùng Protobuf (`aapt.pb.XmlNode` ở `base/manifest/AndroidManifest.xml`, `aapt.pb.ResourceTable` ở `base/resources.pb`, `base/dex/classes*.dex`). | `play_release.aab` lỗi `axml-dump`; `kotlin-ast` và `android-res` trả `0`. |
| **M4** | W8 · [kotlin_ast.rs](../src/kotlin_ast.rs#L1894-L1923) · [dalvik_java.rs](../src/dalvik_java.rs) | `decompile_dex_bytes` chạy toàn phần (`max_classes: 2048`) trước khi lọc `opts.only_kotlin`; `.apks` thiếu `base.apk!AndroidManifest.xml` `package_name`; `android-res` thiếu `VirtualSplitContainer`; `dex-java --class` in kèm `R.java`. | `super_app.xapk` (11–74 DEX) **TIMEOUT `> 90s`** ở `kotlin-ast --app-only`; `android-res` trả `0`. |
| **M5** | W8 · [split_apk.rs](../src/split_apk.rs) · [komprese.rs](../src/komprese.rs) | `maui_app.apk` chứa **`assemblies.blob`** (`XABA`/`XALZ` LZ4 `.dll`) chưa bung vào `csharp-ast`/`cil-decompile`; `.so` nén **`\x7fKOM`** nằm trong `.apk`/`.xapk`/`lib.zip` chưa giải trong suốt. | Mất toàn bộ mã C#/.NET MAUI; `jni`/`clean-emit` không đọc trực tiếp `komprese_app.apk`. |
| **M6** | W8 · Chưa có auditor | Chưa ánh xạ **`PairIP`** (`com.pairip.VMRunner.invoke` + `libpairipcore.so` + VM assets), chưa gắn cờ **`store_stub.apk`** (`14.83 MB` trùng SHA-256), `DexGuard`/`SecNeo`/`LIAPP`, `SQLCipher`/`MMKV` hay model AI `.tflite`/`.onnx`/`.mnn`/`.param`. | Nhầm trình tải chợ ứng dụng là app thật; thiếu kiểm kê lớp bảo vệ & tài sản AI. |

---

## 1. Wave 7 (`7.1 → 7.3`) — Chuyên trị Phần Mềm Desktop (`v0.6.0 → v0.7.0`)

### 1.1 Wave 7.1 — Bóc Installer Desktop & Node Single-Exe (`src/desktop_installer.rs`, `src/node_sea_pkg.rs`)
- **`src/desktop_installer.rs` (`VirtualDesktopContainer`):**
  - Giải xuyên tầng hoàn toàn trong RAM (`0` ghi payload thực thi ra đĩa): `ZIP → NSIS-3` (`0xDEADBEEF` `NullsoftInst`, carve `$PLUGINSDIR\app-64.7z` / `app-32.7z`) → **7z thuần Rust** (`Copy`, `LZMA`, `LZMA2` + `BCJ x86`, tái dùng bộ giải LZMA tại [upx.rs](../src/upx.rs), trần `MAX_7Z_UNPACK_BYTES = 512 MiB` & chống bom nén), **Squirrel `.nupkg`** (`lib/net45/resources/app.asar`), và header **Inno Setup** (codec đóng trả `status = "partial"`).
  - Nối tự động vào `inspect`, `malware-triage` (cập nhật entropy/packer/định dạng `overlay`), `asar-extract`, `web-unbundle`, `protocol-extract`, `jsvm-dump`, và `arch-reconstruct`; thêm target **`fuzz_desktop_installer`** (`0` panic, `checked_add`/`checked_mul`).
- **`src/node_sea_pkg.rs`:**
  - Bung hệ thống tệp ảo của **Vercel/`@yao-pkg/pkg`** (`VIRTUAL_FILESYSTEM` JSON + lát `PAYLOAD_POSITION` giữ nguyên `C:\snapshot\**`), **Node 20+ `NODE_SEA_BLOB`** (`NODE_SEA_FUSE`), **Bun standalone** (`---- Bun! ----`), và **Deno compile** (`d3n0l4nd`) thành cây JS/TS/asset đọc trực tiếp.

### 1.2 Wave 7.2 — Giải mã V8 Bytenode `.jsc` Thực thụ ([js_vm.rs](../src/js_vm.rs) v2)
- Đọc header **`SerializedCodeData` (`24–36 B`)** (`magic` `0xC0DE****`, `version_hash`, `source_hash`, `flags`, `payload_length`, `checksum`), hỗ trợ cả **32-bit pointer compression** (V8 10–13) và **64-bit full pointer**.
- Giải `Reservation`, **`SharedFunctionInfo`**, **`BytecodeArray`**, **`ConstantPool`** (string/number/BigInt/nested function) và bảng opcode **Ignition** (gồm dạng rút gọn **`Star0..Star15`**, `Lda*`, `Sta*`, `Call*`, `Jump*`, `Return`, `CreateObjectLiteral`) → mã JS sạch có cấu trúc; loại `heuristic_fallback` trên mẫu hợp lệ và cập nhật **`fuzz_v8_jsc`** (`0` panic, trần `MAX_BYTECODE_OPS`).

### 1.3 Wave 7.3 — ASAR, Vite ESM, API Cleaner & Bản đồ Lai Electron–Python (`asar.rs`, `web_components.rs`, `protocol_schema.rs`, `system_arch.rs` v2)
- **[asar.rs](../src/asar.rs) v2 & [web_components.rs](../src/web_components.rs) v2:** thêm `asar-extract` (gộp `app.asar.unpacked`, bỏ qua `node_modules/` & `monaco*` khi `--app-only`), đọc thẳng cây `src/**/*.js` chưa bundle, và khôi phục component React từ bundle **Vite/Rollup ESM**.
- **[protocol_schema.rs](../src/protocol_schema.rs) v2:** cắt sạch template literal ES6 (`` `/api/items/${id}`;let `` → `/api/items/{id}`) và lọc doc domains (`reactjs.org`, `radix-ui.com`, `w3.org`) khỏi bảng endpoint/OpenAPI server.
- **[system_arch.rs](../src/system_arch.rs) v2 (`SYSTEM_ARCHITECTURE.md` 4 phần):** ghép cạnh **Electron `ipcMain.handle`/`on` ↔ `contextBridge.exposeInMainWorld`** ↔ tiến trình con (`spawn`/`execFile` gọi `node_backend.exe` hoặc **Python `3.11–3.13`** tái dùng [pyc.rs](../src/pyc.rs) + export `PyInit_*` trên `.pyd` Cython/pybind11 + kiểm kê ONNX/Whisper/FastAPI) ↔ bảng đầy đủ **`Method + Path + Auth Header + Request/Response Model`**.

---

## 2. Wave 8 (`8.1 → 8.4`) — Chuyên trị Mobile Apps, Siêu Ứng Dụng & Hợp nhất Studio `v0.8` (`v0.7.0 → v0.8.0`)

### 2.1 Wave 8.1 — Flutter / Dart 3.x AOT Clustered Snapshot & Hermes `v94–v96`
- **[dart_aot.rs](../src/dart_aot.rs) v2 & [dart_ast.rs](../src/dart_ast.rs) v2:**
  - Nối `VirtualSplitContainer` để đọc trực tiếp `lib/<abi>/libapp.so` (ưu tiên `arm64-v8a`, fallback `armeabi-v7a`) từ `.apk`/`.xapk`/`.apks`.
  - Cài bộ giải **Dart `2.17–3.7` `FullAOT` (`0xf5f5dcdc`) Clustered Snapshot** (32-bit compressed pointers trên ARM64 + 64-bit raw) khôi phục `Library`, `Class`, `Function`, `Code`, `String`, và **`ObjectPool` (`PP`)**.
  - Chú thích trực tiếp tham chiếu pool ARM64 (**`[x27, #imm]`**) & ARM32 (**`[r5, #imm]`**) thành chuỗi/class/callee thật; `--app-only` lọc `dart:*` và `package:flutter/*`.
- **[hermes.rs](../src/hermes.rs) v2:**
  - Tự định vị `assets/index.android.bundle` / `*.hbc` trong `.apk`/`.xapk`/`.apks` qua `VirtualSplitContainer`.
  - Giải **`ObjectKeyBuffer`**, **`ObjectValueBuffer`**, và **`ArrayBuffer`** (`v84–v96`) để nâng `NewObjectWithBuffer`/`NewArrayWithBuffer` và opcode mở rộng `HbcExt` thành literal `{ key: value }` / `[...]` sạch.

### 2.2 Wave 8.2 — Google Play `.aab` Protobuf & Tăng tốc Super-App 74-DEX (`src/aab_proto.rs`, `kotlin_ast.rs` v2, `dalvik_java.rs` v2)
- **`src/aab_proto.rs`:** tái dùng Protobuf wire reader tại [protocol_schema.rs](../src/protocol_schema.rs) để giải `aapt.pb.XmlNode` (`base/manifest/AndroidManifest.xml` → XML chuẩn) và `aapt.pb.ResourceTable` (`base/resources.pb`); hỗ trợ layout `<module>/dex/` và `<module>/lib/<abi>/`; sửa `.apks` đọc `package_name` từ `base.apk!AndroidManifest.xml`; nối `android-res` vào `VirtualSplitContainer`.
- **Lọc sớm `class_def` ([kotlin_ast.rs](../src/kotlin_ast.rs#L1894-L1923), [dalvik_java.rs](../src/dalvik_java.rs)):** kiểm `--app-only`, `--class`, và `@kotlin.Metadata` trước khi gọi `decompile_dex_bytes` và áp trần `max_classes` xuyên suốt vòng lặp multi-DEX (`74`-DEX `> 90s → < 2.0s`); ẩn `R.java` / `R$*.java` khi bật `--class` hoặc `--app-only`.

### 2.3 Wave 8.3 — Xamarin/.NET MAUI `assemblies.blob`, Komprese Streaming & Protector/AI Audit (`src/xamarin_blob.rs`, `split_apk.rs` v2, `komprese.rs`)
- **`src/xamarin_blob.rs`:** giải container **`assemblies.blob`** (`XABA` index + entry **`XALZ`** nén LZ4 tái dùng bộ giải thuần Rust tại [unity_fs.rs](../src/unity_fs.rs)) thành `.dll` IL trong RAM và chuyển thẳng vào `csharp-ast` / `cil-decompile`.
- **Bridge [komprese.rs](../src/komprese.rs) + [split_apk.rs](../src/split_apk.rs) v2:** nâng trần index metadata `MAX_OUTER_SPLIT_BYTES = 2 GiB` và tự giải nén trong suốt `.so` có header **`\x7fKOM`** nằm trong `.apk`/`.xapk`/`lib.zip` phục vụ `jni` & `clean-emit`.
- **Mobile Protector, Store Stub & Asset AI Auditor:** ánh xạ điểm gọi `com.pairip.VMRunner.invoke` + `libpairipcore.so` + VM payload trong `assets/`; gắn cờ **`is_store_installer_stub`** (phát hiện APK tải hộ chợ ngoài); định danh **`DexGuard`/`SecNeo`/`LIAPP`**; kiểm kê **`SQLCipher`/`MMKV`** và metadata tensor của model AI on-device (`.tflite`/`.onnx`/`.mnn`/`.param`). Thêm **`fuzz_aab_and_xamarin_blob`** (`0` panic).

### 2.4 Wave 8.4 — CLI / MCP / Studio `v0.8`, Đồ thị Phụ thuộc & Chỉ tiêu Nghiệm thu
- **CLI:** `cuts installer-unpack <PATH>`, `cuts node-pkg-unpack <PATH>`, `cuts asar-extract <PATH> [--app-only]`, `cuts xamarin-unpack <PATH>`, thêm `--app-only` cho `cuts dart-ast` & `cuts hermes-dump`.
- **MCP (read-only, `0` ghi đĩa):** `inspect_desktop_installer`, `inspect_node_single_exe`, `inspect_aab_bundle`, `audit_mobile_protectors`.
- **Studio `v0.8`:** tab **Desktop & Mobile Super-App** hợp nhất cây installer/ASAR/IPC, trạng thái V8/Hermes/Dart AOT/MAUI, cảnh báo `PairIP`/store stub, tài sản AI on-device (song ngữ VI/EN, Sáng/Tối, PASS đủ 4 cổng **DESIGN-01 v1.1**).

```text
Wave 7.1 (desktop_installer + node_sea_pkg) ──┬──> Wave 7.2 (V8 .jsc Ignition)
                                              └──> Wave 7.3 (ASAR + Vite + Hybrid IPC/Python Arch)
                                                                                                   ├──> Wave 8.4 (CLI/MCP + Studio v0.8)
Wave 8.1 (Dart 3 FullAOT + Hermes v94–v96) ────────────────────────────────────────────────────────┤
Wave 8.2 (.aab Protobuf + 74-DEX early-filter) ────────────────────────────────────────────────────┤
Wave 8.3 (MAUI XABA/XALZ + \x7fKOM + PairIP/Stub/AI) ──────────────────────────────────────────────┘
```

| Đợt | Chỉ tiêu Pass/Fail Bắt buộc (fixture tổng hợp trung tính `desktop_setup.exe`, `node_backend.exe`, `hybrid_ai_studio.exe`, `flutter_app.xapk`, `rn_hermes_app.xapk`, `play_release.aab`, `super_app.xapk`, `maui_app.apk`, `komprese_app.apk`, `store_stub.apk`) |
| --- | --- |
| **7.1** | Bóc xuyên tầng `ZIP → NSIS-3 → 7z (LZMA/LZMA2+BCJ x86)`, Squirrel `.nupkg`, `pkg`/SEA/Bun/Deno trong `<= 512 MiB` RAM (`0` drop payload ra đĩa); `fuzz_desktop_installer` **`0` panic**. |
| **7.2** | `js_vm.rs` giải thành công **`>= 95%`** hàm trong fixture V8 `.jsc` (32-bit pointer-compressed & 64-bit, **`0`** rơi vào `heuristic_fallback`); `fuzz_v8_jsc` **`0` panic**. |
| **7.3** | **`0`** backtick ES6 / doc-domain giả trong `protocol_schema`; khôi phục React component từ Vite ESM; `SYSTEM_ARCHITECTURE.md` của `hybrid_ai_studio.exe` map đủ 4 phần (`IPC ↔ Python/PyInit_* .pyd ↔ Method/Path/Auth/Model`). |
| **8.1** | `dart-ast flutter_app.xapk --app-only` phục hồi **`>= 90%`** `Class`/`Function`/`ObjectPool` strings, chú thích `[x27, #imm]` / `[r5, #imm]`, lọc **`100%`** `dart:*`/`package:flutter/*`; `hermes.rs` đọc trực tiếp `.xapk`/`.apks` và **`0`** comment `// NewObjectWithBuffer` / `// HbcExt` trên literal cơ bản. |
| **8.2** | `play_release.aab` xuất XML manifest + `ResourceTable` **`> 0`**; `.apks` trả `package_name` hợp lệ; `super_app.xapk` (74 DEX) chạy `kotlin-ast --app-only` **`< 2.0s`** (`> 45×` nhanh hơn `90s`); **`0`** `R.java` khi `--class`/`--app-only`. |
| **8.3** | `maui_app.apk` bung `XABA`/`XALZ` vào `csharp-ast` (`> 0` class `.cs`); `komprese_app.apk` giải `\x7fKOM` `.so` trong suốt; nhận diện **`100%`** `PairIP`, `store_stub.apk`, `SQLCipher`/`MMKV` & `.tflite`/`.onnx`; `fuzz_aab_and_xamarin_blob` **`0` panic**. |
| **8.4** | Studio `v0.8` PASS đủ 4 cổng **DESIGN-01 v1.1** (`impeccable = []`, Playwright, CDP, OpenCLI `v2.2.0`); `cargo test` `0` cảnh báo; `scripts/publication_check.py --no-gz` **`exit 0`**. |

### Ngoài phạm vi (Out of Scope)
- Không phá mã hóa/DRM (ASAR mã hóa khóa ngoài, `PairIP` VM phía máy chủ, Inno Setup khóa mật khẩu không được cung cấp, hoặc codec thương mại độc quyền chưa công bố).
- Không chạy thực thi installer/APK trên máy chủ; không thêm crate ngoài (`Cargo.toml`/`Cargo.lock` bất biến); không đưa binary thương mại hay đường dẫn cá nhân vào Git.

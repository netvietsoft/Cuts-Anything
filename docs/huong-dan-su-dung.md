<p align="center">
  <img src="assets/cuts-anything-banner.png" alt="Cuts Anything" width="520">
</p>

# Hướng dẫn cài đặt và sử dụng Cuts Anything

> **Cuts Anything** là engine dịch ngược (reverse engineering), khôi phục mã nguồn và tái cấu trúc kiến trúc phần mềm hiệu năng cao viết bằng Rust — dành cho cả lập trình viên sử dụng qua Terminal lẫn AI Agent thông qua giao thức MCP gốc (`cuts-mcp`).

Xem thêm tài liệu tiếng Anh gốc: [README](../README.md) · [Cài đặt nâng cao](install.md) · [Hướng dẫn Agent](quickstart-agents.md) · [Bảng tra cứu lệnh CLI](cli-reference.md)

---

## Mục lục

1. [Tổng quan kiến trúc & khả năng hỗ trợ](#1-tổng-quan-kiến-trúc--khả-năng-hỗ-trợ)
2. [Cách cài đặt về máy](#2-cách-cài-đặt-về-máy)
   - [Cách 1: Cài nhanh bằng 1 lệnh (Khuyên dùng)](#cách-1-cài-nhanh-bằng-1-lệnh-khuyên-dùng)
   - [Cách 2: Biên dịch từ mã nguồn bằng Cargo (Rust 1.98+)](#cách-2-biên-dịch-từ-mã-nguồn-bằng-cargo-rust-198)
   - [Cách 3: Tải gói build sẵn (Prebuilt Archive)](#cách-3-tải-gói-build-sẵn-prebuilt-archive)
3. [Kết nối với AI Agent (MCP)](#3-kết-nối-với-ai-agent-mcp)
4. [Cẩm nang sử dụng CLI thực chiến](#4-cẩm-nang-sử-dụng-cli-thực-chiến)
   - [Nhóm A: Tra cứu & dịch ngược nhanh 1 lệnh](#nhóm-a-tra-cứu--dịch-ngược-nhanh-1-lệnh)
   - [Nhóm B: Tái cấu trúc 7 tầng (SAR Engine) & khôi phục mã nguồn](#nhóm-b-tái-cấu-trúc-7-tầng-sar-engine--khôi-phục-mã-nguồn)
   - [Nhóm C: Chẩn đoán, kiểm chứng biên dịch & Web Studio](#nhóm-c-chẩn-đoán-kiểm-chứng-biên-dịch--web-studio)
   - [Nhóm D: Mật mã, hậu lượng tử (PQC), giải nén & vá nhị phân](#nhóm-d-mật-mã-hậu-lượng-tử-pqc-giải-nén--vá-nhị-phân)
5. [Lưu ý về Store bảo mật & xử lý lỗi trên Windows](#5-lưu-ý-về-store-bảo-mật--xử-lý-lỗi-thường-gặp-trên-windows)

---

## 1. Tổng quan kiến trúc & khả năng hỗ trợ

Cuts Anything đóng gói thành **2 file thực thi độc lập**, không cần cài Python, Java VM hay framework phụ trợ để chạy:

| Thực thi | Vai trò | Mục đích |
| --- | --- | --- |
| `cuts` (`cuts.exe`) | CLI engine | Chạy trực tiếp từ Terminal/script; xuất JSON chuẩn hoặc mã giả C/Java/Kotlin/C#/Dart/Swift/Python/Lua/JS. |
| `cuts-mcp` (`cuts-mcp.exe`) | MCP Server | Kết nối với Claude Code, Cursor, Claude Desktop, Codex qua `stdio` hoặc Streamable HTTP (`127.0.0.1:8765/mcp`). |

### Định dạng & hệ sinh thái được hỗ trợ

| Nhóm | Chi tiết hỗ trợ |
| --- | --- |
| **Native thực thi & thư viện** | PE/PE32+ (`.exe`, `.dll`, `.sys`, `.efi`, ARM64X/ARM64EC/CHPE), ELF (`.so`, `.o`, giải mã `DT_RELR`/`SHT_RELR`, relocations), Mach-O (thin, universal/fat, fileset), Win16 `NE` & `LE`/`LX`. |
| **Kiến trúc CPU** | `x86-64`, `i386`, `AArch64` (kể cả `arm64e` PAC), `ARM32`/`Thumb`/`Cortex-M`, `RISC-V`, `PowerPC`, `MIPS32`/`64`, `R5900` (PS2), `Cell PPU/SPU`. |
| **Android & Split APK** | `.apk`, `.xapk`, `.apks`, `.apkm` (tự động gộp nhiều APK con & OBB/split assets), Multi-DEX (`classes*.dex` -> Java AST & Kotlin `@Metadata` `.kt`), `AndroidManifest.xml` (AXML), `resources.arsc` -> `R.java` & `res/layout/*.xml`, Dagger/Hilt DI, đối chiếu `Java_*` JNI <-> `.so`, cảnh báo Pairip VM (`libpairipcore.so`). |
| **Unity & Game Engines** | Unity `IL2CPP` (`global-metadata.dat` + `libil2cpp.so` / `GameAssembly.dll` -> C# `.cs`), `UnityFS` / `SerializedFile` (v15–v22, kể cả `.split0..N` nằm trong `base.apk`) -> `.unity` Scene, `.prefab` & `.cs.meta` GUID, Godot `.pck` + `.gdc` (`GDSC` v11–v14 & Godot 4 v100 -> `.gd`), Flash `.swf` (`DoABC` AVM2 -> `.as` & `DefineShape` -> `.svg`), Ren'Py `RPA-3.0`/`2.0` + `.rpyc` -> `.rpy`, Spine 2D `.skel` -> `.json`, GameMaker `FORM` (`data.win`/`game.unx` + GML VM -> `.gml`), Defold `.arci`/`.arcd`, Unreal Engine `.pak` + Kismet `.uasset`, Cocos2d-x XXTEA `.jsc`/`.luac`. |
| **Flutter, Web & Apple** | Flutter/Dart AOT (`libapp.so` Snapshot + `MethodChannel`), React Native Hermes (`.hbc` -> JS), Electron `app.asar` & Webpack/Vite (`React` `.tsx`/`.vue`), Apple `.ipa`/`.app`/IPSW/kernelcache/dyld shared cache (ObjC, Swift `enum` có payload/`indirect case`, `Protocols.swift` `__swift5_proto` & `__swift5_conform` witness tables, `bplist00`, FairPlay check, ad-hoc repack `.ipa`). |
| **Container, Đóng gói & Rối mã** | ByteDance Komprese (`\x7fKOM`), UPX tĩnh (`NRV2B/2D/2E/LZMA` + `CT`), PyInstaller `MEI` `CArchive`/`PYZ`/`.pyc` (2.7–3.14), Nuitka C-compiled Python (`nuitka-inspect`), ConfuserEx `.NET` constant-XOR/proxy-call deobfuscation, phân tích bảng handler VM dispatcher tĩnh, OLLVM CFF unflattener, MBA/opaque-predicate reducer, `.init_array` sandboxed string decryptor, SPIR-V/DXBC -> GLSL, EVM -> Solidity, eBPF -> C. |
| **Mật mã & Kiểm chứng** | Quét hằng số AES/SHA/secp256k1/P-256/XXTEA, `ecrecover`/Low-S/reused-nonce ECDSA, bộ giải đại số 128-bit & giả lập Shor 20-qubit, bộ **NIST Post-Quantum (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA, HQC/Hybrid)**, tự động sinh SDK Stub và kiểm tra biên dịch thực tế (`verify-build`). |
| **DFIR, Malware Triage & CTI (v0.3.x)** | `malware-triage` (Entropy, MD5/SHA1/SHA256/imphash/Rich/TLSH, Authenticode, IOC, xuất **STIX 2.1**), đọc mẫu trực tiếp từ ZIP khóa mật khẩu (`--zip-password`) trong RAM, `ioc-db-build` (`.cuts-ioc` CC BY 4.0 offline), `api-hash-resolve` (ROR13/DJB2/FNV-1a/CRC32/Murmur3/Jenkins), `string-decode`, `yara-scan`, `capa-map` (MITRE ATT&CK), `dropper-triage` (OLE2/OOXML/PDF/`.lnk`/`.msi`/`.hta`/`.vbs`/`.vbe`), `auto-unpack`, `config-extract`, `sim-index`/`sim-match` (MinHash + LSH), `mem-triage` (clean-room `MDMP` & ELF Core), `taint-audit`, `uefi-triage`, `iot-fs`, và cờ `--dse` trên `deobfuscate`. |
| **Binary Builder, Authenticode & Clean Code (Delta-1..3)** | `pe-add-section` (`--shift-headers`, bảo toàn overlay, cập nhật `CheckSum`), `pe-add-import` (`.cuts_imp`, xóa Bound Import), `pe-rebuild-iat` (sửa ảnh dump RAM + OEP + tắt ASLR), `authenticode-inspect`/`verify`/`sign` thuần RustCrypto offline (`p256` + `sha2` + DER/RSA clean-room, `0` OpenSSL), `elf-add-needed`, `macho-add-dylib`, và `clean-emit --style hand-written --with-report` (7-pass xuất project C99 + `readability_report.json`). |
| **Tier-0 Pro Engine & Kiểm chứng Compiler (`Wave 4.1..4.4`)** | Sửa DSE bảo toàn nhánh `if/else`, lọc CRT hành vi & tìm `user_main` (`--include-crt`), kiểm chứng cú pháp `gcc -std=c99 -fsyntax-only` (`--verify-compile`) & `ra_ap_parser` Rust 2024 (`--verify-syntax`), gấp `try/catch` FH4/LSDA, thunk đa kế thừa C++, giải nén `async/await`, `win-driver-audit` (`.sys` CTL_CODE/BYOVD), `patch-audit` (1-Day & `offsets_migration.json`), `vm-devirt` (E-graph MBA thuần Rust), `crash-slice`, và **Studio Workbench v0.4** (4 tab mới). |
| **Split-APK, IL2CPP v30, FlatBuffers & HIR-to-Rust (`Wave 5.1..5.4`)** | `xapk-inspect` (ghép ảo `.xapk`/`.apks`/`.aab` trong RAM, chặn zip-bomb `100:1`), `il2cpp-recover` (tìm metadata ngụy trang, đảo biến đổi `word_add_k_mod256`/XOR, đọc theo mảnh `4096 B` giải `CodeGenModule` trên ARM32/ARM64/PE), suy luận mode ARM32/Thumb-2 trên ELF, `flatbuffers-recover` (khôi phục `.fbs` + JSON không cần schema), `unity-addressables` (giải mã `catalog.json`), khử trùng `SharedLayout_<N>`, nâng `rust-ast` trực tiếp (`native_body_ratio`), cờ `--app-only` cho `dex-java`/`kotlin-ast`, 4 công cụ MCP read-only (`inspect_split_apk`, `recover_il2cpp_container`, `recover_flatbuffers_schema`, `inspect_unity_addressables`), và **Studio Workbench v0.5** (15 tab song ngữ VI/EN, Sáng/Tối). |
| **C# IL2CPP Viết Tay & IR ARM32 / VFPv3 (`Wave 6.1..6.4`)** | `il2cpp-recover --with-types` giải `Il2CppMetadataRegistration` (`Il2CppType`, `properties`, `enum`, `interfaces`, `fieldOffsets`), `csharp-ast --verify-syntax` (tự gấp auto-property `{ get; set; }`, tắt bằng `--no-fold-properties`, loại chữ ký C lồng nhau & rò `arm_r*`, lookup `O(1)`), và nâng đầy đủ ARM32/Thumb-2/VFPv3 (`movw`/`movt`, `mla`/`mls`/`sdiv`/`udiv`, `ubfx`/`sbfx`/`bfi`/`rbit`, `ldrd`/`strd`/`ldrb`/`strb`, `vldr`/`vstr`/`vmrs`/`vmov`/`vabs`/`vneg`, guard khối `IT`). |
| **Desktop Installer, Node Single-Exe & Siêu Ứng Dụng Di Động (`Wave 7.1..8.4`)** | `installer-unpack` (`NSIS-3`, `7z` Copy/LZMA/LZMA2+BCJ x86 thuần Rust, Squirrel `.nupkg`, Inno banner), `node-pkg-unpack` (Vercel `pkg`, Node 20+ SEA, Bun standalone, Deno compile), giải mã V8 `.jsc` Ignition, `asar-extract` (lọc `monaco-editor` mặc định), chuẩn hóa URL template ES6, giải mã Google Play `.aab` Protobuf (`aapt.pb.XmlNode`/`ResourceTable`), tăng tốc `kotlin-ast --app-only` trên multi-DEX, Flutter/Dart 3.x `FullAOT` chunked scan (`dart-ast --app-only`), Hermes `v84–v96` trực tiếp từ `.xapk`/`.apks`/`.aab` (`hermes-dump --app-only`), Xamarin/MAUI `XABA`/`XALZ` LZ4 (`xamarin-unpack`), giải nén trong suốt `.so` `\x7fKOM`, kiểm toán `PairIP`/store stub/`DexGuard`/`SQLCipher`/`MMKV`/AI `.tflite`/`.onnx`, 4 công cụ MCP read-only (`inspect_desktop_installer`, `inspect_node_single_exe`, `inspect_aab_bundle`, `audit_mobile_protectors`), và **Studio Workbench v0.8** (17 tab song ngữ VI/EN, Sáng/Tối). |
| **Wave 9–10 (`v1.0.0` — Thực địa & Tier-0+ Endgame)** | `RelocOverlay` (`DT_RELA`/`DT_REL`/`DT_RELR`/`APS2`) + `.rodata` `fieldOffsets` Unity `v27`/`v31`/`v39`, `csharp-ast` trực tiếp `.apk` đơn, chẩn đoán `GMEV`/xref loader, streaming ZIP multi-DEX `kotlin-ast` (`std::thread::scope`), `.rsrc` `7z`/`GZ` & PE+ZIP/zlib overlay, `BCJ2` 4-stream + `BZip2` + `NSIS-3` + Inno `zlb\x1a`, `msi-inspect` (OLE2 v3/v4 `.msi` + WiX Burn `.wixburn`), `cab-unpack` (`MSZIP`/`LZX`), `rar-list` (`RAR4`/`RAR5`/SFX, báo `encrypted` trung thực), Dart `2.17–3.7` CID, `ccz-unpack` (`CCZ!`/`CCZp`), `retype` (`POST /api/retype` `< 150 ms` diff), `swift-ast` 5-pass + `verify_swift_source`, devirt `vtable` C++ + 6 STL layouts, `vm-devirt --trace-concolic`, `dex-decrypt-strings` (`DalvikSandboxVm`), **216 công cụ MCP** (`compact = 22`), và **Cuts Studio v1.0** (20 tab song ngữ VI/EN, Sáng/Tối). |

---

## 2. Cách cài đặt về máy

### Cách 1: Cài nhanh bằng 1 lệnh (Khuyên dùng)

Clone mã nguồn về máy và chạy script cài đặt đi kèm. Script sẽ tự tìm bản build sẵn trong thư mục `release/` hoặc `target/` (nếu chưa có sẽ tự gọi `cargo build --locked --release`), sao chép `cuts` và `cuts-mcp` vào thư mục thực thi (`%USERPROFILE%\.cargo\bin` trên Windows hoặc `~/.cargo/bin` / `~/.local/bin` trên Linux/macOS), cập nhật `PATH`, và chạy `cuts-mcp setup`.

#### Trên Windows (PowerShell)

```powershell
git clone https://github.com/netvietsoft/Cuts-Anything.git
cd Cuts-Anything
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

Các tham số tùy chọn trên Windows:
- `-BuildFromSource`: ép biên dịch lại từ mã nguồn Rust bằng Cargo.
- `-InstallDir "C:\Tools\cuts"`: chọn thư mục cài đặt tùy ý thay vì mặc định.
- `-McpTools all`: mở toàn bộ 216 MCP tools trực tiếp thay vì gói gọn `compact` (22 tools + `discover_tools`).
- `-ForceMcp`: ghi đè cấu hình `cuts` đã có trong Cursor / Claude Desktop.
- `-SkipMcpSetup`: chỉ cài `cuts.exe` và `cuts-mcp.exe` vào `PATH`, bỏ qua bước cấu hình MCP.

#### Trên Linux / macOS

```sh
git clone https://github.com/netvietsoft/Cuts-Anything.git
cd Cuts-Anything
chmod +x ./scripts/install.sh
./scripts/install.sh
```

Các tùy chọn tương ứng: `--build-from-source`, `--install-dir DIR`, `--mcp-tools all`, `--force-mcp`, `--skip-mcp-setup`.

---

### Cách 2: Biên dịch từ mã nguồn bằng Cargo (Rust 1.98+)

Yêu cầu trên máy:
- **Rust 1.98 trở lên**: cài qua [rustup.rs](https://rustup.rs), kiểm tra bằng `rustc --version`.
- **Trình liên kết C (C linker)** theo từng hệ điều hành:
  - **Windows (khuyên dùng MSVC)**: cài **Visual Studio Build Tools** với workload *"Desktop development with C++"* (kèm Windows SDK để nhúng icon `cuts.ico`). Khi chạy file `.exe`, máy cần có [Microsoft Visual C++ Redistributable v14](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/). Hoặc dùng MinGW-w64 (`rustup toolchain install stable-x86_64-pc-windows-gnu`).
  - **Linux**: `sudo apt install build-essential` (Debian/Ubuntu) hoặc `sudo dnf install gcc` (Fedora).
  - **macOS**: `xcode-select --install`.
- Khoảng **2 GiB** dung lượng đĩa trống cho thư mục `target/`.

Lệnh cài thẳng vào `~/.cargo/bin` (`PATH` mặc định của Rust):

```sh
cargo install --locked --path . --bin cuts --bin cuts-mcp
```

Hoặc build bản tối ưu dung lượng nhỏ (`dist` bật Fat LTO & strip debug symbols):

```sh
cargo build --locked --profile dist --bin cuts --bin cuts-mcp
# File đầu ra: target/dist/cuts và target/dist/cuts-mcp (.exe trên Windows)
```

Trên Linux/macOS/Git Bash hoặc Windows PowerShell muốn build PGO (Profile-Guided Optimization) / `dist`:

```sh
rustup component add llvm-tools
./scripts/pgo-build.sh
```

```powershell
# Windows PowerShell (tự động dùng PGO khi có llvm-profdata.exe, hoặc fallback --profile dist LTO)
powershell -ExecutionPolicy Bypass -File .\scripts\pgo-build.ps1
```

---

### Cách 3: Tải gói build sẵn (Prebuilt Archive)

Tải gói nén phù hợp từ GitHub Releases hoặc GitHub Actions Artifact ([xem bảng tên gói tại install.md](install.md#prebuilt-binaries)), kiểm tra mã băm SHA-256 trước khi giải nén:

| Hệ điều hành & CPU | Tên file gói |
| --- | --- |
| Windows x86-64 | `cuts-vX.Y.Z-x86_64-pc-windows-msvc.zip` |
| Windows ARM64 | `cuts-vX.Y.Z-aarch64-pc-windows-msvc.zip` |
| Linux x86-64 (glibc >= 2.34) | `cuts-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` |
| Linux AArch64 (glibc >= 2.34) | `cuts-vX.Y.Z-aarch64-unknown-linux-gnu.tar.gz` |
| macOS Apple Silicon | `cuts-vX.Y.Z-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `cuts-vX.Y.Z-x86_64-apple-darwin.tar.gz` |

Chi tiết lệnh kiểm tra chữ ký `gh attestation verify` và giải nén xem tại [quickstart.md](quickstart.md#verify-and-extract-the-archive). Trên macOS, sau khi xác minh SHA-256 hãy gỡ quarantine trước khi chạy:

```sh
xattr -d com.apple.quarantine cuts cuts-mcp
```

### Kiểm tra sau khi cài đặt

Mở Terminal mới ở **bất kỳ thư mục nào** và chạy:

```sh
cuts --version
cuts-mcp --version
cuts --help
```

---

## 3. Kết nối với AI Agent (MCP)

### Thiết lập nhanh 1 bước

```sh
cuts-mcp setup --print   # Xem trước những file sẽ được thêm/sửa (không ghi đĩa)
cuts-mcp setup           # Tạo ~/cuts/store, ~/cuts/samples và ghi cấu hình MCP
```

Lệnh `cuts-mcp setup` tự động nhận diện **Claude Code**, **Claude Desktop** và **Cursor**, sao lưu file cấu hình cũ thành `<file>.cuts-backup` và không ghi đè cấu hình cũ nếu không truyền `--force`.

- Dùng `--tools compact` (mặc định): lộ sẵn 22 tools cốt lõi + `discover_tools`/`invoke_tool` (nhẹ context, chỉ ~32 KB schema).
- Dùng `--tools core`: 32 tools cốt lõi trực tiếp (`--tools core,apple` nếu chuyên phân tích iOS/macOS).
- Dùng `--tools all`: mở toàn bộ 210 tools trực tiếp.

### Đăng ký toàn cục cho Claude Code hoặc Codex

- **Claude Code** (dùng mọi dự án):
  ```sh
  claude mcp add --scope user cuts -- /duong-dan-tuyet-doi/cuts-mcp --store /duong-dan/cuts/store --import-root /duong-dan/cuts/samples --tools compact
  ```
- **Codex CLI**:
  ```sh
  codex mcp add cuts -- /duong-dan-tuyet-doi/cuts-mcp --store /duong-dan/cuts/store --import-root /duong-dan/cuts/samples --tools compact
  ```

### Chạy 1 MCP Server dùng chung cho nhiều Agent (Streamable HTTP)

Khởi động server lắng nghe loopback `127.0.0.1` (server in ra Bearer Token trên `stderr`, hoặc tự đặt trước qua biến môi trường `CUTS_MCP_HTTP_TOKEN`):

```sh
cuts-mcp --listen 127.0.0.1:8765 --jobs 4 --sweep-jobs 3 --store ~/cuts/store --import-root ~/cuts/samples --tools compact
```

Kết nối client tới URL `http://127.0.0.1:8765/mcp` kèm header `Authorization: Bearer <TOKEN>`.

---

## 4. Cẩm nang sử dụng CLI thực chiến

### Nhóm A: Tra cứu & dịch ngược nhanh 1 lệnh

Mọi lệnh nhận đường dẫn file trực tiếp và lưu cache kết quả vào `./.cuts` (hoặc `--store <THƯ_MỤC>`):

```sh
# 1. Kiểm tra định dạng, kiến trúc, thành phần đóng gói của file bất kỳ
cuts inspect ./app.exe

# 2. Tìm hàm / export / symbol theo tên
cuts find-function ./app.exe parse_header --contains --ignore-case

# 3. Dịch ngược một hàm hoặc địa chỉ thành mã giả C sạch
cuts decompile ./app.exe main --text
cuts decompile ./libnative.so 0x4012a0 --text

# 4. Tìm nơi gọi (callers), hàm được gọi (callees) & tham chiếu chuỗi
cuts callers ./app.exe CreateFileW
cuts callees ./app.exe main
cuts find-string ./app.exe "license_key"

# 5. Liệt kê lớp C++ (MSVC/Itanium RTTI + RELR), vtable & thừa kế
cuts classes ./libnative.so
cuts class ./libnative.so MyController

# 6. So sánh hai phiên bản nhị phân (Diff) hoặc chạy giả lập IR an toàn (không thực thi trực tiếp lên OS)
cuts diff ./app-v1.exe ./app-v2.exe
cuts emulate ./app.exe decode_token --args hex:1f2e3d 3 buf:64
```

### Nhóm B: Tái cấu trúc 7 tầng (SAR Engine) & khôi phục mã nguồn

Tái cấu trúc toàn bộ ứng dụng/game từ nhị phân ra workspace có cấu trúc thư mục đầy đủ (mã nguồn đa ngôn ngữ, UI XML/Unity Scene, Proto/SQL/OpenAPI, C4 architecture, Behavioral Twin mock server, biểu đồ Mermaid):

```sh
# Tái cấu trúc toàn trình (Android APK / Split XAPK / APKS / Apple IPA / PE / ELF)
cuts arch-reconstruct ./app.apk --output ./ws_app --clean-unpacked
cuts arch-reconstruct ./bundle.xapk --output ./ws_game --oss-policy auto --emit-docker --clean-unpacked
```

Hoặc gọi tách từng engine khôi phục AST chuyên sâu:

```sh
# Android Java & Kotlin (@kotlin.Metadata) + giải mã AndroidManifest & Resources XML
cuts dex-java ./app.apk --arsc ./resources.arsc --native ./libapp.so --max-classes 256 --output-dir ./src_java
cuts kotlin-ast ./app.apk --all-classes --output-dir ./src_kt
cuts android-res ./app.apk --output ./android_res
cuts axml-dump ./app.apk --member AndroidManifest.xml

# Native C++: giải mã mọi hàm thành cây .hpp / .cpp để đọc (tên demangle, `this` khi chứng minh được,
# Class::slot_N, README.md kèm số liệu); --max-functions N giới hạn số hàm, 0 (mặc định) là tất cả
cuts cpp-ast ./libengine.so --output-dir ./src_cpp

# Unity IL2CPP / .NET CIL -> C# (.cs) + khôi phục Unity Scene (.unity / .prefab / .cs.meta)
cuts csharp-ast ./libil2cpp.so --metadata ./global-metadata.dat --output-dir ./src_cs
cuts unity-project ./app.apk --output ./ws_unity
cuts il2cpp-decompile --metadata ./global-metadata.dat --method GameManager.Update ./libil2cpp.so

# Flutter / Dart AOT -> .dart + MethodChannel
cuts dart-ast ./libapp.so --output-dir ./src_dart

# Apple .ipa / .app / Mach-O -> Swift, ObjC .h/.m, Info.plist, Entitlements, tùy chọn repack .ipa
cuts apple-app ./App.ipa --output ./ws_ios --repack-ipa ./App-patched.ipa

# Web / Electron app.asar / Webpack -> .tsx / .vue / IPC channels
cuts web-unbundle ./app.asar --output ./ws_web

# Trích xuất lược đồ Protobuf, SQLite DDL, OpenAPI 3.1 & pipeline ký request
cuts protocol-extract ./app.apk --output-dir ./ws_proto

# Khử bỏ/tách SDK mã nguồn mở bên thứ 3 (OSS Debloat & Stub)
cuts arch-reconstruct ./app.apk --output ./ws_clean --oss-strip firebase,appsflyer,admob
```

### Nhóm C: Chẩn đoán, kiểm chứng biên dịch & Web Studio

```sh
# 1. Tự kiểm tra tính toàn vẹn file, phát hiện Pairip VM/Obfuscation, tự test liên kết & sinh 4 biểu đồ Mermaid
cuts arch-diagnose ./ws_app

# 2. Tự sinh SDK Stubs cho các thư viện thiếu (Java/Kotlin/C#/C++/Swift) và kiểm chứng biên dịch thực tế
cuts verify-build ./ws_app

# 3. Khởi chạy Web Workbench 2 chiều CUTS Studio (Light/Dark, VI/EN, đổi tên ký hiệu, 4 sơ đồ Mermaid, PQC & API Twin)
cuts studio ./ws_app --host 127.0.0.1 --port 8090

# Hoặc kết xuất bản chụp HTML ngoại tuyến độc lập (mở trực tiếp qua file:/// không cần server)
cuts studio ./ws_app --export-html ./ws_app/studio-snapshot.html

# 4. Chỉ chạy máy chủ giả lập HTTP Behavioral Twin (từ mock_server/routes.json)
cuts mock-serve ./ws_app --host 127.0.0.1 --port 8080
```

### Nhóm D: Mật mã, hậu lượng tử (PQC), giải nén & vá nhị phân

```sh
# Quét & kiểm chứng thuật toán mật mã cổ điển + kiểm tra sẵn sàng lượng tử NIST PQC (ML-KEM/ML-DSA/SLH-DSA)
cuts crypto-scan --verify ./libcrypto.so
cuts pqc-crypto scan ./app.exe
cuts pqc-crypto ml-kem-test --variant 768
cuts pqc-crypto ml-dsa-test --variant 65 --message "test"
cuts secp256k1-check --msg-hash <HEX> --sig <HEX>

# Giải nén & dịch ngược định dạng chuyên biệt
cuts materialize ./container.bin 0 --output-dir ./extracted   # hỗ trợ ZIP, PK-overlay, ByteDance Komprese (\x7fKOM)...
cuts upx-unpack ./packed.exe --output ./unpacked.exe
cuts deobfuscate ./obf.so --function sub_1400 --emulate-init
cuts pyc-dump ./packed_app.exe --scripts-only --text
cuts lua-dump ./script.jsc --xxtea-key "YOUR_KEY"
cuts hermes-dump ./index.android.bundle
cuts unreal-dump ./PakChunk0.pak --output ./unpacked_ue
cuts gdc-dump ./player.gdc --output ./player.gd
cuts swf-unpack ./game.swf --output ./swf_out
cuts renpy-unpack ./archive.rpa --output ./renpy_out
cuts spine-json ./skeleton.skel --output ./skeleton.json
cuts gamemaker-unpack ./data.win --output ./gm_out
cuts nuitka-inspect ./compiled_py.exe
cuts jsvm-dump ./app.jsc --output ./app.js
cuts ue5-utoc ./pakchunk0.utoc --output ./ue5_out
cuts rgss-ruby ./Game.rgss3a --output ./ruby_src
cuts luau-dump ./script.luau.bc --output ./script.luau
cuts squirrel-dump ./mod.cnut --output ./mod.nut
cuts hlsl-dump ./shader.dxbc --output ./shader.hlsl
cuts metal-dump ./default.metallib --output ./default.metal
cuts winscript-dump ./launcher.a3x --output ./launcher.au3
cuts beam-dump ./Elixir.App.beam --output ./app.ex
cuts php-opcache ./script.bin --output ./script.php
cuts perltcl-dump ./script.tbc --output ./script.tcl
cuts move-dump ./coin.mv --output ./coin.move
cuts solana-anchor ./program.so --output ./anchor_out
cuts cairo-dump ./contract.sierra.json --output ./contract.cairo
cuts go-ast ./server --output-dir ./go_src
cuts rust-ast ./cli --output-dir ./rs_src
cuts delphi-ast ./app.exe --output-dir ./pas_src
cuts vb6-dump ./legacy.exe --output-dir ./vb6_src
cuts native-lang-ast ./bin --lang auto --output-dir ./src_out

# Vá hàm đã chỉnh sửa ngược về nhị phân (2-way rebuild) hoặc trao đổi annotation với Ghidra/IDA
cuts rebuild ./ws_app --output ./app_patched.exe
cuts interop-export ./app.exe --format ghidra_script --out ./export_names.java
```

---

## 5. Lưu ý về Store bảo mật & xử lý lỗi thường gặp trên Windows

1. **Tách biệt `--store` cho từng phiên hoặc từng mục tiêu lớn:**
   Cuts Anything kiểm tra chặt chẽ quyền ACL và chống tráo đổi thư mục `.cuts` (lưu `VolumeSerialNumber` + `FileId` tại `%LOCALAPPDATA%\cuts`). Khi chuyển sang phân tích một mục tiêu hoàn toàn mới hoặc sau khi xóa thủ công thư mục kết quả cũ, hãy chỉ định một thư mục store mới qua `--store <dir>` (ví dụ `--store ./ws_target/.cuts`) để tránh xung đột với snapshot cũ.
2. **Xóa thư mục chứa `.cuts` bị kẹt đường dẫn dài (>260 ký tự) trên Windows:**
   Các object content-addressed trong `.cuts\store\objects\...` có tên dài. Nếu cần dọn sạch bằng script trên Windows, hãy dùng `robocopy` mirror với thư mục rỗng trước khi `rmdir`.
3. **Cảnh báo quyền thư mục cha trên ổ `D:\` hoặc `E:\`:**
   Trên các ổ không phải `C:\`, Windows thường cấp quyền `Authenticated Users` trên thư mục gốc ổ đĩa. `cuts` tự gán ACL riêng tư cho `.cuts` và in thông báo tiếp tục bình thường. Nếu dùng trên máy nhiều người đăng nhập chung và muốn chặn cứng mọi thư mục cha không riêng tư, truyền thêm `--strict-path-trust` (hoặc `CUTS_STRICT_PATH_TRUST=1`) và đặt store trong `%LOCALAPPDATA%\cuts\store`.
4. **Cài lại hoặc cập nhật bản build mới:**
   Sau khi sửa code hoặc `git pull`, chỉ cần chạy lại `powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -BuildFromSource` (Windows) hoặc `./scripts/install.sh --build-from-source` (Linux/macOS) để biên dịch và cập nhật đồng bộ `cuts` cùng `cuts-mcp` lên `PATH`.
5. **Tài liệu dành cho dev giảm hàm `partial` trên ARM64:**
   Xem [dev-partial-handling-guide.md](dev-partial-handling-guide.md) để nắm cơ chế `DecompilationStatus::Partial`, lệnh truy vấn `read-decompilation-diagnostics`, các bất biến đã hoàn thành ở Batch 24–25 và đặc tả backlog Batch 26+.

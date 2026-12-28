# Đặc tả Tổng hợp Wave 16 (`v1.2.0 → v1.3.0`) — Kiểm thử Thực nghiệm Toàn Kho & Lộ trình Nâng cấp Chuyên sâu

> **Dự án:** Cuts Anything (`v1.2.0`, commit `980e02c29eb0`, Rust Edition 2024, MSRV `1.98`, `unsafe_code = "deny"`, `Apache-2.0`)
> **Tài liệu song hành (Big Update `v1.3 → v2.0`):** [CUTS_BIG_UPDATE_OSS_DISTILLATION_SPEC.md](./CUTS_BIG_UPDATE_OSS_DISTILLATION_SPEC.md) (12 trụ cột `BU-01..BU-12` chưng cất clean-room từ 35 kho mã nguồn mở GitHub)
> **Trạng thái:** **Master Audit & Consolidated Upgrade Spec (Ready for `/goal`)**
> **Ràng buộc bất biến:**
> - `0` `unsafe` mới (`unsafe_code = "deny"`, `undocumented_unsafe_blocks = "deny"`).
> - `0` kết nối mạng trong `cuts` core (100% offline/deterministic).
> - `0` crate ngoài mới (`--offline`, giữ nguyên `Cargo.lock` khi không thực sự cần thiết; tái sử dụng `flate2`, `zstd`/`ruzstd`, `texture2ddecoder`, `object`, `iced-x86`, `yaxpeax-arm`, `zip`, `serde_json`).
> - **Ranh giới DRM / Mật khẩu nghiêm ngặt:** KHÔNG phá khóa, KHÔNG dò mật khẩu brute-force, KHÔNG giải mã định dạng bảo vệ bản quyền (`PLXE`, `BLK\x1a` v4, `CCZp`, `global-metadata.dat` mã hóa độc quyền). Chỉ bổ sung **báo cáo minh bạch** (`status = "encrypted"`, magic hex, entropy) và cờ `--password` **chỉ khi người dùng cung cấp mật khẩu hợp pháp** (như `--zip-password`, `--inno-password` đã có).
> - Toàn bộ cổng chất lượng CI (`cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `python -X utf8 scripts/publication_check.py --no-gz`) phải **PASS (`exit 0`)**.

---

## 0. Tóm tắt Kiểm thử Thực nghiệm Toàn Kho (3 tập mẫu, 73 lượt chạy `cuts 1.2.0`)

Toàn bộ bài kiểm thử chạy **chỉ-đọc** bằng `target/release/cuts.exe` (`v1.2.0`, commit `980e02c29eb0`) trên 3 kho mẫu thực tế:
- **Kho 1 (`30` file):** `14` APK game/app (46 MB – 796 MB) + `16` bộ cài/lưu trữ desktop `.exe`/`.msi`/`.rar`/`.zip` (2.3 MB – 570 MB).
- **Kho 2 & 3 (`43` mẫu đại diện):** `19` gói Split `.xapk` (lên tới `1.13 GB`), `.apks`, `.aab` & super-app + `17` bộ cài/archive desktop nặng (`105 MB` – `1.21 GB`) + `7` tệp chuyên biệt (`.asar` `351 MB`, `.pyc`, Chromium `resources.pak`, compiler shader DLL, native `.so`, `.jsc` Electron).

### 0.1 Những năng lực ĐÃ đọc & giải mã tốt (`PASS`)

| Nhóm định dạng / Chức năng | Số mẫu PASS | Bằng chứng thực đo (`cuts 1.2.0`, `980e02c29eb0`) |
| :--- | :---: | :--- |
| **`axml-dump`** (`.apk`, `.xapk`, `.apks`, `.aab`) | **33 / 33** | `0.02s–0.09s`, đọc xuyên split container tới `1.13 GB` không cần giải nén tay. |
| **`xapk-inspect`** (`.apk`, `.xapk`, `.apks`, `.aab`) | **19 / 19** | Phân tích toàn bộ `.xapk` (`1.13 GB`), `.apks` (`347 MB`), `.aab` (`152 MB`). |
| **`dex-java --app-only`** (`.apk`/`.xapk`/`.apks`/`.aab`) | **30 / 33** | Lọc Ad-SDK, giải sạch class app; 3 lỗi đều có nguyên nhân cụ thể (`W16-01`, `W16-02`). |
| **`il2cpp-inspect` & `csharp-ast`** (Unity `v24/v27/v29/v30/v31/v39`) | **11 / 14** | Gồm cả **Unity 6 `v39`** (`47,085` types / `297,210` methods) và XAPK `1.13 GB` (`149` images); `3` mẫu còn lại dùng metadata mã hóa riêng (`W16-06`). |
| **`dart-ast`** (Flutter AOT `.xapk`) | **1 / 1** | Giải thẳng gói Flutter `604.7 MB` (`status: ok`, `files_emitted: 1`). |
| **`authenticode-verify`** (PE64 SHA-256 hiện đại) | **PASS** | Chữ ký RSA SHA-256 chuẩn Windows đã báo `valid_signature: true`, `overall_valid: true` *(riêng MD5/SHA-1 cũ cần vá `W16-03`)*. |
| **`installer-unpack`** (`NSIS-3`, `Inno 6.x`, `7z`, `WiX Burn`, `PE ZIP/RSRC`, `RAR SFX`) | **22 / 29** | `NSIS` tới `1.17 GB` (`1,174` entries), `Inno 6.1/6.3` (`256` entries / trích xuất `84` PE), `7z` `570 MB` (`471` entries), `WiX Burn` `319 MB` (`33` entries), embedded `7z` trong PE `.rsrc`. |
| **`msi-inspect`** (`.msi` streaming) | **3 / 3** | Đọc bảng MSI tới `348 MB` (`7,250` files trong `0.03s–0.06s`). |
| **`rar-list`** (`RAR4` & `RAR5`) | **3 / 3** | Đọc mục lục `RAR4` (`16` entries) và `RAR5` (`746` & `2,002` entries). |
| **`inspect` trên Electron `app.asar` lớn** | **1 / 1** | `351 MB`, `84,749` entries (`header_size: 22.2 MB`) đọc sạch. |
| **`pyc-dump`** (Python `.pyc`) | **1 / 1** | Giải `code_object` hoàn chỉnh (`1.3s`). |
| **`spine-decode` / `gdx-unpack` / `mobile-game-kit`** | **PASS** | Spine `3.8.99` `.skel` → `.skel.json` (`20/21` trong `0.74s`), `157` `.atlas` (`3,174` regions), chống đè tên audio (`38/38`), cắt lưới bài `13×5` (`119` sprites). |
| **`cocos-unpack` (`CCZp` safety guard)** | **PASS** | Nhận diện đúng `5,903` tệp `CCZp` có mã hóa và bỏ qua an toàn (`status: partial`, `0` panic). |
| **`fmod-unpack` (`FSB5` Vorbis)** | **738 / 792** | Giải `93.2%` bank `FSB5` thương mại; chỉ còn `1` CRC32 bị thiếu (`W16-04`). |
| **`cpp-ast --compilable` (Android ARM64 C++17)** | **PASS** | `wave9_aarch64_cpp17_tests` `5/5` PASS, `clang++ -std=c++17` biên dịch sạch. |

---

## 1. Ma trận 14 Lỗ hổng & Lỗi Thực tế Đã Xác minh (`PARTIAL` / `FAIL`)

| ID | Ưu tiên | Hạng mục / Lỗi thực đo | Tệp nguồn gốc (`src/`) | Tác động |
| :--- | :---: | :--- | :--- | :--- |
| **W16-01** | **P0** | **`dex-java` bỏ sót `inner APK > 256 MiB`** (`.apks` `base.apk = 259.1 MB`, `.xapk` main APK `315.9 MB` → báo `"no DEX bytecode found"` dù `kotlin-ast` đọc bình thường). | [dalvik_java.rs](../src/dalvik_java.rs) (`L835`, `entry.size() > 256 * 1024 * 1024`) | Mất toàn bộ decompile Java trên super-app lớn (`> 256 MB` base APK). |
| **W16-02** | **P0** | **APK anti-tamper giả `Bad CRC-32`** (`classes.dex..classes7.dex` bị sửa CRC-32 trong ZIP central directory → `zip` crate từ chối, `dex-java` báo `"no DEX bytecode found"`). | [dalvik_java.rs](../src/dalvik_java.rs) (`L855–L895`), [split_apk.rs](../src/split_apk.rs) | Hỏng đọc DEX trên game/app mod hoặc anti-tamper cố tình làm sai CRC-32 ZIP (Android ART vẫn chạy bình thường). |
| **W16-03** | **P0** | **`authenticode-verify` chưa hỗ trợ digest MD5 (`16 B`) & sai OID cũ** (`embedded_spc_digest` 16-byte bị so với SHA-256 → `valid_pe_digest: false`). | [authenticode.rs](../src/authenticode.rs) (`L178`, `L526–L548`, `L803`, `L1002`) | Báo sai `invalid` trên phần mềm Windows ký bằng chữ ký Authenticode SHA-1/MD5 legacy. |
| **W16-04** | **P0** | **`fmod-unpack` thiếu Vorbis setup CRC32 `0xd7913109`** (`54 / 792` sample không giải được) và `wwise-unpack` chưa giải mã `.wem` **Vorbis (`0xFFFF`) & IMA-ADPCM (`0x0002`/`0x0069`)**. | [fmod_unpack.rs](../src/fmod_unpack.rs), [wwise.rs](../src/wwise.rs), [mobile_game_kit.rs](../src/mobile_game_kit.rs) | Thiếu SFX phát trực tiếp trên trình duyệt cho game FMOD & Wwise. |
| **W16-05** | **P0** | **Desktop `.NET` đời mới:** (a) `.NET 8/9 NativeAOT` (`RTR\0`, `33,460` frozen strings) trả **`types_found: 0, files_emitted: 0`**; (b) **`.NET 6–9 Single-File AppHost Bundle`** (`PublishSingleFile=true`) có `0` dòng hỗ trợ. | [dotnet_aot.rs](../src/dotnet_aot.rs), [csharp_ast.rs](../src/csharp_ast.rs), [desktop_installer.rs](../src/desktop_installer.rs) | Điểm mù lớn trên app desktop C# Avalonia/WPF/WinForms hiện đại. |
| **W16-06** | **P0** | **Electron 28–33 V8 Bytenode `.jsc` (`0xc0de05a9`, `32b_compressed`)** lệch tag bảng hằng & chỉ dựng `2` hàm giả `116` tham số; **Hermes `v96`** lệch bảng `ObjectKey`/`ObjectValue` (`null`/float denormal). | [js_vm.rs](../src/js_vm.rs) (`L1670–L1731`), [hermes.rs](../src/hermes.rs) (`L434`, `L604`) | Không đọc được mã nguồn main-process Electron đóng gói và object literal React Native Hermes v96. |
| **W16-07** | **P0** | **Chất lượng thân hàm C# Unity IL2CPP (`ARM64` & `ARM32`) còn ~70%:** chưa giải `g_MetadataUsages` (`*v1`), chưa gộp GC card-table write barrier + init flag, chưa gộp vòng lặp interface dispatch (`+0xb0`/`+0x12e`/`+0x138`), thiếu từ khóa `static`, lệch interface trên `struct`, còn `ARM32 control or predication effect is unsupported`. | [csharp_ast.rs](../src/csharp_ast.rs), [il2cpp.rs](../src/il2cpp.rs), [arm32_ir.rs](../src/arm32_ir.rs) (`L124`) | Người đọc còn mất thời gian dò `sub_*`, `Mem.Read`, `g_*`, dispatch thủ công. |
| **W16-08** | **P1** | **NSIS electron-builder (`1.21 GB` & `465 MB`) trả `entry_count: 0`:** header Deflate (`208–214 KB`) giải nén tốt, nhưng `extract_file_names_utf16_and_ascii` loại sạch tên có prefix biến NSIS (`\x03<u16>\System.dll`) hoặc khoảng trắng (`App Name.exe`), và chưa quét `app-64.7z` bên trong datablock NSIS. | [desktop_installer.rs](../src/desktop_installer.rs) (`L743`, `L807–L875`) | Không liệt kê/trích xuất được các bộ cài Electron/AI Studio rất lớn (`0.46–1.2 GB`). |
| **W16-09** | **P1** | **Inno Setup `7.0.0.3` (`entry_count: 0`, `15.88s`)** & **chưa có decompiler `[Code]` (`CompiledCode.bin` `IFPS\x17`)** + **`InstallShield ISSetupStream\x00` (`entry_count: 0`)** + **false-positive `zlib_overlay` trên SFX riêng (`c3 46 00 00 c6 08 00 00`)**. | [desktop_installer.rs](../src/desktop_installer.rs) (`L530–L600`, `L2340+`), [rar_inspect.rs](../src/rar_inspect.rs) | Bỏ lỡ bộ cài Inno 7, logic kiểm tra bản quyền/hậu kỳ `[Code]` IFPS và bộ cài InstallShield 2018+. |
| **W16-10** | **P1** | **Kho lưu trữ có mật khẩu người dùng biết sẵn:** `7zAES` (`encrypted`, `1,474` entries) & `RAR5` chỉ liệt kê header, chưa có cờ `--7z-password` / `--rar-password` khi người dùng cung cấp mật khẩu hợp pháp. | [desktop_installer.rs](../src/desktop_installer.rs), [rar_inspect.rs](../src/rar_inspect.rs), [main.rs](../src/main.rs) | Không giải nén được gói nội bộ/phần mềm nén `7z`/`RAR` khi đã có mật khẩu. |
| **W16-11** | **P1** | **Chẩn đoán `global-metadata.dat` mã hóa/custom còn mơ hồ** (`474d4556...`, `54793960...`, `f7e35ac6...` trả `IL2CPP metadata v0: 0 images...` thay vì báo rõ magic/entropy/khả năng đóng gói). | [il2cpp.rs](../src/il2cpp.rs), [csharp_ast.rs](../src/csharp_ast.rs) | Dễ nhầm giữa lỗi parser và file bị mã hóa độc quyền. |
| **W16-12** | **P1** | **Định dạng Web/UI/Game còn thiếu:** (a) **Chromium/Electron `resources.pak` (`DataPack v4/v5`)** trả `kind: "unknown"`; (b) **Cocos2d-x `.plist` SpriteFrame & Particle XML** (chưa tách khung/thuộc tính hạt); (c) **MicroPython/Embedded Python VM** (`libBDPythonVM`/`libBDMicroPythonVM`). | [artifact.rs](../src/artifact.rs), [mobile_game_assets.rs](../src/mobile_game_assets.rs), [main.rs](../src/main.rs) | Không bóc được tài nguyên giao diện Chromium/Electron `.pak` và Cocos `.plist`. |
| **W16-13** | **P1** | **Mở rộng `--compilable` C++17 sang Windows MSVC PE x64 & Android ARM32 (`armeabi-v7a`)** + sửa `kotlin-ast` trả `0` trên APK dùng Compose compiler mới/obfuscated metadata. | [cpp_compilable_emitter.rs](../src/cpp_compilable_emitter.rs), [libcxx_lifter.rs](../src/decompile/libcxx_lifter.rs), [kotlin_ast.rs](../src/kotlin_ast.rs) | Chưa đạt parity biên dịch C++17 cho game ARM32 và phần mềm desktop MSVC. |
| **W16-14** | **P2** | **Hiệu năng & vệ sinh CI:** `partial-audit` timeout `30s` trên `.so` `7.5 MB`; `4` compiler warnings (`js_vm.rs:1670-1731`, `dart_aot.rs:333`), `7` Unix test-only `dead_code` warnings (`cuts-mcp.rs:27372-28026`), và 2 lệnh trùng tên `spine-json` / `spine-decode`. | [partial_audit.rs](../src/partial_audit.rs), [js_vm.rs](../src/js_vm.rs), [dart_aot.rs](../src/dart_aot.rs), [cuts-mcp.rs](../src/bin/cuts-mcp.rs), [main.rs](../src/main.rs) | Cổng `--all-targets -D warnings` trên Windows chưa xanh 100%, audit `.so` lớn bị chậm. |

---

## 2. Đặc tả Kỹ thuật Chi tiết — Đợt 16.1 (`P0`: Vá Ngay Các Lỗi Cốt Lõi & Mở Điểm Mù Lớn)

### 2.1 `W16-01` & `W16-02`: Streaming Inner-APK `> 256 MiB` & Chống `Bad CRC-32` Anti-Tamper
- **Tệp sửa:** [dalvik_java.rs](../src/dalvik_java.rs), [split_apk.rs](../src/split_apk.rs).
- **Thiết kế:**
  1. Tái sử dụng `VirtualSplitContainer` (streaming theo từng entry ZIP con thay vì nạp nguyên `base.apk` `259–512 MiB` vào RAM): nâng trần `MAX_INNER_APK_BYTES` từ `256 MiB` lên `1024 MiB`, chỉ nạp các member `AndroidManifest.xml`, `resources.arsc`, `classes*.dex`, và `lib/**/*.so`.
  2. Thêm helper `read_zip_entry_lenient(zf, index, max_bytes) -> Result<(Vec<u8>, bool)>`:
     - Thử `zf.by_index(i)` + `read_to_end` (giới hạn `.take(max_bytes)`).
     - Nếu lỗi chứa `"invalid checksum"` / `"CRC"`, mở lại qua `zf.by_index_raw(i)`:
       - `CompressionMethod::Stored` → đọc thẳng raw bytes.
       - `CompressionMethod::Deflated` → bọc `flate2::read::DeflateDecoder::new(raw_entry)` + `.take(max_bytes)`.
     - Đặt cờ `crc_mismatch = true`, ghi warning `"ZIP entry CRC-32 mismatch tolerated (anti-tamper)"` vào JSON report, **sau đó vẫn bắt buộc xác thực chữ ký nội dung `dex::recognizes(&bytes)`** trước khi nhận DEX!
- **Nghiệm thu:**
  - Test synthetic ZIP có `classes.dex` cố ý ghi sai CRC-32 → `dex-java` vẫn decompile thành công kèm warning.
  - Test synthetic `.apks` có inner `base.apk` `> 260 MiB` (hoặc stream fixture) → `dex-java` trả `status: complete`, `classes_emitted > 0`.

### 2.2 `W16-03`: `authenticode-verify` Hỗ trợ Đầy đủ MD5 / SHA-1 / SHA-256
- **Tệp sửa:** [authenticode.rs](../src/authenticode.rs).
- **Thiết kế:**
  - Thêm `const OID_MD5: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05];`.
  - Đổi `bool use_sha1` thành enum `AuthDigestAlgo { Md5, Sha1, Sha256 }` (tái dùng `quarantine_zip::md5_digest` và `sha1_digest` có sẵn trong repo — `0` crate mới!).
  - Trong `verify_rsa_pkcs1_v15`, bổ sung `DIGEST_INFO_MD5` (18 byte ASN.1 prefix `30 20 30 0c 06 08 2a 86 48 86 f7 0d 02 05 05 00 04 10`).
  - Chọn thuật toán trực tiếp từ OID của `SpcIndirectDataContent.messageDigest.digestAlgorithm` (không fallback mù sang SHA-256 khi `digest.len() == 16` hoặc `20`).
- **Nghiệm thu:** Unit test cả 3 chữ ký PE synthetic (MD5, SHA-1, SHA-256) đều trả `valid_pe_digest: true`, `valid_signature: true`, `overall_valid: true`.

### 2.3 `W16-04`: Đủ Codebook FMOD `FSB5` & Giải mã Wwise `.wem` (Vorbis `0xFFFF` + IMA-ADPCM)
- **Tệp sửa:** [fmod_unpack.rs](../src/fmod_unpack.rs), [wwise.rs](../src/wwise.rs), [mobile_game_kit.rs](../src/mobile_game_kit.rs).
- **Thiết kế:**
  1. **FMOD:** Bổ sung CRC32 `0xd7913109` (tái tạo sạch setup header từ thông số `libvorbis` chuẩn theo cấu trúc hiện có của `fmod_unpack.rs` — kiểm tra kỹ bản quyền Apache-2.0/BSD-3-Clause) và ghi chú rõ từng CRC còn thiếu vào báo cáo JSON.
  2. **Wwise `.wem`:**
     - `0x0002` / `0x0069` (`Wwise_ADPCM`): giải mã IMA-ADPCM 4-bit block-interleaved theo `blockAlign` trong chunk `fmt ` → PCM16 `.wav` (dùng lại logic step/index table từ `godot_pck.rs`).
     - `0xFFFF` (`Wwise_Vorbis`): đọc chunk `fmt ` (`0x42` bytes: `channels`, `sample_rate`, `avg_bps`, `block_size_0/1`, `setup_packet_offset`, `first_audio_packet_offset`, `uid`, `mod_signal`) + chunk `vorb`; tái tạo 3 packet Vorbis header (`0x01`, `0x03`, `0x05`) bằng bảng codebook nội bộ clean-room và đóng gói thành khung `OggS` `.ogg` hợp lệ phát được trực tiếp trên trình duyệt.
  3. **Tích hợp `mobile-game-kit`:** Gọi `wwise::unpack_wwise_path` tự động vào `<out>/audio/` và cộng dồn `wwise_exported` vào `kit-manifest.json`.
- **Nghiệm thu:** Synthetic `.bnk` chứa Wwise ADPCM & Vorbis → xuất `.wav` / `.ogg` đúng header `RIFF/WAVE` / `OggS` phát được qua `ffmpeg -v error`.

### 2.4 `W16-05`: `.NET 6–9 Single-File AppHost Bundle` & `.NET 8/9 NativeAOT` Recovery
- **Tệp sửa:** [dotnet_bundle.rs](../src/dotnet_bundle.rs) (mới), [lib.rs](../src/lib.rs), [dotnet_aot.rs](../src/dotnet_aot.rs), [csharp_ast.rs](../src/csharp_ast.rs), [desktop_installer.rs](../src/desktop_installer.rs).
- **Thiết kế:**
  1. **`.NET 6–9 Single-File AppHost Bundle` (`src/dotnet_bundle.rs`):**
     - Tìm 32-byte bundle marker (`8b 12 02 b9 6a 61 20 38 72 7b 93 02 14 d7 a0 32 13 f5 b9 e6 ef ae 33 18 ee 3b 2d ce 24 b3 6a ae`).
     - Đọc `header_offset: i64` ngay trước marker (`-8`), parse `BundleManifest` (`major: u32`, `minor: u32`, `file_count: i32`, `bundle_id: 7-bit string`, optional v2+ `deps_json`/`runtime_config`, danh sách `FileEntry { offset, size, compressed_size, file_type, relative_path }`).
     - Giải nén entry `compressed_size > 0` bằng raw `DeflateDecoder` (`flate2`).
     - Nối thẳng vào `csharp_ast::decompile_csharp_path` (ưu tiên DLL ứng dụng chính) và `installer-unpack`.
  2. **`.NET 8/9 NativeAOT` (`src/dotnet_aot.rs`):**
     - Bổ sung quét `ReadyToRunHeader` trong **cả `.rdata` lẫn `.text`**, hỗ trợ cả `SEC_FROZEN_OBJECTS_V8 = 206`, `SEC_DEHYDRATED_DATA_V8 = 207`, và `SEC_NATIVE_FORMAT_METADATA = 325`.
     - Sửa bộ dò `MethodTable` (`EEType`) khi `DehydratedData` dùng relative offset 32-bit nén varint của .NET 8/9 (tính `base_va` theo từng section thay vì giả định VA tuyệt đối trong `.data`).
     - Khi `StackTraceSupport=false` nhưng `SEC_FROZEN_OBJECTS_V8` có chuỗi lớp (Avalonia/UI), dựng `MethodTable` + phân nhóm namespace tổng hợp và xuất file `.cs` kèm `naming_mode = "synthetic_method_table"` thay vì trả `types_found: 0, files_emitted: 0`.
- **Nghiệm thu:** Fixture `.NET Single-File` v6 bóc ra 100% DLL IL gốc; mẫu `.NET 8/9 NativeAOT` có `RTR\0` phải đạt `types_found > 0, files_emitted > 0`.

### 2.5 `W16-06`: Electron V8 Bytenode `.jsc` (`32b_compressed`) & Hermes `v96` Literal Alignment
- **Tệp sửa:** [js_vm.rs](../src/js_vm.rs), [hermes.rs](../src/hermes.rs).
- **Thiết kế:**
  1. **V8 Bytenode `.jsc` (`js_vm.rs`):**
     - Định nghĩa bảng `V8Profile` theo `version_hash` / `magic` (Node 18/20/22 — Electron 22–33, pointer-compressed 32-bit `kHeapObjectTag = 1`, `kSmiTag = 0`).
     - Đọc chính xác header `SerializedCodeData` (`magic`, `version_hash`, `source_hash`, `flag_hash`, `read_only_snapshot_checksum`, `payload_length`, `checksum` — kiểm tra offset 24B vs 28B tùy bản V8).
     - Giải đúng chuỗi `SeqOneByteString` / `SeqTwoByteString` (kiểm tra `length: u32`, `raw_hash: u32`, chỉ chấp nhận payload ASCII/UTF-8 hợp lệ, loại bỏ các run rác con trỏ).
     - Duyệt đệ quy `SharedFunctionInfo` để lấy `formal_parameter_count` thực tế (không tràn ra `116` tham số giả!) và giải mã bảng opcode Ignition có ánh xạ thanh ghi `r0..rN` / `a0..aM`.
  2. **Hermes `v96` (`hermes.rs`):**
     - Rà soát & sửa bảng tag + độ rộng trường của `ObjectKeyBuffer` / `ObjectValueBuffer` (v84..v96) theo đặc tả `SerializedLiteralGenerator` (tag 3-bit: `NullTag=0`, `TrueTag=1`, `FalseTag=2`, `NumberTag=3` (8-byte LE `f64`), `LongStringTag=4` (4-byte index), `ShortStringTag=5` (2-byte index), `ByteStringTag=6` (1-byte index), `IntegerTag=7` (4-byte `i32` LE); cờ `long_flag = 0x80`, count 4-bit hoặc 12-bit!).
     - Sửa giải mã `NewObjectWithBuffer` / `NewObjectWithBufferLong` / `NewObjectWithParent` để xuất object literal sạch (`{ key: "value", count: 42 }`) không còn float denormal hay key `null` giả.
- **Nghiệm thu:** Test synthetic V8 `.jsc` 32b compressed (nhiều hàm con, chuỗi OneByte/TwoByte) và Hermes `v96` literal buffer (`ByteString` + `ShortString` + `Integer` + `Number` + `True/False/Null`).

### 2.6 `W16-07`: Nâng chất lượng C# Unity IL2CPP (`ARM64` & `ARM32`) từ ~70% → ~95%
- **Tệp sửa:** [il2cpp.rs](../src/il2cpp.rs), [csharp_ast.rs](../src/csharp_ast.rs), [arm32_ir.rs](../src/arm32_ir.rs).
- **Thiết kế:**
  1. **Giải `g_MetadataUsages` (`MethodInfo*`, `Il2CppClass*`, `StringLiteral*`):** Ánh xạ bảng con trỏ toàn cục từ `MetadataRegistration` / `CodeRegistration` sang `va_to_usage_symbol: HashMap<u64, String>` để biến `var v1 = *(long **)0x...; sub_xxx(x0, *v1);` thành `this.GetComponent<MeshFilter>();`.
  2. **Thu gọn Inlined GC Card-Table Write Barrier (Unity 2021–Unity 6):** Tự động nhận diện và ẩn khối `if (g_xxx == 0) return ...; sub_xxx(__shift_left64(1, (field >> 0xc) & 0x3f), ...);` và cờ init một lần `if (!(g_xxx & 1)) { g_xxx = 1; }`.
  3. **Thu gọn vòng lặp Interface/Virtual Dispatch (`+0xb0` / `+0x12e` / `+0x138`) & `cctor` init (`+0xb8`):** Nhận diện mẫu quét `interfaceOffsets` → gộp 20–30 dòng `while` thành 1 lời gọi `((IFoo)obj).Method(...)`.
  4. **Độ chính xác metadata C#:** Phát từ khóa `static` cho field có `ATTR_STATIC = 0x10`; sửa ánh xạ interface index của `valuetype`/`struct` (tránh xuất sai `: Action<Txxxx>`).
  5. **Hoàn thiện ARM32 / Thumb-2 `IT` block predication** tại [arm32_ir.rs](../src/arm32_ir.rs) (`L124`): nâng toàn bộ nhóm `MOVcc`/`ADDcc`/`LDRcc`/`STRcc`/`CMPcc`/`BXcc` thành `Effect::Conditional` / `if (cond)` thay vì `unsupported("ARM32 control or predication effect is unsupported")`.
- **Nghiệm thu:** Benchmark lại trên mẫu IL2CPP ARM64 và ARM32 — `0` vết `g_MetadataUsage` thô ở hàm mẫu, `0` card-table barrier rò rỉ, giảm `>= 80%` dòng `/* opaque memory: ARM32 control or predication */`.

---

## 3. Đặc tả Kỹ thuật — Đợt 16.2 (`P1`: Desktop Installers, Archive Mật khẩu Hợp pháp, Web/UI & C++17 Parity)

### 3.1 `W16-08`: NSIS `electron-builder` Lớn (`> 450 MiB` đến `1.5 GiB`) & Trích xuất `app-64.7z`
- **Tệp sửa:** [desktop_installer.rs](../src/desktop_installer.rs) (`L740–L885`).
- **Nguyên nhân gốc đã xác minh:** Trên 2 mẫu thực tế `465 MB` và `1.21 GB`, `DeflateDecoder` giải nén thành công header (`208 KB` / `214 KB`), nhưng `extract_file_names_utf16_and_ascii` loại bỏ hết tên file vì chứa prefix biến NSIS (`\x03<u16>\System.dll`) hoặc dấu cách (`App Name.exe`).
- **Thiết kế:**
  1. Cho phép dấu cách trong tên tệp (cắt đúng biên `\0`, ký tự điều khiển `< 0x20`, hoặc sau biến NSIS `\x01|\x02|\x03|\x04` + 1 code-unit UTF-16LE → chuyển thành `$INSTDIR/`, `$PLUGINSDIR/`, `$TEMP/`).
  2. Trong `parse_nsis_datablock_entries`, quét các chunk datablock sau header tìm chữ ký `7z\xbc\xaf\x27\x1c` hợp lệ (`is_valid_7z_start_header`) để liệt kê & bung trực tiếp `app-64.7z` / `app-32.7z` nằm bên trong bộ cài `electron-builder` NSIS!
  3. Nâng trần đọc `NSIS` / `7z` theo chế độ streaming từ đĩa (`FileSliceReader`, tránh nạp toàn bộ file `1.2 GB` vào RAM).

### 3.2 `W16-09`: Inno Setup `7.0.0.x`, IFPS Pascal Script `[Code]`, InstallShield `ISSetupStream` & Chống False-Positive `zlib_overlay`
- **Tệp sửa:** [desktop_installer.rs](../src/desktop_installer.rs), [ifps_ast.rs](../src/ifps_ast.rs) (mới), [rar_inspect.rs](../src/rar_inspect.rs), [lib.rs](../src/lib.rs).
- **Thiết kế:**
  1. **Inno Setup `7.0.0.x`:** Cập nhật `find_inno_setup1_range` & `decode_inno_setup0_block` đọc đúng trường offset/size 64-bit và chữ ký banner `Inno Setup Setup Data (7.x)` (kiểm tra thêm `rDlPtS` magic version `2`).
  2. **RemObjects Pascal Script `IFPS` (`src/ifps_ast.rs`):** Parser cho header `IFPS` (`magic = b"IFPS"`, `version: u32`, `types_count`, `funcs_count`, `vars_count`, `entry_func`), bảng kiểu, danh sách hàm exported/imported DLL, và lifter bytecode cơ bản ra mã giả Pascal (`[Code]`). Tích hợp tự động khi gặp `CompiledCode.bin` trong Inno Setup (`cuts ifps-dump <file>`).
  3. **InstallShield `ISSetupStream\x00`:** Parse header 16-byte + stream table tên/kích thước file (UTF-16LE + offset + flags nén zlib) trong `overlay` của `setup.exe`, nâng `status` từ `partial (0)` lên `complete`.
  4. **Chống false-positive `zlib_overlay`:** Chỉ chấp nhận `zlib_overlay` khi offset tìm thấy tại `0` **hoặc** kết quả giải nén khớp chữ ký định dạng rõ ràng (`MZ`, `PK\x03\x04`, `7z`, `MSCF`, `<`, `{`, UTF-8 văn bản `>= 90%`) — loại bỏ nhận diện nhầm trên bộ cài SFX riêng (giải thích đúng `status: "partial", kind: "unknown_sfx_overlay"` kèm hex preview 32 byte).

### 3.3 `W16-10`: Giải nén Hợp pháp Archive `7z` & `RAR` Khi Người Dùng Có Mật Khẩu
- **Tệp sửa:** [desktop_installer.rs](../src/desktop_installer.rs), [rar_inspect.rs](../src/rar_inspect.rs), [main.rs](../src/main.rs).
- **Thiết kế:**
  - Bổ sung `--7z-password <PASS>` (dẫn xuất khóa `SHA-256` lặp `2^NumCyclesPower` + `AES-256-CBC` thuần RustCrypto đã có sẵn trong `Cargo.toml` — `0` crate mới, `0` brute-force!) cho `cuts installer-unpack`.
  - Bổ sung `--rar-password <PASS>` (chỉ `RAR5` header+data AES-256-CBC + PBKDF2-HMAC-SHA256 dùng `sha2`/`hmac`/`aes` có sẵn trong `Cargo.toml`, kiểm tra đúng `PswCheck` 8-byte trước khi giải nén!).
  - Nếu không truyền mật khẩu hoặc sai mật khẩu → trả ngay `status: "encrypted"` sạch sẽ.

### 3.4 `W16-11`: Chẩn đoán Minh bạch `global-metadata.dat` Mã hóa / Biến thể
- **Tệp sửa:** [il2cpp.rs](../src/il2cpp.rs), [csharp_ast.rs](../src/csharp_ast.rs).
- **Thiết kế:** Khi `global-metadata.dat` không khớp `AF 1B B1 FA` và các phép thử XOR/shift chuẩn thất bại, thay thông điệp mơ hồ `"IL2CPP metadata v0: 0 images..."` bằng cấu trúc JSON rõ ràng:
  - `status: "encrypted_or_custom"`,
  - `detected_magic_hex` (8 byte đầu),
  - `shannon_entropy` (f64, `0.0..8.0`),
  - `note: "Custom wrapper or encrypted IL2CPP metadata; static parser refused to guess keys."`.

### 3.5 `W16-12`: Chromium/Electron `resources.pak` (`DataPack v4/v5`) & Cocos2d-x `.plist` Atlas/Particles
- **Tệp sửa:** [chromium_pak.rs](../src/chromium_pak.rs) (mới), [mobile_game_assets.rs](../src/mobile_game_assets.rs), [artifact.rs](../src/artifact.rs), [main.rs](../src/main.rs), [lib.rs](../src/lib.rs).
- **Thiết kế:**
  1. **Chromium `DataPack` (`resources.pak`, `chrome_*.pak`):**
     - Hỗ trợ v4 (`version=4`, `num_entries: u32`, `encoding: u8`) và v5 (`version=5`, `encoding: u8`, `padding[3]`, `resource_count: u16`, `alias_count: u16`, bảng `(id: u16, file_offset: u32)` + sentinel cuối).
     - CLI `cuts pak-unpack <resources.pak> [--output <dir>] [--limit N]` + tích hợp nhận diện `ArtifactKind::ChromiumPak` vào `cuts inspect`. Tự đặt phần mở rộng theo magic (`.html`, `.js`, `.css`, `.png`, `.webp`, `.svg`, `.json`, `.bin`).
  2. **Cocos2d-x `.plist` SpriteSheet & Particle Emitter:**
     - Parser XML plist đọc `frames` (`TexturePacker` format 2 & 3: `frame`, `rotated`, `sourceColorRect`, `sourceSize`, `spriteOffset`) để cắt sprite từ `.png`/`.webp` cùng thư mục (hoặc cảnh báo nếu texture đi kèm là `CCZp`).
     - Với `.plist` hạt (`emitterType`, `maxParticles`, `duration`, `startColor*`, `textureFileName`), chuyển đổi thành `particles.json` dùng chung chuẩn của `mobile-game-kit`.
  3. **Ghi nhận MicroPython / Embedded Python VM (`libBDPythonVM`/`libBDMicroPythonVM`)** trong `sar_diagnostics.rs` / `app_dossier.rs` để phân loại đúng engine thay vì coi là `.so` vô danh.

### 3.6 `W16-13`: Parity `--compilable` C++17 (MSVC PE x64 & ARM32 VFP) + `kotlin-ast` Compose 2.x
- **Tệp sửa:** [cpp_compilable_emitter.rs](../src/cpp_compilable_emitter.rs), [libcxx_lifter.rs](../src/decompile/libcxx_lifter.rs), [kotlin_ast.rs](../src/kotlin_ast.rs).
- **Thiết kế:**
  1. **Windows MSVC x64:** Bổ sung nhận diện layout **MSVC STL** (`std::basic_string` `_Bx._Buf`/`_Ptr` + `_Mysize`/`_Myres`, `std::vector` `_Myfirst`/`_Mylast`/`_Myend`), `try`/`catch` từ `__CxxFrameHandler4`, và sinh stub COM/Win32 tối thiểu để biên dịch `clang-cl` / `g++ -std=c++17 -c`.
  2. **Android ARM32 (`armeabi-v7a`):** Thêm solver tham số/return VFP/AAPCS32 (`s0..s15`, `d0..d7`) để hạ `partial` trên thư viện game C++ 32-bit lớn.
  3. **`kotlin-ast` trên APK R8/Kotlin 2.x:** Bổ sung kiểm tra `dalvik_java.rs` CRC-lenient + phân tích thống kê số lượng class bị R8 strip `@kotlin.Metadata` (`metadata_stripped_hint: true`) thay vì âm thầm trả `0` khi APK vẫn chứa DEX Kotlin chuẩn (`Intrinsics.checkNotNullParameter`).

---

## 4. Đặc tả Kỹ thuật — Đợt 16.3 (`P2`: Hiệu năng Audit, Vệ sinh Cảnh báo `-D warnings` & Gộp Lệnh Trùng)

- **`W16-14a` (`partial-audit` nhanh cho `.so` `> 5 MB`):** Thay quét tuần tự toàn bộ hàm bằng ngân sách mẫu phân tầng (`--max-functions`, mặc định `2048` / file, có `--full` khi muốn quét 100%) + song song hóa bằng worker pool sẵn có → mục tiêu `< 5s` trên `.so` `7.5 MB` (hiện timeout `> 30s`).
- **`W16-14b` (Xanh 100% `--all-targets -D warnings` trên Windows):**
  - Dọn 4 warnings mới tại [js_vm.rs](../src/js_vm.rs) (`L1670–L1731`: bỏ ngoặc thừa, dùng hoặc xóa field `RoRef`/`Cache`) và [dart_aot.rs](../src/dart_aot.rs) (`L333`: dùng hoặc đánh dấu `_max_ref`).
  - Gắn `#[cfg(unix)]` cho 7 helper test Unix tại [cuts-mcp.rs](../src/bin/cuts-mcp.rs) (`L27372–L28026`).
- **`W16-14c` (Gộp CLI trùng lặp):** Chuyển `cuts spine-json` thành alias/wrapper trỏ thẳng vào `cuts::spine_skel::decode_spine_skel_path` để giữ một parser Spine `.skel` duy nhất (giảm lệch kết quả giữa 2 lệnh).

---

## 5. Lộ trình Thi công & Tiêu chí Nghiệm thu (`Definition of Done`)

> **Hợp nhất lộ trình `v1.3 → v2.0`:** Sau khi hoàn tất `16.1–16.3` dưới đây (kèm 2 thắng nhanh `BU-07a` SWF `ZWS` LZMA và `BU-09a` `GGUF`/`safetensors`/`.dep-v0` SBOM), tiếp tục thực thi `v1.4 → v2.0` (`BU-01..BU-12`) theo [CUTS_BIG_UPDATE_OSS_DISTILLATION_SPEC.md](./CUTS_BIG_UPDATE_OSS_DISTILLATION_SPEC.md#4-lộ-trình-hợp-nhất-big-update-v13--v20).

| Đợt | Mục tiêu chính | Thứ tự | Lệnh Verify Bắt buộc |
| :--- | :--- | :---: | :--- |
| **16.1 (`P0`)** | `W16-01`, `W16-02`, `W16-03`, `W16-04`, `W16-05`, `W16-06`, `W16-07` | Tuần 1–3 | `cargo test` unit + E2E tổng hợp cho ZIP CRC-tampered, inner APK `>256 MB`, Authenticode MD5/SHA-1, FMOD `0xd7913109`, Wwise ADPCM/Vorbis, .NET Single-File & NativeAOT, V8 `.jsc`, Hermes `v96`, IL2CPP `g_MetadataUsages` & ARM32 `IT`. |
| **16.2 (`P1`)** | `W16-08`, `W16-09`, `W16-10`, `W16-11`, `W16-12`, `W16-13` | Tuần 4–5 | `installer-unpack` đạt `entry_count > 0` trên NSIS `electron-builder` + Inno `7.0.0.x` + `ISSetupStream`; `ifps-dump`; `pak-unpack` DataPack v4/v5; Cocos `.plist`; `--7z-password`/`--rar-password` với fixture synthetic; chẩn đoán metadata mã hóa rõ ràng. |
| **16.3 (`P2`)** | `W16-14a`, `W16-14b`, `W16-14c` | Tuần 6 | `partial-audit` `< 5s` trên `.so` `7.5 MB`; `cargo fmt --all -- --check` = 0; `cargo check --offline --all-targets` với `-D warnings` = 0; `python -X utf8 scripts/publication_check.py --no-gz` = **PASS (`0` findings)**; rebuild post-commit đồng bộ `--version` với `HEAD`. |

---

## 6. Ghi chú Bảo mật & Không Đụng Chạm

1. Mọi file thử nghiệm synthetic đặt trong `tests/`; **tuyệt đối không** commit APK/EXE thương mại, mật khẩu thật hoặc dữ liệu trích xuất từ 3 kho mẫu.
2. Mọi parser mới tuân thủ giới hạn bộ nhớ (`checked_add`/`checked_mul`, cap kích thước trước khi cấp phát Vec) và có ít nhất 1 hostile-input test (cắt cụt / kích thước tràn) chứng minh `0` panic / `0` OOM.
3. Mọi định dạng bảo vệ bản quyền (`CCZp`, `PLXE`, `BLK\x1a` v4, metadata IL2CPP mã hóa riêng) tiếp tục giữ cơ chế **từ chối sạch & báo cáo trung thực** — tuyệt đối không bổ sung mã dò khóa hoặc gọi mạng.

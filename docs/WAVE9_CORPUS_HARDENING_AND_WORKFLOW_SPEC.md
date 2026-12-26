# Đặc tả Kỹ thuật Đợt 9 (Wave 9) — Gỡ Trần Binary Lớn, Hoàn thiện Multi-Engine Game/Mobile & Tự động hóa Quy trình Kiểm chứng Đối kháng

> **Dự án:** Cuts Anything (`v0.8.0 → v0.9.0`, Rust Edition 2024, MSRV `1.98`, `unsafe_code = "deny"`, `Apache-2.0`)  
> **Trạng thái:** Proposed Specification (**v2.9 — Wave 9: Corpus Hardening, Engine Parity & Adversarial Workflow**)  
> **Tài liệu liên kết:** [WAVE7_8_DESKTOP_AND_MOBILE_SUPERAPPS_SPEC.md](WAVE7_8_DESKTOP_AND_MOBILE_SUPERAPPS_SPEC.md) (`v2.8`) · [WAVE6_IL2CPP_CSHARP_AND_ARM32_IR_SPEC.md](WAVE6_IL2CPP_CSHARP_AND_ARM32_IR_SPEC.md) (`v2.6`) · [WAVE5_REALWORLD_GAME_AND_NATIVE_HIR_SPEC.md](WAVE5_REALWORLD_GAME_AND_NATIVE_HIR_SPEC.md) (`v2.5`) · [CUTS_ANYTHING_UPGRADE_ANALYSIS.md](../CUTS_ANYTHING_UPGRADE_ANALYSIS.md)  
> **Ràng buộc bất biến:** `0` `unsafe` mới · `0` kết nối mạng trong `cuts` core · `0` crate ngoài mới (`Cargo.toml`/`Cargo.lock` giữ nguyên — tái dùng `object`, `iced-x86`, `flate2`, `zip`, `sha2`, `serde_json`, bộ encode/decode ảnh thuần Rust trong [unity_media.rs](../src/unity_media.rs), `decode_ima_adpcm_to_pcm16` tại [godot_pck.rs](../src/godot_pck.rs), `decrypt_xxtea` tại [lua_bc.rs](../src/lua_bc.rs), và `VirtualSplitContainer` tại [split_apk.rs](../src/split_apk.rs)) · mọi bước đọc/cấp phát đều có trần biên với `checked_add`/`checked_mul` · toàn bộ cổng CI (`cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `python scripts/publication_check.py --no-gz`) phải **PASS (`exit 0`)**.

---

## 0. Tổng quan Thực nghiệm & Ma trận 10 Điểm nghẽn Gốc (`W9-01` → `W9-10`)

Đối chiếu năng lực thực tế của `cuts v0.8.0` trên tập mẫu khảo sát **155 target thực chiến** gồm:
- **19** gói Unity/IL2CPP (`14` dùng Spine 2D, `5` gói Split XAPK/APKS, `4` dùng FMOD/FSB5, `1` dùng Wwise SoundBank `.bnk`/`.pck`),
- **14** ứng dụng Flutter/Dart AOT (`FullAOT`),
- **13** binary Windows PE32+ (Rust/GPUI, installer, bộ codec FFmpeg DLL),
- **6** game Cocos2d-x/Cocos Creator (`3` gói mã hóa `.jsc`),
- **3** ứng dụng React Native Hermes,
- **89** ứng dụng Jetpack Compose, **87** có Lottie/raw JSON, **123** SQLite/Room, **114** Protobuf,
- **~70%** APK là bản split base (`requiredSplitTypes="base__abi"`, `so=0`).

### Các năng lực đã giải quyết tốt trong `v0.8.0` (không viết lại)
- **Hermes `.hbc` `v74..=105`:** [hermes.rs](../src/hermes.rs) đã bao phủ trực tiếp bytecode `v94` và nạp từ `.apk`/`.xapk`/`.apks`.
- **Flutter/Dart `2.17–3.7` `FullAOT` Clustered Snapshot:** [dart_aot.rs](../src/dart_aot.rs) và [dart_ast.rs](../src/dart_ast.rs) đã sẵn sàng cho `libapp.so` (cần chạy hồi quy trên bộ split đầy đủ ABI).
- **Unity 6 + Split XAPK + Addressables `catalog.bin` + BuildSettings scenes:** [unity_kit.rs](../src/unity_kit.rs) và [unity_addressables.rs](../src/unity_addressables.rs) đã trích xuất đầy đủ metadata, asset cơ bản và scene hierarchy.
- **Desktop Installer Overlay (`NSIS`/`7z`/`ASAR`):** [desktop_installer.rs](../src/desktop_installer.rs) đã bung xuyên tầng và materialize payload khớp SHA-256.

### Ma trận 10 vấn đề cần xử lý trong Wave 9

| ID | Ưu tiên | Đợt / Module | Hiện tượng & Số liệu đo được | Nguyên nhân gốc (`file:line`) | Tác động |
| --- | --- | --- | --- | --- | --- |
| **W9-01** | `P0` | 9.1 · [pe_eh.rs](../src/image/pe_eh.rs), [kinds.rs](../src/image/pe_eh/kinds.rs) | `large_rust_app.exe` (91,3 MiB, `.pdata` 2,43 MiB, `219.096` hàm) đạt **`0.00% complete`** (`219.096/219.096 partial`), trong khi `rust_installer.exe` (57,1 MiB, cùng compiler) đạt **`80.42%`**. | `MAX_RUNTIME_ROWS = 64 * 1024` tại `pe_eh.rs:35`, từ chối ở `pe_eh.rs:243–246` và `kinds.rs:402–405` (`"invalid or oversized PE exception directory"`). | Đánh sập độ hoàn chỉnh toàn bộ PE lớn và kéo `reference_index` sang `function_index_partial`. |
| **W9-02** | `P0` | 9.1 · [strings.rs](../src/strings.rs), [onecall.rs](../src/onecall.rs), [references.rs](../src/references.rs) | Truy vấn `/api/configs` và `/api/tts/submit` trên `large_rust_app.exe` trả **`matches=0, refs_total=0`** dù chuỗi tồn tại trong `.rdata`. | `MAX_TEXT_BYTES = 256` tại `strings.rs:36` cắt mất đuôi các run `.rdata` nối liền không `\0` của Rust; `references.rs:46–48` giới hạn `16M` lệnh / `4M` ref / `262K` graph. | Mất dấu endpoint và xref trên binary Rust/Go lớn (`> 50 MiB .text`). |
| **W9-03** | `P0` | 9.1 · [protocol_schema.rs](../src/protocol_schema.rs) | `protocol-extract` trên `large_rust_app.exe` trả **`0/0/0/0`** (`openapi.yaml = 0 B`); trên `libgdx_platformer.apk` lại bắt nhầm link GitHub commit/PR (`/commit/<sha>`, `/pull/1742`) làm REST API. | `MAX_PROTO_SCAN_BYTES = 32 MiB` tại `L18` và `fs::read(input)` tại `L1311–L1315` bỏ qua hẳn binary `> 32 MiB`; thiếu bóc relative path/SQL `.rdata`; `should_skip_url` (`L939–L997`) chưa lọc VCS/issue/docs path. | Không trích xuất được schema trên EXE/SO lớn; sinh MockTwin self-test giả trên Android. |
| **W9-04** | `P0` | 9.1 · [analysis.rs](../src/analysis.rs), [cuts-mcp.rs](../src/bin/cuts-mcp.rs) | `cargo clippy --tests` lỗi `bad_bit_mask`; unit test `tests::every_tool_declares_explicit_hints` fail. | `analysis.rs:568` dùng `(w & 0xFFF0_F000) == 0xE24D_D000` (luôn `false`); `cuts-mcp.rs:15342` (`authenticode_sign`) thiếu MCP tool annotations. | Hỏng cổng CI/test mặc định và vô hiệu hóa nhận diện prologue ARM32 `sub sp, sp, #imm`. |
| **W9-05** | `P1` | 9.2 · [unity_media.rs](../src/unity_media.rs), [game_formats.rs](../src/game_formats.rs), [unity_kit.rs](../src/unity_kit.rs), `src/wwise.rs` (NEW) | Toàn bộ SFX FSB5 `mode 7` (IMA-ADPCM) và `mode 15` (Vorbis) rơi về `.fsb` thô; `.skel` Spine `3.7.x` bị từ chối; thiếu bake rig PNG & HTML5 preview; chưa đọc Wwise `.bnk`/`.pck`. | `prepare_audio_export` (`unity_media.rs:3236–3303`) chỉ giải mã PCM/MP3/FADPCM (`mode 16`); `convert_spine_skel_to_json` (`game_formats.rs:2658–2685`) chỉ nhận `3.8/4.0–4.2`; chưa có module Wwise (`BKHD`/`AKPK`). | Game reference thiếu âm thanh thật, không render được rig Spine cũ, phải viết script rời từng game. |
| **W9-06** | `P1` | 9.2 · `src/cocos_jsc.rs` (NEW), [lua_bc.rs](../src/lua_bc.rs), [js_vm.rs](../src/js_vm.rs), [web_game_kit.rs](../src/web_game_kit.rs) | `cocos_encrypted.apk` chứa `.jsc` mã hóa **XXTEA thô không prefix `"XXTEA"`** → gzip → JS, không đọc được bằng công cụ hiện có. | `lua_bc.rs` chỉ giải Lua bytecode và bắt truyền key thủ công; `js_vm.rs` chỉ nhận Electron V8 bytenode (`0xC0DE****`) / QuickJS. | Mù toàn bộ mã gameplay của 3/6 game Cocos Creator trong tập mẫu. |
| **W9-07** | `P1` | 9.2 · [kotlin_ast.rs](../src/kotlin_ast.rs), [dalvik_java.rs](../src/dalvik_java.rs) | **89/155** APK dùng Jetpack Compose; mã Kotlin 2.x + R8 sinh state-machine `$changed` / `startRestartGroup` khiến decompiler Java truyền thống báo `Method dump skipped` hoặc khó đọc. | Cả `kotlin_ast.rs` và `dalvik_java.rs` hiện có **`0`** xử lý cho `@Composable`, tham số tổng hợp `Composer`/`$changed`/`$default`, và cấu trúc UI tree. | Không thể đọc trực tiếp luồng màn hình & component UI để thiết kế lại app Android. |
| **W9-08** | `P1` | 9.2 · [sweep/export.rs](../src/sweep/export.rs), [decomp_store.rs](../src/decomp_store.rs), [xmm_results.rs](../src/decompile/xmm_results.rs), [callee_reads.rs](../src/decompile/callee_reads.rs), [ir.rs](../src/ir.rs), [x86_simd.rs](../src/x86_simd.rs), [eval.rs](../src/emulate/eval.rs), [eh_structurer.rs](../src/decompile/eh_structurer.rs) | Export `large_rust_app.exe` mất **39,2 phút** (89% tổng thời gian so với 4,5 phút sweep); `5.905` hàm dính `__opaque`; `74` lỗi FP arg/return trong mẫu partial PE; Stage 6 abort `unmodeled_instruction` ở `mainCRTStartup`. | Export đơn luồng và mở lại pack liên tục; thiếu render XMM/V0 theo prototype; thiếu lift AVX/SSE/FMA + `vzeroupper`; C-scope filter & wrapper thunk MSVC EH chưa được bóc 1 hop. | Thời gian chạy quá dài trên PE lớn, nhiễu `__opaque`, emulation dừng sớm ở CRT startup. |
| **W9-09** | `P2` | 9.3 · [split_apk.rs](../src/split_apk.rs), [sar_diagnostics.rs](../src/sar_diagnostics.rs), `src/app_dossier.rs` (NEW) | ~70% APK là split base (`so=0`) khiến `arch-reconstruct` báo `critical` (`0/32` test fail giả) và coi `unity default resources` / blob telemetry SDK là lỗi `undecodable`; chưa có báo cáo tổng hợp 1 lệnh + gói `Redesign/`. | Thiếu cờ `is_split_base_missing_abi` từ manifest; thiếu signature `NetEase YiDun`, `PiracyChecker`, `Tencent Legu`, `Baidu Protect`, `Ijiami`, `UniFFI`; chưa có pipeline xuất dossier/token/Lottie. | Nhiễu cảnh báo giả hàng loạt; phải ghép nhiều script thủ công cho mỗi app phân tích. |
| **W9-10** | `P2` | 9.3 · `src/adversarial_ledger.rs` (NEW), [sar_diagnostics.rs](../src/sar_diagnostics.rs), [verify_build.rs](../src/verify_build.rs) | Quy trình đa agent thường tự báo `"100% DONE, 0 stub, 0 rò rỉ thương hiệu, release sẵn sàng"` dù APK release ký debug keystore, bê nguyên asset gốc, hoặc nhúng WebView giả native. | Chưa có bộ kiểm chứng đối kháng tạo bằng chứng tất định (`LEDGER_DOI_KHANG.json` v2.1.2 + `PROOF_*.json`) gắn SHA-256 trên 6 cổng kiểm tra độc lập. | Mất độ tin cậy nghiệm thu; rủi ro phát hành nhầm artifact lỗi hoặc dính bản quyền. |

---

## 1. Wave 9.1 (`P0`) — Gỡ Trần Cứng Large-Binary, Sửa `find-string` / `protocol-extract` & Dọn CI

### 1.1 `W9-01`: Gỡ trần PE x64 Exception Directory (`.pdata`)
- **Tệp liên quan:** [pe_eh.rs](../src/image/pe_eh.rs) (`L35–L41`, `L239–L246`), [kinds.rs](../src/image/pe_eh/kinds.rs) (`L398–L405`).
- **Nguyên nhân gốc:** `MAX_RUNTIME_ROWS = 64 * 1024` (65.536 dòng × 12 byte = 768 KiB). Binary Rust/GPUI 91,3 MiB (`large_rust_app.exe`) có `.pdata` 2,43 MiB (`219.096` dòng `RUNTIME_FUNCTION`), nên cả `read_index` và `KindIndex` đều trả `Err("invalid or oversized PE exception directory")`. Khi inventory thất bại, toàn bộ `219.096` hàm bị hạ xuống `AnalysisStatus::Partial` và kéo `reference_index` sang `function_index_partial`.
- **Thiết kế chi tiết:**
  - Nâng hằng số giới hạn có kiểm soát tại [pe_eh.rs](../src/image/pe_eh.rs):
    - `MAX_RUNTIME_ROWS`: `64 * 1024` → **`524_288`** (tối đa `6 MiB` bảng `.pdata`, đủ phủ EXE ~200+ MiB `.text`),
    - `MAX_IMAGE_SCOPE_ROWS`: `32 * 1024` → **`262_144`**,
    - `MAX_IMAGE_TARGETS`: `8_192` → **`65_536`**,
    - `MAX_FH4_READ_BYTES`: `16 * 1024 * 1024` → **`64 * 1024 * 1024`**,
    - `MAX_FH4_READS`: `256 * 1024` → **`1_048_576`**.
  - **Kiểm tra biên trước khi cấp phát:** Trước lệnh đọc `runtime`, bắt buộc kiểm tra `length <= (MAX_RUNTIME_ROWS as u64).checked_mul(12).unwrap()` **và** `mapped_file_offset(segments, base.checked_add(directory_rva)?, length, false).is_some()`. Giữ nguyên kiểm tra chống chồng lấn (`start <= previous_start || start < previous_end || start >= end`).
  - **Chẩn đoán có ngữ cảnh:** Nếu PE thực sự vượt quá `524_288` dòng, trả kèm số dòng thực tế (`actual_rows`) và ngưỡng tối đa (`cap`) trong structured error/warning thay vì chuỗi lỗi tĩnh.
- **Kiểm thử bắt buộc:**
  - Unit test PE32+ tổng hợp có `220.000` dòng `.pdata` hợp lệ → `read_index` và `KindIndex` trả `Ok`, `0` hàm `partial` do lý do oversized directory.
  - Hostile test PE32+ khai `600.000` dòng `.pdata` bị cắt ngắn → từ chối sạch, `0` OOM/panic.
  - Benchmark `large_rust_app.exe` → `complete_pct` tăng từ **`0.00%`** lên **`>= 75%`**.

### 1.2 `W9-02`: Sửa `find-string` trên chuỗi `.rdata` không `\0` (Rust/Go) & nâng trần `reference_index`
- **Tệp liên quan:** [strings.rs](../src/strings.rs) (`L28`, `L36`, `page`, `page_exact`), [onecall.rs](../src/onecall.rs) (`L4091–L4260` — `find_string_impl`, `anchored_string_matches`), [references.rs](../src/references.rs) (`L46–L52`).
- **Nguyên nhân gốc:**
  1. `strings.rs:36` cắt nội dung lưu trữ tại `MAX_TEXT_BYTES = 256` (`text_truncated = true`). Trình biên dịch Rust gộp nhiều `&str` liền kề trong `.rdata` mà không chèn `\0`, tạo ra các run dài nhiều KiB; mọi literal sau byte thứ 256 (ví dụ `/api/configs`, `/api/tts/submit`) biến mất khỏi chỉ mục substring.
  2. `references.rs:46–48` đặt `MAX_INSTRUCTIONS = 16_000_000`, `MAX_REFERENCES = 4_194_304`, `MAX_GRAPHS = 262_144`, khiến binary `> 70 MiB .text` chạm trần `budget_limited`.
- **Thiết kế chi tiết:**
  1. **Quét bù có trần trên run bị cắt (`truncated-run rescan`):** Giữ nguyên định dạng lưu trữ `STRING_PROFILE = "native-strings-v1"` (không phá cache chỉ mục cũ). Trong `strings::page` / `find_string_impl`, với mọi dòng có `row.text_truncated == true` và không khớp trong prefix 256 byte, đọc trực tiếp lát byte gốc của snapshot tại `[row.file_offset .. row.file_offset + min(row.byte_length, MAX_DEEP_RUN_BYTES)]`:
     - `MAX_DEEP_RUN_BYTES = 65_536` (64 KiB / run),
     - `MAX_DEEP_SCAN_BUDGET_BYTES = 16 * 1024 * 1024` (16 MiB / truy vấn) và tôn trọng `scan_deadline`.
  2. **Địa chỉ khớp chính xác & cửa sổ ngữ cảnh:** Khi tìm thấy tại `sub_offset` trong phần đuôi run bị cắt, trả về:
     - `match_offset`: `sub_offset`,
     - `match_address`: `row.address.map(|a| a.saturating_add(sub_offset as u64))`,
     - `text`: đoạn trích tối đa 256 byte lấy trung tâm quanh `sub_offset`,
     - `matched_in_truncated_tail: true`.
  3. **Giải xref giữa run & fat-pointer Rust (`(ptr, len)`):** Trong [onecall.rs](../src/onecall.rs), ngoài truy vấn `references` tại `row.address`, phải truy vấn cả dải `[match_address, match_address + query.len())` và quét các slot con trỏ trong `.rdata`/`.data.rel.ro` chứa đúng `match_address` (cấu trúc slice `&str` của Rust và string header của Go) để quy ngược về đúng hàm gọi.
  4. **Mở rộng quy mô `reference_index`:** Tại [references.rs](../src/references.rs), nâng:
     - `MAX_INSTRUCTIONS`: `16_000_000` → **`64_000_000`**,
     - `MAX_REFERENCES`: `4_194_304` → **`16_777_216`**,
     - `MAX_GRAPHS`: `262_144` → **`524_288`**,
     - Giữ nguyên `RUN_ROWS = 262_144` để merge-sort ngoài đĩa giữ RAM đỉnh ổn định (`~16–32 MiB`).
- **Kiểm thử bắt buộc:** Unit test một run `.rdata` nối liền dài 10 KiB chứa `/api/configs` tại offset `+4096` được trỏ bởi `lea rcx, [rip + disp]`; xác nhận `find_string("/api/configs")` trả `matches >= 1`, đúng `match_address`, `matched_in_truncated_tail == true`, và `refs_total >= 1`.

### 1.3 `W9-03`: `protocol-extract` quét theo section cho native binary lớn & lọc URL nhiễu Android
- **Tệp liên quan:** [protocol_schema.rs](../src/protocol_schema.rs) (`L18`, `L883–L997`, `L1038–L1094`, `L1168–L1354`).
- **Nguyên nhân gốc:**
  1. `MAX_PROTO_SCAN_BYTES = 32 * 1024 * 1024` (`L18`) kết hợp `fs::read(input)` (`L1311–L1315`) bỏ qua im lặng mọi file PE/ELF/Mach-O độc lập `> 32 MiB` (`large_rust_app.exe` 91,3 MiB → `0/0/0/0`, `openapi.yaml = 0 B`).
  2. `collect_urls_from_text` chủ yếu quét `https://`/`http://`/`wss://`, bỏ sót relative path (`/api/configs`, `/api/tts/submit`) và DDL SQLite (`CREATE TABLE ...`) nằm trong `.rdata` của binary Rust/C++.
  3. `should_skip_url` (`L939–L997`) chặn `github.com` nhưng để lọt đường dẫn VCS/issue/Javadoc (`/google/ExoPlayer/commit/<sha>`, `/androidx/media/pull/1742`, `raw.githubusercontent.com`, `issuetracker.google.com`) vào `primary_app_api`.
- **Thiết kế chi tiết:**
  1. **Section-Aware Bounded Native Scanner (`extract_native_rodata_slices`):**
     - Với file `.exe`/`.dll`/`.so`/`.dylib` (hoặc ELF/Mach-O không đuôi), phân tích section header qua `object::File::parse` và đọc có giới hạn **chỉ các section dữ liệu** (`.rdata`, `.rodata`, `.data.rel.ro`, `.data`, `__cstring`, `__const`, `__cfstring`), tuyệt đối không nạp `.text`.
     - Trần quét: `MAX_SECTION_SCAN_BYTES = 64 MiB` / binary (`128 MiB` tổng mỗi lượt).
     - Không bỏ qua im lặng: thêm `#[serde(default)] pub warnings: Vec<String>` vào `ProtocolSchemaReport` để ghi rõ mọi file/section chạm trần.
  2. **Bộ thu thập Endpoint, SQL & Signing cho native rodata:**
     - Quét các chuỗi ASCII/UTF-8 hợp lệ tách theo byte điều khiển, `\0`, dấu nháy và ranh giới literal Rust:
       - URL đầy đủ (`https://`, `http://`, `wss://`, `ws://`),
       - Relative API path theo regex chặt: `^/(api|v[1-9]|auth|oauth2?|graphql|rpc|ws|tts|config|configs|billing|subscription|users?|accounts?|license|sync)/[A-Za-z0-9_./{}:-]{2,120}$` (từ chối đường dẫn hệ thống như `/usr/`, `/etc/`, `/proc/`, `/System/`, `/.cargo/`),
       - SQLite DDL (`CREATE [TEMP|TEMPORARY] TABLE [IF NOT EXISTS] ...`, `CREATE [UNIQUE] INDEX ...`), hỗ trợ cả literal nhiều dòng và chuỗi escape `\n`,
       - Tương quan header ký request (`X-Req-Timestamp`, `X-Req-Nonce`, `X-Signature`, `X-Timestamp`, `Authorization`) với các phát hiện crypto (`ed25519`/`p256`/`sha256`/`blake2b`/`hmac`) để tạo `SigningChainRecord`.
  3. **Bộ lọc chống nhiễu URL & mở rộng phân loại SDK Telemetry:**
     - Bổ sung hard-skip trong `should_skip_url`: `"/commit/"`, `"/pull/"`, `"/issues/"`, `"/blob/"`, `"/tree/"`, `"/wiki/"`, `"/releases/tag/"`, `"raw.githubusercontent.com"`, `"issuetracker.google.com"`, `"mvnrepository.com"`, `"repo1.maven.org"`, `"jitpack.io"`, `"stackoverflow.com"`, `"shields.io"`, `"schemas.xmlsoap.org"`, `"ns.adobe.com"`, `"purl.org"`, `"creativecommons.org"`, `"spdx.org"`, `"exoplayer"`, `"androidx/media"`.
     - Mở rộng `SDK_DOMAINS` & `SDK_OWNER_PREFIXES` cho `third_party_sdk_telemetry`: `revenuecat.com`, `adapty.io`, `doubleclick.net`, `googlesyndication.com`, `googleadservices.com`, `crashlytics.com`, `app-measurement.com`, `agora.io`, `zego.im`, `vungle.com`, `liftoff.io`, `bigo.sg`, `pangle.io`, `applovin.com`, `ironsrc.com`, `supersonicads.com`, `unityads.unity3d.com`.
- **Kiểm thử bắt buộc:**
  - Fixture PE tổng hợp `40 MiB` có `.rdata` chứa `/api/configs`, `https://api.example.test/v1/tts`, `CREATE TABLE projects (...)` và `X-Req-Timestamp` → `sql_tables_recovered >= 1`, `api_endpoints_recovered >= 2`, `signing_chains_recovered >= 1`.
  - Fixture DEX chứa chuỗi commit/PR của ExoPlayer & AndroidX → `0` endpoint giả trong `primary_app_api`.

### 1.4 `W9-04`: Sửa 2 lỗi CI / Unit-Test hiện hữu
- **Sửa 1 — [analysis.rs](../src/analysis.rs) (`L568`):**
  - Hiện trạng: `(w & 0xFFF0_F000) == 0xE24D_D000` sai bitmask (`0xFFF0_F000 & 0xE24D_D000 = 0xE240_D000 != 0xE24D_D000`), gây lỗi `clippy::bad_bit_mask` và khiến biểu thức luôn `false` đối với ARM32 `sub sp, sp, #imm`.
  - Sửa: đổi mặt nạ thành **`(w & 0xFFFF_F000) == 0xE24D_D000`** (khớp chính xác `cond=0xE`, `SUB imm=0x24`, `Rn=SP=0xD`, `Rd=SP=0xD`). Thêm unit test với lệnh `0xE24D_D020` (`sub sp, sp, #32`) xác nhận cộng `+4` vào `arm_score`.
- **Sửa 2 — [cuts-mcp.rs](../src/bin/cuts-mcp.rs) (`L15342`):**
  - Hiện trạng: tool `authenticode_sign` thiếu annotation hint rõ ràng, làm fail `tests::every_tool_declares_explicit_hints`.
  - Sửa: khai báo đủ 4 hint `annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = false, open_world_hint = false)` trên `authenticode_sign` (và áp dụng quy tắc bắt buộc khai đủ 4 hint cho toàn bộ tool MCP mới của Wave 9).

---

## 2. Wave 9.2 (`P1`) — Nâng cấp Engine Game, Mobile & x86_64

### 2.1 `W9-05`: Unity Audio (FSB5 IMA-ADPCM + Vorbis), Spine `3.7` + Rig Baker, Wwise (`.bnk`/`.pck`) & `unity-html5-kit` v2

#### 2.1.1 Giải mã FSB5 IMA-ADPCM (`mode = 7`) & Vorbis (`mode = 15`) — [unity_media.rs](../src/unity_media.rs) (`L3111–L3306`)
- **`mode = 7` (`fsb5_ima_adpcm_wav`):**
  - Thêm hàm thuần Rust `decode_fsb5_ima_adpcm_to_pcm16(payload: &[u8], channels: usize) -> Option<Vec<u8>>`.
  - Bố cục chuẩn FMOD FSB5 IMA-ADPCM: mỗi block dài `36 * channels` byte; với từng kênh `c`, 4 byte đầu là header (`predictor: i16` LE, `step_index: u8` kẹp `0..=88`, `reserved: u8`), theo sau là 32 byte chứa `64` nibble 4-bit (nibble thấp trước). Dùng bảng chuẩn `STEP_TABLE[89]` & `INDEX_TABLE[16]`, xuất mẫu initial + 64 mẫu/block theo thứ tự interleave giữa các kênh thành PCM16LE rồi đóng gói qua `wrap_pcm_as_wav`.
  - Nối vào `prepare_audio_export` (`mode == 7 => ("wav", "fsb5_ima_adpcm_wav", "audio/wav", ...)`) **và** vào nhánh giải nén multi-sample của `extract_fmod_bank_audio`.
  - Tách dùng chung `STEP_TABLE` / `INDEX_TABLE` giữa [godot_pck.rs](../src/godot_pck.rs) và [unity_media.rs](../src/unity_media.rs) để loại bỏ lặp mã.
- **`mode = 15` (`fsb5_vorbis_ogg`):**
  - Đọc chunk metadata `CHUNK_VORBISDATA` (chunk type `11`) trong header mẫu FSB5: trích `setup_crc32: u32` và seek table (nếu có).
  - Tách luồng packet Vorbis theo định dạng `[u16 LE packet_len][raw Vorbis packet]` cho tới khi `packet_len == 0` hoặc hết slice.
  - Tái dựng container Ogg (`OggS` với CRC-32 thuần Rust đa thức `0x04C11DB7`, serial, granulepos, lacing segments): Packet 0 (Vorbis Identification từ `sample_rate`/`channels`, `blocksize0=256`, `blocksize1=2048`), Packet 1 (Vorbis Comment tối giản `"cuts-anything"`), Packet 2 (Vorbis Setup codebook tra cứu theo bảng tĩnh nén gọn `setup_crc32` cho các cấu hình Unity/FMOD chuẩn: `22050/44100/48000 Hz`, mono/stereo).
  - **Chính sách trung thực khi không khớp codebook:** Nếu `setup_crc32` không nằm trong bảng tĩnh, xuất `.fsb` gốc kèm trường `vorbis_setup_crc32: "0x..."` và `decode_note: "unknown_vorbis_codebook_crc"` trong `manifest.json` (tuyệt đối không xuất `.ogg` hỏng).

#### 2.1.2 Spine 2D `.skel` `3.7.x` & khôi phục Skins/Attachments — [game_formats.rs](../src/game_formats.rs) (`L2658–L2853`)
- Mở rộng `convert_spine_skel_to_json` nhận diện **`3.7.*`** (varint hash string + varint version string bắt đầu bằng `"3.7"`).
- Xử lý chính xác khác biệt nhị phân giữa `3.7.x`, `3.8+` và `4.x`:
  - Header `3.7.x` **không** có cặp float gốc `(x, y)` (chỉ có `width, height`), **không** có bảng chuỗi dùng chung (`shared string table` — mọi tên slot/attachment đều là chuỗi varint inline thay vì index!), và bone record có `transform_mode` nhưng **không** có cờ bool `skin_required`.
- Mở rộng `parse_spine_body` ngoài `bones` + `slots` để đọc tiếp IK/Transform/Path constraints (giữ tóm tắt hoặc skip chính xác offset) và **Skins (`default` + named skins)** khôi phục `RegionAttachment` (`name`, `path`, `rotation`, `x`, `y`, `scaleX`, `scaleY`, `width`, `height`, `color`) cùng metadata `MeshAttachment` để JSON chuyển đổi có thể render trực tiếp.

#### 2.1.3 Spine Atlas Rig Baker (`--bake-spine`) & Zero-CDN HTML5 Preview (`--html-preview`) — [unity_kit.rs](../src/unity_kit.rs)
- Bổ sung hai tùy chọn vào `UnityHtml5KitOptions`: `bake_spine: bool`, `html_preview: bool`.
- **Atlas Parser:** Đọc `.atlas` / `.atlas.txt` cho cả cú pháp Spine 3.x (`xy:`, `size:`, `orig:`, `offset:`, `rotate: true|false`) và Spine 4.x (`bounds:`, `offsets:`, `rotate: 90|180|270`).
- **Bộ ghép Rig 2D thuần Rust (Affine Compositor):** Ghép `.atlas.txt` + `.json`/`.skel` + PNG trong `textures/`, tính ma trận biến đổi thế giới root → leaf (`a, b, c, d, worldX, worldY`), vẽ toàn bộ `RegionAttachment` của skin mặc định theo thứ tự draw của `slots` bằng alpha-over (bilinear/nearest) lên canvas RGBA tự căn biên (trần `2048×2048`), xuất `spine_baked/<unit>.png` và `spine-manifest.json` (danh sách unit, animation, bounding box, nguồn atlas/texture).
- **Trình xem HTML5 không CDN (`--html-preview`):** Xuất `preview/index.html` hoàn toàn offline hiển thị lưới textures, sprite sheets, ảnh Spine đã bake, trình phát audio `.wav`/`.ogg`/`.mp3` đã giải mã và danh sách scene/level Unity kèm bộ lọc + phóng to, làm tham chiếu thị giác trực tiếp cho AI thiết kế.

#### 2.1.4 Bộ giải Wwise SoundBank — `src/wwise.rs` (NEW)
- Parser thuần Rust có kiểm soát biên cho:
  - `.bnk`: `BKHD` (v88–v154+), `DIDX` (bảng `{id: u32, offset: u32, size: u32}`), `DATA` (payload `.wem` nhúng), `HIRC` (ánh xạ tóm tắt `Event (4) → Action (3) → Sound SFX (2) → source_id`), và `STID` (map bank ID → tên).
  - `.pck`: header `AKPK` cùng bảng chỉ mục language/soundbank/streamed `.wem`.
- Đọc header RIFF WAVE của từng `.wem`:
  - `format_tag = 0x0001` (PCM) → bọc trực tiếp thành `.wav`;
  - `0x0002`/`0x0069` (ADPCM), `0xFFFF` (Wwise Vorbis), `0x3039`/`0x3040` (Opus) → xuất `.wem` kèm metadata codec chi tiết trong `wwise-manifest.json`.
- Trần an toàn: `MAX_WWISE_BANK_BYTES = 256 MiB`, `MAX_WWISE_ENTRIES = 65_536`.
- Tích hợp tự động vào [unity_kit.rs](../src/unity_kit.rs) (quét `**/GeneratedSoundBanks/**/*.bnk` và `**/*.pck`), CLI `cuts wwise-unpack`, MCP `inspect_wwise_bank`, và fuzz target `fuzz_wwise_bank`.

### 2.2 `W9-06`: Cocos Creator `.jsc` (Raw XXTEA JS + Dò key tĩnh)
- **Tệp liên quan:** `src/cocos_jsc.rs` (NEW), tái dùng `decrypt_xxtea` tại [lua_bc.rs](../src/lua_bc.rs) (`L307`), tích hợp [js_vm.rs](../src/js_vm.rs) và [web_game_kit.rs](../src/web_game_kit.rs).
- **Thiết kế chi tiết (`src/cocos_jsc.rs`):**
  1. **Unwrapper (`unwrap_cocos_jsc_bytes`):**
     - Nhận tùy chọn `xxtea_key: Option<&[u8]>` và `xxtea_sign: Option<&[u8]>`.
     - Nếu người dùng cung cấp `xxtea_sign` khớp prefix thì cắt prefix đó; nếu không và dữ liệu bắt đầu bằng `b"XXTEA"` khi có key thì thử cắt `b"XXTEA"`, **đồng thời hỗ trợ XXTEA thô không prefix** (thử `decrypt_xxtea(bytes, key)` trực tiếp khi không có chữ ký header).
     - Kiểm tra `len % 4 == 0`, gọi `crate::lua_bc::decrypt_xxtea`, giải nén `gzip` (`1f 8b 08`) hoặc `zlib` (`78 ..`) với trần `MAX_COCOS_JS_BYTES = 64 MiB`.
     - Phân loại kết quả sau giải mã:
       - `PlainJavaScript` (`>= 90%` UTF-8 in được/whitespace + token cú pháp JS) → xuất `.js` (kèm tùy chọn format xuống dòng cơ bản),
       - `V8Bytecode` (`has_v8_jsc_magic`) → chuyển sang `crate::js_vm::decompile_v8_jsc`,
       - `LuaBytecode` (`\x1bLua`/`\x1bLJ`) → chuyển sang `crate::lua_bc`,
       - `EncryptedKeyMismatch` → trả chẩn đoán cấu trúc (`status = "key_mismatch_or_encrypted"`, entropy, 16 byte hex đầu).
  2. **Dò key tĩnh từ thư viện native (`discover_cocos_xxtea_key_from_container`):**
     - **Hoàn toàn tĩnh, chỉ đọc, không brute-force/crack:** mở `lib/<abi>/libcocos2djs.so` hoặc `libcocos.so` trong `.apk`/`.xapk`/`.apks` qua `VirtualSplitContainer`.
     - Định vị các hàm/symbol `jsb_set_xxtea_key`, `AppDelegate::applicationDidFinishLaunching`, `ScriptingCore::initRegister`, truy vết hằng chuỗi truyền vào đối số (`x0`/`r0` hoặc constructor `std::string`) bằng bộ phân tích `adrp+add` (ARM64) / `ldr` PC-relative (ARM32) sẵn có của Cuts; ghi nhận `source_lib`, `source_va`, `evidence`.
     - Nếu APK là split base thiếu `.so` (`so=0`), báo rõ `status = "key_required_split_so_missing"` để người dùng bổ sung `--xxtea-key` hoặc split ABI.
  3. **Giải nén hàng loạt:** Duyệt toàn bộ `**/*.jsc` trong APK/XAPK/thư mục, xuất sang `<output>/cocos_js/` giữ nguyên cây đường dẫn kèm `cocos-jsc-manifest.json`.
  4. **CLI / MCP / Fuzz:** `cuts cocos-jsc <PATH> [--xxtea-key <KEY>] [--xxtea-sign <SIGN>] [--output <DIR>]`, MCP read-only `inspect_cocos_jsc`, fuzz target `fuzz_cocos_jsc`.

### 2.3 `W9-07`: Khôi phục State-Machine Jetpack Compose + Kotlin 2.x / R8
- **Tệp liên quan:** [kotlin_ast.rs](../src/kotlin_ast.rs), [dalvik_java.rs](../src/dalvik_java.rs).
- **Thiết kế chi tiết:**
  1. **Nhận diện chữ ký `@Composable` (`detect_composable_signature` trong `kotlin_ast.rs`):**
     - Khớp annotation `@androidx.compose.runtime.Composable` **hoặc** hậu tố tham số `(..., Landroidx/compose/runtime/Composer; I)` / `(..., Landroidx/compose/runtime/Composer; I I)` (vẫn sống sót khi R8 strip annotation).
     - Ghi nhận `synthetic_composer_idx`, `changed_param_indices`, và `default_mask_param_idx` (nếu có).
  2. **Pass chuẩn hóa AST (`clean_composable_function`):**
     - Gắn lại `@Composable`, lược bỏ tham số tổng hợp `Composer`/`$changed`/`$default` ở cả khai báo lẫn điểm gọi lồng nhau.
     - Khôi phục giá trị mặc định của Kotlin từ nhánh kiểm tra `$default`: mẫu `if ((defaultMask & (1 << k)) != 0) { p_k = expr; }` → nâng thành `p_k: Type = expr` trong chữ ký hàm.
     - Loại bỏ mã khung tự sinh (bật mặc định với `--compose-clean`; giữ nguyên bytecode gốc với `--raw-compose`):
       - `$composer = $composer.startRestartGroup(key)`,
       - `ComposerKt.isTraceInProgress()` / `traceEventStart(...)` / `traceEventEnd()`,
       - `sourceInformation(...)` / `sourceInformationMarkerStart` / `sourceInformationMarkerEnd`,
       - Tính toán `$dirty` & nhánh `skipToGroupEnd()`,
       - `endRestartGroup()` + `updateScope(new Lambda(...))`.
     - Chuyển các lambda `Function2<Composer, Integer, Unit>` / `ComposableLambdaKt.composableLambda(...)` thành trailing lambda Kotlin sạch (`Button(onClick = { ... }) { Text("...") }`).
  3. **Xuất cây giao diện cấu trúc (`compose-tree.json`):**
     - Ghi call graph `@Composable` theo màn hình, widget Material3/Foundation nhận diện được (`Scaffold`, `TopAppBar`, `NavigationBar`, `LazyColumn`, `Row`, `Column`, `Box`, `Text`, `Button`, `Image`, `Icon`, `ModalBottomSheet`), chuỗi văn bản, route `NavHost` (`composable("...")`), và màu `Color(0x...)`.

### 2.4 `W9-08`: Tăng tốc Export x86_64, Giảm `__opaque` / `partial` & Cứng hóa MSVC EH

#### 2.4.1 Tăng tốc `sweep-export` — [sweep/export.rs](../src/sweep/export.rs), [decomp_store.rs](../src/decomp_store.rs)
- **Bằng chứng gốc:** Trên `large_rust_app.exe` (`219.096` hàm), `sweep_ms = 270.8s` (4,5 phút) nhưng `export_ms = 2,354.4s` (**39,2 phút**, chiếm 89% tổng thời gian).
- **Thiết kế:**
  1. Cache descriptor tệp `RetainedPack` theo LRU có trần (`PACK_FD_CACHE = 32`) thay vì mở và xác minh lặp lại cho từng địa chỉ hàm.
  2. Tăng bộ đệm `BufWriter` lên `256 KiB – 1 MiB` và giảm cấp phát từng dòng trong `visit_pseudocode_lines`.
  3. Bổ sung `--export-threads <N>` (mặc định `min(num_cpus, 8)`): giải nén/định dạng theo lô `256` hàm/chunk trên worker threads rồi gom đúng thứ tự vào 1 luồng ghi duy nhất để bảo đảm **đầu ra tất định byte-for-byte và SHA-256 không đổi**.
  4. Thêm cột `primary_partial_reason` vào file TSV export (khớp mục P4 trong [CUTS_ANYTHING_UPGRADE_ANALYSIS.md](../CUTS_ANYTHING_UPGRADE_ANALYSIS.md)) để thống kê nguyên nhân `partial` trên toàn bộ binary ở độ phức tạp O(1).

#### 2.4.2 Render tham số & giá trị trả về dấu phẩy động — [xmm_results.rs](../src/decompile/xmm_results.rs), [callee_reads.rs](../src/decompile/callee_reads.rs)
- Giảm `FloatCallArgumentNotRendered` / `FloatReturnNotRendered` (`74` hit trong mẫu partial x86_64, `43%` ở ARM64):
  - Trên Microsoft x64 (`XMM0..XMM3`): ánh xạ gọn các lệnh move/chuyển đổi vô hướng (`movss`/`movsd`/`vmovss`/`vmovsd`/`cvtss2sd`/`cvtsd2ss`/`xorps`) vào đúng vị trí tham số float mà không xung đột với GPR cùng chỉ số nếu GPR đó chết.
  - Trên System V AMD64 (`XMM0..XMM7`) và AAPCS64 (`V0..V7`): khi có prototype callee từ [libc.rs](../src/decompile/protos/libc.rs), [win32.rs](../src/decompile/protos/win32.rs), DWARF/PDB, hoặc C++ demangled signature, phân bổ tham số theo lớp giá trị (NGRN/NSRN) để xóa lỗi `FloatCallArgumentNotRendered`.
  - **Giữ nguyên tính trung thực:** khi thiếu prototype và thứ tự lớp đối số thực sự mơ hồ, tiếp tục giữ trạng thái `partial`.

#### 2.4.3 Nâng cấp lifting lệnh x86_64 AVX/SSE/FMA — [ir.rs](../src/ir.rs) (`L4337+`), [x86_simd.rs](../src/x86_simd.rs), [eval.rs](../src/emulate/eval.rs)
- Tăng `IR_SCHEMA_VERSION` (duy trì tương thích đọc lại các schema IR cũ) và lift nhóm lệnh gây ra phần lớn trong `5.905` hàm `__opaque` và lỗi `unmodeled_instruction` ở Stage 6 `mainCRTStartup`:
  - VEX 128/256-bit move/zero/bitwise: `Vmovups`, `Vmovupd`, `Vmovaps`, `Vmovapd`, `Vmovdqu`, `Vmovdqa`, `Vmovd`, `Vmovq`, `Vmovss`, `Vmovsd`, `Vpxor`, `Vxorps`, `Vxorpd`, `Vpand`, `Vpor`, `Vzeroupper` (`Effect::Nop` trên GPR/128-bit thấp + xóa phần cao YMM).
  - Số học & so sánh FP vô hướng/vector SSE & AVX: `Addss`/`Addsd`/`Subss`/`Subsd`/`Mulss`/`Mulsd`/`Divss`/`Divsd`/`Sqrtss`/`Sqrtsd`/`Minss`/`Maxss`/`Minsd`/`Maxsd`/`Comiss`/`Comisd`/`Ucomiss`/`Ucomisd`/`Cvtsi2ss`/`Cvtsi2sd`/`Cvttss2si`/`Cvttsd2si`/`Cvtss2sd`/`Cvtsd2ss` cùng biến thể VEX 3 toán hạng (`Vadd*`, `Vsub*`, `Vmul*`, `Vdiv*`, `Vfmadd*` qua scalar FP IR hoặc `X86Intrinsic`).
  - Bổ sung thực thi `Vzeroupper` và các lệnh SSE/AVX vô hướng tương ứng trong [eval.rs](../src/emulate/eval.rs) để Stage 6 emulation chạy trọn `mainCRTStartup`.

#### 2.4.4 MSVC SEH C-Scope Filter & Wrapper Thunk — [kinds.rs](../src/image/pe_eh/kinds.rs), [c_scope_dispatcher.rs](../src/image/pe_eh/c_scope_dispatcher.rs), [eh_structurer.rs](../src/decompile/eh_structurer.rs)
- Lần theo 1 hop các thunk `jmp rel32` / `jmp [rip + disp32]` / `call` bọc ngoài exception handler RVA trong `.xdata` để nhận diện `__C_specific_handler`, `__CxxFrameHandler3`, `__CxxFrameHandler4` trên binary Rust/MSVC static-CRT.
- Nhận diện các C-scope filter trả hằng hiển nhiên (`mov eax, 1; ret` → `EXCEPTION_EXECUTE_HANDLER`, `xor eax, eax; ret` → `EXCEPTION_CONTINUE_SEARCH`, `mov eax, -1; ret` → `EXCEPTION_CONTINUE_EXECUTION`) để giảm `partial` giả trên các DLL runtime MSVC.

---

## 3. Wave 9.3 (`P2`) — Tự động hóa Quy trình Thực chiến & Kiểm chứng Đối kháng

### 3.1 `W9-09`: Split-Base APK Awareness (`so=0`), Mở rộng Chữ ký Protector & Lệnh 1 phát `app-dossier`
- **Tệp liên quan:** [split_apk.rs](../src/split_apk.rs) (`L24–L65`, `L580–L710`), [sar_diagnostics.rs](../src/sar_diagnostics.rs), [android_axml.rs](../src/android_axml.rs), [aab_proto.rs](../src/aab_proto.rs), [android_resources.rs](../src/android_resources.rs), `src/app_dossier.rs` (NEW).

#### 3.1.1 Nhận diện Split-Base thiếu ABI (`is_split_base_missing_abi`)
- Đọc các thuộc tính `android:requiredSplitTypes`, `android:isSplitRequired`, `com.android.vending.splits.required` từ `AndroidManifest.xml` (qua [android_axml.rs](../src/android_axml.rs) / [aab_proto.rs](../src/aab_proto.rs)).
- Thêm `#[serde(default)] pub is_split_base_missing_abi: bool` vào `SplitApkReport` và `MobileProtectionAudit` (`true` khi manifest yêu cầu split ABI và `native_libs.is_empty()`).
- Cập nhật [sar_diagnostics.rs](../src/sar_diagnostics.rs):
  - Khi `is_split_base_missing_abi == true`, phát `[CUTS-SPLIT-ABI-MISSING]` (`INFO`/`WARNING`) thay vì đánh dấu toàn bộ cầu JNI thiếu `.so` là `ERROR`/`CRITICAL` và fail `32/32` test native.
  - Phân loại tệp engine nhị phân chuẩn (`unity default resources`, `unity_builtin_extra`) và blob SDK mã hóa telemetry (`assets/com/appsflyer/internal/*`, `assets/dexopt/*`) thành `KnownEngineAsset` / `ThirdPartyOpaqueBlob` (không gây lỗi `FileIssueKind::Undecodable`).

#### 3.1.2 Bổ sung chữ ký Protector & FFI tại [split_apk.rs](../src/split_apk.rs)
- **NetEase YiDun:** `libnesec.so`, `com/netease/nis/`
- **PiracyChecker / Play Licensing:** `com/github/javiersantos/piracychecker`
- **Tencent Legu:** `libshella`, `libtup.so`, `mix.dex`
- **Baidu Protect:** `libbaiduprotect.so`
- **Ijiami:** `libexec.so`, `libexecmain.so`
- **Mozilla UniFFI Rust Bindings:** symbol `uniffi_*` / metadata cầu JNA Rust.

#### 3.1.3 Hồ sơ ứng dụng 1 lệnh (`src/app_dossier.rs` — NEW)
Xuất đồng thời `dossier.json`, `APP_DOSSIER.md`, và thư mục `redesign/` (khi bật `--export-redesign <DIR>`):
1. `manifest`: `package_name`, `versionCode`/`versionName`, `minSdk`/`targetSdk`, permissions, component `exported="true"`, deep-link URI schemes, `is_split_base_missing_abi`.
2. `engine_stack`: engine chính & phụ (Kotlin/Compose, Java XML, Unity/IL2CPP, Flutter/Dart, React Native/Hermes, Cocos2d-x/Creator, Godot, WebView/Cordova, Native C++/Rust/UniFFI).
3. `sdk_monetization_inventory`: phân nhóm SDK kèm ID/SKU trích xuất được — Ads (AdMob `ca-app-pub-*` App/Unit ID, AppLovin, IronSource, Unity Ads, Pangle, Mintegral), Billing (Google Play Billing, RevenueCat, Adapty, Qonversion, Stripe), Analytics/Push (Firebase, AppsFlyer, Adjust, OneSignal, Amplitude, Mixpanel), Media/RTC (ExoPlayer/Media3, LibVLC, IJKPlayer, Agora, Zego, WebRTC).
4. `secrets_and_security`: quét mẫu rủi ro cao (Firebase `AIza[0-9A-Za-z_-]{35}`, `*.firebaseio.com`, tiền tố khóa `sk-`, `gsk_`, `AKIA`, `pk_live_`/`sk_live_`, RevenueCat `goog_`/`appl_`, cờ `usesCleartextTraffic`, `network_security_config` mở, PEM private key). **Che mờ mặc định** (ví dụ `AIzaSy...9xQ` + SHA-256) trừ khi CLI bật `--show-secrets`; MCP tool **luôn luôn che mờ**.
5. `data_and_protocol`: SQLite/Room `@Entity` DDL + Protobuf descriptors + `primary_app_api` sạch từ [protocol_schema.rs](../src/protocol_schema.rs) (`W9-03`).
6. `redesign_pack` (`--export-redesign <DIR>`):
   - `tokens/colors.json`, `tokens/themes.json`, `tokens/dimens.json`, `tokens/strings_summary.json` (từ [android_resources.rs](../src/android_resources.rs) / [aab_proto.rs](../src/aab_proto.rs)),
   - `screens/nav-graph.json` + `screens/compose-tree.json` (`W9-07`),
   - `animations/lottie-index.json` (tự nhận diện JSON Lottie trong `res/raw/` & `assets/` qua bộ khóa `"v"`, `"fr"`, `"ip"`, `"op"`, `"layers"`),
   - `redesign-gallery.html`: trang HTML offline 0 CDN trình bày bảng màu, typography/dimen, icons và sơ đồ điều hướng màn hình.

### 3.2 `W9-10`: Sổ cái Kiểm chứng Đối kháng chuẩn `Agent 13` (`src/adversarial_ledger.rs` — NEW)
- **Tệp liên quan:** `src/adversarial_ledger.rs` (NEW), [sar_diagnostics.rs](../src/sar_diagnostics.rs), [verify_build.rs](../src/verify_build.rs).
- **Lệnh CLI:** `cuts adversarial-audit --source <ORIG_PKG_OR_DIR> --rebuilt <REBUILT_DIR_OR_APK> [--brand-tokens <CSV>] [--runtime-log <JSON>] [--output <DIR>] [--strict]` (cũng hỗ trợ cờ `--adversarial-ledger <PATH>` trên `arch-diagnose` và `verify-build`).
- **6 Cổng Kiểm chứng Tất định có Băm SHA-256:**
  1. **`gate_1_zero_stub_and_brand_sanitization`:** Đếm stub thực tế (`TODO`, `FIXME`, `NotImplementedError`, `UnsupportedOperationException`, `unimplemented!()`, `todo!()`, `throw new RuntimeException("stub")`); quét rò rỉ `package_name` gốc, `--brand-tokens`, tên tệp `orig_*`, và **trùng lặp byte SHA-256** giữa asset ảnh/âm thanh bản dựng lại và bản gốc (`copied_original_assets[]`).
  2. **`gate_2_native_cpp_binary_and_symbol_parity`:** Đối chiếu ký hiệu export `Java_*` JNI và thống kê hàm native (`stt_func_count`, `java_jni_count`, `matched`/`missing`/`extra`, SHA-256 từng `.so`); phát hiện lệch bản chất engine (ví dụ khai báo engine Kotlin native nhưng APK có `0` `.so` và nhúng WebView/Chromium).
  3. **`gate_3_asset_and_demo_data_completeness`:** Kiểm tra kích thước `> 0`, magic header hợp lệ (`PNG`, `WEBP`, `RIFF/WAVE`, `OggS`, `JSON`, `SQLite`) và bảng băm SHA-256 đầy đủ cho asset & demo fixtures.
  4. **`gate_4_api_and_schema_parity`:** So sánh tập endpoint `primary_app_api` và bảng SQL giữa `--source` và `--rebuilt` bằng `protocol_schema.rs`, báo `%` độ phủ và phần thiếu.
  5. **`gate_5_security_signing_and_release_readiness`:** Đọc APK Signing Block (`v1`/`v2`/`v3`) và X.509 Subject DN — nếu tên file chứa `release` (hoặc bật `--require-release-signing`) mà cert DN chứa `CN=Android Debug` / `O=Android` → đánh **`FAILED`** (`debug_keystore_on_release_apk`). Kiểm tra `android:debuggable="true"`, cleartext HTTP, secret bị lộ, và phân loại AdMob ID (`ca-app-pub-3940256099942544/*` test key chính thức vs ID thương mại/gốc).
  6. **`gate_6_build_and_runtime_evidence`:** Nhúng chẩn đoán compiler từ [verify_build.rs](../src/verify_build.rs) (`javac`/`kotlinc`/`clang++`/`cargo` exit status & lỗi). Nhận `--runtime-log <JSON>` ngoài (gắn SHA-256). **Tuyệt đối không giả mạo trạng thái runtime:** nếu thiếu `--runtime-log`, ghi rõ sub-status runtime là `"NOT_PROVIDED"` (phân tách rạch ròi `[BUILD_PASS]` và `[RUNTIME_PASS]`).

- **Lược đồ JSON đầu ra (`LEDGER_DOI_KHANG.json`, tương thích ngược `schema_version: "2.1.2"`):**

```json
{
  "schema_version": "2.1.2",
  "generated_by": "cuts adversarial-audit v0.9.0",
  "source_sha256": "<64-hex>",
  "rebuilt_sha256": "<64-hex>",
  "overall_verdict": "VERIFIED_AND_ACCEPTED | REJECTED_GATES_FAILED | PARTIAL_RUNTIME_UNVERIFIED",
  "adversarial_gates_summary": {
    "gate_1_zero_stub_and_brand_sanitization": "PASSED | FAILED",
    "gate_2_native_cpp_binary_and_symbol_parity": "PASSED | FAILED | SKIPPED_SPLIT_ABI_MISSING",
    "gate_3_asset_and_demo_data_completeness": "PASSED | FAILED",
    "gate_4_api_and_schema_parity": "PASSED | FAILED",
    "gate_5_security_signing_and_release_readiness": "PASSED | FAILED",
    "gate_6_build_and_runtime_evidence": "PASSED | PARTIAL_RUNTIME_UNVERIFIED | FAILED"
  },
  "audited_domains": [
    {
      "domain_id": "CORE_ENGINE",
      "proof_json": "PROOF_CORE_ENGINE.json",
      "proof_md": "PROOF_CORE_ENGINE.md",
      "status": "PASSED"
    }
  ]
}
```

- **Mã thoát (exit code):** `0` khi đạt (hoặc không bật `--strict`); **`2`** khi bật `--strict` và có ít nhất 1 cổng `FAILED`.

---

## 4. Giao diện CLI, MCP, Tương thích Schema & Đồ thị Phụ thuộc

### 4.1 Bảng lệnh CLI mới & cờ mở rộng

| Lệnh / Cờ CLI | Mục đích | Ghi chú |
| --- | --- | --- |
| `cuts wwise-unpack <PATH> [--output <DIR>]` | Bung `.bnk`/`.pck`/`.wem` Wwise + `wwise-manifest.json` | Đọc thuần RAM trước khi ghi `<DIR>` |
| `cuts cocos-jsc <PATH> [--xxtea-key <KEY>] [--xxtea-sign <SIGN>] [--output <DIR>]` | Giải mã `.jsc` Cocos Creator (raw XXTEA / sign) + dò key tĩnh từ `.so` | Hỗ trợ APK/XAPK/thư mục |
| `cuts app-dossier <PATH> [--export-redesign <DIR>] [--show-secrets] [--output <DIR>]` | Xuất `dossier.json`, `APP_DOSSIER.md` và bộ `redesign/` 1 lệnh | Mặc định che mờ secret |
| `cuts adversarial-audit --source <ORIG> --rebuilt <NEW> [--brand-tokens <CSV>] [--runtime-log <JSON>] [--require-release-signing] [--strict] [--output <DIR>]` | Xuất `LEDGER_DOI_KHANG.json` v2.1.2 + `PROOF_*.json/.md` | Exit `2` nếu `--strict` fail |
| `cuts unity-html5-kit ... --bake-spine --html-preview` | Bake rig Spine PNG + sinh `preview/index.html` 0 CDN | Bổ sung vào lệnh sẵn có |
| `cuts kotlin-ast ... [--compose-clean \| --raw-compose]` | Dọn boilerplate Jetpack Compose + xuất `compose-tree.json` | Mặc định `--compose-clean` |
| `cuts sweep-export ... [--export-threads <N>]` | Export song song theo lô xác định + cột TSV `primary_partial_reason` | Mặc định `min(num_cpus, 8)` |
| `cuts arch-diagnose / verify-build ... [--adversarial-ledger <PATH>]` | Đính kèm bằng chứng sổ cái Agent 13 vào chẩn đoán | Tùy chọn |

### 4.2 Công cụ MCP Read-Only mới (khai báo đủ 4 hint bắt buộc)

Tất cả tool MCP mới tại [cuts-mcp.rs](../src/bin/cuts-mcp.rs) bắt buộc khai báo:  
`read_only_hint = true`, `destructive_hint = false`, `idempotent_hint = true`, `open_world_hint = false`.

| MCP Tool | Chức năng | Ràng buộc an toàn |
| --- | --- | --- |
| `inspect_wwise_bank` | Đọc metadata `BKHD`/`DIDX`/`HIRC`/`STID`/`AKPK` và danh sách codec `.wem` | Chỉ đọc, giới hạn phân trang |
| `inspect_cocos_jsc` | Kiểm tra header `.jsc`, dò key tĩnh trong `.so`, giải thử lát đầu JS khi có key | Không brute-force, không ghi đĩa |
| `inspect_app_dossier` | Trả cấu trúc manifest, engine stack, SDK/Ads/Billing, SQL/API sạch, Lottie count | **Luôn luôn che mờ secret** |
| `audit_adversarial_parity` | Chạy đánh giá 6 cổng đối chiếu giữa bản gốc và bản dựng lại | Chỉ đọc, không giả mạo runtime |

### 4.3 Quy tắc tương thích Schema
- `STRING_PROFILE` giữ nguyên `"native-strings-v1"` (chỉ mở rộng đường dẫn truy vấn cho dòng `text_truncated`).
- `IR_SCHEMA_VERSION` tăng +1 khi bổ sung VEX/AVX/SSE/FMA, đồng thời giữ tương thích đọc toàn bộ phiên bản IR đã lưu trước đó.
- `ProtocolSchemaReport`, `SplitApkReport`, `MobileProtectionAudit`, `LEDGER_DOI_KHANG.json` chỉ thêm trường mới có `#[serde(default)]` để tương thích ngược `v2.1.2`.

### 4.4 Đồ thị phụ thuộc triển khai

```text
Wave 9.1 (P0):
  W9-01 (pe_eh .pdata cap) ──────────┐
  W9-02 (find-string + refs scale) ──┼──> W9-08 (sweep-export + FP + AVX/SSE + SEH)
  W9-03 (protocol section + filter) ─┼───────────────────────────────┐
  W9-04 (clippy mask + MCP hints) ───┘                               │
                                                                     ▼
Wave 9.2 (P1):                                                 Wave 9.3 (P2):
  W9-05 (FSB5 + Spine 3.7 + Bake + Wwise) ───────────────────>   W9-09 (split-base + app-dossier)
  W9-06 (Cocos .jsc raw XXTEA + static key) ─────────────────>   W9-10 (adversarial-ledger Agent 13)
  W9-07 (Compose/R8 clean + compose-tree.json) ──────────────┘
```

---

## 5. Tiêu chuẩn Nghiệm thu (Pass/Fail Matrix), Fuzz Targets & Cổng CI

### 5.1 Ma trận Nghiệm thu Định lượng

| ID | Fixture / Benchmark trung tính | Điều kiện PASS bắt buộc |
| --- | --- | --- |
| **W9-01** | PE32+ tổng hợp `220K` `.pdata` rows + `600K` truncated; `large_rust_app.exe` | `220K` → `Ok`; `600K` → từ chối sạch `0` OOM; `large_rust_app.exe` đạt `>= 75% complete` (từ `0.00%`). |
| **W9-02** | PE tổng hợp run `.rdata` 10 KiB (`/api/configs` tại `+4096`); `large_rust_app.exe` | `matches >= 1`, `matched_in_truncated_tail == true`, đúng `match_address`, `refs_total >= 1`. |
| **W9-03** | PE `40 MiB` `.rdata` (URL + relative API + DDL + signing header); DEX ExoPlayer | `sql >= 1`, `api >= 2`, `signing >= 1` trên PE; **`0`** false-positive commit/PR endpoint trên DEX. |
| **W9-04** | `cargo clippy --all-targets -- -D warnings` + `cuts-mcp` unit tests | ARM32 `0xE24D_D020` cộng `+4`; `every_tool_declares_explicit_hints` **PASS**; `0` lỗi clippy. |
| **W9-05** | Fixture FSB5 `mode 7`/`mode 15`, Spine `3.7` `.skel` + `.atlas`, Wwise `.bnk`/`.pck` | `mode 7` → WAV phát được; `mode 15` → Ogg hợp lệ hoặc fallback trung thực kèm CRC; Spine `3.7` xuất JSON có bones/slots/skins + PNG bake; `wwise-unpack` trích đủ `.wem`/`.wav`. |
| **W9-06** | `cocos_encrypted.apk` (raw XXTEA không prefix → gzip → JS + `libcocos2djs.so` giả lập) | Tự tìm key tĩnh đúng `source_va`, giải mã ra JS hợp lệ (`>= 90%` UTF-8); split thiếu `.so` báo đúng `key_required_split_so_missing`. |
| **W9-07** | `compose_reader.apk` (fixture `@Composable` Kotlin 2.2 + R8 `$changed`/`$default`) | **`0`** dòng boilerplate (`startRestartGroup`/`skipToGroupEnd`/`traceEventStart`); khôi phục default param; xuất `compose-tree.json` hợp lệ. |
| **W9-08** | `large_rust_app.exe`, `ffmpeg_codec_bundle.dll`, `vcruntime140` fixture | `export_ms` giảm **`>= 5×`** (SHA-256 giống hệt giữa `1` và `8` threads); giảm **`>= 50%`** `FloatCallArgumentNotRendered` khi có prototype; `mainCRTStartup` emulation hết lỗi `unmodeled_instruction` AVX/SSE. |
| **W9-09** | `split_base_app.apk` (`requiredSplitTypes="base__abi"`, `so=0`), `camera_jni_suite.apk` | Không báo `CRITICAL` giả trên JNI thiếu split ABI; nhận diện đủ chữ ký YiDun/PiracyChecker/UniFFI; `app-dossier --export-redesign` xuất đủ JSON + `redesign-gallery.html` + che mờ secret mặc định. |
| **W9-10** | Cặp `--source` / `--rebuilt` chứa debug-signed release APK, 1 asset trùng SHA-256, 1 stub | Gate 1 (`FAILED` — stub & copied asset), Gate 5 (`FAILED` — debug cert on release), Gate 6 không log → `"NOT_PROVIDED"`; exit code **`2`** với `--strict`. |

### 5.2 4 Fuzz Targets mới (`0` panic, RAM bị chặn biên)
1. `fuzz_wwise_bank` (`.bnk` `BKHD`/`DIDX`/`HIRC`/`STID` và `.pck` `AKPK` độc hại/cắt cụt).
2. `fuzz_cocos_jsc` (payload XXTEA/gzip/zlib/JS/V8 lỗi kích thước và bom nén).
3. `fuzz_spine_v37` (`.skel` `3.7.x` với varint tràn, bone/slot/skin đệ quy hoặc âm).
4. `fuzz_fsb5_adpcm_vorbis` (FSB5 `mode 7`/`15` cắt cụt, số kênh cực biên, `packet_len` sai).

### 5.3 Cổng kiểm tra CI bắt buộc
```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
python scripts/publication_check.py --no-gz
```

---

## 6. Ngoài phạm vi (Out of Scope) & Ràng buộc An toàn

- **Không bẻ khóa DRM / không brute-force:** không thử vét cạn khóa XXTEA khi thiếu key trong binary; không vượt qua máy chủ VM PairIP hay dịch vụ bản quyền phía server; không giải mã codebook Vorbis độc quyền chưa công bố (phải fallback trung thực về `.fsb` + CRC).
- **Không thực thi tệp đích không tin cậy:** mọi phân tích PE/APK/Wwise/Cocos/Unity/Spine đều diễn ra tĩnh hoàn toàn (hoặc bounded emulation thuần Rust trong [eval.rs](../src/emulate/eval.rs) cho native IR).
- **Không phá vỡ ràng buộc kho mã:** không thêm `unsafe`, không thêm crate mới (`Cargo.toml`/`Cargo.lock` giữ nguyên), không kết nối mạng trong `cuts` core, không commit binary thương mại, ảnh chụp chứa tài sản độc quyền hay đường dẫn máy cá nhân vào Git.

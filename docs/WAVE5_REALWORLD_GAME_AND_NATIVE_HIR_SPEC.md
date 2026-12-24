# Đặc tả Kỹ thuật Đợt 5 (Wave 5) — Thực chiến Game Unity Split-XAPK, ARM32/Thumb-2, FlatBuffers & Direct HIR-to-Rust

> **Dự án:** Cuts Anything (`v0.4.0 → v0.5.0`, Rust Edition 2024, MSRV `1.98`, `unsafe_code = "deny"`, `Apache-2.0`)  
> **Trạng thái:** Completed & Verified (**Spec v2.5 — Wave 5, `v0.5.0`**)  
> **Tài liệu liên kết:** [WAVE6_IL2CPP_CSHARP_AND_ARM32_IR_SPEC.md](WAVE6_IL2CPP_CSHARP_AND_ARM32_IR_SPEC.md) (`v2.6 — tiếp nối`) · [DEEP_LANGUAGE_RECONSTRUCTION_SPEC.md](DEEP_LANGUAGE_RECONSTRUCTION_SPEC.md) (`v2.6`) · [TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md](TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md) (`v2.4`) · [CUTS_PRO_DISTILLATION_SPEC.md](CUTS_PRO_DISTILLATION_SPEC.md) · [DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md](DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md) · [MALWARE_ANALYSIS_TIER1_SPEC.md](MALWARE_ANALYSIS_TIER1_SPEC.md)  
> **Ràng buộc bất biến:** `0` `unsafe` mới · `0` kết nối mạng trong `cuts` core · `0` thêm crate ngoài (`Cargo.lock` giữ nguyên) · `scripts/publication_check.py --no-gz` phải **PASS (`exit 0`)**.

---

## 0. Bằng chứng Thực nghiệm (6 Rào cản Thực chiến)

Kiểm thử thực tế trên `sample_game.xapk` (*game puzzle thương mại Unity `2022.3.69f1`, ARMv7 `armeabi-v7a`, `246.3 MB`*) và `build_script_build.exe` (*binary `rustc` Windows PE64*) đã lộ rõ **6 điểm nghẽn gốc**:

| ID | Thành phần | Hiện tượng & Nguyên nhân gốc (Verified) | Tác động |
| --- | --- | --- | --- |
| **G1** | Split `.xapk` / `.apks` / `.aab` | ZIP ngoài tách `base.apk` (`213.9 MB`: `AndroidManifest.xml`, `classes1..9.dex`, `data.unity3d`, `assets/aa/**`) khỏi `config.armeabi_v7a.apk` (`32.0 MB`: `lib/armeabi-v7a/libil2cpp.so` `60.5 MB` + `22` `.so`); bộ đọc 1-ZIP báo `AndroidManifest.xml not found`. | Phải giải nén tay trước khi gọi mọi lệnh. |
| **G2** | IL2CPP Metadata v30 ngụy trang & dịch header | `Metadata/global-metadata.dat` (`685 KB`) là file **mồi nhử không magic**. Bản thật **`21.28 MB` (`0xFAB11BAF`, v30)** bị giấu tại `Managed/Resources/*.dat`, **trừ chỉ số `k` ở mỗi word header `u32`** (`u[k].wrapping_add(k as u32)` với `k >= 2`: `0xFE+2 = 0x100`, `0x0387ED+3 = 0x0387F0`, `0xFFFFFFC5+59 = 0`) + xáo nhẹ string pool & sai stride `Il2CppTypeDefinition` v30. | `il2cpp-inspect` & `csharp-ast` thất bại hoàn toàn. |
| **G3** | ARM32 / Thumb-2 code mode & stack noise | [analysis.rs](../src/analysis.rs#L2066) dừng với `"has no verified ARM32 code mode"` tại địa chỉ chẵn chưa gắn nhãn (`0xd6e1f4`, `0xdfa52c` gọi từ `il2cpp_init`); [clean_code.rs](../src/decompile/clean_code.rs) mới lọc khung `rsp`/`rbp`, để lọt `*(uint32_t*)(arm_r13 - 8) = arm_r7;` (`gcc -std=c99` lỗi `'arm_r13' undeclared`). | Đứt mạch phân tích ARMv7 `.so`, rớt cổng C99. |
| **G4** | Google FlatBuffers `.bytes` không schema | `4,618` tệp màn chơi (`id_*.bytes`) là **FlatBuffers nhị phân thuần** (`root uoffset_t = 0x2c`, `vtable_size = 0x26` → `17` trường, `inline_size = 0x48`), hiện `unity-assets` chỉ xuất `.bytes` thô. | Không đọc trực tiếp được dữ liệu màn chơi. |
| **G5** | Addressables `catalog.json` & `MonoBehaviour` stripped | `assets/aa/catalog.json` (`6,043` `m_InternalIds` + base64 `m_KeyDataString`/`m_BucketDataString`/`m_EntryDataString`) chưa được giải mã; `MonoBehaviour` bị strip `TypeTree` chỉ hiện `raw_inspector_bytes`. | Mất khóa logic bundle và giá trị Inspector. |
| **G6** | `rust-ast` comment fallback, trùng `struct s_*` & nhiễu Multidex | Hàm có stack frame phức tạp (`rsp - 0x58`, 128-bit load) trong [rust_ast.rs](../src/rust_ast.rs) rơi vào comment `// ...` + trả `0`; [whole_program_types.rs](../src/decompile/whole_program_types.rs) sinh nhiều `struct s_<va>_1` trùng hệt `{ field_0..field_18 }`; `dex-java`/`kotlin-ast` trên `9` file `.dex` trộn `R$*` và Ad-SDK trước package chính. | Giảm tỷ lệ đọc hiểu trực tiếp cho người dùng. |

---

## 1. Wave 5.1 — Split-APK Virtual Merger & IL2CPP Metadata Recovery

### 1.1 `src/split_apk.rs` (Mới)
Ghép ảo toàn bộ `.apk` + `.obb` bên trong `.xapk` / `.apks` / `.aab` thành một namespace thống nhất (đọc trong RAM hoặc store tạm, chặn zip-bomb `> 100:1`, giới hạn `MAX_SPLIT_BYTES = 1 GiB`).

```rust
pub struct SplitEntry {
    pub inner_apk: String,
    pub virtual_path: String, // vd: "AndroidManifest.xml", "lib/armeabi-v7a/libil2cpp.so"
    pub size: u64,
}
pub struct VirtualSplitContainer {
    pub outer_path: PathBuf,
    pub package_name: Option<String>,
    pub abis: Vec<String>,
    pub entries: Vec<SplitEntry>,
}
impl VirtualSplitContainer {
    pub fn open(path: &Path) -> Result<Self>;
    pub fn read_entry(&self, virtual_path: &str) -> Result<Vec<u8>>;
    pub fn find_by_suffix(&self, suffix: &str) -> Vec<&SplitEntry>;
}
```
- **Điểm nối bắt buộc:** `axml-dump`, `dex-java`, `kotlin-ast`, `il2cpp-inspect`, `csharp-ast`, `unity-assets`, `unity-project`, `reconstruct`, `arch-diagnose`.

### 1.2 `src/il2cpp.rs` v3 (Mở rộng)
Bổ sung `recover_il2cpp_metadata(container_or_dir, binary_opt)`:
1. **Quét ngụy trang (`Metadata/**` + `Managed/Resources/**`):** ưu tiên file chứa `0xFAB11BAF` (`METADATA_MAGIC`) bất kể đuôi `.dat`; nếu không có, quét các khối `(offset, size)` đơn điệu tăng và lần ngược `MetadataLoader::LoadMetadataFile` qua `emulate`.
2. **Đảo phép dịch header & giải xáo string pool:** thử nghiệm các biến thể an toàn (`u[k].wrapping_add(k as u32)` cho `k >= 2`, XOR 1–4 byte, cộng hằng số theo bảng) và kiểm định bất biến `sum(sizes) <= len && str_pool ASCII >= 60%`.
3. **Hoàn thiện parser v29/v30/v31 & ARMv7 32-bit:** mở rộng `pick_type_stride` cho layout `Il2CppTypeDefinition` v30 và hỗ trợ con trỏ 4-byte trong `CodeRegistration` / `Il2CppCodeGenModule` trên ELF32 `EM_ARM`.

- **CLI mới:** `cuts xapk-inspect <PATH>`, `cuts il2cpp-recover <PATH> [--binary <SO>] [--out <FILE>]`.
- **MCP mới (read-only, đúng thứ tự ASCII):** `inspect_split_apk`, `recover_il2cpp_container`.

---

## 2. Wave 5.2 — ARM32 / Thumb-2 Auto-Mode & Multi-ISA Clean-Emit

- **[analysis.rs](../src/analysis.rs#L2066) & [arm32_ir.rs](../src/arm32_ir.rs):**
  - Thêm `infer_arm32_or_thumb_entry(image, entry) -> Option<ArmMode>`: khi `observed_arm_mode` là `None`, chấm điểm prologue trên `64 B` đầu theo hai giả thuyết Thumb-2 (`push {.., lr}`, `sub sp, #imm`, khối `IT` hợp lệ, đích `BL`) và ARM32 (`stmdb sp!`, `sub sp, sp, #imm`). Gắn nhãn rõ `confidence = "inferred"`; vẫn giữ bail nếu mâu thuẫn với symbol/data đã xác minh.
  - Bổ sung lift các hiệu ứng scalar phổ biến trong `arm32_ir.rs` để giảm `__opaque("ARM32 scalar effect is unsupported")` trên hàm init runtime.
- **[clean_code.rs](../src/decompile/clean_code.rs) & [project_emitter.rs](../src/project_emitter.rs):**
  - Mở rộng lọc khung stack & thanh ghi callee-saved cho đa kiến trúc: ARM32 (`arm_r13`, `arm_r11`, `arm_r7`, `arm_r14`), ARM64 (`x29`, `x30`, `sp`).
  - Khai báo fallback `extern uint32_t arm_r*;` / `uint64_t x*;` nếu còn thanh ghi runtime đọc trước khi ghi để `clean-emit --verify-compile` qua `gcc -std=c99 -fsyntax-only` với **`0` lỗi**.

---

## 3. Wave 5.3 — Schema-less FlatBuffers, Addressables Catalog & TypeTree-less `MonoBehaviour`

### 3.1 `src/flatbuffers_recover.rs` (Mới)
Trình duyệt cây **Google FlatBuffers nhị phân thuần Rust** (`MAX_FB_DEPTH = 32`, `MAX_FB_TABLES = 65_536`, kèm `fuzz_flatbuffers_recover`):
- Đọc `root uoffset_t` → `soffset_t vtable` → liệt kê toàn bộ slot `vtable[2..]`, tự phân loại `scalar` / `string` / `vector<T>` / nested `table` / `struct`.
- Xuất đồng thời **`schema.fbs`** (đặt tên trường `field_<slot>`, hoặc ghép tên thật từ offset `__offset(N)` khi có IL2CPP) và **`*.json`** cho từng asset `.bytes` hoặc trực tiếp từ bundle UnityFS.

### 3.2 `src/unity_addressables.rs` (Mới) & [unity_scene.rs](../src/unity_scene.rs)
- Giải mã stream base64 trong `catalog.json` (`m_KeyDataString`, `m_BucketDataString`, `m_EntryDataString`, `m_ExtraDataString`) → xuất bảng **`logical_key → bundle_path → primary_id / resource_type`**.
- Trong `unity_scene.rs`: nối `MonoScript` FQN với `Il2CppTypeRecord.fields` (khi có metadata đã khôi phục) để giải mã `raw_inspector_bytes` cho các kiểu chuẩn (`bool`, `int`/`uint`, `float`, `string`, `Vector2/3`, `Color`, `List<T>`, `PPtr<T>`).

- **CLI mới:** `cuts flatbuffers-recover <PATH> [--out <DIR>]`, `cuts unity-addressables <PATH>`.
- **MCP mới (read-only):** `recover_flatbuffers_schema`, `inspect_unity_addressables`.

---

## 4. Wave 5.4 — Direct HIR-to-Rust, Global Struct Dedup, DEX App-Filter & Studio `v0.5`

- **[rust_ast.rs](../src/rust_ast.rs) v3:** Nâng trực tiếp từ cây biểu thức thay vì fallback comment khi gặp khung stack phức tạp (`rsp - 0xNN` → biến cục bộ `let mut slot_NN`, load 128-bit → `u128`, kiểm tra niche `0xffffffffffffffff` → `Option`/`Result`, bỏ comment fallback cho hàm có thân lệnh thực). Mục tiêu: **`native_body_ratio >= 0.90`** & **`ra_ap_parser` `syntax_errors == 0`**.
- **[whole_program_types.rs](../src/decompile/whole_program_types.rs) v2:** Băm chuẩn layout `LayoutKey = Vec<(u64, String)>` để **gộp mọi `struct s_*` trùng cấu trúc** trên toàn binary thành kiểu canonical duy nhất (`SharedLayout_<hash8>`), kèm gợi ý tên tự động cho `sub_*` dựa trên API/chuỗi/vtable/caller.
- **Lọc Multidex ([dalvik_java.rs](../src/dalvik_java.rs), [kotlin_ast.rs](../src/kotlin_ast.rs)):** Đọc `package` từ `AndroidManifest.xml`, tự ưu tiên namespace ứng dụng lên đầu, thêm cờ `--app-only` để ẩn `R$*` và nhóm Ad-SDK phổ biến (AppLovin, AppsFlyer, Audience Network, Firebase, Pangle).
- **Studio Workbench `v0.5` ([studio_server.rs](../src/studio_server.rs)):** Thêm tab **Split-APK / Addressables / FlatBuffers** song ngữ VI/EN (Sáng/Tối, kiểm chứng theo **DESIGN-01 v1.1**).

---

## 5. Thứ tự Triển khai & KPI Nghiệm thu Cứng

```text
Wave 5.1 (Split-APK + IL2CPP v30) ──> Wave 5.3 (FlatBuffers + Addressables + MonoBehaviour)
Wave 5.2 (ARM32/Thumb-2 + Multi-ISA clean-emit) ───────────────────────────────────────────> Wave 5.4 (Direct HIR-Rust + Dedup + DEX + Studio v0.5)
```

| Đợt | Chỉ tiêu Pass/Fail Bắt buộc |
| --- | --- |
| **5.1** | Gọi thẳng `inspect` / `axml-dump` / `unity-project` / `il2cpp-recover` trên `sample_game.xapk` (`246 MB`) không cần giải nén tay; khôi phục được metadata v30 ngụy trang (`type_count > 5,000`, `method_count > 20,000`, giải VA ARM32 `> 0`). |
| **5.2** | `cuts decompile` trên `0xd6e1f4` & `0xdfa52c` (ARM32 `libil2cpp.so`) chạy thông (`0` lỗi `"no verified ARM32 code mode"`); `clean-emit --verify-compile` trên `.so` ARM32 đạt `gcc -std=c99 -fsyntax-only` **`error_count == 0`**. |
| **5.3** | `flatbuffers-recover` giải mã `>= 99%` trong `4,618` tệp `id_*.bytes` thành `.fbs` + `.json` (`0` panic trong `fuzz_flatbuffers_recover`); `unity-addressables` đọc đủ `6,043` `m_InternalIds` và ánh xạ khóa logic. |
| **5.4** | `rust-ast --verify-syntax` trên `build_script_build.exe`: **`syntax_errors == 0`**, **`native_body_ratio >= 0.90`**, giảm **`>= 80%`** `struct s_*` trùng layout; `dex-java --app-only` đưa đúng package chính lên đầu; Studio `v0.5` PASS **DESIGN-01 v1.1** (`impeccable = []`, Playwright `CLS=0`/`ovX=0`/`0` EN leak, CDP `0` lỗi); `publication_check.py --no-gz` **`exit 0`**. |

### Ngoài phạm vi (Out of Scope)
- Không phá DRM/mã hóa máy chủ hoặc giải mã payload runtime yêu cầu khóa bí mật online.
- Không thêm crate ngoài vào `Cargo.toml`/`Cargo.lock`; không đưa binary/asset thương mại thật vào git repo (chỉ dùng fixture synthetic trong test & fuzz).

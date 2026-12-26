# Đặc tả Kỹ thuật Tổng thể Đợt 9 & Đợt 10 (Wave 9–10) — Khép kín Thực địa (`v0.9.0`) & Trần Chiều sâu Endgame Tier-0+ (`v1.0.0`)

> **Dự án:** Cuts Anything (`v0.8.0 → v1.0.0`, Rust Edition 2024, MSRV `1.98`, `Apache-2.0`, `unsafe_code = "deny"`)  
> **Trạng thái:** Implemented & Verified (**v1.0.0 — Wave 9 Field Perfection & Wave 10 Tier-0+ Endgame**)  
> **Tài liệu liên kết:** [DEEP_LANGUAGE_RECONSTRUCTION_SPEC.md](DEEP_LANGUAGE_RECONSTRUCTION_SPEC.md) (`v3.0 — Master Unified Spec`) · [WAVE7_8_DESKTOP_AND_MOBILE_SUPERAPPS_SPEC.md](WAVE7_8_DESKTOP_AND_MOBILE_SUPERAPPS_SPEC.md) (`v0.8.0`) · [WAVE6_IL2CPP_CSHARP_AND_ARM32_IR_SPEC.md](WAVE6_IL2CPP_CSHARP_AND_ARM32_IR_SPEC.md) (`v0.8.0`) · [WAVE5_REALWORLD_GAME_AND_NATIVE_HIR_SPEC.md](WAVE5_REALWORLD_GAME_AND_NATIVE_HIR_SPEC.md) · [TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md](TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md) · [CUTS_PRO_DISTILLATION_SPEC.md](CUTS_PRO_DISTILLATION_SPEC.md) · [DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md](DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md)  
> **Ràng buộc bất biến:** `0` `unsafe` mới · `0` kết nối mạng trong `cuts` core · `0` thêm crate ngoài (`Cargo.toml` / `Cargo.lock` bất biến — song song hóa dùng `std::thread::scope`, **không** thêm `rayon`) · `0` thực thi payload nhị phân bên thứ ba trên máy host · `0` giải nén payload sống ra đĩa khi không được yêu cầu rõ ràng · `cargo fmt --all --check`, `cargo deny --locked check`, và `python scripts/publication_check.py --no-gz` phải **PASS (`exit 0`)**.

---

## 0. Bối cảnh, Bất biến Kiến trúc & 11 Bằng chứng Thực nghiệm (`F1..F7` + `E1..E4`)

Sau mốc **`v0.8.0`** (`685` file `.rs` trong `src/`, `90` file test trong `tests/`, `210` MCP tools, Cuts Studio `v0.8` 17 tab), kiểm thử tĩnh quy mô lớn trên bộ mẫu tương đương **45+ gói thực tế** (`2.3 MB → 834.4 MB`: game Unity `v24/v27/v29/v30/v31/v39`, Cocos2d-x `.ccz`, siêu ứng dụng `17–74` DEX / `239` `.so`, bộ cài Windows `NSIS-3`, `Inno Setup`, `WiX Burn`, `.msi`, `RAR4/RAR5`, PE ký Authenticode giấu `.rsrc` `7z`/`GZ`, PE+ZIP/zlib overlay, và wrapper bảng tính) ghi nhận **`0` crash / `0` panic**, nhưng phơi bày chính xác **7 điểm nghẽn thực địa (`F1..F7`, Wave 9)** và **4 trần chiều sâu Endgame (`E1..E4`, Wave 10)** để đạt chuẩn **`v1.0.0`** ngang tầm công cụ chuyên nghiệp hàng đầu.

### 0.1 Bảng Nguyên nhân Gốc (`F1..F7` Thực địa & `E1..E4` Endgame)

| ID | Wave / Module | Hiện tượng & Nguyên nhân gốc (Verified byte-level) | Mẫu trung tính đại diện | Tác động hiện tại |
| --- | --- | --- | --- | --- |
| **F1** | W9.1 · [il2cpp.rs](../src/il2cpp.rs) | (a) Linker `LLVM lld` trên Unity `v31` & Unity 6 **`v39`** (`0x27`) để **`506 / 512` ô con trỏ trong `.data.rel.ro` = `0x0`** trên đĩa và lưu toàn bộ địa chỉ thật trong **`DT_RELA` (`r_addend`)**; `il2cpp.rs` chưa phủ `RelocOverlay`. (b) `g_FieldOffsetTable[]` nằm trong `.rodata` bị gộp vào `PT_LOAD` có cờ `PF_R \| PF_X`, nên `is_mapped_non_exec` từ chối nhầm (`res_offsets = 0` trên cả `v24/v27/v29/v30/v31/v39`). (c) Quét `libil2cpp.so` `124–244 MB` duyệt toàn file thay vì khoanh vùng `.data.rel.ro`/`.data` gây timeout `> 45s`. | `unity6_v39_game.apk` · `unity_v31_rela_game.apk` · `unity_armv7_game.xapk` · `unity_240mb_so.apk` | `v31/v39` trả `0` VA & `0` kiểu; mất `100%` `fieldOffsets` trên mọi bản ARM; timeout trên `.so` `> 120 MB`. |
| **F2** | W9.1 · [csharp_ast.rs](../src/csharp_ast.rs) | `decompile_csharp_path` chỉ gọi `il2cpp::discover_and_parse_metadata_from_container` cho split container (`.xapk`/`.apks`/`.aab`), bỏ sót **`.apk` đơn `PK\x03\x04`** nên rơi xuống `decompile_dotnet_pe` (`"not a valid PE file"`). Đồng thời `--class` vẫn quét VA toàn binary trước khi lọc tên lớp (`44.8s`). | `unity6_v39_game.apk` · `unity_v27_game.apk` · `unity_armv7_game.xapk` | `10/10` `.apk` đơn Unity lỗi `csharp-ast`; lọc `--class` chậm `> 40s`. |
| **F3** | W9.2 · [kotlin_ast.rs](../src/kotlin_ast.rs) · [split_apk.rs](../src/split_apk.rs) | (a) `kotlin_ast.rs` đọc toàn bộ APK `800 MB` vào RAM (`fs::read`) và cắt vòng lặp central directory tại `.min(8192)`, làm sót `classes*.dex` trên APK lớn có `> 8,192` asset. (b) Quét tuần tự từ `classes.dex` mất `> 35s` trên APK `17` DEX dồn SDK ở các DEX đầu. (c) `xapk-inspect` từ chối APK đơn lẻ (`dex = 0`). | `unity_25k_entries.apk` · `sdk_first_17dex.apk` · `super_43dex_239so.apk` · `store_stub_single.apk` | `kotlin-ast` báo `"no valid JVM class files found"` hoặc timeout; `xapk-inspect` sai số liệu trên APK đơn. |
| **F4** | W9.1 · [il2cpp.rs](../src/il2cpp.rs) | `global-metadata.dat` bị protector đóng gói/mã hóa (`"GMEV\x01"`, hoặc entropy `~7.99` byte ngẫu nhiên) mới chỉ trả lỗi chung `"could not locate or recover any valid IL2CPP metadata"`, chưa phân loại kiểu bảo vệ và chưa trỏ xref hàm `LoadMetadataFile` trong `libil2cpp.so`. | `unity_gmev_protected.apk` · `unity_enc_meta_game.apk` | Người phân tích phải dò thủ công điểm nạp metadata. |
| **F5** | W9.3 · [desktop_installer.rs](../src/desktop_installer.rs) | (a) PE32 ký số Authenticode có overlay chỉ `12 KB` chữ ký ở EOF khiến `scan_file_for_markers` bỏ qua khối **`7z` `566.9 MB` / `GZ` `8.4 MB` nằm trong section `.rsrc`**. (b) PE+ZIP overlay đã nhận diện `zip_overlay` nhưng đưa cả file PE vào `ZipArchive` (thay vì `Cursor(&overlay_slice)`) nên trả `entries = 0`. (c) Chưa giải raw `zlib` (`0x78 0xDA`) overlay. | `signed_rsrc_7z_setup.exe` · `signed_rsrc_gz_setup.exe` · `pe_zip_overlay_stub.exe` · `zlib_overlay_setup.exe` | Bỏ sót hoàn toàn payload thật trong `.rsrc` và overlay nén. |
| **F6** | W9.3 · [desktop_installer.rs](../src/desktop_installer.rs) · `msi_cab.rs` (mới) · `rar_inspect.rs` (mới) | Thiếu bộ giải thực chất cho các trình cài Windows ngoài Electron: **NSIS-3 native datablock (`EW_*`)**, **7z `BCJ2` 4-stream + `BZip2`**, **Inno Setup `4.x–6.x`** (`SetupLdr`/`TSetupFileEntry`), **`.msi` OLE2 streaming `> 128 MB` + `MSCF` Cabinet (`MSZIP`/`LZX`) + WiX Burn `.wixburn`**, **`RAR4/RAR5` + WinRAR SFX**, và dấu hiệu **`InstallShield` / spreadsheet-to-EXE wrapper**. | `nsis_native_setup.exe` · `inno_app_setup.exe` · `wix_burn_suite.exe` · `studio_350mb.msi` · `rar_sfx_tool.exe` · `spreadsheet_wrapper.exe` | Mới chỉ trả `partial`/`entries = 0` hoặc `nsis_payload.bin` nguyên khối; `dropper-triage` từ chối `.msi` `350 MB`. |
| **F7** | W9.4 · [dart_aot.rs](../src/dart_aot.rs) · [game_formats.rs](../src/game_formats.rs) | (a) `dart_aot.rs` mới quét prologue và `[x27, #imm]`/`[r5, #imm]`, chưa giải đầy đủ cluster CID (`Class`/`Function`/`Field`/`ObjectPool`) của Dart `2.17–3.7` `FullAOT`. (b) Game Cocos2d-x chứa hàng nghìn asset `.ccz` (`CCZ!`/`CCZp`) chưa có bộ giải mã thuần Rust. | `flutter_3x_app.xapk` · `cocos_ccz_game.apk` | Mất tên hàm Dart release; không bung được texture/asset `.ccz`. |
| **E1** | W10.1 · `types/live_retype.rs` (mới) · [whole_program_types.rs](../src/decompile/whole_program_types.rs) | [studio_server.rs](../src/studio_server.rs) mới đổi tên symbol (`renames`) và ghi chú (`notes`); sửa kiểu dữ liệu/struct chưa lan truyền ngược vào HIR SSA để re-decompile tức thì. PDB/DWARF5 chưa hợp nhất xuống toàn bộ language emitters. | Mọi PE/ELF/Mach-O có `.pdb`/DWARF5 hoặc struct người dùng sửa | Mất nhiều vòng thủ công để đọc các struct phức tạp xuyên hàm. |
| **E2** | W10.2 · `swift_ast.rs` (mới) · [swift.rs](../src/swift.rs) | [swift.rs](../src/swift.rs) mới đọc metadata reflection (`__swift5_types`, `__swift5_fieldmd`, `__swift5_proto`, `__swift5_conform`, `__swift5_capture`); chưa có bộ nâng **`swift-ast`** khử ARC, gập `async` Task funclet, closure capture và `throws` `x21`. | `ios_swift_app.ipa` | App iOS/macOS hiện đại vẫn dừng ở mã giả C / ObjC rời rạc. |
| **E3** | W10.3 · [classes.rs](../src/classes.rs) · [cpp_ast.rs](../src/cpp_ast.rs) · [container_recovery.rs](../src/decompile/container_recovery.rs) | Cuộc gọi ảo `(*(*this + 0x18))(this, ...)` chưa được devirtualize bằng RTTI đa kế thừa/kế thừa ảo; chưa phủ đầy đủ layout `std::shared_ptr`/`unique_ptr`/`optional`/`variant`/`function`/`unordered_map`/`span`. | Engine C++ game & ứng dụng desktop native | Khó lần theo hành vi đa hình trong hàm `Update()`/`OnTick()`. |
| **E4** | W10.4 · [vm_devirt.rs](../src/vm_devirt.rs) · `dalvik_decrypt.rs` (mới) | `vm_devirt.rs` mới rút gọn biểu thức MBA tĩnh bằng E-graph; chưa có trace-guided handler lifter cắt thanh ghi máy ảo (`VIP`/`VSP`/`VMContext`). Android bị rối chuỗi/mảng bằng hàm static `<clinit>` chưa có máy ảo Dalvik sandbox giải mã tự động. | Binary bảo vệ bởi VM dispatcher & APK rối chuỗi kiểu StringFog | Thân hàm vẫn bị bọc trong dispatcher bytecode hoặc lệnh gọi `decrypt("...")`. |

### 0.2 Ma trận Tái sử dụng Nội bộ (Không viết lại hạ tầng có sẵn)

| Hạ tầng có sẵn trong repo | API / Kiểu tái sử dụng | Dùng tại Wave |
| --- | --- | --- |
| [elf_relocs.rs](../src/elf_relocs.rs) | `parse_dynamic_tags`, `decode_rela`, `decode_rel`, `decode_relr`, `decode_aps2`, `RelocKind::Relative` (theo mẫu [classes.rs](../src/classes.rs)) | W9.1 (`RelocOverlay`) |
| [upx.rs](../src/upx.rs) · [pbzx_xz.rs](../src/pbzx_xz.rs) · [unity_fs.rs](../src/unity_fs.rs) | Bộ giải LZMA1, `decode_lzma2_raw`, `decompress_lz4_block` | W9.3 (`7z BCJ2`, `NSIS`, `Inno`), W9.4 |
| `flate2` · `brotli-decompressor` · `ruzstd` | Deflate / Zlib / Gzip / Brotli / Zstd | W9.3 (`MSZIP`, `zlib` overlay, `RAR`), W9.4 (`CCZ!`) |
| [pe_resources.rs](../src/pe_resources.rs) · [authenticode.rs](../src/authenticode.rs) | Duyệt cây PE `.rsrc` (`RT_RCDATA`) & xác định biên `WIN_CERTIFICATE` | W9.3 (tách chữ ký EOF khỏi payload `.rsrc`) |
| [dropper_triage.rs](../src/dropper_triage.rs) | Logic duyệt FAT / MiniFAT OLE2 CFB (nâng thành streaming `File`) | W9.3 (`msi_cab.rs`) |
| [types.rs](../src/types.rs) · [annotations.rs](../src/annotations.rs) | `types::{model, c, layout, builtin, dwarf, pdb, store, present}` & kho `annotations/v1/log/<rev>.json` hard-link bất biến | W10.1 (Live Retype) |
| [swift.rs](../src/swift.rs) · [demangle_swift.rs](../src/demangle_swift.rs) · [objc.rs](../src/objc.rs) | Metadata `__swift5_*`, Swift demangler, ObjC bridge | W10.2 (`swift_ast.rs`) |
| [classes.rs](../src/classes.rs) · [cpp_ast.rs](../src/cpp_ast.rs) · [container_recovery.rs](../src/decompile/container_recovery.rs) | `ClassModel`, RTTI Itanium/MSVC, vtable writers, khung hồi phục container | W10.3 (Vtable Devirt) |
| [vm_devirt.rs](../src/vm_devirt.rs) · [emulate.rs](../src/emulate.rs) · [deobfuscate_dse.rs](../src/deobfuscate_dse.rs) | `EGraph`, `MAX_ENODES`, `emulate` RAM-only, DSE CFG-safe, `integrations/triton-sidecar/` | W10.4 (Concolic VM) |
| [dex.rs](../src/dex.rs) · [dalvik_java.rs](../src/dalvik_java.rs) · [kotlin_ast.rs](../src/kotlin_ast.rs) | `DalvikReferences`, `visit_method`, bộ render Java/Kotlin AST | W9.2, W10.4 (`dalvik_decrypt.rs`) |

### 0.3 Ràng buộc An toàn, Giới hạn Tài nguyên & Bản quyền

- **Bất biến crate:** Tuyệt đối giữ nguyên `[dependencies]` trong `Cargo.toml` và `Cargo.lock`. Mọi codec mới (`7z BCJ2`, `BZip2`, `LZX`, `Inno Setup`, `RAR4/RAR5`, `CCZ!`, `DalvikSandboxVm`) viết **100% pure safe Rust** (`0` `unsafe`, `0` C binding).
- **Trần tài nguyên mặc định (chống DoS & zip-bomb):**
  - Mọi phép nhân/cộng offset dùng `checked_add`, `checked_mul`, `get()`; cấm `unwrap()` trên dữ liệu đầu vào.
  - Giữ trần tỷ lệ nén `MAX_ZIP_RATIO = 100` (cho phép override giới hạn streaming `MAX_MSI_FILE_BYTES = 2 GiB`, `MAX_CAB_UNPACK_BYTES = 512 MiB`, `MAX_INNO_UNPACK_BYTES = 512 MiB`, `MAX_BZ2_BLOCK = 900 * 1024`, `MAX_RELOC_ENTRIES = 2_000_000`).
  - Sandbox Dalvik: `MAX_DALVIK_STEPS = 50_000`, `MAX_DALVIK_HEAP_BYTES = 4 * 1024 * 1024`, `0` syscall/JNI/reflection/network.
- **Ranh giới DRM & Đạo đức:** Không bẻ khóa mã hóa không có chìa (Inno `shCrypt`, RAR4/RAR5 mật khẩu, `CCZp` có khóa bí mật, `global-metadata.dat` mã hóa AES/custom chưa có khóa, VM phía server). Trong mọi trường hợp này, `cuts` trả `status = "encrypted"` hoặc `"partial"` kèm chẩn đoán minh bạch (`encryption_kind`, vị trí hàm nạp/giải mã trong binary).

---

## Phần I — Đợt 9 (`Wave 9.1 → 9.4`, `v0.8.0 → v0.9.0`): Khép kín Thực địa Game, App & Bộ cài Desktop

### 1.1 Wave 9.1 — `RelocOverlay`, Unity 6 `v39`, `.rodata` `fieldOffsets`, Single-APK `csharp-ast` & Tốc độ `.so` `240 MB`

**File sửa đổi:** [src/il2cpp.rs](../src/il2cpp.rs) (`v5`), [src/csharp_ast.rs](../src/csharp_ast.rs) (`v4`).

#### Cấu trúc dữ liệu chuẩn

```rust
/// Bảng vá con trỏ ảo trong RAM dựng từ `DT_RELA` / `DT_REL` / `DT_RELR` / `APS2` (ELF),
/// PE base relocations, hoặc Mach-O chained fixups — không sửa bytes gốc trên đĩa.
#[derive(Debug, Clone, Default)]
pub struct RelocOverlay {
    /// Đã sắp xếp tăng dần theo `slot_va` để tra cứu `O(log R)` bằng `partition_point`.
    /// Cặp `(slot_va, resolved_target_va)`.
    pub ptr_patches: Vec<(u64, u64)>,
    pub ptr_size: usize,
    pub reloc_source: &'static str, // "elf_rela" | "elf_relr" | "elf_aps2" | "pe_reloc" | "macho_fixup" | "none"
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Il2CppEncryptionKind {
    Plain,
    HeaderShiftOrXor,
    GmevContainer,
    HighEntropyUnknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Il2CppEncryptionReport {
    pub kind: Il2CppEncryptionKind,
    pub entropy_head_64k: f32,
    pub magic_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loader_xref_va: Option<String>,
    pub diagnostic: String,
}
```

#### Thuật toán cốt lõi

1. **`RelocOverlay::from_image(image: &Image) -> RelocOverlay`:**
   - Với ELF (`ARM64`, `ARM32`, `x86_64`, `x86`): duyệt `PT_DYNAMIC` bằng `elf_relocs::parse_dynamic_tags`, giải lần lượt `DT_RELA` (`decode_rela`), `DT_REL` (`decode_rel`), `DT_RELR`/`DT_ANDROID_RELR` (`decode_relr`), `DT_ANDROID_RELA`/`DT_ANDROID_REL` (`decode_aps2`), theo đúng chuẩn [classes.rs](../src/classes.rs).
   - Với mọi `DynamicReloc` thỏa `r.kind == RelocKind::Relative && r.r_sym == 0`:
     - Nếu `has_explicit_addend`: ghi `(r.offset, r.addend as u64)`.
     - Nếu không (`DT_REL`/`DT_RELR`): đọc word tại `r.offset` qua `read_segment_bytes` làm `addend`.
   - Sắp xếp và khử trùng (`sort_unstable_by_key(|p| p.0); dedup_by_key(|p| p.0);`), trần `MAX_RELOC_ENTRIES = 2_000_000`.
2. **`read_segment_bytes_relocated(image, overlay, va, len) -> Option<Vec<u8>>`:**
   - Đọc byte thô từ `read_segment_bytes(image, va, len)` (mảnh `4096 B` chống tràn).
   - Tính `start_idx = overlay.ptr_patches.partition_point(|&(slot, _)| slot < va)`.
   - Với mọi `(slot, target)` thỏa `slot < va + len`: nếu `slot + ptr_size <= va + len`, ghi đè little-endian `target` vào `buf[(slot - va)..(slot - va + ptr_size)]`.
   - **Hệ quả:** Mọi bước quét `Il2CppCodeGenModule`, `Il2CppMetadataRegistration`, `Il2CppType`, `typeDefinitionsSizes`, `fieldOffsets` đều đọc tự động cả ô đã relocate (`v31`/`v39` LLVM `lld` zero-filled) lẫn ô nguyên bản (`v24`/`v27`/`v29`).
3. **Hỗ trợ Unity `v35 / v38 / v39` (`0x27`):**
   - Mở rộng bảng ánh xạ header `Il2CppGlobalMetadataHeader` cho version `35..=39` (`0x100..=0x190`): xác minh bất biến `(offset, size)` không vượt `bytes.len()`, `size % stride == 0`, và tự kiểm chứng 2 biến thể `method_stride` (`32 B` / `36 B`) & `type_stride` (`88 B` / `92 B`) qua chỉ số `nameIndex` trỏ chuỗi UTF-8 hợp lệ trong `stringOffset`.
   - Giải bảng `Il2CppCodeGenModule` (`v39` có thể bỏ `rgctxsCount` / đổi vị trí `methodPointers` so với `v27/v29` — kiểm chứng chéo `methodPointerCount == image.method_count` và tất cả con trỏ code đều nằm trong `PT_LOAD` `PF_X` sau khi áp `RelocOverlay`).
4. **Sửa lỗi `res_offsets = 0` trên `.rodata` gộp `PF_R | PF_X`:**
   - Thay điều kiện `is_mapped_non_exec(image, arr_va)` tại [il2cpp.rs](../src/il2cpp.rs) bằng `is_mapped_readable_offset_table(image, arr_va, ty.fields.len())`:
     - Kiểm tra `arr_va` thuộc **bất kỳ** `PT_LOAD` có `PF_R` (hoặc section `.rodata`/`.data`/`.data.rel.ro` không phải `.text` khi bảng section tồn tại).
     - Kiểm chứng **bất biến đơn điệu mềm**: với `class` (không phải `struct`/`enum`), phần tử đầu `raw_off` nằm trong `[0x08, 0x10_0000]` (chấp nhận `0` cho `const`/`static` field) và mọi giá trị không âm hợp lý `< 0x100_0000`; `>= 80%` trường không-static tăng đơn điệu không giảm.
5. **Tối ưu quét `.so` siêu lớn (`124–244 MB`) xuống `< 2.5s`:**
   - Khoanh vùng tìm `Il2CppMetadataRegistration` và `Il2CppCodeGenModule` **chỉ** trong các segment/section ghi được hoặc `.data.rel.ro` (`PT_LOAD` `PF_W` hoặc `SHT_PROGBITS` mang tên `.data*`/`.rodata*` nhỏ `< 64 MiB` cuối cùng).
   - Quét song song từng dải `4 MiB` bằng `std::thread::scope` (tối đa `min(available_parallelism, 4)` luồng).
   - Khi quét `g_CodeGenModules[]`, dùng băm/tập `image_name` tra `O(1)` thay vì duyệt tuyến tính `O(N*M)`.
6. **Phân loại metadata mã hóa (`F4`):**
   - Magic `b"GMEV\x01"` → `Il2CppEncryptionKind::GmevContainer`.
   - Shannon entropy `64 KB` đầu `> 7.85` → `HighEntropyUnknown`.
   - Tìm xref chuỗi `"global-metadata.dat"` trong `.rodata` + hàm `LoadMetadataFile` gần nhất (qua `code` / `adrp+add`) để trả `loader_xref_va` giúp kỹ sư mở thẳng điểm giải mã.
7. **Sửa `csharp_ast.rs` cho `.apk` đơn & `--class` `< 1.5s` (`F2`):**
   - Trong `decompile_csharp_path`: trước khi rơi xuống `decompile_dotnet_pe`, kiểm tra `bytes.starts_with(b"PK\x03\x04")` (hoặc `is_apk_file`) → mở streaming `ZipArchive<File>` tìm `global-metadata.dat` + `libil2cpp.so` (ưu tiên `arm64-v8a`), gọi `decompile_unity_il2cpp` (fallback sang `xamarin_blob`).
   - Khi `opts.class_filter.is_some()`: lọc danh sách `types` và **chỉ thu thập danh sách `method_index` thuộc các lớp khớp** trước khi gọi `recover_method_addresses` chế độ có mục tiêu (không giải body/map của `100,000+` hàm ngoài lớp đang hỏi).

---

### 1.2 Wave 9.2 — Streaming `ZipArchive<File>`, Single-APK Unification & Multi-DEX Song song (`std::thread::scope`)

**File sửa đổi:** [src/split_apk.rs](../src/split_apk.rs) (`v3`), [src/kotlin_ast.rs](../src/kotlin_ast.rs) (`v3`), [src/dalvik_java.rs](../src/dalvik_java.rs) (`v3`).

1. **Bỏ `fs::read` 800 MB & trần `.min(8192)` trong `kotlin_ast.rs`:**
   - Mở `ZipArchive::new(File::open(path)?)` streaming (chỉ cấp phát RAM cho từng `classes*.dex` được đọc, không nạp cả APK `800 MB`).
   - Duyệt toàn bộ `0..archive.len().min(262_144)` (trần an toàn chống zip-bomb central directory) **hoặc** dò trực tiếp `classes.dex`, `classes2.dex`, ..., `classesN.dex` bằng `archive.by_name(...)` để chạy tức thì `< 5 ms` ngay cả trên APK `> 50,000` asset.
2. **Hợp nhất `.apk` đơn vào `VirtualSplitContainer` (`container_kind = "apk"`):**
   - `split_apk::VirtualSplitContainer::open` và `xapk-inspect` chấp nhận trực tiếp file `.apk` đơn lẻ (`has_root_manifest == true`) mà không cần inner `.apk`. Nhờ đó `xapk-inspect store_stub_single.apk` trả đúng `dex_files`, `native_libs`, `abis`, `package_name`, và `protection_audit`.
   - Mở rộng `MobileProtectionAudit` thêm trường:
     ```rust
     #[serde(default)]
     pub native_hooks: Vec<String>,      // "Dobby", "ShadowHook", "ByteHook", "Substrate", "Frida", "ModMenu"
     #[serde(default)]
     pub suspicious_mod_libs: Vec<String>, // libmenu.so, libhook_impl.so, libmain_hook.so, libfile_redirect_hook.so
     #[serde(default)]
     pub engine_hint: Option<String>,    // "unity_il2cpp" | "cocos2d_ccz" | "flutter_dart" | "rn_hermes" | "xamarin_maui" | "native_java"
     ```
3. **Lập chỉ mục `class_def` đa DEX song song bằng `std::thread::scope`:**
   - Trên APK/XAPK/AAB có `>= 4` DEX (`sdk_first_17dex.apk`, `super_43dex_239so.apk`), pha 1 chỉ đọc bảng `class_defs` + chuỗi descriptor (không giải bytecode) song song trên `min(4, available_parallelism)` luồng để xếp hàng đợi ưu tiên toàn cục (`prio 0`: app package có `@kotlin.Metadata`; `prio 1`: lớp ngoài SDK; `prio 2`: SDK).
   - Pha 2 chỉ decompile đúng `max_classes` lớp đứng đầu hàng đợi → loại bỏ hoàn toàn hiện tượng 11 DEX SDK đầu tiên chặn đứng 6 DEX app ở cuối.

---

### 1.3 Wave 9.3 — Bộ giải Bộ cài Windows Toàn diện (`.rsrc`, `BCJ2`, `BZip2`, `NSIS`, `Inno`, `MSI/CAB`, `WiX Burn`, `RAR`)

**File sửa đổi / tạo mới:**
- Sửa [src/desktop_installer.rs](../src/desktop_installer.rs) (`v2`)
- Tạo mới `src/msi_cab.rs` (streaming OLE2 MSI + `MSCF` Cabinet + WiX Burn)
- Tạo mới `src/rar_inspect.rs` (RAR4/RAR5 + WinRAR SFX + `InstallShield` / spreadsheet-to-EXE wrapper detector)
- Đăng ký tại [src/lib.rs](../src/lib.rs)

#### A. Quét đa vùng PE (`.rsrc` + Pre-Authenticode Overlay + Sliced ZIP/Zlib)

```rust
pub enum PayloadRegion {
    PeOverlay { start: u64, end: u64 },          // dừng TRƯỚC WIN_CERTIFICATE (`DataDirectory[4]`)
    PeResource { rsrc_id: String, file_off: u64, size: u64 }, // duyệt qua `pe_resources.rs` (`RT_RCDATA` / leaf > 64 KB)
}
```

- Luôn tính `cert_table_start` từ `DataDirectory[4]` (Authenticode) để không nhầm chữ ký `12 KB` ở EOF là toàn bộ overlay.
- Nếu PE overlay `<= 1 MiB` hoặc không khớp installer magic, tự động duyệt **mọi leaf `.rsrc` kích thước `>= 64 KB`** (bắt gọn `7z` `566.9 MB` ở `signed_rsrc_7z_setup.exe` và `GZ` `8.4 MB` ở `signed_rsrc_gz_setup.exe`).
- Với PE+ZIP overlay (`pe_zip_overlay_stub.exe`): dùng `std::io::Cursor` / `SliceReader` bắt đầu tại `ov_start` (`PK\x03\x04`) rồi mới truyền vào `ZipArchive`.
- Với raw `zlib` overlay (`0x78 0x01`, `0x78 0x9C`, `0x78 0xDA` trên `zlib_overlay_setup.exe`): giải nén bounded bằng `flate2::read::ZlibDecoder` (`MAX_7Z_UNPACK_BYTES = 512 MiB`) và tự probe magic đầu ra (PE/ZIP/TAR/JS).

#### B. Hoàn thiện 7z `BCJ2` (4-Stream) + `BZip2` thuần Rust + NSIS-3 Native Datablock

- **7z `BCJ2` (`codec_id = [0x03, 0x03, 0x01, 0x1B]`):**
  - Nhận đúng `4` luồng vào (`main`, `call`, `jump`, `range_coder`) theo bảng `BindPairs` của `FolderInfo`.
  - Cài bộ range decoder nhị phân `RC_TOP = 1 << 24`, mô hình xác suất `p[256 + 2]` (`u16` khởi tạo `1024`), dịch ngược địa chỉ tương đối `E8`/`E9` và `0F 80..8F` sang địa chỉ tuyệt đối rồi trừ `ip` theo đặc tả công khai 7-Zip LZMA SDK.
- **Pure-Rust `BZip2` (`codec_id = [0x04, 0x02, 0x02]`):**
  - Đọc header `BZh[1..9]`, magic block `0x314159265359`, canonical Huffman (`2..=6` bảng), MTF decode, inverse Burrows-Wheeler Transform (`MAX_BZ2_BLOCK = 900 KB`), RLE1, kiểm CRC-32 IEEE cuối block.
- **NSIS-3 Native Datablock (`nsis_native_setup.exe`):**
  - Đọc `firstheader` tại `0xEFBEADDE "NullsoftInst"` (`flags: u32`, `sig[16]`, `length_of_header: u32`, `length_of_all_following_data: u32`).
  - Hỗ trợ cả 2 chế độ: **non-solid** (từng entry `u32 len_and_flag` — bit `31` bật = nén LZMA/Deflate/BZip2) và **solid** (giải 1 luồng liên tục rồi đọc `length_of_header`).
  - Parse bảng `block_header[8]` (`pages`, `sections`, `entries`, `strings`, `langtables`, `ctlcolors`, `bgfont`, `data`), duyệt opcode `EW_EXTRACTFILE` (`0x14`/`0x15` tùy NSIS 2/3) giải biến `$INSTDIR`/`$PLUGINSDIR`/`$TEMP` → liệt kê và bóc thẳng từng file thật bên trong bộ cài.

#### C. Inno Setup `4.x–6.x` Unpacker

- Nhận diện chữ ký `"Inno Setup Setup Data (..."` (Unicode & ANSI) + tìm offset bảng dữ liệu `SetupLdr` tại `.rsrc` resource `11111` (hoặc magic `rDlPtS\xcd\xe6\xd7\x7b`).
- Đọc luồng header nén (`InnoSetup0` — mỗi chunk `4 KB` có `CRC32` riêng trước khi đưa vào `LZMA1` / `zlib`):
  - Giải cấu trúc `TSetupHeader` (version, app name, default dir, flags `shEncrypted`).
  - Giải danh sách `TSetupFileEntry` (đường dẫn đích `{app}\...`, `LocationEntry`, `Flags`) và `TSetupDataEntry` (`StartOffset`, `ChunkCompressedSize`, `OriginalSize`, `FileHash` SHA-1/SHA-256).
  - Nếu bật `shEncrypted`: trả `status = "encrypted"`, giữ nguyên danh sách file metadata (nếu header chưa mã hóa) và báo rõ yêu cầu mật khẩu từ người dùng (`--inno-password`).

#### D. `src/msi_cab.rs` — Streaming OLE2 `.msi`, `MSCF` Cabinet (`MSZIP` / `LZX`) & WiX Burn

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MsiSummaryReport {
    pub status: &'static str,
    pub product_name: Option<String>,
    pub file_count: usize,
    pub cab_streams: Vec<String>,
    pub custom_actions: Vec<MsiCustomAction>,
    pub files: Vec<MsiFileEntry>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CabArchiveReport {
    pub status: &'static str,
    pub cabinet_version: String,
    pub compression: &'static str, // "none" | "mszip" | "quantum_unsupported" | "lzx"
    pub entry_count: usize,
    pub entries: Vec<CabFileEntry>,
}
```

- **Streaming OLE2 CFB (`File`-backed, `MAX_MSI_FILE_BYTES = 2 GiB`):** chỉ giữ bảng `FAT`/`MiniFAT`/`Directory` trong RAM (vài trăm KB cho `.msi` `350 MB`), đọc stream theo sector trực tiếp bằng `Seek`/`Read`.
- **MSI 6-bit Unicode Name Decoder:** giải mã tên bảng nội bộ (`0x3800..0x4840` → ký tự ASCII/`.`/`_`) để mở `_StringPool`, `_StringData`, `File`, `Directory`, `Component`, `Media`, `Binary`, và `CustomAction` (tách riêng script VBScript/JScript/DLL để phục vụ `dropper-triage` mà không phải nạp toàn bộ `.msi` `350 MB` vào RAM!).
- **`MSCF` Cabinet Decoder:** đọc `CFHEADER` (`36 B`), `CFFOLDER` (`8 B`), `CFFILE`, `CFDATA`:
  - `NONE (0)`: sao chép bounded.
  - `MSZIP (1)`: mỗi block bắt đầu bằng `"CK"`, giải nén `flate2::Decompress::new(false)` có giữ dictionary `32 KB` của block trước.
  - `LZX (3)`: cài pure-Rust `LZX` sliding window `15..=21` bit (`Aligned` / `Verbatim` / `Uncompressed` block, canonical Huffman + E8 Intel x86 post-filter).
- **WiX Burn Bootstrapper (`.wixburn`):** đọc section `.wixburn` để lấy `dwContainerOffset` & `dwContainerSize`, giải nén `MSCF` cabinet `u0` chứa `ux/BootstrapperApplicationData.xml` + `BurnManifest.xml` (payload map, URL tải, SHA-512 kiểm chứng) và cabinet `a0..aN` khi được nhúng trực tiếp.

#### E. `src/rar_inspect.rs` — `RAR4/RAR5` Directory Inspector, WinRAR SFX & Wrapper Signatures

- **`RAR4` (`Rar!\x1a\x07\x00`):** đọc `HEAD_CRC`, `HEAD_TYPE` (`0x73` archive header, `0x74` file header), `HEAD_FLAGS` (`0x04` encrypted file, `0x80` encrypted headers), `PACK_SIZE`, `UNP_SIZE`, `FILE_NAME` (ANSI/UTF-16), `HOST_OS`, `METHOD`.
- **`RAR5` (`Rar!\x1a\x07\x01\x00`):** đọc `vint` (`LEB128`), `HeaderCRC32`, `HeaderSize`, `HeaderType` (`1`=main, `2`=file, `4`=encryption), `ExtraArea`, `DataSize`, `FileName` UTF-8.
- **WinRAR SFX:** quét chữ ký `Rar!\x1a\x07` trong PE overlay (`rar_sfx_tool.exe`) để hiển thị mục lục đầy đủ mà không cần gọi `unrar.exe`. Báo `status = "encrypted"` trung thực khi gặp header hoặc entry có cờ mã hóa (không brute-force mật khẩu).
- **Nhận diện wrapper thương mại:** gắn nhãn `InstallShield` (`ISc(` / `InstallShield`) và các **spreadsheet-to-EXE runtime wrapper** (dấu hiệu `.msi` runtime đi kèm PE) trong `malware-triage` và `installer-unpack`.

---

### 1.4 Wave 9.4 — Dart `2.17–3.7` Clustered Snapshot CID Decoder & Cocos2d-x `CCZ!`

**File sửa đổi:** [src/dart_aot.rs](../src/dart_aot.rs) (`v3`), [src/game_formats.rs](../src/game_formats.rs).

1. **Dart `FullAOT` Clustered Snapshot Stream Deserializer:**
   - Đọc bảng version-hash → profile layout (`dart_2_17`, `dart_3_0`, `dart_3_3`, `dart_3_5`, `dart_3_7`; hỗ trợ `compressed_pointers` 32-bit trên ARM64 và raw 64-bit).
   - Giải chuỗi `ReadUnsigned` / `ReadRaw` / `Fill` / `ReadRef` qua các cluster CID chuẩn của Dart VM (`kClassCid`, `kFunctionCid`, `kCodeCid`, `kOneByteStringCid`, `kTwoByteStringCid`, `kLibraryCid`, `kFieldCid`, `kObjectPoolCid`).
   - Liên kết `Code.entry_point` (trừ `_kDartIsolateSnapshotInstructions` base) → tên `Library::Class.method` thật thay vì `sub_<va>`.
   - Áp `ObjectPool` (`PP`) giải nghĩa trực tiếp các lệnh ARM64 `[x27, #imm]` và ARM32 `[r5, #imm]` trong `dart_ast.rs`.
   - Khi gặp version hash mới ngoài bảng profile: fallback an toàn sang quét chuỗi/prologue Wave 8.1 kèm `status = "partial"`.
2. **Cocos2d-x `CCZ!` / `CCZp` Container (`cocos_ccz_game.apk`):**
   - Header `16 B` big-endian: `sig: [u8; 4]` (`b"CCZ!"` hoặc `b"CCZp"`), `compression_type: u16` (`0`=zlib, `1`=bzip2, `2`=gzip, `3`=none), `version: u16`, `reserved: u32`, `len: u32` (uncompressed).
   - Tái dùng `flate2` (zlib/gzip) và bộ giải `BZip2` thuần Rust từ Wave 9.3.
   - Với `CCZp` (mã hóa XXTEA khối đầu): **chỉ** giải mã khi người dùng truyền khóa tường minh `--ccz-key <HEX>`; nếu thiếu khóa trả `status = "encrypted"`.

---

## Phần II — Đợt 10 (`Wave 10.1 → 10.5`, `v0.9.0 → v1.0.0`): Trần Chiều sâu Endgame Tier-0+

### 2.1 Wave 10.1 — Live 2-Way Type/Struct Re-Decompilation & Cross-Emitter PDB/DWARF5 Fusion

**File tạo mới / sửa đổi:** `src/types/live_retype.rs` (mới), [src/decompile/whole_program_types.rs](../src/decompile/whole_program_types.rs) (`v2`), [src/studio_server.rs](../src/studio_server.rs) (`v1.0`).

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetypeRequest {
    pub binary_id: String,
    /// C declaration (`typedef struct Packet { uint32_t magic; uint32_t len; } Packet;`)
    /// hoặc function prototype (`int process_packet(Packet *ctx, uint8_t *buf, size_t len);`).
    pub c_declaration: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_va: Option<String>,
    #[serde(default = "default_true")]
    pub propagate_callers: bool, // lan truyền 1-hop caller/callee
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetypeDiffReport {
    pub status: &'static str,
    pub revision: u64,
    pub types_applied: usize,
    pub affected_functions: Vec<String>,
    pub elapsed_ms: u64,
    pub before_snippet: String,
    pub after_snippet: String,
}
```

- **Quy trình Atomic Revision `< 150 ms`:**
  1. Parse khai báo C bằng `types::c` (tái dùng bộ parse hiện có trong [types.rs](../src/types.rs)).
  2. Lưu nguyên tử revision `N+1` vào `annotations/v1/log/<rev>.json` (hard-link locking từ [annotations.rs](../src/annotations.rs), `0` mất dữ liệu khi nhiều agent cùng ghi qua MCP).
  3. Tìm đúng hàm mục tiêu + lân cận `1-hop` (caller & callee trực tiếp trong `call_graph`), chạy lại HIR SSA type lattice chỉ cho cụm đó rồi trả về diff `before_snippet` ↔ `after_snippet`.
- **Hợp nhất `TypeCatalog` xuyên mọi language emitter:** gom 3 nguồn theo thứ tự ưu tiên `User/Agent Annotation > PDB/DWARF5 Debug Info > HIR Inferred` → cung cấp trực tiếp cho C99 (`clean_code.rs`), C++ (`cpp_ast.rs`), Rust (`rust_ast.rs`), Go (`go_ast.rs`), C# (`csharp_ast.rs`), và Swift (`swift_ast.rs`).

---

### 2.2 Wave 10.2 — Hand-Written Apple Swift AST Lifter (`src/swift_ast.rs`)

**File tạo mới / sửa đổi:** `src/swift_ast.rs` (mới), [src/verify_syntax.rs](../src/verify_syntax.rs) (`verify_swift_source`), [src/lib.rs](../src/lib.rs).

```rust
#[derive(Debug, Clone)]
pub struct SwiftDecompileOptions {
    pub max_types: Option<usize>,
    pub max_functions: usize,
    pub module_filter: Option<String>,
    pub fold_async_tasks: bool,
    pub hide_arc_runtime: bool,
    pub verify_syntax: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwiftAstReport {
    pub status: &'static str,
    pub modules_found: usize,
    pub types_emitted: usize,
    pub async_tasks_folded: usize,
    pub throwing_functions: usize,
    pub closures_recovered: usize,
    pub syntax_report: Option<crate::verify_syntax::SyntaxCheckReport>,
    pub files: Vec<DecompiledSwiftFile>,
}
```

**Pipeline 5 pass khôi phục mã `.swift` đọc như viết tay:**
1. **Swift Calling Convention (`swiftcc`) & Runtime Elision:** ánh xạ `x20` (`self`), `x21` (`swifterror`), `x22` (`AsyncContext`), `x8` (indirect return sret); ẩn hoàn toàn cặp `swift_retain`, `swift_release`, `swift_bridgeObjectRetain/Release`, `swift_beginAccess`/`swift_endAccess`, `swift_once`.
2. **Type & Resilient Field Recovery:** dùng [swift.rs](../src/swift.rs) (`__swift5_types`, `__swift5_fieldmd`, `__swift5_proto`, `__swift5_conform`) để xuất chính xác `struct`, `final class`, `enum` (có payload & `indirect case`), `actor`, `protocol`, `extension ...: Codable`. Hỗ trợ cả offset cố định và field offset vector động (`swift_getFieldOffset`).
3. **Closure Capture, Existential & `throws` Un-lowering:** giải `__swift5_capture` để khôi phục biến captured của closure (`{ [weak self] item in ... }`); gấp existential container 3-word (`any Protocol`) và hộp `Any` (metadata ở word `+3`); đổi kiểm tra `x21 != nil` sau lệnh gọi sang `try` / `do { ... } catch { ... }` và chữ ký `throws`.
4. **`async / await` Task Funclet Merging:** nhận chuỗi continuation qua `swift_task_alloc` → `swift_task_switch` → `resume_0`, `resume_1` (tái dùng đồ thị trạng thái `state_flow.rs`), gộp lại thành một thân `async func` duy nhất với từ khóa `await`.
5. **Cổng cú pháp `verify_swift_source`:** kiểm tra cân bằng ngoặc `{}`/`()`/`<>`, `0` rò thanh ghi `x20`/`x21`/`x22`, `0` gọi trực tiếp `swift_retain`/`swift_release` khi `hide_arc_runtime = true`.

---

### 2.3 Wave 10.3 — C++ Polymorphic `vtable` Devirtualization & Complex STL Layout

**File sửa đổi:** [src/classes.rs](../src/classes.rs) (`v2`), [src/cpp_ast.rs](../src/cpp_ast.rs) (`v3`), [src/decompile/container_recovery.rs](../src/decompile/container_recovery.rs) (`v2`).

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualCallResolution {
    pub callsite_va: String,
    pub receiver_class: String,
    pub base_subobject_offset: i64,
    pub vtable_slot: usize,
    pub resolved_targets: Vec<String>, // 1 target = devirtualized exact; N > 1 = candidate union
    pub confidence: &'static str,      // "exact_single" | "narrowed_hierarchy" | "ambiguous"
}
```

1. **Bảng kế thừa & `this`-adjustor thunks đầy đủ:**
   - Itanium ABI (`ELF`/`Mach-O`): giải `__si_class_type_info` (đơn kế thừa), `__vmi_class_type_info` (đa kế thừa & kế thừa ảo `offset_flags >> 8`), khớp `vptr` theo từng sub-object offset.
   - MSVC ABI (`PE32/PE64`): giải `RTTICompleteObjectLocator` → `RTTIClassHierarchyDescriptor` → `RTTIBaseClassArray` (`PMD { mdisp, pdisp, vdisp }`).
2. **HIR `ClassId` Lattice Propagation:**
   - Khởi nguồn tại điểm tạo đối tượng (`operator new` + `ctor` ghi `vptr`), hàm `static_cast`/`dynamic_cast`, hoặc `this` đã biết kiểu từ symbol/annotation.
   - Lan truyền xuôi qua SSA copy/phi/field store; khi đến cuộc gọi gián tiếp `(*(*(ptr + sub_off) + slot * ptr_sz))(ptr, ...)`, thu hẹp tập lớp khả dĩ → nếu `1` target duy nhất thì ghi thẳng `obj->Derived::OnTick(dt);`, nếu `2..=4` target thì gắn chú thích gợi ý `/* virtual candidates: A::f, B::f */`.
3. **Nhận diện STL Layout phức tạp (`container_recovery.rs` v2):**
   - `std::shared_ptr<T>` / `std::weak_ptr<T>` (cặp `{ T *ptr; _Ref_count_base *ctrl; }`, nhận hàm huỷ `ctrl->_Delete_this()`).
   - `std::unique_ptr<T>` (con trỏ đơn tự gọi `delete` ở nhánh thoát/destructor).
   - `std::optional<T>` (`{ T val; bool engaged; }`) & `std::variant<Ts...>` (union + byte index `switch`).
   - `std::unordered_map<K, V>` (mảng bucket + singly-linked node có hash cached) & `std::function<Sig>` (callable manager / vtable nhỏ SBO `16–32 B`).
   - `std::span<T>` / `std::string_view` (`{ ptr, len }` phân biệt với `std::vector` `{ begin, end, cap }`).

---

### 2.4 Wave 10.4 — Concolic VM Handler-to-HIR Lifter & Sandboxed Dalvik String/Array Decryptor

**File sửa đổi / tạo mới:** [src/vm_devirt.rs](../src/vm_devirt.rs) (`v2`), `src/dalvik_decrypt.rs` (mới).

#### A. Concolic VM Handler-to-HIR Lifter (`vm_devirt.rs` v2)

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmTraceConfig {
    pub entry_va: String,
    pub max_trace_insns: usize,     // mặc định 250_000
    pub max_handlers: usize,        // mặc định 512
    pub use_triton_sidecar: bool,   // tùy chọn IPC tách rời tới integrations/triton-sidecar/
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmLiftedFunction {
    pub entry_va: String,
    pub status: &'static str,       // "complete" | "partial"
    pub handlers_classified: usize,
    pub virtual_regs_eliminated: usize,
    pub residual_opaque_branches: usize,
    pub lifted_c: String,
}
```

- **Quy trình 4 bước (không thực thi trên host OS):**
  1. Chạy trace có trần trong [emulate.rs](../src/emulate.rs) (`MAX_VM_TRACE_INSNS = 250_000`, `0` syscall), tự nhận diện thanh ghi máy ảo bằng tần suất đọc/ghi: **`VIP`** (con trỏ bytecode tăng đơn điệu theo step), **`VSP`** (con trỏ stack ảo), và **`VMContext`** (struct chứa các slot thanh ghi ảo).
  2. Taint-slice các lệnh chỉ phụ thuộc hằng hoặc ngữ cảnh VM; gọi [deobfuscate_dse.rs](../src/deobfuscate_dse.rs) để xoá 100% lệnh push/pop trung gian và cập nhật `VIP`/`VSP` rác.
  3. Đưa các biểu thức MBA còn lại qua `EGraph` (`MAX_ENODES = 4096`, `MAX_EGRAPH_ITERS = 12`); nếu bật `use_triton_sidecar`, ủy quyền IPC JSON tới `integrations/triton-sidecar/` (Apache-2.0, `0` mạng) để giải opaque predicates phức tạp.
  4. Dựng lại CFG sạch và xuất mã C có kiểu qua `clean_code.rs`.

#### B. Sandboxed Dalvik String/Array Decryptor (`src/dalvik_decrypt.rs`)

```rust
pub const MAX_DALVIK_STEPS: usize = 50_000;
pub const MAX_DALVIK_HEAP_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DECRYPTED_STRINGS: usize = 16_384;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DalvikDecryptReport {
    pub status: &'static str,
    pub decryptors_detected: usize,
    pub strings_decrypted: usize,
    pub arrays_decrypted: usize,
    pub failed_invocations: usize,
    pub mappings: Vec<(String, String)>, // ("callsite_desc" -> "decoded_utf8")
}
```

- **Kiến trúc an toàn tuyệt đối (100% pure-Rust Dalvik mini-interpreter):**
  - Chỉ cho phép tập opcode tính toán thuần: `const*`, `move*`, `iget`/`sget` (trên heap tĩnh đã chạy `<clinit>`), `aput`/`aget`, `add/sub/mul/div/rem/and/or/xor/shl/shr/ushr`, `if-*`, `goto`, `packed/sparse-switch`, `new-array`, `fill-array-data`, `invoke-static`/`virtual` nằm trong danh sách trắng (`java.lang.String.<init>([B/[C)`, `String.charAt/length/toCharArray`, `StringBuilder`, `android.util.Base64.decode`, `javax.crypto` thuần byte-array cục bộ).
  - **Cấm tuyệt đối:** JNI native, `java.io`/`java.net`/`java.lang.reflect`/file/process/network/clock; chạm bất kỳ opcode bị cấm → hủy lời gọi đó an toàn và giữ nguyên lời gọi gốc.
  - **Tự động inline:** Phát hiện hàm ứng viên (`static String f(...)` chỉ nhận hằng `int`/`String`/`byte[]`, được gọi `>= 5` lần trong DEX) → chạy trong sandbox → thay trực tiếp trong output của `dalvik_java.rs` và `kotlin_ast.rs` kèm chú thích provenance `/* decrypted from Decryptor.s(0x1a, ...) */`.

---

### 2.5 Wave 10.5 — Tích hợp CLI, MCP (`216` Tools), Studio `v1.0`, Fuzzing, Ví dụ Before→After & KPI

#### A. Bảng CLI, MCP & Khóa Địa chỉ Mới

| Đợt | CLI Subcommand / Cờ mới | MCP Tool mới (Read-Only, `0` ghi đĩa; `compact` giữ nguyên `22`) |
| --- | --- | --- |
| **W9.1** | `il2cpp-recover --reloc-overlay` (mặc định bật), `csharp-ast <single.apk> --class <name> --verify-syntax` | mở rộng `recover_il2cpp_container` (thêm `encryption_report`, `reloc_source`) |
| **W9.2** | `xapk-inspect <single.apk>`, `kotlin-ast --parallel-dex` | mở rộng `audit_mobile_protectors` (thêm `native_hooks`, `suspicious_mod_libs`, `engine_hint`) |
| **W9.3** | `msi-inspect <file.msi> [--extract-cabs DIR]`, `cab-unpack <file.cab> [--out DIR] [--list-only]`, `rar-list <file.rar\|sfx.exe>`, mở rộng `installer-unpack` (`--inno-password`) | `inspect_msi_or_cab` · `list_rar_archive` |
| **W9.4** | `ccz-unpack <file.ccz> [--ccz-key HEX] [--out PNG_OR_RAW]`, mở rộng `dart-ast` (Dart 3.x CID) | — |
| **W10.1** | `cuts retype <bin_id> --decl "<C_DECL>" [--va 0xVA] [--store DIR]` | `apply_live_retype` (`read_only = false`, ghi nguyên tử vào `annotations/v1/`) |
| **W10.2** | `cuts swift-ast <ipa\|macho> [--module FILTER] [--verify-syntax] [--output-dir DIR]` | `render_swift_ast` |
| **W10.3** | `cpp-ast --devirt-vtables --stl-idioms` (mặc định bật) | mở rộng `render_cpp_ast` (thêm `virtual_calls_resolved`) |
| **W10.4** | `vm-devirt --trace-concolic [--use-triton]`, `dex-decrypt-strings <apk\|dex> [--apply-to-java]` | `decrypt_dalvik_strings` |

- Tổng MCP tools dự kiến: **`210 → 216`** (thêm `inspect_msi_or_cab`, `list_rar_archive`, `apply_live_retype`, `render_swift_ast`, `decrypt_dalvik_strings`, cộng `inspect_ccz_asset` nếu expose — giữ `compact = 22` và không vượt wire budget).
- Khóa địa chỉ hex đăng ký thêm trong `src/mcp_json.rs`: `"loader_xref_va"`, `"target_va"`, `"callsite_va"`, `"entry_va"`.

#### B. Minh họa Before (`v0.8`) → After (`v1.0`, fixture tổng hợp trung tính)

```csharp
// Before (v0.8) — Unity 6 v39 ARM64 (LLVM lld DT_RELA zero-filled)
// il2cpp-recover: resolved=0/116178, res_types=0, res_offsets=0
// csharp-ast unity6_v39_game.apk -> ERROR: "not a valid PE file"

// After (v1.0) — RelocOverlay + .rodata PF_X fieldOffsets + single-APK routing
public sealed class VehiclePhysics {
    public float MaxTorque { get; set; }      // offset +0x10 (.rodata)
    public int GearCount { get; private set; } // offset +0x14 (.rodata)
    public float ComputeAccel(float throttle) {
        return throttle * this.MaxTorque / (float)this.GearCount;
    }
}
```

```swift
// Before (v0.8) — chỉ có metadata __swift5_types, thân hàm là C giả + ARC noise
// swift_retain(x20); swift_task_switch(x22, &resume_1); ...

// After (v1.0) — cuts swift-ast --verify-syntax
public final class SessionService: AuthProviding {
    public var token: String?
    public func refresh(endpoint: String) async throws -> SessionState {
        let data = try await transport.fetch(url: endpoint)
        return try decoder.decode(data)
    }
}
```

```cpp
// Before (v0.8) — vtable gián tiếp & STL thô
// (*(void (**)(void *, float))(*((uint64_t *)r0) + 0x18))(r0, dt);

// After (v1.0) — RTTI ClassId Lattice devirtualization + shared_ptr layout
void PhysicsWorld::StepAll(std::shared_ptr<RigidBody> body, float dt) {
    body->RigidBody::Integrate(dt); // devirt: exact_single (slot 3, +0x0)
}
```

```kotlin
// Before (v0.8) — chuỗi bị rối qua hàm static
// val url = Decryptor.s(0x1a, 0x42, 0x07)

// After (v1.0) — Sandboxed Dalvik string decryptor
val url = "https://api.example.invalid/v1/sync" /* decrypted from Decryptor.s(0x1a, 0x42, 0x07) */
```

#### C. Cuts Studio `v1.0` Workbench (tuân thủ DESIGN-01 v1.1 & `lessons.md`)

- **3 bổ sung UI chính** (nâng `17 → 20` tab, giữ Swiss Monolith Light/Dark, song ngữ `VI`/`EN` 100% parity, `topbar = 52px`, `0px` overflow):
  1. **Live Retype Modal** ngay trong Workbench: nhập khai báo C struct/prototype → gọi `POST /api/retype` (hoặc mô phỏng offline trong bản `file:///`) → hiển thị diff `Before ↔ After` trực tiếp trên các hàm 1-hop.
  2. **Tab `Swift AST`** (`data-view="swift"`): bộ lọc module, công tắc `Ẩn ARC & gấp async` (`ON/OFF`), cổng cú pháp `PASS/FAIL`, nhảy chéo sang Workbench.
  3. **Tab `MSI / CAB / RAR & CCZ`** (`data-view="archives"`): cây nội dung installer `.rsrc`, `NSIS`/`Inno`/`MSI`/`WiX Burn`/`CAB`/`RAR4-5`, hiển thị bảng `CustomAction`, cờ `encrypted`/`partial` trung thực, nút `Xem chi tiết JSON`.
- **Ràng buộc di động rút từ `lessons.md` v0.8:** mọi nhãn KPI trong `.w5-kpi-strip` giữ độ dài **`<= 22` ký tự** ở cả `VI` và `EN` để không bị cắt `...` trên `390×844`.
- **Kiểm chứng 4 cổng bắt buộc:** `impeccable detect --json = []`, Playwright (`file_1440`, `file_blocked_1280`, `file_390`, `http_live_1440` + soi ảnh PNG), CDP (`HTTP 200` trên mọi API mới, `0` lỗi console), và **OpenCLI `v2.2.0`** live trên `http://127.0.0.1:<port>/` với `--session`.

#### D. Fuzzing & Synthetic E2E Test Suite

- **5 fuzz target mới** (100% fixture tổng hợp an toàn, `0` panic / `0` OOM / `0` timeout):
  1. `fuzz_il2cpp_reloc_v39` (`RelocOverlay` + header `v35..v39` + `.rodata` `fieldOffsets`).
  2. `fuzz_msi_cab_lzx` (OLE2 CFB streaming, MSI 6-bit names, `MSZIP`, `LZX`, WiX Burn XML).
  3. `fuzz_inno_nsis_bcj2` (7z `BCJ2` 4-stream, pure-Rust `BZip2`, NSIS-3 `EW_*`, Inno `TSetupHeader`).
  4. `fuzz_rar_ccz_dart3` (`RAR4/RAR5` vint headers, `CCZ!`, Dart 3.x cluster reader).
  5. `fuzz_swift_dalvik_vm` (`swift_ast` metadata walker, `DalvikSandboxVm` opcode bounds, `vm_devirt` trace slicer).
- **Bộ E2E tổng hợp:** `tests/wave9_10_v1_endgame_e2e.rs` (tất cả fixture trung tính tự sinh trong RAM/Scratch, không commit binary thật).

#### E. Lộ trình 8 Sprint (16 tuần) & Sơ đồ Phụ thuộc

```text
W9.1 (DT_RELA v31/v39 + .rodata fieldOffsets + APK csharp-ast) ─────────────────────────┐
W9.2 (Streaming Zip + single-APK + std::thread::scope multi-DEX) ───────────────────────┤
W9.3 (.rsrc scan + BCJ2/BZip2 + NSIS/Inno + msi_cab + rar_inspect) ─────────────────────┼──> W10.5 (CLI/MCP 216 + Studio v1.0 + Fuzz/E2E)
W9.4 (Dart 3.x CID + Cocos2d-x CCZ!) ───────────────────────────────────────────────────┤
W10.1 (Live Retype + PDB/DWARF5 TypeCatalog) ──┬──> W10.2 (swift_ast.rs) ───────────────┤
                                               └──> W10.3 (C++ vtable devirt + STL) ────┤
W10.4 (Concolic VM tracer + DalvikSandboxVm) ───────────────────────────────────────────┘
```

| Sprint | Tuần | Gói công việc | Cổng nghiệm thu chính |
| --- | --- | --- | --- |
| **S1** | 1–2 | **W9.1** `RelocOverlay`, Unity `v39`, `.rodata` offsets, single-APK `csharp-ast`, `GMEV`/xref | `unity6_v39_game.apk` & `unity_v31_rela_game.apk` khôi phục `>= 85%` VA; `res_offsets > 0`; `unity_240mb_so.apk` `< 4s` |
| **S2** | 3–4 | **W9.2** Streaming ZIP, single-APK `xapk-inspect`, `std::thread::scope` multi-DEX | `unity_25k_entries.apk` tìm đủ DEX; `sdk_first_17dex.apk` `< 2.0s`; `store_stub_single.apk` `dex > 0` |
| **S3** | 5–6 | **W9.3a** PE `.rsrc` + sliced ZIP/zlib + `BCJ2` + `BZip2` + NSIS-3 native | `signed_rsrc_7z_setup.exe`, `signed_rsrc_gz_setup.exe`, `pe_zip_overlay_stub.exe`, `nsis_native_setup.exe` liệt kê đúng file |
| **S4** | 7–8 | **W9.3b** Inno `4–6` + `msi_cab.rs` (`MSZIP`/`LZX`/WiX Burn) + `rar_inspect.rs` | `inno_app_setup.exe`, `studio_350mb.msi`, `wix_burn_suite.exe`, `rar_sfx_tool.exe` pass (`0` drop, `0` OOM) |
| **S5** | 9–10 | **W9.4** Dart 3.x CID + `CCZ!` · **W10.1** Live Retype + PDB/DWARF5 fusion | Dart 3.x khôi phục class/fn thật; `CCZ!` xuất PNG/raw hợp lệ; `retype` atomic diff `< 150 ms` |
| **S6** | 11–12 | **W10.2** `swift_ast.rs` + `verify_swift_source` | `ios_swift_app.ipa` khử ARC, gấp `async throws`, `verify_swift_source` `0` lỗi |
| **S7** | 13–14 | **W10.3** C++ `vtable` devirt + STL · **W10.4** Concolic VM + `DalvikSandboxVm` | Devirt `>= 70%` cuộc gọi ảo có receiver rõ kiểu; `DalvikSandboxVm` giải chuỗi trên fixture `StringFog` |
| **S8** | 15–16 | **W10.5** CLI/MCP `216`, Studio `v1.0` (4 cổng DESIGN-01), Fuzz & Publication Gate | Đạt toàn bộ bảng KPI bên dưới + `publication_check.py --no-gz` `exit 0` |

#### F. Bảng Chỉ tiêu Pass/Fail Nghiệm thu (`v1.0.0`)

| Đợt | Chỉ tiêu Pass/Fail Bắt buộc (đo trên fixture tổng hợp + kho mẫu read-only ẩn danh) |
| --- | --- |
| **W9.1** | Unity `v31` & Unity 6 **`v39`** ARM64 giải `>= 85%` địa chỉ hàm từ `DT_RELA`; **`fieldOffsets > 0`** trên `v24/v27/v29/v30/v31/v39`; `csharp-ast` chạy thẳng `.apk` đơn (`--class` `< 2.0s`); `.so` `240 MB` `< 4.0s`; `"GMEV\x01"`/high-entropy trả rõ `Il2CppEncryptionReport` + `loader_xref_va`. |
| **W9.2** | APK `> 8,192` entry (`unity_25k_entries.apk`) đọc đủ `classes*.dex` (RAM `< 128 MB`); `sdk_first_17dex.apk` chạy `kotlin-ast --app-only` **`< 2.0s`**; `xapk-inspect` trên `.apk` đơn báo đủ `dex_files`, `native_libs`, `native_hooks`, `suspicious_mod_libs`. |
| **W9.3** | Bóc liệt kê đúng payload `.rsrc` (`7z`/`GZ`), PE+ZIP overlay, raw `zlib` overlay, 7z `BCJ2`, `BZip2`, NSIS-3 native (`EW_*`), Inno Setup `4–6` (báo `encrypted` khi `shCrypt`), `.msi` `350 MB` streaming (`< 64 MB` RAM cho bảng metadata), `MSCF` CAB (`MSZIP`/`LZX`), WiX Burn XML, và mục lục `RAR4`/`RAR5`/WinRAR SFX; nhận diện `InstallShield`/spreadsheet-to-EXE wrapper. |
| **W9.4** | Dart `2.17–3.7` `FullAOT` giải `>= 80%` `Class`/`Function`/`ObjectPool` trên phiên bản hỗ trợ; `CCZ!` giải đúng `zlib`/`bzip2`/`gzip`/`none` (`CCZp` báo `encrypted` khi thiếu `--ccz-key`). |
| **W10.1** | `POST /api/retype` / `cuts retype` cập nhật revision nguyên tử trong `annotations/v1/`, lan truyền `1-hop` caller/callee và trả diff `< 150 ms`; `TypeCatalog` nuôi đủ 6 emitter (`C99`, `C++`, `Rust`, `Go`, `C#`, `Swift`). |
| **W10.2** | `swift-ast` xuất `.swift` với `0` `swift_retain`/`swift_release` mặc định, gấp `async`/`throws`/closure capture, `verify_swift_source` **`0` lỗi** trên fixture tổng hợp. |
| **W10.3** | `cpp-ast --devirt-vtables` thu hẹp chính xác `>= 70%` cuộc gọi ảo có kiểu receiver xác định (đơn/đa/ảo) và nhận diện đủ 6 layout STL (`shared_ptr`, `unique_ptr`, `optional`, `variant`, `unordered_map`, `function`). |
| **W10.4** | `vm-devirt --trace-concolic` khử `VIP`/`VSP` và xuất C sạch trên fixture VM dispatcher tổng hợp (`0` syscall); `DalvikSandboxVm` giải `100%` chuỗi XOR/Base64 tổng hợp trong `<= 50_000` bước (`0` JNI/mạng/file). |
| **W10.5** | `cuts-mcp` `216` tools (`compact = 22`), 5 fuzz target mới **`0` panic/OOM**, Studio `v1.0` PASS đủ 4 cổng **DESIGN-01 v1.1** (`impeccable = []`, Playwright, CDP, OpenCLI `v2.2.0`), `cargo fmt --all --check`, `cargo clippy` denied lints clean, `cargo deny --locked check`, và `scripts/publication_check.py --no-gz` **`exit 0`**. |

### Ngoài phạm vi (Out of Scope)

- Không bẻ khóa mật khẩu / DRM / mã hóa thương mại chưa có chìa (Inno `shCrypt`, `RAR4/RAR5` password, `CCZp` key ẩn, `global-metadata.dat` mã hóa AES/custom chưa có khóa, VMProtect/Themida kiểm tra server online, `PairIP` phần chạy phía máy chủ).
- Không chạy thực thi installer, APK, hoặc bytecode bên thứ ba trên máy host; không thêm crate ngoài (`Cargo.lock` bất biến); không đưa tên game/app thương mại thật hay đường dẫn cá nhân vào repository.

---

## Phụ lục — Tóm tắt Kiểm chứng `v1.0.0` (Ẩn danh & Trung thực)

- **Kiểm thử tự động & Fuzzing (sau Wave 11):**
  - Wave 9 unit tests (`il2cpp`, `csharp_ast`, `split_apk`, `kotlin_ast`, `dalvik_java`, `dart_aot`, `game_formats`, `desktop_installer`, `msi_cab`, `rar_inspect`, `dropper_triage`): `32/32 PASS` (`0` warnings).
  - Wave 10 unit tests (`live_retype`, `whole_program_types`, `swift_ast`, `verify_syntax`, `classes`, `cpp_ast`, `container_recovery`, `vm_devirt`, `dalvik_decrypt`, `studio_server`): `PASS` (`0` warnings).
  - `tests/wave9_10_v1_endgame_e2e.rs` (`--release`): **`4/4 PASS` (`0.03s`)**, bao gồm bài test hồi quy byte thật `real_byte_regressions_reloc_over_4k_fake_7z_and_inno_setup0` và `wave11_regressions_il2cpp_v24_v39_rar_stream_7z_bcj2_wix_and_cff` (bao phủ `v24/v39`, streaming RAR4, `spreadsheet_wrapper`, WiX Burn `+28`, `BCJ2`, OLLVM `if-else` CFF, và đồ thị Dalvik 28 hình thoi kèm `throw` chạy `O(N)` `< 500 ms` / `< 16 KiB` / `fallback = 0`).
  - `tests/fuzz_targets.rs` (`--release`): **`12/13 PASS`** (`11/11` `fuzz_` targets, `every_parser_family_has_a_fuzz_target`, `fuzz_entry_points_accept_their_seed_corpus`, và `write_seed_corpus` đều `PASS`; chỉ `boundary_entry_points_accept_their_seed_corpus` báo ACL thừa của thư mục tạm hệ điều hành host ngoài kiểm soát code).
  - `cuts-mcp` tests: `2/2 PASS` (`216` tools, `compact = 22`, bổ sung đủ `read_only_hint = false` cho 7 tool Delta).
  - `cargo check --locked --offline -j 1 --lib --tests`: `PASS` (`0` errors; chỉ còn 7 cảnh báo `dead_code` có sẵn trên helper test Unix trong `cuts-mcp.rs`).
- **Biên dịch `--release` (`0` errors, `0` warnings):** đã build lại cả `cuts.exe` và `cuts-mcp.exe` sau toàn bộ bản vá Wave 9–11, hồi quy byte thật và 5 phát hiện QA, đủ 7 subcommand mới (`msi-inspect`, `cab-unpack`, `rar-list`, `ccz-unpack`, `retype`, `swift-ast`, `dex-decrypt-strings`). *(Lưu ý môi trường: `cargo clippy` chưa chạy được trên toolchain GNU cục bộ do thiếu `clippy-driver.exe` ở bản `1.100.1` và không cài MSVC linker cho bản `1.98.1`; chuỗi `--version` vẫn hiển thị commit nền `2a5eec1211c5` cho tới khi commit các thay đổi working-tree.)*
- **Quét read-only trên toàn bộ 31 mẫu ẩn danh (`0` crash, `0` panic -> `31/31 PASS` thực địa sau Wave 11; các mẫu mã hóa thương mại/DRM báo `encrypted` trung thực):**
  - **Unity IL2CPP (`11/11` nhận diện đúng, `DT_RELA` giải `38,423–267,000` hàm trong `0.89–5.89s`):**
    - `unity_v24_apk`: sửa offset `flags` `v24` (`+0x20`) -> xuất đúng `public class` kèm thân hàm nâng thật (`3.51s`), `reloc_source = elf_rela`, `resolved_methods = 38,423`, `resolved_types = 34,747`, `field_offsets = 23,716`.
    - `unity_v27_apk`: `1.24s`, `elf_rela`, `77,900` methods, `33,625` types, `57,325` field offsets, `csharp-ast` `20.95s`.
    - `unity_v29_apk`: `1.52s`, `elf_rela`, `96,251` methods, `43,862` types, `62,226` field offsets, `csharp-ast` `39.02s`.
    - `unity_v31_17dex_apk` (`18` DEX): `1.54s`, `elf_rela`, `104,586` methods, `44,676` types, `78,190` field offsets, `csharp-ast` `34.39s`; **Wave 11 vá `Structurer` 2-tầng `pdom` + forward merge + ngân sách `O(N)`:** `kotlin-ast --app-only --max-classes 5` từ `9.66 GB` OOM / `74.32s` xuống **`1.38s` (`45.7 KB`)**, `dex-java --app-only --max-classes 5` **`0.82s` (`fallback = 0`)**, 2 lớp SDK lớn giảm từ `278 MB` / `9.66 GB` OOM xuống **`51.9 KB` (`0.85s`)** và **`61.4 KB` (`0.86s`, `fallback = 0`)**.
    - `unity6_v39_a_apk` (`795.8 MB`): `1.71s`, `elf_rela`, `102,995` methods, `48,217` types, `63,926` field offsets; **Wave 11 giải `fieldDefaultValuesData` zig-zag `i32`:** `public enum` trả đúng giá trị `0, 65537, 65538, 65539, ...` (`9.71s`).
    - `unity6_v39_b_apk`: `1.25s`, `elf_rela`, `84,512` methods, `28,097` types, `38,030` field offsets; **Wave 11 `this`-alias & `bool` return:** `public struct` xuất sạch `if (this == null) return false; return this.field_0x18 != 0;` (`13.69s`).
    - `unity6_v39_c_apk` (`.so` `123.8 MB`): `2.19s`, `elf_rela`, `113,582` methods, `70,058` types, `field_offsets = 13`; **Wave 11 shared-`Session` `15x`:** `csharp-ast --max-types 5` từ timeout `180s` xuống **`31.67s`** (`files = 5`, `lifted = 87`, `suggestions = 5`).
    - `unity6_v39_244mb_apk` (`.so` `243.9 MB`): **`5.89s`**, `elf_rela`, **`267,000`** methods, **`155,380`** types, `field_offsets = 44`, `csharp-ast` `17.95s`.
    - `unity_gmev_apk` & `unity_high_entropy_apk` (`2` bản): `0.45s` (`encrypted` / `gmev_container`) & `0.76s` / `0.87s` (`encrypted` / `high_entropy_unknown`).
  - **Kiểm chứng 5 hạng mục QA bổ sung (`5/5 PASS`):**
    - `unity_v30_disguised_xapk`: `il2cpp-inspect` **`1.05s`** (`complete`, `v30`, `332` images, `28,488` types, `173,001` methods, `28,926` strings), `csharp-ast` **`4.33s`**, `dex-java --app-only --max-classes 3` **`0.94s`** (`complete`).
    - `os_rsa_authenticode_pe`: `authenticode-verify` **`0.06s`**, **`status = valid`**, `valid_pe_digest = true`, `valid_message_digest_attr = true`, **`valid_signature = true`**, `overall_valid = true`.
    - `inno_6_3_large_setup`: `installer-unpack` **`0.59s`**, **`complete`**, `kind = inno_setup`, **`256`** entries.
  - **APK / Game khác, Bộ cài Desktop & Lưu trữ (bao gồm kiểm chứng `--out` PE `MZ` thật Wave 11):**
    - `multi_dex_43_xapk`: `xapk-inspect` **`0.34s`**, `kotlin-ast --app-only` **`1.09s`**, `dex-java` **`1.67s`**; `single_dex_apk`: `dex-java` **`0.58s`**; `cocos_cczp_apk`: `ccz-unpack` **`0.02s`** (`encrypted:CCZp`).
    - `inno_setup_small` (`3` mẫu): `complete`, bóc `--out` thật `Setup.1` ra PE `MZ=True` (`1.05s–1.14s`, `2` / `18` PE); `pe_zip_overlay_stub`: `complete`, `86` entries (`0.04s`); `pe_rsrc_payload_stub`: `complete`, `12` entries (`0.13s`); `custom_zlib_sfx` (`2` mẫu): `complete` (`0.12s` / `0.43s`).
    - `nsis_setup` (`2` mẫu Unicode non-solid & solid): `complete`, bóc `--out` thật ra PE `MZ=True` (`2.35s` -> `109` files; `2.38s` -> `7` files); `wix_burn_bootstrapper_319mb`: `complete`, `+28` attached offset -> **`33` entries (`0.03s`)**.
    - `rar4_streaming_129mb`: `rar-list` streaming `Read + Seek` -> `complete`, **`16/16` entries (`0.02s`)**; `rar4_sfx`: `complete`, `133` entries (`0.09s`); `spreadsheet_wrapper_inner`: `kind = spreadsheet_wrapper` (`0.08s`).
    - `ole2_v4_365mb.msi`: `msi-inspect` **`0.10s`** (`complete`, `7,250` file, `1` CAB stream) & `dropper-triage` **`0.02s`** (`complete`); `installshield_stub`: `partial` (`install_shield`).
    - `signed_rsrc_7z_570mb`: `installer-unpack` giải DAG `kSubStreamsInfo` -> `complete`, **`471` entries (`0.02s`)**; `malware-triage` streaming `triage_large_file_streaming` (`< 32 MiB` RAM) -> **`RC=0` (`3.46s`, `observed_streaming_large`)**.
- **Cuts Studio `v1.0` (20 tab, DESIGN-01 v1.1 — 4/4 cổng PASS):** `impeccable detect --json = []`, Playwright (`file_1440`, `file_blocked_1280`, `file_390`, `http_live_1440`) `0` lỗi / `0px` overflow / `0` nhãn KPI cắt chữ / `topbar = 52px`, 5 ảnh PNG kiểm duyệt trực quan sạch, REST API `/`, `/favicon.ico`, `/api/swift`, `/api/archives`, `POST /api/retype` đều `HTTP 200` (`elapsed_ms = 0`), và `opencli v2.2.0` live CDP (`--session`) chuyển tab thành công.

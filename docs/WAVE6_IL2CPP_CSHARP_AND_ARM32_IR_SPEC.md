# Đặc tả Kỹ thuật Đợt 6 (Wave 6) — C# IL2CPP Viết Tay, Giải Bảng `Il2CppMetadataRegistration` & Hoàn Thiện IR ARM32 / Thumb-2 / VFP

> **Dự án:** Cuts Anything (`v0.5.0 → v0.6.0`, Rust Edition 2024, MSRV `1.98`, `unsafe_code = "deny"`, `Apache-2.0`)  
> **Trạng thái:** Implemented & Verified (**v0.8.0 — Spec v2.6**)  
> **Tài liệu liên kết:** [WAVE9_10_V1_ENDGAME_MASTER_SPEC.md](WAVE9_10_V1_ENDGAME_MASTER_SPEC.md) (`v3.0 — Wave 9 + Wave 10 tiếp nối lên v1.0.0`) · [WAVE7_8_DESKTOP_AND_MOBILE_SUPERAPPS_SPEC.md](WAVE7_8_DESKTOP_AND_MOBILE_SUPERAPPS_SPEC.md) (`v2.8 — Wave 7 + Wave 8 tiếp nối`) · [DEEP_LANGUAGE_RECONSTRUCTION_SPEC.md](DEEP_LANGUAGE_RECONSTRUCTION_SPEC.md) (`v3.0`) · [WAVE5_REALWORLD_GAME_AND_NATIVE_HIR_SPEC.md](WAVE5_REALWORLD_GAME_AND_NATIVE_HIR_SPEC.md) (`v2.5`) · [TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md](TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md) (`v2.4`) · [CUTS_PRO_DISTILLATION_SPEC.md](CUTS_PRO_DISTILLATION_SPEC.md) · [DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md](DEV_HANDOFF_CTI_AND_MALWARE_SUITE.md) · [MALWARE_ANALYSIS_TIER1_SPEC.md](MALWARE_ANALYSIS_TIER1_SPEC.md)  
> **Ràng buộc bất biến:** `0` `unsafe` mới · `0` kết nối mạng trong `cuts` core · `0` thêm crate ngoài (`Cargo.lock` giữ nguyên) · `scripts/publication_check.py --no-gz` phải **PASS (`exit 0`)**.

---

## 0. Bằng chứng Thực nghiệm (5 Điểm mù Gốc trên ARMv7 Unity `2022.3`)

Sau Wave 5, `9/10` hạng mục trên `sample_game.xapk` (*game puzzle Unity `2022.3`, ARMv7 `armeabi-v7a`, `246.3 MB`*) đã đạt **100%**. Kiểm thử sâu `cuts csharp-ast` trên `GameLogic.Controller.dll` lộ rõ **5 điểm nghẽn gốc**:

| ID | Vị trí | Hiện tượng & Nguyên nhân gốc (Verified) | Tác động |
| --- | --- | --- | --- |
| **G1** | [il2cpp.rs](../src/il2cpp.rs#L94-L103) · [csharp_ast.rs](../src/csharp_ast.rs#L2562-L2625) | `Il2CppTypeRecord` thiếu `flags` (`INTERFACE=0x20`, `ABSTRACT=0x80`, `SEALED=0x100`), `interfaces`, `properties`, `enum` constants và bảng `Il2CppMetadataRegistration.types`. `decompile_unity_il2cpp` gán cứng `public class`, `public object`, tham số `object`, trả về `long`/`void`. | `IGameResumeController` biến thành `class`; mất 100% kiểu dữ liệu thật. |
| **G2** | [csharp_ast.rs](../src/csharp_ast.rs#L2736-L2745) · [L2786](../src/csharp_ast.rs#L2786) | `translate_il2cpp_c_to_csharp_body` thiếu `fieldOffsets` thật (đang đoán `(fi + 2) * 8` cho 64-bit), thiếu `"arm_r0"` trong `this_reg`, và không khớp `*(uint32_t*)(arm_r0 + 8)` → bị line `2786` (`contains("*(")`) biến thành comment. | Getter/setter chỉ còn `// return *(uint32_t*)(arm_r0 + 8);`. |
| **G3** | [csharp_ast.rs](../src/csharp_ast.rs#L2729) · [L2748](../src/csharp_ast.rs#L2748) · [L2777](../src/csharp_ast.rs#L2777) | `.lines().skip(1)` chỉ bỏ dòng `// assumes:`, để lọt chữ ký C có dấu chấm `int Class.Method(int arm_r0, int arm_r1) {`; chưa ánh xạ `arm_r1..r3`/`x1..x7`/`rdx..r9` sang tên tham số; chưa ẩn helper runtime IL2CPP; vòng lặp quét `150k+` entry `va_to_cs_method` mỗi dòng (`O(N*M)`). | Sót header C lồng nhau, tên thanh ghi thô, lọc `--class` chậm (`~45s`). |
| **G4** | [csharp_ast.rs](../src/csharp_ast.rs#L2566-L2638) | Chưa gộp cặp `_Prop_k__BackingField` + `get_Prop`/`set_Prop` thành auto-property; chưa giải `Il2CppMethodSpec` & `metadataUsages` (chuỗi/kiểu/method generic). | Mã `.cs` phình dài, mất ý nghĩa generic (`List<T>`) & chuỗi nội bộ. |
| **G5** | [arm32_ir.rs](../src/arm32_ir.rs#L118) · [L190](../src/arm32_ir.rs#L190) · [L279](../src/arm32_ir.rs#L279) | Các lệnh Thumb-2/ARMv7 phổ biến (`movw`+`movt`, `ldrd`/`strd`, `ubfx`/`sbfx`/`bfi`, `mla`/`umull`/`sdiv`, VFP `vldr`/`vstr`/`vmov`/`vadd.f32`/`vmul.f32`/`vcmp`+`vmrs`/`vcvt`, khối `IT` nhiều slot) rơi về `__opaque("ARM32 scalar effect is unsupported", memory)`. | Đứt mạch biến stack `unknown_arm_r13_*` trong hàm gameplay dài. |

---

## 1. Wave 6.1 — Bộ Giải `Il2CppMetadataRegistration` (`src/il2cpp.rs` v4)

Đọc theo mảnh qua `read_segment_bytes()` (từ Wave 5, tránh giới hạn `4096 B`) trên `.data.rel.ro`/`.data` của ELF32/ELF64/PE64/Mach-O:

1. **Định vị `Il2CppMetadataRegistration`:** quét cặp bất biến cấu trúc `fieldOffsetsCount == meta.types.len()` và `typeDefinitionsSizesCount == meta.types.len()` (kiểm chứng con trỏ trỏ tới vùng mapped hợp lệ).
2. **Giải bảng `Il2CppType`:** đọc union `data` + `attrs: u16` + `type_enum: u8` (`Il2CppTypeEnum`, `byref`, `valuetype`):
   - Primitive: `void`, `bool`, `sbyte`/`byte`/`short`/`ushort`/`int`/`uint`/`long`/`ulong`, `char`, `float`, `double`, `string`, `object`, `IntPtr`.
   - Composite: `CLASS`/`VALUETYPE` (`TypeDefinitionIndex`), `SZARRAY` (`T[]`), `GENERICINST` (`Il2CppGenericClass → Il2CppGenericInst` → `List<T>`, `Dictionary<K, V>`), `VAR`/`MVAR` (`T0`, `M0`).
3. **Bổ sung trường metadata (`Il2CppTypeRecord` / `MethodRecord`):**
   - `fieldOffsets: Vec<Vec<u32>>` chính xác theo từng `TypeDefinitionIndex` (hỗ trợ cả struct/boxing offset `-8`/`-16`).
   - `flags: u32`, `interfaces: Vec<String>`, `properties: Vec<Il2CppPropertyRecord>` (chỉ số `getter`/`setter`), `default_values` (hằng `enum`/`const`).
   - `MethodRecord`: `flags: u16`, `return_type: String`, `param_types: Vec<String>`, cộng bảng `metadataUsages` (`StringLiteral`, `Il2CppClass*`, `MethodInfo*`, `MethodSpec`).
4. **Fuzzing:** mở rộng seed corpus / thêm `fuzz_il2cpp_metadata_reg` (`0` panic, giới hạn `MAX_TYPES`/`MAX_GENERIC_DEPTH = 8`).

---

## 2. Wave 6.2 — Bộ Nâng C# IL2CPP Viết Tay (`src/csharp_ast.rs` v3 & `src/verify_syntax.rs`)

1. **Chuẩn hóa khai báo kiểu & Auto-Property:**
   - Xuất đúng `public interface`, `public enum` (kèm giá trị hằng đặt tên), `public struct`, `public abstract class`, `public sealed class`, `base : Iface1, Iface2`.
   - Tự gấp `<Prop>k__BackingField` (hoặc `_Prop_k__BackingField`) + getter/setter đơn giản thành `public T Prop { get; set; }` hoặc `{ get; private set; }` (bỏ hàm `get_`/`set_` rời).
2. **`translate_il2cpp_c_to_csharp_body` v2:**
   - **Cắt sạch header C lồng nhau:** bỏ toàn bộ dòng comment đầu + chữ ký C bên ngoài kể cả khi tên symbol chứa dấu `.` hoặc `::` (và dòng đóng `}` khớp cặp).
   - **Ánh xạ `this.<FieldName>` bằng `fieldOffsets` thật:** hỗ trợ cả `arm_r0`, `x0`, `rcx`, `rdi`, `arg0` (method instance), khớp cả offset thập phân lẫn hex `*(T*)(this_reg + 8)` / `*(T*)(this_reg + 0x10)` → `this.ExtraItemCount`; hỗ trợ **chuỗi truy cập** `this._gridModel.Width` khi kiểu trường trung gian đã giải từ `Il2CppType`.
   - **Ánh xạ thanh ghi ABI → tham số có kiểu:** `arm_r1..r3` (`arm_r0..r3` cho `static`), `x1..x7`/`w1..w7`, `rdx`/`r8`/`r9` → tên tham số từ metadata.
   - **Lookup `sub_<hex>(` `O(1)` & khử boilerplate:** thay vòng lặp `O(N*M)` bằng quét token 1 lượt tra `HashMap<u64, String>` (`< 50 ms`); ẩn helper init metadata & nhánh throw null-check; chuyển `0`/`1` trên kiểu `bool` → `false`/`true`, `0` trên kiểu tham chiếu → `null`.
3. **Cổng kiểm chứng cú pháp C# nội bộ (`src/verify_syntax.rs`):** bổ sung cờ `--verify-syntax` trên `cuts csharp-ast` kiểm cân bằng ngoặc `{}`/`()`, `0` chữ ký C lồng nhau, `0` thanh ghi thô (`arm_r*`, `unknown_arm_*`, `unknown_nzcv_*`) và cấu trúc khai báo member hợp lệ.

---

## 3. Wave 6.3 — Hoàn thiện IR ARM32 / Thumb-2 & VFP Float

Mở rộng [arm32_ir.rs](../src/arm32_ir.rs), `src/arm32_vfp_ir.rs`, `src/arm32_bit_ir.rs`, `src/arm32_memory_ir.rs` (giữ `0` `unsafe`):

- **Hằng số 32-bit & Nhân/Chia:** ghép cặp `movw rd, #imm16` + `movt rd, #imm16` (kể cả không liền kề trong cùng basic block khi nửa kia chưa bị ghi đè); nâng `mla`, `mls`, `smull`, `umull`, `smmul`, `sdiv`, `udiv`.
- **Bộ nhớ kép & Bitfield:** nâng `ldrd`/`strd` (Thumb-2 & A32, gồm pre/post-index và `sp`-relative để giữ mạch `arm_r13`), `ubfx`, `sbfx`, `bfi`, `bfc`, `clz`, `rbit`, `rev`, `rev16`.
- **VFPv3/v4 (`s0..s31`, `d0..d31`):** nâng `vldr`, `vstr`, `vpush`/`vpop`, `vmov` (core ↔ VFP & immediate), `vadd`, `vsub`, `vmul`, `vdiv`, `vneg`, `vabs`, `vsqrt`, `vcvt` (`f32 ↔ f64`, `f32/f64 ↔ i32/u32`), `vcmp`/`vcmpe` + chuyển cờ `vmrs APSR_nzcv, FPSCR` vào `Arm32Condition`.
- **Khối Thumb-2 `IT` đa slot (`ITT`, `ITE`, `ITTE`, `ITTTT`):** hạ mọi lệnh nhớ & ALU/flag có điều kiện bên trong khối `IT` thành IR `Effect` có guard thay vì `partial_thumb_it` opaque.

---

## 4. Wave 6.4 — Minh họa Before → After, Tích hợp & KPI Nghiệm thu

### Before (`v0.5`) → After (`v0.6`, fixture tổng hợp trung tính)

```csharp
// Before (v0.5)
public class ExtraItemConfigData {
    public object _ExtraItemCount_k__BackingField; // IL2CPP field token 0x0400089f
    public long get_ExtraItemCount() {
        // return *(uint32_t*)(arm_r0 + 8);
    }
    public void GetRoot(object _bb) {
        void ExtraItemConfigData.GetRoot(int arm_r0, int arm_r1) {
        __opaque("ARM32 scalar effect is unsupported", memory);
    }
}

// After (v0.6)
public sealed class ExtraItemConfigData {
    public int ExtraItemCount { get; set; }
    public bool IsReady { get; private set; }
    public static ExtraItemConfigData GetRoot(ByteBuffer _bb) {
        return GetRootAs(_bb, new ExtraItemConfigData());
    }
}
```

### Tích hợp CLI / MCP / Studio `v0.6`

- **CLI:** `cuts csharp-ast <PATH> [--verify-syntax] [--fold-properties]`, `cuts il2cpp-recover <PATH> [--with-types]`.
- **MCP & Studio:** mở rộng `render_csharp_ast` (read-only) & khung xem **C# Inspector** trong Studio Workbench `v0.6` (song ngữ VI/EN, Sáng/Tối, kiểm chứng **DESIGN-01 v1.1**).

### Thứ tự Triển khai & Chỉ tiêu Pass/Fail Bắt buộc

```text
Wave 6.1 (Il2CppMetadataRegistration + Il2CppType + fieldOffsets) ──┬──> Wave 6.2 (Hand-written C# AST + --verify-syntax)
Wave 6.3 (ARM32/Thumb-2 + VFP + multi-slot IT IR) ──────────────────┴──> Wave 6.4 (CLI/MCP + Studio v0.6 + E2E Gate)
```

| Đợt | Chỉ tiêu Pass/Fail Bắt buộc (đo trên `sample_game.xapk` `246 MB` ARMv7 + fixture tổng hợp) |
| --- | --- |
| **6.1** | Giải được `>= 95%` kiểu `Il2CppType` của field/param/return (không rơi về `object`) và `100%` `fieldOffsets` trên toàn bộ `28,488` types; `fuzz_il2cpp_metadata_reg` `0` panic. |
| **6.2** | `cuts csharp-ast sample_game.xapk --verify-syntax` xuất đúng `interface`/`enum`/`struct`/`class`, gấp `>= 90%` `*k__BackingField` thành `{ get; set; }`, **`0`** header C lồng nhau, **`0`** thanh ghi `arm_r0..arm_r15` trong `.cs`, tốc độ `--class` nhanh **`>= 20×`** (`< 3s`). |
| **6.3** | Trên assembly gameplay của `libil2cpp.so` ARMv7: giảm **`>= 80%`** `__opaque("ARM32 scalar effect is unsupported")` & `"Thumb IT predicated ..."`, giảm **`>= 85%`** `unknown_arm_r13_*`. |
| **6.4** | Studio `v0.6` PASS đủ 4 cổng **DESIGN-01 v1.1** (`impeccable = []`, Playwright, CDP, OpenCLI `v2.2.0`); `cargo test` `0` cảnh báo; `scripts/publication_check.py --no-gz` **`exit 0`**. |

### Ngoài phạm vi (Out of Scope)
- Không tái tạo bình luận, tên biến cục bộ nội bộ hàm đã bị stripped hoàn toàn, hoặc giải mã logic bảo vệ phía máy chủ.
- Không thêm crate ngoài vào `Cargo.toml`/`Cargo.lock`; không đưa binary/tên game thương mại thật vào git repo (chỉ dùng fixture synthetic trung tính).

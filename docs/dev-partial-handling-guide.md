# Hướng dẫn Kỹ thuật cho Dev: Cơ chế `[partial]` trên ARM64, Giới hạn Strict Soundness & Lộ trình Xử lý Tiếp (Batch 24–26+)

Tài liệu này dành cho kỹ sư phát triển **Cuts Anything** (`cuts`), giải thích tường tận:
1. Tại sao bộ dịch ngược chủ động giữ trạng thái `partial` dưới nguyên tắc **Strict Soundness** (Hướng 1).
2. Nơi mã nguồn quyết định `[complete]` / `[partial]` và cách truy vấn mã lý do nội bộ bằng CLI.
3. Những gì **Batch 24** và **Batch 25** đã giải quyết (đưa tập kiểm chuẩn 45 thư viện `.so` Android ARM64 từ `86.01%` lên **`92.11% complete`**, giảm `partial` từ `30,205` xuống **`17,025`**, giữ **`0 failed`**).
4. Phân rã chính xác **`17,025` hàm `partial` còn lại**: phần nào **vẫn giải quyết hợp lệ được ở Batch 26+** và phần nào là **giới hạn thông tin nhị phân**.
5. Đặc tả chi tiết từng hạng mục cài đặt cho đội ngũ dev xử lý tiếp, kèm quy trình kiểm thử và build trên máy RAM 16 GB.

---

## 1. Triết lý Thiết kế & Tiến trình Giảm `partial` (Batch 23 -> Batch 25)

Trong `cuts`, trạng thái `partial` **không phải lỗi giải mã tổng thể**, mà là cờ trung thực báo hiệu ít nhất một hiệu ứng, kiểu trả về, đối số, hoặc cạnh điều khiển của hàm chưa được chứng minh đầy đủ ở độ tin cậy mặc định. `cuts` phân biệt rạch ròi hai trục:

- **Giả định gọi hàm thông thường (`IssueKind::InferredCallAbi`):** được ghi vào dòng `// assumes: ...` và đối tượng `confidence`, nhưng hàm **vẫn giữ `complete`** ([src/decompile/emit_text.rs](../src/decompile/emit_text.rs), [src/decompile/pipeline.rs](../src/decompile/pipeline.rs)).
- **Thiếu sót chưa chứng minh được (`Unknown`):** chỉ cần tồn tại 1 mục trong `Decompilation::unknowns`, hàm bị hạ xuống `DecompilationStatus::Partial` ([src/decompile.rs](../src/decompile.rs)).

Số liệu đo thực tế toàn bộ tập kiểm chuẩn **45 thư viện Android ARM64 (`.so`)** (`215,878` hàm, tổng dung lượng `88.21 MB`, chạy đầy đủ `sweep + symbols + C++ RTTI/AST + verify-build + PQC + SAR diagnose`):

| Mốc nâng cấp | Thư viện OK | Tổng số hàm | `complete` | `partial` | `failed` | Lời gọi JNI (`env->`/`vm->`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Bản gốc trước nâng cấp (`v0`) | 44/45 | 215,674 | 169,024 (78.37%) | 46,650 (21.63%) | 0 | 0 |
| Mốc `v6` (`caa7490`) | 45/45 | 215,878 | 185,421 (85.89%) | 30,457 (14.11%) | 0 | 827 |
| Mốc `Batch 23` | 45/45 | 215,878 | 185,673 (86.01%) | 30,205 (13.99%) | 0 | 11,022 |
| Mốc `Batch 24` | 45/45 | 215,878 | 197,646 (91.55%) | 18,232 (8.45%) | 0 | 11,017 |
| **Hiện tại (`Batch 25`)** | **45/45** | **215,878** | **198,853 (92.11%)** | **17,025 (7.89%)** | **0** | **11,024** |

- Riêng **Batch 25** nâng thêm **+1,207 hàm `complete`** (`-1,207 partial`) thuần túy bằng suy diễn chứng minh chặt (*strict soundness*), hoàn toàn không dùng heuristic đoán mò.

---

## 2. Cơ chế Nội bộ Gắn cờ `[partial]` & Cách Chẩn đoán Đúng Lý do Gốc

> **Lưu ý quan trọng cho dev:** Tệp `.c` xuất ra chỉ ghi `// ==== 0x... [partial] ====`, **không in chuỗi lý do của `unknowns`** ra comment. Vì vậy, muốn biết một hàm bị `partial` vì nguyên nhân nào, **không đoán từ `.c`** mà phải đọc từ API/CLI chẩn đoán nội bộ.

### 2.1. Các điểm kích hoạt `Decompilation::unknown(...)`
1. **Khởi tạo & hạ trạng thái:** `Decompilation::unknown(&mut self, address, reason)` trong [src/decompile.rs](../src/decompile.rs) tự động chuyển `Complete -> Partial` và đẩy `Unknown { address, reason }` vào danh sách (tối đa `MAX_UNKNOWNS`).
2. **Bốn nguồn chính trong structured emitter** ([src/decompile/emit_text.rs](../src/decompile/emit_text.rs)):
   - `function.issues` (trừ `IssueKind::InferredCallAbi`), được ánh xạ thành chuỗi thông báo bởi `issue_reason(kind)` trong [src/decompile/listing.rs](../src/decompile/listing.rs):
     - `IssueKind::FloatReturnNotRendered` -> `"floating-point return value is not rendered"`
     - `IssueKind::FloatCallArgumentNotRendered` -> `"floating-point call argument is not rendered"`
     - `IssueKind::UnmodeledInstruction` -> `"instruction is not modeled; its results are unknown"`
     - `IssueKind::UnresolvedContinuation` -> `"block continuation is unresolved"`
     - `IssueKind::SourcePartial` -> `"source IR coverage is partial"`
     - `IssueKind::MissingSuccessor` -> `"an edge leaves the recovered blocks"`
   - `Terminator::IndirectJump` chưa chuyển thành switch xác định (`!switched`), hoặc `Terminator::Switch` chưa cấu trúc được.
   - `stats.live_unknowns > 0` -> `"<N> unknown values are read"` (giá trị chưa mô hình hóa bị đọc thật sự trong thân hàm).
   - `limited == true` -> `"pseudocode output limit reached"`.
3. **Thứ tự tham số hỗn hợp GPR + FPR không xác định** ([src/decompile/pipeline.rs](../src/decompile/pipeline.rs)):
   - Khi `mixed_parameters` là `true` (`summary.mixed_parameter_classes()`) và không lấy được danh sách lớp `Integer`/`Float` rõ ràng từ prototype, `itanium_sig::ordered_entry_parameters`, `jni_registered_method`, hoặc `jni::unoverloaded_jni_param_classes`, `pipeline.rs` phát thêm `"the order between integer and floating-point parameters is not determined by the registers the body reads"`.

### 2.2. Lệnh CLI chẩn đoán nhanh một hàm hoặc toàn bộ thư viện `.so`

```sh
# 1. Xem chẩn đoán cho một hàm cụ thể (thay địa chỉ 0x... tùy mục tiêu)
cuts decompile --store ./tmp_store ./target.so 0x1e30 --detail full

# 2. Quét toàn thư viện vào store cục bộ rồi lấy ARTIFACT_ID / DIAGNOSTICS
cuts sweep-prepare --store ./tmp_store ./target.so
cuts sweep-run --store ./tmp_store --all <BINARY_ID> <SWEEP_ID>
cuts sweep-page --store ./tmp_store --offset 0 --limit 100 <BINARY_ID> <SWEEP_ID>
cuts read-decompilation-diagnostics --store ./tmp_store <BINARY_ID> 0x1e30 <ARTIFACT_ID>
```

> **Mẹo trên Windows:** Sử dụng một thư mục `--store` tách biệt cho mỗi lần kiểm tra và dọn bằng cơ chế hỗ trợ đường dẫn dài khi xóa (`\\?\...` trong Python hoặc `robocopy` mirror thư mục rỗng; xem thêm [huong-dan-su-dung.md](huong-dan-su-dung.md)).

---

## 3. Tóm tắt Kiến trúc Đã Hoàn thành ở Batch 24 & Batch 25 (Bất biến cần giữ)

Mọi thay đổi ngữ nghĩa ở Batch 24–25 đều được khóa sau cờ profile (`profile.has_use_types()` / `profile.has_home_spills()`) để không làm nhiễu profile thô hoặc ABI Windows khác (`MicrosoftX64`):

1. **Lưu bền dữ liệu liên hàm trong Store ([src/decomp_store.rs](../src/decomp_store.rs)):**
   - `callee_log` ghi và nạp ổn định 7 bản đồ `use_types`: `raw_names`, `raw_slot_names`, `float_bounds`, `float_voids`, `void_lifecycles`, `pure_float_arities`, `jni_methods`. Nếu thêm dữ liệu liên hàm mới ở Batch 26+, cần duy trì tương thích phiên bản và giải mã an toàn trong `callee_log`.
2. **Prologue `va_start`, trả về số nguyên cụ thể, `sret` `x8` và copy SIMD 128-bit ([src/decompile/xmm_results.rs](../src/decompile/xmm_results.rs)):**
   - `aarch64_va_segments` và `aarch64_entry_variadic_spill` nhận diện nạp `__vr_offs` 32-bit bằng `movn` + `movk` (`is_movk_vr_offs_or`), alias frame lớn `add xN, sp, #imm` (`read_frame_alias` / `update_frame_aliases`), và lấy giao MUST-hold qua các nhánh kiểm tra sớm/có điều kiện trước `va_start`.
   - `aapcs64_concrete_int_return` / `returned_int_expr` và `aarch64_x8_sret_buffer` miễn trừ `FloatReturnNotRendered` khi mọi nhánh thoát chắc chắn trả về giá trị nguyên cụ thể hoặc ghi struct trả về vào con trỏ đệm `x8` (`sret`).
   - `ir_only_128bit_simd_scratch` / `ir_value_reads_scalar_fp` miễn trừ hàm chỉ mượn thanh ghi SIMD `q0..q7` làm bộ đệm copy bộ nhớ/khởi tạo zero 128-bit mà không tính toán dấu chấm động vô hướng.
   - Kết nối `callees.float_returns_nothing(function.entry, convention)` cùng nhánh `ENTRY` thuần túy không chạm FPR.
3. **Siết lan truyền tham số float tại điểm gọi ([src/decompile/calls.rs](../src/decompile/calls.rs)):**
   - `call_can_return_float` và `ordered_float_held` thay cho kiểm tra lỏng khi thu thập tham số float AAPCS64/SysV trong `collect_set_float_args`, ngăn `Op::Phi(LiveIn, CallResult)` và kết quả `CallResult` từ hàm không trả float (như `free`, `operator delete`, getter số nguyên) làm rò rỉ tham số float giả `v0..v7`. (Giữ nguyên `float_held` cho `MicrosoftX64`.)
4. **Bộ phân tích Itanium C++ & chữ ký JNI mở rộng ([src/decompile/itanium_sig.rs](../src/decompile/itanium_sig.rs), [src/decompile/library_types/jni.rs](../src/decompile/library_types/jni.rs), [src/decompile/pipeline.rs](../src/decompile/pipeline.rs)):**
   - `ItaniumParser` có bảng substitution chuẩn (`S_`, `S<base36>_`, `St`, inline namespace `__ndk1`/`__1`/`__cxx11`), danh sách trắng container `std::` không phải HFA (`string`, `vector`, `shared_ptr`, `unique_ptr`, v.v., loại trừ chặt `complex`, `pair`, `tuple`, `array`, `optional`, `variant`), `has_non_float_return`, và `variadic_fixed_zero_floats`.
   - `jni.rs` tra cứu phương thức `_JNIEnv` / `_JavaVM` trong `JNI_NATIVE_INTERFACE` / `JNI_INVOKE_INTERFACE` (kể cả hậu tố `z` varargs), nhận diện setter `void` SWIG JNI (`is_swig_jni_void_setter`), và suy luận lớp tham số JNI chưa overload (`unoverloaded_jni_param_classes`) làm fallback trong `pipeline.rs`.
5. **Tóm tắt liên hàm Callee/Caller & ẩn save `d8..d15` ([src/decompile/return_uses.rs](../src/decompile/return_uses.rs), [src/decompile/callee_reads.rs](../src/decompile/callee_reads.rs), [src/decompile/emit.rs](../src/decompile/emit.rs)):**
   - `CallerIndex::aarch64_callers_ignore_float` mở rộng quét lên `1..=4096` điểm gọi trực tiếp (khi hàm chưa lộ địa chỉ `taken` và không có jump trực tiếp ngoài biên) để xác nhận caller không đọc kết quả float theo `A64_LIVE_FLOAT`.
   - `summarize_callee_float` dùng cache gắn `IR_SCHEMA_VERSION` chấp nhận `AnalysisStatus::Complete | AnalysisStatus::Partial` (thay cho nhánh `Opaque` cũ dễ hụt thông tin), theo dõi copy/zero-init SIMD 128-bit đã tiêu thụ và nhánh nhảy đuôi ngoài hàm.
   - `hide_saves` trong `emit.rs` ẩn cặp save/restore `d8..d15` của AAPCS64 (`Op::Extract { lo: 0, v: LiveIn }`) dưới `home_spills` mà không nới rộng `preserves_register`.
6. **Bộ test hồi quy chuẩn:** [system_float_values_tests.rs](../src/decompile/system_float_values_tests.rs), [batch24_partial_reduction_e2e.rs](../tests/batch24_partial_reduction_e2e.rs), [batch25_sound_partial_reduction_e2e.rs](../tests/batch25_sound_partial_reduction_e2e.rs).

---

## 4. Phân rã Chính xác `17,025` Hàm `partial` Còn lại (Batch 25)

Thống kê trên kết quả kiểm thử toàn bộ 45 thư viện cho thấy:
- **2 thư viện đặc biệt có giới hạn nhị phân rõ ràng:**
  - Thư viện ELF bị cắt cụt vật lý trên đĩa (`truncated`): **`145`** hàm `partial` (`90/235` complete, `38.30%`).
  - Thư viện dùng máy ảo điều khiển (`VM` / `obfuscated`, `14` hàm obfuscated được đánh dấu): **`172`** hàm `partial` (`230/402` complete, `57.21%`).

Khi truy vấn trực tiếp `cuts read-decompilation-diagnostics` trên **9 thư viện đại diện** đủ mọi miền (JNI, `libc++_shared`, codec hình ảnh/video, xử lý màu, thư viện DSP `fftw3`, NPU adapter, VM, ELF cụt — tổng mẫu **`1,061` hàm `partial`**), 100% lý do gốc phân bố như sau (một hàm có thể mang >1 lý do):

| Mã chẩn đoán gốc (`unknowns.reason`) | Số hàm / `1,061` mẫu | Khả năng xử lý tiếp theo Strict Soundness |
| --- | ---: | --- |
| `floating-point return value is not rendered` | **402** | **Nhóm A — Xử lý tiếp được** (render giá trị trả về `v0`/HFA ra mã C) |
| `the order between integer and floating-point parameters is not determined by the registers the body reads` | **219** | **Hỗn hợp A + B** (một phần ở **A3/A4** xử lý được; hàm bị strip hoàn toàn thuộc **Nhóm B**) |
| `floating-point call argument is not rendered` | **194** | **Nhóm A — Xử lý tiếp được** (render `v0..v7` ở điểm gọi phù hợp với callee) |
| `block continuation is unresolved` | **189** | Chủ yếu **Nhóm B** (chiếm `156/172` ở thư viện VM `br xN`; phần nhỏ ở thư viện thường cần mở rộng bảng nhảy) |
| `N unknown values are read` | **129** | Chủ yếu là hệ quả của ELF cụt (`100/145`) hoặc lệnh chưa mô hình |
| `source IR coverage is partial` | **89** | Chủ yếu ở ELF cụt (`83/145`) và `1` hàm biên/lệnh đặc thù mỗi thư viện |
| `an edge leaves the recovered blocks` | **80** | **Nhóm B** (`80/145` nằm ở ELF cụt, nhánh trỏ ra ngoài vùng byte còn lại) |
| `instruction is not modeled; its results are unknown` / `instruction writes the same state twice` | **10** | **Nhóm A5 — Xử lý tiếp được** (bổ sung từng opcode hiếm) |

```mermaid
flowchart TD
    Root["17,025 hàm partial còn lại (7.89%)"] --> GroupA["Nhóm A: Vẫn giải quyết hợp lệ (Sound-Solvable) — Backlog Batch 26+"]
    Root --> GroupB["Nhóm B: Giới hạn thông tin nhị phân — Giữ partial mặc định"]

    GroupA --> A1["A1. Render trực tiếp return v0 / SIMD (402/1061 mẫu)"]
    GroupA --> A2["A2. Render trực tiếp call args v0..v7 (194/1061 mẫu)"]
    GroupA --> A3["A3. Prologue va_start 64-bit packed & copy 128-bit"]
    GroupA --> A4["A4. Itanium ABI cho non-trivial structs (C++ stdlib)"]
    GroupA --> A5["A5. Số ít opcode NEON / hệ thống còn thiếu (10/1061 mẫu)"]

    GroupB --> B1["B1. Hàm strip (sub_*) nhận hỗn hợp x0.. + v0.. mơ hồ thứ tự"]
    GroupB --> B2["B2. VM dispatcher br xN phụ thuộc runtime"]
    GroupB --> B3["B3. ELF bị cắt cụt vật lý (missing bytes)"]
```

---

## 5. Đặc tả Kỹ thuật cho Dev Xử lý Tiếp — Backlog Batch 26+ (Nhóm A)

Dưới đây là 5 đầu việc ưu tiên theo **tác động giảm `partial` thực tế từ cao xuống thấp**, đều giữ vững chuẩn **Strict Soundness** và `0 failed`.

### A1. Render trực tiếp giá trị trả về Float/SIMD ra mã C (`IssueKind::FloatReturnNotRendered`)
- **Mục tiêu:** Khử nhóm lớn nhất (`402/1,061` hàm `partial` trong mẫu, đặc biệt áp đảo ở thư viện DSP/FFT và video codec), thay thế lời gọi placeholder `__result_v0()` + cờ `FloatReturnNotRendered` bằng biểu thức trả về thật (`float` / `double` / vector 128-bit).
- **Tệp liên quan:** [src/decompile/xmm_results.rs](../src/decompile/xmm_results.rs), [src/decompile/ssa_build.rs](../src/decompile/ssa_build.rs), [src/decompile/emit_text.rs](../src/decompile/emit_text.rs).
- **Hướng cài đặt:**
  1. Trong đường dẫn AAPCS64 khi `profile.has_use_types()` bật, nếu mọi nhánh `Return` của hàm tính toán thực sự trên `v0` (và không thỏa các quy tắc miễn trừ vô hướng/copy-scratch đã có), kiểm tra xem hàm có đồng thời mang giá trị trả về số nguyên mới `x0` hay không.
  2. Khi hàm trả về đơn giá trị FP/SIMD (`s0`/`d0`/`q0` không kèm trả về nguyên độc lập), gắn SSA live của `v0` tại các điểm `Return` làm biểu thức trả về cho chữ ký và dòng `return <expr>;` (lưu ý bảo toàn lane/độ rộng đọc thực tế: 32-bit `float`, 64-bit `double`, hoặc 128-bit vector).
  3. Mở rộng cho kiểu trả về Itanium/prototype dạng **HFA** (tối đa `v0..v3`) nếu lớp kiểu trả về xác định số thanh ghi trả về chính xác.
- **Bẫy cần tránh (Soundness trap):** Tuyệt đối **không** ghi đè `return x0;` khi `v0` chỉ là thanh ghi tính toán trung gian (scratch) bị clobber trước khi trả về con trỏ/`int`/status code trong `x0`. Chỉ chuyển đổi sang trả về `v0` khi `x0` không mang giá trị trả về nguyên chưa được miễn trừ, hoặc khi prototype/Itanium/caller-liveness chứng minh hàm trả về float.

### A2. Render trực tiếp đối số Float/SIMD tại điểm gọi (`IssueKind::FloatCallArgumentNotRendered`)
- **Mục tiêu:** Khử nhóm `194/1,061` hàm trong mẫu (rất cao ở các thư viện xử lý màu và codec), chuyển các lời gọi đang gắn `FloatCallArgumentNotRendered` thành lời gọi có đủ đối số `v0..v7` trên mã giả C.
- **Tệp liên quan:** [src/decompile/calls.rs](../src/decompile/calls.rs), [src/decompile/callee_reads.rs](../src/decompile/callee_reads.rs), [src/classes.rs](../src/classes.rs).
- **Hướng cài đặt:**
  1. Với **callee trực tiếp có `StoredReads` / `BodyReads` đầy đủ** (`AnalysisStatus::Complete`): mở rộng `StoredReads` (hoặc `BodyReads`) lưu mặt nạ cặp bit chính xác cho tham số nguyên/float (`gpr_live_in_mask`, `fpr_live_in_mask`) thay vì chỉ lưu cận trên `float_bounds` (`0..=8`).
  2. Tại điểm gọi trực tiếp trong `calls.rs`, khi `ordered_float_held(function, arg, callees) == Held::Set` cho đúng prefix `v0..v{k-1}` mà callee đọc làm đầu vào (hoặc callee chỉ có tham số FPR thuần / thứ tự tham số đã xác định từ prototype / Itanium / JNI), phát đủ đối số float (`RecoveredArg`) đó vào `RecoveredCall` thay vì phát `FloatCallArgumentNotRendered`.
  3. Với **lời gọi ảo qua vtable C++** đã được `classes.rs` / `raw_slot_name` phân giải tên mangled: trích xuất thứ tự lớp tham số `ItaniumParser` cho phương thức ảo để cung cấp chữ ký tham số cho `calls.rs` (hiện mới dùng `float_upper_bound` chứ chưa nối đủ thứ tự từng slot tham số lúc emit).
- **Bẫy cần tránh:** Nếu điểm gọi chỉ nạp `v1` hoặc bỏ qua thứ tự khi chưa có thứ tự xen kẽ `GPR+FPR` cho hàm nội bộ không rõ prototype, phải giữ `FloatCallArgumentNotRendered` để không gán nhầm thứ tự đối số trong chữ ký C.

### A3. Nhận diện Prologue `va_start` Gói Hằng 64-bit & Chép Struct `va_list` 128-bit
- **Mục tiêu:** Khử ngay các hàm vararg hợp lệ như `_JNIEnv::CallObjectMethod` (`0x1e30` — hàm `partial` **duy nhất còn lại** của `libMtlabSign`!) và nhiều wrapper vararg tương tự trong hệ thống.
- **Hiện tượng đã xác minh:** Clang tối ưu hóa việc khởi tạo cặp 32-bit `(__gr_offs = -40, __vr_offs = -128)` trong `va_list` thành **một phép ghi 64-bit duy nhất** xuống khung tạm rồi sao chép 2 khối 128-bit vào `sp - 0x70`:
  - `*(uint64_t*)(frame_tmp + 0x18) = 0xffffff80ffffffd8` (low 32-bit `0xffffffd8 = -40`, high 32-bit `0xffffff80 = -128`), tiếp theo bởi hai lệnh chép 128-bit `*(uint128_t*)(va_base) = ...; *(uint128_t*)(va_base + 0x10) = ...` trước lời gọi `CallObjectMethodV(..., &va_base)`.
  - Vì `extract_aarch64_save_stores` trong [src/decompile/xmm_results.rs](../src/decompile/xmm_results.rs) mới khớp nạp 32-bit (`__gr_offs` và `__vr_offs` tách riêng qua `movn`/`movk`), nó bỏ sót hằng gộp 64-bit này -> không lọc `x3..x7, v0..v7` ra khỏi tham số của `_JNIEnv::CallObjectMethod` -> vướng lỗi giả `mixed_parameters`.
- **Hướng cài đặt (trong [src/decompile/xmm_results.rs](../src/decompile/xmm_results.rs)):**
  1. Trong `aarch64_va_segments`, khi thấy ghi 64-bit hằng `u64` tại offset `+24` (`0x18`) của một vùng `va_list` (hoặc buffer tạm truyền qua `128-bit` copy sang `va_base`), tách thành `lo32 = val as i32` và `hi32 = (val >> 32) as i32`.
  2. Kiểm tra điều kiện hợp lệ AAPCS64 chặt chẽ: `(-64..=-8).contains(&lo32) && lo32 % 8 == 0` và `(-128..=-16).contains(&hi32) && hi32 % 16 == 0`, đồng thời `lo32` / `hi32` khớp với các cặp thanh ghi spill `x{8+lo32/8}..x7` và `v{8+hi32/16}..v7` đã lưu ngay trong block đầu hàm.
  3. Giữ nguyên phép giao MUST-hold qua các nhánh kiểm tra sớm trước `va_start`.

### A4. Mở rộng `ItaniumParser` cho Kiểu Aggregate Non-Trivial theo Quy tắc AAPCS64
- **Mục tiêu:** Giảm nhóm `the order between integer and floating-point parameters is not determined by the registers the body reads` (`219/1,061` mẫu; rất nhiều trong `libc++_shared`, chiếm `42/82` hàm `partial`).
- **Tệp liên quan:** [src/decompile/itanium_sig.rs](../src/decompile/itanium_sig.rs), [src/decompile/pipeline.rs](../src/decompile/pipeline.rs).
- **Hướng cài đặt:**
  1. Theo chuẩn AAPCS64 cho C++, mọi lớp/struct **non-trivial** (có destructor, copy/move constructor hoặc virtual table — bao gồm toàn bộ các kiểu `std::__ndk1::basic_string`, `vector`, `shared_ptr`, `unique_ptr`, `function`, `locale`, `mutex`, v.v., hay tham số `this` hoặc tham chiếu/con trỏ `P`/`R`/`O`) luôn truyền bằng **1 thanh ghi nguyên (`ParamClass::Integer`)** hoặc con trỏ ngầm, tuyệt đối không phân rã thành HFA qua thanh ghi `v0..v7`.
  2. Mở rộng danh sách kiểm tra an toàn trong `ItaniumParser` cho các nhóm symbol STL/non-HFA đã chứng minh (hàm member nhận `this` + các tham số `std::` chuẩn + số nguyên/con trỏ/vô hướng FP), trả về dãy `Vec<ParamClass>` cho `ordered_entry_parameters` thay vì trả `None` quá dè dặt.
  3. **Bảo toàn soundness:** Tiếp tục giữ `None` (không đoán) với các template struct giá trị nhỏ truyền-by-value chưa biết thành phần trường (`pair<float, ...>`, `tuple<...>`, `complex<...>`, `array<float, N>`, struct người dùng truyền theo giá trị không nằm trong `sret`/reference).

### A5. Hoàn thiện Số ít Lệnh NEON / Hệ thống Còn Thiếu (`IssueKind::UnmodeledInstruction`)
- **Mục tiêu:** Dọn `10/1,061` mẫu còn rơi vào `unmodeled_instruction` / `conflicting_writes`.
- **Tệp liên quan:** [src/aarch64_fp_ir.rs](../src/aarch64_fp_ir.rs), [src/aarch64_simd_ir.rs](../src/aarch64_simd_ir.rs), [src/aarch64_intrinsic.rs](../src/aarch64_intrinsic.rs).
- **Hướng thực hiện:**
  1. Dùng `cuts read-decompilation-diagnostics` lọc các `unknown` có `reason == "instruction is not modeled; its results are unknown"`, lấy đúng `address` hex 4-byte của lệnh.
  2. Mở rộng lifter schema 60 tương ứng và thêm unit test cho từng opcode mới; giữ vững bất biến không viết `unsafe`.

---

## 6. Nhóm B — Giới hạn Thông tin Nhị phân (Không Thể Khử dưới Strict Soundness)

Đội ngũ dev cần thống nhất **không cố ép nhóm sau lên `complete` ở chế độ mặc định**, tránh làm sai ABI hoặc tạo kết quả ảo:

1. **Hàm nội bộ đã strip symbol (`sub_*`) đọc đồng thời cả `x0..` và `v0..` với thứ tự call-site chưa cố định:**
   - Trên ARM64 AAPCS64, `void f(int a, float b)` và `void f(float b, int a)` đọc chính xác hai thanh ghi `x0` và `v0` như nhau. Nếu không có tên symbol mangled, DWARF, hay thông tin call-site phân biệt được thứ tự, việc chọn "đưa toàn bộ `int` trước `float`" chỉ là quy ước suy đoán (*heuristic*), không thể chứng minh đúng.
   - *Nếu cần phục vụ công cụ hạ nguồn (ví dụ `cpp-ast` / `verify-build`):* chỉ nên cài thêm ở chế độ chọn trước tường minh (opt-in CLI/profile flag, kèm nhãn `heuristic` trong `confidence`), không thay đổi hành vi mặc định.
2. **Máy ảo bảo vệ luồng điều khiển (ví dụ `br xN` giải mã bảng nhảy ở runtime trong VM):**
   - `block continuation is unresolved` (`156/172` hàm ở thư viện VM) cần deobfuscator chuyên biệt cho VM hoặc mô phỏng động, nằm ngoài phân tích tĩnh chuẩn của `cuts sweep`.
3. **Tệp ELF bị cắt cụt vật lý trên đĩa (`truncated`):**
   - `an edge leaves the recovered blocks` (`80/145` hàm) và `source IR coverage is partial` (`83/145` hàm) xảy ra do phần code đích thực sự không tồn tại trong file.

---

## 7. Quy trình Kiểm thử, Tối ưu RAM 16 GB & Checklist Trước Khi Push

Mọi thay đổi cho Batch 26+ **bắt buộc** tuân thủ 3 ràng buộc gốc của repo:
- `#![deny(unsafe_code)]` giữ nguyên 100% Pure Safe Rust.
- Không sửa [Cargo.toml](../Cargo.toml) hoặc [Cargo.lock](../Cargo.lock) khi không được yêu cầu; luôn truyền `--locked`.
- Mọi quy tắc suy diễn phụ thuộc ABI/type nâng cao đều đặt sau `profile.has_use_types()` hoặc `profile.has_home_spills()`.

### Lệnh kiểm thử khuyến nghị (an toàn trên máy RAM 16 GB Windows)
> Mặc định `cargo test --lib` biên dịch debug toàn cục (`debug=2` + incremental) có thể vượt 16 GB RAM. Hãy truyền `-j 2` kèm cấu hình giảm debug info cho vòng dev nhanh:

```powershell
# 1. Clippy mục tiêu (0 cảnh báo mới ở file sửa)
cargo clippy -j 4 --locked --lib --test batch24_partial_reduction_e2e --test batch25_sound_partial_reduction_e2e --message-format=short

# 2. Chạy bộ test đơn vị liên quan tầng decompile ARM64/types/emit
$env:CARGO_INCREMENTAL = '0'
cargo test -j 2 --locked --config 'profile.test.debug=0' --config 'profile.test.codegen-units=4' --lib -- callee_log itanium_sig jni system_float_values use_types_tests callee_reads return_uses calls_tests emit_tests condense_layout_tests frame_stack_tests xmm_values_tests

# 3. Build release & chạy kiểm thử E2E end-to-end
cargo build -j 4 --locked --release --bin cuts --bin cuts-mcp
cargo test -j 4 --locked --release --test batch24_partial_reduction_e2e --test batch25_sound_partial_reduction_e2e

# 4. Kiểm tra tài liệu và vệ sinh trước khi commit/push (chạy SAU khi git add các tệp mới)
python scripts/publication_check.py
```

---

## 8. Batch 26 — Ba nguyên nhân gốc đã vá (đo lại trên đủ 45 thư viện)

Batch 26 đi từ số đo, không từ backlog ở mục 5: lấy mẫu lý do `partial` trên 38 thư viện ≤ 3 MB, đọc mã máy của từng nhóm, rồi vá nguyên nhân gốc. Hai chẩn đoán ở mục 4–5 hóa ra chưa đúng và được đính chính bên dưới.

| Mốc | Tổng số hàm | `complete` | `partial` | `failed` |
| --- | ---: | ---: | ---: | ---: |
| Batch 25 | 215,878 | 198,853 (92.11%) | 17,025 (7.89%) | 0 |
| **Batch 26** | **215,878** | **199,784 (92.54%)** | **16,094 (7.46%)** | **0** |

`-931` hàm `partial`, không thư viện nào tăng `partial`, không hàm nào chuyển từ `complete` sang `partial` (so từng hàm trên 38 thư viện ≤ 3 MB: 570 hàm cải thiện, 0 hàm thụt lùi). Riêng `libhiai` `166 -> 14` và `libhiai_ir` `220 -> 27`.

### 8.1. Hàm vararg có stack protector (`src/decompile/xmm_results.rs`)
- **Đính chính mục A3:** `_JNIEnv::CallObjectMethod` (`libMtlabSign` `0x1e30`) không `partial` vì hằng 64-bit gộp `__gr_offs`/`__vr_offs` (bộ nhận diện marker đã chấp nhận dạng này). Nguyên nhân là `mrs x19, tpidr_el0` của stack protector nằm giữa các lệnh lưu `va_start` và lời gọi đầu tiên: `ssa::effect_variables` không có câu trả lời cho `Effect::Aarch64System` (và `ccmp`, `udiv`, `rbit`, atomics, PAC), nên `aarch64_entry_variadic_spill` coi mọi thanh ghi đang giữ là đã bị đọc.
- **Vá:** các phép phân tích `va_start` của AArch64 dùng `aarch64_effect_registers`, tức `effect_variables` rồi đến `ssa_build::effect_access_vars` (truy cập thanh ghi mà pipeline native đã dùng cho các hiệu ứng này). Hiệu ứng không có câu trả lời nào vẫn được coi là đọc/ghi mọi thứ, và nay còn xóa alias khung.
- **Test:** `batch26_packed_va_start_offsets_make_a_jni_vararg_wrapper_complete` (bytes thật của `0x1e30`).

### 8.2. Thứ tự tham số khi thân hàm đọc ít thanh ghi hơn chữ ký (`src/decompile/itanium_sig.rs`, `src/decompile/pipeline.rs`)
- `ordered_entry_parameters` đòi số GPR/FPR thân hàm đọc khớp đúng số tham số khai báo, nên từ chối cả những hàm như `Quaternion::Quaternion(const Vec3&, float)` chỉ đọc `this` và `v0`.
- **Vá:** `itanium_sig::entry_register_order` gán thanh ghi cho từng lớp tham số khai báo (lớp nguyên thứ N là `xN`, lớp float thứ N là `vN`) rồi xếp các thanh ghi thân hàm đọc theo vị trí tham số sở hữu chúng. Tên có thể là hàm thành viên hoặc hàm trong namespace được bố trí theo cả hai cách (có và không có `this`); cách nào thiếu một thanh ghi thân hàm đọc thì bị loại, và chỉ trả lời khi mọi cách còn lại cho cùng một thứ tự. Template, variadic, struct truyền theo giá trị, `C2`/`C3` (có thể có VTT) vẫn trả `None`.
- Vẫn `partial` có chủ đích: `Mat4::createTranslation(float, float, float, Mat4*)` đọc `x0, v0..v2` — là `(v0, v1, v2, x0)` nếu là hàm static, `(x0, v0, v1, v2)` nếu là hàm thành viên; ký hiệu không phân biệt được.

### 8.3. Hàm bọc `abort` không trả về trên AArch64 (`src/unwind_fragments.rs`, `src/image.rs`, `src/analysis.rs`)
- **Đính chính mục 4:** `N unknown values are read` không chỉ đến từ ELF cụt. Ở `libhiai`/`libhiai_ir` (build `-fno-exceptions`) mỗi lỗi `length_error`/`bad_array_new_length` gọi một hàm bọc nhỏ (`bl __libcpp_verbose_abort`). Chứng minh "không trả về" của hàm bọc cần biết không handler nào phủ nó (`NoReturnProof::grounded`), mà `Image::unwind_facts` chỉ đọc `.eh_frame` của x86-64. Lời gọi vì thế vẫn có fallthrough, đồ thị chạy lấn sang hàm kế tiếp và đọc `unknown_x30_*`.
- **Vá:** `unwind_fragments::aarch64_facts` đọc CIE/FDE của AArch64 (cột địa chỉ trả về 30; hệ số dữ liệu `-4` của clang hoặc `-8` của GCC; augmentation `B`, `G`) và trả về các dòng không có LSDA cùng khoảng địa chỉ của mọi dòng. `Image::no_handler_covers` trả lời "không có handler" khi FDE của hàm không có LSDA, hoặc khi mọi dòng của chỉ mục đọc được và không dòng nào phủ địa chỉ đó (không có FDE thì unwinder không tìm được landing pad). Một dòng không đọc được, hoặc chỉ mục không theo thứ tự địa chỉ, thì không có khoảng nào và chỉ còn câu trả lời theo LSDA. Đường x86-64 giữ nguyên.
- **Test:** `aarch64_rows_give_their_ranges_and_the_rows_without_a_handler`.

### 8.4. Việc còn lại, theo số đo sau Batch 26 (mẫu 38 thư viện)
- **Hàm bị nuốt chưa vào chỉ mục:** hàm đứng ngay sau một lời gọi không trả về (ví dụ `libhiai` `0x26768`) trước đây bị gộp vào hàm đứng trước; nay hàm đứng trước dừng đúng chỗ nhưng hàm bị nuốt chưa được sweep phát hiện (tổng số hàm không đổi). Cần thêm ứng viên "địa chỉ sau lời gọi không trả về" vào discovery.
- **Lệnh chưa mô hình (51 vị trí trong mẫu):** `stg` (MTE, một hàm ở khoảng 19 thư viện), `mrs fpcr`/`fpsr`, `fmov` với `Vn.D[1]`, `cmhi`/`ushr` vô hướng, `fcvtzs` vector fixed-point, `st1` một lane.
- **Setter `void f(this, float)` không có caller trong ảnh** và **hàm C không mangled đọc cả `x0` lẫn `v0`**: không có bằng chứng trong nhị phân, giữ `partial`.

---

## 9. Batch 26 (tiếp) — Kiểm thử trên bộ CupCut (155 thư viện `arm64-v8a`)

Bộ thứ hai: 155 thư viện ≤ 3 MB lấy từ `lib.zip` của CupCut (`libcapcut.so` là container Komprese, không sweep trực tiếp). Bộ này có thư viện Rust (`libtt_c2pa_sdk`, `libbdhm_native`), mã GCC và mã dùng machine outliner — các dạng mà bộ 45 thư viện dùng ở các mục trước ít gặp.

| Mốc | Tổng số hàm | `complete` | `partial` | `failed` |
| --- | ---: | ---: | ---: | ---: |
| Batch 25 | 165,710 | 149,495 (90.21%) | 16,215 (9.79%) | 0 |
| Ba bản vá ở mục 8 | 165,710 | 150,211 (90.65%) | 15,499 (9.35%) | 0 |
| Thêm bốn bản vá 9.1–9.4 | 165,710 | 151,464 (91.40%) | 14,246 (8.60%) | 0 |
| **Thêm bản vá 9.6 (dispatch của GCC)** | **165,710** | **151,609 (91.49%)** | **14,101 (8.51%)** | **0** |

So từng hàm với Batch 25: 1,969 hàm cải thiện, 0 hàm thụt lùi, số hàm không đổi. Trên 38 thư viện ≤ 3 MB của bộ cũ, bốn bản vá này đưa `partial` từ `2,926` xuống `2,906` (0 hàm thụt lùi); 7 thư viện lớn của bộ cũ chưa được đo lại với chúng, nên bảng ở mục 8 vẫn là số của ba bản vá đầu.

### 9.1. Chuỗi panic của Rust sâu hơn giới hạn chứng minh (`src/analysis.rs`)
- `libtt_c2pa_sdk` có 3,510 hàm `partial`, trong đó 1,332 hàm đọc `unknown_x30_*`: lời gọi `unwrap_failed`/`panic_fmt` không bị cắt fallthrough nên đồ thị chạy sang hàm kế tiếp. Chứng minh "không trả về" đi từng tầng callee và dừng ở `MAX_NORETURN_DEPTH = 2`, trong khi chuỗi panic của thư viện chuẩn Rust dài hơn.
- **Vá:** `MAX_NORETURN_DEPTH = 8`. Mỗi tầng vẫn áp dụng đúng phép chứng minh cũ; độ sâu chỉ chặn đệ quy. Đo trên `libtt_c2pa_sdk`: độ sâu 2/4/8/12 cho `3,510 / 2,735 / 2,499 / 2,499` hàm `partial`, thời gian sweep không đổi (51–55 giây).

### 9.2. Lệnh chen giữa phép so sánh biên và nhánh của nó (`src/aarch64_jump_table.rs`)
- clang xếp `cmp w9, #0x26; mov w0, #-1; b.hi default`; bộ nhận diện đòi `cmp` đứng ngay trước `b.hi`.
- **Vá:** `separated_compare` chấp nhận tối đa 3 lệnh ở giữa, mỗi lệnh thuộc lớp không bao giờ ghi NZCV (`keeps_flags`) và giữ nguyên thanh ghi được so sánh. Test: `resolves_a_guard_whose_branch_is_separated_from_its_comparison`.

### 9.3. `adrp` và `add` của bảng bị tách rời (`src/aarch64_jump_table.rs`)
- `adrp x9, page; mov w8, w1; add x9, x9, #0xa00`, hoặc một cặp `adrp`/`add` không liên quan nằm sau địa chỉ bảng, làm cả dispatch bị từ chối.
- **Vá:** `Value::Page` theo dõi trang của `adrp` cho tới khi có lệnh ghi thanh ghi đó; `add Xd, Xn, #imm` trên một trang cho địa chỉ bảng. Test: `resolves_a_table_whose_page_and_low_bits_are_separated`.

### 9.4. Dòng "bỏ bớt cảnh báo" làm mất bảng nhảy (`src/analysis.rs`)
- Đồ thị giữ tối đa 128 cảnh báo rồi ghi `additional warnings omitted after limit`. `verified_dispatch` không nhận ra dòng này nên loại mọi bảng nhảy của hàm có nhiều lời gọi gián tiếp (ví dụ hàm JNI lớn gọi qua `JNIEnv`).
- **Vá:** khi mọi cảnh báo bị bỏ đều thuộc loại `verified_dispatch` vốn chấp nhận (lời gọi không trả về, lời gọi/nhánh gián tiếp chưa giải, ngắt), dòng đánh dấu ghi rõ điều đó (`OMITTED_TRANSFER_WARNINGS`) và được chấp nhận; chỉ cần một cảnh báo loại khác bị bỏ là quay về dòng cũ. Test: `omitted_warnings_say_whether_all_of_them_name_transfers`. Trên bộ CupCut bản vá này chỉ đổi một hàm (`libbach-sdk-jni` `0x702c`, nay có `switch`).

### 9.6. Dispatch của GCC: hàng mở rộng trong lệnh `add`, chỉ số là bản sao (`src/aarch64_jump_table.rs`, `src/references.rs`)
- GCC sinh `ldrb w1, [x4, w1, uxtw]; adr x3, base; add x1, x3, w1, sxtb #2; br x1`: hàng được đọc theo đúng độ rộng của nó, có dấu (`sxtb`/`sxth`) hoặc không dấu (`uxtb`/`uxth`), ngay trong lệnh `add`. Nó cũng hay so sánh `w0` rồi lấy chỉ số từ bản sao `mov x20, x0` làm ở khối trước.
- **Vá:** nhận lệnh `ADD Xd, Xbase, Wrow, <ext> #2` với phần mở rộng khớp độ rộng hàng; hàng có dấu mang encoding mới `aarch64_pc_relative_i8_scaled4` / `aarch64_pc_relative_i16_scaled4` (chỉ mục tham chiếu trong `references.rs` đọc được cả hai). `selector_copies` nhận `mov Xd, Xselector` trong khối guard hoặc dọc tối đa bốn khối tiền nhiệm duy nhất, khi cả hai thanh ghi không bị ghi lại cho tới guard.
- **Đo:** CupCut `14,246 -> 14,101` hàm `partial` (145 hàm cải thiện, 0 thụt lùi; số hàm còn nhánh gián tiếp chưa giải `3,214 -> 3,053`); 38 thư viện ≤ 3 MB của bộ cũ `2,906 -> 2,897`.
- **Test:** `resolves_rows_a_gcc_dispatch_extends_in_its_add`, `resolves_an_index_that_is_a_copy_of_the_bounded_register`.

### 9.5. Việc còn lại trên bộ CupCut
Sau bản vá 9.6 còn 14,101 hàm `partial`, trong đó 3,053 hàm có nhánh gián tiếp chưa giải. (Trước 9.6: 3,214 hàm, gồm 2,544 bảng nhảy nén; 1,609 hàm còn đọc `unknown_x30_*`.) Phân loại một mẫu 283 vị trí bảng nhảy (trước bản vá 9.3) cho các dạng chưa hỗ trợ:
- **Hàng có dấu của GCC:** đã vá ở 9.6.
- **Phép so sánh biên bị machine outliner tách ra hàm khác:** `bl OUTLINED_FUNCTION; b.hi default` (`libAGFX`, `libtt_c2pa_sdk`). Cờ đến từ callee; cần tóm tắt callee trả về NZCV.
- **Guard không nằm ngay trước khối dispatch:** lệnh điều khiển gần nhất phía trước là `b` hoặc `b.ls` chứ không phải `b.hi` (chưa đọc kỹ từng trường hợp).
- **Địa chỉ bảng được tính ngoài khối dispatch** ở chỗ `seed_dominating_bases` chưa lần tới.
- **`match` của Rust không có guard:** chỉ số là discriminant của enum, không có `cmp`; không có biên nào trong mã máy để chứng minh kích thước bảng.
- **Bảng đã suy ra nhưng pseudocode vẫn in `__jump_indirect`** (18/283 vị trí): cần xem tầng IR/SSA.

---

## 10. Batch 27 — Lời gọi không trả về (tiếp) và mã bị machine outliner tách ra (bộ CupCut, bản 0.2.2)

Batch 27 đi tiếp từ mục 9.5 trên cùng 155 thư viện. Có hai nhóm nguyên nhân: chứng minh "không trả về" còn dừng sớm (10.1), và đoạn mã mà machine outliner của LLVM tách ra khỏi hàm (10.2–10.5, 10.8–10.11). Đoạn mã đó được gọi bằng `bl` nhưng không phải là hàm của quy ước gọi: nó chạy trong khung của hàm gọi, đọc và ghi đúng những thanh ghi, cờ và ô stack mà các lệnh bị dời đi vốn dùng. Đọc nó như một lời gọi AAPCS64 thì vừa mất giá trị (`unknown_x9_*`, `__result_nzcv()`), vừa che mất những gì nó làm với thanh ghi của hàm gọi.

| Mốc | Tổng số hàm | `complete` | `partial` | `failed` |
| --- | ---: | ---: | ---: | ---: |
| Batch 26 (bản 0.2.1) | 165,710 | 151,609 (91.49%) | 14,101 (8.51%) | 0 |
| Thêm 10.1 (không trả về) | 165,710 | 152,738 (92.17%) | 12,972 (7.83%) | 0 |
| Thêm 10.2 (đoạn kết thúc bằng `ret`) | 165,710 | 155,103 (93.60%) | 10,607 (6.40%) | 0 |
| Thêm 10.3–10.5 (đoạn kết thúc bằng `b`, tail call, tên thanh ghi) | 165,710 | 155,218 (93.67%) | 10,492 (6.33%) | 0 |
| Thêm 10.8 (lệnh Advanced SIMD trong đoạn) | 165,710 | 155,486 (93.83%) | 10,224 (6.17%) | 0 |
| Thêm 10.9–10.10 (đoạn có khung, lời gọi còn lại) | 165,710 | 155,702 (93.96%) | 10,008 (6.04%) | 0 |
| **Thêm 10.11 (SP qua phép hợp sau vòng lặp)** | **165,710** | **155,712 (93.97%)** | **9,998 (6.03%)** | **0** |

So từng hàm với Batch 26: 4,663 hàm cải thiện và **560 hàm chuyển từ `complete` sang `partial`**; số hàm không đổi. Đây là lần đầu một batch có hàm đổi chiều như vậy, và là có chủ đích: xem 10.6.

Cả ứng dụng, gồm thêm 14 thư viện trên 3 MB và `libcapcut_inner.so` (bản cuối Batch 27 so với Batch 26):

| Phần | Tổng số hàm | `complete` Batch 26 | `complete` Batch 27 | `partial` Batch 27 | `failed` |
| --- | ---: | ---: | ---: | ---: | ---: |
| 155 thư viện | 165,710 | 151,609 (91.49%) | 155,712 (93.97%) | 9,998 | 0 |
| 14 thư viện lớn | 567,748 | 507,475 (89.38%) | 537,715 (94.71%) | 30,033 | 0 |
| `libcapcut_inner.so` | 22,531 | 21,444 (95.18%) | 21,494 (95.40%) | 1,037 | 0 |
| **Tổng** | **755,989** | **680,528 (90.02%)** | **714,921 (94.57%)** | **41,068** | **0** |

Ở 14 thư viện lớn: 32,489 hàm cải thiện, 2,249 hàm đổi chiều (`libcccreator` 16,331 / 1,722, `libmiddle-bridge` 10,343 / 133); ở `libcapcut_inner.so`: 50 / 0. Lý do của 2,249 hàm đổi chiều thuộc cùng các nhóm ở 10.6: 1,955 hàm có lý do hiển thị dấu phẩy động hoặc thứ tự tham số, 302 hàm đọc giá trị `unknown`, 110 hàm có lời gọi còn lại tới đoạn outlined (10.10). 13 hàm còn lại ở `libcccreator` là các "hàm" chỉ gồm vài lệnh `mov` rồi `b` vào giữa mã dùng chung (`0x8744b4`, `0x90f030`, `0xd1d024`), nơi có một bảng nhảy chưa chứng minh được biên (`indirect jump may continue outside its inferred destinations`). Ví dụ `0x1654c54` (`mov w0, wzr; mov x2, x21; b 0x8744b4`): chỉ số bảng nay được đọc đúng từ một byte toàn cục, còn bản 0.2.1 coi nó là kết quả của một lời gọi tới đoạn khác.

### 10.1. Chứng minh "không trả về" (`src/analysis.rs`, `src/image.rs`)
- **Giới hạn duyệt callee:** `NORETURN_PROOF_LIMITS` từ 256 lệnh / 64 khối lên 512 / 128. `std::panicking::rust_panic_with_hook`, nơi mọi panic của Rust kết thúc, dài 398 lệnh trong 87 khối ở thư viện AArch64 đã strip; giới hạn cũ dừng giữa chừng nên không hàm panic nào được chứng minh.
- **Nhảy vào stub import:** outliner để lại `mov w0, #1; b exit@plt`. `noreturn_stub_tail` nhận khối là trọn stub PLT (`adrp x16; ldr x17; add x16; br x17`, có thể có `bti`) của một import có tên không trả về; cú nhảy vào đó kết thúc đường đi như một lời gọi hàm ấy.
- **Tên `noreturn`:** thêm thành viên `const` của libc++ (`_ZNKSt…__throw_…`, ví dụ `__vector_base_common<true>::__throw_length_error() const`), `std::rethrow_exception`, và họ `Py_FatalError` của CPython (`_Py_NO_RETURN`). `elf_noreturn_slots` đọc tên import tới 128 byte; ở 64 byte các tên dài nhất trong số này (66 byte) bị cắt nên không khớp.
- **Epilogue `eh_return`:** `_Unwind_Resume` được link tĩnh không có tên. `aarch64_exception_return` nhận khối trả về có `add sp, sp, Xm` với `Xm` nạp từ bộ nhớ trong chính khối đó và sau đó chỉ còn cộng hằng vào `sp` (dạng GCC sinh cho `__builtin_eh_return`): hàm không trở về khung của hàm gọi. Chứng minh này mang cờ `exception_return` và không bao giờ đứng một mình; nó chỉ cắt fallthrough ở nơi chính vị trí gọi cho thấy không có gì chạy tiếp sau lời gọi.
- **Đo:** `14,101 -> 12,972` hàm `partial`; 1,129 hàm cải thiện, 0 hàm đổi chiều.
- **Test:** `tests/aarch64_noreturn.rs` (ba test), và các tên mới trong test `is_noreturn_name` của `analysis.rs`.

### 10.2. Đoạn outlined kết thúc bằng `ret` (`src/decompile/outlined.rs`, `src/decompile/pipeline.rs`)
- **Điều không cần giả định:** một đoạn chỉ gồm các lệnh chạy thẳng tới `ret`, không lệnh nào nhắc tới X30 và không lệnh nào ghi SP, thì làm trong hàm gọi đúng điều các lệnh đó làm nếu đứng thay chỗ `bl`: `bl` ghi địa chỉ kế tiếp vào X30, các lệnh chạy, `ret` quay về địa chỉ đó. `outlined::inline` vì thế thay lời gọi bằng phép ghi `x30 := A+4` và các lệnh của đoạn, mỗi lệnh lift tại địa chỉ của chính nó (để `adr`/`adrp` tính đúng). Phép thay này chính xác với mọi đoạn có dạng trên, kể cả khi nó là một hàm thật.
- **Khi nào thay:** một getter, setter hay wrapper lá cũng có dạng trên, và lời gọi nói về chương trình nhiều hơn thân của nó. Phân tích chỉ ghi nhận một đoạn (cảnh báo đồ thị `outlined callee: 0x<địa chỉ> <hex các lệnh>`) khi chính mã của đoạn cho thấy nó không phải hàm của quy ước, theo một trong ba cách: (1) đọc trước khi ghi một thanh ghi quy ước không truyền gì (X9–X17, X19–X29) hoặc cờ NZCV; (2) ghi một thanh ghi callee-saved (X19–X29, V8–V15) mà không có khung để khôi phục; (3) để lại, không đọc lại, một giá trị ở nơi quy ước không trả về gì (X4–X17, V4–V7, V16–V31, NZCV).
- **Phạm vi:** chỉ ELF AArch64 (Mach-O có thể chứa mã Swift, quy ước của nó truyền giá trị trong thanh ghi mà AAPCS64 bảo toàn); phía decompiler đặt sau `profile.has_use_types()`. Bản ghi là bằng chứng, không làm hàm nào `partial`. Tối đa 48 lệnh mỗi đoạn, 256 callee được xét mỗi hàm.
- **Đo:** `12,972 -> 10,607` hàm `partial`.

### 10.3. Đoạn outlined kết thúc bằng `b` tới một hàm (`src/decompile/outlined.rs`)
- Outliner cũng dời cả chuỗi lệnh kết thúc bằng một lời gọi: đoạn khi đó kết thúc bằng `b G`. Các lệnh trước `b` chạy như ở 10.2, còn `b G` vào `G` với link mà `bl` đã ghi và SP của hàm gọi — đúng như một `bl G` đứng tại địa chỉ của `bl` ban đầu.
- **Vá:** các lệnh của đoạn được chèn **trước** lời gọi; lệnh gọi giữ nguyên địa chỉ, byte và link của nó, chỉ đổi đích sang `G`. Lệnh gọi phải ở nguyên địa chỉ vì dữ liệu theo từng vị trí gọi (ví dụ `float_sites`) được khóa theo địa chỉ lệnh gọi. `G` có thể lại là một đoạn đã ghi nhận: đọc nối tiếp tối đa 8 đoạn (`MAX_CHAIN`).
- **Bằng chứng (3) cho dạng này hẹp hơn:** trước một `b`, thanh ghi đối số là của hàm để đặt, X8 truyền địa chỉ kết quả, X16/X17 là của veneer; nên chỉ tính giá trị để lại ở X9–X15, V16–V31 hoặc cờ.

### 10.4. `callee preserves:` biết tới các đoạn (`src/analysis.rs`)
- Tóm tắt "callee giữ nguyên thanh ghi nào" chỉ xét các thanh ghi mà lệnh của chính hàm nhắc tới. Khi hai đoạn outlined giữ một giá trị trong X9 qua một lời gọi thật ở giữa, không lệnh nào của hàm nhắc tới X9, nên lời gọi đó làm X9 thành `unknown`.
- **Vá:** `outlined::survey` trả về, cùng các bản ghi, mặt nạ thanh ghi mà lệnh của các đoạn nhắc tới (cộng vào `named`) và các hàm `G` mà đoạn nhảy tiếp tới (được tóm tắt như callee). Ví dụ `libbdhm_native` `0x5c6c8`: bốn `unknown_x8..x11_*` thành các hằng khởi tạo SipHash (`x0 ^ 0x736f6d6570736575`, …).

### 10.5. Tail call gián tiếp cạnh một tail call trực tiếp (`src/decompile/structure_tail.rs`)
- Sau khi đọc đoạn outlined tại chỗ, có hàm không còn lệnh nào nhắc tới SP. `calls::prepare` cấp cho cú nhảy trực tiếp tới hàm khác giá trị lúc vào của mọi thanh ghi đầu vào chưa được nhắc tới, trong đó có SP, nên SP thành biến **sau khi** hàm đã dựng xong. `indirect_tail_calls` thấy SP là biến nhưng không nằm trong các giá trị mà `br` quan sát, và từ chối (`block continuation is unresolved`; `libAGFX` `0x6f400`, `0x6f830`, `0x72074`, `0x744e8`).
- **Vá:** khi `br` không quan sát SP và không có lời gọi hay hiệu ứng chưa mô hình nào trên đường tới nó (`calls::unnamed_may_change`), SP là của hàm gọi. Lý do đủ: lối ra gián tiếp quan sát mọi thanh ghi hàm có lúc dựng, và một quan sát chỉ bị bỏ khi giá trị là `unknown`, mà `unknown` chỉ sinh ra từ lời gọi hoặc lệnh chưa mô hình. Cùng cách lập luận đã dùng cho bộ nhớ ngay phía trên trong hàm đó.

### 10.8. Lệnh Advanced SIMD trong đoạn outlined (`src/decompile/ssa_build.rs`, `src/decompile/outlined.rs`)
- Bằng chứng ở 10.2 cần biết mỗi lệnh của đoạn đọc và ghi gì. Quy tắc dùng chung (`effect_access_vars`) không trả lời cho phép ghi có giá trị là `Value::Aarch64Intrinsic` (IR schema 47; SSA cũ không đọc giá trị này), nên đoạn nào có một lệnh NEON không bao giờ được ghi nhận và vẫn là lời gọi: phép đếm bit `cnt v0.8b, v0.8b; uaddlv h0, v0.8b` mà libc++ dùng để biết số bucket có là lũy thừa của 2, hay phép dò nhóm `cmgt` với mặt nạ `0x8080808080808080` của bảng băm SwissTable trong Rust.
- **Vá:** `ssa_build::write_access_vars` đọc phép ghi đó theo quy tắc của chính bộ dựng SSA (`value_reads`), với đích theo `ssa::simple_effect_variables`: ghi một phần thanh ghi thì đọc thanh ghi, store thì đọc và ghi bộ nhớ. `outlined` dùng nó khi quy tắc chung không trả lời. Ví dụ `libAGFX` `0x36920` (`unordered_map::find`) nay `complete` với `(uint32_t)__aarch64_uaddlv_8b((uint64_t)__aarch64_cnt_8b(x1)) <= 1` ngay trong thân hàm.
- **Đo:** `10,492 -> 10,224` hàm `partial`; 287 hàm cải thiện, 19 hàm đổi chiều. Cả 19 hàm ở `libtt_c2pa_sdk`, cùng lý do `floating-point return value is not rendered`: đoạn NEON ghi V0, nên khi đọc tại chỗ, V0 lúc hàm trả về là giá trị do chính các lệnh đó tính và có thể là kết quả dấu phẩy động. Đó là trạng thái mà cùng mã ấy có khi không bị tách ra; trước đó lời gọi che V0.

### 10.9. Đoạn outlined có khung và lời gọi bên trong (`src/decompile/outlined.rs`, `src/analysis.rs`)
- Dạng còn lại của 10.7 (bản trước): `str x30, [sp, #-0x10]!; …; bl F; …; ldr x30, [sp], #0x10` rồi `ret` hoặc `b G`. Trên bộ CupCut có 915 đoạn như vậy ở 34 thư viện, 3,699 vị trí gọi trong 1,360 hàm; 756 đoạn kết thúc bằng `ret`, 159 bằng `b`.
- **Điều không cần giả định:** đoạn cất link mà `bl` của hàm gọi vừa ghi vào 16 byte ngay dưới SP và lấy lại đúng chỗ đó trước khi rời đi. Mọi lệnh ở giữa phải chừa 16 byte ấy (`spares_frame`): SP chỉ được làm base với độ dời từ 16 trở lên và không có index, hoặc `add xN, sp, #imm` với `imm` từ 16. Khi đó, với hàm gọi, đoạn là các lệnh ở giữa chạy trong khung của nó, chỉ khác là SP thấp hơn 16 byte trong lúc chạy; cả lệnh đọc ô stack của hàm gọi phía trên khung (`ldr x0, [sp, #0x20]`) cũng đúng khi đọc tại chỗ.
- `bl F` bên trong là một lời gọi AAPCS64 trực tiếp, trả về lệnh kế nó. `F` phải nằm ngoài đoạn, và đoạn có lời gọi được chứng minh là không trả về thì không được ghi nhận (lời gọi đó đã kết thúc đường đi theo 10.1). `b G` sau phép pop được đọc tại địa chỉ của chính nó như lời gọi `G` trả về `A+4`. Đoạn đã ghi nhận mà đoạn này gọi tới được đọc lồng bên trong.
- **Giới hạn:** đoạn có lời gọi chỉ được đọc tại chỗ ở hàm tới nó một lần (10.10).

### 10.10. Lời gọi còn lại tới đoạn outlined (`src/decompile/outlined.rs`, `src/decompile/xmm_results.rs`, `src/decompile/pipeline.rs`)
- **Bất biến:** pipeline gọi tên một lời gọi bằng địa chỉ lệnh gọi (`xmm_results::Sites`, `call_at`, phần gỡ các vấn đề dấu phẩy động đã che). Đọc một đoạn có lời gọi ở hai chỗ trong cùng hàm sẽ tạo hai lời gọi cùng địa chỉ, và dữ liệu của lời gọi này có thể bị dùng cho lời gọi kia. Vì vậy đoạn có lời gọi riêng (`Routine::once`) chỉ được đọc tại chỗ ở hàm tới nó đúng một lần, và không được đọc tại chỗ ở hàm mà nó nằm chồng lên địa chỉ. Đoạn lá vẫn được đọc ở mọi nơi: phép store duy nhất được gọi tên bằng địa chỉ là phép cất thanh ghi của hàm variadic, và `aarch64_va_segments` không nhận store nào có địa chỉ xuất hiện hai lần trong IR.
- **Lý do mới `call of an outlined routine is not read in place`** (`IssueKind::OutlinedCallKept`, dưới tầng use-types): lời gọi vẫn là lời gọi tới một đoạn đã ghi nhận, và mã của đoạn (hoặc của đoạn mà nó gọi hay nhảy tiếp tới) ghi bộ nhớ hoặc ghi X19–X29/V8–V15 ngoài phép push/pop của khung, hoặc không lift được (`outlined::unseen_writers`, `outlined::report_kept`). Văn bản khi đó cho thấy lời gọi mà không cho thấy phép ghi, nên không thể `complete`. Lời gọi không trả về thì không tính, vì không có gì chạy sau nó. Đoạn chỉ để lại giá trị ở thanh ghi tạm thì không cần lý do này: quy ước không giữ các thanh ghi đó qua lời gọi, nên hàm nào đọc lại chúng đã gặp giá trị `unknown`.
- Ví dụ `libAGFX` `0x372d0` tới đoạn `0x76a98` (`str x30, [sp, #-0x10]!; bl 0x393b4; mov x19, x0; ldr x30, [sp], #0x10; b 0x39510`) ở cả `0x37408` và `0x37444`. Đoạn gán X19, còn văn bản `complete` trước đây đọc X19 sau lời gọi như thể vẫn là giá trị của hàm.
- **Đo (10.9 và 10.10 cùng nhau):** `10,224 -> 10,008` hàm `partial`; 321 hàm cải thiện, 105 hàm đổi chiều: 104 vì lý do mới ở trên (văn bản `complete` của chúng sai như ví dụ), 1 vì `block continuation is unresolved` (`libAGFX` `0x528dc`, vá ở 10.11).
- **Test:** `tests/aarch64_outlined.rs` (đoạn có khung tới một lần, hai lần, đoạn gọi rồi nhảy tiếp, đoạn đọc ô stack của hàm gọi, đoạn có lời gọi không trả về) và các test trong `src/decompile/outlined_tests.rs`.

### 10.11. SP qua phép hợp sau vòng lặp (`src/decompile/structure_tail.rs`)
- `libAGFX` `0x528dc` tới một đoạn có khung từ trong vòng lặp. Đọc tại chỗ, push và pop của đoạn đứng trong thân vòng; SP sau vòng là phi của giá trị lúc vào và giá trị sau một vòng (lại là giá trị lúc vào). `entry_offset` không đi qua phi, nên `br x16` cuối hàm không còn được nhận là tail call (`block continuation is unresolved`). Văn bản `complete` trước 10.9 ở đây cũng sai: nó in `x25` thay cho kết quả của đoạn.
- **Vá:** `joined_entry_offset` lan truyền lạc quan độ lệch của SP so với lúc vào qua phi và qua `Add`/`Sub` với hằng (⊥ / `At(k)` / ⊤, tối đa 256 giá trị). SP là "như lúc vào" khi mọi đường vào mỗi phép hợp mang đúng giá trị lúc vào; đó là nghiệm lớn nhất của các phương trình SSA, nên đúng với mọi lần chạy. Chỉ dùng dưới tầng use-types, nơi đoạn được đọc tại chỗ; các tầng khác giữ `entry_offset`.
- **Test:** `an_aarch64_jump_after_a_loop_that_pushes_and_pops_is_a_tail_call_under_use_types` (push/pop trong vòng: tail call; lệch 16 byte mỗi vòng hoặc SP nạp từ bộ nhớ: vẫn `__jump_indirect`).

### 10.6. Vì sao 560 hàm chuyển từ `complete` sang `partial`
Cả 560 hàm đều gọi một đoạn outlined. Bản 0.2.1 đọc đoạn đó như hàm của quy ước, và văn bản `complete` của chúng **sai hoặc thiếu mà không báo**. Ví dụ `libtt_c2pa_sdk` `0x1b63d4`, gọi đoạn `ldr x8, [x1]; mov x19, x0; ret`:

```c
// 0.2.1, complete: ghi qua x19 "của hàm gọi", trong khi đoạn outlined vừa gán x19 = x0
*(uint64_t*)x19 = v3;
// 0.2.2, partial: đúng với mã máy
*x0 = v1;
```

(Chỉ trích hai dòng: thư viện là đầu vào độc quyền, và tài liệu không chép listing từ năm dòng trở lên của đầu vào như vậy; xem `benchmarks/results/RIGHTS-AUDIT.md`.) Bản 0.2.1 còn đọc X8 sau lời gọi như một kết quả (`__result_x8()`), trong khi chính đoạn outlined đã nạp X8 từ `[x1]`.

Văn bản mới `partial` vì hàm hóa ra không trả về số nguyên, nên V0 mà `sub_fb8ac` để lại có thể là kết quả dấu phẩy động được chuyển tiếp — câu hỏi mà văn bản cũ không đặt ra vì nó tin vào một `return v1` không có thật. Tương tự, `libAGFX` `0x347bc` (`partial` ở cả hai bản, vì lý do khác) trước in `sub_76b28(v28, v29)` và lặng lẽ bỏ năm đối số; nay in lời gọi thật `AmazingEngine::g_aeLogT(…)` với bảy đối số, một trong số đó chưa tính được.

Lý do `partial` của 560 hàm này ở bản 0.2.2 (so với 0.2.1, sau cả 10.1–10.11):

| Lý do | Số hàm |
| --- | ---: |
| `floating-point return value is not rendered` | 156 |
| thứ tự tham số nguyên / dấu phẩy động | 104 |
| `floating-point call argument is not rendered` | 93 |
| `call of an outlined routine is not read in place` | 87 |
| `N unknown values are read` | 74 |
| từ hai lý do trở lên | 46 |

Ba nhóm đầu thuộc đúng các nhóm A1/A2 ở mục 5 và thứ tự tham số: các lệnh trên thanh ghi V trước đây nằm khuất trong "lời gọi", nay lộ ra và gặp giới hạn hiển thị dấu phẩy động sẵn có. Nhóm thứ tư là lời gọi còn lại ở 10.10. Trong 93 hàm có `N unknown values are read` (riêng hoặc cùng lý do khác):
- 56 hàm đọc X10 sau một lời gọi thật. Ví dụ `libtt_c2pa_sdk` `0x10a0bc`: trên nhánh `x8 == 0x800000000000000f`, `x21 == 0`, đoạn `0x2970c0` (`…; stp x8, x10, [x19, #0x10]`) ghi X10 vào kết quả, mà không lệnh nào đặt X10 sau lời gọi `0x2971cc` → `0x24f610`. Mã máy thật sự ghi một giá trị mà quy ước để không xác định; bản 0.2.1 giấu cả phép đọc lẫn phép ghi đó trong "lời gọi" tới đoạn.
- 19 hàm đọc V8–V13 sau một lời gọi, trong khi AAPCS64 chỉ giữ 64 bit thấp của V8–V15. Ví dụ `libanimax` `0x45298` ghép 64 bit vào phần còn lại của V8 (`__insert64_into128_at0(unknown_v8_91a90, …)`) rồi chỉ dùng nửa thấp (10.7).
- 18 hàm đọc X4–X8 hoặc V0–V7 mà một lời gọi trước đó để không xác định.

### 10.7. Việc còn lại trên bộ CupCut sau Batch 27
Lý do của 9,998 hàm `partial` còn lại (một hàm có thể mang nhiều lý do; 2,227 hàm mang từ hai lý do trở lên):

| Lý do | Số hàm có lý do này | Số hàm chỉ vì lý do này |
| --- | ---: | ---: |
| `block continuation is unresolved` | 2,910 | 2,163 |
| `floating-point return value is not rendered` | 2,828 | 2,224 |
| `floating-point call argument is not rendered` | 2,294 | 1,265 |
| `N unknown values are read` | 2,153 | 930 |
| thứ tự tham số nguyên / dấu phẩy động | 1,741 | 932 |
| `source IR coverage is partial` | 322 | 5 |
| `instruction is not modeled; its results are unknown` | 311 | 0 |
| `indirect jump may continue outside its inferred destinations` | 188 | 139 |
| `call of an outlined routine is not read in place` | 163 | 112 |
| `an edge leaves the recovered blocks` | 3 | 0 |
| `instruction writes the same state twice` | 1 | 1 |

- **Helper prologue/epilogue dùng chung làm SP lệch (có từ trước Batch 27; ưu tiên cao vì văn bản `complete` sai; đã vá ở 11.1):** hàm gọi `mov x1, x30; bl H; mov x30, x1`, với `H` = `stp x28, x27, [sp, #-0x60]!; stp x26, x25, [sp, #0x10]; …; stp x20, x19, [sp, #0x40]; ret`, rồi kết thúc bằng `b H'` tới `ldp x20, x19, [sp, #0x40]; …; ldp x28, x27, [sp], #0x60; ret` (hoặc `mov x4, x30; bl H''; mov x30, x4; br x3`). Lời gọi `H` được đọc theo AAPCS64, tức là giữ nguyên SP, nên mọi ô stack sau nó lệch 0x60 so với thật: `libAGFX` `0x528dc` in `*(uint64_t*)(sp + 0x58) = x30` cho lệnh `stp x29, x30, [sp, #0x50]`, trong khi ô thật là `sp - 8`. Văn bản vẫn `complete` vì AAPCS64 là giả định được ghi ở dòng `// assumes:`, nhưng chính mã của `H` cho thấy giả định đó sai. Trên 155 thư viện có 336 vị trí gọi 24 helper như vậy, trong 335 hàm của 12 thư viện (271 hàm `complete`; đếm theo mẫu byte `mov xN, x30; bl H; mov x30, xN` với `H` bắt đầu bằng `stp …, [sp, #-imm]!`, nên các dạng khác chưa được tính). Hướng vá: cho đoạn lá ghi SP được đọc tại chỗ (vẫn chính xác như 10.2, vì SP không chạm tới X30 hay đích của `ret`), và đọc `b H'` tới một đoạn lá như phần kết của chính hàm.
- **Đoạn có lời gọi mà hàm tới hai lần trở lên:** vẫn là lời gọi (10.10); 112 hàm `partial` chỉ vì vậy. Muốn đọc tại chỗ, pipeline phải gọi tên một lời gọi bằng địa chỉ cùng lần đọc, không chỉ địa chỉ: `xmm_results::Sites`, `call_at`, phần gỡ vấn đề dấu phẩy động, dữ liệu `float_sites`.
- **Đoạn lá không có bằng chứng phía callee:** ví dụ `mov x1, sp; add x2, sp, #0x10; str x8, [sp]; strb wzr, [sp, #0x10]; b …` (`libtt_c2pa_sdk` `0x29eeb0`). Bằng chứng có ở phía hàm gọi: sau `bl`, hàm gọi đọc một thanh ghi mà quy ước để không xác định. Cần quy tắc ghi nhận theo vị trí gọi.
- **Phần không dùng của V8–V15 sau lời gọi:** AAPCS64 chỉ giữ 64 bit thấp, nên `mov v8.d[0], x…` sau một lời gọi tạo giá trị có nửa cao `unknown` dù hàm chỉ dùng nửa thấp (10.6). Cần phân tích bit được dùng (demanded bits) trước khi đếm giá trị `unknown`.
- **Hiển thị dấu phẩy động (A1, A2) và thứ tự tham số (B1):** vẫn là ba trong năm lý do lớn nhất, nay thêm các hàm ở 10.6.
- **`block continuation is unresolved`:** tập trung ở `libtt_c2pa_sdk` (566 hàm có lý do này; các nguyên nhân ở 9.5), `libmetasec_ov` (325) và `libkrypton` (189). Ở `libmetasec_ov`, một phần các vị trí là `br` tới địa chỉ tính từ link của một lời gọi vào giữa chính hàm (bản trước của mục này ghi 522 trong 526 vị trí; đo lại ở Batch 28 chỉ 54 trong 326 vị trí khác nhau có dạng này, phần lớn còn lại là bảng nhảy, xem 11.7): `bl $+0xc; add x1, x0, #0x34; br x1`, với callee `sub sp, sp, #0x10; stp x29, x30, [sp]; ldr x0, [sp, #0x8]; ldp x29, x30, [sp]; add sp, sp, #0x10; ret` trả về đúng link của nó trong X0 (mã bị làm rối). Đọc callee đó tại chỗ như ở 10.2 sẽ cho X0 là hằng `A+4` và `br` thành cú nhảy trực tiếp; điều kiện hiện tại (không nhắc tới X30, không ghi SP) loại nó, nên cần mở rộng cho cặp lưu và khôi phục X30 cân bằng mà giữa đó chỉ đọc ô đã lưu.
- **`std::terminate` link tĩnh không tên**, và **cú nhảy trực tiếp thứ hai tới hàm khác** trong `calls::prepare` (chỉ cú đầu được nhận là tail call khi SP thành biến muộn): chưa vá.

---

## 11. Batch 28 — Helper prologue dùng chung, bảng nhảy (tiếp) và `switch` (bộ CupCut)

Batch 28 đi tiếp từ mục 10.7 trên cùng 155 thư viện, theo ba hướng: helper prologue/epilogue dùng chung làm SP lệch, mục ưu tiên cao của 10.7 vì văn bản `complete` sai (11.1); bảng nhảy mà phân tích chưa nhận ra (11.2–11.4, 11.6); và bảng đã nhận mà decompiler chưa in thành `switch` (11.5).

| Mốc | Tổng số hàm | `complete` | `partial` | `failed` |
| --- | ---: | ---: | ---: | ---: |
| Batch 27 (bản 0.2.2) | 165,710 | 155,712 (93.97%) | 9,998 (6.03%) | 0 |
| Thêm 11.1 (helper dời SP) | 165,710 | 155,680 (93.95%) | 10,030 (6.05%) | 0 |
| Thêm 11.2 (phép so sánh biên trong đoạn outlined) | 165,710 | 155,755 (93.99%) | 9,955 (6.01%) | 0 |
| Thêm 11.3–11.4 (guard `b.ls`, lệnh chen trong dispatch, base từ khối trước) | 165,710 | 156,248 (94.29%) | 9,462 (5.71%) | 0 |
| **Thêm 11.5–11.6 (`switch` qua phép trừ, phép mở rộng, phi; chỉ số và trang của bảng)** | **165,710** | **156,616 (94.51%)** | **9,094 (5.49%)** | **0** |

So từng hàm với Batch 27: 955 hàm cải thiện và 51 hàm chuyển từ `complete` sang `partial`, đều ở 11.1 và có chủ đích (văn bản `complete` cũ của chúng sai).

### 11.1. Helper prologue/epilogue dùng chung (`src/decompile/outlined.rs`)
- **Vấn đề (10.7):** hàm gọi `mov x9, x30; bl H; mov x30, x9`, với `H` là chuỗi `stp …, [sp, #-imm]!` rồi `ret`, và kết thúc bằng `b H'` tới phần kết tương ứng. Đọc `H` như một lời gọi AAPCS64, tức là giữ nguyên SP, làm mọi ô stack sau lời gọi lệch.
- **Vá:** lệnh của một đoạn lá được phép ghi SP, và đoạn vẫn được đọc tại chỗ: `bl` và `ret` không đọc hay ghi SP, nên các lệnh đó dời SP của hàm gọi đúng như khi đứng thay chỗ `bl`; không cần giả định gì. Thêm một bằng chứng để ghi nhận đoạn: nó trả về hoặc nhảy tiếp với SP đã dời, hoặc với SP mà lệnh của nó không cho thấy là giá trị lúc vào; hàm của quy ước không làm vậy. Ô stack của hàm gọi sau lời gọi được gọi tên từ SP lúc vào qua các lệnh đó. Lời gọi còn lại (10.10) tới một đoạn như vậy cũng mang lý do `call of an outlined routine is not read in place`.
- **Đo:** 19 hàm cải thiện và **51 hàm chuyển từ `complete` sang `partial`, có chủ đích**: cả 51 hàm gọi một helper dời SP (`libkrypton` `0x176f40`, `libskity` `0x14115c`, `libAGFX` `0x7a624`, …) mà bản 0.2.2 đọc như lời gọi, nên văn bản `complete` cũ đặt ô stack sai chỗ. Lý do `partial` mới: 50 hàm `floating-point return value is not rendered`, 1 hàm thứ tự tham số. Ví dụ `libAGFX` `0x72f2c`: bản 0.2.2 in `sub_787ec(…)` như một lời gọi trả về, các ô ở `sp`, `sp + 8` và stack guard ở `sp + 0x18`; bản mới in đúng `sp - 0x60`, `sp - 0x58`, `sp - 0x48` và hàm `void`, nhưng `partial` vì có một đường không gọi gì để V0 lúc vào tới lệnh trả về (quy tắc A1 sẵn có).
- **Kiểm tra 335 hàm gọi helper ở 10.7:** 265 hàm `complete`, 70 hàm `partial`; không văn bản `complete` nào còn in lời gọi tới một helper trong danh sách. `libAGFX` `0x528dc` nay `complete`, ô của `stp x29, x30, [sp, #0x50]` là `sp - 8`.
- **Test:** `a_shared_prologue_and_epilogue_move_the_stack_pointer_of_their_caller`, `a_routine_that_only_moves_the_stack_pointer_is_recorded_and_read_in_place` (`tests/aarch64_outlined.rs`).

### 11.2. Phép so sánh biên nằm trong đoạn outlined (`src/aarch64_jump_table.rs`)
- **Dạng** (chủ yếu ở `libtt_c2pa_sdk` và `libkrypton`): `bl R; b.hi default`, rồi dispatch, với `R` = `sub w9, w8, #0x58; cmp w9, #0x3; ret`. `ret` quay về sau `bl` với cờ của phép so sánh trong `R`: guard là thật, nhưng phân tích không thấy `cmp` nào trước `b.hi`.
- **Vá:** `straight_call` đọc `R` khi nó là một dãy tối đa 16 lệnh chạy thẳng tới `ret`, không lệnh nào ghi X30; các lệnh đó chạy như đứng tại chỗ `bl`, sau phép ghi `x30 := A+4` (như 10.2). `outlined_compare` lấy phép so sánh cuối của `R` làm phép so sánh của guard, đặt tại địa chỉ của `bl`, nên vùng được bảo vệ bắt đầu sau `bl`. Lời gọi thẳng như vậy trong khối guard trước phép so sánh cũng được đọc tại chỗ (`expand_straight_calls`) để biết nó ghi thanh ghi nào.
- **Đo:** +75 hàm (`libkrypton` 31, `libtt_c2pa_sdk` 29, `libbdvideouploader` 9), 0 hàm đổi chiều.
- **Test:** `resolves_a_dispatch_whose_bounds_comparison_is_in_an_outlined_routine`, `reads_a_routine_called_before_the_comparison_in_place`.

### 11.3. Guard `b.ls` nhảy tới dispatch (`src/aarch64_jump_table.rs`, `src/analysis.rs`, `src/jump_table.rs`)
- **Dạng:** `cmp w8, #N; b.ls dispatch`, rơi xuống default: bố cục ngược của `b.hi default`. Dispatch nằm ở đích của nhánh, không ngay sau guard.
- **Vá:** `infer_general` nhận cả `b.ls` (dispatch ở đích, default ở fallthrough), và `Dispatch` ghi lại nhánh đó (`taken_guard`). `verified_dispatch` chỉ cho đúng cạnh `b.ls` ấy vào vùng được bảo vệ, và fallthrough của guard không được nằm trong dispatch; mọi cạnh khác vào dispatch vẫn làm bảng bị bỏ.
- **Test:** `resolves_a_dispatch_its_guard_branches_to`; `a_switch_its_guard_branches_to_is_recovered_when_nothing_else_enters_it` (`tests/aarch64_outlined.rs`: thêm một cạnh khác vào dispatch thì không còn bảng).

### 11.4. Lệnh chen trong dispatch và base từ khối trước (`src/aarch64_jump_table.rs`, `src/decompile/outlined.rs`)
- **Lệnh mà bộ giải mã của phân tích không biết** (`fadd s0, s8, s10`, `mul w8, w8, w9`, `lsl w10, w24, w8`) trước đây làm bảng bị bỏ. Nay `preserves_gpr` và đường "lệnh không liên quan" của dispatch hỏi bộ lift: lệnh chạy tiếp tới lệnh sau, lift chính xác, ghi những thanh ghi nào (`outlined::written`). Lệnh không ghi thanh ghi nào mà dispatch còn cần thì được bỏ qua.
- **Base là `adr` ở khối trước:** linker nới `adrp; add` của một bảng gần thành `nop; adr`, có khi ở khối trước (`adr x12, table`); hàng của bảng nay được đọc từ base đó.
- **`mov w20, w0` của thanh ghi không phải selector** là lệnh không liên quan, không còn bị đọc như phép mở rộng chỉ số.
- **Lỗ hổng có từ trước được đóng:** các đường cộng vào trang, `adr` và mở rộng chỉ số có thể ghi đè hàng vừa nạp hoặc đích vừa tính trong khi phân tích vẫn dùng giá trị cũ; nay ghi vào thanh ghi còn cần (`needed`) thì bảng bị bỏ.
- **Đo 11.3–11.4 cùng nhau:** +493 hàm, 0 hàm đổi chiều (`libwcdb` 73, `libtt_c2pa_sdk` 34, `libbdhm_native` 30, `libc++_shared` 27, `libkrypton` 21).
- **Test:** `resolves_a_hoisted_table_whose_page_and_low_bits_are_separated` (thêm `fadd`, `mul`, `lsl`; `mul x23` ghi base thì không còn bảng), `resolves_a_table_an_earlier_block_addresses_past_writes_the_dispatch_does_not_read`.

### 11.5. `switch` khi địa chỉ đọc giá trị mà selector được tính từ đó (`src/decompile/switch.rs`)
- **Vấn đề:** sau 11.3–11.4, 334 hàm `partial` chỉ vì `indirect jump may continue outside its inferred destinations`: phân tích đã có bảng, nhưng decompiler không in `switch`, vì không tính được biểu thức đích với từng giá trị của selector. Ba dạng chính:
  - phép trừ của guard được gộp vào địa chỉ: guard `v5 - 1 <= 6`, phép nạp `*(uint8_t*)(v5 + 0xce3ec)` (`libttcrypto` `0x5ab9c`, `libquick` `0x9a370`); địa chỉ đọc `v5`, không đọc selector `v5 - 1`;
  - byte được so sánh ở 32 bit, còn địa chỉ mở rộng nó lên 64 bit;
  - base của bảng được giữ qua một vòng lặp nên là một phi (`libsysoptimizer` `0x27a04`, `libbytedt` `0x33f44`).
- **Vá:** `determined` lần từ selector xuống các giá trị mà giá trị của selector cố định duy nhất: `sel = x - c` hay `x + c` ở cùng độ rộng cho `x = sel + c` hay `sel - c`; `sel = ext(x)` cho `x` là các bit thấp của `sel`. Với một giá trị của selector mà phép mở rộng các bit thấp không cho lại đúng nó, không lần chạy nào cho selector giá trị đó, và `switch` bị từ chối. `invariant` tính một phi khi mọi giá trị mà nó hợp (qua các phi khác) là cùng một hằng. Mỗi case vẫn được chứng minh lại như trước: tính biểu thức đích với giá trị đó, các phép nạp đọc từ byte của bảng, và đích phải là đúng hàng của bảng.
- **Test:** `a_dispatch_that_indexes_with_what_the_guard_offsets_is_a_switch`, `a_dispatch_that_indexes_with_a_wider_extension_of_the_compared_byte_is_a_switch`, `a_dispatch_through_a_register_the_loop_keeps_is_a_switch` (`src/decompile/switch_tests.rs`); mỗi test có một biến thể không được thành `switch` (độ dời không khớp phép trừ, địa chỉ đọc một thanh ghi khác, base đổi trong vòng lặp).

### 11.6. Chỉ số và trang của bảng (`src/aarch64_jump_table.rs`, `src/decompile/outlined.rs`)
Các dạng lấy từ 441 khối `b.hi` rơi vào dispatch chưa giải sau 11.4:
- **Lệnh giữa `cmp` và `b.hi`:** ngoài các dạng đã biết, mọi lệnh chạy tiếp, lift chính xác và không ghi NZCV đều được (`lsl x12, x1, #0x38`, `fmov s5, wzr`, `ldr x1, [x28, w2, sxtw #3]`, `mul w9, w10, w4`); `adds`, `fcmp` hay lệnh ghi selector thì không (`outlined::written`).
- **Nửa cao của chỉ số:** hàng đọc bằng `[Xn, Xm]` cần chỉ số 64 bit có nửa cao bằng 0. Phép ghi cuối vào selector, lift chính xác, cho biết điều đó: ghi thanh ghi W (`ror w8, w9, #1`), hoặc ghi giá trị có nửa cao bằng 0 (`and x9, x8, #0x7`, `mov x8, #0x5`). `adr`/`adrp` không được tính, vì giá trị của chúng tuỳ địa chỉ lệnh.
- **Mặt nạ bit thấp trong dispatch:** `and x8, x8, #0xffffffff` (hay `#0xffff`) với mặt nạ không nhỏ hơn biên giữ nguyên mọi giá trị của selector; `and x8, x22, #0xff` lặp lại đúng mặt nạ mà guard dùng để tạo selector (`and w8, w22, #0xff; cmp w8, #0x4; b.hi`) khi X22 không bị ghi từ đó. Cả hai cho selector đã mở rộng; mặt nạ khác, hay X22 bị ghi ở giữa (kể cả bởi `adr` của cặp `nop; adr`), thì không.
- **Trang của bảng:** một `adrp` mà `add` của nó đến sau trong khối guard hoặc dispatch, hay một `adrp` ở khối trội mà khối guard mới `add` (`adrp x23, …` ở khối đầu, `add x23, x23, #0x10` trong guard), khi không lệnh nào trên mọi đường từ đó ghi thanh ghi ấy. Nếu có đường từ khối guard quay lại chính nó mà không qua khối trội, khối guard cũng phải giữ nguyên thanh ghi: ở lần vào sau, `add` của nó sẽ cộng thêm vào địa chỉ đã tính.
- **Lỗ hổng có từ trước được đóng:** để biết nửa cao của chỉ số bằng 0, hay thanh ghi nào là bản sao của selector, phân tích lần ngược qua tối đa bốn khối, mỗi khối có đúng một khối đứng trước. Khối đầu hàm còn được hàm gọi đi vào, nên việc lần ngược nay dừng ở đó. Trước đây, khi khối guard là khối đầu hàm và chỉ một khối khác nhảy về nó, phép ghi trong khối kia được coi là luôn chạy trước guard.
- **Test:** `resolves_a_guard_whose_branch_is_separated_from_its_comparison` (thêm bốn lệnh được và ba lệnh không), `resolves_an_index_that_a_lifted_write_or_a_mask_of_low_bits_zero_extends`, `resolves_a_table_whose_page_an_earlier_instruction_or_block_sets` (thêm đường quay lại khối guard qua và không qua khối của `adrp`), `a_selector_the_entry_block_receives_is_not_what_a_predecessor_wrote`, `resolves_an_index_that_is_a_copy_of_the_bounded_register` (thêm trường hợp hàm bắt đầu ở khối guard), và `the_general_registers_an_instruction_writes_are_those_of_its_exact_lifting` (`src/decompile/outlined_tests.rs`).
- **Đo 11.5–11.6 cùng nhau:** +368 hàm, 0 hàm đổi chiều (`libtt_c2pa_sdk` 91, `libquick` 32, `liburiparser` 19, `libpythonA` 14, `libttcrypto` 13, `libkrypton` 12, `libbdhm_native` 11). Ở bản trước, 251 hàm trong số đó chỉ mang lý do `indirect jump may continue outside its inferred destinations` (11.5), 109 hàm chỉ mang `block continuation is unresolved` (11.6), 6 hàm mang cả hai, và 2 hàm còn mang `floating-point call argument is not rendered`: cú nhảy chưa giải làm lộ ra các "đối số" mà `switch` nay không còn cần (`libserval_svg` `0x13548`, `convert_serval_length_to_float`, nay là một `switch` trên `x0->field_4`).
- **Hàm vẫn `partial` vì lý do khác:** 103 hàm khác hết lý do về cú nhảy nhưng vẫn `partial`, vì mã sau cú nhảy, nay đã được đọc, mang lý do khác (41 hàm `N unknown values are read`, 20 hàm `floating-point return value is not rendered`, 14 hàm `floating-point call argument is not rendered`, …). Vì vậy một số lý do ở bảng 11.7 tăng nhẹ so với sau 11.4.

### 11.7. Việc còn lại trên bộ CupCut sau Batch 28
Lý do của 9,094 hàm `partial` còn lại (một hàm có thể mang nhiều lý do; 2,073 hàm mang từ hai lý do trở lên):

| Lý do | Số hàm có lý do này | Số hàm chỉ vì lý do này |
| --- | ---: | ---: |
| `floating-point return value is not rendered` | 2,917 | 2,315 |
| `floating-point call argument is not rendered` | 2,310 | 1,310 |
| `N unknown values are read` | 2,230 | 1,086 |
| thứ tự tham số nguyên / dấu phẩy động | 1,752 | 938 |
| `block continuation is unresolved` | 1,640 | 1,135 |
| `source IR coverage is partial` | 324 | 5 |
| `instruction is not modeled; its results are unknown` | 313 | 0 |
| `call of an outlined routine is not read in place` | 171 | 112 |
| `indirect jump may continue outside its inferred destinations` | 146 | 118 |
| `an edge leaves the recovered blocks` | 3 | 0 |
| `instruction writes the same state twice` | 2 | 2 |

- **Hiển thị dấu phẩy động (A1, A2) và thứ tự tham số (B1)** là ba trong bốn lý do lớn nhất. Ở mẫu 40 hàm chỉ vì `floating-point return value is not rendered`: 23 hàm để V0 lúc vào tới lệnh trả về trên một đường nào đó, 14 hàm để V0 của một lời gọi, 2 hàm ở cú nhảy, 1 hàm ghi V0. Phần lớn là V0 đi qua mà hàm không chạm tới. Chứng minh "mọi hàm gọi bỏ qua V0" (`CallerIndex::aarch64_callers_ignore_float`) hiện chỉ dùng cho `float_returns_nothing`, và bị chặn khi hàm gọi lại chuyển tiếp V0 lên hàm gọi của nó; cần mở rộng có tính bắc cầu.
- **`indirect jump may continue outside its inferred destinations`:** 62 trong 118 hàm chỉ vì lý do này ở `libkrypton`: các hàm gán chỉ số là hằng rồi `b` vào giữa một dispatch dùng chung (mã báo lỗi); chỉ số không đi qua guard của chính hàm. Hướng vá: tính đích của dispatch với chỉ số hằng ấy thành `goto`.
- **`block continuation is unresolved`:** tập trung ở `libtt_c2pa_sdk` (308 hàm chỉ vì lý do này), `libmetasec_ov` (128), `libbdhm_native` (64), `libbytevc1enc` (45). Các dạng đã thấy:
  - `match` của Rust tra bảng theo một byte nạp từ bộ nhớ (discriminant của enum) mà không có phép so sánh biên nào (`ldrb w9, [x8]; …; ldrb w11, [x12, x9]; add x10, x10, x11, lsl #2; br x10`): biên chỉ có trong kiểu của Rust, không có trong mã máy, nên thuộc nhóm B (mục 6).
  - Get-PC thunk của `libmetasec_ov` (10.7): đo lại chỉ 54 trong 326 vị trí khác nhau có dạng này; phần lớn các vị trí còn lại là bảng nhảy.
  - Tail call qua vtable có PAC trong một hàm tự gọi lại bằng `b` về đầu hàm (`libbytevc1enc` `0x11b854`): X30 ở đầu vòng là phi của giá trị lúc vào và giá trị sau `autiasp`, nên `pac` không gỡ được cặp ký và xác thực, và `br x16` không được nhận là tail call. Cần lan truyền "X30 như lúc vào" qua phi như `joined_entry_offset` làm với SP (10.11).
  - Base của bảng nạp từ ô stack (GCC `-O0`/`-O1`: `ldr x1, [x29, #0x68]`): cần chứng minh ô không đổi từ lúc ghi.
- **`std::__terminate` và `__cxa_rethrow` của libc++abi link tĩnh không tên** (`libprofiler`, `libbytevc1enc`): `std::__terminate` có `catch (...)`, nên chứng minh "không trả về" không đứng được, và văn bản của hàm gọi chúng chạy tiếp vào hàm kế tiếp. Ví dụ `libprofiler` `0x2561c`: sau lời gọi `0x5fdf8` (mã của nó khớp `__cxa_rethrow`: kiểm lớp ngoại lệ `CLNGC++\0`, rồi gọi lần lượt những hàm khớp `_Unwind_Resume_or_Rethrow`, `__cxa_begin_catch` và `std::__terminate`) là thân của hàm `0x2564c`, với phép ký PAC trên một X30 mà lời gọi để không xác định (`__aarch64_pointer_auth_ia_sign(…, x30=unknown_x30_…)`). Trên cả bộ có 228 hàm `partial` còn in phép ký PAC như vậy (211 ở hai thư viện này; 120 hàm chỉ vì `N unknown values are read`), dấu hiệu của dạng này hoặc của vòng PAC ở trên; chưa phân loại hết.
- Các mục khác của 10.7 (đoạn có lời gọi mà hàm tới hai lần trở lên; đoạn lá không có bằng chứng phía callee; phần không dùng của V8–V15) chưa đổi.

---

## 12. Batch 30 — Gấp hằng `IndirectJump` trong SCCP, PAC qua vòng lặp, Demanded Bits `V8..V15`, Bắc cầu `aarch64_callers_ignore_float` & Get-PC Link-Reader Thunks

Batch 30 xử lý trực tiếp 5 nhóm nguyên nhân `partial` còn mở tại mục 10.7 và 11.7 mà không nới lỏng bất kỳ bất biến strict soundness nào:

1. **Gấp `Terminator::IndirectJump` hằng số trong SCCP (`src/decompile/sccp.rs`):**
   - Khi SCCP chứng minh biểu thức đích của `Terminator::IndirectJump { target }` là một hằng số `Value::Constant(addr)` khớp với một khối đã khôi phục trong đồ thị hàm (ví dụ hàm gán chỉ số hằng rồi nhảy vào khối dispatch dùng chung), terminator được chuyển thành `Terminator::Jump(dest_block)` kèm tính lại CFG, dominator tree và dọn `Phi` không còn cạnh vào.
2. **Gỡ cặp ký/xác thực PAC (`paciasp`/`autiasp`) qua phép hợp `Phi` đầu vòng lặp (`src/decompile/pac.rs`):**
   - Bổ sung `joined_entry_stack_offset` cho `Modifier::EntrySp` và nghiệm điểm bất động nhỏ nhất `entry_or_restored` trên `Phi` 64-bit để khi hàm tự quay về đầu vòng lặp sau `autiasp`, `X30` hợp từ `entry_x30` và giá trị đã xác thực vẫn được chứng minh là `X30` lúc vào, giúp `br x16` cuối hàm nhận diện đúng tail call có PAC.
3. **Phân tích bit thực sự được đọc (`condense_demand`) trên lát thanh ghi `V8..V15` (`src/decompile/condense_demand.rs`):**
   - Chỉ gieo nhu cầu bit từ các gốc HIR thực sự được đặt trong khối còn sống, đồng thời lan truyền mặt nạ bit chính xác cho `Effect::Aarch64Float`, `Effect::Aarch64FloatFixed` và `Effect::Aarch64VectorFloat` (gồm `merge_from` cho nửa cao khi ghi scalar 32/64-bit), triệt tiêu `unknown_v8..v15` giả ở 64 bit cao không dùng sau lời gọi AAPCS64.
4. **Mở rộng bắc cầu đồng quy nạp cho `CallerIndex::aarch64_callers_ignore_float` (`src/decompile/return_uses.rs`, `src/decompile/callee_reads.rs`, `src/decompile/xmm_results.rs`):**
   - Dựng bảng khoảng địa chỉ hàm rời nhau từ `.eh_frame` FDE + symbol hàm, cho phép `aarch64_callers_ignore_float` leo ngược tối đa độ sâu `6` qua các hàm gọi chuyển tiếp `V0` (xử lý chu trình đồng quy nạp), đồng thời dùng chứng minh này cho `float_returns_nothing` và miễn trừ `FloatReturnNotRendered` trên `Aapcs64` khi hàm không tự ghi giá trị mới vào `V0` (`!WRITTEN`).
5. **Nhận diện Get-PC Link-Reader Thunk có khung stack âm cân bằng (`src/decompile/outlined.rs`, `src/analysis.rs`):**
   - `aarch64_get_pc_thunk_dest` nhận diện cả `mov xD, x30; ret` lẫn dạng cấp phát stack âm cân bằng lưu `x30`, nạp lại đúng ô đó vào `xD` (`D < 18`), khôi phục toàn bộ thanh ghi khác và `SP` rồi `ret`, giúp cả bộ theo dõi CFG (`Aarch64TargetTracker::step_call`) lẫn `outlined::lift` gán thẳng `xD := call_va + 4` và giải được nhánh `br` kế tiếp.

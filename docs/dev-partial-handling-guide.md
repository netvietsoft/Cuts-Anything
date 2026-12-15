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

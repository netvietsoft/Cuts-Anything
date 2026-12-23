# Điểm yếu của Cuts Anything 0.2.0 khi giải mã ARM64 (.so) và lộ trình nâng cấp

Nguồn số liệu: 45 file `.so` (215.674 hàm) đã dịch ngược bằng `cuts sweep-export`. Có 46.650 hàm `partial` (21,6%), 0 hàm `failed`.
Mọi con số có đánh dấu "mẫu" là ước lượng từ mẫu, không phải đếm toàn bộ.
Script đo nằm ở `scripts-local/` (partial-stats.ps1, partial-reasons-sample.ps1, partial-combos.ps1, unmodeled-mnemonics.ps1).

## 1. Hiểu đúng về "partial"
- Trong các hàm `partial`, 91,7% lệnh (7,93 triệu / 8,64 triệu) vẫn được dựng chính xác (`rendered_exact`), 6,9% `partial`, 1,4% `opaque`.
  Phần lớn hàm `partial` chỉ thiếu một vài chỗ nhỏ. Điểm cần sửa là các chỗ thiếu đó, không phải tầng dịch nói chung.
- Cuts Anything cố ý không báo `complete` khi còn một giá trị không chắc chắn (ví dụ giá trị float trả về). Một phần số `partial` là hệ quả của việc "trung thực", không phải lỗi giải mã.

## 2. Nguyên nhân (mẫu 669 hàm `partial` trên 12 thư viện, theo chẩn đoán `read-decompilation-diagnostics`)

| Nhóm | Hàm chỉ bị nhóm này | Ghi chú |
| --- | ---: | --- |
| FP không được hiển thị (giá trị trả về / tham số float) | 43% | `floating-point return value is not rendered` 42%, `call argument` 20%, `order between integer and fp parameters` 10% |
| Lệnh chưa mô hình hóa + giá trị unknown | 16% | unmodeled 6% riêng, unknown-values + unmodeled 10% |
| Luồng điều khiển chưa phân giải | 10% | `block continuation is unresolved` |
| Giá trị unknown đứng riêng | 10% | thường là hệ quả của nhóm trên |
| Tổ hợp nhiều nhóm | còn lại | |

Nếu chỉ sửa nhóm FP: ước tính khoảng 43% hàm `partial` (tương đương ~9% tổng số hàm) chuyển thành `complete`. Đây là ước lượng từ mẫu.

## 3. Việc cần làm, theo thứ tự ưu tiên

### P1. Hiển thị FP return/argument cho AAPCS64 (giá trị lớn nhất)
- Nơi liên quan: `src/decompile/xmm_results.rs` (tài liệu thiết kế ở đầu file), `callee_reads.rs`, thông báo `pipeline.rs:1698`, `listing.rs:488`.
- Hiện trạng theo chính tài liệu trong file: pipeline chỉ quan sát thanh ghi số nguyên ở lệnh return/call; "Row 83" chỉ dựng được giá trị trả về cho SysV/AAPCS64/Go, còn tham số FP thì báo lại chứ không đặt vào đúng vị trí.
- Hướng làm: với AAPCS64, tham số float dùng v0..v7 độc lập với x0..x7 (theo lớp giá trị), nên khi đã có prototype (từ `protos/libc.rs`, DWARF, hoặc suy luận từ thân hàm) thì đặt tham số theo quy tắc cấp phát NGRN/NSRN thay vì đánh số theo vị trí.
- Rủi ro: cần giữ nguyên chính sách "không báo complete khi không chắc". Cần bộ test thực thi so sánh như các cổng kiểm tra hiện có.

### P2. Bổ sung lệnh FP/NEON chưa có (đo từ 3.955 vị trí lệnh chưa mô hình hóa trong mẫu)

| Số lần | Lệnh | Ghi chú |
| ---: | --- | --- |
| 611 | `fnmul` (scalar) | thiếu hẳn: `Aarch64FloatOp` không có phép nhân đảo dấu; thêm mã `0x1e20_8800` cạnh `Multiply` trong `aarch64_fp_ir.rs` |
| 392 / 103 / 151 / 92 | `fsub`, `fdiv`, `fmul`, `fmla` (dạng vector và theo lane) | vector FP số học |
| 227 / 161 / 103 | `scvtf`, `ucvtf`, `fcvtzs` (dạng vector) | chuyển đổi int-float |
| 103 / 81 / 78 / 60 / 24 | `umull`, `umlal`, `umlal2`, `umull2`, `smlal` | nhân mở rộng, thêm vào `three_different` trong `aarch64_simd_ir.rs` |
| 97 / 35 | `bic`, `orr` (vector, hằng số tức thời) | |
| 86 / 74 / 37 | `fcmeq`, `fcmgt`, `fcmge` | so sánh vector FP |
| 61 / 33 | `frecps`, `frecpe` | |
| 71 | `bl $+0x4` | thủ thuật lấy PC trong asm viết tay |
| còn lại | `urhadd`, `fmin/fmax(nm)`, `fabs`, `fcvtl`, `fabd`, `smax/smin`, `fccmp`, `usubl`, `sqadd`, `frintm`, `fmov` (hằng vector)... | |

Cơ chế sẵn có: SIMD đi qua `Value::Aarch64Intrinsic`, nghĩa được định nghĩa trong `src/aarch64_intrinsic.rs`.
Hai thư viện hưởng lợi nhiều nhất: libfftw3, libARSPM, libMTFilterKernel, libPVG* (code tối ưu NEON).

### P3. Phân giải nhảy gián tiếp qua nhiều block (`br` chiếm 255/267 chỗ "continuation unresolved" trong mẫu)
- Nơi liên quan: `src/aarch64_jump_table.rs`, hàm `infer_general` / `infer_guarded`.
- Nguyên nhân đã xác minh trên `libdexvmp` (hàm `0x239f4`): chuỗi `cmp w8,#0x12 ; b.hi ; ldrsw x8,[x27,x9,lsl#2] ; add x8,x8,x27 ; br x8` là một bảng nhảy chuẩn,
  nhưng `x27` (địa chỉ bảng) được gán bằng `adrp+add` ở **block đầu hàm** (`0x23a60`), còn bộ nhận dạng chỉ chấp nhận phần thiết lập bảng nằm **ngay trong block dispatch** (tối đa 12 lệnh).
  Kết quả: hàm dài 1.980 byte nhưng chỉ giải mã được 54 lệnh, và phần thân sau lệnh `br` bị bỏ mất.
- Hướng làm: thay cửa sổ lệnh cục bộ bằng lan truyền hằng số theo định nghĩa đến được (reaching definitions) qua dominator, để tìm giá trị của thanh ghi địa chỉ bảng.
  Cách này cũng giúp mọi mã do compiler tối ưu (hoist địa chỉ bảng ra khỏi vòng lặp), không chỉ libdexvmp.
- 12 vị trí `invalid` (opcode không giải mã được) nên được liệt kê riêng để kiểm tra có phải dữ liệu nằm lẫn trong code hay không.
- Ngoài phạm vi đề xuất: gỡ làm phẳng luồng điều khiển (CFF) cho riêng lớp bảo vệ của libdexvmp. Đó là gỡ bảo vệ, không phải cải thiện bộ dịch ngược nói chung.

### P4. Đo lường để không phải đoán nữa
- `sweep-export` hiện chỉ ghi trạng thái `complete/partial`, không ghi lý do. Nên thêm cột "lý do chính" vào TSV để thống kê trực tiếp.
- Dùng 45 thư viện này làm bộ đo hồi quy: theo dõi tỷ lệ `partial` theo từng thư viện sau mỗi thay đổi (hiện: tổng 21,6%; libdexvmp 43%, libARSPM 34%, libPVGColorFunctions 32%).
- Phần phủ: ngoài `unreached_executable_bytes` (libdexvmp bỏ sót 241.788 byte mã, khoảng một nửa vùng thực thi), có thể thêm bước quét prologue để tìm hàm không có symbol.

## 4. Điều kiện để bắt đầu nâng cấp
- Máy chưa có Rust. Cần Rust 1.98.1 (theo `rust-toolchain.toml`) và MSVC Build Tools (hoặc MinGW-w64), rồi `cargo build --profile dist`.
- Mã nguồn có sẵn bộ test cho `aarch64_jump_table`, `aarch64_simd_ir`, `xmm_results`, nên có thể viết test trước khi sửa.
- Giấy phép Apache-2.0 cho phép sửa đổi.

## 5. Cập nhật sau khi đo thêm và sửa mã (nhánh `fnmul-support`)

### Hai nhận định ở phần 3 và báo cáo ngoài đã được đính chính bằng số đo
- **"Vùng chưa khám phá 33–52%" là số đo gây hiểu nhầm.** Ở `libarkernel3`, một khoảng duy nhất (offset 0 đến `0x55ee30`, tức 5,63 MB trên tổng 5,67 MB "unexplored") là phần đầu đoạn r-x:
  header ELF, `.dynsym`, `.dynstr`, `.rela.dyn`, `.rodata`, `.eh_frame`. Đó là dữ liệu, không phải mã. Trong `.text` (11,6 MB) chỉ còn ~35 KB (0,3%) chưa giải mã.
- **Không cần thêm bước tìm hàm từ relocation.** Khi chỉ tính các section có cờ thực thi, số con trỏ hàm trong `R_AARCH64_RELATIVE` mà chưa là đầu hàm là 0 ở libarkernel3, libARKernelInterface, libLayerFlow, libaicodec (20/8.032 ở libManis).
  Phép đo ban đầu ("1.792 con trỏ bị bỏ sót") sai vì tính cả con trỏ trỏ vào `.rodata` (chuỗi ký tự).
- Mỗi thư viện có một "hàm" giả `sub_0` ở địa chỉ 0 (vùng header ELF). Chưa sửa; mỗi lib thêm đúng một hàm `partial` vô nghĩa.

### Đã sửa trên nhánh `fnmul-support` (`5b33303`, `62aeb2f`, `da4fac7`, `f6aacd2`, `e78d20b`, `e420e0d`, `42c5bee`, `fba6e67`, `19ef824`, `452b0f8`, `caa7490`)
1. **Batch 1–3 (`5b33303`, `62aeb2f`, `da4fac7`):**
   - `FNMUL` scalar (schema 60) và 16 lệnh NEON vector FP (`fsub`, `fdiv`, `fmls`, `fmax`, `fmin`, `fabs`, `scvtf`, `ucvtf`, `fcvtzs`, `fcvtzu`, `fcmeq`, `fcmgt`, `fcmge`, `fmaxnm`, `fminnm`, `fabd`).
   - Loader ELF chấp nhận file bị cắt cụt: `libmfxkit.so` (cắt ở 773.652/1.307.184 byte) từ 0 hàm lên `235` hàm.
   - Hiển thị chuỗi tối đa `2.048` ký tự (trước là 200); sửa false positive `FloatReturnNotRendered` khi hàm không chạm FP (`!float_touch`).
2. **Batch 4 (`f6aacd2` — schema 60):**
   - Số học & rút gọn NEON số nguyên (`smax`/`smin`, `umax`/`umin`, `urhadd`, `uabd`/`sabd`, `uaddl`/`saddl`, `usubl`/`ssubl`, `uabdl`/`sabdl`, `uaddw`/`saddw`, `usubw`/`ssubw`, `umull`/`smull`, `umlal`/`smlal`, `umlsl`/`smlsl` và dạng `2`).
   - Vector FP mở rộng: làm tròn (`frintn`/`frintm`/`frintp`/`frintz`/`frinta`/`frintx`/`frinti`), ước lượng/bước nghịch đảo (`frecpe`/`frecps`/`frsqrte`/`frsqrts`), mở rộng (`fcvtl`/`fcvtl2`), so sánh với 0 (`fcmlt`/`fcmle`), phép nhân theo phần tử (`fmul`/`fmla`/`fmls` theo lane).
   - Hằng số tức thời vector (`orr`, `bic`, `fmov`).
3. **Batch 5 (`e78d20b` — schema 60 + phân giải CFG/ABI):**
   - `bl $+0x4` dựng thành ghi trực tiếp `x30 = pc + 4` (`Exact`).
   - Scalar FP & chuyển đổi V-reg (`fccmp`/`fccmpe`, `fabd`, `faddp` hai lane, `fmul`/`fmla`/`fmls` scalar theo phần tử, `scvtf`/`ucvtf`/`fcvtzs`/`fcvtzu` trên thanh ghi `V` và fixed-point) cùng khôi phục lane cho `Aarch64FloatFixed` trong `calls::written_lane`.
   - Dịch bit làm tròn (`srshr`/`urshr`/`srsra`/`ursra`/`rshrn(2)`) và nhân/cộng-trừ mở rộng theo lane (`smull`/`umull`/`smlal`/`umlal`/`smlsl`/`umlsl`/`mla`/`mls` với `RepeatLane`).
   - Mở rộng bộ phân giải bảng nhảy AArch64 (`aarch64_jump_table.rs`) hỗ trợ `adrp+add` kéo lên block dominator phía trước và các lệnh `mov` xen kẽ trong block dispatch; nhận diện tail call gián tiếp qua thanh ghi ở resolver thunk không ghi bộ nhớ (`structure_tail.rs`).
   - Lọc `FloatReturnNotRendered` giả ở điểm `return` mà giá trị `RESULT` chỉ đến từ các hàm `void` hoặc trả về kiểu nguyên (`free`, Itanium C++ `operator delete`/`new`, `__cxa_*`, v.v.).
4. **Batch 6 (`e420e0d` — CFG, vtables, jump tables & FP read width):**
   - Siết CFG AArch64, thu hẹp chiều rộng đọc FP (`aarch64_narrow_fp_reads` theo profile `use_types`), mở rộng phân giải bảng nhảy (`aarch64_jump_table.rs`) / `structure_tail.rs`, và lọc hàm giả `sub_0` tại địa chỉ header ELF (`discovery.rs`: `sub_0(` giảm từ `32` xuống `1` trên toàn bộ 45 thư viện).
5. **Batch 7 (`42c5bee` — IR schema 60 NEON, LD3/ST3 & FP16):**
   - Bổ sung scalar `FCVT` H<->S/D (`aarch64_fp_ir.rs`), 11 intrinsic mới bao gồm `Deinterleave3`/`Interleave3` cho `LD3`/`ST3` (`aarch64_intrinsic.rs`, `aarch64_pe_gaps_ir.rs`), mô phỏng `f16` (`emulate/eval.rs`), và các dạng vector FP16 `.4h`/`.8h`, `FCVTL(2)`, `FCVTN(2)`, phép toán across-lanes & NEON integer (`aarch64_vector_fp.rs`, `aarch64_simd_ir.rs`, `ssa.rs`).
6. **Batch 8 (`fba6e67` — AArch64 CallerIndex, Itanium/callee float bounds & ordered float call args):**
   - Mở rộng `CallerIndex` sang `aarch64` (`scan_aarch64`, theo dõi `.dynsym`, `ADRP+ADD`, phân tích bảo toàn `BL`/`BLR` và `float_handed_on` cho `v0..v3`).
   - Thêm `itanium_sig.rs` để phân tích chữ ký Itanium C++ bảo toàn (`float_param_upper_bound`, `is_ctor_or_dtor`, `ordered_parameters`, `ordered_entry_parameters`) và bộ phân tích float nội bộ module (`callee_reads::summarize_callee_float` trên IR schema 60).
   - Kích hoạt thu hồi tham số float có thứ tự cho AAPCS64/SysV (`calls.rs`, `ssa_build::float_call_args`), sửa `observes_results`/`hidden[0]` dùng `entry_returns`, mở rộng `xmm_results::excuse(..., use_types)` (tham số C++/nội bộ, ctor/dtor, `void setter`, `fcvtzs -> x0`), và sắp xếp lại tham số hỗn hợp GPR+FPR từ prototype/Itanium khi không mơ hồ (`pipeline.rs`).
7. **Batch 10 (`19ef824` — Hoàn tất các lệnh ARM64 NEON/FP16 & `bl $+0x4` ở schema 60):**
   - Bổ sung lưu đơn phần tử `ST3` và `ST4.D` (`aarch64_pe_gaps_ir.rs`, sửa thứ tự tham số `emulate::eval::fused`), toàn bộ nhóm scalar `FEAT_FP16` (`ftype = 0b11`, 16-bit arithmetic, extrema, FMA, unary, `fmov`/`fcmp`/`fccmp`/`fsel`, `aarch64_fp_ir.rs`), và nhận dạng `bl $+0x4` ngoài hàm dạng noreturn (`0x9400_0001`).
8. **Batch 11 (`452b0f8` — Nhận diện đầy đủ `JNIEnv*` / `JavaVM*` Android NDK & `JNINativeMethod`):**
   - Thêm `src/decompile/library_types/jni.rs` mô hình hóa đủ bảng `JNINativeInterface` (233 slot, `0x000..=0x740`), `JNIInvokeInterface` (8 slot, `0x00..=0x38`), `_JNIEnv`, `_JavaVM`, `JNINativeMethod` (chỉ bật cho ELF 64-bit dưới `use_types`, giữ nguyên hoàn toàn `type_shim` Windows).
   - Quét bảng `JNINativeMethod` trong ELF `PT_LOAD` (`scan_elf_jni_methods`), phân giải tên export `Java_*` (kể cả overload `__<sig>` và ký tự escape Table 2-1), `JNI_OnLoad`/`JNI_OnUnload`, và ký hiệu Itanium `_Z...7_JNIEnv`/`7_JavaVM` không mơ hồ.
   - Theo dõi con trỏ `JNIEnv*`/`JavaVM*` qua `Phi`, spill ngăn xếp, và out-param của `GetEnv`/`AttachCurrentThread`/`GetJavaVM` (`calls::jni_indirect_calls`), đổi lời gọi offset thô thành `env->Method(...)` / `vm->Method(...)` với đầy đủ tên, số lượng và kiểu tham số/trả về JNI (`jstring`, `jclass`, `jbyteArray`, v.v.).
9. **Batch 12 (`caa7490` — Suy luận chữ ký liên hàm cho `sub_*`, `.plt` stub & đồng quy nạp chu trình):**
   - Nối `.plt` stub + bảng symbol (`import_slots()`, `function_symbols()`) vào `CallerIndex` (`MAX_AARCH64_CALL_DEPTH = 4`, nhận biết caller có symbol không trả float, và callee `.plt`/Bionic 0-float như `__errno`, `__system_property_*`, `__android_log_write`, `free`, `_ZdlPv`).
   - Thêm phân giải đồng quy nạp khi gặp đệ quy/chu trình trong `compute_float_upper_bound` & `compute_float_returns_nothing` (`MAX_FLOAT_DEPTH = 8`, `MAX_FLOAT_BODIES = 128`), hợp nhất nhánh `ENTRY | RESULT` và đuôi nhảy `Exit::Leave` trong `xmm_results::excuse`, và thêm `StoredReads::exact_pure_float_arity` để thu hồi chính xác hàm `sub_*` thuần float kể cả khi caller ghi tạm `x0`.

### Kết quả đo thực tế trên 45 thư viện `.so` (`C:\Users\ADMIN\Desktop\SO\In`)
| Mốc | Tổng số hàm | `complete` | `partial` | `failed` | Mẫu lệnh chưa mô hình (14 lib) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Bản gốc (`v0`) | 215.674 | 169.024 (78,37%) | 46.650 (21,63%) | 0 | 3.955 |
| Đợt 3 (`v3`, `da4fac7`) | 215.909 | 173.083 (80,16%) | 42.826 (19,84%) | 0 | 2.571 |
| Đợt 5 (`v4`, `e78d20b`) | 215.909 | 175.708 (81,38%) | 40.201 (18,62%) | 0 | 425 (−89,3% vs gốc) |
| Đợt 8 (`v5`, `fba6e67`) | 215.878 | 183.177 (84,85%) | 32.701 (15,15%) | 0 | 92 (−97,7% vs gốc) |
| **Hiện tại (`v6`, `caa7490`)** | **215.878** | **185.421 (85,89%)** | **30.457 (14,11%)** | **0** | **9 (−99,8% vs gốc)** |

Tổng kết so với `v5`: `+2.244` hàm chuyển từ `partial` sang `complete` (**0/45** thư viện bị tăng `partial`, **0** hàm lỗi; tổng cộng đã giảm **16.193** hàm `partial` so với bản gốc `v0`, tương đương `-34,7%`). Một số thư viện giảm `partial` nổi bật (`v0 -> v5 -> v6`):
- `libfantasy`: `1.770 -> 1.292 (v5) -> 462 (v6)` (`-1.308` vs `v0`, **`-830` vs `v5`**, còn `6.458/6.920 complete` = `93,3%`)
- `libarkernel3`: `10.767 -> 8.132 (v5) -> 7.499 (v6)` (`-3.268` vs `v0`, **`-633` vs `v5`**)
- `libARKernelInterface`: `12.281 -> 8.770 (v5) -> 8.486 (v6)` (`-3.795` vs `v0`, **`-284` vs `v5`**)
- `libManis`: `2.971 -> 1.558 (v5) -> 1.446 (v6)` (`-1.525` vs `v0`, **`-112` vs `v5`**)
- `libLayerFlow`: `2.133 -> 1.412 (v5) -> 1.338 (v6)` (`-795` vs `v0`, **`-74` vs `v5`**)
- `libARSPM`: `4.690 -> 3.203 (v5) -> 3.160 (v6)` (`-1.530` vs `v0`, `-43` vs `v5`)
- `libaicodec`: `1.013 -> 625 (v5) -> 583 (v6)` (`-430` vs `v0`, `-42` vs `v5`)
- `libPVGVideoCodec`: `398 -> 273 (v5) -> 234 (v6)` (`-164` vs `v0`, `-39` vs `v5`)
- `libPVGImageCodec`: `2.171 -> 1.242 (v5) -> 1.213 (v6)` (`-958` vs `v0`, `-29` vs `v5`)
- `libMtlabSign`: `9 -> 4 (v5) -> 3 (v6)` (`60/63 complete`, **`95,2%`**)
- `libbytehook`: `33 -> 22 (v5) -> 22 (v6)` (`330/352 complete`, `93,8%`; phục hồi `vm->GetEnv`, `env->FindClass`, `env->RegisterNatives` ở `JNI_OnLoad`)
- `libdexvmp`: `173 -> 172 (v5) -> 172 (v6)` (`230/402 complete`, giữ nguyên các dispatcher VMP `br`; phục hồi `vm->GetEnv` ở `JNI_OnLoad`)

**Kết quả nhận diện JNI (`C:\Users\ADMIN\Desktop\SO\out` ở `v6` so với `v5`):**
- Tổng số lời gọi JNI có tên (`env->` / `vm->`) trên 45 thư viện tăng từ **0 (`v5`) -> 827 (`v6`)** (`807` `env->...`, `20` `vm->...`; tổng `914` lời gọi phương thức dạng `->[A-Z]...(` kể cả con trỏ C++ nhúng JNI), kèm kiểu JNI chính xác (`JNIEnv *`, `JavaVM *`, `jstring`, `jclass`, `jbyteArray`, `jint`, v.v.).
- Các thư viện hưởng lợi mạnh nhất:
  - `libarkernel3_android`: `708` lời gọi JNI (`706 env->`, `2 vm->`); số lời gọi thô `(**(uint64_t*)(*...))` giảm từ `508 -> 43` (**−91,5%**).
  - `libbuffer_pgl`: `32 env->`; lời gọi thô giảm `26 -> 0` (**100%**).
  - `libhttpelf`: `20 env->`; lời gọi thô giảm `29 -> 10` (`-19`).
  - `libAIModelKit`: `20 env->`; lời gọi thô giảm `254 -> 244` (`-10`).
  - `libfile_lock_pgl`: `12 env->`; lời gọi thô giảm `11 -> 0` (**100%**).
  - `libMtlabSign`: `env->NewStringUTF(...)` trong `Java_com_meitu_mtlab_hmacsha_HmacSHA1Sign_getSign`; `libbytehook`: `vm->GetEnv`, `env->FindClass`, `env->RegisterNatives` trong `JNI_OnLoad`.

Phân bố nguyên nhân `partial` còn lại (mẫu `666` hàm trên 12 thư viện `v6` so với `668` hàm ở `v5`):
- `instruction is not modeled; its results are unknown`: giảm từ `26%` (`v3`) -> `7%` (`v4`) -> `6%` (`v5`) -> **`0%` (`3/666` ở `v6`)**. Trong toàn bộ `9` mẫu lệnh chưa mô hình trên 14 thư viện lớn ở `v6` (giảm từ `92` ở `v5`): `2` `sqabs v3.8h`, `2` `stg` (MTE tag store), `1` `fcvtzu` vector fixed-point, `1` `fmaxnmp`, `1` `fminnmp`, `1` `bl $+0x4`, `1` `invalid opcode` (`libmfxkit`).
- `source IR coverage is partial`: giảm từ `27%` (`v3`) -> `8%` (`v4`) -> `6%` (`v5`) -> **`0%` (`3/666` ở `v6`)**.
- `N unknown values are read`: **`8%`** (`56/666`, đa phần là kết quả gián tiếp từ các nhánh nhảy gián tiếp `br` VMP).
- Nhóm `FP-render` thuần túy (hàm gọi callee gián tiếp qua vtable/con trỏ hàm hoặc không rõ thứ tự `GPR+FPR` khi đã có `float` trên nhiều thanh ghi): **`80%`** (`531/666`; cụ thể `floating-point return value` `50%`, `call argument` `28%`, `mixed order` `15%`), và nhóm `control-flow` thuần túy (`br [flow=indirect_branch]` VMP/jump gián tiếp): **`11%`** (`76/666`).

Kiểm thử thư viện (`cargo test --lib --jobs 2 -- --test-threads=4` trên `caa7490`): **`2.870 passed; 6 failed; 27 ignored`** (0 cảnh báo biên dịch trong phần code mới/sửa; vẫn chỉ có 6 test lỗi ACL `%LOCALAPPDATA%` vốn có trên Windows ở bản gốc: `public_cached_container_is_not_served_as_local`, `public_semantic_pack_is_not_served_as_local_cache`, `graph_writers_do_not_follow_links_planted_below_the_object_directory`, `graphs_of_a_received_store_are_labelled_or_recomputed_never_verified`, `local_public_graph_file_is_not_a_cache_hit`, `local_sweep_refuses_public_inventory_before_cached_page`). Toàn bộ 45 file `.c` và `INDEX.csv` trong `C:\Users\ADMIN\Desktop\SO\out` đã được xuất lại bằng bản release từ `caa7490` (`45` thư viện, `215.878` hàm, `0` lỗi).

### Phần `partial` còn lại (bản chất bất khả quy / bảo toàn tính đúng đắn)
- Phần lớn `30.457` hàm `partial` còn lại đến từ thiết kế trung thực có chủ đích của Cuts Anything: hàm thiếu chữ ký gọi con trỏ hàm / virtual method (`vtable`) có thể đọc/trả về float (`FP-render`), hàm nhận đồng thời GPR và FPR nhưng nội thân không cố định được thứ tự ABI, hoặc nhánh nhảy gián tiếp không xác định (`br xN` / VMP control-flow flattening trong `libdexvmp`) và một nhúm opcode hiếm (`sqabs`, `stg`, `fmaxnmp`/`fminnmp`, `invalid opcode` ở `0x0` của `libmfxkit` bị cắt). Việc giữ trạng thái `partial` ở đây tránh bịa chữ ký sai ABI hoặc phá vỡ ranh giới bảo toàn của bộ dịch ngược.

## 6. Batch 13 — Tích hợp giải mã Python Bytecode (`.pyc`) & tự bóc PyInstaller (`CArchive` + `PYZ`)

- **Parser & Marshal (`src/pyc.rs`):** Nhận dạng header `.pyc` (Python `2.7` 8 byte metadata, `3.6` 12 byte, `3.7–3.14` 16 byte `PEP 552`), giải mã Marshal v2/v3/v4 có giới hạn an toàn tài nguyên (`MAX_MARSHAL_DEPTH`, `MAX_CODE_OBJECTS`), xử lý đúng thứ tự cấp phát slot `FLAG_REF` (`0x80`), phân giải `co_exceptiontable` (Python `3.11+`), và liệt kê phẳng toàn bộ cây `CodeObject` (`<module>`, lớp, phương thức, hàm lồng nhau).
- **Wordcode & Mã giả Python (`src/pyc_ops.rs`, `src/pyc_pseudocode.rs`):** Giải mã wordcode Python `3.6–3.14` (gồm bảng opcode & số từ `CACHE` nội tuyến của Python `3.11–3.14`, đã đối chiếu trực tiếp với Python `3.13.17`), ghép biểu thức qua stack tượng trưng và dựng mã giả Python có cấu trúc (`import`, `from ... import`, `class`, `def`, `for`, `if`/`continue`, `try`/`except ... as ...:`, `with`, f-string), giữ nguyên cờ `partial` tường minh khi gặp opcode lạ.
- **Tự bóc PyInstaller (`src/pyinstaller.rs`):** Nhận diện cookie `CArchive` (`MEI\x0c\x0b\x0a\x0b\x0e`, cả bản `88` byte lẫn `24` byte) gắn ở cuối `.exe`/ELF/Mach-O hoặc `.pkg` độc lập, phân tích kho `PYZ\0` (nén zlib giới hạn kích thước) và tự tổng hợp header `.pyc` hợp lệ cho script `'s'` / module `'m'`/`'M'` / `PYZ` khi trích xuất (`materialize`) hoặc quét hàng loạt (`pyc_sweep.rs`, `pyc_store.rs`).
- **CLI, MCP & Fuzz:** Bổ sung `cuts pyc-dump <target> --text` (giải mã một lệnh cho `.pyc`, `.pyz`, `.pkg`, hoặc `.exe` PyInstaller) cùng nhóm lệnh `pyc-code` / `pyc-decompile` / `pyc-sweep-*`, `8` MCP tool `*_pyc_*` trong nhóm `--tools bytecode`, và `2` parser/fuzz family mới (`pyc`, `pyinstaller`) có target khớp `100%` trong `fuzz/`.
- **Kiểm thử sau nâng cấp:** `fuzz_targets` `4/4 passed`, `python_pyc_pyinstaller` `2/2 passed` (gồm `.pyc` biên dịch thật bởi Python `3.13.17` và PE `.exe` đóng gói `CArchive` + `PYZ`), `every_tool_declares_explicit_hints` `1/1 passed`, `8/8` test tích hợp khác `passed`, `cargo test --locked --lib -- --test-threads=4`: **`2.873 passed; 6 failed; 27 ignored`** (vẫn chỉ là `6` lỗi ACL `%LOCALAPPDATA%` vốn có trên Windows).

## 7. Batch 14 — Nâng cấp toàn diện 3 nhóm (12 module mới, 12 lệnh CLI, 11 MCP tool, 6 fuzz family)

Triển khai hoàn chỉnh 3 nhóm năng lực dịch ngược chuyên sâu với kiến trúc tái tạo mã thật, không sinh hàm rỗng hay mã stub:

- **Nhóm 1 — Di động & Game Engine:**
  - `src/lua_bc.rs`: Giải mã Lua 5.1–5.4 (`\x1bLua`), LuaJIT 2.0/2.1 (`\x1bLJ`) và bọc Cocos `.jsc`/`.luac` (zlib + XXTEA tường minh `--xxtea-key`/`--xxtea-sign`), khôi phục `local`, vòng lặp `for`, rẽ nhánh `if/else` và biểu thức.
  - `src/asar.rs`: Phân tích header Chromium Pickle của Electron `app.asar` và giải nén an toàn qua `materialize` (`ArtifactKind::Asar`).
  - `src/hermes.rs`: Parser + lifter React Native Hermes `.hbc` (v74–v120) -> mã nguồn JavaScript có cấu trúc.
  - `src/il2cpp.rs`: Đọc Unity IL2CPP `global-metadata.dat` (`0xFAB11BAF`), dò bảng `Il2CppCodeGenModule`/`CodeRegistration` trong `libil2cpp.so`/`GameAssembly.dll`, ghi annotation vào `.cuts` và nối thẳng sang `onecall::decompile` (`il2cpp-inspect`, `il2cpp-decompile`, MCP `recover_il2cpp_metadata`).
  - `src/dart_aot.rs`: Phát hiện snapshot Flutter/Dart AOT (`0xf5f5dcdc`, `_kDart*`), quét prologue ARM64/x64 & tham chiếu Object Pool (`x27`/`PP`), giải mã qua `onecall::decompile` (`dart-inspect`, MCP `inspect_dart_aot`).
  - `src/unreal.rs`: Đọc/trích xuất Unreal `.pak` (`0x5A6F12E1`) qua `materialize` + dịch ngược `.uasset` (`0x9E2A83C1`) Kismet Blueprint VM (`EExprToken`) sang mã C#-style (`unreal-dump`, MCP `decompile_unreal_asset`).
- **Nhóm 2 — Tự bóc UPX & Khử làm rối (De-obfuscation):**
  - `src/upx.rs` + `src/pbzx_xz.rs`: Tự bóc tĩnh UPX (`UPX!`) hỗ trợ `NRV2B`/`NRV2D`/`NRV2E` (`le32`/`8`), `LZMA` và bỏ lọc `CT` (`E8`/`E9`) cho ELF/PE mà không chạy mã mẫu (`upx-unpack`, MCP `unpack_upx_binary`).
  - `src/deobfuscate.rs`: Dỡ OLLVM/Hikari Control-Flow Flattening (`while/switch(state)`), rút gọn biểu thức Mixed Boolean-Arithmetic (MBA) & opaque predicate trên $Z_{2^{64}}$, kết hợp giả lập `.init_array` trong sandbox `crate::emulate` để giải mã chuỗi rồi nhúng lại vào mã C (`deobfuscate`, MCP `deobfuscate_function`).
- **Nhóm 3 — Miền chuyên biệt:**
  - `src/spirv.rs`: Dịch ngược shader `SPIR-V` (`0x07230203`) và Direct3D `DXBC` SM4/SM5 (`SHDR`/`SHEX`) -> GLSL 450 đầy đủ câu lệnh, thanh ghi và hàm (`spirv-dump`, MCP `decompile_spirv_shader`).
  - `src/evm.rs`: Dịch ngược bytecode Ethereum `EVM` -> mã hợp đồng Solidity có selector dispatch, `require(...)` và ánh xạ `storage[map_N[...]]` (`evm-dump`, MCP `decompile_evm_contract`).
  - `src/ebpf.rs`: Dịch ngược Linux `eBPF` / Solana `sBPF` (`EM_BPF = 247` & raw) -> mã C kèm tên helper Linux (`bpf_map_lookup_elem`, v.v.) (`ebpf-dump`, MCP `decompile_ebpf_program`).
  - `src/legacy_x86.rs`: Nạp và dịch ngược 16-bit `NE` (Win16 với phân giải ordinal `KERNEL`/`USER`/`GDI`, bảo toàn địa chỉ segment khi phân nhánh) và 16/32-bit `LE`/`LX` qua `iced-x86` -> C (`legacy-dump`, MCP `decompile_legacy_executable`).
- **Kiểm thử tổng lực sau nâng cấp (`task-5456`):**
  - `fuzz_targets`: `4 passed; 0 failed` (bao gồm 6 family mới `lua_bytecode`, `asar`, `hermes`, `il2cpp_metadata`, `unreal_pak`, `spirv`).
  - `all_three_groups_e2e`: `2 passed; 0 failed` (12 ca đầu-cuối chạy qua `cuts.exe`).
  - `cuts-mcp every_tool_declares_explicit_hints`: `1 passed; 0 failed`.
  - 8 suite tích hợp (`annotations`, `build_script`, `cli`, `cli_entry`, `interop_types`, `navigation`, `prototypes`, `python_pyc_pyinstaller`): `57 passed; 0 failed; 1 ignored`.
  - Toàn bộ `--lib` (`cargo test --locked --lib -- --test-threads=4`): **`2.887 passed; 6 failed; 27 ignored`** (chỉ còn 6 test ACL `%LOCALAPPDATA%` `CodexSandboxUsers` vốn có từ bản gốc).

## 8. Batch 15 — Khắc phục toàn diện 14 hạng mục Sổ Lỗi thực chiến (BUG-01..07 & GAP-01..07)

Nâng cấp trực tiếp dựa trên bằng chứng kiểm chuẩn từ 3 bộ mẫu thực tế (*FocoCut 0.5.0*, *1941 Air Attack APK*, và *CupCut Native Bundle `lib.zip`*), giữ nguyên `Cargo.lock`, không thêm crate ngoài và vượt qua `scripts/publication_check.py`:

- **4 module mới & 6 loại kiểm tra/trích xuất mới:**
  - `src/elf_relocs.rs`: Giải mã chuẩn `DT_ANDROID_REL`/`DT_ANDROID_RELA` (nén **APS2** với luồng delta SLEB128 theo nhóm) cùng `DT_RELR`/`DT_REL`/`DT_RELA` cho ELF32/ELF64 (`BUG-03`), khôi phục `.init_array` và toàn bộ bảng `_ZTI`/`_ZTV` (`10,420` class & `10,420` vtable trên `libmiddle-bridge.so`).
  - `src/komprese.rs`: Bộ phát hiện & giải nén tĩnh ByteDance **Komprese (`\x7fKOM\x01`)** có kiểm tra CRC header/metadata và giải mã các nhóm LZMA/LZ4/filter (`GAP-02`), nối `ArtifactKind::Komprese` trực tiếp vào `inspect` và `materialize` cho cả AArch64 (`15.2 MB`) và ARM32 (`11.2 MB`).
  - `src/android_axml.rs`: Bộ giải mã **Android Binary XML (`AXML`, `0x00080003`)** và inspector **`resources.arsc` (`0x000C0002`)** kèm lệnh `cuts axml-dump` & MCP tool `dump_android_axml` (`read_only_hint = true`).
  - `src/unity_fs.rs`: Bộ đọc container **Unity `UnityFS`** (`lz4`/`lz4hc`/`lzma`, block & directory node table) kèm lệnh `cuts unityfs-inspect` & MCP tool `inspect_unityfs` (`read_only_hint = true`, `GAP-07`).
- **Sửa lỗi nền tảng ELF/IL2CPP/DEX/JNI/PE (`BUG-01..07`, `GAP-03..07`):**
  - `src/il2cpp.rs` & `src/artifact.rs` & `src/main.rs`: Hỗ trợ **IL2CPP v31** (`stride 36` method, `returnParameterToken` ở `+0x0C`, `methodStart` ở `+0x24`, `method_count` ở `stride - 24` = `64`), đổi tên enum serialize thành `"il2cpp_metadata"`, và bổ sung `--store` cho `il2cpp-inspect` (`BUG-01`).
  - `src/aarch64.rs`, `src/analysis.rs`, `src/deobfuscate.rs`: Theo dõi anti-disassembly `adr/adrp+add + mov x30, xd; ret` nhảy qua byte rác, giải quyết `madd/adr + csel + br` trong dispatcher CFG OLLVM, đối chiếu tỷ lệ độ phủ với `.dynsym` (`<25%` cảnh báo `partial` thay vì gắn giả `"complete"`), và rút gọn MBA trên thanh ghi (`BUG-02`, `GAP-05`).
  - `src/types/tools.rs`, `src/types/present.rs`, `src/dex_sweep.rs`, `src/android_jni.rs`: `cuts types` suy ABI theo kiến trúc nhị phân (`aapcs64`/`aapcs32` thay vì fallback cứng `sysv-x86_64`, `BUG-04`); `dex-sweep` tách bộ đếm `absent` độc lập (`BUG-06`); `android-jni-binding` phát hiện Split Base APK thiếu `lib/<abi>/lib*.so` (`BUG-07`).
  - `src/decompile/xmm_results.rs`, `src/decompile/calls.rs`, `src/ir/x86_simd*`: Loại bỏ false-positive FP-return trên hàm lá `bti jc; ret` (`[Effect::Nop | Effect::Aarch64Bti { .. }]`, `BUG-05`); thêm `function_has_indirect_call` + lan truyền `JNIEnv*` qua bảng `RegisterNatives` (`GAP-06`); hạ SSE2 `pcmpeqb` + `pmovmskb` (`GAP-06` Rust `hashbrown` SwissTable, `0` `__opaque`).
  - **PE ZIP Overlay, `.pdata` & Chuỗi nối Rust (`GAP-03`, `GAP-04`):** Mở rộng đọc archive overlay `PK\x03\x04` ở cuối file `.exe` qua `inspect`/`materialize` (`FocoCut-Setup-0.5.0.exe` `19` entry) và quét `.pdata` + ánh xạ `LEA [rip+disp32]` trỏ vào bên trong khoảng `[start, end)` của chuỗi nối `.rdata` trên PE lớn.
  - **Mở rộng ARM32 / Thumb-2 (`GAP-01`):** Hoàn thiện nâng IR cho các lệnh `IT`-predicated `POP` nhiều thanh ghi (`popeq.w`), lệnh trả về có điều kiện ở cuối khối `IT` (`popeq {.., pc}`, `bxeq lr`, `ldreq.w pc, [sp], #imm`) ghép cặp với `bx lr` lân cận cùng ghi `LR` trước `SP` writeback, và giải mã relocation `R_ARM_GLOB_DAT`/`R_ARM_JUMP_SLOT` trên ELF32 để nhận diện đúng PLT `noreturn` như `__stack_chk_fail`.
  - **Bổ sung giải mã đầy đủ mảng `fill-array-data` DEX (`GAP-07`):** Nâng giới hạn preview bảng byte/wide lên `64 KiB` trong `src/dalvik_pseudocode.rs` giúp các mảng hằng số DEX giải mã trọn vẹn (`status="complete"`).
- **Kiểm thử & Xác minh `--release` sau chỉnh sửa cuối cùng:**
  - `cargo clippy --locked --tests --message-format=short`: exit `0` (`0` cảnh báo mới ở các file/hàm nâng cấp).
  - `cargo build --locked --release`: exit `0`.
  - `cuts-mcp` (`148 passed; 0 failed`), `ledger_upgrades_e2e` (`3/3`), `all_three_groups_e2e` (`2/2`), `onecall` (`16/16`), `parser_inputs` (`9/9`), `search` (`8/8`), `libsig` (`4/4`), `hostile_inputs` `elf`/`pe` (`2/2`), cùng các unit test `--release`: `system_float_values` (`47/47`), `arm32_ir` (`37/37`), `analysis::tests` (`36/36`), `x86_simd` (`15/15`), `thumb_it` (`12/12`), `import_slot` (`7/7`), `dalvik_pseudocode` (`7/7`), `android_jni_render` (`4/4`), `deobfuscate` (`3/3`), `il2cpp` (`2/2`), `elf_relocs` (`2/2`), `truncated_elf` (`2/2`), và bộ test thực tế qua biến môi trường (`komprese` `3/3`, `android_axml` `2/2`, `unity_fs` `2/2`).
  - Kiểm chứng thực chiến đạt **14/14 hạng mục**: IL2CPP v31 (`117,555` method / `17,004` type), RTTI `libmiddle-bridge.so` (`10,420` class & vtable), `arm64-v8a/libbytehook.so 0x55e4` (`complete`), `armeabi-v7a/libbytehook.so JNI_OnLoad` (`decompilation.status="complete"`, `0` `__opaque`, `41/144` complete sau sweep `481 ms`), `libcapcut.so` Komprese (`15.2 MB` & `11.2 MB`), `FocoCut-Setup` overlay (`19` entry), `fococut.exe` `.pdata` (`219,096` hàm, `0` `__opaque` SwissTable tại `0x1400037e0`), AXML/ARSC/`UnityFS` (`data.unity3d` + `catalog.bundle`), và DEX `fill-array-data` `29` phần tử `complete`.

---

## 9. Batch 16 — Hash Đa Độ Dài, Audit `secp256k1`, Bộ Giải 128-bit & Shor IQFT, và Pipeline 6 Tầng Tái Tạo Dự Án

- **Mật mã học & Audit chuẩn xác (`src/crypto_hash.rs`, `src/secp256k1_audit.rs`):**
  - `src/crypto_hash.rs`: Hỗ trợ băm `MD5` (`128`-bit), `SHA-1` (`160`-bit), `SHA-256`, `SHA-512`, `SHA3-256`/`512`, `Keccak-256`, `BLAKE2b-512`, `SHAKE128`/`256` (`128`, `512`, `1024`, `1028`-bit và XOF `1..=65536`-bit), `HMAC`, cùng emulator digest oracle (`DigestOracleHit`).
  - `src/secp256k1_audit.rs`: Số học đường cong `secp256k1` thuần Rust (`--locked`, zero dependency ngoài), kiểm tra/khôi phục khóa công khai `ecrecover`, tính địa chỉ Ethereum, chuẩn hóa Low-S, khôi phục khóa bí mật từ cặp chữ ký trùng nonce `(r, s1, s2)` (`nonce_reuse_recovery`), cùng bộ quét hằng số mật mã (`secp256k1`, `P-256`, `AES`, `SHA-256`, `SHA-512`, `MD5`, `Keccak`, `BLAKE2b`, `XXTEA`) nối trực tiếp với giả lập `crate::emulate::run`.
- **Bộ giải 128-bit & Mô phỏng lượng tử Shor IQFT (`src/shor_algebra.rs`):**
  - Bộ giải cổ điển cho trường hữu hạn và đường cong Elliptic tới 128-bit: Pollard Kangaroo đa luồng với Distinguished Points (`kangaroo_ecdlp_128`), Baby-Step Giant-Step, Pohlig–Hellman + CRT có rút gọn bậc chính xác `ord(P)`, Wiener RSA small-`d`, phân tích thừa số Brent–Pollard Rho, DLP trường hữu hạn và Kangaroo có biên trên `secp256k1`.
  - Bộ mô phỏng lượng tử **Shor Statevector IQFT** tới 20 qubit (`shor_quantum_simulate`) tìm chu kỳ bằng biến đổi Fourier lượng tử nghịch đảo kết hợp phân số liên tục và ước lượng qubit logic/tài nguyên lượng tử cho RSA/ECC (`shor-estimate`).
- **Pipeline tái tạo 6 tầng khép kín & 3 chế độ xuất bản chạy được (`src/reconstruct.rs`):**
  - **Tầng 1–3:** Bóc vỏ đệ quy (`\x7fKOM`, `UPX!`, PE ZIP overlay, `Asar`, `PyInstaller`, `APK`/`ZIP`, Cocos XXTEA), quét crypto (`crypto-audit.json`), và tiêm annotation vào `.cuts` store trước khi decompile.
  - **Tầng 4:** Khâu liên artifact (`workspace-links.json` ghép Export/Import giữa PE/ELF, Android AXML + `resources.arsc` + DEX + cầu nối JNI, Unity IL2CPP + `UnityFS`, script `.pyc`/`.luac`), bổ sung BFS khám phá hàm `sub_*` gọi trực tiếp trong `collect_native_candidates`, xuất mã C với 2-way provenance (`@cuts_fn`, `@cuts_template`).
  - **Tầng 5 & 6 (`Delta`, `Slice`, `StaticC`):** Hỗ trợ sửa trực tiếp / tiêm section thực thi `.cuts_tx` kèm jump trampoline cho PE/ELF và đóng gói lại `Asar` (`rebuild`); hạ `crate::ir::FunctionIr` sang C99 độc lập (`slice`) và CMake Pinned-Arena toàn nhị phân (`static-c`) với cổng kiểm tra `stub_functions == 0` và xác thực bằng `crate::emulate::run`.
- **CLI & MCP (`src/main.rs`, `src/bin/cuts-mcp.rs`):** Thêm 7 lệnh CLI (`hash`, `crypto-scan`, `secp256k1-check`, `algebra-solve`, `reconstruct`, `rebuild`, `pipeline`) và 6 công cụ MCP (`compute_hashes`, `scan_crypto_signatures`, `verify_secp256k1`, `solve_algebraic_problem`, `reconstruct_project`, `run_full_pipeline`).
- **Kiểm thử & Xác minh `--release` sau chỉnh sửa cuối cùng:**
  - `cargo build --locked --release`: exit `0`, deploy `cuts.exe` & `cuts-mcp.exe` vào `release/cuts-anything-v0.2.0-x86_64-pc-windows-msvc/`; `git diff Cargo.lock` rỗng.
  - Unit & E2E (`--release --locked`): `crypto_hash` (`3/3`), `secp256k1_audit` (`2/2`), `shor_algebra` (`3/3`), `reconstruct` (`1/1`), `cuts-mcp` (`148/148`), `batch16_pipeline_e2e` (`2/2` — xác minh cả biên dịch/chạy C99 slice bằng MSVC `cl.exe /O2` ra `result_u64=0x21 (33)` và `.cuts_tx_cave_trampoline` giả lập `0x7a`), `all_three_groups_e2e` (`2/2`), `ledger_upgrades_e2e` (`3/3`), `onecall` (`16/16`), `parser_inputs` (`9/9`).
  - Xác minh thực chiến trên corpus thật: `hash all` / `shake256 --bits 1028`, `secp256k1-check`, `algebra-solve` (`40-bit Kangaroo` `22 ms`, `103-bit Pohlig-Hellman` `324 ms`, `shor-sim 21`), `crypto-scan --verify` trên `arm64-v8a_libmetasec_ov.so` phát hiện `K256_table_le` tại `0x1898d0`, và `pipeline` hoàn chỉnh (`status="complete"`, `stub_functions=0`, `stage6_verification.verified=true`) trên `arm64-v8a_libbytehook.so`, `arm64-v8a_libmetasec_ov.so`, cùng bóc tách Android AXML/ARSC/DEX.

---

## 10. Batch 17 — Nâng AST Dalvik -> Java Bậc Cao (Biên Dịch Được Với `javac`) & Liên Kết Xuyên Tầng APK (`R.java` + JNI Native + Crypto)

- **Parser Metadata DEX mở rộng (`src/dex.rs`):** Bổ sung `DalvikEncodedConst`, `DalvikFieldDef`, giải mã `encoded_array` giá trị khởi tạo trường tĩnh, cùng API nội bộ `DalvikReferences::{class_count, class_def, class_interfaces, full_parameter_descriptors, class_fields, class_and_method_signatures, debug_names}` từ `.debug_info_item` và `dalvik.annotation.Signature` mà vẫn giữ nguyên 100% schema tương thích ngược của `src/dalvik_pseudocode.rs` và `src/dex_pseudocode_store.rs`.
- **Trình dịch ngược Dalvik -> Java AST (`src/dalvik_java.rs`):**
  - Giải mã đầy đủ vòng đời class (`package`, `import` tự động giải xung đột tên ngắn, lớp generic `Signature`, trường tĩnh có initializer, khối `static { ... }`, constructor `this(...)`/`super(...)`, method, inner/interface).
  - Biến đổi theo từng block (`SSA` cục bộ, gộp idiom `new Foo(...)`, chuỗi `StringBuilder` -> `"a" + b`, `new-array` + `fill-array-data` / `aput*` -> `new T[]{...}`, hằng số `0.5f`/`Double.compare`, và inline literal an toàn), tiếp theo chia web định nghĩa đạt tới (reaching-definitions Union-Find) kèm lan truyền ngược kiểu từ điểm sử dụng (`use-site type propagation` qua lời gọi hàm, gán trường, `move` và so sánh có dấu) để loại bỏ biến `Object` giả.
  - Cấu trúc hóa CFG với post-dominator (`idom`/`pdom`): tái tạo `if/else`, toán tử 3 ngôi `?:`, điều kiện ngắn mạch `&&`/`||`, `while`/`for`/`do-while` (rút `continue;` thừa ở đáy vòng lặp qua kiểm tra `stmts_have_outer_continue`), `switch`, `try/catch/finally`, `synchronized`, và nhánh dự phòng hợp lệ Java `switch (_pc)` không chứa `goto` bất hợp pháp hay hàm rỗng.
  - **Vượt chuẩn JADX ở liên kết xuyên tầng APK:** Ánh xạ hằng số tài nguyên `0x7f......` từ `resources.arsc` sang `R.<type>.<name>` và sinh file `R.java` biên dịch được; quét ELF `.so` để gắn `@cuts_jni_bridge` (`library`, `va`, `symbol`, `c_file`) + `@cuts_native_crypto` lên khai báo `native`, và phát hiện API JCA Java qua `@cuts_java_crypto`.
- **Tích hợp Pipeline, CLI & MCP (`src/reconstruct.rs`, `src/main.rs`, `src/bin/cuts-mcp.rs`):**
  - Cập nhật `stitch_android_layer` trong `src/reconstruct.rs` để đọc `package` từ `AndroidManifest.xml`, sinh `R.java`, chỉ mục cầu nối JNI `android/jni-bridge.json` và xuất mã nguồn `.java` vào `java/`.
  - Thêm lệnh CLI `cuts dex-java` (`--class`, `--method`, `--arsc`, `--native`, `--max-classes`, `--output-dir`, `--hide-synthetic`, `--json`) và công cụ MCP `render_dex_java`.
- **Kiểm thử & Xác minh `--release` sau chỉnh sửa cuối cùng:**
  - `cargo build --locked --release`: exit `0` (`9m 39s`), deploy `cuts.exe` & `cuts-mcp.exe` vào `release/cuts-anything-v0.2.0-x86_64-pc-windows-msvc/`; `git diff Cargo.lock` rỗng.
  - Unit & E2E (`--release --locked`): `dalvik_java` (`2/2`), `dalvik_pseudocode` (`7/7`), `dex` (`139/139`), `reconstruct` (`1/1`), `cuts-mcp` (`148/148`), `all_three_groups_e2e` (`2/2`), `batch16_pipeline_e2e` (`2/2`), `batch17_dalvik_java_e2e` (`1/1` — xác minh APK tổng hợp + JNI `libcrypto_bridge.so` SHA-256 + dịch ngược `demo/Calc.java` biên dịch `javac` và chạy `java` ra `10|24|7|20|tag=5`), `ledger_upgrades_e2e` (`3/3`), `onecall` (`16/16`), `parser_inputs` (`9/9`).
  - Xác minh thực chiến trên corpus thật:
    1. Round-trip thực tế `Showcase.java` (`javac` -> `d8.bat --release` -> `cuts.exe dex-java` -> `javac` -> `java`): `classes_emitted=1`, `methods_emitted=8`, `fallback_dispatch_methods=0`, đầu ra thực thi khớp từng byte `36|32|21|-92|item=ok#25`.
    2. Corpus APK game `9.77 MB` DEX + `1.59 MB` `resources.arsc`: `cuts.exe pipeline --mode delta --max-functions 24` xuất `25` file `.java` sạch cú pháp bậc cao (`0` dòng `sget_object`, `invoke-static`, `ssa_`, `goto L` hay `_cuts_dispatch`) kèm `R.java` (`4,994` dòng); `cuts.exe dex-java --class androidx/appcompat/app --max-classes 12` xuất `12` lớp UI / `52` phương thức với `fallback_dispatch_methods=0`.

---

## 11. Batch 18 — Pipeline Polyglot AST 8 Tầng Chuẩn Lập Trình Viên & Phân Giải Mã Nguồn Mở Thích Ứng (`--oss-policy`)

- **Phân giải Open-Source thích ứng đa hệ sinh thái (`src/oss_resolver.rs`):**
  - Danh mục thư viện nguồn mở chuẩn cho 4 hệ sinh thái (`MavenGradle`, `NuGet`, `CMakeNative`, `DartPub`): phát hiện cả gói JVM/Kotlin (`okhttp3`, `retrofit2`, `androidx.*`, `com.google.gson`, `org.json`, `kotlin.*`, `kotlinx.*`, `org.bouncycastle`, ...), .NET (`Newtonsoft.Json`, `UnityEngine`), Native C/C++ (`zlib`, `OpenSSL/BoringSSL`, `mbedtls`, `curl`, `fmt`, `nlohmann`, `sqlite3`, `zstd`, `libpng`, `libjpeg`, `protobuf`, `absl`), và Flutter (`flutter`, `provider`, `dio`, `http`, `sqflite`).
  - Hỗ trợ đầy đủ 5 chính sách qua `--oss-policy auto|replace|graft|stub|decompile` + `--oss-cache DIR`: phân loại `AppCode`, `OssExact` (có thể ghép thẳng từ cache upstream `--oss-cache`, bỏ qua hoặc dựng API stub với dòng `// upstream:` + manifest phụ thuộc), và `OssForked` (phát hiện lớp/hàm mang tiền tố OSS nhưng chứa chữ ký bất thường như JNI, crypto ngoài chuẩn, `fork`/`hook`/`patch`/`custom`, tự động giữ lại để dịch ngược đầy đủ).
  - Sinh bộ manifest dựng dự án đa ngôn ngữ: `deps-manifest.json` (`oss_libraries_detected`, phân bố `ItemDisposition`), `build.gradle.kts`, `Reconstructed.csproj`, `CMakeLists.txt`, `pubspec.yaml`.
- **Phân cấp kế thừa, đặt tên ngữ nghĩa & tài liệu hóa chuẩn Dev (`src/dev_polish.rs`):**
  - Xây dựng `LineageGraph` (phân cấp lớp cha -> con -> `@overrides`, danh sách `@called_by` / người gọi, `lineage-graph.json`), `SemanticNamer` chống xung đột từ khóa cho cả 5 ngôn ngữ (`Java`, `Kotlin`, `C++`, `C#`, `Dart`), sinh gợi ý đổi tên cho ký hiệu obfuscated tại `symbol-suggestions.json`, và định dạng doc-comment gốc tương ứng (`Javadoc`, `KDoc`, `Doxygen`, `CSharpXml`, `DartDoc`).
- **Tái tạo Kotlin `.kt` & JVM Bytecode `.class`/`.jar` (`src/kotlin_ast.rs`, `src/dex.rs`, `src/jvm_java_ast.rs`):**
  - Giải mã `@kotlin.Metadata` (`k`, `mv`, `d1`, `d2`, `xs`, `pn`), xử lý nén UTF-8 `BitEncoding` (`0x0000`/`0xffff`/7-to-8 bit), `JvmNameResolver`, ProtoBuf `ProtoBuf.Class` / `Package` / `Property` / `Constructor`, dựng `data class` (thuộc tính `val`/`var` tại primary constructor), `object`, `companion object`, `enum`, `sealed`, hàm mở rộng / `operator`, KDoc lineage, đồng thời loại bỏ intrinsics `Intrinsics.checkNotNull*`.
  - Bổ sung bộ parser & nâng AST JVM `.class`/`.jar` (`src/jvm_java_ast.rs`) hỗ trợ pool hằng số, thuộc tính `Code`/`LocalVariableTable`, cấu trúc hóa điều khiển và giữ đúng kiểu khai báo biến cục bộ để biên dịch trực tiếp qua `javac`.
- **Tái tạo C++ Native `.hpp`/`.cpp` (`src/cpp_ast.rs`):**
  - Khôi phục lớp từ RTTI, `-fno-rtti` unowned `vtable` (`ClassInventory::prepared(..., true)` quét vtable store/slot trên ELF/PE `.so` đã strip RTTI), và tên hàm demangled; gộp khe ảo (`virtual`/`override`), ánh xạ truy cập offset `*(this + 0xNN)` thành `this->field_0xNN` kèm danh sách thành viên trong `.hpp`, chuẩn hóa container STL, và sinh doc-comment Doxygen.
- **Tái tạo C# chế độ kép `.NET CIL` & Unity `IL2CPP` (`src/csharp_ast.rs`, `src/il2cpp.rs`):**
  - Giải mã chuẩn PE ECMA-335 CLI metadata (`#Strings`, `#Blob`, `#US`, bảng TypeDef/MethodDef/Field/Param/Property/ImplMap P/Invoke `[DllImport]`), nâng CIL bytecode sang `.cs` biên dịch được qua `csc.exe` (hoist biến cục bộ đầu hàm, rút gọn phép phủ định `ceq` với `0`/`1` cho `bool`, khôi phục `while (true)` cho pattern `br.s -> cond -> back-branch` của `csc.exe`, phân biệt auto-property `{ get; set; }`, `override` và doc XML `/// <summary>`).
  - Bổ sung `Il2CppFieldRecord`, `Il2CppTypeRecord`, offset trường an toàn (`0x60`/`0x64`) trong `src/il2cpp.rs` để dựng toàn bộ cấu trúc lớp/trường/phương thức C# từ `global-metadata.dat`.
- **Tái tạo Flutter / Dart AOT (`src/dart_ast.rs`):**
  - Phân tích snapshot Dart AOT, tự động trích xuất cầu nối `MethodChannel` sang Native/Java, sinh tệp `.dart` sạch cú pháp chuẩn Dart 3 với DartDoc `///` và `pubspec.yaml`.
- **Hợp nhất Pipeline, CLI & MCP (`src/reconstruct.rs`, `src/main.rs`, `src/bin/cuts-mcp.rs`, `tests/batch18_polyglot_pipeline_e2e.rs`):**
  - Thêm các lệnh CLI `kotlin-ast`, `cpp-ast`, `csharp-ast`, `dart-ast`, cờ `--oss-policy`, `--oss-cache`, `--no-semantic-names` cho `reconstruct`/`pipeline`/`dex-java`, cùng 4 công cụ MCP (`render_kotlin_ast`, `render_cpp_ast`, `render_csharp_ast`, `render_dart_ast`).
  - **Kiểm thử & Xác minh `--release --locked` trên mã nguồn cuối cùng:**
    - `cargo clippy --locked --tests --message-format=short`: exit `0`; `cargo build --locked --release`: exit `0`, deploy `cuts.exe` & `cuts-mcp.exe` vào `release/cuts-anything-v0.2.0-x86_64-pc-windows-msvc/`; `git diff Cargo.lock` rỗng; `python scripts/publication_check.py`: exit `0`.
    - Unit & Integration tests (`--release --locked`): `oss_resolver` (`2/2`), `dev_polish` (`1/1`), `kotlin_ast` (`2/2`), `jvm_java_ast` (`1/1`), `cpp_ast` (`1/1`), `csharp_ast` (`1/1`), `dart_ast` (`1/1`), `dalvik_java` (`2/2`), `dalvik_pseudocode` (`7/7`), `dex` (`39/39`), `il2cpp` (`2/2`), `reconstruct` (`1/1`), `cuts-mcp` (`148/148`), `batch18_polyglot_pipeline_e2e` (`4/4` — round-trip thực tế qua `csc.exe`, `javac.exe`, `cl.exe` và polyglot `reconstruct`), `all_three_groups_e2e` (`2/2`), `batch16_pipeline_e2e` (`2/2`), `batch17_dalvik_java_e2e` (`1/1`), `ledger_upgrades_e2e` (`3/3`), `onecall` (`16/16`), `parser_inputs` (`9/9`).
    - Xác minh thực chiến trên corpus thật bằng `cuts.exe` release cuối cùng:
      1. Thư viện native `-fno-rtti` ARM64 (`cuts cpp-ast --max-functions 20 --oss-policy auto`): `abi="native"`, `classes_recovered=20`, `functions_lifted=20`, xuất `20` cặp `.hpp`/`.cpp` kèm hồi phục JNI (`env->GetStringUTFChars`, `env->FindClass`, `env->GetMethodID`).
      2. Android APK DEX + resources (`cuts reconstruct --oss-policy auto --max-functions 24`): `status="complete"`, `stub_functions=0`, `kotlin_files_emitted=17`, `oss_libraries_detected=5`, `lineage_classes=2059`, xuất đủ `deps-manifest.json`, `build.gradle.kts`, `lineage-graph.json` và `R.java`.
      3. `kotlin-stdlib` JAR (`cuts kotlin-ast --class kotlin.Pair` và `cuts dex-java --class kotlin.Pair`): `metadata_classes_found=935`, xuất `Pair.kt` (`data class Pair`, KDoc lineage, `4` hàm lifted) và `Pair.java` (`9` phương thức lifted).
      4. Unity IL2CPP `global-metadata.dat` (`cuts csharp-ast --max-types 20 --oss-policy auto`): `mode="unity_il2_cpp"`, `types_found=29519`, `files_emitted=20`, `methods_lifted=215` với XML `/// <summary>`.

---

## 12. Batch 19 — System Architecture Reconstructor (SAR Engine, Tiers 3 -> 7)

Nâng cấp Cuts Anything từ trình tái tạo AST đa ngôn ngữ thành **System Architecture Reconstructor (SAR)** hoàn chỉnh 7 tầng — khôi phục cả Scene/Component Graph, đóng gói 2 chiều (UnityFS LZ4 & APK 4-byte aligned), luồng bất đồng bộ/FSM, lược đồ giao thức/DB/API, sơ đồ kiến trúc C4 và Behavioral Digital Twin mà giữ nguyên chuẩn **100% Pure Rust, zero crate mới, zero `unsafe` mới, `stub_functions == 0`**:

- **Tầng 3 — Tái tạo Container, Component UI & Đóng gói 2 chiều:**
  - **Unity (`src/unity_scene.rs`):** Phân tích đầy đủ `SerializedFile` v15–v22 (kể cả tệp chia mảnh `.split0..N` sắp xếp theo chỉ số số học) và `CAB-*` trong `UnityFS`; liên kết chéo `Transform`/`RectTransform` -> `GameObject` -> `MonoBehaviour` -> `MonoScript` (cross-file `PPtr` + GUID `.cs.meta` 32-hex tất định); giải mã trường Inspector từ TypeTree/IL2CPP/chuỗi; xuất `.unity` YAML, `.prefab`, `.cs.meta`, `ProjectSettings/ProjectVersion.txt`, `Packages/manifest.json`, `unity/scene-hierarchy.json`, kèm trình đóng gói 2 chiều `repack_unityfs_lz4`.
  - **Android UI & DI (`src/android_axml.rs`, `src/android_components.rs`):** Bổ sung `framework_attr_id`, `decode_with_resource_map` (`0x7f` `@type/name`, `match_parent`/`wrap_content`) và `encode_xml_to_axml`; giải mã toàn bộ `res/layout*`, `res/navigation*`, `res/menu*`, dựng `values/*.xml` từ `resources.arsc`; nối `Activity/Fragment` <-> `R.layout.*` <-> `R.id.*`, phát hiện container DI Dagger/Hilt; tích hợp `repack_apk_aligned` (`Stored` căn lề 4-byte cho `.so`/`resources.arsc` + `META-INF/MANIFEST.MF` & `CUTS.SF` SHA-256).
  - **Web / Electron & Flutter (`src/web_components.rs`, `src/dart_ast.rs`):** Giải bó `app.asar`, SourceMap inline và module Webpack/Vite; nâng `React.createElement`/`_jsx` lồng nhau từ trong ra ngoài thành `.tsx`, Vue `_sfc_main` -> `.vue`, tách Redux/Zustand store và kênh `ipcRenderer`; mở rộng `dart_ast` trích xuất `FlutterWidgetTree`.
- **Tầng 4 — Luồng Trạng thái, Coroutine & Điều hướng (`src/state_flow.rs`, móc vào `src/kotlin_ast.rs` & `src/csharp_ast.rs`):** Tự động trải gọn mã Kotlin/C#, tháo `invokeSuspend`/`COROUTINE_SUSPENDED` thành `suspend fun executeAsync`, gộp state-machine `<Method>d__N` / `MoveNext` / `<>1__state` / `GetAwaiter()` về `async Task` / `await` / `yield`, và trích xuất `flow/navigation-graph.json` cùng `flow/state-machines.json`.
- **Tầng 5 — Lược đồ Giao thức, DB & Signing Pipeline (`src/protocol_schema.rs`):** Quét & giải mã `FileDescriptorProto` nhị phân hoặc lớp `GeneratedMessageLite`/`IMessage` -> `schemas/*.proto`; thu thập DDL SQLite/Room -> `schemas/schema.sql`; trích xuất REST endpoints từ mã nguồn và URL nhị phân đầy đủ -> `api/openapi.yaml` (OpenAPI 3.1.0); truy vết chuỗi `Header -> Managed -> FFI/JNI -> Native VA -> Crypto` ra `api/signing-pipeline.json`.
- **Tầng 6 — Kiến trúc Hệ thống C4 & Hạ tầng Docker (`src/system_arch.rs`):** Tổng hợp `architecture/component-graph.json`, phân cụm domain C4 (`architecture/c4-model.json`, `architecture/SYSTEM_ARCHITECTURE.md` kèm biểu đồ Mermaid `flowchart TD`), `architecture/cross-boundary-flows.json`, cùng tùy chọn `--emit-docker` tạo `Dockerfile` & `docker-compose.yml` đa ngôn ngữ.
- **Tầng 7 — Behavioral Twin & Golden I/O Equivalence (`src/behavioral_twin.rs`):** Sinh `mock_server/routes.json`, script Python `mock_server/server.py`, router HTTP sống dựa trên `axum 0.8` (`/{param}` và `/__cuts_routes`) qua `serve_mock_http`, và bộ vector giả lập `crate::emulate::run` kèm khung kiểm chuẩn C tại `verification/equivalence-vectors.json` và `verification/verify_equivalence.c`.
- **Tích hợp Orchestrator, CLI & MCP (`src/reconstruct.rs`, `src/main.rs`, `src/bin/cuts-mcp.rs`, `tests/batch19_sar_architecture_e2e.rs`):** Tích hợp cả 7 tầng SAR vào `reconstruct`, `pipeline`, `rebuild` (2-way UnityFS & APK aligned repack); bổ sung lệnh CLI `arch-reconstruct`, `unity-project`, `android-res`, `web-unbundle`, `protocol-extract`, `mock-serve`, `--emit-docker`, và 4 công cụ MCP (`reconstruct_system_architecture`, `inspect_component_graph`, `inspect_state_flows`, `extract_protocol_schemas`).
- **Kiểm thử & Xác minh `--release --locked` trên mã nguồn cuối cùng:**
  - `cargo clippy --locked --tests --message-format=short`: exit `0`; `cargo build --locked --release`: exit `0` (`11m 06s`), deploy `cuts.exe` & `cuts-mcp.exe` vào `release/cuts-anything-v0.2.0-x86_64-pc-windows-msvc/`; `git diff Cargo.lock` rỗng.
  - Unit & E2E (`--release --locked`): `batch19_sar_architecture_e2e` (`3/3`), `unity_scene` (`1/1`), `android_axml` (`3/3`), `android_components` (`1/1`), `web_components` (`1/1`), `dart_ast` (`1/1`), `state_flow` (`1/1`), `protocol_schema` (`1/1`), `system_arch` (`1/1`), `behavioral_twin` (`1/1`), `kotlin_ast` (`2/2`), `csharp_ast` (`1/1`), `reconstruct` (`1/1`), `cuts-mcp` (`148/148`), `all_three_groups_e2e` (`2/2`), `batch16_pipeline_e2e` (`2/2`), `batch17_dalvik_java_e2e` (`1/1`), `batch18_polyglot_pipeline_e2e` (`4/4`), `ledger_upgrades_e2e` (`3/3`), `onecall` (`16/16`), `parser_inputs` (`9/9`).
  - Xác minh thực chiến bằng `cuts.exe` release cuối cùng trên 3 tập mẫu thật:
    1. **Unity 6 Android Game APK (`SerializedFile` v22 + `.split0..1` + `global-metadata.dat`):** `cuts unity-project` (`unity_version="6000.0.78f1"`, `assets_parsed=4`, `scenes_emitted=1`, `game_objects_recovered=14`, `components_recovered=34`, `monobehaviours_linked=17`, `meta_guids_emitted=1024`, `scripts=9542`); `cuts arch-reconstruct --max-functions 20 --emit-docker` (`status="complete"`, `stub_functions=0`, `unity_scenes_emitted=1`, `android_layouts_decoded=439`, `csharp_files_emitted=20`, `lineage_classes=23058`, `oss_libraries_detected=11`, `proto_schemas_emitted=39`, `sql_tables_recovered=100`, `api_endpoints_recovered=299`, `c4_subsystems_count=8`, `1578` tệp xuất kèm `Dockerfile` & `docker-compose.yml`).
    2. **UnityFS + Android APK (`resources.arsc` + DEX + binary protobufs):** `cuts android-res` (`resource_ids_mapped=4950`, `layouts_decoded=391`, `values_files_emitted=6`, `di_bindings_count=3`); `cuts protocol-extract` (`proto_files_emitted=39`, `proto_messages_recovered=4`, `sql_tables_recovered=102`, `api_endpoints_recovered=239`, `servers=160`, `openapi.yaml` `66,701` bytes).
    3. **Thư viện ARM64 ký gói/chống giả mạo (`.so`):** `cuts arch-reconstruct --max-functions 16` (`status="complete"`, `stub_functions=0`, `functions_emitted=16`, `cpp_files_emitted=32`, `crypto_annotations_applied=1`, `api_endpoints_recovered=2`, `c4_subsystems_count=3`, `equivalence_vectors_count=40`, `stage6_verification.verified=true`, `51` tệp xuất).

---

## 13. Batch 20 — Hệ thống Chẩn đoán Sự cố Tái dựng, Tự kiểm thử Liên thông Tiến trình & Bộ 4 Sơ đồ Trực quan (`src/sar_diagnostics.rs`)

Hoàn thiện Tầng 8 của **Cuts Anything SAR Engine** giúp tự động phát hiện, phân loại, kiểm thử liên thông từ đầu đến cuối, phát thông báo `[CUTS-NOTIFY]` và sinh bộ 4 sơ đồ Mermaid chuẩn hóa cho mọi dự án tái dựng (100% Pure Rust, không thêm crate hay `unsafe`):

- **Phân loại & cảnh báo sự cố tệp (`FileIssueKind`):** Tự động kiểm tra tính toàn vẹn container/header trước và trong tái dựng, phân loại thành 6 nhóm: `healthy`, `empty` (rỗng 0 byte), `truncated` (cụt header/section trên `ELF`, `PE`, `DEX`, `AXML`, `ZIP/APK`), `missing_dependency` (thiếu mảnh Unity `.split<N>`, thiếu `global-metadata.dat` hoặc `libil2cpp.so`, thiếu `.so` từ `System.loadLibrary`, thiếu `res/layout/*.xml`), `undecodable` (sai chữ ký định dạng / AXML hỏng / section entropy cao bị mã hóa), và `partial_decode` (chứa hàm fallback / giải mã 1 phần kèm tỷ lệ `decoded_ratio_pct`).
- **Phân loại & cảnh báo sức khỏe chức năng/hàm (`FunctionHealthKind`):** Kết hợp kiểm tra mã máy đầu hàm (`brk`/`udf`/`hlt`/`int3`/`ud2`), chạy thăm dò giả lập giới hạn qua `crate::emulate::run`, và phân tích mã nguồn đã nâng (`__opaque`, `switch (_pc)`, `_cuts_dispatch`, `UnsupportedOperationException`, `unknown_`): phân loại chính xác `healthy`, `obfuscated` (rối luồng điều khiển/VMP), `non_functional` (hàm trap/stub rỗng/thiếu binding `native`), `misbehaving` (giả lập gặp `memory_fault`, `trap`, `unmodeled_instruction`, `bad_stub` hoặc chạm ngưỡng vòng lặp), và `degraded_partial`.
- **Tự kiểm thử liên thông tiến trình & chức năng (`ProcessConnectivityTest`):** Kiểm tra từng chặng chuỗi `Caller -> Callee` (`BL`/`CALL` trên mã máy + `C`), cầu nối `Java/Kotlin -> JNI -> Native ELF @ VA` (có chạy kiểm chứng qua `crate::emulate::run`), `Activity <-> Layout XML`, `Unity GameObject -> MonoBehaviour -> MonoScript GUID`, và `API Route -> Behavioral Twin`; phân loại `passed` / `degraded` / `failed` kèm vị trí chặng gãy `broken_at_hop` và tự động phát khối thông báo `[CUTS-NOTIFY]` lên `stderr` trong `reconstruct` / `pipeline` / `arch-reconstruct` (hoặc `stdout` qua `cuts diagnose` / `cuts arch-diagnose`).
- **Bộ 4 sơ đồ Mermaid & Báo cáo tổng hợp (`diagrams/` & `diagnostics/`):**
  1. `diagrams/feature-tree.md`: **Cây chức năng hệ thống** (`flowchart TD` gắn nhãn `[OK]`, `[OBFUSCATED]`, `[BROKEN]`, `[MISBEHAVING]`, `[PARTIAL]`).
  2. `diagrams/lineage-tree.md`: **Cây phả hệ tệp & kế thừa lớp/vtable** (từ `PeelRecord` và `LineageGraph`).
  3. `diagrams/system-activity.md`: **Sơ đồ hoạt động hệ thống** (`stateDiagram-v2` vòng đời vận hành + nhánh lỗi, cùng `flowchart TD` tương tác giữa các tầng).
  4. `diagrams/process-flows.md`: **Flow các chức năng & tiến trình** (`flowchart LR` trạng thái liên thông + `sequenceDiagram` từng bước thực thi đánh dấu `--x BROKEN` tại bước lỗi).
  5. `diagnostics/DIAGNOSTIC_REPORT.md` & `diagnostics/reconstruction-diagnostics.json`: báo cáo chẩn đoán chi tiết tích hợp vào CLI (`arch-diagnose` / alias `diagnose`) và MCP (`diagnose_reconstruction`).
- **Kiểm thử & Xác minh `--release --locked` sau chỉnh sửa cuối cùng:**
  - `cargo clippy --locked --tests --message-format=short`: exit `0`; `cargo build --locked --release`: exit `0` (`10m 43s`), deploy `cuts.exe` & `cuts-mcp.exe`; `git diff Cargo.toml Cargo.lock` rỗng; `python scripts/publication_check.py`: exit `0`.
  - Unit & E2E (`--release --locked`): `batch20_sar_diagnostics_diagrams_e2e` (`2/2`), `sar_diagnostics::tests` (`1/1`), `batch19_sar_architecture_e2e` (`3/3`), `batch18_polyglot_pipeline_e2e` (`4/4`), `batch17_dalvik_java_e2e` (`1/1`), `batch16_pipeline_e2e` (`2/2`), `cuts-mcp` (`148/148`).
  - Xác minh thực chiến trên tập mẫu thật bằng `cuts.exe` release cuối cùng:
    1. **Unity 6 Android Game APK:** `cuts arch-reconstruct` tự động phát thông báo `[CUTS-NOTIFY]` (`files_scanned=589`, `healthy=588`, `issues=1` chỉ đúng tệp 0-byte `assets/favicon.ico`, `0` báo nhầm AXML; `functions_analyzed=25` healthy `25`; `process_tests_passed=11/11`) và xuất đủ 4 sơ đồ Mermaid + `DIAGNOSTIC_REPORT.md`.
    2. **Thư viện ARM64 ký gói/chống giả mạo (`.so`):** `cuts arch-reconstruct` & `cuts diagnose` phân loại chính xác `partial=1` (`1/16` fallback), `misbehaving=5` (`unmodeled_instruction`, `memory_fault`, `bad_stub`), `process_tests_passed=9/11` (`2` luồng gọi vào hàm lỗi bị đánh dấu `[CUTS-FLOW-BROKEN]` ngay trên `sequenceDiagram`).

---

## 14. Batch 21 — Chuỗi Nâng Cấp Toàn Diện 8 Chặng (Apple `.ipa`/Swift/ObjC, 130+ OSS Debloat, Smart JNI/DEX-VMP/IL2CPP, NIST PQC Suite, Auto-SDK-Stub `verify-build` & `cuts studio`)

> **Trạng thái:** **Hoàn thành & đã xác minh trên `--release --locked`** (giữ nguyên nguyên tắc 100% Pure Safe Rust, 0 crate mới — `Cargo.toml`/`Cargo.lock` không đổi, `stub_functions == 0`).

1. **Chặng 1 — Hệ sinh thái Apple `.ipa` / `.app` & Mach-O Đa kiến trúc ([src/apple_bundle.rs](src/apple_bundle.rs)):**
   - Giải mã binary plist `bplist00` & XML (`Info.plist`, `Entitlements` nhúng trong `LC_CODE_SIGNATURE`, Storyboard/`.nib`), trích xuất lát cắt arm64 từ Fat/Universal Mach-O (`0xcafe_babe` phân biệt chính xác với `.class` magic qua kiểm tra `nfat_arch`), phát hiện mã hóa FairPlay DRM (`cryptid != 0`) và phát cảnh báo `Undecodable` không tự bẻ khóa, đồng thời hỗ trợ tái đóng gói ad-hoc `.ipa` 2 chiều (`repack_ipa_adhoc`) kèm lọc bỏ SDK đã strip.

2. **Chặng 2 — Quản lý Thư viện Bên thứ 3 Toàn diện 5 Hệ sinh thái ([src/oss_resolver.rs](src/oss_resolver.rs) & [src/reconstruct.rs](src/reconstruct.rs)):**
   - Mở rộng catalog lên **130+ SDK** đa hệ sinh thái (Android/JVM, C/C++, Apple Frameworks, Unity/NuGet, Dart/Flutter), trích xuất phiên bản từ `META-INF`, nạp danh mục tùy biến qua `--oss-catalog <PATH>`, cắt bỏ chọn lọc qua `--oss-strip <IDS>` + sinh **No-Op Shims**, hỗ trợ tải gói chính chủ `oss-fetch` (`--oss-fetch`) và dọn thư mục đệm nhị phân sau tái dựng qua `--clean-unpacked`.

3. **Chặng 3 — Giả lập Ngữ cảnh Con trỏ Thông minh, Giải mã `.init_array` & DEX-VMP ([src/emulate.rs](src/emulate.rs), [src/deobfuscate.rs](src/deobfuscate.rs)):**
   - Cấp phát vùng giả lập thông minh `SMART_VTABLE_BASE` (`build_smart_probe_request`) mô phỏng `JNIEnv*` / `JavaVM*` / ObjC / Swift / C++ vtables (`GetEnv`, bắt chữ ký `RegisterNatives`), giải mã constructor được relocate trong `.init_array` / `__mod_init_func` / `__init_offsets`, và tháo liên kết `DEX-VMP` qua `recover_dex_vmp_bindings`.

4. **Chặng 4 — Dev AST 7 Ngôn ngữ: Swift, Objective-C & Unity IL2CPP C# Body Lifter ([src/apple_bundle.rs](src/apple_bundle.rs), [src/il2cpp.rs](src/il2cpp.rs), [src/csharp_ast.rs](src/csharp_ast.rs)):**
   - Dựng trực tiếp mã Swift (`.swift`), Objective-C (`.h`/`.m`), manifest `Package.swift` / `Podfile`, và định vị bảng `Il2CppCodeRegistration` / `Il2CppMetadataRegistration` (Unity 2019 đến Unity 6) để nâng thân hàm máy về C# có cấu trúc.

5. **Chặng 5 — Bộ Mật mã Hiện đại & Hậu Lượng Tử NIST PQC ([src/modern_crypto.rs](src/modern_crypto.rs), [src/pqc_crypto.rs](src/pqc_crypto.rs), [src/crypto_hash.rs](src/crypto_hash.rs), [src/secp256k1_audit.rs](src/secp256k1_audit.rs)):**
   - Hiện đại cổ điển: `AES-128/256-GCM` (+ khôi phục `H` khi tái sử dụng nonce), `ChaCha20-Poly1305`, `X25519`, `Ed25519` (+ khôi phục khóa bí mật khi trùng nonce), `RSA` (OAEP-SHA256, PKCS#1 v1.5, audit Wiener / Fermat / Batch-GCD / Hastad `e=3`).
   - Chuẩn PQC NIST & lai ghép (`ShakeSponge`): `ML-KEM-512/768/1024` (FIPS 203), `ML-DSA-44/65/87` & `HashML-DSA-SHA512` (FIPS 204), 12 cấu hình `SLH-DSA` (FIPS 205), `FN-DSA-512/1024` (FIPS 206), `HQC-128` (`RM(1,7)` soft-FHT), `LMS`/`LM-OTS` (RFC 8554), bộ lai `X25519MLKEM768` / `SecP256r1MLKEM768` & chữ ký kép `ML-DSA-65+Ed25519`, kèm bộ quét đa phương thức (bảng NTT, OID, thanh ghi phần cứng AES/SHA/AVX/NEON) và ma trận đánh giá CNSA 2.0 tích hợp vào `CryptoScanReport`.

6. **Chặng 6 — Tách Chuỗi Nhị phân Chính xác & Phân tầng API Chính chủ vs SDK ([src/protocol_schema.rs](src/protocol_schema.rs), [src/behavioral_twin.rs](src/behavioral_twin.rs), [src/system_arch.rs](src/system_arch.rs)):**
   - Đọc chuỗi đúng ranh giới từ bảng `string_ids` DEX (ULEB128 + NUL), `bplist00` và `.rodata` ELF/PE/Mach-O (`extract_exact_binary_strings`) để loại bỏ nhiễu URL dính liền / format string; phân tầng rõ `primary_app_api` và `third_party_sdk_telemetry`, đồng thời gắn header chữ ký `X-Cuts-Signature` và endpoint `/__cuts_crypto_status` trên Behavioral Twin.

7. **Chặng 7 — Đồng bộ `cuts diagnose` Offline (Tầng 3–7) & Cổng Tự Vá Stub Biên Dịch ([src/sar_diagnostics.rs](src/sar_diagnostics.rs), [src/verify_build.rs](src/verify_build.rs)):**
   - Nạp lại đầy đủ JSON tầng 3–7 trên đĩa khi chạy `cuts diagnose <WORKSPACE_DIR>` offline; bổ sung lệnh `cuts verify-build <WORKSPACE_DIR>` tự sinh **Type-Safe SDK Stubs** (Java/C#/Swift) và chạy `javac` / `.NET` để kiểm tra tính toàn vẹn biên dịch.

8. **Chặng 8 — Giao diện Web Inspector Nhúng Sẵn `cuts studio` ([src/studio_server.rs](src/studio_server.rs)) & Giao diện CLI/MCP:**
   - Mở server `axum` cục bộ tại `cuts studio <WORKSPACE_DIR>` (0 crate mới) hiển thị 4 sơ đồ Mermaid SVG offline, thông báo `[CUTS-NOTIFY]`, bảng PQC, endpoint `/api/source` có khóa đường dẫn (trả `403` nếu vượt khỏi workspace) và route mock tại `/twin/*`.
   - Bổ sung 5 lệnh CLI (`apple-app`, `oss-fetch`, `pqc-crypto`/`crypto-suite`, `verify-build`, `studio`) trong [src/main.rs](src/main.rs) và 3 công cụ MCP read-only (`audit_post_quantum_crypto`, `reconstruct_apple_app`, `verify_reconstructed_build`) trong [src/bin/cuts-mcp.rs](src/bin/cuts-mcp.rs).

### Xác minh thực nghiệm Batch 21 (`--release --locked`)
- `cargo clippy --locked --tests --message-format=short` và `cargo build --locked --release`: thoát `0`; `git diff Cargo.toml Cargo.lock` trống hoàn toàn.
- Unit tests (`--release --locked --lib`): **19/19 pass** trên 8 module (`crypto_hash` 3/3, `apple_bundle` 1/1, `oss_resolver` 3/3, `modern_crypto` 4/4, `pqc_crypto` 4/4, `protocol_schema` 2/2, `verify_build` 1/1, `studio_server` 1/1).
- E2E (`--release --locked`): `batch21_master_pipeline_e2e` (**4/4 pass**, `0.90s`), cùng hồi quy `batch18_polyglot_pipeline_e2e` (**4/4**), `batch19_sar_architecture_e2e` (**3/3**), `batch20_sar_diagnostics_diagrams_e2e` (**2/2**).
- MCP (`--release --locked --bin cuts-mcp`): `destructive_open_world_and_read_only_tools_are_pinned_by_name` (**1/1**) và `capsule_tool_selection_keeps_only_persisted_reads` (**1/1**).
- Kiểm thử CLI trực tiếp trên một APK Android Unity thực tế (`--max-functions 24 --oss-strip admob,firebase,applovin --clean-unpacked`): sinh 24 tệp C#, 1 scene Unity, 439 layout Android, 39 schema `.proto`, 110 bảng SQL, 273 endpoint API, phát hiện 23 thư viện bên thứ 3 (strip 4 SDK), 11/11 self-test tiến trình pass, xóa sạch thư mục đệm `unpacked/`, đồng thời `diagnose` offline, `verify-build` (23 stub Java/C#) và `pqc-crypto` (`hybrid-test`, `ml-kem-test --variant 1024`, `ml-dsa-test --variant 87`) đều đạt mã thoát `0`.

---

## 15. Batch 22–23 — Multi-DEX Split-APK, Java AST + `javac` SDK Stub Verifier, APS2/Static C++ RTTI, UnityFS 384 MiB & Komprese (`7252754`)

- **Multi-DEX & Split-APK (`src/reconstruct.rs`, `src/sar_diagnostics.rs`):** hợp nhất manifest/DEX/ABI giữa các gói split APK, ưu tiên lớp launcher/Pairip VM, và tách cảnh báo `[CUTS-SPLIT-MISSING-ABI]` khỏi thư viện native hỏng.
- **Dalvik -> Java AST & cổng `javac` (`src/dalvik_java.rs`, `src/verify_build.rs`):** khôi phục `enum` Java, folding biểu thức trước `this`/`super` trong constructor Kotlin mặc định, dựng `<init>` xuyên block, khử trùng lặp biến/catch cục bộ, lan truyền kiểu `move` hai chiều, biểu thức bậc ba liên kết phải, và sinh SDK stub generic/lồng nhau scoped theo FQN với `-Xmaxerrs 500`.
- **Native C++ AST & Itanium RTTI (`src/cpp_ast.rs`, `src/elf_relocs.rs`, `src/classes.rs`, `src/classes/itanium.rs`):** giới hạn tên tệp template C++ cho NTFS (`<= 96` ký tự + FNV-1a 64-bit), cân bằng struct/union tiền tố, giải mã relocation `DT_ANDROID_RELA`/`DT_ANDROID_REL` (`APS2`) cho ELF64/ELF32, và bổ sung fallback RTTI tĩnh cho `libc++`.
- **Container & chẩn đoán (`src/unity_scene.rs`, `src/sar_diagnostics.rs`):** nâng ngưỡng giải nén `UnityFS` `.unity3d`/`.bundle` lên `384 MiB` kèm ưu tiên scene, và nhận diện container Komprese.
- **Đo kiểm trên 45 `.so` (`Batch 23`):** `45/45` thư viện OK (`0` failed), `185,673 / 215,878` hàm `complete` (`86.01%`), `30,205` `partial` (`13.99%`), nhận diện **`11,022`** lời gọi JNI tường minh (`env->` / `vm->`).

---

## 16. Batch 24–25 — Giảm `partial` theo Chuẩn Strict Soundness (`86.01% -> 92.11% complete`, `0 failed`) & Tài liệu Dev

- **Lưu bền & mở rộng suy luận liên hàm (`src/decomp_store.rs`, `src/decompile/callee_reads.rs`, `src/decompile/return_uses.rs`):** ghi bền 7 bản đồ `use_types` vào `callee_log` trong store; bỏ trạng thái `Opaque` giả bằng cache gắn `IR_SCHEMA_VERSION` cho `AnalysisStatus::Complete | AnalysisStatus::Partial`; mở rộng `CallerIndex::aarch64_callers_ignore_float` lên `1..=4096` điểm gọi trực tiếp và theo dõi ghi đệm SIMD 128-bit đã tiêu thụ.
- **Prologue `va_start`, trả về số nguyên/`sret`, và lời gọi float (`src/decompile/xmm_results.rs`, `src/decompile/calls.rs`, `src/decompile/emit.rs`):** hỗ trợ `movk` 32-bit cho `__vr_offs`, alias frame lớn `add xN, sp, #imm`, giao điểm MUST-hold qua các nhánh kiểm tra sớm; miễn trừ hàm trả về biểu thức số nguyên AAPCS64 cụ thể, bộ đệm `x8` (`sret`), và copy/zero-init SIMD 128-bit thuần; bổ sung `call_can_return_float` + `ordered_float_held` chặn rò rỉ `Op::Phi(LiveIn, CallResult)` sang `v0..v7`; ẩn save `d8..d15` dưới `home_spills`.
- **Itanium C++ & JNI nâng cao (`src/decompile/itanium_sig.rs`, `src/decompile/library_types/jni.rs`, `src/decompile/pipeline.rs`):** `ItaniumParser` hỗ trợ bảng substitution (`S_`, `S<base36>_`, `St`, inline namespace), danh sách trắng container `std::` không phải HFA, `has_non_float_return`, `variadic_fixed_zero_floats`; tra cứu phương thức `_JNIEnv`/`_JavaVM`, setter `void` SWIG JNI (`is_swig_jni_void_setter`) và fallback `unoverloaded_jni_param_classes`.
- **Kết quả đo kiểm thực tế trên 45 `.so` (`215,878` hàm):**
  - `Batch 24`: **`197,646` `complete` (`91.55%`)**, `18,232` `partial` (`8.45%`), `0` `failed`, `11,017` lời gọi JNI.
  - **`Batch 25`:** **`198,853` `complete` (`92.11%`)**, **`17,025` `partial` (`7.89%`)**, **`0` `failed`**, **`11,024` lời gọi JNI** (`+1,207 complete` so với Batch 24, `+13,180` so với Batch 23).
- **Tài liệu kỹ thuật cho dev (Batch 26+):** Bổ sung [docs/dev-partial-handling-guide.md](docs/dev-partial-handling-guide.md) phân rã 100% nguyên nhân gốc từ `read-decompilation-diagnostics` và đặc tả kỹ thuật cho các hạng mục còn giải quyết hợp lệ được ở Batch 26+ (render trực tiếp `return v0;` / đối số `v0..v7`, hằng `va_start` 64-bit `0xffffff80ffffffd8`, non-trivial struct trong `ItaniumParser`, và lệnh NEON còn thiếu).

---

## 17. Batch 30 & Multi-Engine Wave 3 — Nâng Cấp Toàn Diện 4 Trục (AArch64 Soundness, 5 Game Decoders, VM/Nuitka/ConfuserEx/Swift AST & 2-Way `cuts studio` Workbench)

- **Trục 1 — Lõi dịch ngược AArch64 Strict Soundness (Batch 30):**
  - Gấp `Terminator::IndirectJump` hằng số thành `Terminator::Jump` trong `sccp.rs`; gỡ cặp ký/xác thực PAC qua `Phi` vòng lặp cho `X30`/`SP` trong `pac.rs`; cắt bỏ 64-bit cao không dùng của `V8..V15` qua demanded-bits `RegisterSlice` trong `condense_demand.rs`; mở rộng bắc cầu đồng quy nạp (độ sâu `<= 6`) cho `CallerIndex::aarch64_callers_ignore_float` + `float_returns_nothing` trong `return_uses.rs`/`callee_reads.rs`/`xmm_results.rs`; và giải Get-PC link-reader thunk có khung stack âm cân bằng trong `outlined.rs` & `analysis.rs`.
- **Trục 2 — Multi-Engine Game Extraction Wave 3 (`src/game_formats.rs`, `src/godot_pck.rs`, `src/swf.rs`, `src/web_game_kit.rs`):**
  - Bộ giải mã 100% Pure Safe Rust cho: **Godot `.gdc`** (`GDSC` v11–v14 & Godot 4 v100 -> `.gd`), **Adobe Flash `.swf`** (`DoABC` AVM2 -> ActionScript 3 `scripts/as3/*.as` & `DefineShape` `2, 22, 32, 83` -> `vectors/*.svg`), **Ren'Py** (`RPA-3.0`/`2.0` unpacker & `.rpyc` `RENPY RPC2` AST lifter -> `.rpy`), **Spine 2D** binary `.skel` (3.8/4.x) -> `.json`, và **GameMaker IFF `FORM`** (`data.win`/`game.unx`/`game.droid` unpacker + GML VM bytecode -> `.gml`), kèm 5 lệnh CLI mới (`gdc-dump`, `spine-json`, `gamemaker-unpack`, `renpy-unpack`, `nuitka-inspect`) và các công cụ MCP read-only tương ứng.
- **Trục 3 — De-obfuscation Chuyên Sâu, .NET ConfuserEx / Python Nuitka & Apple Swift Reflection AST:**
  - Phân tích tĩnh bảng con trỏ/offset handler của **VM Dispatcher** (`analyze_vm_dispatcher`, phân loại `alu_add_sub`, `alu_xor_bit`, `stack_load`, `stack_store`, `branch_cond`, `call_bridge`, `vm_exit`) và trình phát hiện **Nuitka C-compiled Python** (`inspect_nuitka_binary`, khôi phục `modulecode_*` & pool hằng chuỗi) trong `src/deobfuscate.rs`.
  - Pass khử nhiễu **ConfuserEx** hậu nâng AST trong `src/csharp_ast.rs` (`deobfuscate_confuserex_files`: gấp biểu thức hằng XOR/shift/`sizeof(...)` và inline hàm wrapper `static` Reference-Proxy 1 dòng).
  - Tái tạo chuẩn ngữ pháp **Swift** trong `src/apple_bundle.rs`: sinh `enum` `case` chuẩn (kể cả `indirect case` và associated value từ `__swift5_fieldmd`), xuất `apple/swift/Protocols.swift` từ `__swift5_proto` (kèm `associatedtype`), gắn conformance `: Proto` và `extension Type: Proto` từ `__swift5_conform` witness tables.
- **Trục 4 — Web Workbench 2 Chiều `cuts studio` & Script Build `dist`/PGO Windows:**
  - Nâng cấp `src/studio_server.rs` thành Bàn làm việc Web 2 chiều (giao diện Light/Dark Swiss Monolith, chuyển ngữ toàn ứng dụng `VI`/`EN`, tham chiếu chéo ký hiệu có lịch sử Lùi/Tiến, đổi tên ký hiệu & ghi chú kiểm toán lưu qua `POST /api/annotations`, 4 sơ đồ Mermaid SVG thu phóng & chọn nút, ma trận hậu lượng tử CNSA 2.0, trình thử nghiệm Behavioral Twin trực tiếp, và cờ `--export-html <FILE>` xuất HTML độc lập chạy qua `file:///`).
  - Bổ sung `scripts/pgo-build.ps1` tự động hóa build `--profile dist` và PGO trên Windows PowerShell với kho tạm riêng tư trong `%LOCALAPPDATA%`.

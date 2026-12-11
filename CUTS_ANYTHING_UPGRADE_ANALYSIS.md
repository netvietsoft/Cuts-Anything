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

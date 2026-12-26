# Đặc tả Kỹ thuật Wave 9 (`v0.2.2 → v0.3.0`) — Tối ưu AArch64 `partial ≤ 1%`, Độ sạch C++ Viết Tay `~99%` & Biên dịch Trực tiếp C++17 (`clang++` / Android NDK)

> **Dự án:** Cuts Anything (`E:\CUTS ANYTHING`, hiện tại `v0.2.2`, commit `2a5eec1211c5`, Rust Edition 2024, MSRV `1.98`, `unsafe_code = "deny"`, `todo = "deny"`, `Apache-2.0`)  
> **Trạng thái:** **Draft Spec — Chờ phê duyệt trước khi triển khai code**  
> **Tài liệu nền tảng liên quan:** [TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md](TIER0_PRO_AND_HANDWRITTEN_FIDELITY_SPEC.md) · [WAVE7_8_DESKTOP_AND_MOBILE_SUPERAPPS_SPEC.md](WAVE7_8_DESKTOP_AND_MOBILE_SUPERAPPS_SPEC.md) · [pseudocode-semantics.md](pseudocode-semantics.md) · [dev-partial-handling-guide.md](dev-partial-handling-guide.md)  
> **Ràng buộc kỹ thuật bất biến:**
> - **`0` `unsafe` mới** (`unsafe_code = "deny"` trong `Cargo.toml`)
> - **`0` `todo!()` / `unimplemented!()` / `dbg!()`** (`Cargo.toml` lints)
> - **`0` kết nối mạng trong `cuts` core** (100% offline/deterministic)
> - **`0` crate ngoài mới** (giữ nguyên `Cargo.lock` — tái sử dụng `yaxpeax-arm`, `object`, `serde`, `ra_ap_parser` và toolchain hệ thống `clang++` / Android NDK `clang++`)
> - **Tương thích ngược 100% với các Semantic Profile cũ (`1..84`)**: mọi pass mới đi qua bit mới của `PassSet` (`NEXT_LAYER_OFFSETS`, bit `32..38`) trong `src/decompile/profile.rs`, bảo toàn byte-identical replay cho mọi artifact đã lưu trước đó.

---

## Mục tiêu Cốt lõi (3 Trụ cột Wave 9)

| Trụ cột | Hiện trạng thực đo (`v0.2.0 – v0.2.2`) | Mục tiêu Wave 9 (`v0.3.0`) | Phạm vi cam kết trung thực |
|---|---|---|---|
| **1. Tỷ lệ `partial` AArch64 ELF `.so`** | **`7.89%`** toàn corpus 45 `.so` (`17,025 / 215,878` hàm); riêng `.so` healthy đồ họa/DSP đạt `5.6% – 19.6%` | **`≤ 1.0%`** trên `.so` ARM64 bình thường (non-obfuscated, non-truncated); mục tiêu thực tế **`0.4% – 0.9%`** | Tách riêng báo cáo cho file bị hỏng/cắt cụt vật lý (`libmfxkit.so`: `61.7%`) và VM anti-tamper (`libdexvmp.so`: `42.79%`) — không thể giảm bằng static lifting thuần. |
| **2. Độ sạch / Dễ đọc như C++ thật (Người & AI)** | **`~70% – 78%`** (nặng `sp - 0x...`, `__aarch64_float_*`, `__mrs_tpidr_el0`, `libc++` SSO/refcount thô, hằng hex IEEE-754 & GL, `/* arguments inferred */`) | **`≥ 98.5% – 99.0%`** theo thang đo định lượng `HandwrittenCppScore` (10 chỉ số không nhiễu máy) | Đạt chuẩn **cú pháp & cấu trúc viết tay 99%** (đọc hiểu ngay như C++ gốc); không bịa đặt tên biến cục bộ gốc đã bị compiler strip hoàn toàn khỏi binary `-O3` (đặt tên ngữ nghĩa tự nhiên theo kiểu/vai trò/API). |
| **3. Biên dịch trực tiếp thành C++17 như code viết tay** | **`0%`** (`README.md` xác nhận pseudocode không biên dịch trực tiếp; `cpp-ast` phát `env->Fn(x0, ...)`, `(?)`, `sp - 0x...`, thiếu khai báo/ép kiểu C++17; `verify_syntax.rs` chỉ hỗ trợ Rust & C99) | **`100%` file `.cpp`/`.hpp`** pass **`clang++ -std=c++17 -fsyntax-only` và `-c` (object compile)** + tùy chọn link `.so` (`-shared`) kèm `cuts_runtime.hpp` & `sdk_stubs/` | Đảm bảo **biên dịch sạch 100% ở mức dự án C++17 tái cấu trúc** + kiểm chứng tương đương ngữ nghĩa qua `cuts emulate` trên hàm thuần tính toán; không cam kết tái tạo byte-for-byte mã máy `-O3` gốc. |

---

## 0. Bằng chứng Thực nghiệm Gốc (Đo trực tiếp trên Corpus 45 `.so` Android ARM64 — 215,878 Hàm)

Trước khi thiết kế giải pháp, toàn bộ kho 45 thư viện Android `arm64-v8a` thực tế (`F:\CONVERT\com.mt.mtxx.mtxx\SOURCE\extracted_native_libs\lib\arm64-v8a`, `215,878` hàm) và mã nguồn `E:\CUTS ANYTHING\src\` đã được chẩn đoán trực tiếp bằng `cuts 0.2.2` (`read-decompilation-diagnostics`).

### 0.1 Phát hiện Cốt lõi #1: Nguyên nhân thật sự của `7.89%` `partial`

Top các thư viện có tỷ lệ `partial` cao nhất trong 45 `.so`:

| Thư viện `.so` | Tổng hàm | `partial` (v0.2.0) | Tỷ lệ `%` | Phân loại |
|---|---:|---:|---:|---|
| `libmfxkit.so` | 235 | 145 | **61.70%** | Ngoại lệ: file ELF bị cắt cụt vật lý |
| `libdexvmp.so` | 402 | 172 | **42.79%** | Ngoại lệ: VM bảo vệ anti-tamper (bytecode ảo) |
| `libfftw3.so` | 959 | 188 | **19.60%** | Healthy — Toán học FFT float/NEON thuần |
| `libffavc.so` | 4,067 | 602 | **14.80%** | Healthy — Video codec H.264/HEVC NEON |
| `libARSPM.so` | 13,599 | 1,935 | **14.23%** | Healthy — 3D AR / shader / float math |
| `libPVGColorFunctions.so` | 907 | 129 | **14.22%** | Healthy — Color LUT / float / NEON |
| `libhiai.so` | 1,353 | 166 | **12.27%** | Healthy — NPU tensor FP16 / SIMD |
| `libARKernelInterface.so` | 43,806 | 4,333 | **9.89%** | Healthy — AR Engine C++ + float |
| `libMTFilterKernel.so` | 3,097 | 273 | **8.81%** (`~5.6%` ở v0.2.2) | Healthy — GLES Filter + Shader |
| `libarkernel3.so` | 46,810 | 3,824 | **8.17%** | Healthy — AR Core C++ |
| `libffmpeg.so` | 19,566 | 1,491 | **7.62%** | Healthy — Audio/Video DSP NEON |
| `libarkernel3_android.so` | 2,777 | 13 | **0.47%** | Healthy — JNI wrapper chủ yếu số nguyên |

**Kết quả chạy `cuts 0.2.2 read-decompilation-diagnostics` trực tiếp trên 75 hàm `partial` mẫu của 3 thư viện healthy đứng đầu (`libMTFilterKernel`, `libPVGColorFunctions`, `libfftw3`):**

| Thư viện | Mẫu `v0.2.0` | Đã `complete` ở `v0.2.2` | Còn `partial` ở `v0.2.2` | Phân bố Diagnostic thực đo (`IssueKind`) |
|---|---:|---:|---:|---|
| **`libfftw3.so`** | 25 | 0 | 25 | **`25/25 (100%)`**: `floating-point return value is not rendered` |
| **`libPVGColorFunctions.so`** | 25 | 1 | 24 | **`31`** `floating-point call argument is not rendered` · **`9`** `floating-point return value is not rendered` · **`8`** `order between integer and floating-point parameters is not determined` · **`2`** `N unknown values are read` (**96% là lỗi đặt tham số/return float AAPCS64, 0% thiếu lệnh!**) |
| **`libMTFilterKernel.so`** | 25 | 9 | 16 | **`12`** `floating-point call argument is not rendered` · **`6`** `instruction is not modeled` · **`5`** `floating-point return value is not rendered` · **`3`** `order between integer and floating-point parameters` · **`2`** `N unknown values are read` · **`2`** `source IR coverage is partial` (**66.7% là AAPCS64 float ABI, chỉ 20% là lệnh chưa model!**) |

**Xác nhận trực tiếp trong mã nguồn `E:\CUTS ANYTHING\src\decompile\xmm_results.rs:45-50`:**
> *"Row 83 renders only the return value of the System V AMD64, AAPCS64 and Go conventions and reports the arguments it does not place: the first two number their floating-point argument registers by value class, not by argument position... Such a function keeps the floating-point argument issues and is partial."*

**Kết luận chiến lược:** **70% – 85% toàn bộ hàm `partial` trên ARM64 không phải do thiếu bộ giải mã lệnh, mà do `cuts 0.2.2` chưa đặt tham số float `v0..v7`, chưa gán thứ tự xen kẽ `(x0..x7, v0..v7)` và chưa nhận diện return vector/HFA (`v0..v3`) + dead temporary `v0` cho chuẩn AAPCS64!** Đóng lỗ hổng này + các lệnh ARMv8.2 NEON/FP16 còn thiếu + EH/jump-table sẽ hạ tỷ lệ `partial` từ `7.89%` xuống **`≤ 1.0%`** một cách có kiểm chứng.

### 0.2 Phát hiện Cốt lõi #2: Kiểm kê Nhiễu Đọc hiểu & Nguyên nhân Không biên dịch được

Đo trực tiếp trên 60 file `.cpp` sinh bởi `cuts 0.2.2 cpp-ast` trên `libMTFilterKernel.so`:

| Hạng mục nhiễu / Lỗi biên dịch | Số lần xuất hiện (60 file) | Tệp gốc gây ra trong `E:\CUTS ANYTHING\src\` |
|---|---:|---|
| Địa chỉ stack thô `sp - 0x...` | **10,628** | `src/decompile/emit_text.rs`, `src/decompile/readable_text.rs` (chỉ promote buffer của 27 hàm cố định trong `BUFFER_CALLS`) |
| Chú thích inline `/* arguments inferred */` | **9,676** | `src/decompile/emit_text.rs` (nhúng provenance thẳng vào code thay vì tách source-map) |
| Hàm nội tại float/SIMD `__aarch64_float_bits32_*` + hằng hex IEEE-754 (`0x43a20000`) | **4,983** | `src/decompile/emit_text.rs` (in nguyên `Aarch64FloatOp` dạng bit-level struct `.v0` thay vì `float`) |
| Stack canary Android `__mrs_tpidr_el0()` + `*(uint64_t*)(v1 + 0x28)` | **322** | `src/decompile/condense_canary.rs:88-96` (chỉ có `Guard::Fs` x86-64 và `Guard::Darwin` `__got`, **thiếu hoàn toàn `Guard::TpidrEl0` của Android/Linux ARM64!**) |
| Biến kết quả chưa giải `__result_*` & đối số vô hiệu `(?)` | **251+** | `src/decompile/calls.rs`, `src/cpp_ast.rs` (chưa chạy qua `whole_program_types.rs`) |
| Cắt cụt chuỗi `.rodata` dài (`truncated, 3982 bytes` — mất nửa GLSL shader!) | **3+** | `src/decompile/literals.rs:42-48` (`MAX_STRING_BYTES = 4096`, `MAX_SHOWN_CHARS = 2048`) & `read_only_value` chưa hỗ trợ 128-bit |
| `libc++` (`std::__ndk1`) SSO `std::string`, `std::vector`, `std::shared_ptr`, `std::__tree` bị bung thành 20–50 dòng bit-twiddling | Rất phổ biến | `src/decompile/container_recovery.rs` (mới chỉ nhận diện MSVC `_Myres` & PE `0x5a4d`, bỏ qua `libc++` Android NDK) |
| Lỗi cú pháp C++17: `env->NewFloatArray(x0, 4)` (thừa `this`), `clean_code.rs` tách rời khỏi `cpp_ast.rs`, thiếu kiểm chứng `clang++` | **100% file lỗi compile** | `src/cpp_ast.rs`, `src/decompile/clean_code.rs`, `src/verify_syntax.rs` (chỉ có Rust & C99), `src/verify_build.rs` |

---

## 1. Kiến trúc Tổng thể Wave 9 (`PassSet` Nối tầng & Chế độ Kép)

```mermaid
flowchart TD
    BIN["ELF ARM64 / PE / Mach-O Binary"] --> IDX["FunctionIndex + RTTI + Itanium Sig + EH (.eh_frame)"]
    IDX --> CFG["CFG + Jump Table PIC (aarch64_jump_table.rs) + LSDA (eh_structurer.rs)"]
    CFG --> IR["AArch64 IR Lifter vNext (aarch64_ir + fp + simd + v82 gaps)"]
    IR --> HIR["Pruned SSA / HIR (hir.rs + limits.rs adaptive budget)"]

    subgraph W91["Wave 9.1 — Partial ≤ 1%"]
        HIR --> FPABI["AAPCS64/SysV Float ABI Solver (xmm_results.rs + calls.rs + itanium_sig.rs)"]
        FPABI --> RETUSE["Interprocedural FP Return/HFA & Dead-v0 Pruner (return_uses.rs)"]
    end

    subgraph W92["Wave 9.2 — HIR Cleanliness (75% → 93%)"]
        RETUSE --> CANARY["Android ARM64 Canary Fold: Guard::TpidrEl0 (condense_canary.rs)"]
        CANARY --> FLTEXPR["Typed IEEE-754 & NEON Expression Lowering (float_expr.rs)"]
        FLTEXPR --> RODATA["Full .rodata GLSL Strings & 128-bit Consts (literals.rs)"]
        RODATA --> STACK["Zero sp-offset Stack Frame & Whole-Class Struct Unifier (stack_vars.rs)"]
    end

    subgraph W93["Wave 9.3 — C++ Idioms (~99% Readability)"]
        STACK --> LIBCXX["libc++ Lifter: std::string SSO, vector, shared_ptr, map (libcxx_lifter.rs)"]
        LIBCXX --> SDK["GLES / JNI / Android Log / POSIX Symbolizer (sdk_constants.rs)"]
        SDK --> NAMING["Semantic Naming + Zero-Goto Structurer (semantic_names.rs + condense_layout.rs)"]
    end

    subgraph W94["Wave 9.4 — Directly Compilable C++17 Project"]
        NAMING --> CPPAST["cpp_ast.rs v2 (--compilable): .hpp/.cpp + forward_decls + cuts_runtime.hpp + sdk_stubs/"]
        CPPAST --> SMAP["Optional Provenance Source Map (.cuts.map.json)"]
        CPPAST --> CLANG["Real Compiler Gate: clang++ -std=c++17 -fsyntax-only & -c (verify_syntax.rs v2)"]
    end

    subgraph W95["Wave 9.5 — Semantic Equivalence & Benchmark"]
        CLANG --> DIFF["Differential Oracle: Compiled C++17 vs cuts emulate"]
        DIFF --> BENCH["45-.so Corpus Regression Gate (partial %, readability %, compile %)"]
    end
```

### 1.1 Quy ước Phân tầng `PassSet` (`src/decompile/profile.rs`)

Tận dụng kiến trúc bitset `u64` đã sẵn sàng cho 32 tầng mới (`NEXT_LAYER_OFFSETS`, bit `32..63`) trong [profile.rs](../src/decompile/profile.rs#L211-L234):

| Bit `PassSet` | Hằng số mới | Tầng phụ thuộc | Chức năng chính |
|---|---|---|---|
| `1 << 32` | `AAPCS64_FLOAT_ABI` | `MBA_ADD` (bit 31) | Đặt đầy đủ tham số float `v0..v7`, HFA/vector return `v0..v3`, thứ tự `(int, float)` qua `itanium_sig` + `library_types` + canonical fallback, loại bỏ dead-`v0` return giả. |
| `1 << 33` | `ANDROID_CANARY_FOLD` | `AAPCS64_FLOAT_ABI` | Thêm `Guard::TpidrEl0` vào `condense_canary.rs` (xóa sạch `__mrs_tpidr_el0` + `[tpidr + 0x28]` + `__stack_chk_fail`). |
| `1 << 34` | `TYPED_FLOAT_NEON` | `ANDROID_CANARY_FOLD` | Hạ `__aarch64_float_bits32/64_*` → toán tử `float`/`double` chuẩn C++, format hằng IEEE-754 round-trip chính xác, ánh xạ vector 128-bit → `arm_neon.h` / `cuts::f32x4`. |
| `1 << 35` | `STACK_VARS_FULL_RODATA` | `TYPED_FLOAT_NEON` | Promote 100% `sp - 0x...` thành biến/mảng stack có tên & kiểu; mở rộng chuỗi `.rodata` không cắt cụt shader; giải hằng `.rodata` 128-bit. |
| `1 << 36` | `LIBCXX_SDK_IDIOMS` | `STACK_VARS_FULL_RODATA` | HIR/AST lifters cho `libc++` (`std::string` SSO, `std::vector`, `std::shared_ptr`, `std::__tree`), sửa `JNIEnv` C++ syntax, định danh hằng GLES/Android/POSIX. |
| `1 << 37` | `SEMANTIC_CPP_POLISH` | `LIBCXX_SDK_IDIOMS` | Đặt tên biến/tham số theo ngữ nghĩa (JNI/Itanium/callee/field role), gập `for`-loop & loại `goto`, tách provenance ra `source_map.cuts.json`. |
| `1 << 38` | `COMPILABLE_CPP17` | `SEMANTIC_CPP_POLISH` | Áp 10 bất biến biên dịch C++17 (không `(?)`, không double-`this`, ép kiểu C++17 chuẩn, khai báo trước đầy đủ, runtime header). |

- **Hai chế độ xuất rõ ràng trên CLI (`cuts decompile`, `cuts cpp-ast`, `cuts clean-emit`):**
  - `--style handwritten` (**mặc định mới cho `cpp-ast --compilable` & `clean-emit`**): sạch 99%, không spam comment provenance inline (provenance xuất ra file sidecar `provenance/source_map.cuts.json`).
  - `--style forensic` (giữ hành vi pháp y/audit cũ): giữ đầy đủ comment địa chỉ `/* 0x... */` và chú thích giả định `// assumes: ...` cho điều tra bảo mật.

---

## 2. Giai đoạn 1 (Wave 9.1) — Hạ tỷ lệ `partial` từ `7.89%` xuống `≤ 1.0%`

### Bước 1.1 — Xây dựng Công cụ Đo lường `cuts partial-audit` (`src/partial_audit.rs`)

Thăng cấp bộ đo thử nghiệm nội bộ tại [partial_causes_tests.rs](../src/decompile/partial_causes_tests.rs) thành lệnh CLI chính thức:

```bash
cuts partial-audit <PATH_TO_SO_OR_DIR> \
  --out partial_audit_report.json \
  --classify-health \
  --top-opcodes 50
```

- **Đầu ra bắt buộc (`partial_audit_report.json`):**
  - Tổng hợp theo từng `.so` và phân nhóm tự động `health`: `healthy`, `truncated_elf` (phát hiện section `.text` cụt byte so với ELF header), `vm_obfuscated` (entropy + mật độ indirect branch bất thường như `libdexvmp.so`).
  - Bảng xếp hạng chính xác theo từng `IssueKind` (`FloatCallArgumentNotRendered`, `FloatReturnNotRendered`, `UnmodeledInstruction`, `SourcePartial`, `UnresolvedContinuation`, `SimplifyLimit`, `OutputLimit`).
  - Bảng **Top-50 AArch64 mnemonics chưa được model** kèm số hàm bị ảnh hưởng và địa chỉ mẫu — làm kim chỉ nam định lượng cho Bước 1.3 (sửa theo Pareto: 20 lệnh đầu giải quyết >85% số hàm `UnmodeledInstruction`).

### Bước 1.2 — Giải quyết Triệt để AAPCS64 & SysV AMD64 Floating-Point ABI (Loại bỏ `~70% – 85%` số hàm `partial`)

**Các file sửa đổi:** [src/decompile/xmm_results.rs](../src/decompile/xmm_results.rs), [src/decompile/calls.rs](../src/decompile/calls.rs), [src/decompile/itanium_sig.rs](../src/decompile/itanium_sig.rs), [src/decompile/summary.rs](../src/decompile/summary.rs), [src/decompile/return_uses.rs](../src/decompile/return_uses.rs), [src/decompile/library_types.rs](../src/decompile/library_types.rs), [src/decompile/emit_text.rs](../src/decompile/emit_text.rs).

1. **Giải bài toán thứ tự xen kẽ `(x0..x7, v0..v7)` cho AAPCS64 & SysV AMD64:**
   - **Nguồn ưu tiên 1 (Chính xác 100%) — Mở rộng `src/decompile/itanium_sig.rs`:**
     - Hiện tại `itanium_sig.rs` trả `None` quá bảo thủ khi gặp `const&`, template `std::__ndk1::*`, `jfloat`/`jdouble`, hoặc struct HFA (`vec2/vec3/vec4`).
     - Nâng cấp `ItaniumParser` để giải đầy đủ chuỗi `Vec<ParamSlot>`: phân biệt `Gpr(u8)` (con trỏ, tham chiếu `&`/`&&`, mọi số nguyên, `bool`, `this`, `std::string`/`std::vector` truyền theo tham chiếu hoặc gián tiếp `x8`), `FpScalar { bits: 16 | 32 | 64 }` (`h`/`f`/`d`), và `Hfa { elem_bits, count: 2..=4 }` (chiếm `count` thanh ghi `vN..vN+count-1` liên tiếp theo chuẩn AAPCS64 §6.8.2!).
   - **Nguồn ưu tiên 2 (Chính xác 100%) — Bổ sung Prototype DB (`src/decompile/library_types.rs`):**
     - Nạp bảng chữ ký đầy đủ (thuần Rust static table, 0 mạng) cho hệ sinh thái Android NDK:
       - **OpenGL ES 2.0 / 3.0 / 3.2 & EGL**: `glClearColor(4f)`, `glUniform1f..4f`, `glUniformMatrix4fv`, `glViewport`, `glDepthRangef`, `glLineWidth`, `glBlendColor`, `glTexParameterf`, v.v.
       - **Android JNI (`JNIEnv` vtable slots 0..232)**: đầy đủ kiểu trả về `jfloat`/`jdouble` (`CallFloatMethod*`, `GetFloatField`, `SetFloatArrayRegion`, v.v.).
       - **`libm` / `libc++` math**: `sinf`, `cosf`, `tanf`, `atan2f`, `powf`, `expf`, `logf`, `sqrtf`, `floorf`, `ceilf`, `fmodf`, `hypot`, `roundf`, `ldexp`, `frexp` (cả bản `float` và `double`).
   - **Nguồn ưu tiên 3 (Suy luận liên hàm có chứng cứ) — Interprocedural Callee/Caller Summary (`callees.rs`):**
     - Khi hàm nội bộ bị strip (không có symbol mangled), đọc `FunctionSummary` của callee để đếm chính xác số thanh ghi nguyên `x0..xK` và thanh ghi float `v0..vM` mà thân callee thực sự đọc trước khi ghi.
   - **Nguồn ưu tiên 4 (Fallback tất định — xóa `partial` giả):**
     - Nếu cả 3 nguồn trên đều không có thông tin thứ tự xen kẽ, AAPCS64 phân bổ `x0..xK` và `v0..vM` trên **2 bank độc lập hoàn toàn** (mọi hoán vị giữ nguyên thứ tự tương đối trong từng bank đều tương đương ABI ở mức máy!).
     - Emitter xuất chữ ký chuẩn theo quy ước **GPR trước, FPR sau** `(uint64_t x0, ..., float s0, ...)` và gắn `confidence = "inferred"` thay vì phát `IssueKind::FloatCallArgumentNotRendered` hay báo `partial`! (Chú thích rõ quy ước bank trong provenance metadata).

2. **Đặt đầy đủ Floating-Point Call Arguments (`v0..v7`) tại mọi Call-Site (`xmm_results.rs` + `calls.rs`):**
   - Mở rộng `FloatLane` hỗ trợ đủ 4 dạng: `F16` (`h0..h7`), `F32` (`s0..s7`), `F64` (`d0..d7`), và `V128` (`q0..q7` cho NEON `float32x4_t` / `int32x4_t`).
   - Dựa trên danh sách tham số đích từ 4 nguồn ở trên, gắn trực tiếp từng `v_i` vào `RecoveredCall::args` tại vị trí chính xác (`glClearColor(0.0f, 0.0f, 0.0f, 1.0f)` thay vì bỏ sót `v0..v3` rồi đánh dấu hàm `partial`!).
   - Suy ra chiều rộng thật (`32` vs `64` vs `128`) từ hướng dẫn cuối cùng ghi `v_i` (ví dụ `fmov s0, ...` → `float`; `fadd d0, ...` → `double`; `ldr q0, ...` → `v128`).

3. **Giải quyết `FloatReturnNotRendered` (xóa ~100% partial ở `libfftw3.so` & các thư viện DSP/AR):**
   - **Trường hợp A — Giá trị trả về thực sự là HFA / Vector (`v0..v3`, `q0`):** mở rộng `RetLoc` trong `hir.rs` và `emit_text.rs` cho phép trả về `float`, `double`, `cuts::f32x4` (`q0`), hoặc `cuts::Hfa2f/3f/4f` (`v0..v3`).
   - **Trường hợp B — Dead temporary ở `v0` (nguyên nhân chính trong `libfftw3.so`!):**
     - Mở rộng [src/decompile/return_uses.rs](../src/decompile/return_uses.rs) cho thanh ghi float `v0` / `xmm0`: nếu **mọi caller trong ảnh** đều ghi đè `v0` trước khi đọc (hoặc không đọc `v0`), HOẶC chữ ký Itanium/C (`void` / integer return / `is_ctor_or_dtor`) chứng minh hàm không trả float, thì **xả (excuse)** `v0` ở return — không đánh `FloatReturnNotRendered`!
     - Với hàm nội bộ không rõ prototype có nhiều toán tử SIMD nội bộ nhưng ghi kết quả qua con trỏ đầu ra (`*out = ...`, kiểu kinh điển của FFTW `void n1_8(const R *ri, ...)`), nếu giá trị cuối cùng trong `v0` đã được lưu ra bộ nhớ (`str s0/d0/q0, [xN, ...]`) trước `ret`, tự động xác nhận `v0` là bản sao lưu chứ không phải return value!

### Bước 1.3 — Đóng Khoảng trống Bộ nâng lệnh AArch64 IR (`aarch64_*_ir.rs`)

Dựa theo thống kê Pareto từ `cuts partial-audit` trên toàn bộ 45 `.so`, thêm schema mới `AARCH64_V82_FULL_IR_SCHEMA_VERSION` trong `src/ir.rs` & các file `aarch64_*.rs`:

| Nhóm lệnh AArch64 | Tập lệnh đích cần đóng | File triển khai | Cách nâng IR / Intrinsic |
|---|---|---|---|
| **Memory Barriers & Hints** | `DMB`, `DSB`, `ISB`, `YIELD`, `WFE`, `WFI`, `PRFM`, `PRFUM`, `ESB`, `SB`, `CSDB`, `XPACI`/`XPACD` | `src/aarch64_system_ir.rs` | `PRFM`/hints → `NoEffect` (chính xác về ngữ nghĩa tính toán); `DMB`/`DSB`/`ISB` → `Effect::Fence` (in `std::atomic_thread_fence(...)`, **không còn đánh `Opaque` làm `partial`!**) |
| **System Regs** | `MRS` / `MSR` (`tpidr_el0`, `tpidrro_el0`, `fpcr`, `fpsr`, `cntvct_el0`, `cntfrq_el0`, `dczid_el0`) | `src/aarch64_system_ir.rs` | Nâng thành `Value::SystemRegRead` / `Effect::SystemRegWrite` có ngữ nghĩa rõ ràng (tương thích `condense_canary.rs`). |
| **ARMv8.1 `FEAT_LSE` Atomics** | `LDADD*`, `LDCLR*`, `LDEOR*`, `LDSET*`, `LDSMAX*`, `LDUMAX*`, `SWP*`, `CAS*`, `CASP*` (đủ biến thể `A`/`L`/`AL`) | `src/aarch64_ir.rs` + `src/decompile/atomic.rs` | Nâng trực tiếp thành `Op::AtomicRmw` / `Op::AtomicCas` → in `std::atomic_fetch_add`, `compare_exchange_strong`. |
| **ARMv8.2 `FEAT_DotProd` & `FEAT_RDM`** | `SDOT`, `UDOT` (vector & indexed), `SQRDMLAH`, `SQRDMLSH` | `src/aarch64_simd_ir.rs` + `src/aarch64_intrinsic.rs` | Thêm `Aarch64IntrinsicOp::DotProduct` và `RoundingDoublingMulAcc` kèm bộ `evaluate()` chính xác từng bit. |
| **ARMv8.2 `FEAT_FP16` & `FEAT_BF16` Vector** | Vector `FADD`/`FSUB`/`FMUL`/`FMLA`/`FMLS`/`FDIV`/`FMAX`/`FMIN`/`FCVT` 16-bit (`4H`/`8H`), `FMLAL`/`FMLSL`, `BFDOT`/`BFMMLA` | `src/aarch64_vector_fp.rs` + `src/aarch64_fp_ir.rs` | Mở rộng lane width `16` (`f16` IEEE-754 half & `bf16`) vào bộ vector FP hiện có. |
| **AdvSIMD Structure & Narrowing/Widening** | `LD2`/`LD3`/`LD4` & `ST2`/`ST3`/`ST4` (all variants: post-index, replicating `LD1R..LD4R`), `XTN`/`SQXTN`/`UQXTN`/`SQXTUN`, `SHRN`/`RSHRN`/`UQSHRN`, `PMULL`/`PMULL2`, `SHA1*`/`SHA256*` | `src/aarch64_vector_structure.rs`, `src/aarch64_vector.rs` | Bổ sung các biến thể encoding còn sót (đặc biệt rất nhiều trong `libffavc.so`, `libffmpeg.so`, `libhiai.so`). |

### Bước 1.4 — Cải tiến CFG, Jump Table PIC, EH Landing Pad & Ngân sách Hàm lớn

1. **Android NDK Clang PIC Jump Tables (`src/aarch64_jump_table.rs`):**
   - Hỗ trợ mẫu Clang 16–19 Android ARM64:
     - `adr xT, table; ldrsb/ldrb/ldrsh/ldrh/ldrsw wOff, [xT, xIdx, lsl #s]; add xDst, xBase, wOff, sxtw #2; br xDst`
     - `adrp + add` kết hợp bảng địa chỉ tương đối có `cmp + b.hi` nằm ở block tiền nhiệm qua 1–2 lệnh `mov`/`uxtw`.
2. **ELF C++ Exception Handling Landing Pads (`src/decompile/eh_structurer.rs`):**
   - Đọc bảng `.eh_frame` (FDE) + `.gcc_except_table` (LSDA call-site table) bằng `object` crate (đã có trong `Cargo.toml`) để ánh xạ mọi landing pad C++ (`__cxa_begin_catch` / `_Unwind_Resume`) vào cùng hàm (tương tự `pe_catch.rs` cho Windows PE).
   - Loại bỏ cảnh báo `UnreachableBlock` / `MissingSuccessor` giả ở các hàm C++ có `try/catch` hoặc destructor unwind!
3. **Ngân sách thích ứng cho hàm siêu lớn (`src/decompile/limits.rs`):**
   - Thêm cấu hình `--budget-profile standard|large` (mặc định tự động bật `large` nếu hàm có `> 1500` block hoặc trên `cpp-ast --compilable`):
     - `MAX_BLOCKS`: `4_096 → 16_384`
     - `MAX_EXPRESSION_NODES`: `256 → 512`
     - `WORK_BUDGET`: `50_000_000 → 200_000_000`
     - `MAX_LINES` / `MAX_TEXT_BYTES`: tăng trần `4x` khi ở chế độ `large` → xóa sạch `/* output limit reached */` (`SimplifyLimit` / `OutputLimit` → `0`).

**Tiêu chí Nghiệm thu Wave 9.1 (Gate M1):**
- Trên 43 thư viện `.so` healthy của corpus Meitu (`~215,241` hàm): tổng tỷ lệ `partial` giảm từ **`~7.7%` → `≤ 1.0%`**.
- `libMTFilterKernel.so`: `8.81% → ≤ 0.8%`.
- `libPVGColorFunctions.so`: `14.22% → ≤ 1.0%`.
- `libfftw3.so`: `19.60% → ≤ 1.0%`.
- `cargo test` toàn repo **100% PASS**, replay benchmark cũ không hồi quy.

---

## 3. Giai đoạn 2 (Wave 9.2) — Làm sạch Tầng HIR/SSA & Native ARM64 Idioms (Độ sạch `~75% → ~93%`)

### Bước 2.1 — Xóa 100% Android/Linux AArch64 Stack Canary (`src/decompile/condense_canary.rs`)

Hiện tại [condense_canary.rs](../src/decompile/condense_canary.rs#L88-L108) chỉ có 2 biến thể:
```rust
enum Guard<'a> {
    Fs(VarId),                      // x86-64 System V: fs:0x28
    Darwin(&'a dyn LiteralSource),  // Darwin: ___stack_chk_guard qua __got
}
```
**Bổ sung biến thể thứ 3: `Guard::TpidrEl0`:**
- Nhận diện chính xác mẫu chuẩn Android Bionic / Linux glibc AArch64:
  1. Prologue: `tpidr = __mrs_tpidr_el0()` (hoặc `Op::SystemRegRead("tpidr_el0")`), `guard = *(uint64_t*)(tpidr + 0x28)`, lưu vào frame slot `[sp + off]` không bị ghi chồng.
  2. Epilogue (trước mọi `ret` / tail-call trong block bị chi phối bởi prologue): nạp lại `[sp + off]`, nạp lại `*(uint64_t*)(tpidr + 0x28)` (dùng lại thanh ghi callee-saved như `x21`/`x19` hoặc gọi `mrs tpidr_el0` mới), so sánh (`sub`/`cmp`/`eor` → `cbnz`/`b.ne`) rẽ nhánh vào `__stack_chk_fail`.
  3. Dưới giả định chuẩn giống `Guard::Fs` & `Guard::Darwin` (canary còn nguyên vẹn trên luồng thực thi bình thường), gập nhánh kiểm tra về hằng số `true`, để DCE xóa sạch:
     - Lệnh `uint64_t v1 = __mrs_tpidr_el0().x21;`
     - Biến `local_38 = *(uint64_t*)(v1 + 0x28);`
     - Nhánh `if (*(uint64_t*)(v1 + 0x28) != local_38) __stack_chk_fail();`
- **Tác động đo được:** Xóa **100%** (322/322 trong mẫu 60 file `libMTFilterKernel.so`, hàng chục nghìn dòng trên toàn corpus 45 `.so`) mà giữ nguyên 100% ngữ nghĩa trên mọi luồng hợp lệ!

### Bước 2.2 — Hạ Biểu thức IEEE-754 `float`/`double` & NEON thành C++ Tự nhiên (`src/decompile/float_expr.rs`)

Tạo module HIR-to-AST mới **`src/decompile/float_expr.rs`** (kích hoạt bởi `PassSet::TYPED_FLOAT_NEON`):

1. **Theo dõi kiểu Floating-Point thực trên từng `ValueId` (`FloatTypeMap`):**
   - Lan truyền kiểu `FloatTy::{F16, F32, F64, F32x2, F32x4, F64x2, I32x4}` qua `Op::Aarch64Float`, `Op::Aarch64VectorFp`, `Op::Phi`, `Op::Select`, `Op::Load`/`Op::Store` (khi load/store vào `sN`/`dN`/`qN`), và lời gọi `libm`/GLES/JNI.
2. **Quy tắc chuyển đổi 1-1 từ Intrinsic bit-level sang Biểu thức C++ chuẩn:**

| Đầu vào `cuts 0.2.2` (Pseudocode máy đọc) | Đầu ra Wave 9.2 (C++ thật người đọc) |
|---|---|
| `__aarch64_float_bits32_multiply(fpcr=fpcr, v0=a, v2=0x43a20000).v0` | `a * 324.0f` |
| `__aarch64_float_bits32_add(fpcr=fpcr, v0=a, v1=0x3f800000).v0` | `a + 1.0f` |
| `__aarch64_float_bits32_divide(fpcr=fpcr, v0=a, v1=b).v0` | `a / b` |
| `__aarch64_float_bits32_fma(fpcr=fpcr, v0=a, v1=b, v2=c).v0` | `std::fmaf(a, b, c)` |
| `__aarch64_float_bits32_sqrt(fpcr=fpcr, v0=x).v0` | `std::sqrtf(x)` |
| `__aarch64_float_bits32_abs(v0=x).v0` / `negate` | `std::fabsf(x)` / `-x` |
| `__aarch64_float_bits32_min_num(fpcr=fpcr, v0=a, v1=b).v0` | `std::fminf(a, b)` |
| `__aarch64_float_bits32_max_num(fpcr=fpcr, v0=a, v1=b).v0` | `std::fmaxf(a, b)` |
| `__aarch64_float_bits32_from_signed(fpcr=fpcr, x0=n).v0` | `static_cast<float>(n)` |
| `__aarch64_float_bits32_to_signed_zero(fpcr=fpcr, v0=x).x0` | `static_cast<int32_t>(x)` |
| `__aarch64_float_bits32_convert_f64(fpcr=fpcr, v0=x).v0` | `static_cast<double>(x)` |
| `__aarch64_float_bits32_compare(fpcr=fpcr, v0=a, v1=b)` + `nzcv` branch | `if (a < b)` / `if (a >= 0.0f)` / `if (a == b)` |
| `0x3f000000` (trong ngữ cảnh `F32`) | `0.5f` (dùng thuật toán định dạng ngắn nhất **đảm bảo round-trip bit-exact** `f32::from_bits(bits)`; nếu là NaN/payload đặc biệt giữ `cuts::bit_cast<float>(0x7fc00000u)`) |
| `0x3fe0000000000000` (trong ngữ cảnh `F64`) | `0.5` (round-trip bit-exact `f64::from_bits(bits)`) |
| NEON `FADD.4S` / `FMUL.4S` / `FMLA.4S` / `LDR Q` | `cuts::f32x4` operators (`v_a + v_b`, `v_a * v_b`, `cuts::fma(v_a, v_b, v_c)`) hoặc `--neon-style intrinsics` (`vaddq_f32`, `vmulq_f32`) |

- **Kiểm tra bit-exact:** Mọi số thực được format bởi `format_exact_f32(bits)` / `format_exact_f64(bits)` phải thỏa mãn assertion `parsed.to_bits() == bits` (ví dụ `0.0f` vs `-0.0f` phân biệt rõ, `324.0f` luôn có hậu tố `.0f` để không nhầm số nguyên).

### Bước 2.3 — Khôi phục 100% Chuỗi `.rodata` Dài (GLSL Shader) & Hằng số Vector 128-bit (`src/decompile/literals.rs`)

Chỉnh sửa trực tiếp [src/decompile/literals.rs](../src/decompile/literals.rs):
1. **Không cắt cụt GLSL shader & chuỗi dài:**
   - Thay hằng số cứng `MAX_STRING_BYTES = 4096` / `MAX_SHOWN_CHARS = 2048` bằng struct cấu hình `LiteralConfig` (truyền từ CLI `--max-string-len`, mặc định mới **`65536`** bytes cho chế độ `cpp-ast`/`clean-emit`, tối đa `262144` bytes).
   - Khi chuỗi chứa `\n` và có độ dài `> 120` ký tự (ví dụ Vertex/Fragment GLSL shader, JSON config), xuất thành **C++11 Raw String Literal** sạch đẹp trong `globals.cpp`:
     ```cpp
     static constexpr const char* kShaderBokehFrag_8a410 = R"GLSL(
     precision highp float;
     varying vec2 vTexCoord;
     uniform sampler2D uInputTexture;
     ...
     )GLSL";
     ```
2. **Mở rộng `LiteralSource::read_only_value` lên `128` bit:**
   - Khi lệnh `ldr qN, [xBase, #off]` đọc từ vùng `.rodata` bất biến (read-only, no relocation), giải 16 bytes thật ra mảng hằng có kiểu phù hợp với cách dùng (`static constexpr float kConst_8eb00[4] = {0.299f, 0.587f, 0.114f, 0.0f};` hoặc `static constexpr uint8_t kLut_...[16] = {...};`), thay vì để con trỏ trần `*(uint128_t*)0x8eb00`!

### Bước 2.4 — Xóa 100% `sp - 0x...` & Hợp nhất Cấu trúc Dữ liệu Toàn Class (`src/decompile/stack_vars.rs`)

1. **Phân hoạch Khung Stack Toàn diện (`StackFramePartitioner`):**
   - Quét tất cả truy cập tương đối so với `sp` entry (`entry_stack_offset(sp + off)`) trong HIR, gộp thành các khoảng không giao nhau `[off, off + size)`.
   - Suy luận kiểu cho từng slot từ mọi lần đọc/ghi và đối số hàm con nhận địa chỉ `&slot`:
     - Truyền vào `SetFloatArrayRegion(..., 4, sp - 0x50)` → `float rect[4];`
     - Truyền vào `std::string` ctor (`_ZNSt6__ndk112basic_string...`) → `std::string str_50;`
     - Truyền vào `memset(sp - 0x100, 0, 0x80)` → `uint8_t buf_100[128];`
     - Truy cập nhiều field tại `+0x00`, `+0x04`, `+0x08` → struct cục bộ có kiểu rõ ràng.
     - Scalar đơn → `int32_t local_20;` / `float local_24;`.
   - **Bất biến:** Sau pass này, **không còn bất kỳ biểu thức `sp - 0x...` hay `sp + 0x...` nào** tồn tại trong thân hàm!
2. **Hợp nhất Layout Class Toàn ảnh (Whole-Class Field Unification trong `src/cpp_ast.rs`):**
   - Gom tất cả truy cập `this + offset` từ **mọi phương thức** của cùng một class (ctor, dtor, getter/setter, virtual methods, và class cha từ RTTI) vào 1 `ClassLayout` duy nhất.
   - Chấm dứt tình trạng sinh hàng chục struct rác `struct s_be4c0_1`, `struct s_be610_1` trùng lặp nội bộ trong từng hàm.
   - Đặt tên field thông minh từ getter/setter nếu có (`getFaceCount` đọc `*(uint32_t*)this + 0x0` → `int32_t m_faceCount;`, `setIntensity(float v)` ghi `*(float*)(this + 0x24) = v` → `float m_intensity;`), nếu chưa có bằng chứng dùng `m_field_24` kèm comment `// offset 0x24`.
3. **Tách Provenance sang Sidecar Source Map (`provenance/source_map.cuts.json`):**
   - Trong chế độ `--style handwritten`, bỏ toàn bộ comment inline `/* arguments inferred */`, `/* 0x7c24e */`, `/* inferred function start */`, `// assumes: aapcs64 at 5 calls...` khỏi file `.cpp`, chuyển đầy đủ ánh xạ `(file, line, col) ↔ (VA, bytes, basis, assumption)` sang `provenance/source_map.cuts.json`. File `.cpp` sạch bóng như người viết tay mà hệ thống audit/AI vẫn tra ngược được tới từng byte mã máy!

---

## 4. Giai đoạn 3 (Wave 9.3) — Nâng tầng C++ Idioms (`libc++`, GLES, JNI, Naming) (Độ sạch `~93% → ~99%`)

### Bước 3.1 — Bộ nâng `libc++` (`std::__ndk1`) ở Tầng HIR/AST (`src/decompile/libcxx_lifter.rs`)

Khác với [container_recovery.rs](../src/decompile/container_recovery.rs) cũ (chỉ gắn comment regex cho MSVC/Win32), module mới `libcxx_lifter.rs` viết lại **trực tiếp cây statement AST** cho thư viện chuẩn Android NDK **`libc++` (`std::__ndk1`)** trên 64-bit little-endian:

| Mẫu biên dịch `libc++` (15 – 40 dòng pseudocode rác) | Cấu trúc C++17 Khôi phục (1 – 3 dòng sạch) | Điều kiện nhận diện chặt (0 false-positive) |
|---|---|---|
| **1. `std::string` SSO (Short String Optimization — 24 bytes):** kiểm tra `(*(uint8_t*)&s & 1) != 0` để chọn `s.__l_.__data_` (`+0x10`) hay `(char*)&s + 1`; tính độ dài `bit0 ? s.__l_.__size_ : (*(uint8_t*)&s >> 1)` | `s.c_str()`, `s.data()`, `s.size()`, `s.empty()` | Biến có kiểu `std::string` từ chữ ký/ctor/stack-var **HOẶC** khớp cả cấu trúc nhánh `bit0 & 1` + offset `+0x08`/`+0x10` + `+0x01`. |
| **2. `std::string` RAII Destructor:** `if ((s_tag & 1) != 0) operator delete(s_ptr);` trước khi thoát scope / `return` | **Xóa sạch** (C++ tự gọi `~std::string()` khi ra khỏi scope!) | Khớp đúng biến `std::string` cục bộ đã khởi tạo trong cùng hàm. |
| **3. So sánh chuỗi nội tuyến (Inlined `memcmp`):** `*(uint32_t*)p == 0x65646f6d && p[4] == 0` | `str == "mode"` (hoặc `std::strncmp(p, "mode", 4) == 0`) | 4 hoặc 8 byte hằng số toàn ký tự ASCII in được (`0x20..=0x7E`) so sánh với `const char*` / `std::string`. |
| **4. `std::vector<T>` (24 bytes: `{begin, end, end_cap}`):** `(int64_t)(end - begin) >> log2(sizeof(T))`; vòng lặp `for (p = begin; p != end; p += sizeof(T))` | `vec.size()`, `vec.empty()`, `vec.data()`, `for (auto& item : vec)` | Khớp bộ 3 con trỏ liên tiếp `(+0, +8, +16)` kèm lời gọi `std::vector` / `operator new` hoặc suy luận từ tham số `std::vector<T>`. |
| **5. `std::shared_ptr<T>` (`__shared_weak_count`):** `ldaxr/stlxr` giảm `shared_owners` tại `+0x08` đi 1 → nếu `== 0` gọi vtable `+0x10` (`__on_zero_shared`) + `__release_weak` | **Tự động RAII** (`std::shared_ptr<T>`) — gập 20–30 dòng atomic refcount về phép gán/reset `ptr = ...;` hoặc xóa khi thoát scope! | Khớp gọi `__release_weak` hoặc vtable `std::__shared_weak_count` + atomic decrement tại `+0x08`. |
| **6. `std::map` / `std::set` (`std::__tree`):** duyệt cây đỏ-đen `node = (key < node->val) ? node->left : node->right` + `__tree_next_iter` | `map.find(key)` / `for (const auto& entry : map)` | Khớp lời gọi `std::__tree_next_iter` / `std::__tree_balance_after_insert` hoặc kiểu tham số `std::map`/`std::set`. |

### Bước 3.2 — Bộ Định danh Hằng số SDK & Sửa Cú pháp JNI (`src/decompile/sdk_constants.rs`)

1. **Sửa lỗi C++ `JNIEnv` dispatch:**
   - Khi hàm gọi slot vtable của `JNIEnv*` (nhận diện qua kiểu `JNIEnv*` của `x0`), đổi `env->NewFloatArray(x0, 4)` → **`env->NewFloatArray(4)`** và `env->SetFloatArrayRegion(x0, arr, 0, 4, rect)` → **`env->SetFloatArrayRegion(arr, 0, 4, rect)`** (xóa tham số `x0` bị lặp thừa khi chuyển từ C `(*env)->Fn(env, ...)` sang C++ `env->Fn(...)`).
2. **Sửa lỗi tham số thừa của hàm variadic (`__android_log_print`, `snprintf`, `printf`, `sprintf`):**
   - Phân tích chuỗi format literal (đếm chính xác số specifier `%d`, `%f`, `%s`, `%p`, `%zu`, `%%`) để cắt sạch các thanh ghi rác `x3, x4` bị suy luận dư ở call-site (ví dụ sửa `__android_log_print(6, "FilterKernel", "...is NULL", x3, x4)` → `__android_log_print(ANDROID_LOG_ERROR, "FilterKernel", "...is NULL")`).
3. **Từ điển hằng số SDK có ngữ cảnh theo `(CalleeName, ArgIndex)` (0 false-positive):**
   - **OpenGL ES 2.0 / 3.2**: `GL_TEXTURE_2D` (`0xde1`), `GL_TEXTURE_EXTERNAL_OES` (`0x8d65`), `GL_FRAMEBUFFER` (`0x8d40`), `GL_RENDERBUFFER` (`0x8d41`), `GL_TEXTURE0 + N` (`0x84c0 + N`), `GL_COLOR_ATTACHMENT0 + N` (`0x8ce0 + N`), `GL_FLOAT` (`0x1406`), `GL_UNSIGNED_BYTE` (`0x1401`), `GL_RGBA` (`0x1908`), `GL_RGB` (`0x1907`), `GL_LINEAR` (`0x2601`), `GL_NEAREST` (`0x2600`), `GL_CLAMP_TO_EDGE` (`0x812f`), `GL_VERTEX_SHADER` (`0x8b31`), `GL_FRAGMENT_SHADER` (`0x8b30`), `GL_ARRAY_BUFFER` (`0x8892`), `GL_TRIANGLE_STRIP` (`0x0005`), `GL_TRIANGLES` (`0x0004`), `GL_BLEND` (`0x0be2`), `GL_SRC_ALPHA` (`0x0302`), `GL_ONE_MINUS_SRC_ALPHA` (`0x0303`), `GL_COLOR_BUFFER_BIT` (`0x4000`), `GL_DEPTH_BUFFER_BIT` (`0x0100`).
   - **Android Log (`__android_log_print` arg 0)**: `ANDROID_LOG_VERBOSE (2)` .. `ANDROID_LOG_FATAL (7)`.
   - **EGL / POSIX / Android NDK**: `EGL_NO_DISPLAY`, `EGL_NO_CONTEXT`, `EGL_NO_SURFACE`, `PROT_READ|PROT_WRITE`, `MAP_PRIVATE|MAP_ANONYMOUS`, `O_RDONLY`, `RTLD_NOW`, `CLOCK_MONOTONIC`.

### Bước 3.3 — Đặt tên Biến Ngữ nghĩa & Tối ưu Luồng điều khiển Không `goto` (`src/decompile/semantic_names.rs`, `src/decompile/condense_layout.rs` v2)

1. **Thang ưu tiên đặt tên tham số & biến (xóa sạch `x0..x7`, `v1..v99`):**
   - **Bậc 1 (Chuẩn ABI/JNI):** `JNIEnv* env`, `jobject thiz` / `jclass clazz`, `this` cho non-static C++ method.
   - **Bậc 2 (Truyền ngược từ API đã biết):** Nếu tham số/biến truyền vào `glBindTexture(GL_TEXTURE_2D, x2)` → đổi tên thành `textureId`; truyền vào `glUseProgram(v3)` → `programId`; truyền vào `fopen(x1, ...)` → `filePath`; gán từ `env->NewFloatArray(...)` → `resultArray`; gán từ `MTRTFILTERKERNEL_GetLogLevel()` → `logLevel`.
   - **Bậc 3 (Chuỗi log/assert trong chính hàm):** Quét thông báo lỗi gần kiểm tra `if (x2 == 0) log("... faceData object is NULL")` → tự động đặt tên tham số `x2` thành **`faceData`**! (Rất hiệu quả trên toàn bộ code Android C++ có log như Meitu!).
   - **Bậc 4 (Suy luận từ vai trò & kiểu):** Biến đếm vòng lặp → `i`, `j`, `k`; kiểu `bool` → `isValid`/`hasData`; kiểu `float` gần `width`/`height` → `scale`/`ratio`/`value`; biến trả về duy nhất → `result`.
2. **Nâng cấp Cấu trúc Luồng Điều khiển (`condense_layout.rs` v2 + `emit.rs`):**
   - Nhận diện biến quy nạp (induction variable) chuyển `int32_t i = 0; while (i < n) { ...; i = i + 1; }` → **`for (int32_t i = 0; i < n; ++i)`**.
   - Khử `goto` tiến/lùi còn sót bằng node-cloning có giới hạn (≤ 3 câu lệnh thoát) và đảo nhánh sớm (early-return guard clauses), đưa `goto_ratio < 0.005` (`< 0.5%` tổng số câu lệnh).
   - Loại bỏ ép kiểu dư thừa trong C++ (`(uint64_t)(int32_t)(uint32_t)idx` → `idx` khi `idx` đã là `int32_t`).

### 4.1 Minh họa Trực quan Trước / Sau trên Hàm Thật (`libMTFilterKernel.so`, VA `0xbe4c0`)

**TRƯỚC — Đầu ra `cuts 0.2.2` hiện tại (nhiều nhiễu máy, KHÔNG biên dịch C++17 được):**
```cpp
// ==== 0xbe4c0  [complete] ====
// assumes: aapcs64 at 5 calls with inferred arguments; a callee given a frame address touches only the object there; saves of x29, x30, x21, x20, x19 not shown
jfloatArray MTFilterKernelFaceDataJNI::getFaceRect(JNIEnv *x0, jobject x1, uint64_t x2, uint64_t x3, uint64_t x4) {
    uint64_t local_38;
    jfloatArray v3;
    uint64_t v1 = __mrs_tpidr_el0().x21;
    local_38 = *(uint64_t*)(v1 + 0x28);
    if (x2 == 0) {
        int32_t v2 = MTRTFILTERKERNEL_GetLogLevel(?);
        if (v2 <= 5) __android_log_print(6, "FilterKernel" /* 0x7c24e */, "ERROR: MTFilterKernel::FilterkernelNativeFace getFaceRect, faceData object is NULL" /* 0x7067f */, x3, x4) /* arguments inferred */;
        v3 = 0;
    } else if ((int32_t)*(uint32_t*)x2 <= (int32_t)x3) {
        v3 = 0;
    } else {
        *(uint128_t*)(sp - 0x50) = *(uint128_t*)(x2 + (uint64_t)(int32_t)(uint32_t)x3 * 0x2b58 + 0x18);
        v3 = env->NewFloatArray(x0, 4);
        env->SetFloatArrayRegion(x0, v3, 0, 4, sp - 0x50);
    }
    if (*(uint64_t*)(v1 + 0x28) != local_38) __stack_chk_fail();
    return v3;
}
```

**SAU — Đầu ra mục tiêu Wave 9 (`cuts 0.3.0`, sạch ~99%, biên dịch trực tiếp `clang++ -std=c++17` PASS):**
```cpp
jfloatArray MTFilterKernelFaceDataJNI::getFaceRect(
    JNIEnv* env, jobject thiz, MTFilterKernelFaceData* faceData, jint faceIndex)
{
    if (faceData == nullptr) {
        if (MTRTFILTERKERNEL_GetLogLevel() <= ANDROID_LOG_WARN) {
            __android_log_print(
                ANDROID_LOG_ERROR,
                "FilterKernel",
                "ERROR: MTFilterKernel::FilterkernelNativeFace getFaceRect, faceData object is NULL");
        }
        return nullptr;
    }
    if (faceIndex >= faceData->faceCount) {
        return nullptr;
    }

    float rect[4];
    std::memcpy(rect, &faceData->faces[faceIndex].rect, sizeof(rect));
    jfloatArray result = env->NewFloatArray(4);
    env->SetFloatArrayRegion(result, 0, 4, rect);
    return result;
}
```
*(Toàn bộ 7 khuyết điểm — stack canary `__mrs_tpidr_el0`, `(?)`, double-`this` `env->Fn(x0, ...)`, `x3, x4` thừa của variadic, hằng số `6` magic, địa chỉ `sp - 0x50`, và chú thích nhiễu `/* arguments inferred */` — đều biến mất hoàn toàn!)*

---

## 5. Giai đoạn 4 (Wave 9.4) — Bộ phát Dự án C++17 Biên dịch Trực tiếp (`cuts cpp-ast --compilable`) & Cổng Kiểm chứng `clang++`

### Bước 4.1 — Cấu trúc Dự án CMake C++17 Tự chứa (Self-Contained)

Lệnh mới:
```bash
cuts cpp-ast <BINARY.so> \
  --out <OUT_DIR> \
  --compilable \
  --style handwritten \
  --verify-compile \
  --max-string-len 65536
```

Cây thư mục chuẩn được sinh ra:
```text
<OUT_DIR>/
├── CMakeLists.txt                       # C++17 chuẩn, biên dịch được cả Host clang++ (llvm-mingw/Linux/macOS) lẫn Android NDK r28
├── include/
│   ├── cuts_runtime.hpp                 # Header-only C++17 (<400 dòng): cuts::bit_cast, cuts::u128, cuts::f32x4 (fallback portable khi không trên ARM64), cuts::load<T>, cuts::store<T>, cuts::ror/rol, cuts::call_vtable, cuts::unmodeled_op
│   ├── sdk_stubs/                       # Tự tổng hợp khi biên dịch trên host thiếu Android NDK
│   │   ├── jni.h
│   │   ├── GLES3/gl3.h
│   │   ├── EGL/egl.h
│   │   ├── android/log.h
│   │   └── android/asset_manager.h
│   ├── forward_decls.hpp                # Forward-declare toàn bộ class/struct/enum, extern globals & prototype sub_* (0 lỗi undeclared)
│   └── <Namespace>/<ClassName>.hpp      # Định nghĩa class sạch, không phụ thuộc vòng (DAG), có #pragma once
├── src/
│   ├── globals.cpp                      # Dữ liệu .rodata (shader R"GLSL(...)GLSL", bảng LUT float 128-bit) & định nghĩa biến toàn cục
│   ├── <Namespace>/<ClassName>.cpp      # Thân phương thức C++17 khớp chữ ký 100% với .hpp
│   └── free_functions_0001.cpp          # Các hàm tự do / nội bộ (phân mảnh 256 hàm/file)
├── provenance/
│   └── source_map.cuts.json             # Bản đồ dòng/cột <-> VA, bytes, độ tin cậy, giả định ABI
└── verification/
    ├── compile_report.json              # Báo cáo biên dịch thật từ clang++ -std=c++17 (-fsyntax-only & -c)
    └── readability_report.json          # Điểm HandwrittenCppScore chi tiết từng hạng mục
```

### Bước 4.2 — 10 Bất biến Biên dịch Bắt buộc (Zero-Error C++17 Contract trong `src/cpp_ast.rs` v2)

Trước khi ghi bất kỳ file `.hpp`/`.cpp` nào ở chế độ `--compilable`, bộ phát phải thực thi đủ 10 bất biến sau:

1. **Cấm tuyệt đối token lỗi cú pháp:** Không bao giờ xuất `(?)`, `/*?*/`, `??`, tên kiểu rỗng, hoặc biểu thức khuyết toán hạng. Mọi đối số chưa xác định tại call-site gián tiếp phải được chuẩn hóa qua `whole_program_types.rs` thành tham số hợp lệ hoặc lời gọi qua `cuts::call_indirect<Ret>(fn_ptr, ...)`.
2. **Khớp chữ ký 100% giữa `.hpp` và `.cpp`:** Một nguồn sự thật duy nhất (`CanonicalSignature`) sinh cả khai báo trong `.hpp` lẫn định nghĩa trong `.cpp` (kiểu trả về, tên, tham số, `const`, `static`, bỏ kiểu trả về cho constructor/destructor, xử lý chính xác `operator==`/`operator[]`).
3. **Cấm tuyệt đối rò rỉ thanh ghi/stack thô:** Không còn `sp`, `x0..x30`, `v0..v31`, `fpcr`, `nzcv` không được khai báo trong thân hàm.
4. **Quy đổi ép kiểu chặt chẽ của C++17:** Khác với C99 (cho phép ép ngầm `void* → T*` và `uint64_t → T*`), C++17 cấm các ép kiểu này. Mọi truy cập bộ nhớ động chưa biết kiểu phải qua helper an toàn kiểu trong `cuts_runtime.hpp` (`cuts::load<uint32_t>(base, offset)`, `cuts::ptr_cast<T*>(addr)`), tránh 100% lỗi `invalid conversion from 'uint64_t' to 'T*'`.
5. **Gọi hàm ảo & con trỏ hàm hợp lệ:** Thay biểu thức lỗi `(**(uint64_t*)(*v1 + 0x10))(v1, a)` bằng lời gọi ảo đã định danh `v1->renderToTexture(a)` (nếu RTTI/vtable biết tên slot) hoặc `cuts::call_vtable<void>(v1, 0x10, a)` (nếu ẩn danh).
6. **Không trùng lặp ODR (One Definition Rule):**
   - Mọi hàm template / getter inline ngắn đánh dấu `inline`.
   - Mọi hàm vô danh ở nhiều file tách namespace hoặc `static` / tên duy nhất theo VA (`sub_be3a0`).
   - Mọi kiểu `struct s_*` bị trùng cấu trúc hợp nhất toàn cục trong `forward_decls.hpp`.
7. **Đồ thị `#include` không chu trình (Include DAG):**
   - Trong `.hpp`, ưu tiên forward-declare (`class Foo;`) cho tham số con trỏ/tham chiếu; chỉ `#include` đầy đủ cho lớp cha (inheritance) và thành viên theo giá trị (by-value).
   - Mọi `.cpp` luôn `#include` header của chính nó trước, tiếp theo là `cuts_runtime.hpp` và `forward_decls.hpp`.
8. **Bộ lọc từ khóa C++20/17:** Tự động đổi tên mọi định danh trùng từ khóa (`class`, `template`, `new`, `delete`, `export`, `final`, `override`, `default`, `operator`, `register`, `alignas`, `co_await`, `requires`, `concept`) → thêm hậu tố `_` (ví dụ `class_`, `new_`).
9. **Khai báo đầy đủ biến toàn cục & hàm ngoại lai:** Quét toàn bộ biểu tượng `g_*`, `sub_*`, và import chưa nằm trong SDK headers, tự động phát `extern` trong `forward_decls.hpp` và định nghĩa dự phòng trong `globals.cpp`.
10. **Xử lý an toàn `≤ 1%` hàm `partial` còn lại:** Các lệnh không thể model (ví dụ mã hóa riêng hoặc lệnh chưa hỗ trợ) được xuất thành lời gọi hợp lệ `cuts::unmodeled_op("0xADDR: <mnemonic>", ...)` kèm `#warning` tùy chọn — bảo đảm **100% bản build C++17 vẫn biên dịch thành công** mà không bao giờ che giấu phần `partial`!

### Bước 4.3 — Nâng cấp Cổng Kiểm chứng `clang++` Thực thụ (`src/verify_syntax.rs` v2 & `src/verify_build.rs` v2)

Nâng cấp [src/verify_syntax.rs](../src/verify_syntax.rs) và [src/verify_build.rs](../src/verify_build.rs):

1. **Bộ tìm kiếm Compiler C++17 Đa nền tảng (`find_cpp_compiler()`):**
   - Ưu tiên 1: Android NDK Clang (`aarch64-linux-android29-clang++`, tự dò `$ANDROID_NDK_HOME`, `%LOCALAPPDATA%\Android\Sdk\ndk\*\toolchains\llvm\prebuilt\*\bin\`).
   - Ưu tiên 2: Host Clang++ (`clang++` trong `PATH`, `%LOCALAPPDATA%\Programs\llvm-mingw\*\bin\clang++.exe`).
   - Ưu tiên 3: `g++` trong `PATH` hoặc `w64devkit`.
2. **Ba mức kiểm chứng (`CppVerifyLevel`):**
   - **`SyntaxOnly`** (`clang++ -std=c++17 -fsyntax-only -I include -I include/sdk_stubs`): kiểm tra 100% cú pháp & kiểu C++17 cho từng `.cpp`.
   - **`ObjectCompile`** (`clang++ -std=c++17 -c -O0 ... -o build/<unit>.o`): biên dịch thực sự xuống mã máy đối tượng `.o` (phát hiện cả lỗi template instantiation, kích thước struct incomplete, ODR trong translation unit).
   - **`SharedLink`** (`--verify-link`, `clang++ -shared -Wl,--allow-shlib-undefined ... -o build/lib<name>.so`): kiểm chứng toàn bộ liên kết giữa các `.o` (phát hiện trùng lặp symbol ODR xuyên file!).
3. **Phân loại chẩn đoán tự động (`CppCompileErrorKind`):**
   - Phân tích stderr của `clang++` theo 7 nhóm (`UndeclaredIdentifier`, `TypeMismatch`, `SignatureMismatch`, `InvalidCast`, `RedefinitionOdr`, `IncompleteType`, `SyntaxError`) ghi vào `verification/compile_report.json` để dễ sửa tự động và theo dõi hồi quy trong CI.

---

## 6. Giai đoạn 5 (Wave 9.5) — Kiểm chứng Tương đương Ngữ nghĩa & Benchmark 45 `.so` ARM64

### Bước 5.1 — Kiểm chứng Tương đương Ngữ nghĩa (`cuts verify-equivalence`)

Biên dịch sạch (`clang++ PASS`) là điều kiện **cần**; tương đương hành vi với mã máy ARM64 gốc mới là điều kiện **đủ** để dùng như code viết tay đáng tin cậy:

1. **Differential Testing Harness (`src/verify_equivalence.rs`):**
   - Chọn các hàm thuần tính toán / xử lý buffer không gọi hệ thống (pure numeric, filter kernel, color conversion, FFT kernel, crypto/hash, struct getter/setter).
   - Tự sinh test harness C++17 chạy **64 – 128 bộ vector kiểm thử** (giá trị biên `0`, `-1`, `INT_MIN/MAX`, `0.0f`, `-0.0f`, `1.0f`, `0.5f`, `NaN`, `Inf`, mảng ngẫu nhiên với seed cố định).
   - Biên dịch và chạy mã C++17 xuất ra bằng `clang++`, đồng thời chạy mã máy AArch64 gốc bằng bộ giả lập có sẵn trong `cuts` ([src/emulate.rs](../src/emulate.rs)).
   - So sánh từng bit kết quả trả về (`x0`/`v0`) và vùng bộ nhớ output (cho phép sai số `0 ULP` với số nguyên và `≤ 1 ULP` với FMA/fast-math nếu bật tùy chọn).
   - Ghi chỉ số `emulate_equivalence` thực tế (không giả lập) vào `readability_report.json`.

### Bước 5.2 — Công thức Định lượng **Thang điểm Độ sạch C++ Viết Tay (`HandwrittenCppScore`, Mục tiêu `≥ 99%`)**

Để con số `99%` là **đo đạc khách quan bằng máy** (không cảm tính), `readability_report.json` tính điểm tổng hợp có trọng số trên 10 tiêu chí không nhiễu:

| # | Chỉ số thành phần | Trọng số | Công thức đo trên mã xuất ra | Hiện tại `v0.2.2` | Mục tiêu Wave 9 |
|---|---|---:|---|---:|---:|
| 1 | **Zero Raw Stack Offsets** | 15% | `1 - (sp_offset_exprs / total_stmts)` | ~68% | **`100.0%`** |
| 2 | **Zero Stack Canary Boilerplate** | 10% | `1 - (tpidr_canary_funcs / protected_funcs)` | 0% | **`100.0%`** |
| 3 | **Native Float/NEON Expressions** | 15% | `1 - (raw_fp_intrinsics / total_fp_ops)` | ~12% | **`≥ 99.0%`** |
| 4 | **Clean Structured Control Flow** | 10% | `1 - min(1, goto_count / total_stmts)` | ~94% | **`≥ 99.5%`** |
| 5 | **libc++ Container Lifting** | 10% | `lifted_containers / detected_libcxx_sites` | 0% | **`≥ 96.0%`** |
| 6 | **SDK & Magic Constant Symbolization** | 10% | `symbolized_sdk_consts / known_api_const_args` | ~5% | **`≥ 98.0%`** |
| 7 | **Semantic Variable & Param Naming** | 10% | `1 - (raw_reg_or_unnamed_vN / total_vars)` | ~35% | **`≥ 97.0%`** |
| 8 | **Zero Inline Provenance Spam** | 5% | `1 - (inferred_comment_lines / total_lines)` | ~65% | **`100.0%`** |
| 9 | **Zero Truncated Strings / Consts** | 5% | `1 - (truncated_literals / total_literals)` | ~95% | **`100.0%`** |
| 10 | **C++17 Strict Syntax Compliance** | 10% | `compiled_ok_tus / total_tus` (`clang++ -c`) | 0% | **`100.0%`** |
| | **TỔNG `HandwrittenCppScore`** | **100%** | Tổng có trọng số | **`~46.8%`** | **`≥ 99.0%`** |

---

## 7. Lộ trình Thực thi Theo Từng Bước, Bản đồ File Rust & Quản trị Rủi ro

### 7.1 Bản đồ File Rust Cần Tạo mới & Chỉnh sửa trong `E:\CUTS ANYTHING`

| Milestone | File chỉnh sửa | File tạo mới | Ước lượng LOC |
|---|---|---|---|
| **M1 — Wave 9.1** (`partial ≤ 1%`) | `src/decompile/xmm_results.rs`, `src/decompile/calls.rs`, `src/decompile/itanium_sig.rs`, `src/decompile/summary.rs`, `src/decompile/return_uses.rs`, `src/decompile/library_types.rs`, `src/decompile/profile.rs`, `src/decompile/limits.rs`, `src/aarch64_system_ir.rs`, `src/aarch64_fp_ir.rs`, `src/aarch64_simd_ir.rs`, `src/aarch64_vector*.rs`, `src/aarch64_intrinsic.rs`, `src/aarch64_jump_table.rs`, `src/decompile/eh_structurer.rs`, `src/main.rs` | `src/partial_audit.rs` | ~2,600 – 3,400 LOC |
| **M2 — Wave 9.2** (HIR Clean) | `src/decompile/condense_canary.rs`, `src/decompile/literals.rs`, `src/decompile/emit_text.rs`, `src/decompile/readable_text.rs`, `src/cpp_ast.rs` | `src/decompile/float_expr.rs`, `src/decompile/stack_vars.rs` | ~1,900 – 2,500 LOC |
| **M3 — Wave 9.3** (`~99%` C++ Idioms) | `src/decompile/condense_layout.rs`, `src/decompile/emit.rs`, `src/decompile/clean_code.rs`, `src/decompile/container_recovery.rs` | `src/decompile/libcxx_lifter.rs`, `src/decompile/sdk_constants.rs`, `src/decompile/semantic_names.rs` | ~2,200 – 2,800 LOC |
| **M4 — Wave 9.4** (Compilable C++17) | `src/cpp_ast.rs`, `src/project_emitter.rs`, `src/verify_syntax.rs`, `src/verify_build.rs`, `src/decompile/whole_program_types.rs`, `src/main.rs`, `src/mcp.rs` | `src/cpp_runtime_assets.rs` (nhúng `cuts_runtime.hpp` & `sdk_stubs/`), `src/cpp_compilable_emitter.rs` | ~2,400 – 3,100 LOC |
| **M5 — Wave 9.5** (Equivalence & QA) | `src/decompile/clean_code.rs` (metrics thật), `docs/cli-reference.md`, `README.md` | `src/verify_equivalence.rs`, `tests/wave9_aarch64_cpp17_tests.rs` | ~900 – 1,200 LOC |

### 7.2 Thứ tự Thực thi & Cổng Nghiệm thu Go / No-Go (5 Cổng)

```text
M1 (Wave 9.1: Partial ≤ 1%)
  └─► Gate M1: partial-audit trên 43 .so healthy ≤ 1.0% & cargo test 100% PASS
        │
M2 (Wave 9.2: Canary + IEEE-754 Float + Full .rodata + Zero sp-offset)
  └─► Gate M2: 0 __mrs_tpidr_el0, 0 sp-offset, 0 truncated shader, ≥ 99% float expr sạch
        │
M3 (Wave 9.3: libc++ SSO/vec/shared_ptr + GLES/JNI + Semantic Naming + Zero-Goto)
  └─► Gate M3: HandwrittenCppScore ≥ 98.5% trên 5 .so cốt lõi (libMTFilterKernel, libPVGColorFunctions, libaidetectionplugin, libarkernel3_c, libAIModelKit)
        │
M4 (Wave 9.4: Compilable C++17 Project + clang++ -std=c++17 -c Gate)
  └─► Gate M4: 100% file .cpp/.hpp pass `clang++ -std=c++17 -fsyntax-only` VÀ `-c` (cả host llvm-mingw lẫn Android NDK r28 aarch64-linux-android29-clang++)
        │
M5 (Wave 9.5: Differential Equivalence + Full 45-.so Regression + Release v0.3.0)
  └─► Gate M5: ≥ 99% vector equivalence với `cuts emulate`, HandwrittenCppScore ≥ 99.0%, cargo clippy --all-targets 0 warning, cài đặt binary cuts.exe & cuts-mcp.exe mới.
```

### 7.3 Ma trận Rủi ro & Biện pháp Phòng ngừa

| Rủi ro | Mức độ | Biện pháp phòng ngừa bắt buộc |
|---|---|---|
| **Hồi quy ngữ nghĩa khi gập float/canary/`libc++`** | Cao | Mọi biến đổi đều kích hoạt qua bit `PassSet` riêng (giữ profile cũ byte-identical); mọi phép đổi float đều qua test round-trip bit-exact; chạy cổng đối chiếu `cuts emulate` ở M5. |
| **Gập nhầm `libc++` SSO / `shared_ptr` trên struct thường có cùng offset `+0x08`/`+0x10`** | Trung bình | Yêu cầu **bằng chứng kép (dual evidence)**: vừa khớp layout offset VỪA khớp kiểu từ chữ ký Itanium / ctor / lời gọi `operator delete` / `__release_weak`. Nếu chỉ khớp offset, giữ struct thường an toàn. |
| **Biên dịch C++17 chậm hoặc phình bộ nhớ với `.so` lớn (`libarkernel3.so` 46,810 hàm)** | Trung bình | Tách file theo class + shard free-functions (`256` hàm/file), dùng forward-declaration thay `#include` dày, biên dịch song song các `.o` bằng worker pool giới hạn luồng & giới hạn RAM. |
| **Hàm stripped không có prototype khiến thứ tự `(int, float)` khác mã nguồn tác giả** | Thấp (về mặt thực thi = 0) | Trên AAPCS64, bank `x0..x7` và `v0..v7` độc lập nhau nên thứ tự tương đối giữa 2 bank không ảnh hưởng tính đúng khi mọi caller/callee trong dự án xuất ra dùng chung chữ ký đồng nhất (`CanonicalSignature`); gắn cờ `confidence = "inferred"` trong source-map. |
| **Vi phạm lint an toàn (`unsafe_code = "deny"`, `todo = "deny"`)** | Thấp | Chạy `cargo clippy --all-targets -- -D warnings` và `cargo test` tại mỗi cổng M1..M5 trước khi chuyển bước tiếp theo. |

---

## 8. Quyết định Cần Phê duyệt Trước khi Triển khai Code

Trước khi bắt tay chỉnh sửa mã nguồn Rust trong `E:\CUTS ANYTHING`, đề nghị xác nhận:
1. **Phạm vi ưu tiên triển khai:** Chạy tuần tự đủ cả 5 Milestone (**M1 → M2 → M3 → M4 → M5**) để đạt trọn vẹn 3 mục tiêu (`partial ≤ 1%`, độ sạch `99%`, biên dịch trực tiếp `clang++ -std=c++17`), hay muốn ưu tiên chốt từng Milestone và kiểm tra kết quả thật trên `libMTFilterKernel.so` sau mỗi cổng?
2. **Mục tiêu toolchain biên dịch mặc định cho cổng kiểm chứng M4:** Ưu tiên kiểm chứng song song cả **Android NDK r28 (`aarch64-linux-android29-clang++`)** lẫn **Host `llvm-mingw` (`clang++` x86_64 Windows)** (cả hai đều đã có sẵn trên máy này)?
3. **Kiểu hiển thị NEON mặc định trong C++ xuất ra:** Chọn **`cuts::f32x4` gọn như toán tử vector GLSL/GLM (`a * b + c`)** (dễ đọc cho người & biên dịch được cả trên x86_64 lẫn ARM64), hay **ARM NEON intrinsics chuẩn (`vmlaq_f32` trong `<arm_neon.h>`)**?

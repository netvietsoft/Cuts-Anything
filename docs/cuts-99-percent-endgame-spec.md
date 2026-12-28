# Spec Tổng Thể "99% Endgame" — Cuts Anything `v1.4.0` → `v2.0.0` (Từ Dịch ngược Sâu Tới Ngang Ngửa Mã Nguồn Viết Tay)

- **Nền tảng hiện tại:** commit `921b817` (`v1.3.0` IoT/Robotics + Batch 26+ AArch64 strict soundness).
- **Ràng buộc bất biến:** 100% safe Rust (`unsafe_code = "deny"`), **0 crate ngoài mới**, không có tính năng vượt khóa phần cứng/DRM, mọi chỉ số đều đo thực chứng tự động (không ước lượng cảm tính).

---

## 1. Định nghĩa trung thực "99%" trên 5 trục kỹ thuật (và 1% giới hạn lý thuyết)

Trong dịch ngược nhị phân, "đạt 99%" không phải một con số mơ hồ mà phải được tách thành **5 trục đo độc lập**, trong đó **1% cuối cùng** là giới hạn vật lý của thông tin đã mất khi biên dịch:

| # | Trục đo chất lượng | Mức hiện tại (`921b817`) | Mục tiêu **99% Endgame** | Giới hạn 1% không thể phục hồi toán học |
| :-: | --- | :---: | :---: | --- |
| **1** | **Độ hoàn thiện phân tích (`complete`, 0 `partial` / 0 `__unknown_continuation`)** | AArch64/x86-64: `~92–97%` · Xtensa ESP32-S3: **`83.6%`** | **≥ 99.0%** trên mọi binary lành mạnh (x86-64, AArch64, ARM32/Thumb, Xtensa, RISC-V32/64) | Mã tự biến đổi runtime, VM obfuscation chưa devirt, hoặc tệp cắt cụt |
| **2** | **Tỷ lệ biên dịch lại sạch (`clang++ -std=c++17 -c` / PlatformIO / ESP-IDF)** | `.so` AArch64/x86-64 (`cpp-emit`): `~98–100%` · MCU `.bin`: **`~35–40%`** | **≥ 99.0%** compile `0 errors` cho **cả Native lẫn MCU** (kèm header/stub ABI chuẩn) | Header SDK độc quyền đóng hoàn toàn (xử lý bằng typed ABI shim tự sinh) |
| **3** | **Khôi phục Tên hàm, Kiểu dữ liệu & `struct`/`class` (`Symbol & Type Recovery`)** | Stripped ESP32-S3: **`44.3%`** lời gọi có tên · Có RTTI/symbol: `~92%` | **≥ 99% hàm SDK/OS/STL có tên đúng** (khi kèm `libsig` pack) + **≥ 95% trường `this->` đúng kiểu** | Tên biến cục bộ tùy ý (`tmp`, `abc`) đã bị xóa sạch — thay bằng tên ngữ nghĩa (`json_item`, `servo_angle`, `len`) |
| **4** | **Độ sạch như code viết tay (`HandwrittenCppScore`, 10 trụ cột)** | `.so` AArch64: `~93–96%` · MCU Xtensa/Cortex-M: **`~55–65%`** | **≥ 99.0 / 100** trên **cả Native & MCU** (0 `sp - 0x..`, 0 `*(uint32_t*)`, 0 `goto` rác, sạch RAII `std::string`/`vector`) | Comment thiết kế ban đầu & tên macro `#define` đã bung sẵn |
| **5** | **Độ tương đương hành vi thực chứng (`BehavioralEquivalenceScore`)** | Mới có kiểm tra cú pháp & khung `verify_equivalence` sơ khai | **≥ 99.0%** hàm thuần/logic/parser/kinematics khớp bit-to-bit khi chạy đối chiếu (Emulate binary gốc vs C++ biên dịch) | Hàm gọi phần cứng ngoại vi thời gian thực (Wi-Fi RF/DMA/IRQ) cần mock MMIO |

---

## 2. Kiến trúc 8 Pha Nâng cấp (`P1 → P8`) — Chia 2 Đợt Phát hành

```mermaid
flowchart LR
  P1["P1: Cross-Arch libsig\n(Xtensa/RISC-V/ARM32)"] --> P2["P2: <1% Partial\n(Vtable/JumpTable/ISA)"]
  P2 --> P3["P3: MCU -> cpp_compilable_emitter\n(libstdc++ RAII + HAL + Compile 99%)"]
  P3 --> P4["P4: Edge-AI int8 + Atlas +\nDeep symexec/js_deobf/hexpat/iot_fs"]
  P4 --> P5["P5: Whole-Binary Interprocedural\nType & Struct Propagation"]
  P5 --> P6["P6: Goto-Free CFG +\nC++ try/catch + Lambda/Async"]
  P6 --> P7["P7: Differential Emulation\nEquivalence Gate (99% logic)"]
  P7 --> P8["P8: Verified AI-Naming Loop &\nMulti-Arch 99% Golden Corpus"]
```

- **Đợt 1 — Release `v1.4.0` (`P1 → P4`):** Đưa toàn bộ hệ MCU/IoT/v2.0 từ `~44% / 83% / 35%` lên **`~85% / 95% / 95%`**.
- **Đợt 2 — Release `v2.0.0` (`P5 → P8`):** Đóng nốt khoảng cách **chặng cuối khó nhất (`95% → 99%`)** bằng phân tích liên thủ tục toàn nhị phân, tái cấu trúc CFG/Exceptions không `goto`, và đối chiếu hành vi bit-to-bit.

---

## 3. Chi tiết kỹ thuật từng Pha (`P1 → P8`)

### Pha `P1` — Cross-Arch `libsig` (`Xtensa` / `RISC-V32` / `ARM32-Thumb`) & SDK Signature Pack
*Giải quyết tận gốc nút cổ chai lớn nhất (`44.3%` → `> 85%` lời gọi có tên trên firmware stripped).*
**Tệp tác động:** `src/libsig/{format,generate,matcher,system}.rs`, `src/libsig.rs`, `src/esp_symbols.rs`, `src/mcu_reconstruct.rs`, `src/main.rs`

1. **Mở rộng `libsig::format::Arch` lên 5 kiến trúc:** `X86_64`, `Aarch64`, **`Xtensa`**, **`Riscv32`**, **`Arm32`** (ARM + Thumb).
2. **Che bit relocation chuẩn cho thư viện tĩnh `.a` / `.o` nhúng (`src/libsig/generate.rs`):**
   - **Xtensa (`EM_XTENSA`):** che `R_XTENSA_SLOT0_OP` (call/branch/l32r), `R_XTENSA_32`, `R_XTENSA_DIFF32`, chuẩn hóa literal pool `l32r` để chữ ký khớp dù firmware link ở bất kỳ địa chỉ nào.
   - **RISC-V32 (`EM_RISCV`):** che `R_RISCV_CALL`/`CALL_PLT`, `R_RISCV_HI20`, `R_RISCV_LO12_I`/`S`, `R_RISCV_JAL`, `R_RISCV_BRANCH`, `R_RISCV_RVC_JUMP`.
   - **ARM32/Thumb (`EM_ARM`):** che `R_ARM_CALL`, `R_ARM_THM_CALL`, `R_ARM_JUMP24`, `R_ARM_THM_JUMP24`, `R_ARM_MOVW_ABS_NC`, `R_ARM_MOVT_ABS`, `R_ARM_ABS32`.
3. **Lệnh 1 chạm `cuts libsig-pack-sdk <sdk_dir> --out <pack.libsig>`:**
   - Tự quét đệ quy mọi tệp `.a` trong thư mục ESP-IDF / PlatformIO / STM32Cube / Android NDK / `libstdc++.a` / `libc.a` để dựng gói chữ ký thống nhất.
4. **Kho nhận diện cấu trúc nhúng sẵn (Zero-External-File) trong `src/esp_symbols.rs`:**
   - Nhận diện các hàm thư viện gọi nhiều nhất nhưng **không có chuỗi DROM**:
     - `cJSON_GetObjectItem` / `cJSON_GetObjectItemCaseSensitive` (duyệt danh sách liên kết `next = *(node+0)`, so chuỗi `*(node+0x20)` bằng `strcmp`/`tolower`).
     - `cJSON_IsNumber` (`& 0xFF == 8`), `cJSON_IsString` (`== 16`), `cJSON_IsBool` (`== 3`), `cJSON_IsArray` (`== 32`), `cJSON_IsObject` (`== 64`), `cJSON_IsNull` (`== 4`).
     - `std::string::~basic_string()` (kiểm tra `*(this) != this + 8` → `operator delete`/`free`), `std::string::operator==` / `compare`, `std::vector::~vector()`.
     - `operator new`, `operator delete`, `malloc`, `calloc`, `realloc`, `free` (qua mẫu bọc `heap_caps_*`/`multi_heap_*`).
     - `vTaskDelay`, `xTaskGetTickCount`, `esp_timer_get_time`, `esp_restart`.
5. **Nối `--libsig <file.libsig>` vào `cuts mcu-reconstruct`** và bơm trực tiếp vào `CalleeNames`.

---

### Pha `P2` — Triệt tiêu `partial` về `< 1%` (Đạt **≥ 99% `complete`** trên 5 kiến trúc)
**Tệp tác động:** `src/esp_symbols.rs`, `src/analysis.rs`, `src/xtensa/{decode.rs}`, `src/xtensa_ir.rs`, `src/xtensa_jump_table.rs`, `src/riscv_ir.rs`, `src/arm32_vfp_ir.rs`, `src/mcu_reconstruct.rs`

1. **Khôi phục Vtable C++ trong DROM & Đích gọi ảo (`callx8` / `jx`) trên Xtensa ESP32-S3:**
   - Quét `DROM` tìm mọi bảng vtable C++ (`[0, rtti_ptr, fn_0, fn_1, ...]` với `>= 2` con trỏ hàm hợp lệ thuộc `IROM` hoặc bảng được `l32r` gán vào `*(this + 0)` trong hàm khởi tạo).
   - Đặt tên `Class_<addr>::vslot_N`, nạp toàn bộ hàm ảo vào danh sách phát hiện hàm, và nối bộ giải bảng nhảy `jx` gián tiếp 2 bước (như `slli` + `add` + `l32i` + `jx` với mảng offset tương đối).
2. **Hoàn thiện nốt ISA gaps trên 5 kiến trúc (dẫn đường bởi `cuts partial-audit`):**
   - **Xtensa:** hoàn thiện `MAC16` (`mula.*`, `mul.aa.*`, `ldinc`/`lddec` vào thanh ghi `xt_acclo`/`xt_acchi`/`xt_m0..m3`), nhóm `ESP32-S3 PIE` (`op0=4, op2=10..15` & `CUST1` an toàn không phá test `CUST0`), `FPU` 100% không `opaque`.
   - **RISC-V32/64 (`ESP32-C3/C5/C6/P4/S31`):** hoàn thiện bộ quét `auipc+addi` chuỗi/MMIO/call trong `esp_symbols.rs`, jump-table `auipc+slli+add+lw+jr`, mở rộng `Zba`/`Zbb`/`Zbs` + lệnh float `F`/`D` trong `src/riscv_ir.rs`.
   - **ARM32/Thumb (`Cortex-M0/M3/M4/M7/M33` & `armeabi-v7a`):** quét `ldr rN, [pc, #imm]` + `bl` cho chuỗi/call-graph trong `mcu_reconstruct.rs`, đầy đủ `TBB`/`TBH`/`ADD PC` jump table, `CBZ`/`CBNZ`, `IT` block và VFP/NEON 32-bit.
   - **AArch64 & x86-64:** chạy `cuts partial-audit` định kỳ đóng toàn bộ top-10 `IssueKind` & mnemonic còn sót (outlined cold tail blocks, indirect vtable tail-calls, AVX2/AVX-512 & SVE/FP16 fallback).

---

### Pha `P3` — Hợp nhất `mcu-reconstruct` vào `cpp_compilable_emitter` (Đưa MCU tới **99% Compile sạch & Code như Viết tay**)
**Tệp tác động:** `src/cpp_compilable_emitter.rs`, `src/decompile/libcxx_lifter.rs`, `src/decompile/sdk_constants.rs`, `src/cpp_class_recovery.rs`, `src/mcu_reconstruct.rs`

1. **Mở rộng `cpp_compilable_emitter.rs` nhận đầu vào MCU (`Xtensa` / `RISC-V32` / `ARM Cortex-M`):**
   - Cho phép chạy chung toàn bộ 10 bất biến biên dịch C++17 (0 `(?)`, 0 `sp - 0x..`, 0 chuyển đổi con trỏ sai chuẩn C++, khớp 100% `.hpp` ↔ `.cpp`, 0 xung đột ODR, topological `#pragma once`) và chấm điểm **`HandwrittenCppScore`** trực tiếp cho dự án MCU!
2. **GCC `libstdc++` (`std::__cxx11`) 32-bit & 64-bit RAII Lifter (mở rộng `src/decompile/libcxx_lifter.rs`):**
   - Hiện `libcxx_lifter.rs` mới mạnh cho Android NDK `libc++` (`std::__ndk1`). Bổ sung đầy đủ cho **GCC `libstdc++`** (dùng trên ESP-IDF, Linux ELF, MinGW):
     - `std::__cxx11::basic_string` 32-bit (24 byte: `ptr`, `len`, `buf[16]` SSO) và 64-bit (32 byte): gấp gọn ctor/dtor/assign/append/compare → `std::string s = "ottoninja"; if (s == "ottoninja")`.
     - `std::vector<T>` 3 con trỏ (`_M_start`, `_M_finish`, `_M_end_of_storage`) → `.size()`, `.empty()`, `.push_back()`.
     - `std::unique_ptr`, `std::shared_ptr` (`_Sp_counted_base`), `std::function`, `std::map` (`_Rb_tree`).
3. **Embedded HAL & RTOS Idiom Lifter (`src/decompile/sdk_constants.rs`):**
   - Biến hằng số thô thành enum chuẩn: `ESP_OK`/`ESP_ERR_*`, `GPIO_NUM_0..48`, `GPIO_MODE_OUTPUT`, `LEDC_LOW_SPEED_MODE`, `pdTRUE`/`pdFALSE`/`portMAX_DELAY`, `HTTP_GET`/`HTTP_POST`, `NVS_READWRITE`, `STM32 HAL_OK`/`GPIO_PIN_SET`.
   - Gấp gọn mẫu `esp_log_write(3, TAG, ...)` → `ESP_LOGI(TAG, ...)`, `vTaskDelay(ms / portTICK_PERIOD_MS)` → `vTaskDelay(pdMS_TO_TICKS(ms))`.
4. **Tự sinh CMake / PlatformIO project + Typed SDK Shim Headers → Cổng kiểm duyệt `clang++ -std=c++17 -c` đạt ≥ 99% pass!**

---

### Pha `P4` — Edge-AI `int8` + Robotics Packet Dissector + `cbin_font` PNG Atlas + Đào sâu 4 Lõi v2.0
*(Kế thừa trọn vẹn M3 & M4 từ `docs/cuts-v140-deep-re-master-spec.md`)*
**Tệp tác động:** `src/robotics_ai.rs`, `src/iot_ecosystem.rs`, `src/symexec.rs`, `src/js_deobf.rs`, `src/hexpat.rs`, `src/iot_fs.rs`

1. **`src/robotics_ai.rs`:** trích xuất trọng số lượng tử **`int8` + bảng `scale`**, xuất **`recovered_policy_loader.py`** (PyTorch/NumPy/ONNX), và lệnh **`cuts robotics-packet`** giải mã có kiểm tra CRC thật cho **Dynamixel Protocol 2.0** (CRC-16 `0x8005` + bảng thanh ghi XL330/XM430), **MAVLink v1/v2** (CRC-16 X.25), **CRSF** (CRC-8 `0xD5`, 16 kênh 11-bit).
2. **`src/iot_ecosystem.rs`:** rasterizer thuần Rust cho **`cbin_font` → PNG Glyph Atlas** (`cuts lvgl-decode font.bin --out atlas.png`, hỗ trợ `1/2/4/8 bpp` raw & LVGL RLE).
3. **`src/symexec.rs`:** thêm `Xtensa` & `RISC-V32`, **Symbolic Stack Memory (`SymMem`)**, **Path Splitting + Interval Narrowing** giải chuỗi `if` lồng nhau, và rút gọn biểu thức **MBA** (`(x ^ y) + 2*(x & y) == x + y`).
4. **`src/js_deobf.rs`:** **String-Array Rotation IIFE Solver** thuần Rust (0 `eval`), giải mã **RC4 string-array**, duỗi **Control-Flow Flattening (`while/switch`)**, và **`--unpack-dir`** tách từng module Webpack 5 / Vite / esbuild ra file `.js`.
5. **`src/hexpat.rs`:** bổ sung `enum`, `bitfield`, `union`, `if/else`, biểu thức toán học (`size - 4`, `count * 2`), và `--builtin` kèm 6 mẫu chuẩn (`esp_image`, `cbin_font`, `dynamixel_pkt`, `pe_dos`, `elf32`, `tflite_hdr`).
6. **`src/iot_fs.rs`:** bổ sung **SquashFS LZ4** thuần Rust, giải nén tệp thật **UBIFS** (`DENT`/`DATA`), **CramFS (`0x28cd3d45`)**, và **FAT12/16/32** (`BPB` + cluster chain cho phân vùng `fat`/SD).

---

### Pha `P5` — Lan truyền Kiểu dữ liệu & `struct` Liên thủ tục Toàn Nhị phân (`95% → 98%` Độ đọc hiểu)
*Điểm phân biệt giữa công cụ dịch ngược tốt và công cụ tiệm cận mã viết tay ở mức 99%.*
**Tệp tác động:** `src/decompile/interproc_types.rs` *(mới)*, `src/decompile/protos/embedded_sdk.rs` *(mới)*, `src/cpp_class_recovery.rs`

1. **Kho Prototype Chuẩn Nhúng & OS (`embedded_sdk.rs`):**
   - Khai báo chính xác tham số & kiểu trả về cho **2,000+ API cốt lõi**: ESP-IDF (`esp_*`, `nvs_*`, `httpd_*`, `gpio_*`, `ledc_*`, `i2c_*`, `spi_*`, `uart_*`, `esp_http_client_*`), FreeRTOS (`xTask*`, `xQueue*`, `xSemaphore*`), `cJSON` (`cJSON*`, `const char*`, `int`, `double`), `LVGL` (`lv_obj_t*`, `lv_coord_t`, `lv_color_t`), `STM32 HAL`, `mbedTLS`, `lwIP`, `POSIX`/`Newlib`.
2. **Động cơ Lan truyền Kiểu Điểm Bất động Toàn Ảnh (Whole-Binary Fixpoint Type & Name Propagation, 3–5 vòng trên Call Graph):**
   - **Chiều Bottom-Up (Callee → Caller):** nếu `cJSON_GetObjectItem(a, "otto_motor_mode")` trả về `cJSON*`, biến `v1` tự đổi kiểu thành `cJSON*` và đổi tên ngữ nghĩa thành `item_otto_motor_mode`; các truy cập `*(v1 + 0x14)` và `*(double*)(v1 + 0x18)` tự nâng thành **`item_otto_motor_mode->valueint`** và **`item_otto_motor_mode->valuedouble`**!
   - **Chiều Top-Down (Caller → Callee):** nếu caller truyền `"otto_motor_mode"` (`const char*`) hoặc `this` (`OttoController*`) vào hàm con depth-2/3 không có symbol, kiểu `const char*` / `OttoController*` tự chảy xuống tham số hàm con!
   - **Hợp nhất `struct` Liên thủ tục:** gom toàn bộ độ lệch truy cập `this + off` từ **mọi hàm cùng lớp + các hàm con nội bộ** vào chung một định nghĩa `struct` duy nhất, suy ra mảng (`field[N]` khi truy cập `base + idx * stride`), kiểu con trỏ lồng nhau, và tự đặt tên trường từ chuỗi JSON/NVS/log gần kề (ví dụ đọc `"servo_trim"` rồi ghi vào `this + 0x24` → đặt tên trường **`int32_t servo_trim;`**!!).

---

### Pha `P6` — Tái cấu trúc Điều khiển Không `goto`, Ngoại lệ C++ `try/catch` & Lambda/Async
**Tệp tác động:** `src/decompile/eh_structurer.rs`, `src/decompile/async_unlower.rs`, `src/decompile/readable_structure.rs`

1. **Khử `goto` bậc cao (chưng cất `dewolf` / Phoenix / Dream++):**
   - Rút gọn mẫu điều kiện ngắn mạch `&&` / `||`, vòng lặp `for (size_t i = 0; i < count; ++i)` (gộp init + check + increment), vòng lặp duyệt danh sách liên kết `for (auto* it = head; it != nullptr; it = it->next)`, và `switch/case` có tên `enum`.
   - Mục tiêu: **`< 1%`** số hàm còn xuất hiện `goto`.
2. **Nâng cấp bảng Ngoại lệ (`.gcc_except_table` LSDA / Windows SEH & FH4):**
   - Gom các landing pad `_Unwind_Resume` / `__cxa_begin_catch` / `__cxa_end_catch` vào khối **`try { ... } catch (...) { ... }`** thật, xóa toàn bộ boilerplate stack-unwind khỏi thân hàm chính.
3. **Khôi phục C++ Lambda & Coroutine/Async:**
   - Nhận diện đối tượng capture của `std::function` / lambda truyền vào `esp_timer_create`, `McpServer::AddTool`, `std::thread`, nâng thành biểu thức lambda C++17 `[this, ...](...) { ... }`.

---

### Pha `P7` — Đối chiếu Tương đương Hành vi Bit-to-Bit (`cuts verify-equiv` — Chứng minh 99% Đúng Logic)
**Tệp tác động:** `src/verify_equivalence.rs`, `src/emulate.rs`, `src/main.rs`, `src/bin/cuts-mcp.rs`

1. **Differential Execution Harness tự động:**
   - Chọn các hàm thuần / thuật toán / parser / mã hóa / điều khiển kinematics từ dự án C++ vừa xuất.
   - Tự sinh trình bao test C++, biên dịch bằng `clang++ -std=c++17`, chạy **100 vector đầu vào xác định + biên** (`0`, `1`, `-1`, `0x7fffffff`, `0x80000000`, `NaN`, chuỗi rỗng/dài, mảng ngẫu nhiên có seed cố định).
   - Chạy song song chính 100 vector đó trên **bộ giả lập mã máy gốc (`src/emulate.rs`)** (mở rộng thêm emulator cơ bản cho **Xtensa** & **RISC-V32** bên cạnh x86-64/AArch64/ARM32!).
   - So sánh từng bit giá trị trả về + vùng nhớ output → báo cáo chính xác **`BehavioralEquivalenceScore`** và chỉ ra đúng câu lệnh lệch nếu có bất kỳ sai khác nào!

---

### Pha `P8` — Vòng lặp Tinh chỉnh Ngữ nghĩa AI có Kiểm chứng & Cổng Kiểm duyệt 99% Đa Kiến trúc
**Tệp tác động:** `src/bin/cuts-mcp.rs`, `src/studio_server.rs`, `tests/v140_deep_re_e2e.rs`, `tests/v200_endgame_99_e2e.rs`, `README.md`

1. **Vòng lặp Tinh chỉnh Ngữ nghĩa An toàn cho AI Agent (MCP `refine_decompilation_plan` + `retype` + `annotate`):**
   - Cho phép AI đọc hàm + ngữ cảnh callers/callees/strings, đề xuất bản vá **thuần ngữ nghĩa** (đổi tên hàm, tên biến cục bộ, tên trường `struct`, chữ ký `enum`/prototype) thông qua `cuts annotate` & `cuts retype` — sau đó Cuts tự tái xuất C++ từ IR gốc và kiểm chứng lại bằng `verify-syntax` + `verify-equiv`.
   - Nhờ tách biệt **"logic do máy đảm bảo 100% không bịa"** khỏi **"đặt tên do AI tối ưu"**, kết quả đạt độ đọc hiểu **99% như người viết tay** mà **0% rủi ro hallucination sai thuật toán**!
2. **Đồng bộ đầy đủ CLI ↔ MCP ↔ Studio Workbench:**
   - Thêm 5 MCP tool read-only: `unpack_littlefs`, `unpack_spiffs`, `decode_robotics_packets`, `deobfuscate_js`, `verify_function_equivalence`.
   - Studio hiển thị trực tiếp **Font PNG Atlas**, **Vtable/Struct Explorer**, **Điểm 5 trục 99% Scorecard**, và **Diff hành vi Emulate vs C++**.
3. **Cổng Regression 99% trên Bộ Chuẩn Đa Kiến trúc (Golden Corpus Gate):**
   - Tự động đo và khóa ngưỡng trên: x86-64 PE/ELF, AArch64 `.so`/Mach-O, ARM32/Thumb Cortex-M, RISC-V32 (`ESP32-C3/P4/S31`), 6 firmware ESP32-S3 thật (`E:\IOT` & `E:\IOT\2`), `cbin_font`, JS RC4/CFF, SquashFS-LZ4/UBIFS/FAT32:
     - `complete >= 99.0%` (healthy corpus)
     - `clang++ -std=c++17 -c` pass **`>= 99.0%`**
     - `HandwrittenCppScore >= 99.0 / 100`
     - `Named SDK/Lib Calls >= 90%` (không cần file ngoài) & **`>= 99%`** (khi nạp `libsig` pack)
     - `BehavioralEquivalenceScore >= 99.0%` (trên tập hàm thuần/kinematics/parser).

---

## 4. Khuyến nghị thứ tự triển khai thực tế

- **Bước 1 (`/goal P1 → P4`, bản `v1.4.0`):** Nâng cấp trực tiếp toàn bộ điểm nghẽn đang đo thấy (Cross-Arch `libsig`, Vtable + RISC-V32/Cortex-M parity, nối MCU vào `cpp_compilable_emitter` + `libstdc++` RAII, Edge-AI `int8` + Robotics Packet + `cbin_font` PNG Atlas, và 4 lõi `symexec`/`js_deobf`/`hexpat`/`iot_fs`).
- **Bước 2 (`/goal P5 → P8`, bản `v2.0.0` — 99% Endgame):** Động cơ lan truyền kiểu & struct liên thủ tục toàn nhị phân (`interproc_types`), khử `goto` + `try/catch` + lambda, đối chiếu hành vi bit-to-bit (`verify-equiv` kèm Xtensa/RISC-V emulator), và vòng lặp tinh chỉnh ngữ nghĩa AI có kiểm chứng.

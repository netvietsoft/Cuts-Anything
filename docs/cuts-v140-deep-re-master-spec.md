# Spec Nâng Cấp Chuyên Sâu Cuts Anything `v1.4.0` — Cross-Arch `libsig`, RISC-V32/Cortex-M/Vtable Parity, Edge-AI `int8`/Atlas & Deep Core (`symexec`, `js_deobf`, `hexpat`, `iot_fs`)

- **Phiên bản mục tiêu:** `v1.4.0` (kế thừa từ `v1.3.0` + Batch 26+ AArch64 soundness commit `921b817`)
- **Ràng buộc bất biến:** 100% safe Rust (`unsafe_code = "deny"`), **0 crate ngoài mới**, không vượt khóa phần cứng/DRM, giữ test nhanh qua các bộ `tests/*_e2e.rs`.
- **Cơ sở kiểm toán thực tế từ mã nguồn & đo đạc KPI `v1.3.0`:**
  1. `src/libsig/format.rs` hiện chỉ hỗ trợ `Arch::{X86_64, Aarch64}` — **chưa có `Xtensa`, `Riscv32`, `Arm32`**, khiến `~55%` lời gọi trong firmware ESP32-S3 (`cJSON_*`, `std::string::~basic_string`, `operator new/delete`, `vTaskDelay`, `mbedtls_*`) vẫn là `fn_42xxxxxx` (đo thực chiến: `44.3%` có tên).
  2. `src/esp_symbols.rs` mới quét chuỗi/lời gọi cho `Xtensa` và bỏ qua nhánh `RISC-V32` (`ESP32-C3/C5/C6/P4/S31`), còn `src/mcu_reconstruct.rs` chưa nội suy `ldr rN, [pc, #imm]` cho **ARM Cortex-M** (`STM32/GD32/nRF52/RP2040`) và chưa khôi phục **vtable/struct C++ (`this->field_XX`)** cho MCU (`~16%` hàm `partial` còn lại do nhảy gián tiếp vtable `callx8`/`jx`).
  3. `src/robotics_ai.rs` mới trích `TFL3` & trọng số `float32`, **chưa trích trọng số lượng tử hóa `int8` + bảng `scale`**, chưa xuất graph loader PyTorch/ONNX, chưa giải mã gói nhị phân Dynamixel 2.0 / MAVLink / CRSF; `cbin_font` trong `src/iot_ecosystem.rs` mới đọc metadata (`6,846` glyphs), chưa raster ảnh **PNG atlas** để kiểm tra trực quan.
  4. 4 động cơ cốt lõi v2.0 (`src/symexec.rs` 495 dòng, `src/js_deobf.rs` 631 dòng, `src/hexpat.rs` 433 dòng, `src/iot_fs.rs` 981 dòng) còn nông ở các trường hợp thực chiến khó: symbolic memory + branch splitting + Xtensa/RISC-V; JS CFF `while/switch` + RC4 string-array + rotation IIFE; `.hexpat` `enum`/`bitfield`/`union`/`if`/biểu thức; SquashFS **LZ4** + **UBIFS file extract** + **CramFS** + **FAT12/16/32**.

---

## Bảng KPI đo được trước (`v1.3.0`) ↔ sau (`v1.4.0`)

| Chỉ số kỹ thuật đo thực tế | Hiện tại (`v1.3.0` — `921b817`) | Mục tiêu (`v1.4.0`) |
| --- | :---: | :---: |
| Kiến trúc `libsig` hỗ trợ tạo & khớp chữ ký `.a`/`.o` | 2 (`x86_64`, `aarch64`) | **5 (`x86_64`, `aarch64`, `xtensa`, `riscv32`, `arm32/thumb`)** |
| Tỷ lệ lời gọi có tên thật trên 6 firmware ESP32-S3 thật | `44.3%` (`9,010 / 20,344`) | **`> 75%`** (nhờ `libsig` nhúng + chữ ký cấu trúc `cJSON`/`libstdc++`/`FreeRTOS`) |
| Tỷ lệ hàm sạch (`complete`) trên 6 firmware ESP32-S3 thật | `83.6%` (`803 / 960`) | **`> 92%`** (nhờ khôi phục vtable C++ DROM + nối đích `callx8`/`jx`) |
| Parity dịch ngược sâu cho `RISC-V32` (`C3/C6/P4/S31`) & `Cortex-M` | Chỉ prologue thô, không nội suy chuỗi | **Đủ 100%: nội suy chuỗi PC-rel/auipc, `--filter`, `--call-depth`, SVD, struct `this->`** |
| Trích xuất AI nhúng (`mcu-nn-extract`) & Font Xiaozhi (`cbin_font`) | `TFL3` + `f32`; font chỉ JSON | **Thêm `int8` + `scale` + script PyTorch/ONNX JSON + xuất `cbin_font` → PNG Atlas** |
| Giải mã giao thức Robotics nhị phân | Nhận diện header | **Giải mã trọn gói Dynamixel 2.0 (CRC-16 + Control Table) / MAVLink v1-v2 / CRSF** |
| Độ sâu `symexec` / `js_deobf` / `hexpat` / `iot_fs` | Mức cơ bản v2.0 | **SymMem + Path Split + MBA; JS RC4/CFF/Rotation; HexPat enum/bitfield/if; SquashFS-LZ4 + UBIFS + CramFS + FAT32** |

---

## Lộ trình Triển khai 5 Giai đoạn (M1 → M5)

### M1 — Cross-Arch Embedded `libsig` (`Xtensa` / `RISC-V32` / `ARM32-Thumb`) & Gói Chữ ký Nhúng Không Phụ thuộc
**Tệp tác động:** `src/libsig/format.rs`, `src/libsig/generate.rs`, `src/libsig/matcher.rs`, `src/libsig.rs`, `src/esp_symbols.rs`, `src/mcu_reconstruct.rs`, `src/main.rs`

1. **Mở rộng `libsig::format::Arch`:**
   - Thêm `Xtensa`, `Riscv32`, `Arm32` (cả Thumb & ARM) vào `Arch::as_str` / `Arch::parse` và `libsig::matcher`.
2. **Che bit relocation chuẩn trong `src/libsig/generate.rs` khi đọc file `.a` / `.o`:**
   - **Xtensa (`EM_XTENSA = 94`):** che `R_XTENSA_SLOT0_OP` (nhánh/call/l32r), `R_XTENSA_32`, `R_XTENSA_DIFF32`, chuẩn hóa literal pool `l32r` để chữ ký bất biến theo địa chỉ link!
   - **RISC-V32 (`EM_RISCV = 243`):** che `R_RISCV_CALL`/`R_RISCV_CALL_PLT` (`auipc+jalr`), `R_RISCV_HI20`, `R_RISCV_LO12_I`, `R_RISCV_LO12_S`, `R_RISCV_BRANCH`, `R_RISCV_JAL`, `R_RISCV_RVC_JUMP`.
   - **ARM32 / Thumb (`EM_ARM = 40`):** che `R_ARM_CALL`, `R_ARM_JUMP24`, `R_ARM_THM_CALL` (`BL`), `R_ARM_THM_JUMP24`, `R_ARM_MOVW_ABS_NC`, `R_ARM_MOVT_ABS`, `R_ARM_ABS32`.
3. **Bộ nhận diện cấu trúc & chữ ký nhúng sẵn trong `src/esp_symbols.rs` cho các hàm không có chuỗi DROM:**
   - Nhận diện chuẩn xác nhóm hàm gọi dày đặc nhất trên ESP-IDF / `libstdc++` / `cJSON` / `FreeRTOS` không chứa chuỗi:
     - `std::string::~basic_string()` (kiểm tra `*(this) != this + 8` rồi gọi `free`/`operator delete`).
     - `std::string::operator==` / `compare` (so độ dài `*(this+4)` rồi gọi `memcmp`/`strcmp`).
     - `operator new` / `operator delete` / `malloc` / `calloc` / `free` (dựa trên call-graph vào `heap_caps_*` / `multi_heap_*` + hình dạng hàm wrapper 3–10 lệnh).
     - `cJSON_GetObjectItem` / `cJSON_GetObjectItemCaseSensitive` (vòng lặp duyệt linked-list `next = *(node+0)` + so tên `*(node+0x20)` qua `strcmp`/`tolower`).
     - `cJSON_IsNumber` / `cJSON_IsString` / `cJSON_IsBool` / `cJSON_IsObject` / `cJSON_IsArray` (kiểm tra cờ bit `*(node+0x0c) & 0xFF == 8/16/3/64/32` — **hàm 4–6 lệnh siêu đặc trưng**!).
     - `vTaskDelay` / `xTaskGetTickCount` / `esp_timer_get_time` (đọc thanh ghi/timer hoặc wrapper chuẩn).
4. **Nối `--libsig <path.libsig>` vào `cuts mcu-reconstruct`:**
   - Cho phép người dùng nạp trực tiếp bộ chữ ký tạo từ bất kỳ thư viện `.a` nào của ESP-IDF / STM32Cube / Arduino (`cuts libsig-build libesp_wifi.a --out wifi.libsig` → `cuts mcu-reconstruct fw.bin --libsig wifi.libsig`).

---

### M2 — Đồng bộ Chiều sâu `RISC-V32` & `ARM Cortex-M` + Khôi phục Vtable & Struct C++ (`this->field_XX`) trên MCU
**Tệp tác động:** `src/esp_symbols.rs`, `src/mcu_reconstruct.rs`, `src/cpp_class_recovery.rs`, `src/analysis.rs`

1. **Quét chuỗi & Call-Graph đầy đủ cho `RISC-V32` (`ESP32-C3/C5/C6/P4/S31`):**
   - Trong `src/esp_symbols.rs::recover_esp_symbols`: bổ sung bộ giải mã tuyến tính `RISC-V32` (cả lệnh 16-bit compressed `RVC` lẫn 32-bit):
     - Theo dõi cặp **`auipc rD, hi20` + `addi rD, rD, lo12`** (và `lui + addi`) để lấy địa chỉ chuỗi DROM & thanh ghi MMIO (`0x600xxxxx`).
     - Ghi nhận toàn bộ đích gọi hàm `jal ra, target`, `c.jal`, và `auipc + jalr` để kích hoạt đầy đủ `--filter`, `--call-depth 1..4` và nội suy chuỗi trực tiếp như Xtensa!
2. **Quét chuỗi PC-relative & Call-Graph cho `ARM Cortex-M` (`STM32/GD32/nRF52/RP2040`):**
   - Trong `src/mcu_reconstruct.rs`: quét `ldr rN, [pc, #imm]` (Thumb-16 `0x48xx..0x4Fxx` & Thumb-32 `ldr.w`) và lệnh `bl target` (`0xF000..0xF7FF`) để nội suy chuỗi Flash `.rodata`, đặt tên hàm tự động, nối `--filter`/`--call-depth`, và gắn tên thanh ghi **STM32/nRF52/RP2040 CMSIS-SVD** ngay vào thân C++!
3. **Khôi phục Vtable C++ trong DROM & Nối Đích Gọi Ảo (`callx8` / `jx`) trên ESP32-S3:**
   - Quét phân vùng `DROM` tìm bảng con trỏ hàm liên tiếp (`>= 2` địa chỉ `IROM` hợp lệ đứng sau cặp `[0, rtti_ptr]` hoặc được `l32r` nạp vào `*(this + 0)` trong constructor!).
   - Đặt tên `Class_vtable_<addr>` + `Class::vslot_N`, ghi danh sách các lớp/vtable vào báo cáo `McuReconstructReport`, và bổ sung đích hàm ảo vào tập seed + call-graph giúp giảm hàm `partial` từ `16.4%` xuống `< 8%`!
4. **Khôi phục `struct` / `this->m_field_XX` cho MCU (`--recover-structs` / mặc định bật cho nhóm hàm cùng module):**
   - Tái sử dụng logic thu thập offset trong `src/cpp_class_recovery.rs` cho các thanh ghi `this` của MCU (`xt_a2` trên Xtensa, `a0` trên RISC-V32, `r0` trên ARM Cortex-M) để tự tổng hợp `struct <Module>Ctx { ... };` và viết lại `*(uint32_t*)(xt_a2 + 0x18)` thành `self->m_u32_18` cực kỳ dễ đọc như code viết tay!

---

### M3 — Edge-AI `int8` Quantized Extractor, Trình Giải mã Gói Robotics & Raster `cbin_font` → PNG Atlas
**Tệp tác động:** `src/robotics_ai.rs`, `src/iot_ecosystem.rs`

1. **Trích xuất trọng số lượng tử hóa `int8` + Hệ số `scale` (`src/robotics_ai.rs`):**
   - Bổ sung bộ quét khối trọng số `int8` dày đặc (`>= 512` byte, phân phối chuẩn quanh `0`, độ lệch chuẩn `15..85`, không phải ASCII/mã máy/nén entropy `> 7.6`) đi kèm bảng `float32` scale gần kề (mẫu `hrobot-firmware` quantized policy, `ESP-DL`, `CMSIS-NN`).
   - Xuất kèm tệp **`recovered_policy_loader.py`** (tự dựng khung PyTorch/NumPy + metadata shape ứng viên để người dùng nạp thẳng mảng trọng số đã trích từ `.bin` vào Python kiểm tra hoặc xuất sang ONNX!).
2. **Trình giải mã gói nhị phân Robotics chuẩn (`cuts robotics-packet` & MCP `decode_robotics_packets`):**
   - **Dynamixel Protocol 2.0:** kiểm tra **CRC-16-IBM (`0x8005`)** thực sự, giải mã `ID`, `Instruction` (`PING 0x01`, `READ 0x02`, `WRITE 0x03`, `SYNC_READ 0x82`, `SYNC_WRITE 0x83`, `BULK_READ 0x92`), và ánh xạ địa chỉ Control Table XL330/XM430 (`64 = Torque Enable`, `65 = LED`, `104 = Goal Velocity`, `116 = Goal Position`, `126 = Present Current`, `132 = Present Position`).
   - **MAVLink v1 (`0xFE`) / v2 (`0xFD`):** giải mã `seq`, `sysid`, `compid`, `msgid` (`HEARTBEAT`, `ATTITUDE`, `GLOBAL_POSITION_INT`, `SET_MODE`, `COMMAND_LONG`) + kiểm tra CRC-16 X.25.
   - **CRSF (ExpressLRS):** giải mã khung `0xC8` + CRC-8 DVB-S2 (`0xD5`) và 16 kênh RC 11-bit (`RC_CHANNELS_PACKED 0x16`).
3. **Raster `cbin_font` → PNG Glyph Atlas (`cuts lvgl-decode <font.bin> --out <atlas.png>`):**
   - Đọc bảng `glyph_dsc` + `glyph_bitmap` của `font_noto_sans_common_16_4.bin` / `font_puhui_deepseek_14_1.bin` (`bpp = 1/2/4/8`, hỗ trợ cả raw & LVGL RLE), vẽ lưới 16×8 (128 glyph đầu: toàn bộ ASCII + các ký tự tiêu biểu) ra ảnh **PNG thật** với encoder PNG thuần Rust sẵn có!

---

### M4 — Đào sâu 4 Động cơ Cốt lõi v2.0 (`symexec`, `js_deobf`, `hexpat`, `iot_fs`)
**Tệp tác động:** `src/symexec.rs`, `src/js_deobf.rs`, `src/hexpat.rs`, `src/iot_fs.rs`

1. **`src/symexec.rs` (Symbolic & Concolic Execution sâu hơn):**
   - Thêm giải mã & mô hình hóa block cho **`Xtensa` & `RISC-V32`** (bên cạnh x86/ARM/AArch64).
   - Bổ sung **Symbolic Memory (`BTreeMap<i64, SymExpr>`)** cho stack frame (`[sp + off]`, `[rbp - off]`) để theo dõi giá trị qua `store` → `load` liên tục.
   - Thêm **Path Splitting & Interval Refinement** trên nhánh điều kiện (`x > 10` ở nhánh true, `x <= 10` ở nhánh false) giúp tìm **concrete witness input** chính xác qua chuỗi nhiều `if` lồng nhau (ví dụ crackme / firmware state guard).
   - Bổ sung nhận diện rút gọn MBA cổ điển (`(x ^ y) + 2*(x & y) => x + y`, `(x | y) - (x & y) => x ^ y`).
2. **`src/js_deobf.rs` (Giải mã JS Obfuscator thực chiến):**
   - **String-Array Rotation IIFE Solver:** tự mô phỏng an toàn vòng `while (true) { try { parseInt(...) ... } catch { arr.push(arr.shift()) } }` bằng bộ tính biểu thức số học thuần Rust (0 `eval`, giới hạn bước) để xoay mảng chuỗi về đúng vị trí thật!
   - **RC4 String-Array Decoder:** hỗ trợ đầy đủ mã hóa RC4 (`--string-array-encoding rc4` của `obfuscator.io`, tự giải khóa đối số thứ 2 của hàm decoder).
   - **Control-Flow Flattening (CFF) Unroller:** phát hiện và duỗi thẳng mẫu `var _order = "3|1|4|0|2".split("|"), _i = 0; while (true) { switch (_order[_i++]) { ... } break; }` thành mã JS tuần tự dễ đọc!
   - **Webpack 5 / Vite / esbuild Unbundler (`--unpack-dir <dir>`):** tách từng module đã nhận diện ra tệp `.js` riêng biệt thay vì chỉ đếm số lượng.
3. **`src/hexpat.rs` (Nâng cấp DSL `.hexpat` sát chuẩn ImHex):**
   - Bổ sung **`enum Name : u8 { ... }`**, **`bitfield Flags { a : 3; b : 5; }`**, **`union`**, **`if (cond) { ... } else { ... }`**, **biểu thức toán học** (`+`, `-`, `*`, `/`, `&`, `>>`) cho độ dài mảng & offset, và **`cuts hexpat --builtin <template>`** kèm 6 mẫu tích hợp sẵn (`esp_image`, `cbin_font`, `dynamixel_pkt`, `pe_dos`, `elf32`, `tflite_hdr`).
4. **`src/iot_fs.rs` (Đọc sâu Filesystem Router / Camera / Smart-Appliance):**
   - **SquashFS v4 `LZ4`** (bộ giải nén LZ4 block thuần Rust ~60 dòng, không cần crate ngoài — cực phổ biến trên router OpenWrt / camera IP đời mới!).
   - **UBIFS File Extractor:** nâng cấp từ chỉ đọc superblock sang giải mã `UBIFS_DENT_NODE` (`type=2`) + `UBIFS_DATA_NODE` (`type=1`, hỗ trợ `NONE`/`ZLIB`/`LZO`) để giải nén tệp thật ra `--out`!
   - **CramFS (`0x28cd3d45`)** & **FAT12/16/32** (`BPB` boot sector + root directory + cluster chain reader) để giải nén trọn vẹn phân vùng `fat` của ESP32 và thẻ SD/USB thiết bị nhúng!

---

### M5 — Đồng bộ CLI ↔ MCP ↔ Studio Workbench, Test E2E & Đo KPI Thực chiến
**Tệp tác động:** `src/main.rs`, `src/bin/cuts-mcp.rs`, `src/studio_server.rs`, `tests/iot_mcu_suite_e2e.rs`, `tests/v140_deep_re_e2e.rs` *(mới)*, `README.md`

1. **CLI & MCP mới (100% read-only an toàn cho AI Agent):**
   - CLI mới:
     - `cuts robotics-packet <hex_or_file> [--protocol auto|dynamixel|mavlink|crsf]`
     - Nâng cấp `cuts mcu-reconstruct`: thêm `--libsig <path.libsig>` & `--recover-structs` (mặc định bật).
     - Nâng cấp `cuts js-deobf`: thêm `--unpack-dir <dir>`.
     - Nâng cấp `cuts hexpat`: thêm `--builtin <name>`.
   - MCP tools read-only mới (cập nhật đúng thứ tự bảng chữ cái trong test ghim):
     - `unpack_littlefs` (liệt kê/xem tệp trong LittleFS v2)
     - `unpack_spiffs` (liệt kê/xem tệp trong SPIFFS)
     - `decode_robotics_packets` (giải mã gói Dynamixel 2.0 / MAVLink / CRSF)
     - `deobfuscate_js` (chạy pipeline giải rối JS + RC4 + CFF)
2. **Cập nhật Studio Workbench (`src/studio_server.rs`):**
   - Hiển thị trực quan **Font PNG Atlas**, **Vtable / Struct C++ đã khôi phục**, và **bảng lớp NN `float32`/`int8`** trong tab `IoT / Robotics`.
3. **Bộ kiểm thử tích hợp `tests/v140_deep_re_e2e.rs` (8 bài test chuẩn):**
   - `libsig_xtensa_riscv32_arm32_round_trip_with_reloc_masking`
   - `mcu_reconstruct_riscv32_and_cortex_m_strings_and_call_depth`
   - `esp32s3_vtable_and_struct_field_recovery`
   - `cbin_font_rasterizes_to_valid_png_atlas`
   - `robotics_int8_nn_and_dynamixel_mavlink_crsf_packets`
   - `symexec_xtensa_memory_and_branch_witness_synthesis`
   - `js_deobf_rotation_rc4_and_cff_unrolling`
   - `hexpat_enum_bitfield_if_and_iot_fs_lz4_cramfs_fat32`
4. **Đo lại KPI thực chiến trước ↔ sau trên toàn bộ 6 firmware ESP32-S3 thật (`E:\IOT` & `E:\IOT\2`) + xuất thử ảnh PNG atlas của `font_noto_sans_common_16_4.bin`, build `--release` (0 lỗi, 0 cảnh báo), cài đặt `cuts.exe` / `cuts-mcp.exe` và đẩy lên `origin main`.**

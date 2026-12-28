# Spec Nâng Cấp Cuts Anything `v1.3.0` — Deep Xtensa/RISC-V SDK Recovery, Xiaozhi 154-Board Matrix & Edge-AI / Humanoid Robotics RE

- **Phiên bản mục tiêu:** `v1.3.0` (kế thừa từ `v1.2.0` commit `bca4b27`)
- **Ràng buộc bất biến:** 100% safe Rust (`unsafe_code = "deny"`), **0 crate ngoài mới**, không có bất kỳ tính năng vượt khóa phần cứng/DRM nào, giữ thời gian kiểm thử nhanh qua `tests/iot_mcu_suite_e2e.rs`.
- **Nguồn chưng cất thực chứng:**
  1. 6 firmware ESP32-S3 thực tế trong `E:\IOT` & `E:\IOT\2` (`fwxes3lon6`, `guition`, `s3n16r8ct`, `xerang2`, `otto_v253`, `guition_v261`) + mã nguồn `VTG-Xiaozhi-ES3C28P-v1.0.2`.
  2. Ma trận chính thức **`78/xiaozhi-esp32 v2.5.2`** (`154` board / `188` biến thể, `7` dòng chip gồm **`ESP32-S31`**) & tài liệu `xiaozhi.dev`.
  3. **`https://huggingface.co/dejanb/hrobot-firmware`** (Hrobot20dof230mm — robot hình người 20-DOF chạy RL Policy ONNX→C `float32`/`int8`, Dual-Core 1 kHz IMU + 50 Hz Policy, Dynamixel Protocol 2.0 `SYNC_READ`/`SYNC_WRITE`).

---

## Mục tiêu KPI đo được trước & sau nâng cấp

| Chỉ số (đo trên bộ 6 firmware ESP32-S3 thật + mẫu RL/Robotics) | Baseline `v1.2.0` | Mục tiêu `v1.3.0` |
| --- | :---: | :---: |
| Số dòng chip Espressif hỗ trợ | 9 chip *(thiếu `ESP32-S31`)* | **10 chip (đủ 100% gồm `ESP32-S31` `chip_id=32` RISC-V32)** |
| Tỷ lệ lệnh gọi có tên thật trong C++ Xtensa (thay vì `fn_42xxxxxx` / `0x4000xxxx`) | `~14%` (`18,907` chưa có tên) | **`> 70%`** (giảm ẩn danh xuống `< 5,000`) |
| Tỷ lệ hàm ứng dụng tùy biến sạch (không `opaque`/`__unknown`) | `83.0%` (`425/512`) | **`> 92%`** |
| Bám cây hàm con không có chuỗi DROM (PWM servo, PID, MLP policy) | `0` (chỉ lấy hàm có chuỗi) | **Đệ quy `--call-depth 1..4` theo `call_targets`** |
| Nội suy chuỗi DROM (`g_42xxxxxx` → `"..."`), tên hàm & SVD trực tiếp trong Rust | Script Python ngoài | **100% native trong `cuts mcu-reconstruct` & `cuts decompile`** |
| Đọc font nhúng Xiaozhi (`font_puhui_*`, `font_noto_sans_*` `cbin`) | Báo lỗi không nhận diện | **Giải mã header, bảng glyph, bpp, kích thước & trích preview** |
| Phát hiện & trích xuất mạng nơ-ron RL / TinyML nhúng (`hrobot_policy`, TFLite Micro) | Chưa có | **`cuts mcu-nn-extract` + MCP `extract_embedded_nn_weights`** |
| Nhận diện bus Robot học (Dynamixel 2.0, CAN/ODrive/CyberGear, IMU 1 kHz, Dual-Core task) | Chưa có | **Tích hợp sẵn trong `cuts iot-profile` & `cuts mcu-reconstruct`** |

---

## Kiến trúc 5 Giai Đoạn Triển Khai (M1 → M5)

### M1 — Hoàn thiện Hỗ trợ `ESP32-S31`, `cbin` Font & Ma trận 154 Board Xiaozhi
**Tệp tác động:** `src/esp_idf.rs`, `src/iot_ecosystem.rs`, `src/iot_modding.rs`

1. **`ESP32-S31` trong `src/esp_idf.rs`:**
   - Thêm `32 => ("ESP32-S31", EspArch::Riscv32)` vào `esp_chip_info` và cho phép `chip_id == 32` trong `has_esp_idf_image_header_with_len`.
   - Cập nhật `esp_region_for_chip` cho dải địa chỉ flash/RAM RISC-V32 của `ESP32-S31` + nhận diện bootloader offset `0x2000` (như ESP32-P4/S31/C5/C6) khi tách full-flash dump (`split_esp_full_flash`).
2. **Giải mã Font nhúng Xiaozhi (`cbin_font` / `esp-lvgl-font`) trong `src/iot_ecosystem.rs`:**
   - Hỗ trợ đọc các tệp `font_puhui_*.bin` và `font_noto_sans_*.bin` (vốn dùng format `lv_binfont` / `cbin` có bảng `head`/`cmap`/`loca`/`glyf` ở offset đầu file hoặc bọc bởi `esp_lvgl_font` header), trả về `font_size`, `bpp`, `line_height`, `base_line`, `glyph_count`, `unicode_ranges` thay vì báo lỗi.
3. **Bộ phân loại 154-Board & Kiến trúc Xiaozhi v2.5+ trong `src/iot_ecosystem.rs`:**
   - Nhận diện tự động:
     - **Audio Engine:** `AfeAudioEngine` (PSRAM + AEC/VAD) vs `LiteAudioEngine` (no-PSRAM C3/C5/C6).
     - **Transport Protocol:** `WebSocket` vs `MQTT + UDP` (Opus over encrypted UDP).
     - **Extension Features:** `glyph-push` (`text_glyph_payload`), `Tavily`/`Firecrawl` web search, `BluFi`, `4G ML307/NT26`.
     - **Board Family Matcher:** ánh xạ đường dẫn `./main/boards/<vendor>/<board>/...` sang họ board chuẩn (`espressif`, `waveshare`, `m5stack`, `guition`, `lilygo`, `alientek`, `otto-robot`, `nologo`, `bread-compact`, `vtg-es3c28p`...) và cảnh báo tương thích PSRAM/chip.

---

### M2 — Giải tận gốc 3 điểm nghẽn dịch ngược C++ Xtensa (`35–40%` → `85%+`)
**Tệp tác động:** `src/esp_symbols.rs` *(mới)*, `src/mcu_reconstruct.rs`, `src/decompile/`, `src/xtensa_ir.rs`

1. **Module `src/esp_symbols.rs` — Bảng ROM đầy đủ & Tự đặt tên hàm SDK toàn ảnh:**
   - **Full ESP32 & ESP32-S3 Mask ROM Table:** nhúng ~200+ hàm ROM phổ biến nhất từ `esp32s3.rom.ld` & `esp32.rom.ld` (`memset` `0x400011e8`, `memcpy`, `memmove`, `memcmp`, `strlen`, `strcmp`, `strncmp`, `strcpy`, `strncpy`, `strchr`, `strstr`, `atoi` `0x400014d0`, `snprintf`, `vsnprintf`, `ets_printf`, `ets_delay_us`, `crc32_le`, `md5_*`, `sha_*`, `jd_prepare`/`jd_decomp` TJpgDec, `esp_rom_spiflash_*`, `esp_rom_gpio_*`, `esp_rom_uart_*`).
   - **Whole-Image SDK Function Auto-Namer (1 pass trước khi decompile):**
     - Quét nhanh toàn bộ các hàm `entry a1, N` trong `IROM` và thu thập chuỗi DROM `l32r` của mỗi hàm.
     - Tự động nhận diện và gán tên chuẩn cho các hàm thư viện ESP-IDF / FreeRTOS / HTTP / NVS / cJSON / LVGL / Wi-Fi / LEDC / GPIO dựa trên chuỗi `__func__` / assert duy nhất trong thân hàm (ví dụ: `"nvs_open"`, `"nvs_get_str"`, `"httpd_resp_send"`, `"httpd_resp_set_type"`, `"esp_http_client_perform"`, `"esp_wifi_set_config"`, `"ledc_set_duty"`, `"gpio_config"`, `"xTaskCreatePinnedToCore"`, `"cJSON_Parse"`, `"lv_obj_create"`, `"esp_lcd_panel_draw_bitmap"`...).
     - Bơm toàn bộ `SymbolMap` này vào quá trình in mã C++ để mọi caller gọi `fn_42xxxxxx` / `0x4000xxxx` biến thành `nvs_open(...)`, `httpd_resp_set_type(...)`, `memset(...)`, `atoi(...)`!
2. **Native Rust `g_42xxxxxx` Literal Inliner & `std::string` SSO Folder trong `src/mcu_reconstruct.rs`:**
   - Thay toàn bộ `(*g_42xxxxxx)(...)` và `g_42xxxxxx` sinh bởi `decompile::pipeline` trực tiếp bằng `"chuỗi DROM"`, tên hàm từ `SymbolMap` / ROM, hoặc địa chỉ MMIO `0x600xxxxx` (rồi chạy `annotate_source_with_svd` để hiện ngay `GPIO->OUT`, `LEDC->CH0_DUTY`, `UART0->FIFO`, `I2C0->DATA`!).
   - Gấp gọn mẫu khởi tạo `std::string` SSO trên GCC Xtensa (`*(a+0x14)=a+0x1c; *(a+0x18)=0; *(u8*)(a+0x1c)=0;` → `std::string s_14 = ""; /* SSO */`) giúp rút ngắn 25–35% độ dài hàm C++ thừa.
3. **Bám cây gọi hàm đệ quy (`--filter` + `--call-depth`) & Tự trích xuất Web UI trong `cuts mcu-reconstruct`:**
   - Thêm CLI options:
     - `--filter <regex/keyword>`: chọn chính xác nhóm hàm cần dịch sâu (vd: `--filter "otto|servo|chassis"` hoặc `--filter "tuya|zalo|mcp"`).
     - `--call-depth <0..4>` *(mặc định `1`)*: từ các hàm khớp `--filter`, tự động đi theo `graph.call_targets` sang các **hàm con tính toán thuần không chứa chuỗi DROM** (tính góc servo, bộ lọc IMU, mạng MLP policy, điều khiển motor PWM), bỏ qua các hàm SDK đã có tên trong `SymbolMap`, và nhóm chúng vào cùng file `.cpp` theo module!
     - `--extract-web-ui`: tự động trích xuất mọi trang HTML/JS (cả bản thô lẫn nén GZIP) + danh sách HTTP REST routes + bảng cấu hình chân GPIO vào `<out>/web_ui/` & `<out>/gpio_pinout.json`.
4. **Giảm `partial` Xtensa từ `17%` → `< 8%`:**
   - Nhận diện và mô hình hóa mềm (soft-lift thay vì dừng `unknown`) đối với nhóm lệnh **ESP32-S3 PIE/SIMD (`ee.*`)** phổ biến trong `esp-dsp` / `esp-sr` / `memcpy` tối ưu (vì hiện bộ giải mã báo `invalid or unrecognized Xtensa instruction bytes` → sinh `__unknown_continuation()`).

---

### M3 — Chưng cất `dejanb/hrobot-firmware`: Edge-AI Policy Extractor & Robotics Bus Profiler
**Tệp tác động:** `src/robotics_ai.rs` *(mới)*, `src/iot_ecosystem.rs`, `src/main.rs`, `src/bin/cuts-mcp.rs`

1. **Bộ trích xuất Mạng Nơ-ron / RL Policy nhúng trong Firmware (`cuts mcu-nn-extract`, MCP `extract_embedded_nn_weights`):**
   - Quét phân vùng `DROM` / `.rodata` của mọi firmware MCU (ESP32-S3, ESP32-P4, STM32H7, RP2350) để phát hiện:
     - **TFLite Micro FlatBuffers (`TFL3` magic):** giải mã tên operator (`FULLY_CONNECTED`, `CONV_2D`, `DEPTHWISE_CONV_2D`, `QUANTIZE`), danh sách tensor, shape và định dạng lượng tử hóa (`INT8`/`FLOAT32`).
     - **Static C-Array RL / MLP Policy Weights (kiểu `hrobot_policy.hpp` / `gen_policy.py` / `walk.onnx` → `policy_walk.h`):**
       - Phát hiện các khối mảng `float32` liên tiếp đã chuẩn hóa (giá trị hữu hạn, phân phối chuẩn gần 0, `|w| < 10.0`, chiều dài ≥ 256 phần tử tương ứng lớp `obs×hidden`, `hidden×hidden`, `hidden×act`, kèm vector `bias`, `obs_mean`/`obs_std`, `default_joint_pos`, `action_scale`).
       - Phát hiện các khối trọng số lượng tử hóa `int8` đi kèm hệ số `float32` scale.
       - Xuất báo cáo cấu trúc tầng mạng ước lượng (`layers`, `param_count`, `dtype`, `offset`, `min/max/std`) và cho phép xuất trực tiếp file `.h` / `.json` chứa mảng trọng số để nghiên cứu hoặc chuyển ngược sang ONNX/PyTorch!
2. **Robotics Bus & Real-Time Dual-Core Control Profiler (tích hợp vào `iot-profile` & `robotics_ai.rs`):**
   - Phát hiện tự động giao thức & phần cứng Robot học nhúng:
     - **Servo Bus thông minh:** **Dynamixel Protocol 2.0** (chuỗi header `FF FF FD 00`, opcode `SYNC_READ 0x82`, `SYNC_WRITE 0x83`, `XL330`/`XM430`, CRC-16 `0x8005`), STS/Feetech (`FF FF`), LewanSoul/Hiwonder (`55 55`).
     - **Motor & Actuator công nghiệp:** CAN / TWAI / ODrive / MIT Cheetah / CyberGear / Unitree / VESC, cầu H PWM (`LEDC`/L298N/DRV8833/TB6612), Otto Oscillator.
     - **Cảm biến & Điều khiển bay/robot:** IMU (`MPU6050`, `ICM42688`, `BMI088`, `BMI270`, `BNO055`, `QMI8658`), ToF (`VL53L0X`, `VL53L1X`), SBUS / CRSF / MAVLink.
     - **Kiến trúc FreeRTOS Dual-Core:** nhận diện mẫu ghim lõi (`xTaskCreatePinnedToCore` Core 0 vs Core 1) và suy luận tần số vòng điều khiển (1 kHz IMU / 50 Hz RL Policy / 20 ms tick).
3. **Giao thức gói tin Dynamixel 2.0 & Bộ giải mã cấu hình (`cuts robotics-inspect`):**
   - Kiểm tra nhanh một firmware robot (`hrobot-firmware`, `otto`, `monter`, drone) cho ra bản đồ hoàn chỉnh: **Cores/Tasks → Sensors (IMU/ToF) → RL Policy / Gait Engine → Actuators (Dynamixel/PWM Servos/Motors) → GPIO & UART baudrate**.

---

### M4 — Tích hợp Studio Workbench & MCP Tools mới
**Tệp tác động:** `src/studio_server.rs`, `src/main.rs`, `src/bin/cuts-mcp.rs`

1. **CLI mới (3 lệnh + nâng cấp 2 lệnh sẵn có):**
   - `cuts mcu-nn-extract <fw.bin> [--out <dir>]` — trích xuất TFLite Micro (`TFL3`) & mảng trọng số MLP/RL Policy (`float32`/`int8`) ra JSON/C header.
   - `cuts robotics-inspect <fw.bin> [--out <report.json>]` — phân tích toàn diện kiến trúc robot (Dynamixel 2.0, IMU, ToF, servo/motor, Dual-Core tasks, embedded policies).
   - Nâng cấp `cuts mcu-reconstruct`: thêm `--filter <pattern>`, `--call-depth <N>`, `--extract-web-ui`, tự động dùng `esp_symbols` + native DROM/SVD inliner.
   - Nâng cấp `cuts lvgl-decode`: hỗ trợ thêm `cbin_font` của Xiaozhi (`font_noto_sans_*`, `font_puhui_*`).
2. **MCP Tools read-only mới (`cuts-mcp`):**
   - `extract_embedded_nn_weights` (read-only)
   - `inspect_robotics_firmware` (read-only)
   - Cập nhật danh sách ghim theo thứ tự chữ cái trong `destructive_open_world_and_read_only_tools_are_pinned_by_name`.
3. **Nâng cấp tab `IoT / Firmware` trong `cuts studio`:**
   - Hiển thị thêm thẻ **Robotics & Edge-AI Policy** (bảng các lớp mạng nơ-ron/tensor trích được, bus servo Dynamixel/PWM, cảm biến IMU/ToF, danh sách 154-board match & Web UI HTML đã trích).

---

### M5 — Kiểm thử, Xác minh thực chiến & Đo KPI
**Tệp tác động:** `tests/iot_mcu_suite_e2e.rs`

1. **Bổ sung 5 bài test tích hợp mới vào `tests/iot_mcu_suite_e2e.rs`:**
   - `esp32_s31_riscv32_header_and_elf_conversion` (`chip_id = 32` → `EM_RISCV`).
   - `esp_symbols_rom_and_sdk_auto_naming_with_call_depth` (kiểm chứng `0x400011e8` → `memset`, tự đặt tên từ chuỗi log, nội suy `g_42xxxxxx`, bám `--call-depth 2` vào hàm helper không có chuỗi).
   - `xiaozhi_cbin_font_and_154_board_engine_detection` (`AfeAudioEngine` vs `LiteAudioEngine`, `glyph-push`, `cbin` font).
   - `embedded_nn_extracts_tflite_and_hrobot_rl_policy_weights` (tổng hợp firmware chứa cả `TFL3` và mảng `float32` MLP kiểu `hrobot_policy` + mẫu Dynamixel 2.0 `FF FF FD 00` / `SYNC_WRITE`).
   - `xtensa_pie_soft_lift_eliminates_unknown_continuation`.
2. **Xác minh thực chiến trước ↔ sau trên toàn bộ 6 firmware thật (`E:\IOT` & `E:\IOT\2`):**
   - Đo lại trực tiếp số lệnh gọi ẩn danh (`18,907` → mục tiêu `< 5,000`), tỷ lệ hàm sạch (`83.0%` → mục tiêu `> 92%`), kiểm tra giải mã thành công `font_noto_sans_common_16_4.bin` & `font_puhui_deepseek_14_1.bin`, và chạy thử `cuts mcu-nn-extract` + `cuts robotics-inspect` trên firmware robot thật!
3. **Build `--release` (0 lỗi, 0 cảnh báo), cài đặt `cuts.exe` / `cuts-mcp.exe`, cập nhật `README.md`, commit & push lên `origin main`.**

---

## Thứ tự thực hiện khuyến nghị
- **Bước 1 (M1 + M2):** Làm nền tảng trước (`ESP32-S31`, `cbin` font, `esp_symbols.rs` ROM + SDK auto-namer, native `g_42xxxxxx` inliner, `--filter` + `--call-depth`, `--extract-web-ui`, soft-lift `ee.*`) — mang lại bước nhảy chất lượng lớn nhất ngay lập tức cho mọi firmware ESP32/Xiaozhi.
- **Bước 2 (M3 + M4):** Bổ sung `src/robotics_ai.rs` (`mcu-nn-extract`, `robotics-inspect`, Dynamixel 2.0 / IMU / RL Policy weights) + Studio UI & 2 MCP tool mới.
- **Bước 3 (M5):** Test tích hợp + đo KPI thực chiến trên cả 6 firmware `E:\IOT` & `E:\IOT\2` + build `--release` + push Git.

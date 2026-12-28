# Sổ Nghiên Cứu: Dịch Ngược Sâu Firmware IoT / ESP32-S3 Xtensa (`Cuts Anything`)

- **Ngày ghi sổ:** `2026-12-28`
- **Phiên bản Cuts Anything:** `v1.2.0` (commit mới nhất trên `origin main`: `bca4b27`)
- **Bộ mẫu thực chiến:** `E:\IOT` (`fwxes3lon6.bin`, `guition.bin`, `s3n16r8ct.bin`, `xerang2.bin`)
- **Thư mục đã giải mã:** `E:\IOT\DECODED\`

---

## 1. Số liệu chuẩn gốc (Baseline) đã đo thực tế trên 4 firmware ESP32-S3

Cả 4 mẫu đều là full-flash ESP32-S3 Xtensa nền **Xiaozhi-ESP32** bản Việt hóa (`xiaozhi.vn`, ESP-IDF `v5.5.2`, LVGL 9, wake-word `wn9_hitelly_tts` — *"Hi Telly"*):

| Firmware | Dung lượng | Board / Phiên bản | Tổng hàm toàn ảnh | Hàm tùy biến đã dịch | Hàm sạch *(không `opaque`/`__unknown`)* | Tổng dòng C++ | Lời gọi chưa có tên (`fn_`/`sub_`) | Web UI / Assets |
| --- | :---: | --- | :---: | :---: | :---: | :---: | :---: | --- |
| `fwxes3lon6.bin` | `9.32 MB` | OttoNinja v2.3.4 | `13,789` | `181` | `146` (`80.7%`) | `23,186` | `6,373` | 4 Web UI (139 KB, 76 KB Calibrator V23, 12 KB Live Cam) · 9 assets |
| `guition.bin` | `4.18 MB` | Custom-Board-A 480×272 v2.2.2 | `12,643` | `107` | `92` (`86.0%`) | `12,268` | `3,895` | 2 Web UI (115 KB) · 24 assets + `background_light.png` |
| `s3n16r8ct.bin` | `8.81 MB` | Monter Robot Car v2.1.6 | `12,828` | `166` | `145` (`87.3%`) | `18,800` | `6,573` | 3 Web UI (101 KB, 12.7 KB Điều khiển xe) · 10 assets |
| `xerang2.bin` | `4.17 MB` | S3-Mini OLED + VN APIs v2.1.1 | `12,264` | `58` | `42` (`72.4%`) | `8,190` | `2,066` | 3 Web UI (32 KB, 4 KB Xe local) · 3 assets |
| **Tổng** | — | — | **`~51,524`** | **`512`** | **`425 / 512` (`83.0%`)** | **`62,444`** | **`18,907`** | **12 Web UI · 46 assets** |

### Đánh giá trung thực mức hoàn thiện hiện tại
- **Phân vùng Flash, Metadata, SHA-256, Assets (GIF/PNG/LVGL `.raw`/`index.json`), `srmodels.bin`, Web UI HTML/JS:** **100%**
- **Kiến trúc, Sơ đồ 64 chân GPIO mặc định, REST API cục bộ, Cloud API, danh sách MCP Tools:** **~95%**
- **Mức hiểu logic mã ứng dụng tùy biến (để người/AI đọc hoặc ghép vào repo mở `xiaozhi-esp32`):** **~85% – 90%**
- **Mức dịch ngược thuần `.bin` → C++ viết tay biên dịch thẳng (`idf.py build` chạy ngay):** **~35% – 40%**

---

## 2. Ba điểm nghẽn cốt lõi cần nghiên cứu & nâng cấp tiếp

Để kéo chất lượng dịch ngược thuần mã máy Xtensa/MCU từ **`35–40%` → `85%+`**, cần tập trung giải đúng 3 bài toán sau trong `Cuts Anything`:

### Điểm nghẽn #1 — Tự nhận diện & đặt tên hàm thư viện ESP-IDF / FreeRTOS / C++ STL / LVGL / cJSON (`18,907` lệnh gọi `fn_42xxxxxx`)
- **Hiện trạng:** Firmware bị strip symbol nên mọi lời gọi `nvs_open`, `nvs_get_u8`, `esp_http_client_perform`, `cJSON_GetObjectItem`, `ledc_set_duty`, `gpio_set_level`, `std::string::assign`, `httpd_resp_send`, `ESP_LOGI` đều đang hiện là `fn_4213e3cc(...)`, `fn_4223e4b8(...)`, `0x400011e8(...)` (ROM `memset`/`atoi`).
- **Hướng nghiên cứu:**
  1. **Mở rộng đầy đủ bảng ESP32 / ESP32-S3 Mask ROM (`0x4000_0000..0x4006_FFFF`):** lấy danh sách địa chỉ ROM chuẩn từ linker script `esp32s3.rom.ld` trong `espressif/esp-idf` (hơn 1,200 hàm `memset`, `memcpy`, `strlen`, `atoi`, `snprintf`, `ets_printf`, `gpio_*`, `spi_flash_*`, `md5_*`, `sha_*`, `crc32_*`) để loại bỏ toàn bộ lệnh gọi `0x4000xxxx(...)`.
  2. **Call-site String Signature Propagation (tự đặt tên hàm SDK từ chuỗi log & caller):**
     - Các hàm trong ESP-IDF (như `nvs_open`, `httpd_resp_set_type`, `esp_lcd_new_panel_st7789`, `ledc_channel_config`) tự chứa chuỗi tên hàm (`__func__`) hoặc chuỗi assert/log cố định của ESP-IDF `v5.x` trong chính thân hàm!
     - Chạy 1 pass toàn ảnh IROM trước khi decompile: mọi hàm chứa chuỗi assert/log duy nhất của ESP-IDF (`"nvs_open"`, `"httpd_resp_send"`, `"ledc_set_duty"`, `"esp_http_client"`, `"cJSON"`, `"lv_obj_create"`, ...) được đăng ký ngay vào bảng symbol toàn cục (`SymbolMap`) → mọi caller gọi tới nó tự động hiện tên hàm thật thay vì `fn_42xxxxxx`!
  3. **Xtensa FLIRT / `libsig` cho ESP-IDF `v5.x` + C++ libstdc++:** tạo chữ ký byte đầu hàm cho `std::string`, `std::vector`, `operator new/delete`, `cJSON_*`, `FreeRTOS` (`xTaskCreatePinnedToCore`, `xQueueSend`, `xSemaphoreTake`).

### Điểm nghẽn #2 — Dịch ngược đệ quy theo cây gọi hàm (Call-Graph Closure) cho các hàm helper không chứa chuỗi
- **Hiện trạng:** Bước lọc vừa rồi chọn 512 hàm có tham chiếu chuỗi từ khóa trực tiếp trong DROM; nhưng nhiều hàm logic quan trọng (tính góc PWM servo, động học bước đi OttoNinja, điều khiển PID/L298N motor, đọc cảm biến ToF VL53L0X, tính pin ADC) là **hàm con (callees)** không chứa chuỗi log riêng nên chưa được decompile kèm theo.
- **Hướng nghiên cứu:**
  - Thêm chế độ `--call-depth <N>` (ví dụ `--call-depth 2` hoặc `3`) vào `cuts mcu-reconstruct`: từ mỗi hàm hạt giống (seed theo từ khóa/module), tự động bám theo `graph.call_targets` (đã giải được qua `-mlongcalls`!) để kéo toàn bộ hàm con tính toán thuần vào cùng file `.cpp` của module đó (loại trừ các hàm SDK đã nhận diện ở Điểm nghẽn #1).

### Điểm nghẽn #3 — Khôi phục Struct/Class C++ & Biến cục bộ Xtensa + Xử lý nốt `17%` hàm `partial`
- **Hiện trạng:**
  - Trong thân hàm C++ vẫn còn dạng `*(uint32_t*)(xt_a2 + 0x17c)` (offset trường của con trỏ `this`), `xt_a1 - 0x30` (biến cục bộ trên stack), và `87/512` hàm (`17%`) còn nhánh `__unknown_continuation()` (chủ yếu do lời gọi ảo `callx8` qua vtable C++ hoặc lệnh PIE/TIE `ee.*` của ESP32-S3).
- **Hướng nghiên cứu:**
  1. **Tự đặt tên biến stack (`xt_a1 - 0xNN` → `local_30`, `nvs_handle`, `req_buf`)** và **tổng hợp `struct BoardCtx` / `struct WifiStation` từ toàn bộ truy cập `xt_a2 + offset` + `vtable` RTTI** (nối `cpp_class_recovery.rs` sẵn có sang Xtensa ELF32!).
  2. **Giải mã thêm tập lệnh mở rộng ESP32-S3 PIE/SIMD (`ee.*`)** và xử lý an toàn `callx8` qua vtable (`this->vtable[slot]`) để kéo tỷ lệ hàm sạch từ `83%` lên `>95%`.
  3. **Tích hợp trực tiếp bước nội suy `g_42xxxxxx` → chuỗi DROM / tên hàm / MMIO SVD vào lõi Rust** (`src/mcu_reconstruct.rs` & `src/decompile/`) thay vì chạy script Python hậu xử lý bên ngoài.

---

## 3. Kế hoạch thử nghiệm cho phiên nghiên cứu tiếp theo

1. **Pha A (Tác động lớn nhất — làm trước):**
   - Nhúng đầy đủ bảng ROM ESP32/ESP32-S3 (`esp32s3.rom.ld`) + pass tự đặt tên hàm toàn ảnh từ chuỗi assert/log ESP-IDF ngay trong `src/mcu_reconstruct.rs`.
   - Tích hợp nội suy `g_42xxxxxx` → `"chuỗi DROM"` / `ten_ham()` / `0x600xxxxx /* SVD */` trực tiếp vào Rust.
   - Thêm cờ `--filter <keyword>` và `--call-depth <N>` cho `cuts mcu-reconstruct` để bám trọn cây hàm con (vd: toàn bộ nhánh `ottoninja` / `monter` / `guition` / `xerang2`).
2. **Pha B (Nâng chất lượng C++ lên sát code viết tay):**
   - Nối `cpp_class_recovery` + khôi phục `struct` cho Xtensa (`xt_a2 + offset` → `this->field_17c`).
   - Hỗ trợ nhận diện `std::string` SSO (`len`, `ptr`, `buf[16]`) trên GCC Xtensa (tránh in chuỗi lệnh gán `*(a2+0x14) = a2+0x1c; *(a2+0x18) = 0;` dài dòng như hiện thấy trong `WifiStation`).
3. **Pha C (Đo lại trên đúng bộ 4 firmware `E:\IOT`):**
   - Mục tiêu KPI đo được:
     - Giảm `18,907` lời gọi `fn_42xxxxxx` xuống **< 4,000** (>75% lời gọi có tên thật).
     - Tỷ lệ hàm sạch đạt **> 92%** (từ `83.0%`).
     - Toàn bộ chuỗi điều khiển servo/motor/ToF/MCP có đủ hàm con (depth 2–3) đọc hiểu trọn vẹn.

---

## 4. Liên kết nhanh các tệp dữ liệu đã giải mã (`E:\IOT\DECODED` & `E:\IOT\2\DECODED`)
- Tổng hợp đợt 1 (`E:\IOT`): `E:\IOT\DECODED\DEEP_SUMMARY_ALL.json`
- `fwxes3lon6` (OttoNinja v2.3.4): `E:\IOT\DECODED\fwxes3lon6\studio_fwxes3lon6.html` · `deep_cpp\` · `web_ui\` · `assets_unpacked\`
- `guition` (Custom-Board-A 480×272 v2.2.2): `E:\IOT\DECODED\guition\studio_guition.html` · `deep_cpp\` · `web_ui\` · `assets_unpacked\background_light.png`
- `s3n16r8ct` (Monter Robot Car v2.1.6): `E:\IOT\DECODED\s3n16r8ct\studio_s3n16r8ct.html` · `deep_cpp\` · `web_ui\` · `assets_unpacked\`
- `xerang2` (S3-Mini OLED + VN APIs v2.1.1): `E:\IOT\DECODED\xerang2\studio_xerang2.html` · `deep_cpp\` · `web_ui\` · `assets_unpacked\`

---

## 5. Cập nhật đợt 2 (`E:\IOT\2` + Upstream `78/xiaozhi-esp32 v2.5.2` + `dejanb/hrobot-firmware`)

### 5.1 Kết quả giải mã `E:\IOT\2`
- **`otto_v253`** (`otto2.5.3-...bin`, `10.53 MB`): bản gốc `api.tenclass.net`, `ESP32-S3`, `IDF v6.0.2` (`Oct 19 2026`), `boards/otto-robot/` (`ST7789`), wake-word `wn9_nihaoxiaozhi_tts` (*"你好小智"*), 24 assets (21 GIF + `font_noto_sans_common_16_4.bin`), 17 MCP tools (`self.otto.*`, `self.battery.get_level`), 2 Web UI (`78 KB`). Dịch ngược: **`55/55` hàm (`50/55 = 90.9%` sạch, `6,161` dòng C++)**.
- **`guition_v261`** (`v2.6.1_guition-jc4827w543-ext-amp.zip`, `4.12 MB`): bản gốc `api.tenclass.net`, `ESP32-S3`, `IDF v6.1.1` (`Dec 24 2026`), `boards/guition/jc4827w543/jc4827w543_board.cc` (`NV3041A`), tích hợp mới `self.tavily.web_search` & `self.firecrawl.web_search`, 23 assets (21 PNG + `font_noto_sans_common_16_4.bin`), 2 Web UI (`92 KB`). Dịch ngược: **`79/79` hàm (`69/79 = 87.3%` sạch, `7,286` dòng C++)**.
- **`VTG-Xiaozhi-ES3C28P-v1.0.2-ESP-IDF.zip`** (`13.02 MB`, `2,120` file): **mã nguồn mở ESP-IDF đầy đủ 100% (GPLv3 — VTG Labs PRO MAX)** có sẵn 55 board (`vtg-es3c28p`, `guition`, `otto-robot`...), `main/vtg/` (menu cảm ứng, TV SPI DMA + TJpgDec, nhạc, radio, lịch, thời tiết), `extra/D1-Mini/`, `extra/TV_PC/`, `extra/SD/NES/`.
- `621.47-quadro-rtx-...exe` (`815.4 MB`): bộ cài 7z-SFX driver GPU NVIDIA Quadro/RTX Windows (bỏ qua).

### 5.2 Chưng cất từ `78/xiaozhi-esp32 v2.5.2` & `xiaozhi.dev`
- **Ma trận phần cứng chính thức (`release-manifest.json` v2.5.2):** **154 thư mục board / 188 biến thể** trên **7 dòng chip**: `esp32` (6), `esp32c3` (10), `esp32c5` (4), `esp32c6` (10), `esp32p4` (6), `esp32s3` (114), và chip mới **`esp32s31` (4)** (`IMAGE_CHIP_ID = 32`, dual-core **RISC-V32**, boot offset `0x2000` — hiện chưa có trong `src/esp_idf.rs`).
- **Kiến trúc âm thanh & giao thức chuẩn:**
  - `AfeAudioEngine` (ESP32-S3 / P4 / S31, bắt buộc PSRAM, có AEC + VAD + WakeNet) vs `LiteAudioEngine` (ESP32-C3 / C5 / C6, raw mono PCM).
  - `MQTT + UDP` (kênh điều khiển MQTT + luồng âm thanh Opus mã hóa qua UDP) vs `WebSocket`.
  - `glyph-push` (`text_glyph_payload.cc`): máy chủ đẩy động bitmap glyph thiếu xuống màn hình.
  - Font nhúng `font_noto_sans_common_16_4.bin` / `font_puhui_*_14_1.bin` dùng định dạng `cbin_font` của Xiaozhi (cần bổ sung decoder vào `cuts lvgl-decode`).

### 5.3 Chưng cất từ `https://huggingface.co/dejanb/hrobot-firmware` (Hrobot20dof230mm — Robot hình người RL trên ESP32-S3)
- **Kiến trúc điều khiển 2 lõi thời gian thực (Dual-Core Real-Time Robotics):**
  - **Core 0 @ `1 kHz` (`imu.cpp`):** đọc cảm biến IMU tần số cao (gyro rate + gravity vector).
  - **Core 1 @ `50 Hz` (`20 ms`):** thu thập observation vector (IMU + encoder khớp), chạy thẳng mạng nơ-ron học tăng cường **RL Policy** (huấn luyện PPO trên MuJoCo / `mjlab` → xuất `walk.onnx`, `getup.onnx`, `rough.onnx` → biên dịch qua `source/gen_policy.py` thành header C tĩnh `src/policy_<name>.h` chứa `normalizer`, `default_joint_pos`, `action_scales` và trọng số `float32`/`int8`), suy luận bằng vòng lặp thuần không dùng heap (`hrobot_policy.hpp`).
  - **Bus Servo công nghiệp (`dynamixel_bus.cpp`):** **Dynamixel Protocol 2.0** (`0xFF 0xFF 0xFD 0x00`, `SYNC_READ 0x82` / `SYNC_WRITE 0x83`, CRC-16) điều khiển 20 servo **XL330** (5/chân, 4/tay, 2/cổ).
- **Ý nghĩa lớn cho Cuts Anything:** mở ra mảng **Edge-AI / Robotics Firmware RE** — nhận diện bus servo/IMU/CAN/MAVLink, trích xuất trực tiếp trọng số mạng nơ-ron RL/TinyML nhúng (`float32`/`int8` + TFLite Micro `TFL3`) từ `.bin` ra JSON/header `.h` để phân tích hoặc tinh chỉnh dáng đi/điều khiển.

### 5.4 Spec nâng cấp chi tiết
- Xem tài liệu đặc tả đầy đủ tại: `docs/cuts-v130-iot-robotics-deep-re-spec.md`.


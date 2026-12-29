//! ESP32 / ESP32-S3 Mask ROM Symbol Table, Whole-Image SDK Function Auto-Namer,
//! Native Xtensa `g_42xxxxxx` DROM/ROM/SVD Literal Inliner, `std::string` SSO Folder,
//! and Embedded Web UI Extractor.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero new external crates.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::Path;

use anyhow::Result;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};

use crate::esp_idf;

// ============================================================================
// 1. Official Espressif ESP32-S3 & Classic ESP32 Mask ROM Symbol Tables
// ============================================================================

/// Verified ESP32-S3 Mask ROM symbols (`esp32s3.rom.ld`, `esp32s3.rom.newlib.ld`,
/// `esp32s3.rom.libgcc.ld`).
pub const ESP32_S3_ROM_SYMBOLS: &[(u32, &str)] = &[
    // ROM System / GPIO / Cache / SPI Flash / Crypto (`esp32s3.rom.ld`)
    (0x4000_0548, "esp_rom_printf"),
    (0x4000_0560, "esp_rom_delay_us"),
    (0x4000_0584, "esp_rom_crc32_le"),
    (0x4000_05A8, "esp_rom_md5_init"),
    (0x4000_05AC, "esp_rom_md5_update"),
    (0x4000_05B0, "esp_rom_md5_final"),
    (0x4000_05B8, "rom_gpio_pad_input_disable"),
    (0x4000_05C4, "rom_gpio_pad_pullup"),
    (0x4000_05D0, "rom_gpio_pad_unhold"),
    (0x4000_0600, "esp_rom_uart_tx_one_char"),
    (0x4000_0604, "esp_rom_uart_rx_one_char"),
    (0x4000_0628, "esp_rom_spiflash_read"),
    (0x4000_062C, "esp_rom_spiflash_write"),
    (0x4000_0630, "esp_rom_spiflash_erase_sector"),
    (0x4000_0650, "esp_rom_gpio_pad_select_gpio"),
    (0x4000_0660, "esp_rom_install_uart_printf"),
    // Newlib C standard library (`esp32s3.rom.newlib.ld`)
    (0x4000_11E8, "memset"),
    (0x4000_11F4, "memcpy"),
    (0x4000_1200, "memmove"),
    (0x4000_120C, "strcpy"),
    (0x4000_1218, "strlcpy"),
    (0x4000_1224, "strncpy"),
    (0x4000_1230, "strcmp"),
    (0x4000_123C, "strncmp"),
    (0x4000_1248, "strlen"),
    (0x4000_1254, "strstr"),
    (0x4000_1260, "bzero"),
    (0x4000_12FC, "isspace"),
    (0x4000_1314, "toupper"),
    (0x4000_1320, "tolower"),
    (0x4000_1344, "memchr"),
    (0x4000_138C, "strchr"),
    (0x4000_1404, "strrchr"),
    (0x4000_1494, "rand_r"),
    (0x4000_14A0, "rand"),
    (0x4000_14D0, "atoi"),
    // GCC runtime math & 64-bit / soft-double helpers (`esp32s3.rom.libgcc.ld`)
    (0x4000_21B4, "__ashldi3"),
    (0x4000_225C, "__divdi3"),
    (0x4000_2274, "__divsf3"),
    (0x4000_228C, "__eqdf2"),
    (0x4000_22A4, "__extendsfdf2"),
    (0x4000_22D4, "__fixdfsi"),
    (0x4000_2334, "__floatsidf"),
    (0x4000_2364, "__floatunsidf"),
    (0x4000_23A0, "__gtdf2"),
    (0x4000_23D0, "__lshrdi3"),
    (0x4000_23DC, "__ltdf2"),
    (0x4000_2418, "__modsi3"),
    (0x4000_246C, "__nedf2"),
];

/// Verified Classic ESP32 Mask ROM symbols (`esp32.rom.ld`, `esp32.rom.newlib.ld`).
pub const ESP32_CLASSIC_ROM_SYMBOLS: &[(u32, &str)] = &[
    (0x4000_05B4, "ets_memcpy"),
    (0x4000_05BC, "ets_memset"),
    (0x4000_05C0, "ets_memmove"),
    (0x4000_05C4, "ets_memcmp"),
    (0x4000_7D54, "ets_printf"),
    (0x4000_8534, "ets_delay_us"),
    (0x4000_9200, "uart_tx_one_char"),
    (0x4000_9264, "crc32_le"),
    (0x4000_C2C8, "memcpy"),
    (0x4000_C2E4, "memmove"),
    (0x4000_C300, "memset"),
    (0x4000_C354, "strcmp"),
    (0x4000_C368, "strcpy"),
    (0x4000_C394, "strlen"),
    (0x4000_C3B4, "strncmp"),
    (0x4000_C3E8, "strncpy"),
    (0x4005_6E18, "atoi"),
    (0x4005_DA7C, "MD5Init"),
    (0x4005_DA9C, "MD5Update"),
    (0x4005_DB1C, "MD5Final"),
    (0x4006_2C40, "SPIWrite"),
    (0x4006_2D04, "SPIRead"),
];

/// Return the official Mask ROM symbol table for the given ESP chip name.
pub fn esp_rom_symbols_for_chip(chip: &str) -> &'static [(u32, &'static str)] {
    if chip.to_ascii_uppercase().contains("S3") && !chip.to_ascii_uppercase().contains("S31") {
        ESP32_S3_ROM_SYMBOLS
    } else {
        ESP32_CLASSIC_ROM_SYMBOLS
    }
}

// ============================================================================
// 2. Fast Whole-Image ESP-IDF / SDK / Application Symbol Recovery
// ============================================================================

#[derive(Debug, Clone)]
pub struct EspMemoryMap<'a> {
    bytes: &'a [u8],
    /// `(load_addr, end_addr, file_offset, executable)`
    segments: Vec<(u32, u32, usize, bool)>,
}

impl<'a> EspMemoryMap<'a> {
    pub fn from_esp_report(bytes: &'a [u8], report: &esp_idf::EspImageReport) -> Self {
        let mut segments = Vec::new();
        for s in &report.segments {
            if s.load_addr == 0 || s.data_len == 0 {
                continue;
            }
            let avail = bytes.len().saturating_sub(s.file_offset).min(s.data_len as usize);
            if avail == 0 {
                continue;
            }
            let end = s.load_addr.saturating_add(avail as u32);
            segments.push((s.load_addr, end, s.file_offset, s.executable));
        }
        Self { bytes, segments }
    }

    pub fn read_u32(&self, vaddr: u32) -> Option<u32> {
        for &(start, end, foff, _) in &self.segments {
            if vaddr >= start && vaddr.saturating_add(4) <= end {
                let off = foff + (vaddr - start) as usize;
                let s = self.bytes.get(off..off + 4)?;
                return Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
            }
        }
        None
    }

    pub fn read_cstr(&self, vaddr: u32, max_len: usize) -> Option<String> {
        for &(start, end, foff, executable) in &self.segments {
            if !executable && vaddr >= start && vaddr < end {
                let off = foff + (vaddr - start) as usize;
                let max_avail = ((end - vaddr) as usize).min(max_len);
                let slice = self.bytes.get(off..off + max_avail)?;
                let mut len = 0usize;
                for &b in slice {
                    if b == 0 {
                        break;
                    }
                    // Allow printable ASCII plus standard format escapes (\n, \r, \t, ESC for ANSI logs)
                    if (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t' | 0x1B) {
                        len += 1;
                    } else {
                        return None;
                    }
                }
                if len >= 2 {
                    return std::str::from_utf8(&slice[..len]).ok().map(str::to_owned);
                }
                return None;
            }
        }
        None
    }

    pub fn is_exec_addr(&self, vaddr: u32) -> bool {
        self.segments
            .iter()
            .any(|&(s, e, _, exec)| exec && vaddr >= s && vaddr < e)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveredVtable {
    pub address: u32,
    pub address_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_hint: Option<String>,
    pub slots: Vec<u32>,
}

#[derive(Debug, Clone)]
pub struct EspSymbolRecovery {
    /// Address -> clean C identifier (ROM + SDK + Application functions).
    pub symbols: BTreeMap<u64, String>,
    /// Address -> DROM C-strings referenced by this function.
    pub func_strings: BTreeMap<u64, Vec<String>>,
    /// Address -> direct & `-mlongcalls` callee addresses inside this function.
    pub func_calls: BTreeMap<u64, Vec<u64>>,
    /// Sorted list of all discovered function entry points in executable segments.
    pub all_functions: Vec<u64>,
    /// Recovered C++ vtables in DROM/RODATA.
    pub vtables: Vec<RecoveredVtable>,
    pub rom_symbol_count: usize,
    pub sdk_named_count: usize,
    pub app_named_count: usize,
}

const MAX_SCAN_FUNCTIONS: usize = 32_768;

/// Known exact C++ STL / ESP-IDF / FreeRTOS string signatures -> canonical symbol name.
const EXACT_SUBSTRING_RULES: &[(&str, &str)] = &[
    ("basic_string::_M_create", "std_string_M_create"),
    ("basic_string::_M_replace", "std_string_M_replace"),
    ("basic_string::_M_append", "std_string_M_append"),
    ("basic_string::_M_construct", "std_string_M_construct"),
    ("basic_string::_M_mutate", "std_string_M_mutate"),
    ("basic_string::append", "std_string_append"),
    ("basic_string::assign", "std_string_assign"),
    ("basic_string::substr", "std_string_substr"),
    ("basic_string::erase", "std_string_erase"),
    ("basic_string::insert", "std_string_insert"),
    ("basic_string::resize", "std_string_resize"),
    ("basic_string::reserve", "std_string_reserve"),
    ("basic_string::at", "std_string_at"),
    ("basic_string::compare", "std_string_compare"),
    ("vector::_M_realloc_insert", "std_vector_M_realloc_insert"),
    ("vector::_M_default_append", "std_vector_M_default_append"),
    ("vector::_M_fill_insert", "std_vector_M_fill_insert"),
    ("vector::_M_range_check", "std_vector_M_range_check"),
    ("bad_function_call", "std_throw_bad_function_call"),
    ("stod", "std_stod"),
    ("stoi", "std_stoi"),
    ("stof", "std_stof"),
    ("nvs_open_from_partition", "nvs_open_from_partition"),
    ("nvs_open", "nvs_open"),
    ("nvs_get_str", "nvs_get_str"),
    ("nvs_set_str", "nvs_set_str"),
    ("nvs_get_i32", "nvs_get_i32"),
    ("nvs_set_i32", "nvs_set_i32"),
    ("nvs_get_u32", "nvs_get_u32"),
    ("nvs_set_u32", "nvs_set_u32"),
    ("nvs_get_u8", "nvs_get_u8"),
    ("nvs_set_u8", "nvs_set_u8"),
    ("nvs_get_blob", "nvs_get_blob"),
    ("nvs_set_blob", "nvs_set_blob"),
    ("nvs_commit", "nvs_commit"),
    ("nvs_close", "nvs_close"),
    ("nvs_erase_key", "nvs_erase_key"),
    ("nvs_erase_all", "nvs_erase_all"),
    ("httpd_register_uri_handler", "httpd_register_uri_handler"),
    ("httpd_resp_send_chunk", "httpd_resp_send_chunk"),
    ("httpd_resp_send_err", "httpd_resp_send_err"),
    ("httpd_resp_set_type", "httpd_resp_set_type"),
    ("httpd_resp_set_hdr", "httpd_resp_set_hdr"),
    ("httpd_resp_set_status", "httpd_resp_set_status"),
    ("httpd_resp_send", "httpd_resp_send"),
    ("httpd_req_recv", "httpd_req_recv"),
    ("httpd_req_get_url_query_str", "httpd_req_get_url_query_str"),
    ("httpd_query_key_value", "httpd_query_key_value"),
    ("httpd_start", "httpd_start"),
    ("httpd_stop", "httpd_stop"),
    ("esp_http_client_perform", "esp_http_client_perform"),
    ("esp_http_client_init", "esp_http_client_init"),
    ("esp_http_client_cleanup", "esp_http_client_cleanup"),
    ("esp_http_client_open", "esp_http_client_open"),
    ("esp_http_client_set_header", "esp_http_client_set_header"),
    ("esp_wifi_set_config", "esp_wifi_set_config"),
    ("esp_wifi_connect", "esp_wifi_connect"),
    ("esp_wifi_start", "esp_wifi_start"),
    ("esp_wifi_scan_start", "esp_wifi_scan_start"),
    ("ledc_timer_config", "ledc_timer_config"),
    ("ledc_channel_config", "ledc_channel_config"),
    ("ledc_set_duty", "ledc_set_duty"),
    ("ledc_update_duty", "ledc_update_duty"),
    ("ledc_stop", "ledc_stop"),
    ("gpio_config", "gpio_config"),
    ("gpio_set_level", "gpio_set_level"),
    ("gpio_get_level", "gpio_get_level"),
    ("gpio_set_direction", "gpio_set_direction"),
    ("gpio_reset_pin", "gpio_reset_pin"),
    ("i2c_master_transmit", "i2c_master_transmit"),
    ("i2c_master_receive", "i2c_master_receive"),
    ("i2c_new_master_bus", "i2c_new_master_bus"),
    ("spi_bus_initialize", "spi_bus_initialize"),
    ("uart_driver_install", "uart_driver_install"),
    ("uart_write_bytes", "uart_write_bytes"),
    ("uart_read_bytes", "uart_read_bytes"),
    ("esp_lcd_panel_draw_bitmap", "esp_lcd_panel_draw_bitmap"),
    ("esp_lcd_panel_init", "esp_lcd_panel_init"),
    ("esp_lcd_panel_reset", "esp_lcd_panel_reset"),
    ("esp_ota_begin", "esp_ota_begin"),
    ("esp_ota_write", "esp_ota_write"),
    ("esp_ota_end", "esp_ota_end"),
    ("esp_ota_set_boot_partition", "esp_ota_set_boot_partition"),
    ("esp_timer_create", "esp_timer_create"),
    ("esp_timer_start_once", "esp_timer_start_once"),
    ("esp_timer_start_periodic", "esp_timer_start_periodic"),
    ("esp_timer_stop", "esp_timer_stop"),
    ("xTaskCreatePinnedToCore", "xTaskCreatePinnedToCore"),
    ("xTaskCreate", "xTaskCreate"),
    ("vTaskDelay", "vTaskDelay"),
    ("vTaskDelete", "vTaskDelete"),
    ("xQueueCreate", "xQueueCreate"),
    ("xQueueSend", "xQueueSend"),
    ("xQueueReceive", "xQueueReceive"),
    ("xSemaphoreTake", "xSemaphoreTake"),
    ("xSemaphoreGive", "xSemaphoreGive"),
    ("xEventGroupWaitBits", "xEventGroupWaitBits"),
    ("xEventGroupSetBits", "xEventGroupSetBits"),
    ("cJSON_AddStringToObject", "cJSON_AddStringToObject"),
    ("cJSON_AddNumberToObject", "cJSON_AddNumberToObject"),
    ("cJSON_AddBoolToObject", "cJSON_AddBoolToObject"),
    ("cJSON_CreateObject", "cJSON_CreateObject"),
    ("cJSON_CreateArray", "cJSON_CreateArray"),
    ("cJSON_GetObjectItem", "cJSON_GetObjectItem"),
    ("cJSON_PrintUnformatted", "cJSON_PrintUnformatted"),
    ("cJSON_Parse", "cJSON_Parse"),
    ("cJSON_Delete", "cJSON_Delete"),
    ("lv_obj_create", "lv_obj_create"),
    ("lv_label_set_text", "lv_label_set_text"),
    ("lv_img_set_src", "lv_img_set_src"),
    ("lv_gif_set_src", "lv_gif_set_src"),
    ("lv_timer_create", "lv_timer_create"),
];

const SDK_FUNC_PREFIXES: &[&str] = &[
    "esp_",
    "nvs_",
    "httpd_",
    "ledc_",
    "gpio_",
    "i2c_",
    "i2s_",
    "spi_",
    "uart_",
    "adc_",
    "twai_",
    "mcpwm_",
    "rmt_",
    "pcnt_",
    "wifi_",
    "lwip_",
    "mbedtls_",
    "lv_",
    "cJSON_",
    "xTask",
    "vTask",
    "xQueue",
    "xSemaphore",
    "xEventGroup",
    "xTimer",
    "pvPort",
    "vPort",
    "heap_caps_",
    "multi_heap_",
    "spiffs_",
    "lfs_",
    "opus_",
    "afe_",
    "wakenet",
];

fn is_c_ident_str(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 4 || b.len() > 56 {
        return false;
    }
    if !(b[0].is_ascii_alphabetic() || b[0] == b'_') {
        return false;
    }
    b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

pub fn sanitize_ident(raw: &str, max_len: usize) -> String {
    let mut s = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            s.push(ch);
        } else if !s.ends_with('_') && !s.is_empty() {
            s.push('_');
        }
        if s.len() >= max_len {
            break;
        }
    }
    let trimmed = s.trim_matches('_').to_owned();
    if trimmed.is_empty() {
        String::new()
    } else if trimmed.as_bytes()[0].is_ascii_digit() {
        format!("fn_{trimmed}")
    } else {
        trimmed
    }
}

/// Fast 1-pass whole-image scanner for ESP-IDF Xtensa / RISC-V firmware.
/// Discovers all function boundaries, builds direct + longcall call graph, resolves ROM + SDK +
/// application symbols in milliseconds without needing full CFG lifting per function.
pub fn recover_esp_symbols(
    esp_bytes: &[u8],
    report: &esp_idf::EspImageReport,
) -> EspSymbolRecovery {
    let mem = EspMemoryMap::from_esp_report(esp_bytes, report);
    let mut symbols: BTreeMap<u64, String> = BTreeMap::new();
    for &(addr, name) in esp_rom_symbols_for_chip(&report.chip.chip_name) {
        symbols.insert(u64::from(addr), name.to_owned());
    }
    let rom_symbol_count = symbols.len();

    // 1. Discover ALL function prologues across every executable segment.
    let mut seg_funcs: Vec<(usize, u32, usize, Vec<u32>)> = Vec::new();
    let mut all_functions_set: BTreeSet<u64> = BTreeSet::new();
    if report.entry_addr != 0 {
        all_functions_set.insert(u64::from(report.entry_addr));
    }

    let is_xtensa = report.chip.arch == esp_idf::EspArch::Xtensa;
    for (seg_idx, seg) in report.segments.iter().enumerate() {
        if !seg.executable || seg.data_len == 0 {
            continue;
        }
        let start_off = seg.file_offset;
        let end_off = start_off.saturating_add(seg.data_len as usize).min(esp_bytes.len());
        if end_off <= start_off {
            continue;
        }
        let slice = &esp_bytes[start_off..end_off];
        let mut funcs = Vec::new();
        if is_xtensa {
            // Xtensa windowed functions are always 4-byte aligned (`call4/8/12` encodes target>>2).
            // Skip the initial 1 KiB Xtensa IRAM exception vector table (`0x40080000`/`0x40378000`).
            let vec_skip = if seg.load_addr == 0x4037_8000 || seg.load_addr == 0x4008_0000 {
                0x440usize.min(slice.len())
            } else {
                0usize
            };
            let align_delta = ((4 - (seg.load_addr as usize & 3)) & 3).max(vec_skip);
            let mut i = (align_delta + 3) & !3;
            while i + 3 <= slice.len() && all_functions_set.len() < MAX_SCAN_FUNCTIONS {
                if slice[i] == 0x36 && (slice[i + 1] & 0x0F) == 0x01 {
                    let imm12 = ((u16::from(slice[i + 2])) << 4) | (u16::from(slice[i + 1]) >> 4);
                    if (2..=256).contains(&imm12) {
                        let vaddr = seg.load_addr.wrapping_add(i as u32);
                        funcs.push(vaddr);
                        all_functions_set.insert(u64::from(vaddr));
                    }
                }
                i += 4;
            }
        } else {
            // RISC-V32 prologues (`addi sp, sp, -N` / `c.addi16sp`)
            let mut i = 0usize;
            while i + 4 <= slice.len() && all_functions_set.len() < MAX_SCAN_FUNCTIONS {
                let w32 = u32::from_le_bytes([slice[i], slice[i + 1], slice[i + 2], slice[i + 3]]);
                let is_addi_sp = (w32 & 0x000F_FFFF) == 0x0001_0113 && (w32 & 0x8000_0000) != 0;
                let h16 = u16::from_le_bytes([slice[i], slice[i + 1]]);
                let is_c_addi16sp = (h16 & 0xEF83) == 0x6101 && (h16 & 0x1000) != 0;
                if is_addi_sp || is_c_addi16sp {
                    let vaddr = seg.load_addr.wrapping_add(i as u32);
                    funcs.push(vaddr);
                    all_functions_set.insert(u64::from(vaddr));
                    i += if is_c_addi16sp { 2 } else { 4 };
                    continue;
                }
                i += 2;
            }
        }
        seg_funcs.push((seg_idx, seg.load_addr, start_off, funcs));
    }

    // 2. Linear pass over each function's bytes to collect `l32r` strings, call targets,
    // and high-confidence callsite argument votes (`esp_log_write`, `esp_log`, `esp_log_timestamp`,
    // `_esp_error_check_failed`).
    let mut func_strings: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let mut func_calls: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut in_degree: BTreeMap<u64, usize> = BTreeMap::new();
    let mut log_write_votes: BTreeMap<u64, usize> = BTreeMap::new();
    let mut log_v5_votes: BTreeMap<u64, usize> = BTreeMap::new();
    let mut log_ts_votes: BTreeMap<u64, usize> = BTreeMap::new();
    let mut err_check_votes: BTreeMap<u64, usize> = BTreeMap::new();

    for (seg_idx, seg_load, seg_foff, funcs) in &seg_funcs {
        let seg = &report.segments[*seg_idx];
        let seg_end_va = seg_load.saturating_add(seg.data_len);
        for (fi, &fn_va) in funcs.iter().enumerate() {
            let next_va = funcs
                .get(fi + 1)
                .copied()
                .unwrap_or(seg_end_va)
                .min(fn_va.saturating_add(8192));
            let rel_start = (fn_va - *seg_load) as usize;
            let rel_end = (next_va - *seg_load) as usize;
            let f_start = seg_foff + rel_start;
            let f_end = (seg_foff + rel_end).min(esp_bytes.len());
            if f_end <= f_start {
                continue;
            }
            let code = &esp_bytes[f_start..f_end];
            let mut strings = Vec::new();
            let mut seen_str = BTreeSet::new();
            let mut calls = Vec::new();
            let mut seen_call = BTreeSet::new();

            if is_xtensa {
                let mut reg_lit = [0u32; 16];
                let mut last_call_va: Option<(usize, u64)> = None;
                let mut i = 0usize;
                while i < code.len() {
                    let b0 = code[i];
                    let op0 = b0 & 0x0F;
                    let pc = fn_va.wrapping_add(i as u32);
                    if (8..=13).contains(&op0) {
                        // 16-bit narrow instruction (`mov.n` propagates `reg_lit` for call args!)
                        if op0 == 0xD && i + 1 < code.len() {
                            let b1 = code[i + 1];
                            let r = (b1 >> 4) & 0xF;
                            if r == 0 {
                                let t = (b0 >> 4) & 0xF;
                                let s = b1 & 0xF;
                                reg_lit[t as usize] = reg_lit[s as usize];
                            }
                        }
                        i += 2;
                        continue;
                    }
                    if op0 >= 14 || i + 3 > code.len() {
                        i += 1;
                        continue;
                    }
                    let b1 = code[i + 1];
                    let b2 = code[i + 2];
                    let w = u32::from(b0) | (u32::from(b1) << 8) | (u32::from(b2) << 16);
                    let mut called_target: Option<u64> = None;
                    match op0 {
                        1 => {
                            // `l32r aT, lit`
                            let t = ((w >> 4) & 15) as usize;
                            let imm16 = (w >> 8) & 0xFFFF;
                            let off = 0xFFFC_0000u32 | (imm16 << 2);
                            let lit_va = (pc.wrapping_add(3) & !3).wrapping_add(off);
                            if let Some(val) = mem.read_u32(lit_va) {
                                reg_lit[t] = val;
                                if strings.len() < 16
                                    && let Some(s) = mem.read_cstr(val, 140)
                                    && seen_str.insert(s.clone())
                                {
                                    strings.push(s);
                                }
                            }
                        }
                        5 => {
                            // `call0/4/8/12 target`
                            let raw_off = ((w >> 6) as i32) << 14 >> 14;
                            let target = (pc & !3)
                                .wrapping_add(4)
                                .wrapping_add((raw_off as u32).wrapping_shl(2));
                            let t64 = u64::from(target);
                            called_target = Some(t64);
                            if seen_call.insert(t64) {
                                calls.push(t64);
                                *in_degree.entry(t64).or_insert(0) += 1;
                            }
                        }
                        0 => {
                            // Check `callx0/4/8/12 aS`: op1=0, op2=0, r=0, (t>>2)==3
                            let op1 = (w >> 16) & 15;
                            let op2 = (w >> 20) & 15;
                            let r = (w >> 12) & 15;
                            let t = (w >> 4) & 15;
                            if op1 == 0 && op2 == 0 && r == 0 && (t >> 2) == 3 {
                                let s = ((w >> 8) & 15) as usize;
                                let target = reg_lit[s];
                                if target >= 0x4000_0000
                                    && (mem.is_exec_addr(target) || target < 0x4007_0000)
                                {
                                    let t64 = u64::from(target);
                                    called_target = Some(t64);
                                    if seen_call.insert(t64) {
                                        calls.push(t64);
                                        *in_degree.entry(t64).or_insert(0) += 1;
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                    if let Some(t64) = called_target {
                        // Record callsite signature votes from outgoing window registers `a11..a14`.
                        let s11 = mem.read_cstr(reg_lit[11], 96);
                        let s12 = mem.read_cstr(reg_lit[12], 128);
                        if let Some(ref fmt) = s12 {
                            if fmt.contains("(%lu) %s:")
                                || fmt.contains("(%u) %s:")
                                || fmt.contains("\x1b[0;3")
                            {
                                *log_write_votes.entry(t64).or_insert(0) += 1;
                                if let Some((prev_off, prev_t)) = last_call_va
                                    && i.saturating_sub(prev_off) <= 28
                                    && prev_t != t64
                                {
                                    *log_ts_votes.entry(prev_t).or_insert(0) += 1;
                                }
                            } else if let Some(ref tag) = s11
                                && is_c_ident_str(tag.trim())
                                && tag.len() <= 28
                                && (fmt.contains('%') || fmt.ends_with('\n'))
                            {
                                *log_v5_votes.entry(t64).or_insert(0) += 1;
                            }
                        }
                        if let Some(ref file_s) = s11
                            && (file_s.ends_with(".c")
                                || file_s.ends_with(".cc")
                                || file_s.ends_with(".cpp")
                                || file_s.ends_with(".h")
                                || file_s.ends_with(".hpp"))
                            && mem.read_cstr(reg_lit[14], 96).is_some()
                        {
                            *err_check_votes.entry(t64).or_insert(0) += 1;
                        }
                        last_call_va = Some((i, t64));
                        // Clear outgoing call8 window registers (`a8..a15`)
                        for slot in &mut reg_lit[8..16] {
                            *slot = 0;
                        }
                    }
                    i += 3;
                }
            } else {
                // RISC-V32 linear scanner (`ESP32-C3/C5/C6/P4/S31`):
                // Tracks `auipc+addi` / `lui+addi` DROM strings + `jal`/`c.jal`/`jalr` calls.
                let mut regs = [0u32; 32];
                let mut i = 0usize;
                while i + 2 <= code.len() {
                    let pc = fn_va.wrapping_add(i as u32);
                    let h16 = u16::from_le_bytes([code[i], code[i + 1]]);
                    if (h16 & 3) != 3 {
                        // 16-bit RVC compressed instruction
                        if (h16 & 0xE003) == 0x2001 {
                            // `c.jal imm12` (RV32C)
                            let imm = (((h16 >> 12) & 1) << 11)
                                | (((h16 >> 11) & 1) << 4)
                                | (((h16 >> 9) & 3) << 8)
                                | (((h16 >> 8) & 1) << 10)
                                | (((h16 >> 7) & 1) << 6)
                                | (((h16 >> 6) & 1) << 7)
                                | (((h16 >> 3) & 7) << 1)
                                | (((h16 >> 2) & 1) << 5);
                            let soff = ((i32::from(imm) << 20) >> 20) as u32;
                            let target = pc.wrapping_add(soff);
                            if mem.is_exec_addr(target) {
                                let t64 = u64::from(target);
                                if seen_call.insert(t64) {
                                    calls.push(t64);
                                    *in_degree.entry(t64).or_insert(0) += 1;
                                }
                            }
                        }
                        i += 2;
                        continue;
                    }
                    if i + 4 > code.len() {
                        break;
                    }
                    let w = u32::from_le_bytes([code[i], code[i + 1], code[i + 2], code[i + 3]]);
                    let opcode = w & 0x7F;
                    let rd = ((w >> 7) & 0x1F) as usize;
                    let funct3 = (w >> 12) & 7;
                    let rs1 = ((w >> 15) & 0x1F) as usize;
                    match opcode {
                        0x17 => {
                            // `auipc rd, imm20`
                            if rd != 0 {
                                regs[rd] = pc.wrapping_add(w & 0xFFFF_F000);
                            }
                        }
                        0x37 => {
                            // `lui rd, imm20`
                            if rd != 0 {
                                regs[rd] = w & 0xFFFF_F000;
                            }
                        }
                        0x13 if funct3 == 0 => {
                            // `addi rd, rs1, imm12`
                            let imm12 = ((w as i32) >> 20) as u32;
                            let val = regs[rs1].wrapping_add(imm12);
                            if rd != 0 {
                                regs[rd] = val;
                            }
                            if strings.len() < 16
                                && let Some(s) = mem.read_cstr(val, 140)
                                && seen_str.insert(s.clone())
                            {
                                strings.push(s);
                            }
                        }
                        0x6F => {
                            // `jal rd, imm20`
                            let imm20 = (((w >> 31) & 1) << 20)
                                | (((w >> 21) & 0x3FF) << 1)
                                | (((w >> 20) & 1) << 11)
                                | (((w >> 12) & 0xFF) << 12);
                            let soff = (((imm20 << 11) as i32) >> 11) as u32;
                            let target = pc.wrapping_add(soff);
                            if rd == 1 && mem.is_exec_addr(target) {
                                let t64 = u64::from(target);
                                if seen_call.insert(t64) {
                                    calls.push(t64);
                                    *in_degree.entry(t64).or_insert(0) += 1;
                                }
                            }
                        }
                        0x67 if funct3 == 0 && rd == 1 => {
                            // `jalr ra, rs1, imm12`
                            let imm12 = ((w as i32) >> 20) as u32;
                            let target = regs[rs1].wrapping_add(imm12) & !1;
                            if target >= 0x4000_0000
                                && (mem.is_exec_addr(target) || target < 0x4007_0000)
                            {
                                let t64 = u64::from(target);
                                if seen_call.insert(t64) {
                                    calls.push(t64);
                                    *in_degree.entry(t64).or_insert(0) += 1;
                                }
                            }
                        }
                        _ => {}
                    }
                    i += 4;
                }
            }

            if !strings.is_empty() {
                func_strings.insert(u64::from(fn_va), strings);
            }
            if !calls.is_empty() {
                func_calls.insert(u64::from(fn_va), calls);
            }
        }
    }

    // 3. Pass A & B: Assign clean SDK & App symbol names from string evidence.
    let mut used_names: BTreeSet<String> = symbols.values().cloned().collect();
    let mut sdk_named_count = 0usize;
    let mut app_named_count = 0usize;

    let insert_unique = |symbols: &mut BTreeMap<u64, String>,
                         used: &mut BTreeSet<String>,
                         addr: u64,
                         base: &str| {
        if symbols.contains_key(&addr) || base.is_empty() {
            return false;
        }
        let name = if used.insert(base.to_owned()) {
            base.to_owned()
        } else {
            let suffixed = format!("{base}_{:06x}", addr & 0x00FF_FFFF);
            used.insert(suffixed.clone());
            suffixed
        };
        symbols.insert(addr, name);
        true
    };

    // Pass A0: High-confidence callsite-voted core ESP-IDF runtime functions
    // (`esp_log_write`, `esp_log` v5.4+, `esp_log_timestamp`, `_esp_error_check_failed`).
    if let Some((&addr, &votes)) = log_write_votes.iter().max_by_key(|(_, v)| **v)
        && votes >= 3
        && insert_unique(&mut symbols, &mut used_names, addr, "esp_log_write")
    {
        sdk_named_count += 1;
    }
    if let Some((&addr, &votes)) = log_ts_votes.iter().max_by_key(|(_, v)| **v)
        && votes >= 3
        && insert_unique(&mut symbols, &mut used_names, addr, "esp_log_timestamp")
    {
        sdk_named_count += 1;
    }
    if let Some((&addr, &votes)) = err_check_votes.iter().max_by_key(|(_, v)| **v)
        && votes >= 3
        && insert_unique(&mut symbols, &mut used_names, addr, "_esp_error_check_failed")
    {
        sdk_named_count += 1;
    }
    if let Some((&addr, &votes)) = log_v5_votes
        .iter()
        .filter(|(a, _)| !symbols.contains_key(a))
        .max_by_key(|(_, v)| **v)
        && votes >= 8
        && insert_unique(&mut symbols, &mut used_names, addr, "esp_log")
    {
        sdk_named_count += 1;
    }

    // Pass A: Exact SDK / STL / ANSI log function matches
    for (&addr, strs) in &func_strings {
        let mut matched_sdk: Option<String> = None;

        // A1: ANSI color ESP-IDF logger (`esp_log_write`)
        if strs
            .iter()
            .any(|s| s.contains("\x1b[0;") || s.contains("[0;31m") || s.contains("[0;32m"))
            && in_degree.get(&addr).copied().unwrap_or(0) >= 5
        {
            matched_sdk = Some("esp_log_write".to_owned());
        }

        // A2: Exact `__func__` / C-identifier SDK strings (highest precision)
        if matched_sdk.is_none() {
            for s in strs {
                let trimmed = s.trim();
                if is_c_ident_str(trimmed)
                    && SDK_FUNC_PREFIXES.iter().any(|p| trimmed.starts_with(p))
                {
                    matched_sdk = Some(trimmed.to_owned());
                    break;
                }
            }
        }

        // A3: Exact substring rules (STL `basic_string::_M_*`, `nvs_*`, `httpd_*`, `cJSON_*`, ...)
        if matched_sdk.is_none() {
            'outer: for s in strs {
                for &(needle, sym_name) in EXACT_SUBSTRING_RULES {
                    if s.contains(needle) {
                        matched_sdk = Some(sym_name.to_owned());
                        break 'outer;
                    }
                }
            }
        }

        if let Some(name) = matched_sdk
            && insert_unique(&mut symbols, &mut used_names, addr, &name)
        {
            sdk_named_count += 1;
        }
    }

    // Pass B: Application / Module naming for all remaining functions with informative DROM strings
    for (&addr, strs) in &func_strings {
        if symbols.contains_key(&addr) {
            continue;
        }
        // Prefer short clean tag / source path / identifier strings
        let mut tag_part: Option<String> = None;
        let mut detail_part: Option<String> = None;
        for s in strs {
            let t = s.trim();
            if t.len() < 3 || t.starts_with("http://") || t.starts_with("https://") {
                continue;
            }
            if tag_part.is_none()
                && (t.ends_with(".cc") || t.ends_with(".cpp") || t.ends_with(".c"))
                && let Some(stem) = t.rsplit('/').next().and_then(|f| f.split('.').next())
            {
                let id = sanitize_ident(stem, 24);
                if id.len() >= 3 {
                    tag_part = Some(id);
                    continue;
                }
            }
            if tag_part.is_none() && is_c_ident_str(t) && t.len() <= 28 {
                tag_part = Some(t.to_owned());
                continue;
            }
            if detail_part.is_none() && t.len() <= 64 && t.chars().any(|c| c.is_ascii_alphabetic()) {
                let id = sanitize_ident(t, 28);
                if id.len() >= 3 {
                    detail_part = Some(id);
                }
            }
        }
        let candidate = match (tag_part, detail_part) {
            (Some(a), Some(b)) if a.to_ascii_lowercase() != b.to_ascii_lowercase() => {
                let merged = format!("{a}_{b}");
                sanitize_ident(&merged, 42)
            }
            (Some(a), _) => a,
            (None, Some(b)) => b,
            (None, None) => continue,
        };
        if candidate.len() >= 3 && insert_unique(&mut symbols, &mut used_names, addr, &candidate) {
            app_named_count += 1;
        }
    }

    // Pass D: Decoded-Instruction Structural Recognizer (`crate::xtensa::decode::decode`)
    // Identifies high-frequency stringless ESP-IDF / cJSON / LVGL / NVS / libstdc++ / C++ thunks
    // with zero external files and exact Xtensa operand matching.
    let mut cjson_delete_va: Option<u64> = None;
    let mut nvs_lock_acq_votes: BTreeMap<u64, usize> = BTreeMap::new();
    let mut nvs_lock_rel_votes: BTreeMap<u64, usize> = BTreeMap::new();
    let mut cjson_wrapper_candidates: Vec<(u64, u64, i64)> = Vec::new();
    let mut fn_byte_slices: BTreeMap<u64, (usize, usize)> = BTreeMap::new();

    if is_xtensa {
        for (seg_idx, seg_load, seg_foff, funcs) in &seg_funcs {
            let seg = &report.segments[*seg_idx];
            let seg_end_va = seg_load.saturating_add(seg.data_len);
            for (fi, &fn_va) in funcs.iter().enumerate() {
                let addr = u64::from(fn_va);
                let next_va = funcs
                    .get(fi + 1)
                    .copied()
                    .unwrap_or(seg_end_va)
                    .min(fn_va.saturating_add(512));
                let f_start = seg_foff + (fn_va - *seg_load) as usize;
                let f_end = (seg_foff + (next_va - *seg_load) as usize).min(esp_bytes.len());
                if f_end > f_start + 4 {
                    fn_byte_slices.insert(addr, (f_start, f_end));
                }
                if symbols.contains_key(&addr) {
                    continue;
                }
                let code = &esp_bytes[f_start..f_end];
                if code.len() < 6 {
                    continue;
                }

                // Decode up to 96 instructions cleanly via `crate::xtensa::decode::decode`,
                // tolerating up to 4 alignment-padding bytes (e.g. `00 00` after inline `j .` asserts).
                let mut insns: Vec<crate::xtensa::Insn> = Vec::with_capacity(96);
                let mut pos = 0usize;
                let mut skipped_pad = 0usize;
                while pos < code.len() && insns.len() < 96 {
                    let pc = u64::from(fn_va.wrapping_add(pos as u32));
                    let Some(ins) = crate::xtensa::decode::decode(&code[pos..], pc) else {
                        if skipped_pad < 6 && code[pos] == 0 {
                            skipped_pad += 1;
                            pos += 1;
                            continue;
                        }
                        break;
                    };
                    let step = usize::from(ins.len).max(1);
                    let is_end = ins.mnemonic == "retw"
                        || ins.mnemonic == "retw.n"
                        || ins.mnemonic == "ret"
                        || ins.mnemonic == "ret.n"
                        || ins.mnemonic == "ill"
                        || ins.mnemonic == "ill.n";
                    insns.push(ins);
                    pos += step;
                    if is_end && insns.len() >= 3 && pos + 4 >= code.len() {
                        break;
                    }
                }
                if insns.len() < 3 {
                    continue;
                }

                let callees_of = func_calls.get(&addr);
                let callee_count = callees_of.map_or(0, Vec::len);
                let deg = in_degree.get(&addr).copied().unwrap_or(0);

                // Collect key structural features from decoded operands (tracking `a2` aliases like `mov.n a8, a2`!).
                let mut a2_aliases: BTreeSet<u8> = BTreeSet::from([2u8]);
                let mut has_beqz_a2 = false;
                let mut loads_a2_off: BTreeSet<i64> = BTreeSet::new();
                let mut loads_any_off: BTreeSet<i64> = BTreeSet::new();
                let mut stores_a2_off: BTreeSet<i64> = BTreeSet::new();
                let mut imms: BTreeSet<i64> = BTreeSet::new();
                let mut l32r_vals: BTreeSet<u32> = BTreeSet::new();
                let mut has_ill = false;
                let mut has_callx = false;
                let mut has_or = false;
                let mut has_xor = false;
                let mut has_and = false;
                let mut has_extui_23 = false;
                let mut has_extui_0_3 = false;
                let mut has_extui_0_2 = false;
                let mut has_bb_a2_3 = false;
                let mut has_addi_a2_8 = false;
                let mut a12_const: Option<i64> = None;
                let mut a10_const: Option<i64> = None;

                for ins in &insns {
                    let m = ins.mnemonic.trim_end_matches(".n");
                    let ops = ins.operands();
                    match m {
                        "mov" => {
                            if let (Some(crate::xtensa::Op::A(d)), Some(crate::xtensa::Op::A(s))) =
                                (ops.first(), ops.get(1))
                                && a2_aliases.contains(s)
                            {
                                a2_aliases.insert(*d);
                            }
                        }
                        "beqz" => {
                            if let Some(crate::xtensa::Op::A(r)) = ops.first()
                                && a2_aliases.contains(r)
                            {
                                has_beqz_a2 = true;
                            }
                        }
                        "l8ui" | "l16ui" | "l16si" | "l32i" => {
                            if let (Some(crate::xtensa::Op::A(base)), Some(crate::xtensa::Op::Imm(off))) =
                                (ops.get(1), ops.get(2))
                            {
                                loads_any_off.insert(*off);
                                if a2_aliases.contains(base) {
                                    loads_a2_off.insert(*off);
                                }
                            }
                        }
                        "s8i" | "s16i" | "s32i" => {
                            if let (Some(crate::xtensa::Op::A(base)), Some(crate::xtensa::Op::Imm(off))) =
                                (ops.get(1), ops.get(2))
                                && a2_aliases.contains(base)
                            {
                                stores_a2_off.insert(*off);
                            }
                        }
                        "movi" => {
                            if let (Some(crate::xtensa::Op::A(d)), Some(crate::xtensa::Op::Imm(v))) =
                                (ops.first(), ops.get(1))
                            {
                                imms.insert(*v);
                                if *d == 12 {
                                    a12_const = Some(*v);
                                } else if *d == 10 {
                                    a10_const = Some(*v);
                                }
                            }
                        }
                        "beqi" | "bnei" | "blti" | "bgei" | "bltui" | "bgeui" => {
                            if let Some(crate::xtensa::Op::Imm(v)) = ops.get(1) {
                                imms.insert(*v);
                            }
                        }
                        "addi" => {
                            if let (
                                Some(crate::xtensa::Op::A(_)),
                                Some(crate::xtensa::Op::A(base)),
                                Some(crate::xtensa::Op::Imm(8)),
                            ) = (ops.first(), ops.get(1), ops.get(2))
                                && a2_aliases.contains(base)
                            {
                                has_addi_a2_8 = true;
                            }
                            if let Some(crate::xtensa::Op::Imm(v)) = ops.get(2) {
                                imms.insert(*v);
                            }
                        }
                        "l32r" => {
                            if let Some(lit) = ins.literal
                                && let Some(v) = mem.read_u32(lit as u32)
                            {
                                l32r_vals.insert(v);
                            }
                        }
                        "ill" => has_ill = true,
                        "callx0" | "callx4" | "callx8" | "callx12" => has_callx = true,
                        "or" => has_or = true,
                        "xor" => has_xor = true,
                        "and" => has_and = true,
                        "extui" => {
                            if let (Some(crate::xtensa::Op::Imm(sh)), Some(crate::xtensa::Op::Imm(mw))) =
                                (ops.get(2), ops.get(3))
                            {
                                if *sh == 23 && *mw == 2 {
                                    has_extui_23 = true;
                                } else if *sh == 0 && *mw == 3 {
                                    has_extui_0_3 = true;
                                } else if *sh == 0 && *mw == 2 {
                                    has_extui_0_2 = true;
                                }
                            }
                        }
                        "bbci" | "bbsi" => {
                            if let (Some(crate::xtensa::Op::A(r)), Some(crate::xtensa::Op::Imm(3))) =
                                (ops.first(), ops.get(1))
                                && a2_aliases.contains(r)
                            {
                                has_bb_a2_3 = true;
                            }
                        }
                        _ => {}
                    }
                }

                // D0: ESP-IDF v5.4+ `esp_log(esp_log_config_t cfg, const char* tag, const char* fmt, ...)`
                if deg >= 20
                    && callee_count == 1
                    && (has_extui_0_3 || (has_and && imms.contains(&7)))
                    && has_bb_a2_3
                    && insert_unique(&mut symbols, &mut used_names, addr, "esp_log")
                {
                    sdk_named_count += 1;
                    continue;
                }

                // D1: `cJSON_Is*(const cJSON *item)` — handles BOTH positive compare (`== K`) AND
                // GCC Xtensa `mov.n a8, a2; beqz.n a8; l8ui a8, a8, 12; addi a8, a8, -K; moveqz a2, a9, a8`!
                if callee_count == 0 && insns.len() <= 18 && has_beqz_a2 && loads_a2_off.contains(&12) {
                    let cjson_pred = if imms.contains(&8) || imms.contains(&-8) {
                        Some("cJSON_IsNumber")
                    } else if imms.contains(&16) || imms.contains(&-16) {
                        Some("cJSON_IsString")
                    } else if imms.contains(&32) || imms.contains(&-32) {
                        Some("cJSON_IsArray")
                    } else if imms.contains(&64) || imms.contains(&-64) {
                        Some("cJSON_IsObject")
                    } else if imms.contains(&4) || imms.contains(&-4) {
                        Some("cJSON_IsNull")
                    } else if imms.contains(&3) || has_extui_0_2 {
                        Some("cJSON_IsBool")
                    } else if imms.contains(&2) || imms.contains(&-2) {
                        Some("cJSON_IsTrue")
                    } else if imms.contains(&-1) {
                        Some("cJSON_IsFalse")
                    } else if imms.contains(&128) || imms.contains(&-128) {
                        Some("cJSON_IsRaw")
                    } else {
                        None
                    };
                    if let Some(cname) = cjson_pred
                        && insert_unique(&mut symbols, &mut used_names, addr, cname)
                    {
                        sdk_named_count += 1;
                        continue;
                    }
                }

                // D2: `cJSON_Delete(cJSON *item)` — self-recursive, reads `+0`, `+8`, `+0xc`, `+0x10`, `+0x20`
                // and checks `0x100` (`cJSON_IsReference`) & `0x200` (`cJSON_StringIsConst`).
                if callees_of.is_some_and(|cs| cs.contains(&addr))
                    && loads_any_off.contains(&0)
                    && loads_any_off.contains(&8)
                    && loads_any_off.contains(&12)
                    && loads_any_off.contains(&16)
                    && loads_any_off.contains(&32)
                    && (imms.contains(&256) || l32r_vals.contains(&0x100) || code.windows(2).any(|w| w[1] == 0x01))
                    && insert_unique(&mut symbols, &mut used_names, addr, "cJSON_Delete")
                {
                    cjson_delete_va = Some(addr);
                    sdk_named_count += 1;
                    continue;
                }

                // D3: Record 1-call wrappers setting `a12 = 0` or `a12 = 1` for `cJSON_GetObjectItem[CaseSensitive]`
                if callee_count == 1
                    && insns.len() <= 8
                    && let Some(cval) = a12_const
                    && (cval == 0 || cval == 1)
                    && let Some(&target_va) = callees_of.and_then(|cs| cs.first())
                {
                    cjson_wrapper_candidates.push((addr, target_va, cval));
                }

                // D4: `std::__throw_bad_function_call` / `std::__throw_exception` (+ `__cxa_allocate_exception` / `__cxa_throw`)
                if has_ill
                    && insns.len() <= 16
                    && callee_count == 2
                    && a10_const == Some(4)
                    && let Some(cs) = callees_of
                {
                    let _ = insert_unique(&mut symbols, &mut used_names, cs[0], "__cxa_allocate_exception");
                    let _ = insert_unique(&mut symbols, &mut used_names, cs[1], "__cxa_throw");
                    if insert_unique(&mut symbols, &mut used_names, addr, "std_throw_exception") {
                        sdk_named_count += 1;
                        continue;
                    }
                }

                // D5: `operator new(size_t)` — clamps `size < 1` -> `1`, loops calling allocator + `__cxa_throw`
                if deg >= 8
                    && callee_count >= 2
                    && insns.len() >= 14
                    && imms.contains(&1)
                    && a10_const == Some(4)
                    && has_callx
                    && insert_unique(&mut symbols, &mut used_names, addr, "operator_new")
                {
                    sdk_named_count += 1;
                    continue;
                }

                // D6: `std_string_dtor` / `std::string::_M_dispose`
                if insns.len() <= 16
                    && deg >= 8
                    && ((callee_count == 1 && has_addi_a2_8 && loads_a2_off.contains(&0))
                        || (callee_count == 2
                            && loads_a2_off.contains(&0)
                            && loads_a2_off.contains(&8)
                            && imms.contains(&1)))
                    && insert_unique(&mut symbols, &mut used_names, addr, "std_string_dtor")
                {
                    sdk_named_count += 1;
                    continue;
                }

                // D7: ESP-IDF NVS API wrappers loading `0x1107` (`ESP_ERR_NVS_INVALID_HANDLE`)
                if (imms.contains(&0x1107) || l32r_vals.contains(&0x1107)) && callee_count >= 2 {
                    let nvs_name = if loads_any_off.contains(&0x28) {
                        "nvs_commit"
                    } else if loads_any_off.contains(&0x34) {
                        "nvs_set_item"
                    } else if loads_any_off.contains(&0x38) {
                        "nvs_get_item"
                    } else if loads_any_off.contains(&0x30) {
                        "nvs_erase_key"
                    } else if loads_any_off.contains(&0x2c) {
                        "nvs_erase_all"
                    } else {
                        "nvs_api_op"
                    };
                    if let Some(cs) = callees_of
                        && cs.len() >= 3
                    {
                        *nvs_lock_acq_votes.entry(cs[0]).or_insert(0) += 1;
                        if let Some(&last_c) = cs.last() {
                            *nvs_lock_rel_votes.entry(last_c).or_insert(0) += 1;
                        }
                    }
                    if insert_unique(&mut symbols, &mut used_names, addr, nvs_name) {
                        sdk_named_count += 1;
                        continue;
                    }
                }

                // D8: LVGL v8/v9 high-frequency UI APIs (`lv_obj_add_flag`, `lv_obj_remove_flag`, `lv_label_set_text`)
                if deg >= 10
                    && loads_a2_off.contains(&0x24)
                    && stores_a2_off.contains(&0x24)
                    && has_extui_23
                {
                    let lv_name = if has_or && !has_xor {
                        Some("lv_obj_add_flag")
                    } else if has_xor && has_and {
                        Some("lv_obj_remove_flag")
                    } else {
                        None
                    };
                    if let Some(ln) = lv_name
                        && insert_unique(&mut symbols, &mut used_names, addr, ln)
                    {
                        sdk_named_count += 1;
                        continue;
                    }
                }
                if deg >= 8
                    && loads_a2_off.contains(&0x2c)
                    && stores_a2_off.contains(&0x2c)
                    && loads_a2_off.contains(&0x5c)
                    && insert_unique(&mut symbols, &mut used_names, addr, "lv_label_set_text")
                {
                    sdk_named_count += 1;
                    continue;
                }

                // D9: Tiny single-vtable dispatch thunk (`*(a2)` -> vtable -> `l32i slot` -> `callx*`)
                if insns.len() <= 10
                    && callee_count == 0
                    && has_callx
                    && loads_a2_off.contains(&0)
                    && deg >= 4
                {
                    if let Some(&slot_off) = loads_any_off.iter().find(|&&o| o > 0 && o <= 0x200 && (o & 3) == 0) {
                        let tname = format!("vcall_slot_{slot_off:02x}");
                        if insert_unique(&mut symbols, &mut used_names, addr, &tname) {
                            app_named_count += 1;
                            continue;
                        }
                    }
                }

                // D10: `std::unique_ptr::~unique_ptr` / null-checked single-call deleter (`if (*a2) dtor(*a2)`)
                if insns.len() <= 9
                    && callee_count == 1
                    && loads_a2_off.contains(&0)
                    && deg >= 4
                    && !has_addi_a2_8
                    && insert_unique(&mut symbols, &mut used_names, addr, "unique_ptr_dtor")
                {
                    app_named_count += 1;
                    continue;
                }
            }
        }

        // Resolve NVS lock acquire/release + `nvs_close` from D7 votes.
        let nvs_acq = nvs_lock_acq_votes
            .iter()
            .max_by_key(|(_, v)| **v)
            .filter(|(_, v)| **v >= 2)
            .map(|(&a, _)| a);
        let nvs_rel = nvs_lock_rel_votes
            .iter()
            .max_by_key(|(_, v)| **v)
            .filter(|(_, v)| **v >= 2)
            .map(|(&a, _)| a);
        if let Some(a) = nvs_acq
            && insert_unique(&mut symbols, &mut used_names, a, "nvs_lock_acquire")
        {
            sdk_named_count += 1;
        }
        if let Some(a) = nvs_rel
            && insert_unique(&mut symbols, &mut used_names, a, "nvs_lock_release")
        {
            sdk_named_count += 1;
        }
        if let (Some(acq), Some(rel)) = (nvs_acq, nvs_rel) {
            for (&addr, cs) in &func_calls {
                if !symbols.contains_key(&addr)
                    && cs.contains(&acq)
                    && cs.contains(&rel)
                    && in_degree.get(&addr).copied().unwrap_or(0) >= 5
                    && insert_unique(&mut symbols, &mut used_names, addr, "nvs_close")
                {
                    sdk_named_count += 1;
                    break;
                }
            }
        }

        // Resolve `cJSON_GetObjectItem` (a12=0) & `cJSON_GetObjectItemCaseSensitive` (a12=1)
        // when two 1-call wrappers delegate to the same `get_object_item` core reading `+0x20` (`item->string`).
        let mut by_core: BTreeMap<u64, Vec<(u64, i64)>> = BTreeMap::new();
        for (wrap, core, flag) in cjson_wrapper_candidates {
            by_core.entry(core).or_default().push((wrap, flag));
        }
        for (core, wraps) in by_core {
            let has_0 = wraps.iter().any(|(_, f)| *f == 0);
            let has_1 = wraps.iter().any(|(_, f)| *f == 1);
            if !(has_0 && has_1) {
                continue;
            }
            // Verify `core` reads offset `0x20` (`item->string`) and `0x0` (`item->next`) or `0x8` (`item->child`).
            let core_is_cjson = fn_byte_slices.get(&core).is_some_and(|&(s, e)| {
                let mut pos = 0usize;
                let mut reads_32 = false;
                let mut reads_0_or_8 = false;
                let slice = &esp_bytes[s..e];
                for _ in 0..48 {
                    let Some(ins) = crate::xtensa::decode::decode(&slice[pos..], core + pos as u64) else {
                        break;
                    };
                    let m = ins.mnemonic.trim_end_matches(".n");
                    if matches!(m, "l32i")
                        && let Some(crate::xtensa::Op::Imm(off)) = ins.operands().get(2)
                    {
                        if *off == 32 {
                            reads_32 = true;
                        } else if *off == 0 || *off == 8 {
                            reads_0_or_8 = true;
                        }
                    }
                    pos += usize::from(ins.len).max(1);
                    if pos >= slice.len() {
                        break;
                    }
                }
                reads_32 && reads_0_or_8
            });
            if core_is_cjson {
                let _ = insert_unique(&mut symbols, &mut used_names, core, "cJSON_get_object_item_impl");
                for (wrap, flag) in wraps {
                    let nm = if flag == 0 {
                        "cJSON_GetObjectItem"
                    } else {
                        "cJSON_GetObjectItemCaseSensitive"
                    };
                    if insert_unique(&mut symbols, &mut used_names, wrap, nm) {
                        sdk_named_count += 1;
                    }
                }
            }
        }

        // Resolve `cJSON_AddToObject` wrappers calling `cJSON_Delete` on failure (`callee_count == 3`).
        if let Some(del_va) = cjson_delete_va {
            for (&addr, cs) in &func_calls {
                if !symbols.contains_key(&addr)
                    && cs.len() == 3
                    && cs.contains(&del_va)
                    && in_degree.get(&addr).copied().unwrap_or(0) >= 3
                    && insert_unique(&mut symbols, &mut used_names, addr, "cJSON_AddItemToObject")
                {
                    sdk_named_count += 1;
                }
            }
        }
    }

    // Pass E: DROM C++ Vtable Recovery (`[0, rtti_or_0, fn_0, fn_1, ...]` where fn_i are valid functions)
    let mut vtables = Vec::new();
    for seg in &report.segments {
        if seg.executable || seg.data_len < 16 || seg.load_addr == 0 {
            continue;
        }
        let s_off = seg.file_offset;
        let e_off = s_off.saturating_add(seg.data_len as usize).min(esp_bytes.len());
        let data = &esp_bytes[s_off..e_off];
        let mut off = 8usize;
        while off + 8 <= data.len() && vtables.len() < 256 {
            let p0 = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
            let p1 = u32::from_le_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]]);
            if all_functions_set.contains(&u64::from(p0))
                && all_functions_set.contains(&u64::from(p1))
                && p0 != p1
            {
                // Verify Itanium vtable prefix: offset-to-top == 0 (or small negative) at `off - 8`
                let top_off = i32::from_le_bytes([
                    data[off - 8],
                    data[off - 7],
                    data[off - 6],
                    data[off - 5],
                ]);
                if (-4096..=0).contains(&top_off) {
                    let mut slots = vec![p0, p1];
                    let mut k = off + 8;
                    while k + 4 <= data.len() && slots.len() < 48 {
                        let pk = u32::from_le_bytes([data[k], data[k + 1], data[k + 2], data[k + 3]]);
                        if all_functions_set.contains(&u64::from(pk)) {
                            slots.push(pk);
                            k += 4;
                        } else {
                            break;
                        }
                    }
                    let vt_va = seg.load_addr.wrapping_add(off as u32);
                    // Derive class hint from any slot's DROM string tag or already-recovered symbol name.
                    let class_hint = slots
                        .iter()
                        .find_map(|&sl| {
                            func_strings.get(&u64::from(sl)).and_then(|strs| {
                                strs.iter()
                                    .find(|s| is_c_ident_str(s.trim()) && s.len() >= 3 && s.len() <= 32)
                                    .cloned()
                            })
                        })
                        .or_else(|| {
                            slots.iter().find_map(|&sl| {
                                symbols
                                    .get(&u64::from(sl))
                                    .and_then(|nm| nm.split('_').next())
                                    .filter(|p| p.len() >= 3 && !p.starts_with("sub") && !p.starts_with("fn"))
                                    .map(str::to_owned)
                            })
                        });
                    let prefix = class_hint
                        .as_deref()
                        .map(|c| sanitize_ident(c, 22))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("Class_{vt_va:08x}"));
                    for (si, &sl_va) in slots.iter().enumerate() {
                        let sl64 = u64::from(sl_va);
                        if !symbols.contains_key(&sl64) {
                            let sname = format!("{prefix}_vslot_{si}");
                            if insert_unique(&mut symbols, &mut used_names, sl64, &sname) {
                                app_named_count += 1;
                            }
                        }
                    }
                    vtables.push(RecoveredVtable {
                        address: vt_va,
                        address_hex: format!("0x{vt_va:08x}"),
                        class_hint,
                        slots,
                    });
                    off = k;
                    continue;
                }
            }
            off += 4;
        }
    }

    // Pass C (v2): 4-round Callee Propagation AFTER Pass D & Pass E so every newly discovered
    // `cJSON_*`, `esp_log*`, `nvs_*`, `lv_*`, `operator_new`, `__cxa_*`, `std_string_*`, and
    // vtable class propagates cleanly across all wrapper functions.
    for _pass in 0..4 {
        let snapshot = symbols.clone();
        let mut changed = false;
        for (&addr, callees) in &func_calls {
            if symbols.contains_key(&addr) {
                continue;
            }
            let deg = in_degree.get(&addr).copied().unwrap_or(0);
            if deg < 1 {
                continue;
            }
            let callee_names: Vec<&str> = callees
                .iter()
                .filter_map(|c| snapshot.get(c).map(String::as_str))
                .collect();
            if callee_names.is_empty() {
                continue;
            }
            let inferred = if callee_names
                .iter()
                .any(|n| n.starts_with("std_string_") || n.contains("basic_string"))
            {
                Some("std_string_op")
            } else if callee_names.iter().any(|n| n.starts_with("cJSON_")) {
                Some("cjson_helper")
            } else if callee_names.iter().any(|n| n.starts_with("nvs_")) {
                Some("nvs_helper")
            } else if callee_names.iter().any(|n| n.starts_with("lv_")) {
                Some("lvgl_ui_helper")
            } else if callee_names.iter().any(|n| n.starts_with("httpd_")) {
                Some("httpd_helper")
            } else if callee_names.iter().any(|n| n.starts_with("ledc_") || n.starts_with("gpio_")) {
                Some("gpio_pwm_helper")
            } else if callee_names.iter().any(|n| n == &"esp_log_write" || n == &"esp_log") {
                Some("esp_log_helper")
            } else if callee_names
                .iter()
                .any(|n| n.starts_with("xQueue") || n.starts_with("xSemaphore") || n.starts_with("xTask") || n.starts_with("vTask"))
            {
                Some("freertos_helper")
            } else if callee_names.contains(&"operator_new") || callee_names.contains(&"__cxa_throw") {
                Some("cpp_alloc_helper")
            } else if callee_names.contains(&"strcmp") || callee_names.contains(&"strncmp") {
                Some("str_compare_helper")
            } else if callee_names.contains(&"memcpy") && callee_names.contains(&"strlen") {
                Some("str_copy_helper")
            } else if callee_names.contains(&"memcpy") || callee_names.contains(&"memmove") {
                Some("mem_copy_helper")
            } else if callee_names.contains(&"memset") || callee_names.contains(&"bzero") {
                Some("mem_zero_helper")
            } else if deg >= 2 && callee_names.len() == 1 && !callee_names[0].starts_with("vcall_") {
                // Single-callee delegator thunk -> inherit dominant module prefix
                callee_names[0]
                    .split('_')
                    .next()
                    .filter(|p| p.len() >= 3 && !matches!(*p, "sub" | "fn" | "loc" | "Class"))
            } else {
                None
            };
            if let Some(base) = inferred {
                let target_name = if base.ends_with("_helper") || base.ends_with("_op") {
                    base.to_owned()
                } else {
                    format!("{base}_wrap")
                };
                if insert_unique(&mut symbols, &mut used_names, addr, &target_name) {
                    sdk_named_count += 1;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Pass F: Caller-Dominated Module Helper Naming (reverse call-graph propagation).
    // If an unnamed internal helper is called exclusively (or >= 60% of named callers) from
    // one clear module/class prefix (e.g. `AudioService`, `Application`, `McpServer`, `Wifi`),
    // assign `<Module>_helper_<hex6>` so internal module helpers are immediately traceable.
    let mut callers_of: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for (&caller, callees) in &func_calls {
        for &callee in callees {
            callers_of.entry(callee).or_default().push(caller);
        }
    }
    for _pass in 0..2 {
        let snapshot = symbols.clone();
        let mut changed = false;
        for (&callee, callers) in &callers_of {
            if symbols.contains_key(&callee) {
                continue;
            }
            let mut prefix_votes: BTreeMap<String, usize> = BTreeMap::new();
            let mut named_callers = 0usize;
            for c in callers {
                let Some(cname) = snapshot.get(c) else {
                    continue;
                };
                named_callers += 1;
                let pref = cname.split('_').next().unwrap_or("");
                if pref.len() >= 3
                    && pref.len() <= 24
                    && !matches!(
                        pref,
                        "sub" | "fn" | "loc" | "Class" | "vcall" | "mem" | "str" | "cpp" | "unique"
                    )
                {
                    *prefix_votes.entry(pref.to_owned()).or_insert(0) += 1;
                }
            }
            if named_callers == 0 {
                continue;
            }
            if let Some((best_pref, best_votes)) = prefix_votes.into_iter().max_by_key(|(_, v)| *v)
                && best_votes * 5 >= named_callers * 3
            {
                let hname = format!("{best_pref}_helper");
                if insert_unique(&mut symbols, &mut used_names, callee, &hname) {
                    app_named_count += 1;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    EspSymbolRecovery {
        symbols,
        func_strings,
        func_calls,
        all_functions: all_functions_set.into_iter().collect(),
        vtables,
        rom_symbol_count,
        sdk_named_count,
        app_named_count,
    }
}

// ============================================================================
// 3. Native Rust `g_42xxxxxx` Literal Inliner & `std::string` SSO Folder
// ============================================================================

fn escape_c_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars().take(110) {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    if s.chars().count() > 110 {
        out.push_str("...");
    }
    out.push('"');
    out
}

/// Parse an 8-digit hex address immediately after `prefix` at `idx` in `src`.
fn parse_hex8_at(bytes: &[u8], idx: usize) -> Option<u32> {
    let slice = bytes.get(idx..idx + 8)?;
    let s = std::str::from_utf8(slice).ok()?;
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // Ensure not followed by another hex digit or identifier char
    if let Some(&next) = bytes.get(idx + 8)
        && (next.is_ascii_alphanumeric() || next == b'_')
    {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

/// Rewrite decompiled Xtensa C/C++ pseudocode natively in Rust:
/// 1. `(*g_42xxxxxx)(` -> `<resolved_symbol>(` (resolving `-mlongcalls` literal slots!)
/// 2. `fn_42xxxxxx(` / `sub_42xxxxxx(` / `0x4000xxxx(` -> `<resolved_symbol>(`
/// 3. `g_42xxxxxx` -> `"DROM string"` / `0x600xxxxx` (for SVD annotation) / `&symbol_name`
/// 4. Fold GCC Xtensa `std::string` SSO empty-init sequences into clean 1-line statements.
pub fn polish_xtensa_c_source(
    raw_c: &str,
    mem: Option<&EspMemoryMap<'_>>,
    symbols: &BTreeMap<u64, String>,
) -> (String, usize) {
    let mut resolved_replacements = 0usize;
    let b = raw_c.as_bytes();
    let mut out = String::with_capacity(raw_c.len() + 256);
    let mut i = 0usize;

    while i < b.len() {
        // Pattern 0A: `(**(uint32_t*)0xXXXXXXXX)(` -> readable-text indirect literal-pool call!
        if b[i..].starts_with(b"(**(uint32_t*)0x")
            && let Some(lit_va) = parse_hex8_at(b, i + 16)
            && b.get(i + 24..i + 26) == Some(b")(")
        {
            if let Some(val) = mem.and_then(|m| m.read_u32(lit_va)) {
                if let Some(sym) = symbols.get(&u64::from(val)) {
                    out.push_str(sym);
                    out.push('(');
                    resolved_replacements += 1;
                    i += 26;
                    continue;
                } else if (0x4000_0000..=0x43FF_FFFF).contains(&val) {
                    let _ = write!(out, "fn_{val:08x}(");
                    resolved_replacements += 1;
                    i += 26;
                    continue;
                }
            }
        }

        // Pattern 0B: `*(uint32_t*)0xXXXXXXXX` -> direct literal-pool DROM string / symbol / MMIO!
        if b[i..].starts_with(b"*(uint32_t*)0x")
            && (i == 0 || b[i - 1] != b'*')
            && let Some(lit_va) = parse_hex8_at(b, i + 14)
            && let Some(m) = mem
            && let Some(val) = m.read_u32(lit_va)
        {
            if let Some(s) = m.read_cstr(val, 120)
                && s.chars().any(|c| c.is_ascii_graphic())
            {
                out.push_str(&escape_c_string(&s));
                resolved_replacements += 1;
                i += 22;
                continue;
            }
            if let Some(sym) = symbols.get(&u64::from(val)) {
                out.push_str(sym);
                resolved_replacements += 1;
                i += 22;
                continue;
            }
            if (0x6000_0000..=0x600F_FFFF).contains(&val)
                || (0x3FF0_0000..=0x3FFF_FFFF).contains(&val)
            {
                let _ = write!(out, "(volatile uint32_t*)0x{val:08x}");
                resolved_replacements += 1;
                i += 22;
                continue;
            }
        }

        // Pattern 1: `(*g_XXXXXXXX)(` -> resolved indirect literal-pool call!
        if b[i..].starts_with(b"(*g_")
            && let Some(lit_va) = parse_hex8_at(b, i + 4)
            && b.get(i + 12..i + 14) == Some(b")(")
        {
            if let Some(val) = mem.and_then(|m| m.read_u32(lit_va)) {
                if let Some(sym) = symbols.get(&u64::from(val)) {
                    out.push_str(sym);
                    out.push('(');
                    resolved_replacements += 1;
                    i += 14;
                    continue;
                } else if (0x4000_0000..=0x43FF_FFFF).contains(&val) {
                    let _ = write!(out, "fn_{val:08x}(");
                    i += 14;
                    continue;
                }
            }
        }

        // Pattern 2: `0x4000xxxx(` or `0x42xxxxxx(` direct hex ROM/flash call
        if b[i..].starts_with(b"0x4")
            && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
            && let Some(va) = parse_hex8_at(b, i + 2)
            && b.get(i + 10) == Some(&b'(')
            && let Some(sym) = symbols.get(&u64::from(va))
        {
            out.push_str(sym);
            out.push('(');
            resolved_replacements += 1;
            i += 11;
            continue;
        }

        // Pattern 3: `fn_XXXXXXXX(` or `sub_XXXXXXXX(`
        if (b[i..].starts_with(b"fn_") || b[i..].starts_with(b"sub_"))
            && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
        {
            let pref_len = if b[i] == b'f' { 3 } else { 4 };
            if let Some(va) = parse_hex8_at(b, i + pref_len)
                && let Some(sym) = symbols.get(&u64::from(va))
            {
                out.push_str(sym);
                resolved_replacements += 1;
                i += pref_len + 8;
                continue;
            }
        }

        // Pattern 4: `g_XXXXXXXX` literal pool address -> inline DROM string, MMIO, or symbol
        if b[i..].starts_with(b"g_")
            && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
            && let Some(lit_va) = parse_hex8_at(b, i + 2)
            && let Some(m) = mem
            && let Some(val) = m.read_u32(lit_va)
        {
            if let Some(s) = m.read_cstr(val, 120)
                && s.chars().any(|c| c.is_ascii_graphic())
            {
                out.push_str(&escape_c_string(&s));
                resolved_replacements += 1;
                i += 10;
                continue;
            }
            if let Some(sym) = symbols.get(&u64::from(val)) {
                out.push_str(sym);
                resolved_replacements += 1;
                i += 10;
                continue;
            }
            // Expose ESP32 / ESP32-S3 MMIO peripheral addresses so CMSIS-SVD annotator names them!
            if (0x6000_0000..=0x600F_FFFF).contains(&val)
                || (0x3FF0_0000..=0x3FFF_FFFF).contains(&val)
            {
                let _ = write!(out, "(volatile uint32_t*)0x{val:08x}");
                resolved_replacements += 1;
                i += 10;
                continue;
            }
        }

        // Advance one UTF-8 character safely
        if let Some(ch) = raw_c[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    let folded = fold_xtensa_std_string_sso(&out);
    (folded, resolved_replacements)
}

/// Fold 3-line GCC Xtensa `std::string` SSO empty-constructor sequences:
///   `*(uint32_t*)(BASE + 0xA) = BASE + 0x(A+8);`
///   `*(uint32_t*)(BASE + 0x(A+4)) = 0;`
///   `*(uint8_t*)(BASE + 0x(A+8)) = 0;`
/// into a clean single-line `std_string_init_sso(BASE + 0xA);` comment/call.
fn fold_xtensa_std_string_sso(src: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::with_capacity(lines.len());
    let mut idx = 0usize;
    while idx < lines.len() {
        if idx + 2 < lines.len() {
            let l0 = lines[idx].trim();
            let l1 = lines[idx + 1].trim();
            let l2 = lines[idx + 2].trim();
            if let Some((indent, expr)) = match_sso_triple(lines[idx], l0, l1, l2) {
                out.push(format!("{indent}std_string_init_sso({expr}); /* SSO empty string */"));
                idx += 3;
                continue;
            }
        }
        out.push(lines[idx].to_owned());
        idx += 1;
    }
    let mut joined = out.join("\n");
    if src.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn parse_u32_mem_write(line: &str, ty: &str) -> Option<(String, String)> {
    let prefix = format!("*({ty}*)(");
    let rest = line.strip_prefix(&prefix)?;
    let (lhs, rhs) = rest.split_once(") = ")?;
    let rhs = rhs.strip_suffix(';')?.trim();
    Some((lhs.trim().to_owned(), rhs.to_owned()))
}

fn split_base_offset(expr: &str) -> Option<(&str, i64)> {
    if let Some((b, o)) = expr.rsplit_once(" + ") {
        let val = parse_c_int(o.trim())?;
        return Some((b.trim(), val));
    }
    if let Some((b, o)) = expr.rsplit_once(" - ") {
        let val = parse_c_int(o.trim())?;
        return Some((b.trim(), -val));
    }
    Some((expr.trim(), 0))
}

fn parse_c_int(s: &str) -> Option<i64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<i64>().ok()
    }
}

fn match_sso_triple<'a>(
    raw_l0: &'a str,
    l0: &str,
    l1: &str,
    l2: &str,
) -> Option<(&'a str, String)> {
    let (lhs0, rhs0) = parse_u32_mem_write(l0, "uint32_t")?;
    let (lhs1, rhs1) = parse_u32_mem_write(l1, "uint32_t")?;
    let (lhs2, rhs2) = parse_u32_mem_write(l2, "uint8_t")?;
    if rhs1 != "0" || rhs2 != "0" {
        return None;
    }
    let (b0, o0) = split_base_offset(&lhs0)?;
    let (rb0, ro0) = split_base_offset(&rhs0)?;
    let (b1, o1) = split_base_offset(&lhs1)?;
    let (b2, o2) = split_base_offset(&lhs2)?;
    if b0 == rb0 && b0 == b1 && b0 == b2 && ro0 == o0 + 8 && o1 == o0 + 4 && o2 == o0 + 8 {
        let indent_len = raw_l0.len() - raw_l0.trim_start().len();
        return Some((&raw_l0[..indent_len], lhs0));
    }
    None
}

// ============================================================================
// 4. Embedded Web UI & HTTP Route Extractor (`--extract-web-ui`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedWebUiPage {
    pub filename: String,
    pub offset_hex: String,
    pub encoding: String,
    pub bytes: usize,
    pub title: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebUiExtractReport {
    pub pages_extracted: Vec<ExtractedWebUiPage>,
    pub http_routes: Vec<String>,
    pub written_files: Vec<String>,
}

fn extract_html_title(html: &str) -> Option<String> {
    let low = html.to_ascii_lowercase();
    let s = low.find("<title>")? + 7;
    let e = low[s..].find("</title>")? + s;
    let title = html.get(s..e)?.trim();
    if title.is_empty() {
        None
    } else {
        Some(title.chars().take(80).collect())
    }
}

/// Extract uncompressed and GZIP-compressed embedded HTML/JS pages and HTTP REST routes
/// directly from firmware bytes into `<out_dir>/web_ui/`.
pub fn extract_embedded_web_uis(
    bytes: &[u8],
    out_dir: Option<&Path>,
) -> Result<WebUiExtractReport> {
    let mut pages = Vec::new();
    let mut written_files = Vec::new();
    let mut seen_hashes = BTreeSet::new();
    let mut page_idx = 0usize;

    let web_dir = out_dir.map(|d| d.join("web_ui"));
    if let Some(ref wd) = web_dir {
        fs::create_dir_all(wd)?;
    }

    // 1. Scan raw HTML documents (`<!DOCTYPE html` / `<html` ... `</html>`)
    let mut pos = 0usize;
    while pos + 32 < bytes.len() && pages.len() < 32 {
        let is_doctype = bytes[pos..].len() >= 14
            && bytes[pos..pos + 14].eq_ignore_ascii_case(b"<!doctype html");
        let is_html = bytes[pos..].len() >= 6
            && (bytes[pos..pos + 6].eq_ignore_ascii_case(b"<html ")
                || bytes[pos..pos + 6].eq_ignore_ascii_case(b"<html>"));
        if is_doctype || is_html {
            let max_end = (pos + 256 * 1024).min(bytes.len());
            let window = &bytes[pos..max_end];
            if let Some(end_rel) = window
                .windows(7)
                .position(|w| w.eq_ignore_ascii_case(b"</html>"))
            {
                let html_bytes = &window[..end_rel + 7];
                if html_bytes.len() >= 128
                    && let Ok(html) = std::str::from_utf8(html_bytes)
                    && seen_hashes.insert((html.len(), html.as_bytes()[..32].to_vec()))
                {
                    page_idx += 1;
                    let fname = format!("page_{page_idx:02}_raw.html");
                    let title = extract_html_title(html);
                    if let Some(ref wd) = web_dir {
                        let p = wd.join(&fname);
                        fs::write(&p, html_bytes)?;
                        written_files.push(p.display().to_string());
                    }
                    pages.push(ExtractedWebUiPage {
                        filename: fname,
                        offset_hex: format!("0x{pos:x}"),
                        encoding: "raw_html".to_owned(),
                        bytes: html_bytes.len(),
                        title,
                    });
                    pos += html_bytes.len();
                    continue;
                }
            }
        }
        // 2. Scan GZIP-compressed HTML/JS/CSS (`1F 8B 08`)
        if bytes[pos] == 0x1F && bytes[pos + 1] == 0x8B && bytes[pos + 2] == 0x08 {
            let max_gz = (pos + 128 * 1024).min(bytes.len());
            let mut dec = GzDecoder::new(&bytes[pos..max_gz]);
            let mut buf = Vec::new();
            let mut limited = dec.by_ref().take(512 * 1024);
            if limited.read_to_end(&mut buf).is_ok()
                && buf.len() >= 128
                && let Ok(txt) = std::str::from_utf8(&buf)
            {
                let low = txt[..txt.len().min(512)].to_ascii_lowercase();
                if low.contains("<!doctype html") || low.contains("<html") {
                    if seen_hashes.insert((buf.len(), buf[..32].to_vec())) {
                        page_idx += 1;
                        let fname = format!("page_{page_idx:02}_gzip.html");
                        let title = extract_html_title(txt);
                        if let Some(ref wd) = web_dir {
                            let p = wd.join(&fname);
                            fs::write(&p, &buf)?;
                            written_files.push(p.display().to_string());
                        }
                        pages.push(ExtractedWebUiPage {
                            filename: fname,
                            offset_hex: format!("0x{pos:x}"),
                            encoding: "gzip_html".to_owned(),
                            bytes: buf.len(),
                            title,
                        });
                    }
                    pos += 32;
                    continue;
                }
            }
        }
        pos += 1;
    }

    // 3. Collect clean HTTP REST routes (`/api/...`, `/save`, `/scan`, `/status`, `/ota`, `/servo`, `/stream`...)
    let mut routes = BTreeSet::new();
    let mut i = 0usize;
    let cap = bytes.len().min(16 * 1024 * 1024);
    while i < cap && routes.len() < 128 {
        if bytes[i] == b'/' && (i == 0 || bytes[i - 1] == 0 || bytes[i - 1] == b'"') {
            let s = i;
            while i < cap
                && i - s < 64
                && (bytes[i].is_ascii_alphanumeric()
                    || matches!(bytes[i], b'/' | b'_' | b'-' | b'.' | b'*'))
            {
                i += 1;
            }
            if i - s >= 2
                && (i >= cap || bytes[i] == 0 || bytes[i] == b'"' || bytes[i] == b'?')
                && let Ok(r) = std::str::from_utf8(&bytes[s..i])
            {
                let is_route = r.starts_with("/api/")
                    || matches!(
                        r,
                        "/save"
                            | "/scan"
                            | "/status"
                            | "/config"
                            | "/reboot"
                            | "/reset"
                            | "/ota"
                            | "/upload"
                            | "/stream"
                            | "/capture"
                            | "/control"
                            | "/servo"
                            | "/calibrate"
                            | "/submit"
                            | "/done"
                            | "/advanced"
                            | "/json/state"
                            | "/json/info"
                    );
                if is_route {
                    routes.insert(r.to_owned());
                }
            }
        } else {
            i += 1;
        }
    }

    let report = WebUiExtractReport {
        pages_extracted: pages,
        http_routes: routes.into_iter().collect(),
        written_files: written_files.clone(),
    };
    if let Some(ref wd) = web_dir {
        let mp = wd.join("web_ui_manifest.json");
        fs::write(&mp, serde_json::to_string_pretty(&report)?)?;
        let mut out = report;
        out.written_files.push(mp.display().to_string());
        return Ok(out);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_xtensa_std_string_sso_and_replaces_rom_calls() {
        let mut syms = BTreeMap::new();
        syms.insert(0x4000_11E8, "memset".to_owned());
        syms.insert(0x4201_2340, "nvs_open".to_owned());
        let raw = "\
    0x400011e8(v1, 0, 16);
    fn_42012340(v2, v3);
    *(uint32_t*)(xt_a2 + 0x14) = xt_a2 + 0x1c;
    *(uint32_t*)(xt_a2 + 0x18) = 0;
    *(uint8_t*)(xt_a2 + 0x1c) = 0;
";
        let (polished, hits) = polish_xtensa_c_source(raw, None, &syms);
        assert!(hits >= 2);
        assert!(polished.contains("memset(v1, 0, 16);"), "{polished}");
        assert!(polished.contains("nvs_open(v2, v3);"), "{polished}");
        assert!(
            polished.contains("std_string_init_sso(xt_a2 + 0x14);"),
            "{polished}"
        );
    }
}

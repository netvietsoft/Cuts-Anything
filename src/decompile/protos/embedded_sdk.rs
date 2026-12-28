//! Embedded SDK, RTOS, JSON, GUI & HAL Function Prototype & Struct Layout Database (`P5`).
//!
//! Pure static tables covering ESP-IDF, FreeRTOS, cJSON, LVGL, STM32 HAL, mbedTLS, lwIP,
//! and Newlib/POSIX — used by whole-binary interprocedural type & struct propagation
//! (`src/decompile/interproc_types.rs`) and MCU reconstruction (`src/mcu_reconstruct.rs`).
//!
//! 100% safe Rust (`unsafe_code = "deny"`), zero external crates.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedProto {
    pub name: &'static str,
    pub library: &'static str,
    pub return_type: &'static str,
    pub params: &'static [(&'static str, &'static str)],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdkStructField {
    pub struct_name: &'static str,
    pub offset_32: u32,
    pub offset_64: u32,
    pub field_name: &'static str,
    pub field_type: &'static str,
}

/// Known struct member layouts for high-frequency embedded & C++ SDK objects.
pub const SDK_STRUCT_FIELDS: &[SdkStructField] = &[
    // cJSON (DaveGamble/cJSON — ubiquitous across ESP-IDF / Xiaozhi / IoT JSON RPC)
    SdkStructField { struct_name: "cJSON", offset_32: 0x00, offset_64: 0x00, field_name: "next", field_type: "cJSON*" },
    SdkStructField { struct_name: "cJSON", offset_32: 0x04, offset_64: 0x08, field_name: "prev", field_type: "cJSON*" },
    SdkStructField { struct_name: "cJSON", offset_32: 0x08, offset_64: 0x10, field_name: "child", field_type: "cJSON*" },
    SdkStructField { struct_name: "cJSON", offset_32: 0x0c, offset_64: 0x18, field_name: "type", field_type: "int" },
    SdkStructField { struct_name: "cJSON", offset_32: 0x10, offset_64: 0x20, field_name: "valuestring", field_type: "char*" },
    SdkStructField { struct_name: "cJSON", offset_32: 0x14, offset_64: 0x28, field_name: "valueint", field_type: "int" },
    SdkStructField { struct_name: "cJSON", offset_32: 0x18, offset_64: 0x30, field_name: "valuedouble", field_type: "double" },
    SdkStructField { struct_name: "cJSON", offset_32: 0x20, offset_64: 0x38, field_name: "string", field_type: "char*" },

    // GCC libstdc++ std::__cxx11::basic_string<char> (SSO layout)
    SdkStructField { struct_name: "std::string", offset_32: 0x00, offset_64: 0x00, field_name: "_M_p", field_type: "char*" },
    SdkStructField { struct_name: "std::string", offset_32: 0x04, offset_64: 0x08, field_name: "_M_string_length", field_type: "size_t" },
    SdkStructField { struct_name: "std::string", offset_32: 0x08, offset_64: 0x10, field_name: "_M_local_buf", field_type: "char[16]" },

    // ESP-IDF httpd_req_t
    SdkStructField { struct_name: "httpd_req_t", offset_32: 0x00, offset_64: 0x00, field_name: "handle", field_type: "httpd_handle_t" },
    SdkStructField { struct_name: "httpd_req_t", offset_32: 0x04, offset_64: 0x08, field_name: "method", field_type: "int" },
    SdkStructField { struct_name: "httpd_req_t", offset_32: 0x08, offset_64: 0x10, field_name: "uri", field_type: "char[513]" },
    SdkStructField { struct_name: "httpd_req_t", offset_32: 0x20c, offset_64: 0x218, field_name: "content_len", field_type: "size_t" },
    SdkStructField { struct_name: "httpd_req_t", offset_32: 0x210, offset_64: 0x220, field_name: "aux", field_type: "void*" },
    SdkStructField { struct_name: "httpd_req_t", offset_32: 0x214, offset_64: 0x228, field_name: "user_ctx", field_type: "void*" },

    // ESP-IDF ledc_channel_config_t
    SdkStructField { struct_name: "ledc_channel_config_t", offset_32: 0x00, offset_64: 0x00, field_name: "gpio_num", field_type: "int" },
    SdkStructField { struct_name: "ledc_channel_config_t", offset_32: 0x04, offset_64: 0x04, field_name: "speed_mode", field_type: "int" },
    SdkStructField { struct_name: "ledc_channel_config_t", offset_32: 0x08, offset_64: 0x08, field_name: "channel", field_type: "int" },
    SdkStructField { struct_name: "ledc_channel_config_t", offset_32: 0x0c, offset_64: 0x0c, field_name: "intr_type", field_type: "int" },
    SdkStructField { struct_name: "ledc_channel_config_t", offset_32: 0x10, offset_64: 0x10, field_name: "timer_sel", field_type: "int" },
    SdkStructField { struct_name: "ledc_channel_config_t", offset_32: 0x14, offset_64: 0x14, field_name: "duty", field_type: "uint32_t" },
    SdkStructField { struct_name: "ledc_channel_config_t", offset_32: 0x18, offset_64: 0x18, field_name: "hpoint", field_type: "int" },

    // ESP-IDF gpio_config_t
    SdkStructField { struct_name: "gpio_config_t", offset_32: 0x00, offset_64: 0x00, field_name: "pin_bit_mask", field_type: "uint64_t" },
    SdkStructField { struct_name: "gpio_config_t", offset_32: 0x08, offset_64: 0x08, field_name: "mode", field_type: "int" },
    SdkStructField { struct_name: "gpio_config_t", offset_32: 0x0c, offset_64: 0x0c, field_name: "pull_up_en", field_type: "int" },
    SdkStructField { struct_name: "gpio_config_t", offset_32: 0x10, offset_64: 0x10, field_name: "pull_down_en", field_type: "int" },
    SdkStructField { struct_name: "gpio_config_t", offset_32: 0x14, offset_64: 0x14, field_name: "intr_type", field_type: "int" },

    // ESP-IDF esp_timer_create_args_t
    SdkStructField { struct_name: "esp_timer_create_args_t", offset_32: 0x00, offset_64: 0x00, field_name: "callback", field_type: "esp_timer_cb_t" },
    SdkStructField { struct_name: "esp_timer_create_args_t", offset_32: 0x04, offset_64: 0x08, field_name: "arg", field_type: "void*" },
    SdkStructField { struct_name: "esp_timer_create_args_t", offset_32: 0x08, offset_64: 0x10, field_name: "dispatch_method", field_type: "int" },
    SdkStructField { struct_name: "esp_timer_create_args_t", offset_32: 0x0c, offset_64: 0x18, field_name: "name", field_type: "const char*" },
];

/// Comprehensive embedded SDK prototype table (cJSON, ESP-IDF, FreeRTOS, LVGL, STM32 HAL, mbedTLS, lwIP, libc).
pub const EMBEDDED_PROTOS: &[EmbeddedProto] = &[
    // --- cJSON ---
    EmbeddedProto { name: "cJSON_Parse", library: "cJSON", return_type: "cJSON*", params: &[("const char*", "value")] },
    EmbeddedProto { name: "cJSON_ParseWithLength", library: "cJSON", return_type: "cJSON*", params: &[("const char*", "value"), ("size_t", "buffer_length")] },
    EmbeddedProto { name: "cJSON_Print", library: "cJSON", return_type: "char*", params: &[("const cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_PrintUnformatted", library: "cJSON", return_type: "char*", params: &[("const cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_Delete", library: "cJSON", return_type: "void", params: &[("cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_GetObjectItem", library: "cJSON", return_type: "cJSON*", params: &[("const cJSON*", "object"), ("const char*", "string")] },
    EmbeddedProto { name: "cJSON_GetObjectItemCaseSensitive", library: "cJSON", return_type: "cJSON*", params: &[("const cJSON*", "object"), ("const char*", "string")] },
    EmbeddedProto { name: "cJSON_GetArrayItem", library: "cJSON", return_type: "cJSON*", params: &[("const cJSON*", "array"), ("int", "index")] },
    EmbeddedProto { name: "cJSON_GetArraySize", library: "cJSON", return_type: "int", params: &[("const cJSON*", "array")] },
    EmbeddedProto { name: "cJSON_HasObjectItem", library: "cJSON", return_type: "bool", params: &[("const cJSON*", "object"), ("const char*", "string")] },
    EmbeddedProto { name: "cJSON_IsNumber", library: "cJSON", return_type: "bool", params: &[("const cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_IsString", library: "cJSON", return_type: "bool", params: &[("const cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_IsBool", library: "cJSON", return_type: "bool", params: &[("const cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_IsTrue", library: "cJSON", return_type: "bool", params: &[("const cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_IsFalse", library: "cJSON", return_type: "bool", params: &[("const cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_IsNull", library: "cJSON", return_type: "bool", params: &[("const cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_IsArray", library: "cJSON", return_type: "bool", params: &[("const cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_IsObject", library: "cJSON", return_type: "bool", params: &[("const cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_GetStringValue", library: "cJSON", return_type: "char*", params: &[("const cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_GetNumberValue", library: "cJSON", return_type: "double", params: &[("const cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_CreateObject", library: "cJSON", return_type: "cJSON*", params: &[] },
    EmbeddedProto { name: "cJSON_CreateArray", library: "cJSON", return_type: "cJSON*", params: &[] },
    EmbeddedProto { name: "cJSON_CreateString", library: "cJSON", return_type: "cJSON*", params: &[("const char*", "string")] },
    EmbeddedProto { name: "cJSON_CreateNumber", library: "cJSON", return_type: "cJSON*", params: &[("double", "num")] },
    EmbeddedProto { name: "cJSON_CreateBool", library: "cJSON", return_type: "cJSON*", params: &[("bool", "boolean")] },
    EmbeddedProto { name: "cJSON_AddItemToObject", library: "cJSON", return_type: "bool", params: &[("cJSON*", "object"), ("const char*", "string"), ("cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_AddItemToArray", library: "cJSON", return_type: "bool", params: &[("cJSON*", "array"), ("cJSON*", "item")] },
    EmbeddedProto { name: "cJSON_AddStringToObject", library: "cJSON", return_type: "cJSON*", params: &[("cJSON*", "object"), ("const char*", "name"), ("const char*", "string")] },
    EmbeddedProto { name: "cJSON_AddNumberToObject", library: "cJSON", return_type: "cJSON*", params: &[("cJSON*", "object"), ("const char*", "name"), ("double", "number")] },
    EmbeddedProto { name: "cJSON_AddBoolToObject", library: "cJSON", return_type: "cJSON*", params: &[("cJSON*", "object"), ("const char*", "name"), ("bool", "boolean")] },

    // --- ESP-IDF Core / Logging / System / Timers ---
    EmbeddedProto { name: "esp_log_write", library: "esp_idf", return_type: "void", params: &[("int", "level"), ("const char*", "tag"), ("const char*", "fmt")] },
    EmbeddedProto { name: "esp_log_writev", library: "esp_idf", return_type: "void", params: &[("int", "level"), ("const char*", "tag"), ("const char*", "fmt")] },
    EmbeddedProto { name: "esp_log_timestamp", library: "esp_idf", return_type: "uint32_t", params: &[] },
    EmbeddedProto { name: "esp_err_to_name", library: "esp_idf", return_type: "const char*", params: &[("esp_err_t", "code")] },
    EmbeddedProto { name: "esp_restart", library: "esp_idf", return_type: "void", params: &[] },
    EmbeddedProto { name: "esp_random", library: "esp_idf", return_type: "uint32_t", params: &[] },
    EmbeddedProto { name: "esp_fill_random", library: "esp_idf", return_type: "void", params: &[("void*", "buf"), ("size_t", "len")] },
    EmbeddedProto { name: "esp_timer_get_time", library: "esp_idf", return_type: "int64_t", params: &[] },
    EmbeddedProto { name: "esp_timer_create", library: "esp_idf", return_type: "esp_err_t", params: &[("const esp_timer_create_args_t*", "create_args"), ("esp_timer_handle_t*", "out_handle")] },
    EmbeddedProto { name: "esp_timer_start_once", library: "esp_idf", return_type: "esp_err_t", params: &[("esp_timer_handle_t", "timer"), ("uint64_t", "timeout_us")] },
    EmbeddedProto { name: "esp_timer_start_periodic", library: "esp_idf", return_type: "esp_err_t", params: &[("esp_timer_handle_t", "timer"), ("uint64_t", "period_us")] },
    EmbeddedProto { name: "esp_timer_stop", library: "esp_idf", return_type: "esp_err_t", params: &[("esp_timer_handle_t", "timer")] },
    EmbeddedProto { name: "esp_timer_delete", library: "esp_idf", return_type: "esp_err_t", params: &[("esp_timer_handle_t", "timer")] },
    EmbeddedProto { name: "esp_heap_caps_malloc", library: "esp_idf", return_type: "void*", params: &[("size_t", "size"), ("uint32_t", "caps")] },
    EmbeddedProto { name: "esp_heap_caps_calloc", library: "esp_idf", return_type: "void*", params: &[("size_t", "n"), ("size_t", "size"), ("uint32_t", "caps")] },
    EmbeddedProto { name: "esp_heap_caps_free", library: "esp_idf", return_type: "void", params: &[("void*", "ptr")] },
    EmbeddedProto { name: "esp_get_free_heap_size", library: "esp_idf", return_type: "uint32_t", params: &[] },

    // --- ESP-IDF NVS ---
    EmbeddedProto { name: "nvs_flash_init", library: "esp_idf", return_type: "esp_err_t", params: &[] },
    EmbeddedProto { name: "nvs_open", library: "esp_idf", return_type: "esp_err_t", params: &[("const char*", "namespace_name"), ("int", "open_mode"), ("nvs_handle_t*", "out_handle")] },
    EmbeddedProto { name: "nvs_close", library: "esp_idf", return_type: "void", params: &[("nvs_handle_t", "handle")] },
    EmbeddedProto { name: "nvs_commit", library: "esp_idf", return_type: "esp_err_t", params: &[("nvs_handle_t", "handle")] },
    EmbeddedProto { name: "nvs_get_i32", library: "esp_idf", return_type: "esp_err_t", params: &[("nvs_handle_t", "handle"), ("const char*", "key"), ("int32_t*", "out_value")] },
    EmbeddedProto { name: "nvs_set_i32", library: "esp_idf", return_type: "esp_err_t", params: &[("nvs_handle_t", "handle"), ("const char*", "key"), ("int32_t", "value")] },
    EmbeddedProto { name: "nvs_get_u32", library: "esp_idf", return_type: "esp_err_t", params: &[("nvs_handle_t", "handle"), ("const char*", "key"), ("uint32_t*", "out_value")] },
    EmbeddedProto { name: "nvs_set_u32", library: "esp_idf", return_type: "esp_err_t", params: &[("nvs_handle_t", "handle"), ("const char*", "key"), ("uint32_t", "value")] },
    EmbeddedProto { name: "nvs_get_str", library: "esp_idf", return_type: "esp_err_t", params: &[("nvs_handle_t", "handle"), ("const char*", "key"), ("char*", "out_value"), ("size_t*", "length")] },
    EmbeddedProto { name: "nvs_set_str", library: "esp_idf", return_type: "esp_err_t", params: &[("nvs_handle_t", "handle"), ("const char*", "key"), ("const char*", "value")] },
    EmbeddedProto { name: "nvs_get_blob", library: "esp_idf", return_type: "esp_err_t", params: &[("nvs_handle_t", "handle"), ("const char*", "key"), ("void*", "out_value"), ("size_t*", "length")] },
    EmbeddedProto { name: "nvs_set_blob", library: "esp_idf", return_type: "esp_err_t", params: &[("nvs_handle_t", "handle"), ("const char*", "key"), ("const void*", "value"), ("size_t", "length")] },
    EmbeddedProto { name: "nvs_erase_key", library: "esp_idf", return_type: "esp_err_t", params: &[("nvs_handle_t", "handle"), ("const char*", "key")] },

    // --- ESP-IDF Peripherals (GPIO, LEDC/PWM, I2C, SPI, UART) ---
    EmbeddedProto { name: "gpio_config", library: "esp_idf", return_type: "esp_err_t", params: &[("const gpio_config_t*", "pGPIOConfig")] },
    EmbeddedProto { name: "gpio_set_direction", library: "esp_idf", return_type: "esp_err_t", params: &[("int", "gpio_num"), ("int", "mode")] },
    EmbeddedProto { name: "gpio_set_level", library: "esp_idf", return_type: "esp_err_t", params: &[("int", "gpio_num"), ("uint32_t", "level")] },
    EmbeddedProto { name: "gpio_get_level", library: "esp_idf", return_type: "int", params: &[("int", "gpio_num")] },
    EmbeddedProto { name: "gpio_isr_handler_add", library: "esp_idf", return_type: "esp_err_t", params: &[("int", "gpio_num"), ("void*", "isr_handler"), ("void*", "args")] },
    EmbeddedProto { name: "ledc_timer_config", library: "esp_idf", return_type: "esp_err_t", params: &[("const void*", "timer_conf")] },
    EmbeddedProto { name: "ledc_channel_config", library: "esp_idf", return_type: "esp_err_t", params: &[("const ledc_channel_config_t*", "ledc_conf")] },
    EmbeddedProto { name: "ledc_set_duty", library: "esp_idf", return_type: "esp_err_t", params: &[("int", "speed_mode"), ("int", "channel"), ("uint32_t", "duty")] },
    EmbeddedProto { name: "ledc_update_duty", library: "esp_idf", return_type: "esp_err_t", params: &[("int", "speed_mode"), ("int", "channel")] },
    EmbeddedProto { name: "ledc_set_duty_and_update", library: "esp_idf", return_type: "esp_err_t", params: &[("int", "speed_mode"), ("int", "channel"), ("uint32_t", "duty"), ("uint32_t", "hpoint")] },
    EmbeddedProto { name: "ledc_get_duty", library: "esp_idf", return_type: "uint32_t", params: &[("int", "speed_mode"), ("int", "channel")] },
    EmbeddedProto { name: "i2c_param_config", library: "esp_idf", return_type: "esp_err_t", params: &[("int", "i2c_num"), ("const void*", "i2c_conf")] },
    EmbeddedProto { name: "i2c_driver_install", library: "esp_idf", return_type: "esp_err_t", params: &[("int", "i2c_num"), ("int", "mode")] },
    EmbeddedProto { name: "i2c_master_write_to_device", library: "esp_idf", return_type: "esp_err_t", params: &[("int", "i2c_num"), ("uint8_t", "device_addr"), ("const uint8_t*", "write_buf"), ("size_t", "write_size"), ("uint32_t", "ticks")] },
    EmbeddedProto { name: "i2c_master_read_from_device", library: "esp_idf", return_type: "esp_err_t", params: &[("int", "i2c_num"), ("uint8_t", "device_addr"), ("uint8_t*", "read_buf"), ("size_t", "read_size"), ("uint32_t", "ticks")] },
    EmbeddedProto { name: "spi_bus_initialize", library: "esp_idf", return_type: "esp_err_t", params: &[("int", "host_id"), ("const void*", "bus_config"), ("int", "dma_chan")] },
    EmbeddedProto { name: "spi_device_transmit", library: "esp_idf", return_type: "esp_err_t", params: &[("void*", "handle"), ("void*", "trans_desc")] },
    EmbeddedProto { name: "uart_param_config", library: "esp_idf", return_type: "esp_err_t", params: &[("int", "uart_num"), ("const void*", "uart_config")] },
    EmbeddedProto { name: "uart_set_pin", library: "esp_idf", return_type: "esp_err_t", params: &[("int", "uart_num"), ("int", "tx"), ("int", "rx"), ("int", "rts"), ("int", "cts")] },
    EmbeddedProto { name: "uart_driver_install", library: "esp_idf", return_type: "esp_err_t", params: &[("int", "uart_num"), ("int", "rx_buf_sz"), ("int", "tx_buf_sz")] },
    EmbeddedProto { name: "uart_read_bytes", library: "esp_idf", return_type: "int", params: &[("int", "uart_num"), ("void*", "buf"), ("uint32_t", "length"), ("uint32_t", "ticks")] },
    EmbeddedProto { name: "uart_write_bytes", library: "esp_idf", return_type: "int", params: &[("int", "uart_num"), ("const void*", "src"), ("size_t", "size")] },

    // --- ESP-IDF HTTP Server / Client / WiFi / OTA / WebSocket / MQTT ---
    EmbeddedProto { name: "httpd_start", library: "esp_http_server", return_type: "esp_err_t", params: &[("httpd_handle_t*", "handle"), ("const void*", "config")] },
    EmbeddedProto { name: "httpd_stop", library: "esp_http_server", return_type: "esp_err_t", params: &[("httpd_handle_t", "handle")] },
    EmbeddedProto { name: "httpd_register_uri_handler", library: "esp_http_server", return_type: "esp_err_t", params: &[("httpd_handle_t", "handle"), ("const void*", "uri_handler")] },
    EmbeddedProto { name: "httpd_resp_send", library: "esp_http_server", return_type: "esp_err_t", params: &[("httpd_req_t*", "r"), ("const char*", "buf"), ("ssize_t", "buf_len")] },
    EmbeddedProto { name: "httpd_resp_sendstr", library: "esp_http_server", return_type: "esp_err_t", params: &[("httpd_req_t*", "r"), ("const char*", "str")] },
    EmbeddedProto { name: "httpd_resp_set_type", library: "esp_http_server", return_type: "esp_err_t", params: &[("httpd_req_t*", "r"), ("const char*", "type")] },
    EmbeddedProto { name: "httpd_resp_set_status", library: "esp_http_server", return_type: "esp_err_t", params: &[("httpd_req_t*", "r"), ("const char*", "status")] },
    EmbeddedProto { name: "httpd_req_recv", library: "esp_http_server", return_type: "int", params: &[("httpd_req_t*", "r"), ("char*", "buf"), ("size_t", "buf_len")] },
    EmbeddedProto { name: "httpd_req_get_url_query_str", library: "esp_http_server", return_type: "esp_err_t", params: &[("httpd_req_t*", "r"), ("char*", "buf"), ("size_t", "buf_len")] },
    EmbeddedProto { name: "httpd_query_key_value", library: "esp_http_server", return_type: "esp_err_t", params: &[("const char*", "qry"), ("const char*", "key"), ("char*", "val"), ("size_t", "val_size")] },
    EmbeddedProto { name: "esp_http_client_init", library: "esp_http_client", return_type: "esp_http_client_handle_t", params: &[("const void*", "config")] },
    EmbeddedProto { name: "esp_http_client_perform", library: "esp_http_client", return_type: "esp_err_t", params: &[("esp_http_client_handle_t", "client")] },
    EmbeddedProto { name: "esp_http_client_cleanup", library: "esp_http_client", return_type: "esp_err_t", params: &[("esp_http_client_handle_t", "client")] },
    EmbeddedProto { name: "esp_http_client_get_status_code", library: "esp_http_client", return_type: "int", params: &[("esp_http_client_handle_t", "client")] },
    EmbeddedProto { name: "esp_wifi_init", library: "esp_wifi", return_type: "esp_err_t", params: &[("const void*", "config")] },
    EmbeddedProto { name: "esp_wifi_start", library: "esp_wifi", return_type: "esp_err_t", params: &[] },
    EmbeddedProto { name: "esp_wifi_connect", library: "esp_wifi", return_type: "esp_err_t", params: &[] },
    EmbeddedProto { name: "esp_wifi_disconnect", library: "esp_wifi", return_type: "esp_err_t", params: &[] },
    EmbeddedProto { name: "esp_wifi_set_mode", library: "esp_wifi", return_type: "esp_err_t", params: &[("int", "mode")] },
    EmbeddedProto { name: "esp_wifi_set_config", library: "esp_wifi", return_type: "esp_err_t", params: &[("int", "interface"), ("void*", "conf")] },
    EmbeddedProto { name: "esp_ota_begin", library: "esp_ota", return_type: "esp_err_t", params: &[("const void*", "partition"), ("size_t", "image_size"), ("uint32_t*", "out_handle")] },
    EmbeddedProto { name: "esp_ota_write", library: "esp_ota", return_type: "esp_err_t", params: &[("uint32_t", "handle"), ("const void*", "data"), ("size_t", "size")] },
    EmbeddedProto { name: "esp_ota_end", library: "esp_ota", return_type: "esp_err_t", params: &[("uint32_t", "handle")] },
    EmbeddedProto { name: "esp_ota_set_boot_partition", library: "esp_ota", return_type: "esp_err_t", params: &[("const void*", "partition")] },
    EmbeddedProto { name: "esp_partition_find_first", library: "esp_partition", return_type: "const esp_partition_t*", params: &[("int", "type"), ("int", "subtype"), ("const char*", "label")] },
    EmbeddedProto { name: "esp_partition_read", library: "esp_partition", return_type: "esp_err_t", params: &[("const esp_partition_t*", "partition"), ("size_t", "src_offset"), ("void*", "dst"), ("size_t", "size")] },
    EmbeddedProto { name: "esp_websocket_client_init", library: "esp_websocket", return_type: "esp_websocket_client_handle_t", params: &[("const void*", "config")] },
    EmbeddedProto { name: "esp_websocket_client_send_text", library: "esp_websocket", return_type: "int", params: &[("esp_websocket_client_handle_t", "client"), ("const char*", "data"), ("int", "len"), ("uint32_t", "timeout")] },
    EmbeddedProto { name: "esp_mqtt_client_init", library: "esp_mqtt", return_type: "esp_mqtt_client_handle_t", params: &[("const void*", "config")] },
    EmbeddedProto { name: "esp_mqtt_client_publish", library: "esp_mqtt", return_type: "int", params: &[("esp_mqtt_client_handle_t", "client"), ("const char*", "topic"), ("const char*", "data"), ("int", "len")] },

    // --- FreeRTOS ---
    EmbeddedProto { name: "xTaskCreate", library: "freertos", return_type: "BaseType_t", params: &[("void*", "pvTaskCode"), ("const char*", "pcName"), ("uint32_t", "usStackDepth"), ("void*", "pvParameters"), ("uint32_t", "uxPriority"), ("TaskHandle_t*", "pxCreatedTask")] },
    EmbeddedProto { name: "xTaskCreatePinnedToCore", library: "freertos", return_type: "BaseType_t", params: &[("void*", "pvTaskCode"), ("const char*", "pcName"), ("uint32_t", "usStackDepth"), ("void*", "pvParameters"), ("uint32_t", "uxPriority"), ("TaskHandle_t*", "pxCreatedTask"), ("BaseType_t", "xCoreID")] },
    EmbeddedProto { name: "vTaskDelete", library: "freertos", return_type: "void", params: &[("TaskHandle_t", "xTaskToDelete")] },
    EmbeddedProto { name: "vTaskDelay", library: "freertos", return_type: "void", params: &[("TickType_t", "xTicksToDelay")] },
    EmbeddedProto { name: "vTaskDelayUntil", library: "freertos", return_type: "void", params: &[("TickType_t*", "pxPreviousWakeTime"), ("TickType_t", "xTimeIncrement")] },
    EmbeddedProto { name: "xTaskGetTickCount", library: "freertos", return_type: "TickType_t", params: &[] },
    EmbeddedProto { name: "xQueueCreate", library: "freertos", return_type: "QueueHandle_t", params: &[("uint32_t", "uxQueueLength"), ("uint32_t", "uxItemSize")] },
    EmbeddedProto { name: "xQueueSend", library: "freertos", return_type: "BaseType_t", params: &[("QueueHandle_t", "xQueue"), ("const void*", "pvItemToQueue"), ("TickType_t", "xTicksToWait")] },
    EmbeddedProto { name: "xQueueReceive", library: "freertos", return_type: "BaseType_t", params: &[("QueueHandle_t", "xQueue"), ("void*", "pvBuffer"), ("TickType_t", "xTicksToWait")] },
    EmbeddedProto { name: "xSemaphoreCreateMutex", library: "freertos", return_type: "SemaphoreHandle_t", params: &[] },
    EmbeddedProto { name: "xSemaphoreCreateBinary", library: "freertos", return_type: "SemaphoreHandle_t", params: &[] },
    EmbeddedProto { name: "xSemaphoreTake", library: "freertos", return_type: "BaseType_t", params: &[("SemaphoreHandle_t", "xSemaphore"), ("TickType_t", "xTicksToWait")] },
    EmbeddedProto { name: "xSemaphoreGive", library: "freertos", return_type: "BaseType_t", params: &[("SemaphoreHandle_t", "xSemaphore")] },
    EmbeddedProto { name: "xEventGroupCreate", library: "freertos", return_type: "EventGroupHandle_t", params: &[] },
    EmbeddedProto { name: "xEventGroupSetBits", library: "freertos", return_type: "uint32_t", params: &[("EventGroupHandle_t", "xEventGroup"), ("uint32_t", "uxBitsToSet")] },
    EmbeddedProto { name: "xEventGroupWaitBits", library: "freertos", return_type: "uint32_t", params: &[("EventGroupHandle_t", "xEventGroup"), ("uint32_t", "uxBitsToWaitFor")] },
    EmbeddedProto { name: "pvPortMalloc", library: "freertos", return_type: "void*", params: &[("size_t", "xWantedSize")] },
    EmbeddedProto { name: "vPortFree", library: "freertos", return_type: "void", params: &[("void*", "pv")] },

    // --- LVGL ---
    EmbeddedProto { name: "lv_obj_create", library: "lvgl", return_type: "lv_obj_t*", params: &[("lv_obj_t*", "parent")] },
    EmbeddedProto { name: "lv_obj_del", library: "lvgl", return_type: "void", params: &[("lv_obj_t*", "obj")] },
    EmbeddedProto { name: "lv_obj_set_size", library: "lvgl", return_type: "void", params: &[("lv_obj_t*", "obj"), ("int32_t", "w"), ("int32_t", "h")] },
    EmbeddedProto { name: "lv_obj_set_pos", library: "lvgl", return_type: "void", params: &[("lv_obj_t*", "obj"), ("int32_t", "x"), ("int32_t", "y")] },
    EmbeddedProto { name: "lv_obj_align", library: "lvgl", return_type: "void", params: &[("lv_obj_t*", "obj"), ("int", "align"), ("int32_t", "x_ofs"), ("int32_t", "y_ofs")] },
    EmbeddedProto { name: "lv_label_create", library: "lvgl", return_type: "lv_obj_t*", params: &[("lv_obj_t*", "parent")] },
    EmbeddedProto { name: "lv_label_set_text", library: "lvgl", return_type: "void", params: &[("lv_obj_t*", "obj"), ("const char*", "text")] },
    EmbeddedProto { name: "lv_img_create", library: "lvgl", return_type: "lv_obj_t*", params: &[("lv_obj_t*", "parent")] },
    EmbeddedProto { name: "lv_img_set_src", library: "lvgl", return_type: "void", params: &[("lv_obj_t*", "obj"), ("const void*", "src")] },
    EmbeddedProto { name: "lv_btn_create", library: "lvgl", return_type: "lv_obj_t*", params: &[("lv_obj_t*", "parent")] },
    EmbeddedProto { name: "lv_slider_create", library: "lvgl", return_type: "lv_obj_t*", params: &[("lv_obj_t*", "parent")] },
    EmbeddedProto { name: "lv_slider_set_value", library: "lvgl", return_type: "void", params: &[("lv_obj_t*", "obj"), ("int32_t", "value"), ("int", "anim")] },
    EmbeddedProto { name: "lv_timer_create", library: "lvgl", return_type: "lv_timer_t*", params: &[("void*", "timer_xcb"), ("uint32_t", "period"), ("void*", "user_data")] },
    EmbeddedProto { name: "lv_scr_act", library: "lvgl", return_type: "lv_obj_t*", params: &[] },
    EmbeddedProto { name: "lv_mem_alloc", library: "lvgl", return_type: "void*", params: &[("size_t", "size")] },

    // --- STM32 HAL ---
    EmbeddedProto { name: "HAL_Init", library: "stm32_hal", return_type: "HAL_StatusTypeDef", params: &[] },
    EmbeddedProto { name: "HAL_Delay", library: "stm32_hal", return_type: "void", params: &[("uint32_t", "Delay")] },
    EmbeddedProto { name: "HAL_GetTick", library: "stm32_hal", return_type: "uint32_t", params: &[] },
    EmbeddedProto { name: "HAL_GPIO_Init", library: "stm32_hal", return_type: "void", params: &[("void*", "GPIOx"), ("void*", "GPIO_Init")] },
    EmbeddedProto { name: "HAL_GPIO_ReadPin", library: "stm32_hal", return_type: "int", params: &[("void*", "GPIOx"), ("uint16_t", "GPIO_Pin")] },
    EmbeddedProto { name: "HAL_GPIO_WritePin", library: "stm32_hal", return_type: "void", params: &[("void*", "GPIOx"), ("uint16_t", "GPIO_Pin"), ("int", "PinState")] },
    EmbeddedProto { name: "HAL_GPIO_TogglePin", library: "stm32_hal", return_type: "void", params: &[("void*", "GPIOx"), ("uint16_t", "GPIO_Pin")] },
    EmbeddedProto { name: "HAL_UART_Transmit", library: "stm32_hal", return_type: "HAL_StatusTypeDef", params: &[("void*", "huart"), ("const uint8_t*", "pData"), ("uint16_t", "Size"), ("uint32_t", "Timeout")] },
    EmbeddedProto { name: "HAL_UART_Receive", library: "stm32_hal", return_type: "HAL_StatusTypeDef", params: &[("void*", "huart"), ("uint8_t*", "pData"), ("uint16_t", "Size"), ("uint32_t", "Timeout")] },
    EmbeddedProto { name: "HAL_SPI_Transmit", library: "stm32_hal", return_type: "HAL_StatusTypeDef", params: &[("void*", "hspi"), ("const uint8_t*", "pData"), ("uint16_t", "Size"), ("uint32_t", "Timeout")] },
    EmbeddedProto { name: "HAL_I2C_Master_Transmit", library: "stm32_hal", return_type: "HAL_StatusTypeDef", params: &[("void*", "hi2c"), ("uint16_t", "DevAddress"), ("uint8_t*", "pData"), ("uint16_t", "Size"), ("uint32_t", "Timeout")] },
    EmbeddedProto { name: "HAL_I2C_Master_Receive", library: "stm32_hal", return_type: "HAL_StatusTypeDef", params: &[("void*", "hi2c"), ("uint16_t", "DevAddress"), ("uint8_t*", "pData"), ("uint16_t", "Size"), ("uint32_t", "Timeout")] },
    EmbeddedProto { name: "HAL_TIM_PWM_Start", library: "stm32_hal", return_type: "HAL_StatusTypeDef", params: &[("void*", "htim"), ("uint32_t", "Channel")] },
    EmbeddedProto { name: "HAL_ADC_GetValue", library: "stm32_hal", return_type: "uint32_t", params: &[("void*", "hadc")] },

    // --- mbedTLS / lwIP / Newlib / Standard C ---
    EmbeddedProto { name: "mbedtls_sha256", library: "mbedtls", return_type: "int", params: &[("const unsigned char*", "input"), ("size_t", "ilen"), ("unsigned char*", "output"), ("int", "is224")] },
    EmbeddedProto { name: "mbedtls_aes_setkey_enc", library: "mbedtls", return_type: "int", params: &[("void*", "ctx"), ("const unsigned char*", "key"), ("unsigned int", "keybits")] },
    EmbeddedProto { name: "mbedtls_ssl_read", library: "mbedtls", return_type: "int", params: &[("void*", "ssl"), ("unsigned char*", "buf"), ("size_t", "len")] },
    EmbeddedProto { name: "mbedtls_ssl_write", library: "mbedtls", return_type: "int", params: &[("void*", "ssl"), ("const unsigned char*", "buf"), ("size_t", "len")] },
    EmbeddedProto { name: "lwip_socket", library: "lwip", return_type: "int", params: &[("int", "domain"), ("int", "type"), ("int", "protocol")] },
    EmbeddedProto { name: "lwip_send", library: "lwip", return_type: "ssize_t", params: &[("int", "s"), ("const void*", "dataptr"), ("size_t", "size"), ("int", "flags")] },
    EmbeddedProto { name: "lwip_recv", library: "lwip", return_type: "ssize_t", params: &[("int", "s"), ("void*", "mem"), ("size_t", "len"), ("int", "flags")] },
    EmbeddedProto { name: "malloc", library: "libc", return_type: "void*", params: &[("size_t", "size")] },
    EmbeddedProto { name: "calloc", library: "libc", return_type: "void*", params: &[("size_t", "nmemb"), ("size_t", "size")] },
    EmbeddedProto { name: "realloc", library: "libc", return_type: "void*", params: &[("void*", "ptr"), ("size_t", "size")] },
    EmbeddedProto { name: "free", library: "libc", return_type: "void", params: &[("void*", "ptr")] },
    EmbeddedProto { name: "memcpy", library: "libc", return_type: "void*", params: &[("void*", "dst"), ("const void*", "src"), ("size_t", "n")] },
    EmbeddedProto { name: "memset", library: "libc", return_type: "void*", params: &[("void*", "dst"), ("int", "c"), ("size_t", "n")] },
    EmbeddedProto { name: "strlen", library: "libc", return_type: "size_t", params: &[("const char*", "s")] },
    EmbeddedProto { name: "strcmp", library: "libc", return_type: "int", params: &[("const char*", "a"), ("const char*", "b")] },
    EmbeddedProto { name: "strncmp", library: "libc", return_type: "int", params: &[("const char*", "a"), ("const char*", "b"), ("size_t", "n")] },
    EmbeddedProto { name: "strstr", library: "libc", return_type: "char*", params: &[("const char*", "haystack"), ("const char*", "needle")] },
    EmbeddedProto { name: "snprintf", library: "libc", return_type: "int", params: &[("char*", "buf"), ("size_t", "size"), ("const char*", "fmt")] },
    EmbeddedProto { name: "strtol", library: "libc", return_type: "long", params: &[("const char*", "nptr"), ("char**", "endptr"), ("int", "base")] },
    EmbeddedProto { name: "strtof", library: "libc", return_type: "float", params: &[("const char*", "nptr"), ("char**", "endptr")] },
];

/// Look up an embedded SDK function prototype by exact name OR stripped suffix (`sdk_<name>` / `rom_<name>`).
pub fn lookup_embedded_proto(name: &str) -> Option<&'static EmbeddedProto> {
    let clean = name
        .trim()
        .strip_prefix("sdk_")
        .or_else(|| name.trim().strip_prefix("rom_"))
        .unwrap_or(name.trim());
    // Also tolerate address-disambiguated names like `cJSON_GetObjectItem_4200abcd`
    let base = if let Some(idx) = clean.rfind('_') {
        let tail = &clean[idx + 1..];
        if tail.len() >= 6 && tail.bytes().all(|b| b.is_ascii_hexdigit()) {
            &clean[..idx]
        } else {
            clean
        }
    } else {
        clean
    };
    EMBEDDED_PROTOS
        .iter()
        .find(|p| p.name == base || p.name == clean)
}

/// Look up a named struct member field for a known SDK pointer type (e.g. `cJSON*`, `httpd_req_t*`)
/// at byte offset `offset`.
pub fn lookup_sdk_struct_field(
    ptr_type: &str,
    offset: u32,
    is_64bit: bool,
) -> Option<&'static SdkStructField> {
    let base = ptr_type
        .trim()
        .trim_start_matches("const ")
        .trim_end_matches('*')
        .trim();
    SDK_STRUCT_FIELDS.iter().find(|f| {
        f.struct_name == base
            && ((is_64bit && f.offset_64 == offset) || (!is_64bit && f.offset_32 == offset))
    })
}

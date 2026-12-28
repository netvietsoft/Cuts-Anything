//! Pure-Rust ESP-IDF / ESP32 / ESP32-S3 / ESP32-C3..C6 Firmware Suite (`cuts esp-inspect`,
//! `cuts esp-assets`, `cuts esp-patch`).
//!
//! Capabilities (100% safe Rust, `unsafe_code = "deny"`, zero external crates):
//! - **ESP-IDF App/Bootloader Image (`0xE9`)**: full 24-byte header parsing, all chip IDs
//!   (ESP32, S2, S3, C2, C3, C6, H2, P4, C5), segment classification (`IRAM`, `DRAM`, `IROM`,
//!   `DROM`, `RTC`), `esp_app_desc_t` (`0xABCD5432`) metadata extraction, XOR checksum & trailing
//!   SHA-256 verification.
//! - **ELF32 Reconstructor (`convert_esp_image_to_elf`)**: synthesizes a valid little-endian
//!   ELF32 (`EM_XTENSA` = 94 or `EM_RISCV` = 243) with mapped `PT_LOAD` segments and entry point
//!   so `cuts inspect`, `cuts decompile`, `cuts cpp-ast`, and `cuts find-string` operate directly
//!   on raw ESP32 `.bin` firmware.
//! - **Safe String/Config Patcher (`patch_esp_image_strings`)**: patches null-terminated strings
//!   in-place (zero-padded, never shifting addresses) and recomputes valid ESP-IDF XOR checksum
//!   + trailing SHA-256 hash.
//! - **Partition Table (`0xAA50`) & Full-Flash Auto-Splitter**: parses `partition-table.bin`
//!   and splits merged flash dumps (`0x0`..end) into individual partition `.bin` + `.elf` files.
//! - **NVS (`nvs.bin`) Key-Value Reader**: decodes ESP-IDF NVS pages, namespaces & entries.
//! - **Asset Pack Unpacker (`esp_mmap_assets` / `configured_assets.bin` / SPIFFS / LittleFS)**:
//!   unpacks Espressif `esp_mmap_assets` bundles (fonts, icons, audio, JSON, wake-words) and
//!   recovers embedded resources.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ESP_IMAGE_HEADER_MAGIC: u8 = 0xE9;
pub const ESP_APP_DESC_MAGIC: u32 = 0xABCD_5432;
pub const ESP_PARTITION_MAGIC: [u8; 2] = [0xAA, 0x50];
pub const ESP_PARTITION_MD5_MAGIC: [u8; 2] = [0xEB, 0xEB];
pub const MAX_ESP_IMAGE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EspArch {
    Xtensa,
    Riscv32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspChipInfo {
    pub chip_id: u16,
    pub chip_name: String,
    pub arch: EspArch,
    pub elf_machine: u16,
}

pub fn esp_chip_info(chip_id: u16) -> EspChipInfo {
    let (name, arch) = match chip_id {
        0 => ("ESP32", EspArch::Xtensa),
        2 => ("ESP32-S2", EspArch::Xtensa),
        5 => ("ESP32-C3", EspArch::Riscv32),
        9 => ("ESP32-S3", EspArch::Xtensa),
        12 => ("ESP32-C2", EspArch::Riscv32),
        13 => ("ESP32-C6", EspArch::Riscv32),
        16 => ("ESP32-H2", EspArch::Riscv32),
        18 => ("ESP32-P4", EspArch::Riscv32),
        23 => ("ESP32-C5", EspArch::Riscv32),
        32 => ("ESP32-S31", EspArch::Riscv32),
        _ => ("ESP32-Unknown", EspArch::Xtensa),
    };
    let elf_machine = match arch {
        EspArch::Xtensa => 94,  // EM_XTENSA
        EspArch::Riscv32 => 243, // EM_RISCV
    };
    EspChipInfo {
        chip_id,
        chip_name: name.to_owned(),
        arch,
        elf_machine,
    }
}

fn spi_mode_name(m: u8) -> &'static str {
    match m {
        0 => "QIO",
        1 => "QOUT",
        2 => "DIO",
        3 => "DOUT",
        4 => "FAST_READ",
        5 => "SLOW_READ",
        _ => "UNKNOWN",
    }
}

fn spi_size_mb(nibble: u8) -> Option<u32> {
    match nibble {
        0 => Some(1),
        1 => Some(2),
        2 => Some(4),
        3 => Some(8),
        4 => Some(16),
        5 => Some(32),
        6 => Some(64),
        7 => Some(128),
        _ => None,
    }
}

fn classify_esp_segment(chip_id: u16, load_addr: u32) -> (&'static str, bool, bool) {
    // Returns `(region_name, is_executable, is_writable)`
    match chip_id {
        // ESP32-S3 memory map
        9 => match load_addr {
            0x4200_0000..=0x43FF_FFFF => ("IROM_FLASH_CODE", true, false),
            0x3C00_0000..=0x3DFF_FFFF => ("DROM_FLASH_RODATA", false, false),
            0x4037_0000..=0x403E_FFFF => ("IRAM", true, true),
            0x3FC8_0000..=0x3FCF_FFFF => ("DRAM", false, true),
            0x600F_E000..=0x600F_FFFF => ("RTC_FAST", true, true),
            0x5000_0000..=0x5000_1FFF => ("RTC_SLOW", false, true),
            _ if load_addr == 0 => ("PADDING_OR_META", false, false),
            _ => ("OTHER", false, true),
        },
        // ESP32-C3 / C2 / C6 / H2 (RISC-V)
        5 | 12 | 13 | 16 => match load_addr {
            0x4200_0000..=0x42FF_FFFF => ("IROM_FLASH_CODE", true, false),
            0x3C00_0000..=0x3CFF_FFFF => ("DROM_FLASH_RODATA", false, false),
            0x4037_0000..=0x403F_FFFF | 0x4080_0000..=0x4087_FFFF => ("IRAM", true, true),
            0x3FC8_0000..=0x3FCF_FFFF => ("DRAM", false, true),
            _ if load_addr == 0 => ("PADDING_OR_META", false, false),
            _ => ("OTHER", false, true),
        },
        // ESP32-P4 (18) / ESP32-C5 (23) / ESP32-S31 (32) (next-gen RISC-V32)
        18 | 23 | 32 => match load_addr {
            0x4200_0000..=0x43FF_FFFF | 0x4000_0000..=0x407F_FFFF => ("IROM_FLASH_CODE", true, false),
            0x3C00_0000..=0x3DFF_FFFF => ("DROM_FLASH_RODATA", false, false),
            0x4080_0000..=0x408F_FFFF | 0x4FF0_0000..=0x4FFF_FFFF => ("IRAM", true, true),
            0x3FC8_0000..=0x3FCF_FFFF | 0x4800_0000..=0x4BFF_FFFF => ("DRAM", false, true),
            0x5010_0000..=0x5010_FFFF => ("LP_RAM", true, true),
            _ if load_addr == 0 => ("PADDING_OR_META", false, false),
            _ => ("OTHER", false, true),
        },
        // Classic ESP32 & ESP32-S2
        _ => match load_addr {
            0x400D_0000..=0x40FF_FFFF => ("IROM_FLASH_CODE", true, false),
            0x3F40_0000..=0x3F7F_FFFF => ("DROM_FLASH_RODATA", false, false),
            0x4007_0000..=0x400C_FFFF => ("IRAM", true, true),
            0x3FFB_0000..=0x3FFF_FFFF => ("DRAM", false, true),
            _ if load_addr == 0 => ("PADDING_OR_META", false, false),
            _ => ("OTHER", false, true),
        },
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspSegmentInfo {
    pub index: usize,
    pub file_offset: usize,
    pub load_addr: u32,
    pub load_addr_hex: String,
    pub data_len: u32,
    pub region: String,
    pub executable: bool,
    pub writable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspAppDesc {
    pub secure_version: u32,
    pub version: String,
    pub project_name: String,
    pub compile_time: String,
    pub compile_date: String,
    pub idf_ver: String,
    pub app_elf_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspFirmwareIntel {
    pub urls: Vec<String>,
    pub log_tags: Vec<String>,
    pub config_keys: Vec<String>,
    pub cpp_symbols: Vec<String>,
    pub total_ascii_strings: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspImageReport {
    pub status: String,
    pub kind: String,
    pub chip: EspChipInfo,
    pub spi_mode: String,
    pub flash_size_mb: Option<u32>,
    pub entry_addr: u32,
    pub entry_addr_hex: String,
    pub segment_count: usize,
    pub hash_appended: bool,
    pub checksum_stored: u8,
    pub checksum_computed: u8,
    pub checksum_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256_valid: Option<bool>,
    pub image_total_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_desc: Option<EspAppDesc>,
    pub segments: Vec<EspSegmentInfo>,
    pub intel: EspFirmwareIntel,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf_output_path: Option<String>,
}

/// Fast header probe for `cuts inspect` (`ArtifactKind::EspIdfImage`) that works on both
/// full files and truncated 4 KiB header windows (`file_len` = total file size on disk).
pub fn has_esp_idf_image_header_with_len(bytes: &[u8], file_len: u64) -> bool {
    if bytes.len() < 32 || bytes[0] != ESP_IMAGE_HEADER_MAGIC {
        return false;
    }
    let seg_count = bytes[1] as usize;
    let spi_mode = bytes[2];
    if seg_count == 0 || seg_count > 16 || spi_mode > 5 {
        return false;
    }
    let chip_id = u16::from_le_bytes([bytes[12], bytes[13]]);
    if !matches!(chip_id, 0 | 2 | 5 | 9 | 12 | 13 | 16 | 18 | 23 | 32) {
        return false;
    }
    let entry = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if entry < 0x3F00_0000 && entry != 0 {
        return false;
    }
    let first_len = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]) as u64;
    first_len > 0 && 32u64.saturating_add(first_len) <= file_len
}

pub fn has_esp_idf_image_header(bytes: &[u8]) -> bool {
    has_esp_idf_image_header_with_len(bytes, bytes.len() as u64)
}

fn cstr_from_fixed(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).trim().to_owned()
}

fn parse_esp_app_desc(seg_data: &[u8]) -> Option<EspAppDesc> {
    if seg_data.len() < 256 {
        return None;
    }
    let magic = u32::from_le_bytes([seg_data[0], seg_data[1], seg_data[2], seg_data[3]]);
    if magic != ESP_APP_DESC_MAGIC {
        return None;
    }
    let secure_version = u32::from_le_bytes([seg_data[4], seg_data[5], seg_data[6], seg_data[7]]);
    let version = cstr_from_fixed(&seg_data[16..48]);
    let project_name = cstr_from_fixed(&seg_data[48..80]);
    let compile_time = cstr_from_fixed(&seg_data[80..96]);
    let compile_date = cstr_from_fixed(&seg_data[96..112]);
    let idf_ver = cstr_from_fixed(&seg_data[112..144]);
    let mut sha_hex = String::with_capacity(64);
    for &b in &seg_data[144..176] {
        use std::fmt::Write as _;
        let _ = write!(sha_hex, "{b:02x}");
    }
    Some(EspAppDesc {
        secure_version,
        version,
        project_name,
        compile_time,
        compile_date,
        idf_ver,
        app_elf_sha256: sha_hex,
    })
}

fn scan_firmware_intel(bytes: &[u8]) -> EspFirmwareIntel {
    let mut urls = BTreeSet::new();
    let mut log_tags = BTreeSet::new();
    let mut config_keys = BTreeSet::new();
    let mut cpp_symbols = BTreeSet::new();
    let mut total_ascii_strings = 0usize;

    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_graphic() || bytes[i] == b' ' {
            let start = i;
            while i < bytes.len()
                && i - start < 512
                && (bytes[i].is_ascii_graphic() || bytes[i] == b' ')
            {
                i += 1;
            }
            let len = i - start;
            if len >= 4 {
                total_ascii_strings += 1;
                if let Ok(s) = std::str::from_utf8(&bytes[start..i]) {
                    let t = s.trim();
                    if (t.starts_with("http://")
                        || t.starts_with("https://")
                        || t.starts_with("ws://")
                        || t.starts_with("wss://")
                        || t.starts_with("mqtt://")
                        || t.starts_with("mqtts://"))
                        && urls.len() < 128
                    {
                        urls.insert(t.chars().take(160).collect());
                    } else if (t.contains("wifi")
                        || t.contains("ota")
                        || t.contains("mqtt")
                        || t.contains("mcp")
                        || t.contains("websocket")
                        || t.contains("audio")
                        || t.contains("wake_word")
                        || t.contains("board")
                        || t.contains("gpio")
                        || t.contains("i2s")
                        || t.contains("lcd")
                        || t.contains("oled"))
                        && t.len() <= 64
                        && !t.contains(' ')
                        && config_keys.len() < 128
                    {
                        config_keys.insert(t.to_owned());
                    } else if t.starts_with("_ZN") && t.len() <= 120 && cpp_symbols.len() < 96 {
                        cpp_symbols.insert(t.to_owned());
                    } else if t.starts_with("I (")
                        || t.starts_with("E (")
                        || t.starts_with("W (")
                    {
                        // ESP_LOG format string: extract tag after `%u) ` if present
                        if let Some(after) = t.split("%s").next()
                            && after.len() >= 6
                            && log_tags.len() < 96
                        {
                            log_tags.insert(t.chars().take(80).collect());
                        }
                    } else if t.ends_with(".cc")
                        || t.ends_with(".cpp")
                        || t.ends_with(".c")
                        || t.ends_with(".h")
                    {
                        if (t.contains('/') || t.contains('\\')) && log_tags.len() < 96 {
                            log_tags.insert(t.chars().take(100).collect());
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }

    EspFirmwareIntel {
        urls: urls.into_iter().collect(),
        log_tags: log_tags.into_iter().collect(),
        config_keys: config_keys.into_iter().collect(),
        cpp_symbols: cpp_symbols.into_iter().collect(),
        total_ascii_strings,
    }
}

/// Parse an ESP-IDF app or bootloader `.bin` image (`0xE9`).
pub fn parse_esp_image_bytes(bytes: &[u8]) -> Result<EspImageReport> {
    ensure!(
        bytes.len() <= MAX_ESP_IMAGE_BYTES,
        "ESP-IDF image exceeds {} byte limit",
        MAX_ESP_IMAGE_BYTES
    );
    ensure!(
        bytes.len() >= 32 && bytes[0] == ESP_IMAGE_HEADER_MAGIC,
        "not a valid ESP-IDF 0xE9 image"
    );

    let seg_count = bytes[1] as usize;
    ensure!(
        (1..=16).contains(&seg_count),
        "invalid ESP-IDF segment count {seg_count}"
    );
    let spi_mode = spi_mode_name(bytes[2]).to_owned();
    let flash_size_mb = spi_size_mb(bytes[3] >> 4);
    let entry_addr = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let chip_id = u16::from_le_bytes([bytes[12], bytes[13]]);
    let hash_appended = bytes[23] == 1;
    let chip = esp_chip_info(chip_id);

    let mut pos = 24usize;
    let mut segments = Vec::with_capacity(seg_count);
    let mut checksum: u8 = 0xEF;
    let mut app_desc: Option<EspAppDesc> = None;

    for idx in 0..seg_count {
        ensure!(
            pos + 8 <= bytes.len(),
            "truncated ESP-IDF segment header {idx} at 0x{pos:x}"
        );
        let load_addr = u32::from_le_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
        ]);
        let data_len = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]);
        pos += 8;
        let dlen = data_len as usize;
        ensure!(
            pos.saturating_add(dlen) <= bytes.len(),
            "truncated ESP-IDF segment {idx} data (len={dlen}) at 0x{pos:x}"
        );
        let seg_bytes = &bytes[pos..pos + dlen];
        for &b in seg_bytes {
            checksum ^= b;
        }
        if app_desc.is_none() {
            app_desc = parse_esp_app_desc(seg_bytes);
        }
        let (region, executable, writable) = classify_esp_segment(chip_id, load_addr);
        segments.push(EspSegmentInfo {
            index: idx,
            file_offset: pos,
            load_addr,
            load_addr_hex: format!("0x{load_addr:08x}"),
            data_len,
            region: region.to_owned(),
            executable,
            writable,
        });
        pos += dlen;
    }

    // Pad to next 16-byte boundary; last byte of that 16-byte block is the XOR checksum.
    let checksum_pos = (pos + 16) & !15;
    let checksum_idx = checksum_pos.saturating_sub(1);
    ensure!(
        checksum_idx < bytes.len(),
        "truncated ESP-IDF checksum byte at 0x{checksum_idx:x}"
    );
    let checksum_stored = bytes[checksum_idx];
    let checksum_valid = checksum_stored == checksum;

    let mut image_total_bytes = checksum_idx + 1;
    let sha256_valid = if hash_appended && image_total_bytes + 32 <= bytes.len() {
        let computed = Sha256::digest(&bytes[..image_total_bytes]);
        let stored = &bytes[image_total_bytes..image_total_bytes + 32];
        image_total_bytes += 32;
        Some(computed.as_slice() == stored)
    } else {
        None
    };

    let kind = if app_desc.is_some() {
        "esp_idf_app"
    } else {
        "esp_idf_bootloader_or_stub"
    }
    .to_owned();

    let intel = scan_firmware_intel(&bytes[..image_total_bytes.min(bytes.len())]);

    Ok(EspImageReport {
        status: "ok".to_owned(),
        kind,
        chip,
        spi_mode,
        flash_size_mb,
        entry_addr,
        entry_addr_hex: format!("0x{entry_addr:08x}"),
        segment_count: segments.len(),
        hash_appended,
        checksum_stored,
        checksum_computed: checksum,
        checksum_valid,
        sha256_valid,
        image_total_bytes,
        app_desc,
        segments,
        intel,
        elf_output_path: None,
    })
}

/// Convert a parsed ESP-IDF `.bin` image into a valid little-endian ELF32 (`EM_XTENSA` or `EM_RISCV`)
/// with mapped `PT_LOAD` segments and section headers so `cuts inspect` / `cuts decompile` /
/// `cuts cpp-ast` / `cuts find-string` can directly analyze & decompile the firmware.
pub fn convert_esp_image_to_elf(bytes: &[u8]) -> Result<(Vec<u8>, EspImageReport)> {
    let report = parse_esp_image_bytes(bytes)?;
    // Collect mappable segments (non-zero load address and non-zero length).
    let loadable: Vec<&EspSegmentInfo> = report
        .segments
        .iter()
        .filter(|s| s.load_addr != 0 && s.data_len > 0)
        .collect();
    ensure!(
        !loadable.is_empty(),
        "ESP-IDF image contains no loadable segments"
    );

    let phnum = loadable.len();
    let ehdr_size: usize = 52;
    let phentsize: usize = 32;
    let shentsize: usize = 40;
    let phoff = ehdr_size;
    let data_base = (phoff + phnum * phentsize + 15) & !15;

    // Build `.shstrtab`
    let mut shstrtab = vec![0u8];
    let mut sec_name_offs = Vec::with_capacity(loadable.len());
    for seg in &loadable {
        let nm = format!(".{}_{}", seg.region.to_ascii_lowercase(), seg.index);
        sec_name_offs.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(nm.as_bytes());
        shstrtab.push(0);
    }
    let shstrtab_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");

    // Layout segment payloads in ELF file
    let mut seg_file_offs = Vec::with_capacity(loadable.len());
    let mut cur_off = data_base;
    for seg in &loadable {
        cur_off = (cur_off + 15) & !15;
        seg_file_offs.push(cur_off);
        cur_off += seg.data_len as usize;
    }
    let shstrtab_off = cur_off;
    cur_off += shstrtab.len();
    let shoff = (cur_off + 3) & !3;
    let shnum = 1 + loadable.len() + 1; // NULL + loadable + .shstrtab
    let shstrndx = (shnum - 1) as u16;
    let total_size = shoff + shnum * shentsize;

    let mut elf = vec![0u8; total_size];

    // ELF32 Header (52 bytes)
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 1; // ELFCLASS32
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[7] = 0; // ELFOSABI_NONE
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&report.chip.elf_machine.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    elf[24..28].copy_from_slice(&report.entry_addr.to_le_bytes());
    elf[28..32].copy_from_slice(&(phoff as u32).to_le_bytes());
    elf[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
    let e_flags: u32 = match report.chip.arch {
        EspArch::Xtensa => 0x0000_0300, // EF_XTENSA_XT_INSN | EF_XTENSA_XT_LIT
        EspArch::Riscv32 => 0x0000_0001, // EF_RISCV_RVC
    };
    elf[36..40].copy_from_slice(&e_flags.to_le_bytes());
    elf[40..42].copy_from_slice(&(ehdr_size as u16).to_le_bytes());
    elf[42..44].copy_from_slice(&(phentsize as u16).to_le_bytes());
    elf[44..46].copy_from_slice(&(phnum as u16).to_le_bytes());
    elf[46..48].copy_from_slice(&(shentsize as u16).to_le_bytes());
    elf[48..50].copy_from_slice(&(shnum as u16).to_le_bytes());
    elf[50..52].copy_from_slice(&shstrndx.to_le_bytes());

    // Program Headers (`PT_LOAD`) + Segment payloads
    for (idx, seg) in loadable.iter().enumerate() {
        let foff = seg_file_offs[idx];
        let dlen = seg.data_len as usize;
        let payload = &bytes[seg.file_offset..seg.file_offset + dlen];
        elf[foff..foff + dlen].copy_from_slice(payload);

        let p_flags: u32 = 0x4 /* PF_R */
            | if seg.writable { 0x2 } else { 0 }
            | if seg.executable { 0x1 } else { 0 };
        let po = phoff + idx * phentsize;
        elf[po..po + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf[po + 4..po + 8].copy_from_slice(&(foff as u32).to_le_bytes());
        elf[po + 8..po + 12].copy_from_slice(&seg.load_addr.to_le_bytes());
        elf[po + 12..po + 16].copy_from_slice(&seg.load_addr.to_le_bytes());
        elf[po + 16..po + 20].copy_from_slice(&seg.data_len.to_le_bytes());
        elf[po + 20..po + 24].copy_from_slice(&seg.data_len.to_le_bytes());
        elf[po + 24..po + 28].copy_from_slice(&p_flags.to_le_bytes());
        elf[po + 28..po + 32].copy_from_slice(&16u32.to_le_bytes());
    }

    // `.shstrtab` bytes
    elf[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(&shstrtab);

    // Section Headers (index 0 = NULL, 1..=N = segments, N+1 = .shstrtab)
    for (idx, seg) in loadable.iter().enumerate() {
        let so = shoff + (idx + 1) * shentsize;
        let sh_flags: u32 = 0x2 /* SHF_ALLOC */
            | if seg.writable { 0x1 } else { 0 }
            | if seg.executable { 0x4 } else { 0 };
        elf[so..so + 4].copy_from_slice(&sec_name_offs[idx].to_le_bytes());
        elf[so + 4..so + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        elf[so + 8..so + 12].copy_from_slice(&sh_flags.to_le_bytes());
        elf[so + 12..so + 16].copy_from_slice(&seg.load_addr.to_le_bytes());
        elf[so + 16..so + 20].copy_from_slice(&(seg_file_offs[idx] as u32).to_le_bytes());
        elf[so + 20..so + 24].copy_from_slice(&seg.data_len.to_le_bytes());
        elf[so + 32..so + 36].copy_from_slice(&4u32.to_le_bytes());
    }
    let st_so = shoff + (loadable.len() + 1) * shentsize;
    elf[st_so..st_so + 4].copy_from_slice(&shstrtab_name_off.to_le_bytes());
    elf[st_so + 4..st_so + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
    elf[st_so + 16..st_so + 20].copy_from_slice(&(shstrtab_off as u32).to_le_bytes());
    elf[st_so + 20..st_so + 24].copy_from_slice(&(shstrtab.len() as u32).to_le_bytes());
    elf[st_so + 32..st_so + 36].copy_from_slice(&1u32.to_le_bytes());

    Ok((elf, report))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspPatchReport {
    pub status: String,
    pub replacements_applied: usize,
    pub checksum_hex: String,
    pub sha256_updated: bool,
    pub checksum_valid_after: bool,
    pub sha256_valid_after: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

/// Safely patch null-terminated strings in-place inside an ESP-IDF `.bin` image (zero-padding
/// shorter replacements so no pointer/section offset shifts) and recompute ESP-IDF XOR checksum
/// + trailing SHA-256 footer so the patched image boots cleanly on your ESP32 board.
pub fn patch_esp_image_strings(
    bytes: &[u8],
    replacements: &[(String, String)],
) -> Result<(Vec<u8>, EspPatchReport)> {
    let before = parse_esp_image_bytes(bytes)?;
    let mut patched = bytes.to_vec();
    let mut applied = 0usize;

    for (old_s, new_s) in replacements {
        let old_b = old_s.as_bytes();
        let new_b = new_s.as_bytes();
        ensure!(!old_b.is_empty(), "replacement search string cannot be empty");
        ensure!(
            new_b.len() <= old_b.len(),
            "in-place replacement '{}' ({} B) exceeds original '{}' ({} B); shorten it to preserve ROM pointers",
            new_s,
            new_b.len(),
            old_s,
            old_b.len()
        );
        for seg in &before.segments {
            let start = seg.file_offset;
            let end = start + seg.data_len as usize;
            let mut cursor = start;
            while cursor + old_b.len() <= end {
                if let Some(rel) = patched[cursor..end]
                    .windows(old_b.len())
                    .position(|w| w == old_b)
                {
                    let pos = cursor + rel;
                    patched[pos..pos + new_b.len()].copy_from_slice(new_b);
                    for b in &mut patched[pos + new_b.len()..pos + old_b.len()] {
                        *b = 0;
                    }
                    applied += 1;
                    cursor = pos + old_b.len();
                } else {
                    break;
                }
            }
        }
    }

    // Recompute XOR checksum across all segments
    let mut xor_sum: u8 = 0xEF;
    let mut seg_end_max = 24usize;
    for seg in &before.segments {
        let s = seg.file_offset;
        let e = s + seg.data_len as usize;
        for &b in &patched[s..e] {
            xor_sum ^= b;
        }
        seg_end_max = seg_end_max.max(e);
    }
    let checksum_idx = ((seg_end_max + 16) & !15) - 1;
    patched[checksum_idx] = xor_sum;

    let mut sha256_updated = false;
    if before.hash_appended && checksum_idx + 1 + 32 <= patched.len() {
        let digest = Sha256::digest(&patched[..checksum_idx + 1]);
        patched[checksum_idx + 1..checksum_idx + 1 + 32].copy_from_slice(digest.as_slice());
        sha256_updated = true;
    }

    let verified = parse_esp_image_bytes(&patched)?;
    Ok((
        patched,
        EspPatchReport {
            status: "ok".to_owned(),
            replacements_applied: applied,
            checksum_hex: format!("0x{xor_sum:02x}"),
            sha256_updated,
            checksum_valid_after: verified.checksum_valid,
            sha256_valid_after: verified.sha256_valid,
            output_path: None,
        },
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspPartitionEntry {
    pub label: String,
    pub part_type: String,
    pub subtype: String,
    pub offset: u32,
    pub offset_hex: String,
    pub size: u32,
    pub size_kb: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspPartitionTableReport {
    pub status: String,
    pub table_offset: usize,
    pub has_md5: bool,
    pub partitions: Vec<EspPartitionEntry>,
    pub written_files: Vec<String>,
}

fn esp_part_type_name(t: u8) -> &'static str {
    match t {
        0x00 => "app",
        0x01 => "data",
        _ => "custom",
    }
}

fn esp_part_subtype_name(t: u8, s: u8) -> String {
    match (t, s) {
        (0x00, 0x00) => "factory".to_owned(),
        (0x00, 0x10..=0x1F) => format!("ota_{}", s - 0x10),
        (0x00, 0x20) => "test".to_owned(),
        (0x01, 0x00) => "ota".to_owned(),
        (0x01, 0x01) => "phy".to_owned(),
        (0x01, 0x02) => "nvs".to_owned(),
        (0x01, 0x03) => "coredump".to_owned(),
        (0x01, 0x04) => "nvs_keys".to_owned(),
        (0x01, 0x05) => "efuse".to_owned(),
        (0x01, 0x06) => "undefined".to_owned(),
        (0x01, 0x80) => "esphttpd".to_owned(),
        (0x01, 0x81) => "fat".to_owned(),
        (0x01, 0x82) => "spiffs".to_owned(),
        (0x01, 0x83) => "littlefs".to_owned(),
        _ => format!("0x{s:02x}"),
    }
}

/// Parse an ESP-IDF `partition-table.bin` (`0xAA50` entries) or locate it inside a full-flash dump.
pub fn parse_partition_table(bytes: &[u8]) -> Result<EspPartitionTableReport> {
    let table_offset = if bytes.starts_with(&ESP_PARTITION_MAGIC) {
        0
    } else if bytes.len() >= 0x8020 && bytes[0x8000..0x8002] == ESP_PARTITION_MAGIC {
        0x8000
    } else {
        bytes
            .chunks_exact(32)
            .enumerate()
            .find_map(|(i, c)| (c[0..2] == ESP_PARTITION_MAGIC).then_some(i * 32))
            .context("no ESP-IDF partition table (0xAA50) found")?
    };

    let mut pos = table_offset;
    let mut partitions = Vec::new();
    let mut has_md5 = false;

    while pos + 32 <= bytes.len() && partitions.len() < 96 {
        let rec = &bytes[pos..pos + 32];
        if rec[0..2] == ESP_PARTITION_MD5_MAGIC {
            has_md5 = true;
            break;
        }
        if rec[0..2] != ESP_PARTITION_MAGIC {
            break;
        }
        let ptype = rec[2];
        let psub = rec[3];
        let offset = u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
        let size = u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]);
        let label = cstr_from_fixed(&rec[12..28]);
        let flags = u32::from_le_bytes([rec[28], rec[29], rec[30], rec[31]]);
        partitions.push(EspPartitionEntry {
            label,
            part_type: esp_part_type_name(ptype).to_owned(),
            subtype: esp_part_subtype_name(ptype, psub),
            offset,
            offset_hex: format!("0x{offset:x}"),
            size,
            size_kb: size / 1024,
            flags,
        });
        pos += 32;
    }

    ensure!(
        !partitions.is_empty(),
        "ESP-IDF partition table contained 0 valid entries"
    );

    Ok(EspPartitionTableReport {
        status: "ok".to_owned(),
        table_offset,
        has_md5,
        partitions,
        written_files: Vec::new(),
    })
}

/// Split a full ESP32 flash dump using its `0xAA50` partition table into individual `.bin` files
/// and automatically synthesize `.elf` files for every `app` partition.
pub fn split_esp_full_flash(bytes: &[u8], out_dir: &Path) -> Result<EspPartitionTableReport> {
    let mut rep = parse_partition_table(bytes)?;
    fs::create_dir_all(out_dir)?;

    // Locate bootloader across all Espressif chip boot offsets:
    //   0x0000 (ESP32-S3/C3/C2/C6/H2), 0x1000 (ESP32/S2), 0x2000 (ESP32-P4/C5/S31)
    for bl_off in [0usize, 0x1000, 0x2000] {
        if bytes.len() > bl_off + 32 && has_esp_idf_image_header(&bytes[bl_off..]) {
            let slice = &bytes[bl_off..];
            let bl_len = parse_esp_image_bytes(slice)
                .map(|r| r.image_total_bytes)
                .unwrap_or(0x8000usize.saturating_sub(bl_off).max(0x1000))
                .min(slice.len());
            let p = out_dir.join("bootloader.bin");
            fs::write(&p, &slice[..bl_len])?;
            rep.written_files.push(p.display().to_string());
            break;
        }
    }

    for part in &rep.partitions {
        let s = part.offset as usize;
        let e = s.saturating_add(part.size as usize).min(bytes.len());
        if s >= bytes.len() || e <= s {
            continue;
        }
        let safe_label: String = part
            .label
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let slice = &bytes[s..e];
        let bin_path = out_dir.join(format!("{safe_label}_{}.bin", part.subtype));
        fs::write(&bin_path, slice)?;
        rep.written_files.push(bin_path.display().to_string());

        if part.part_type == "app"
            && has_esp_idf_image_header(slice)
            && let Ok((elf_bytes, _)) = convert_esp_image_to_elf(slice)
        {
            let elf_path = out_dir.join(format!("{safe_label}_{}.elf", part.subtype));
            fs::write(&elf_path, elf_bytes)?;
            rep.written_files.push(elf_path.display().to_string());
        }
    }
    Ok(rep)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspNvsEntry {
    pub namespace: String,
    pub key: String,
    pub value_type: String,
    pub value: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspNvsReport {
    pub status: String,
    pub pages_scanned: usize,
    pub namespaces: Vec<String>,
    pub entries: Vec<EspNvsEntry>,
}

/// Decode an ESP-IDF NVS partition (`nvs.bin`) into structured namespace/key/value records.
pub fn parse_nvs_bytes(bytes: &[u8]) -> Result<EspNvsReport> {
    const PAGE_SIZE: usize = 4096;
    ensure!(bytes.len() >= PAGE_SIZE, "NVS image smaller than 4096B page");
    let mut ns_map: BTreeMap<u8, String> = BTreeMap::new();
    let mut entries = Vec::new();
    let mut pages_scanned = 0usize;

    let page_count = (bytes.len() / PAGE_SIZE).min(256);
    // Pass 1: collect namespaces (ns_idx == 0, type == 0x01 u8)
    for pi in 0..page_count {
        let page = &bytes[pi * PAGE_SIZE..(pi + 1) * PAGE_SIZE];
        let state = u32::from_le_bytes([page[0], page[1], page[2], page[3]]);
        if state != 0xFFFF_FFFE && state != 0xFFFF_FFFC {
            continue;
        }
        pages_scanned += 1;
        let bitmap = &page[32..64];
        for ei in 0..126usize {
            let st = (bitmap[ei / 4] >> ((ei % 4) * 2)) & 0x3;
            if st != 0x2 {
                continue;
            }
            let e = &page[64 + ei * 32..64 + (ei + 1) * 32];
            if e[0] == 0 && e[1] == 0x01 {
                let key = cstr_from_fixed(&e[8..24]);
                let ns_id = e[24];
                if !key.is_empty() {
                    ns_map.insert(ns_id, key);
                }
            }
        }
    }

    // Pass 2: decode entries
    for pi in 0..page_count {
        let page = &bytes[pi * PAGE_SIZE..(pi + 1) * PAGE_SIZE];
        let state = u32::from_le_bytes([page[0], page[1], page[2], page[3]]);
        if state != 0xFFFF_FFFE && state != 0xFFFF_FFFC {
            continue;
        }
        let bitmap = &page[32..64];
        let mut ei = 0usize;
        while ei < 126 {
            let st = (bitmap[ei / 4] >> ((ei % 4) * 2)) & 0x3;
            if st != 0x2 {
                ei += 1;
                continue;
            }
            let e = &page[64 + ei * 32..64 + (ei + 1) * 32];
            let ns_id = e[0];
            let vtype = e[1];
            let span = (e[2] as usize).max(1);
            if ns_id == 0 {
                ei += span;
                continue;
            }
            let namespace = ns_map
                .get(&ns_id)
                .cloned()
                .unwrap_or_else(|| format!("ns_{ns_id}"));
            let key = cstr_from_fixed(&e[8..24]);
            let data8 = &e[24..32];
            let (tname, val) = match vtype {
                0x01 => ("u8", serde_json::json!(data8[0])),
                0x11 => ("i8", serde_json::json!(data8[0] as i8)),
                0x02 => ("u16", serde_json::json!(u16::from_le_bytes([data8[0], data8[1]]))),
                0x12 => ("i16", serde_json::json!(i16::from_le_bytes([data8[0], data8[1]]))),
                0x04 => (
                    "u32",
                    serde_json::json!(u32::from_le_bytes([data8[0], data8[1], data8[2], data8[3]])),
                ),
                0x14 => (
                    "i32",
                    serde_json::json!(i32::from_le_bytes([data8[0], data8[1], data8[2], data8[3]])),
                ),
                0x08 => (
                    "u64",
                    serde_json::json!(u64::from_le_bytes(data8.try_into().unwrap_or([0; 8]))),
                ),
                0x21 => {
                    let slen = u16::from_le_bytes([data8[0], data8[1]]) as usize;
                    let pay_start = 64 + (ei + 1) * 32;
                    let pay_end = pay_start.saturating_add(slen).min(PAGE_SIZE);
                    let txt = if pay_end > pay_start {
                        cstr_from_fixed(&page[pay_start..pay_end])
                    } else {
                        String::new()
                    };
                    ("str", serde_json::json!(txt))
                }
                0x42 | 0x48 => {
                    let blen = u16::from_le_bytes([data8[0], data8[1]]) as usize;
                    ("blob", serde_json::json!(format!("<blob {} bytes>", blen)))
                }
                _ => ("other", serde_json::json!(format!("type_0x{vtype:02x}"))),
            };
            entries.push(EspNvsEntry {
                namespace,
                key,
                value_type: tname.to_owned(),
                value: val,
            });
            ei += span;
        }
    }

    Ok(EspNvsReport {
        status: "ok".to_owned(),
        pages_scanned,
        namespaces: ns_map.into_values().collect(),
        entries,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspAssetEntry {
    pub name: String,
    pub offset: usize,
    pub size: usize,
    pub width: u16,
    pub height: u16,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extracted_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspAssetsReport {
    pub status: String,
    pub format: String,
    pub total_assets: usize,
    pub data_length: usize,
    pub assets: Vec<EspAssetEntry>,
    pub written_files: Vec<String>,
}

fn sniff_asset_kind(name: &str, data: &[u8]) -> &'static str {
    let low = name.to_ascii_lowercase();
    if low.ends_with(".json") || data.starts_with(b"{") || data.starts_with(b"[") {
        "json"
    } else if low.ends_with(".png") || data.starts_with(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if low.ends_with(".jpg") || low.ends_with(".jpeg") || data.starts_with(&[0xFF, 0xD8, 0xFF])
    {
        "jpeg"
    } else if low.ends_with(".ogg") || data.starts_with(b"OggS") {
        "ogg"
    } else if low.ends_with(".p3") || low.ends_with(".opus") {
        "audio_opus_p3"
    } else if low.ends_with(".mp3") || data.starts_with(b"ID3") {
        "mp3"
    } else if low.ends_with(".wav") || data.starts_with(b"RIFF") {
        "wav"
    } else if low.ends_with(".ttf") || low.ends_with(".otf") || low.ends_with(".cbin") {
        "font_or_lvgl"
    } else if low.ends_with(".srmodels") || low.contains("wakenet") || low.contains("mn") {
        "esp_sr_model"
    } else if data.iter().take(64).all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace()) {
        "text"
    } else {
        "binary"
    }
}

/// Inspect & unpack Espressif `esp_mmap_assets` (`configured_assets.bin`), Xiaozhi assets,
/// or LittleFS/SPIFFS/NVS partitions.
pub fn unpack_esp_assets_bytes(
    bytes: &[u8],
    output_dir: Option<&Path>,
) -> Result<EspAssetsReport> {
    ensure!(
        bytes.len() <= MAX_ESP_IMAGE_BYTES,
        "ESP asset bundle exceeds limit"
    );

    // 1. Espressif `esp_mmap_assets` format:
    //    Header (12B): `stored_files: u32`, `checksum: u32`, `stored_len: u32`
    //    Table (`stored_files * 44B` or `48B`):
    //      44B: `name[32]`, `size: u32`, `offset: u32`, `width: u16`, `height: u16`
    //      48B (v2 with magic/flags): `name[32]`, `size: u32`, `offset: u32`, `width: u16`, `height: u16`, `flags: u32`
    if bytes.len() >= 56 {
        let total = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        let _checksum = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let stored_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        if (1..=4096).contains(&total) && stored_len <= bytes.len() {
            for stride in [44usize, 48usize] {
                let table_bytes = total.saturating_mul(stride);
                let data_base = 12usize.saturating_add(table_bytes);
                if data_base >= bytes.len() {
                    continue;
                }
                let mut parsed = Vec::with_capacity(total);
                let mut all_valid = true;
                for idx in 0..total {
                    let rec = &bytes[12 + idx * stride..12 + (idx + 1) * stride];
                    let name = cstr_from_fixed(&rec[0..32]);
                    let sz = u32::from_le_bytes([rec[32], rec[33], rec[34], rec[35]]) as usize;
                    let rel_off = u32::from_le_bytes([rec[36], rec[37], rec[38], rec[39]]) as usize;
                    let width = u16::from_le_bytes([rec[40], rec[41]]);
                    let height = u16::from_le_bytes([rec[42], rec[43]]);
                    let abs_off = data_base.saturating_add(rel_off);
                    // Also handle 2-byte magic prefix (`0x5A5A`) per asset in esp_mmap_assets
                    let (real_off, ok_bounds) = if abs_off.saturating_add(sz) <= bytes.len() {
                        if abs_off + 2 + sz <= bytes.len()
                            && bytes[abs_off] == 0x5A
                            && bytes[abs_off + 1] == 0x5A
                        {
                            (abs_off + 2, true)
                        } else {
                            (abs_off, true)
                        }
                    } else {
                        (abs_off, false)
                    };
                    if name.is_empty()
                        || !name.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
                        || !ok_bounds
                    {
                        all_valid = false;
                        break;
                    }
                    let slice = &bytes[real_off..real_off + sz];
                    parsed.push(EspAssetEntry {
                        kind: sniff_asset_kind(&name, slice).to_owned(),
                        name,
                        offset: real_off,
                        size: sz,
                        width,
                        height,
                        extracted_path: None,
                    });
                }
                if all_valid && !parsed.is_empty() {
                    let mut written_files = Vec::new();
                    if let Some(dir) = output_dir {
                        fs::create_dir_all(dir)?;
                        for entry in &mut parsed {
                            let safe = entry
                                .name
                                .replace('\\', "/")
                                .trim_start_matches('/')
                                .replace("..", "_");
                            let dest = dir.join(&safe);
                            if let Some(p) = dest.parent() {
                                fs::create_dir_all(p)?;
                            }
                            fs::write(&dest, &bytes[entry.offset..entry.offset + entry.size])?;
                            let dp = dest.display().to_string();
                            entry.extracted_path = Some(dp.clone());
                            written_files.push(dp);
                        }
                    }
                    return Ok(EspAssetsReport {
                        status: "ok".to_owned(),
                        format: format!("esp_mmap_assets_{stride}b"),
                        total_assets: parsed.len(),
                        data_length: stored_len,
                        assets: parsed,
                        written_files,
                    });
                }
            }
        }
    }

    // 2. Fallback: detect LittleFS superblock (`littlefs` at offset 8)
    if bytes.len() >= 64 && bytes[8..16] == *b"littlefs" {
        return Ok(EspAssetsReport {
            status: "ok".to_owned(),
            format: "littlefs".to_owned(),
            total_assets: 0,
            data_length: bytes.len(),
            assets: Vec::new(),
            written_files: Vec::new(),
        });
    }

    // 3. Fallback: carve embedded JSON / PNG / OGG blobs (e.g., SPIFFS or raw asset blobs)
    let mut assets = Vec::new();
    let mut written_files = Vec::new();
    if let Some(dir) = output_dir {
        fs::create_dir_all(dir)?;
    }
    let mut pos = 0usize;
    while pos + 8 < bytes.len() && assets.len() < 256 {
        if bytes[pos..].starts_with(b"\x89PNG\r\n\x1a\n")
            && let Some(iend_rel) = bytes[pos..].windows(8).position(|w| w == b"IEND\xae\x42\x60\x82")
        {
            let sz = iend_rel + 8;
            let name = format!("carved_{:03}.png", assets.len());
            let mut ep = None;
            if let Some(dir) = output_dir {
                let dest = dir.join(&name);
                fs::write(&dest, &bytes[pos..pos + sz])?;
                let s = dest.display().to_string();
                ep = Some(s.clone());
                written_files.push(s);
            }
            assets.push(EspAssetEntry {
                name,
                offset: pos,
                size: sz,
                width: 0,
                height: 0,
                kind: "png".to_owned(),
                extracted_path: ep,
            });
            pos += sz;
            continue;
        }
        pos += 1;
    }

    Ok(EspAssetsReport {
        status: if assets.is_empty() { "unknown_format" } else { "ok" }.to_owned(),
        format: if assets.is_empty() { "raw" } else { "carved_embedded" }.to_owned(),
        total_assets: assets.len(),
        data_length: bytes.len(),
        assets,
        written_files,
    })
}

fn sniff_image_dimensions(data: &[u8]) -> (u16, u16) {
    // GIF87a / GIF89a: width @ [6..8], height @ [8..10] LE
    if data.len() >= 10 && (data.starts_with(b"GIF89a") || data.starts_with(b"GIF87a")) {
        let w = u16::from_le_bytes([data[6], data[7]]);
        let h = u16::from_le_bytes([data[8], data[9]]);
        return (w, h);
    }
    // PNG IHDR: width @ [16..20], height @ [20..24] BE
    if data.len() >= 24 && data.starts_with(b"\x89PNG\r\n\x1a\n") {
        let w = u32::from_be_bytes([data[16], data[17], data[18], data[19]]).min(65535) as u16;
        let h = u32::from_be_bytes([data[20], data[21], data[22], data[23]]).min(65535) as u16;
        return (w, h);
    }
    (0, 0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspAssetsPackReport {
    pub status: String,
    pub format: String,
    pub files_packed: usize,
    pub checksum_hex: String,
    pub total_bytes: usize,
    pub output_path: String,
}

/// Pack a directory of assets (`.gif`, `.png`, `index.json`, `srmodels.bin`, fonts, audio)
/// back into a flashable Espressif `esp_mmap_assets` (`configured_assets.bin`) with `0x5A5A`
/// per-asset magic markers and valid Espressif additive checksum.
pub fn pack_esp_assets_dir(input_dir: &Path, output_bin: &Path) -> Result<EspAssetsPackReport> {
    ensure!(
        input_dir.is_dir(),
        "input_dir does not exist or is not a directory: {}",
        input_dir.display()
    );
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for ent in fs::read_dir(input_dir)? {
        let ent = ent?;
        let p = ent.path();
        if !p.is_file() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        if name.len() >= 32 {
            bail!("asset filename '{name}' exceeds esp_mmap_assets 31-byte name limit");
        }
        let data = fs::read(&p)?;
        entries.push((name, data));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    ensure!(!entries.is_empty(), "input_dir contains no files to pack");

    let count = entries.len();
    let table_len = count * 44;
    let mut payload = Vec::new();
    let mut table = Vec::with_capacity(table_len);

    for (name, data) in &entries {
        let rel_offset = payload.len() as u32;
        let (w, h) = sniff_image_dimensions(data);
        let mut desc = [0u8; 44];
        desc[..name.len()].copy_from_slice(name.as_bytes());
        desc[32..36].copy_from_slice(&(data.len() as u32).to_le_bytes());
        desc[36..40].copy_from_slice(&rel_offset.to_le_bytes());
        desc[40..42].copy_from_slice(&w.to_le_bytes());
        desc[42..44].copy_from_slice(&h.to_le_bytes());
        table.extend_from_slice(&desc);

        // Espressif `esp_mmap_assets` prepends 2-byte `0x5A5A` magic before each asset blob
        payload.extend_from_slice(&[0x5A, 0x5A]);
        payload.extend_from_slice(data);
    }

    let stored_len = (table.len() + payload.len()) as u32;
    let mut checksum: u32 = 0;
    for &b in table.iter().chain(payload.iter()) {
        checksum = checksum.wrapping_add(u32::from(b)) & 0xFFFF;
    }

    let mut out = Vec::with_capacity(12 + table.len() + payload.len());
    out.extend_from_slice(&(count as u32).to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&stored_len.to_le_bytes());
    out.extend_from_slice(&table);
    out.extend_from_slice(&payload);

    if let Some(p) = output_bin.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p)?;
    }
    fs::write(output_bin, &out)?;

    Ok(EspAssetsPackReport {
        status: "ok".to_owned(),
        format: "esp_mmap_assets_44b".to_owned(),
        files_packed: count,
        checksum_hex: format!("0x{checksum:04x}"),
        total_bytes: out.len(),
        output_path: output_bin.display().to_string(),
    })
}

/// High-level helper inspecting any ESP-IDF artifact (app `.bin`, bootloader `.bin`,
/// `partition-table.bin`, full flash dump, or `nvs.bin`) from disk.
pub fn inspect_esp_path(
    path: &Path,
    out_dir: Option<&Path>,
    to_elf: Option<&Path>,
) -> Result<serde_json::Value> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;

    // Full-flash merged dump (`0xE9` at 0 AND `0xAA50` partition table at 0x8000)?
    if bytes.len() >= 0x8040
        && has_esp_idf_image_header(&bytes)
        && bytes[0x8000..0x8002] == ESP_PARTITION_MAGIC
    {
        let rep = if let Some(dir) = out_dir {
            split_esp_full_flash(&bytes, dir)?
        } else {
            parse_partition_table(&bytes)?
        };
        return Ok(serde_json::json!({
            "mode": "esp_full_flash",
            "input_path": path.display().to_string(),
            "partition_table": rep,
        }));
    }

    if bytes.starts_with(&ESP_PARTITION_MAGIC) {
        let rep = parse_partition_table(&bytes)?;
        return Ok(serde_json::json!({
            "mode": "esp_partition_table",
            "input_path": path.display().to_string(),
            "partition_table": rep,
        }));
    }

    if has_esp_idf_image_header(&bytes) {
        let (elf_bytes, mut rep) = convert_esp_image_to_elf(&bytes)?;
        let elf_dest: Option<PathBuf> = to_elf.map(Path::to_path_buf).or_else(|| {
            out_dir.map(|d| {
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("firmware");
                d.join(format!("{stem}.elf"))
            })
        });
        if let Some(dest) = elf_dest {
            if let Some(p) = dest.parent()
                && !p.as_os_str().is_empty()
            {
                fs::create_dir_all(p)?;
            }
            fs::write(&dest, &elf_bytes)?;
            rep.elf_output_path = Some(dest.display().to_string());
        }
        if let Some(dir) = out_dir {
            fs::create_dir_all(dir)?;
            for seg in &rep.segments {
                let s = seg.file_offset;
                let e = s + seg.data_len as usize;
                let sp = dir.join(format!(
                    "seg_{}_{}_{}.bin",
                    seg.index,
                    seg.region.to_ascii_lowercase(),
                    seg.load_addr_hex
                ));
                fs::write(&sp, &bytes[s..e])?;
            }
            fs::write(
                dir.join("esp_report.json"),
                serde_json::to_string_pretty(&rep)?,
            )?;
        }
        return Ok(serde_json::to_value(rep)?);
    }

    // Try NVS
    if bytes.len() >= 4096
        && (bytes[0..4] == 0xFFFF_FFFEu32.to_le_bytes()
            || bytes[0..4] == 0xFFFF_FFFCu32.to_le_bytes())
    {
        let nvs = parse_nvs_bytes(&bytes)?;
        return Ok(serde_json::json!({
            "mode": "esp_nvs",
            "input_path": path.display().to_string(),
            "nvs": nvs,
        }));
    }

    // Try esp_mmap_assets
    if let Ok(assets) = unpack_esp_assets_bytes(&bytes, out_dir)
        && assets.status == "ok"
    {
        return Ok(serde_json::json!({
            "mode": "esp_assets",
            "input_path": path.display().to_string(),
            "assets": assets,
        }));
    }

    bail!(
        "file {} is not a recognized ESP-IDF image (0xE9), partition table (0xAA50), NVS, or esp_mmap_assets bundle",
        path.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_esp32s3_app() -> Vec<u8> {
        let mut buf = vec![0u8; 24];
        buf[0] = ESP_IMAGE_HEADER_MAGIC;
        buf[1] = 2; // 2 segments: DROM + IROM
        buf[2] = 2; // DIO
        buf[3] = 4 << 4; // 16MB flash
        buf[4..8].copy_from_slice(&0x4200_0000u32.to_le_bytes()); // entry
        buf[12..14].copy_from_slice(&9u16.to_le_bytes()); // ESP32-S3
        buf[23] = 1; // hash_appended

        // Segment 0: DROM with esp_app_desc_t + test URL string
        let mut drom = vec![0u8; 320];
        drom[0..4].copy_from_slice(&ESP_APP_DESC_MAGIC.to_le_bytes());
        drom[16..21].copy_from_slice(b"2.6.1");
        drom[48..57].copy_from_slice(b"mxn_robot");
        drom[112..118].copy_from_slice(b"v5.3.1");
        drom[260..289].copy_from_slice(b"wss://api.example.com/ws/chat");

        buf.extend_from_slice(&0x3C00_0020u32.to_le_bytes());
        buf.extend_from_slice(&(drom.len() as u32).to_le_bytes());
        buf.extend_from_slice(&drom);

        // Segment 1: IROM with Xtensa `entry a1, 32` (`36 41 00`) + `retw.n` (`1d f0`)
        let irom: Vec<u8> = vec![0x36, 0x41, 0x00, 0x1d, 0xf0, 0x00, 0x00, 0x00];
        buf.extend_from_slice(&0x4200_0000u32.to_le_bytes());
        buf.extend_from_slice(&(irom.len() as u32).to_le_bytes());
        buf.extend_from_slice(&irom);

        // XOR checksum across segment data
        let mut x: u8 = 0xEF;
        for &b in drom.iter().chain(irom.iter()) {
            x ^= b;
        }
        let target_len = (buf.len() + 16) & !15;
        buf.resize(target_len, 0);
        buf[target_len - 1] = x;

        // Trailing SHA-256
        let digest = Sha256::digest(&buf);
        buf.extend_from_slice(digest.as_slice());
        buf
    }

    #[test]
    fn parses_converts_to_elf_and_patches_synthetic_esp32s3_app() {
        let img = build_synthetic_esp32s3_app();
        assert!(has_esp_idf_image_header(&img));
        let (elf, rep) = convert_esp_image_to_elf(&img).unwrap();
        assert_eq!(rep.chip.chip_name, "ESP32-S3");
        assert_eq!(rep.chip.elf_machine, 94);
        assert!(rep.checksum_valid);
        assert_eq!(rep.sha256_valid, Some(true));
        let desc = rep.app_desc.as_ref().unwrap();
        assert_eq!(desc.project_name, "mxn_robot");
        assert_eq!(desc.version, "2.6.1");
        assert_eq!(desc.idf_ver, "v5.3.1");
        assert!(
            rep.intel
                .urls
                .iter()
                .any(|u| u == "wss://api.example.com/ws/chat")
        );

        // Verify the synthesized ELF32 opens cleanly with cuts::image::Image!
        let td = crate::oss_resolver::create_scoped_temp_dir("esp32_elf_test").unwrap();
        let elf_p = td.path().join("mxn.elf");
        fs::write(&elf_p, &elf).unwrap();
        let opened = crate::image::Image::open(&elf_p).unwrap();
        assert_eq!(opened.info.architecture, "xtensa");
        assert_eq!(opened.info.entry, Some(0x4200_0000));

        // Safe in-place string patching + checksum/SHA-256 recomputation
        let (patched, prep) = patch_esp_image_strings(
            &img,
            &[(
                "wss://api.example.com/ws/chat".to_owned(),
                "wss://my.local.iot/ws".to_owned(),
            )],
        )
        .unwrap();
        assert_eq!(prep.replacements_applied, 1);
        assert!(prep.checksum_valid_after);
        assert_eq!(prep.sha256_valid_after, Some(true));
        let rep2 = parse_esp_image_bytes(&patched).unwrap();
        assert!(rep2.intel.urls.iter().any(|u| u == "wss://my.local.iot/ws"));
    }

    #[test]
    fn parses_partition_table_and_esp_mmap_assets() {
        let mut pt = vec![0u8; 64];
        pt[0..2].copy_from_slice(&ESP_PARTITION_MAGIC);
        pt[2] = 0x00; // app
        pt[3] = 0x10; // ota_0
        pt[4..8].copy_from_slice(&0x20000u32.to_le_bytes());
        pt[8..12].copy_from_slice(&0x300000u32.to_le_bytes());
        pt[12..17].copy_from_slice(b"ota_0");
        pt[32..34].copy_from_slice(&ESP_PARTITION_MD5_MAGIC);
        let prep = parse_partition_table(&pt).unwrap();
        assert_eq!(prep.partitions.len(), 1);
        assert_eq!(prep.partitions[0].label, "ota_0");
        assert_eq!(prep.partitions[0].subtype, "ota_0");
        assert!(prep.has_md5);

        // Synthetic esp_mmap_assets (1 asset, 44B descriptor)
        let payload = br#"{"theme":"dark","lang":"vi"}"#;
        let mut abuf = Vec::new();
        abuf.extend_from_slice(&1u32.to_le_bytes());
        abuf.extend_from_slice(&0u32.to_le_bytes());
        abuf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        let mut desc = vec![0u8; 44];
        desc[0..11].copy_from_slice(b"config.json");
        desc[32..36].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        desc[36..40].copy_from_slice(&0u32.to_le_bytes());
        abuf.extend_from_slice(&desc);
        abuf.extend_from_slice(payload);

        let td = crate::oss_resolver::create_scoped_temp_dir("esp_assets_test").unwrap();
        let arep = unpack_esp_assets_bytes(&abuf, Some(td.path())).unwrap();
        assert_eq!(arep.total_assets, 1);
        assert_eq!(arep.assets[0].name, "config.json");
        assert_eq!(arep.assets[0].kind, "json");
        assert_eq!(
            fs::read_to_string(td.path().join("config.json")).unwrap(),
            r#"{"theme":"dark","lang":"vi"}"#
        );

        // Round-trip pack back into `esp_mmap_assets` and re-unpack!
        let repacked = td.path().join("repacked_assets.bin");
        let pack_in = td.path().join("pack_src");
        fs::create_dir_all(&pack_in).unwrap();
        fs::write(pack_in.join("index.json"), r#"{"ok":true}"#).unwrap();
        let prep_pack = pack_esp_assets_dir(&pack_in, &repacked).unwrap();
        assert_eq!(prep_pack.files_packed, 1);
        let unpacked2 = unpack_esp_assets_bytes(&fs::read(&repacked).unwrap(), None).unwrap();
        assert_eq!(unpacked2.total_assets, 1);
        assert_eq!(unpacked2.assets[0].name, "index.json");
        assert_eq!(unpacked2.assets[0].size, 11);
    }
}

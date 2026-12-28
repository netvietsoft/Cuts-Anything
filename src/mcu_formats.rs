//! Pure-Rust MCU Firmware Format Converters (Intel HEX, Motorola S-Record, Microsoft UF2)
//! and CMSIS-SVD Peripheral MMIO Register Annotator (`cuts hex-convert`, `cuts svd-apply`).
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero external crates.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

pub const UF2_MAGIC_START0: u32 = 0x0A32_4655;
pub const UF2_MAGIC_START1: u32 = 0x9E5D_5157;
pub const UF2_MAGIC_END: u32 = 0x0AB1_6F30;
const MAX_MCU_OUTPUT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McuConvertReport {
    pub status: String,
    pub format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    pub base_address: u32,
    pub base_address_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_address_hex: Option<String>,
    pub record_count: usize,
    pub output_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

/// Fast probe for Intel HEX (`.hex`) for `cuts inspect` (`ArtifactKind::IntelHex`).
pub fn has_intel_hex_header(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(&bytes[..bytes.len().min(256)]) else {
        return false;
    };
    let mut valid_lines = 0usize;
    for line in s.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if !t.starts_with(':') || t.len() < 11 || (t.len() - 1) % 2 != 0 {
            return false;
        }
        if !t[1..].bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        valid_lines += 1;
        if valid_lines >= 2 {
            return true;
        }
    }
    valid_lines == 1 && s.lines().count() <= 2
}

/// Fast probe for Microsoft UF2 (`.uf2`) for `cuts inspect` (`ArtifactKind::Uf2`).
pub fn has_uf2_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 512 {
        return false;
    }
    let m0 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let m1 = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let mend = u32::from_le_bytes([bytes[508], bytes[509], bytes[510], bytes[511]]);
    m0 == UF2_MAGIC_START0 && m1 == UF2_MAGIC_START1 && mend == UF2_MAGIC_END
}

pub fn has_srec_header(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(&bytes[..bytes.len().min(256)]) else {
        return false;
    };
    let Some(first) = s.lines().map(str::trim).find(|l| !l.is_empty()) else {
        return false;
    };
    first.len() >= 10
        && first.starts_with('S')
        && matches!(first.as_bytes()[1], b'0'..=b'9')
        && first[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn uf2_family_name(id: u32) -> &'static str {
    match id {
        0xE48B_FF56 => "RP2040",
        0xE48B_FF59 => "RP2350-ARM-S",
        0xE48B_FF5A => "RP2350-RISCV",
        0xC47E_5767 => "ESP32-S3",
        0xBFDD_4EEE => "ESP32-S2",
        0xD42B_A06C => "ESP32-C3",
        0x540D_DF62 => "ESP32-C6",
        0x1C5F_21B0 => "ESP32",
        0x5EE2_1072 => "STM32F1",
        0x5775_5A57 => "STM32F4",
        0x6DB6_6082 => "STM32H7",
        0xADA5_2840 => "nRF52840",
        0x68ED_2B88 => "SAMD21",
        0x5511_4460 => "SAMD51",
        _ => "Generic-UF2",
    }
}

fn flatten_chunks(chunks: &[(u32, Vec<u8>)]) -> Result<(u32, Vec<u8>)> {
    ensure!(!chunks.is_empty(), "MCU firmware contains no data records");
    let min_addr = chunks.iter().map(|(a, _)| *a).min().unwrap_or(0);
    let max_end = chunks
        .iter()
        .map(|(a, d)| (*a as u64).saturating_add(d.len() as u64))
        .max()
        .unwrap_or(0);
    let span = max_end.saturating_sub(min_addr as u64) as usize;
    ensure!(
        span > 0 && span <= MAX_MCU_OUTPUT_BYTES,
        "flattened MCU address span ({span} bytes) exceeds 32 MiB limit"
    );
    let mut out = vec![0xFFu8; span];
    for (addr, data) in chunks {
        let off = (*addr - min_addr) as usize;
        out[off..off + data.len()].copy_from_slice(data);
    }
    Ok((min_addr, out))
}

fn decode_hex_bytes(s: &str) -> Result<Vec<u8>> {
    ensure!(s.len() % 2 == 0, "odd hex string length");
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks_exact(2) {
        let txt = std::str::from_utf8(pair)?;
        out.push(u8::from_str_radix(txt, 16)?);
    }
    Ok(out)
}

fn parse_intel_hex(text: &str) -> Result<(Vec<u8>, McuConvertReport)> {
    let mut upper_linear: u32 = 0;
    let mut entry: Option<u32> = None;
    let mut chunks: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut rec_count = 0usize;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(hex) = line.strip_prefix(':') else {
            bail!("invalid Intel HEX record (missing ':'): {line}");
        };
        let bytes = decode_hex_bytes(hex)?;
        ensure!(bytes.len() >= 5, "truncated Intel HEX record");
        let len = bytes[0] as usize;
        ensure!(bytes.len() == len + 5, "Intel HEX byte count mismatch");
        let sum: u8 = bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        ensure!(sum == 0, "Intel HEX checksum mismatch on line: {line}");

        let addr16 = u16::from_be_bytes([bytes[1], bytes[2]]) as u32;
        let rtype = bytes[3];
        let payload = &bytes[4..4 + len];
        rec_count += 1;

        match rtype {
            0x00 => {
                chunks.push((upper_linear.wrapping_add(addr16), payload.to_vec()));
            }
            0x01 => break,
            0x02 if payload.len() == 2 => {
                upper_linear = (u16::from_be_bytes([payload[0], payload[1]]) as u32) << 4;
            }
            0x04 if payload.len() == 2 => {
                upper_linear = (u16::from_be_bytes([payload[0], payload[1]]) as u32) << 16;
            }
            0x05 if payload.len() == 4 => {
                entry = Some(u32::from_be_bytes([
                    payload[0], payload[1], payload[2], payload[3],
                ]));
            }
            _ => {}
        }
    }

    let (base, bin) = flatten_chunks(&chunks)?;
    let out_len = bin.len();
    Ok((
        bin,
        McuConvertReport {
            status: "ok".to_owned(),
            format: "intel_hex".to_owned(),
            family: None,
            base_address: base,
            base_address_hex: format!("0x{base:08x}"),
            entry_address_hex: entry.map(|e| format!("0x{e:08x}")),
            record_count: rec_count,
            output_bytes: out_len,
            output_path: None,
        },
    ))
}

fn parse_srec(text: &str) -> Result<(Vec<u8>, McuConvertReport)> {
    let mut chunks: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut entry: Option<u32> = None;
    let mut rec_count = 0usize;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || !line.starts_with('S') || line.len() < 10 {
            continue;
        }
        let kind = line.as_bytes()[1];
        let bytes = decode_hex_bytes(&line[2..])?;
        ensure!(bytes.len() >= 4, "truncated S-Record");
        let count = bytes[0] as usize;
        ensure!(bytes.len() == count + 1, "S-Record count mismatch");
        let sum: u8 = bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        ensure!(sum == 0xFF, "S-Record checksum mismatch");
        rec_count += 1;

        match kind {
            b'1' => {
                let addr = u16::from_be_bytes([bytes[1], bytes[2]]) as u32;
                chunks.push((addr, bytes[3..bytes.len() - 1].to_vec()));
            }
            b'2' => {
                let addr = ((bytes[1] as u32) << 16) | ((bytes[2] as u32) << 8) | (bytes[3] as u32);
                chunks.push((addr, bytes[4..bytes.len() - 1].to_vec()));
            }
            b'3' => {
                let addr = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
                chunks.push((addr, bytes[5..bytes.len() - 1].to_vec()));
            }
            b'7' if bytes.len() >= 6 => {
                entry = Some(u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]));
            }
            b'8' if bytes.len() >= 5 => {
                entry = Some(((bytes[1] as u32) << 16) | ((bytes[2] as u32) << 8) | (bytes[3] as u32));
            }
            b'9' if bytes.len() >= 4 => {
                entry = Some(u16::from_be_bytes([bytes[1], bytes[2]]) as u32);
            }
            _ => {}
        }
    }

    let (base, bin) = flatten_chunks(&chunks)?;
    let out_len = bin.len();
    Ok((
        bin,
        McuConvertReport {
            status: "ok".to_owned(),
            format: "motorola_srec".to_owned(),
            family: None,
            base_address: base,
            base_address_hex: format!("0x{base:08x}"),
            entry_address_hex: entry.map(|e| format!("0x{e:08x}")),
            record_count: rec_count,
            output_bytes: out_len,
            output_path: None,
        },
    ))
}

fn parse_uf2(bytes: &[u8]) -> Result<(Vec<u8>, McuConvertReport)> {
    ensure!(
        bytes.len() >= 512 && bytes.len() % 512 == 0,
        "UF2 file size must be a non-zero multiple of 512 bytes"
    );
    let mut chunks = Vec::new();
    let mut family: Option<String> = None;
    let mut block_count = 0usize;

    for blk in bytes.chunks_exact(512) {
        if !has_uf2_magic(blk) {
            continue;
        }
        let flags = u32::from_le_bytes([blk[8], blk[9], blk[10], blk[11]]);
        let target_addr = u32::from_le_bytes([blk[12], blk[13], blk[14], blk[15]]);
        let payload_len = u32::from_le_bytes([blk[16], blk[17], blk[18], blk[19]]) as usize;
        let family_id = u32::from_le_bytes([blk[28], blk[29], blk[30], blk[31]]);
        if (flags & 0x0000_2000) != 0 && family.is_none() {
            family = Some(format!("{} (0x{family_id:08x})", uf2_family_name(family_id)));
        }
        if (flags & 0x0000_0001) != 0 {
            continue; // not main flash
        }
        let dlen = payload_len.min(476);
        chunks.push((target_addr, blk[32..32 + dlen].to_vec()));
        block_count += 1;
    }

    let (base, bin) = flatten_chunks(&chunks)?;
    let out_len = bin.len();
    Ok((
        bin,
        McuConvertReport {
            status: "ok".to_owned(),
            format: "uf2".to_owned(),
            family,
            base_address: base,
            base_address_hex: format!("0x{base:08x}"),
            entry_address_hex: None,
            record_count: block_count,
            output_bytes: out_len,
            output_path: None,
        },
    ))
}

/// Auto-detect and convert Intel HEX (`.hex`), Motorola S-Record (`.srec`/`.s19`),
/// or Microsoft UF2 (`.uf2`) into a flat binary image + base address metadata.
pub fn convert_mcu_image_bytes(bytes: &[u8]) -> Result<(Vec<u8>, McuConvertReport)> {
    if has_uf2_magic(bytes) {
        return parse_uf2(bytes);
    }
    if has_intel_hex_header(bytes) {
        let text = std::str::from_utf8(bytes).context("Intel HEX is not UTF-8")?;
        return parse_intel_hex(text);
    }
    if has_srec_header(bytes) {
        let text = std::str::from_utf8(bytes).context("S-Record is not UTF-8")?;
        return parse_srec(text);
    }
    bail!("unrecognized MCU image format (expected Intel HEX, Motorola S-Record, or UF2)")
}

// ============================================================================
// CMSIS-SVD Peripheral MMIO Register Mapper + Built-in ESP32-S3 / STM32 Tables
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeripheralReg {
    pub peripheral: String,
    pub register: String,
    pub address: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SvdMap {
    pub device_name: String,
    pub by_address: BTreeMap<u64, PeripheralReg>,
}

fn parse_u64_auto(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn extract_xml_tag_text<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = block.find(&open)? + open.len();
    let e = block[s..].find(&close)? + s;
    Some(block[s..e].trim())
}

/// Pure-Rust CMSIS-SVD XML parser extracting `<peripheral>` base addresses and `<register>` offsets.
pub fn parse_cmsis_svd_xml(xml: &str) -> SvdMap {
    let mut map = SvdMap {
        device_name: extract_xml_tag_text(xml, "name")
            .unwrap_or("UnknownMCU")
            .to_owned(),
        by_address: BTreeMap::new(),
    };
    let mut periph_regs_cache: BTreeMap<String, Vec<(String, u64, Option<String>)>> =
        BTreeMap::new();

    let mut cursor = 0usize;
    while let Some(rel_start) = xml[cursor..].find("<peripheral") {
        let p_start = cursor + rel_start;
        let Some(rel_end) = xml[p_start..].find("</peripheral>") else {
            break;
        };
        let p_end = p_start + rel_end + "</peripheral>".len();
        let block = &xml[p_start..p_end];
        cursor = p_end;

        let tag_head_end = block.find('>').unwrap_or(0);
        let tag_head = &block[..tag_head_end];
        let derived_from = tag_head
            .find("derivedFrom=\"")
            .and_then(|i| {
                let r = &tag_head[i + 13..];
                r.find('"').map(|e| r[..e].to_owned())
            });

        let Some(pname) = extract_xml_tag_text(block, "name").map(str::to_owned) else {
            continue;
        };
        let Some(base_addr) =
            extract_xml_tag_text(block, "baseAddress").and_then(parse_u64_auto)
        else {
            continue;
        };

        let mut regs: Vec<(String, u64, Option<String>)> = Vec::new();
        if let Some(ref parent) = derived_from
            && let Some(inherited) = periph_regs_cache.get(parent)
        {
            regs.extend(inherited.iter().cloned());
        }

        let mut rc = 0usize;
        while let Some(rr) = block[rc..].find("<register>") {
            let rs = rc + rr;
            let Some(re_rel) = block[rs..].find("</register>") else {
                break;
            };
            let re = rs + re_rel + "</register>".len();
            let rblk = &block[rs..re];
            rc = re;

            if let Some(rname) = extract_xml_tag_text(rblk, "name")
                && let Some(off) =
                    extract_xml_tag_text(rblk, "addressOffset").and_then(parse_u64_auto)
            {
                let desc = extract_xml_tag_text(rblk, "description")
                    .map(|d| d.split_whitespace().collect::<Vec<_>>().join(" "));
                regs.push((rname.to_owned(), off, desc));
            }
        }

        for (rname, off, desc) in &regs {
            let addr = base_addr.saturating_add(*off);
            map.by_address.insert(
                addr,
                PeripheralReg {
                    peripheral: pname.clone(),
                    register: rname.clone(),
                    address: addr,
                    description: desc.clone(),
                },
            );
        }
        periph_regs_cache.insert(pname, regs);
    }

    map
}

/// Built-in MMIO peripheral maps for popular IoT chips (`esp32s3`, `esp32`, `stm32f4`, `stm32f1`)
/// so `cuts svd-apply esp32s3 ...` works out of the box with zero external SVD download.
pub fn builtin_svd_map(chip: &str) -> Result<SvdMap> {
    let mut map = SvdMap {
        device_name: chip.to_ascii_uppercase(),
        by_address: BTreeMap::new(),
    };
    let mut add = |p: &str, r: &str, addr: u64, desc: &str| {
        map.by_address.insert(
            addr,
            PeripheralReg {
                peripheral: p.to_owned(),
                register: r.to_owned(),
                address: addr,
                description: Some(desc.to_owned()),
            },
        );
    };
    match chip.trim().to_ascii_lowercase().as_str() {
        "esp32s3" | "esp32-s3" => {
            add("UART0", "FIFO", 0x6000_0000, "UART0 FIFO data");
            add("UART0", "STATUS", 0x6000_001C, "UART0 status");
            add("UART0", "CLKDIV", 0x6000_0014, "UART0 baud divider");
            add("SPI1", "CMD", 0x6000_2000, "SPI1 Flash command");
            add("SPI0", "CMD", 0x6000_3000, "SPI0 Cache command");
            add("GPIO", "OUT", 0x6000_4004, "GPIO0-31 output");
            add("GPIO", "OUT_W1TS", 0x6000_4008, "GPIO0-31 set");
            add("GPIO", "OUT_W1TC", 0x6000_400C, "GPIO0-31 clear");
            add("GPIO", "OUT1", 0x6000_4010, "GPIO32-48 output");
            add("GPIO", "ENABLE", 0x6000_4020, "GPIO0-31 output enable");
            add("GPIO", "IN", 0x6000_403C, "GPIO0-31 input");
            add("EFUSE", "RD_MAC_SPI_SYS_0", 0x6000_7044, "Factory MAC address low");
            add("RTC_CNTL", "OPTIONS0", 0x6000_8000, "RTC power & reset control");
            add("I2S0", "CONF", 0x6000_F000, "I2S0 audio config");
            add("UART1", "FIFO", 0x6001_0000, "UART1 FIFO data");
            add("I2C0", "SCL_LOW_PERIOD", 0x6001_3000, "I2C0 master config");
            add("LEDC", "CH0_CONF0", 0x6001_9000, "LEDC PWM channel 0");
            add("SPI2", "CMD", 0x6002_4000, "SPI2 GP-SPI / LCD bus");
            add("SPI3", "CMD", 0x6002_5000, "SPI3 GP-SPI");
            add("I2C1", "SCL_LOW_PERIOD", 0x6002_7000, "I2C1 master config");
            add("I2S1", "CONF", 0x6002_D000, "I2S1 audio config");
            add("USB_SERIAL_JTAG", "EP1", 0x6003_8000, "USB Serial/JTAG FIFO");
            add("LCD_CAM", "LCD_CLOCK", 0x6004_1000, "LCD/Camera controller");
            add("SYSTEM", "PERIP_CLK_EN0", 0x600C_0018, "Peripheral clock gate 0");
        }
        "esp32" => {
            add("UART0", "FIFO", 0x3FF4_0000, "UART0 FIFO");
            add("GPIO", "OUT", 0x3FF4_4004, "GPIO0-31 output");
            add("GPIO", "ENABLE", 0x3FF4_4020, "GPIO0-31 enable");
            add("GPIO", "IN", 0x3FF4_403C, "GPIO0-31 input");
            add("RTC_CNTL", "OPTIONS0", 0x3FF4_8000, "RTC control");
            add("I2S0", "CONF", 0x3FF4_F000, "I2S0 audio");
            add("UART1", "FIFO", 0x3FF5_0000, "UART1 FIFO");
            add("I2C0", "CTR", 0x3FF5_3004, "I2C0 control");
            add("LEDC", "HSCH0_CONF0", 0x3FF5_9000, "LEDC PWM");
        }
        "stm32f1" | "stm32f4" => {
            add("TIM2", "CR1", 0x4000_0000, "Timer 2 control");
            add("USART2", "SR", 0x4000_4400, "USART2 status");
            add("USART2", "DR", 0x4000_4404, "USART2 data");
            add("I2C1", "CR1", 0x4000_5400, "I2C1 control");
            add("USART1", "SR", 0x4001_3800, "USART1 status (F1)");
            add("USART1", "DR", 0x4001_3804, "USART1 data (F1)");
            add("USART1", "SR_F4", 0x4001_1000, "USART1 status (F4)");
            add("USART1", "DR_F4", 0x4001_1004, "USART1 data (F4)");
            add("SPI1", "CR1", 0x4001_3000, "SPI1 control");
            add("SPI1", "DR", 0x4001_300C, "SPI1 data");
            add("GPIOA", "ODR_F1", 0x4001_080C, "GPIOA output (F1)");
            add("GPIOB", "ODR_F1", 0x4001_0C0C, "GPIOB output (F1)");
            add("GPIOC", "ODR_F1", 0x4001_100C, "GPIOC output (F1)");
            add("GPIOA", "ODR_F4", 0x4002_0014, "GPIOA output (F4)");
            add("GPIOB", "ODR_F4", 0x4002_0414, "GPIOB output (F4)");
            add("RCC", "CR_F1", 0x4002_1000, "RCC clock control (F1)");
            add("RCC", "CR_F4", 0x4002_3800, "RCC clock control (F4)");
        }
        other => bail!(
            "unknown built-in SVD chip '{other}' (supported: esp32s3, esp32, stm32f4, stm32f1; or pass a .svd file path)"
        ),
    }
    Ok(map)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SvdAnnotateReport {
    pub status: String,
    pub device: String,
    pub registers_loaded: usize,
    pub files_processed: usize,
    pub annotations_applied: usize,
    pub hits_sample: Vec<String>,
}

/// Annotate raw hex MMIO addresses (e.g. `0x60004004`) inside C/C++ pseudocode with peripheral
/// register names (`GPIO->OUT /* 0x60004004 */`).
pub fn annotate_source_with_svd(source: &str, svd: &SvdMap) -> (String, usize, Vec<String>) {
    let mut out = String::with_capacity(source.len() + 256);
    let mut hits = 0usize;
    let mut sample = Vec::new();
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut last_copy = 0usize;

    while i + 10 <= bytes.len() {
        if bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
            let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                j += 1;
            }
            let hlen = j - (i + 2);
            if prev_ok
                && (7..=8).contains(&hlen)
                && let Ok(addr) = u64::from_str_radix(&source[i + 2..j], 16)
                && let Some(reg) = svd.by_address.get(&addr)
            {
                out.push_str(&source[last_copy..i]);
                let label = format!("{}->{}", reg.peripheral, reg.register);
                out.push_str(&format!("{label} /* {} */", &source[i..j]));
                hits += 1;
                if sample.len() < 32 {
                    sample.push(format!("{} -> {label}", &source[i..j]));
                }
                last_copy = j;
                i = j;
                continue;
            }
            i = j;
            continue;
        }
        i += 1;
    }
    out.push_str(&source[last_copy..]);
    (out, hits, sample)
}

pub fn load_svd_from_arg(svd_or_chip: &str) -> Result<SvdMap> {
    let p = Path::new(svd_or_chip);
    if p.is_file() {
        let xml = fs::read_to_string(p).with_context(|| format!("reading SVD {}", p.display()))?;
        return Ok(parse_cmsis_svd_xml(&xml));
    }
    builtin_svd_map(svd_or_chip)
}

pub fn apply_svd_to_path(
    svd_or_chip: &str,
    input: &Path,
    output: Option<&Path>,
) -> Result<SvdAnnotateReport> {
    let svd = load_svd_from_arg(svd_or_chip)?;
    let mut files = Vec::new();
    if input.is_file() {
        files.push(input.to_path_buf());
    } else if input.is_dir() {
        let mut stack = vec![input.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = fs::read_dir(&d) else { continue };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Some(ext) = p.extension().and_then(|e| e.to_str())
                    && matches!(
                        ext.to_ascii_lowercase().as_str(),
                        "c" | "cpp" | "cc" | "h" | "hpp" | "txt"
                    )
                {
                    files.push(p);
                }
            }
        }
    }

    let mut total_hits = 0usize;
    let mut sample = Vec::new();
    for f in &files {
        let Ok(src) = fs::read_to_string(f) else { continue };
        let (ann, hits, s) = annotate_source_with_svd(&src, &svd);
        total_hits += hits;
        for h in s {
            if sample.len() < 32 {
                sample.push(h);
            }
        }
        if let Some(out) = output {
            if input.is_file() {
                if let Some(p) = out.parent()
                    && !p.as_os_str().is_empty()
                {
                    fs::create_dir_all(p)?;
                }
                fs::write(out, ann)?;
            } else if let Ok(rel) = f.strip_prefix(input) {
                let dest = out.join(rel);
                if let Some(p) = dest.parent() {
                    fs::create_dir_all(p)?;
                }
                fs::write(dest, ann)?;
            }
        }
    }

    Ok(SvdAnnotateReport {
        status: "ok".to_owned(),
        device: svd.device_name,
        registers_loaded: svd.by_address.len(),
        files_processed: files.len(),
        annotations_applied: total_hits,
        hits_sample: sample,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_intel_hex_and_uf2_to_flat_binary() {
        // Intel HEX: linear base 0x0800_0000, 4 bytes DE AD BE EF at offset 0
        let ihex = ":020000040800F2\n:04000000DEADBEEFC4\n:00000001FF\n";
        assert!(has_intel_hex_header(ihex.as_bytes()));
        let (bin, rep) = convert_mcu_image_bytes(ihex.as_bytes()).unwrap();
        assert_eq!(rep.format, "intel_hex");
        assert_eq!(rep.base_address, 0x0800_0000);
        assert_eq!(bin, vec![0xDE, 0xAD, 0xBE, 0xEF]);

        // UF2 512-byte block for ESP32-S3
        let mut uf2 = vec![0u8; 512];
        uf2[0..4].copy_from_slice(&UF2_MAGIC_START0.to_le_bytes());
        uf2[4..8].copy_from_slice(&UF2_MAGIC_START1.to_le_bytes());
        uf2[8..12].copy_from_slice(&0x0000_2000u32.to_le_bytes()); // familyID present
        uf2[12..16].copy_from_slice(&0x4200_0000u32.to_le_bytes());
        uf2[16..20].copy_from_slice(&4u32.to_le_bytes());
        uf2[28..32].copy_from_slice(&0xC47E_5767u32.to_le_bytes()); // ESP32-S3
        uf2[32..36].copy_from_slice(&[1, 2, 3, 4]);
        uf2[508..512].copy_from_slice(&UF2_MAGIC_END.to_le_bytes());
        assert!(has_uf2_magic(&uf2));
        let (ubin, urep) = convert_mcu_image_bytes(&uf2).unwrap();
        assert_eq!(urep.format, "uf2");
        assert!(urep.family.unwrap().contains("ESP32-S3"));
        assert_eq!(ubin, vec![1, 2, 3, 4]);
    }

    #[test]
    fn parses_cmsis_svd_and_annotates_mmio_addresses() {
        let svd_xml = r#"
<device>
  <name>STM32_DEMO</name>
  <peripherals>
    <peripheral>
      <name>USART1</name>
      <baseAddress>0x40013800</baseAddress>
      <registers>
        <register>
          <name>DR</name>
          <addressOffset>0x04</addressOffset>
          <description>Data register</description>
        </register>
      </registers>
    </peripheral>
  </peripherals>
</device>"#;
        let map = parse_cmsis_svd_xml(svd_xml);
        let c = "*(volatile uint32_t*)0x40013804 = ch;";
        let (ann, hits, _) = annotate_source_with_svd(c, &map);
        assert_eq!(hits, 1);
        assert!(ann.contains("USART1->DR /* 0x40013804 */"), "{ann}");

        let esp = builtin_svd_map("esp32s3").unwrap();
        let (e_ann, e_hits, _) = annotate_source_with_svd("*(uint32_t*)0x60004004 = 1;", &esp);
        assert_eq!(e_hits, 1);
        assert!(e_ann.contains("GPIO->OUT /* 0x60004004 */"), "{e_ann}");
    }
}

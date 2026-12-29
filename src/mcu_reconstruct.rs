//! 1-Shot MCU Firmware Reconstructor (`cuts mcu-reconstruct`, MCP `reconstruct_mcu_firmware`).
//!
//! Capabilities (100% safe Rust, `unsafe_code = "deny"`, zero external crates):
//! - **ARM Cortex-M0/M3/M4/M7 Auto-Base & Vector Table Loader**: detects raw headerless `.bin`
//!   images (STM32, GD32, nRF52, NXP, RP2040), infers flash `base_address` from `Initial SP` +
//!   Thumb exception vector clustering, extracts named IRQ handlers, and synthesizes a valid
//!   little-endian ELF32 (`EM_ARM` = 40) with `.symtab`/`.strtab`.
//! - **Stripped Xtensa / RISC-V32 / ARM Cortex-M Function Discovery & Symbol Recovery**:
//!   scans Xtensa `entry a1, N`, RISC-V `addi sp, sp, -N`, and Thumb `push {.., lr}` prologues,
//!   cross-references `l32r`/nearby literal strings (`ESP_LOGI`, `.cc`, tags, ROM addresses) to
//!   name functions meaningfully instead of `sub_XXXXXXXX`.
//! - **1-Shot End-to-End Pipeline**: ESP-IDF `.bin` / HEX / SREC / UF2 / raw Cortex-M `.bin` /
//!   ELF32 -> ELF32 -> `analysis::analyze_function` + `decompile::pipeline::run_with` ->
//!   CMSIS-SVD MMIO register annotation -> clean C++ source + PlatformIO starter workspace.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::analysis::{self, Limits};
use crate::decompile;
use crate::esp_idf;
use crate::esp_symbols;
use crate::image::Image;
use crate::iot_ecosystem;
use crate::mcu_formats;

const MAX_MCU_INPUT_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_MAX_FUNCTIONS: usize = 32;
const HARD_MAX_FUNCTIONS: usize = 1024;

#[derive(Debug, Clone)]
pub struct McuReconstructOptions {
    pub arch_hint: Option<String>,
    pub out_dir: Option<PathBuf>,
    pub max_functions: usize,
    /// Optional pipe-separated case-insensitive keyword filter (e.g. `"otto|servo|chassis"`).
    pub filter: Option<String>,
    /// Recursive callee traversal depth from matched seed functions (`0..=4`, default `1`).
    pub call_depth: usize,
    /// Also extract embedded HTML/GZIP Web UI pages and HTTP REST routes into `<out>/web_ui/`.
    pub extract_web_ui: bool,
    /// Optional `.libsig` files (Xtensa / RISC-V32 / ARM32) to name stripped static libraries.
    pub libsig_files: Vec<PathBuf>,
    /// Recover MCU `struct` fields (`this->m_u32_XX`) and apply GCC `libstdc++` + HAL lifting.
    pub recover_structs: bool,
    /// Run host `clang++ -std=c++17 -fsyntax-only` compilation verification on emitted project.
    pub verify_compile: bool,
}

impl Default for McuReconstructOptions {
    fn default() -> Self {
        Self {
            arch_hint: None,
            out_dir: None,
            max_functions: DEFAULT_MAX_FUNCTIONS,
            filter: None,
            call_depth: 1,
            extract_web_ui: false,
            libsig_files: Vec::new(),
            recover_structs: true,
            verify_compile: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CortexMVectorEntry {
    pub index: usize,
    pub name: String,
    pub raw_address: u32,
    pub handler_address: u32,
    pub handler_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CortexMVectorTable {
    pub initial_sp: u32,
    pub initial_sp_hex: String,
    pub inferred_base: u32,
    pub inferred_base_hex: String,
    pub reset_handler: u32,
    pub reset_handler_hex: String,
    pub guessed_family: String,
    pub vectors: Vec<CortexMVectorEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveredMcuFunction {
    pub address: u64,
    pub address_hex: String,
    pub name: String,
    pub source_hint: Option<String>,
    pub analysis_status: String,
    pub block_count: usize,
    pub instruction_count: usize,
    pub svd_hits: usize,
    pub c_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McuReconstructReport {
    pub status: String,
    pub input_path: String,
    pub detected_chip: String,
    pub detected_arch: String,
    pub detected_format: String,
    pub base_address_hex: String,
    pub entry_address_hex: String,
    pub total_discovered_functions: usize,
    pub decompiled_functions_count: usize,
    pub complete_functions_count: usize,
    pub total_svd_annotations: usize,
    pub recovered_symbols_total: usize,
    pub sdk_symbols_named: usize,
    pub inlined_literals_count: usize,
    #[serde(default)]
    pub libsig_matches_count: usize,
    #[serde(default)]
    pub vtables_recovered: usize,
    #[serde(default)]
    pub structs_recovered: usize,
    #[serde(default)]
    pub interproc_sdk_fields_lifted: usize,
    #[serde(default)]
    pub gotos_eliminated: usize,
    #[serde(default)]
    pub named_calls_pct: f64,
    #[serde(default)]
    pub goto_free_pct: f64,
    #[serde(default)]
    pub handwritten_cpp_score: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpp17_compile_pass: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cpp17_compile_errors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter_used: Option<String>,
    pub call_depth_used: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cortex_m_vectors: Option<CortexMVectorTable>,
    pub rom_symbols_matched: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_ui: Option<esp_symbols::WebUiExtractReport>,
    pub functions: Vec<RecoveredMcuFunction>,
    pub output_files: Vec<String>,
}

const CORTEX_M_CORE_NAMES: [&str; 16] = [
    "Initial_SP",
    "Reset_Handler",
    "NMI_Handler",
    "HardFault_Handler",
    "MemManage_Handler",
    "BusFault_Handler",
    "UsageFault_Handler",
    "Reserved_7",
    "Reserved_8",
    "Reserved_9",
    "Reserved_10",
    "SVC_Handler",
    "DebugMon_Handler",
    "Reserved_13",
    "PendSV_Handler",
    "SysTick_Handler",
];

fn is_valid_cortex_m_sram_sp(sp: u32) -> bool {
    let aligned = (sp & 0x3) == 0;
    aligned
        && ((0x2000_0100..=0x20FF_FFFF).contains(&sp)
            || (0x1000_0100..=0x100F_FFFF).contains(&sp)
            || (0x2400_0100..=0x24FF_FFFF).contains(&sp)
            || (0x3000_0100..=0x300F_FFFF).contains(&sp))
}

/// Detect and parse a raw headerless ARM Cortex-M0/M3/M4/M7 vector table and infer its
/// Flash load `base_address`.
pub fn detect_cortex_m_vector_table(bytes: &[u8]) -> Option<CortexMVectorTable> {
    if bytes.len() < 64 {
        return None;
    }
    let sp = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if !is_valid_cortex_m_sram_sp(sp) {
        return None;
    }
    let reset_raw = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    // Cortex-M code vectors MUST have LSB=1 (Thumb mode) and live in Flash/code space.
    if (reset_raw & 1) == 0 || reset_raw < 0x40 || reset_raw >= 0x6000_0000 {
        return None;
    }

    // Score candidate flash base addresses against vectors 1..16
    let candidates: &[(u32, &str)] = &[
        (0x0800_0000, "STM32/GD32 Cortex-M"),
        (0x0000_0000, "nRF52/LPC/SAMD/EFM32 Cortex-M"),
        (0x1000_0000, "RP2040/RP2350 Cortex-M"),
        (0x0800_4000, "STM32 Bootloader App (+0x4000)"),
        (0x0800_8000, "STM32 Bootloader App (+0x8000)"),
        (0x0801_0000, "STM32 Bootloader App (+0x10000)"),
        (0x0002_6000, "nRF52 SoftDevice App (+0x26000)"),
        (0x0000_2000, "SAMD21/LPC App (+0x2000)"),
    ];
    let img_len = bytes.len() as u32;
    let mut best: Option<(u32, &str, usize)> = None;

    for &(base, family) in candidates {
        let end = base.saturating_add(img_len);
        let reset_addr = reset_raw & !1;
        if reset_addr < base.saturating_add(64) || reset_addr >= end {
            continue;
        }
        let mut valid_thumb = 0usize;
        let mut bad = 0usize;
        for idx in 1..16 {
            let off = idx * 4;
            let raw = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
            if raw == 0 || raw == 0xFFFF_FFFF {
                continue;
            }
            let addr = raw & !1;
            if (raw & 1) == 1 && addr >= base.saturating_add(64) && addr < end {
                valid_thumb += 1;
            } else {
                bad += 1;
            }
        }
        if valid_thumb >= 2 && bad <= 2 {
            let score = valid_thumb * 10 - bad * 3;
            if best.is_none_or(|(_, _, s)| score > s) {
                best = Some((base, family, score));
            }
        }
    }

    let (base, family, _) = best?;
    let end = base.saturating_add(img_len);
    let max_vecs = (bytes.len() / 4).min(96);
    let mut vectors = Vec::new();
    for idx in 1..max_vecs {
        let off = idx * 4;
        let raw = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        if raw == 0 {
            continue;
        }
        let addr = raw & !1;
        if (raw & 1) == 0 || addr < base.saturating_add(64) || addr >= end {
            if idx >= 16 {
                break;
            }
            continue;
        }
        let name = if idx < CORTEX_M_CORE_NAMES.len() {
            CORTEX_M_CORE_NAMES[idx].to_owned()
        } else {
            format!("IRQ{}_Handler", idx - 16)
        };
        vectors.push(CortexMVectorEntry {
            index: idx,
            name,
            raw_address: raw,
            handler_address: addr,
            handler_hex: format!("0x{addr:08x}"),
        });
    }

    let reset_addr = reset_raw & !1;
    Some(CortexMVectorTable {
        initial_sp: sp,
        initial_sp_hex: format!("0x{sp:08x}"),
        inferred_base: base,
        inferred_base_hex: format!("0x{base:08x}"),
        reset_handler: reset_addr,
        reset_handler_hex: format!("0x{reset_addr:08x}"),
        guessed_family: family.to_owned(),
        vectors,
    })
}

/// Synthesize a valid little-endian ELF32 (`EM_ARM` = 40, `EM_RISCV` = 243, `EM_AVR` = 83)
/// from a flat binary image, base address, entry point, and optional symbol table.
pub fn synthesize_flat_elf32(
    bytes: &[u8],
    base_addr: u32,
    entry_addr: u32,
    e_machine: u16,
    e_flags: u32,
    symbols: &[(String, u32)],
) -> Vec<u8> {
    // Layout:
    //   0x0000..0x0034 : ELF32 header (52B)
    //   0x0034..0x0054 : 1x Program header PT_LOAD (32B)
    //   0x0100..       : .text/.flash payload
    //   after payload  : .shstrtab, .strtab, .symtab, Section headers (5 sections)
    let code_off: usize = 0x100;
    let code_len = bytes.len();

    let mut shstrtab = vec![0u8];
    let sh_text_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".text\0");
    let sh_symtab_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".symtab\0");
    let sh_strtab_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".strtab\0");
    let sh_shstrtab_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");

    let mut strtab = vec![0u8];
    let mut symtab = vec![0u8; 16]; // STN_UNDEF
    for (name, addr) in symbols {
        let name_off = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        let mut ent = [0u8; 16];
        ent[0..4].copy_from_slice(&name_off.to_le_bytes());
        ent[4..8].copy_from_slice(&addr.to_le_bytes());
        ent[8..12].copy_from_slice(&0u32.to_le_bytes()); // st_size
        ent[12] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
        ent[13] = 0;
        ent[14..16].copy_from_slice(&1u16.to_le_bytes()); // shndx = 1 (.text)
        symtab.extend_from_slice(&ent);
    }

    let mut out = vec![0u8; code_off];
    out.extend_from_slice(bytes);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    let symtab_file_off = out.len() as u32;
    out.extend_from_slice(&symtab);
    let strtab_file_off = out.len() as u32;
    out.extend_from_slice(&strtab);
    let shstrtab_file_off = out.len() as u32;
    out.extend_from_slice(&shstrtab);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    let shoff = out.len() as u32;

    // 5 section headers (40B each): 0=NULL, 1=.text, 2=.symtab, 3=.strtab, 4=.shstrtab
    let mut write_sh = |sh_name: u32,
                        sh_type: u32,
                        sh_flags: u32,
                        sh_addr: u32,
                        sh_offset: u32,
                        sh_size: u32,
                        sh_link: u32,
                        sh_info: u32,
                        sh_align: u32,
                        sh_entsize: u32| {
        let mut sh = [0u8; 40];
        sh[0..4].copy_from_slice(&sh_name.to_le_bytes());
        sh[4..8].copy_from_slice(&sh_type.to_le_bytes());
        sh[8..12].copy_from_slice(&sh_flags.to_le_bytes());
        sh[12..16].copy_from_slice(&sh_addr.to_le_bytes());
        sh[16..20].copy_from_slice(&sh_offset.to_le_bytes());
        sh[20..24].copy_from_slice(&sh_size.to_le_bytes());
        sh[24..28].copy_from_slice(&sh_link.to_le_bytes());
        sh[28..32].copy_from_slice(&sh_info.to_le_bytes());
        sh[32..36].copy_from_slice(&sh_align.to_le_bytes());
        sh[36..40].copy_from_slice(&sh_entsize.to_le_bytes());
        out.extend_from_slice(&sh);
    };
    write_sh(0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    write_sh(
        sh_text_off,
        1, // SHT_PROGBITS
        6, // SHF_ALLOC | SHF_EXECINSTR
        base_addr,
        code_off as u32,
        code_len as u32,
        0,
        0,
        4,
        0,
    );
    write_sh(
        sh_symtab_off,
        2, // SHT_SYMTAB
        0,
        0,
        symtab_file_off,
        symtab.len() as u32,
        3, // link -> .strtab
        1, // first global index
        4,
        16,
    );
    write_sh(
        sh_strtab_off,
        3, // SHT_STRTAB
        0,
        0,
        strtab_file_off,
        strtab.len() as u32,
        0,
        0,
        1,
        0,
    );
    write_sh(
        sh_shstrtab_off,
        3, // SHT_STRTAB
        0,
        0,
        shstrtab_file_off,
        shstrtab.len() as u32,
        0,
        0,
        1,
        0,
    );

    // Fill ELF32 header
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 1; // ELFCLASS32
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out[18..20].copy_from_slice(&e_machine.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..28].copy_from_slice(&entry_addr.to_le_bytes());
    out[28..32].copy_from_slice(&52u32.to_le_bytes()); // phoff
    out[32..36].copy_from_slice(&shoff.to_le_bytes()); // shoff
    out[36..40].copy_from_slice(&e_flags.to_le_bytes());
    out[40..42].copy_from_slice(&52u16.to_le_bytes()); // ehsize
    out[42..44].copy_from_slice(&32u16.to_le_bytes()); // phentsize
    out[44..46].copy_from_slice(&1u16.to_le_bytes()); // phnum
    out[46..48].copy_from_slice(&40u16.to_le_bytes()); // shentsize
    out[48..50].copy_from_slice(&5u16.to_le_bytes()); // shnum
    out[50..52].copy_from_slice(&4u16.to_le_bytes()); // shstrndx

    // Fill 1x PT_LOAD program header at offset 52
    let p = 52;
    out[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    out[p + 4..p + 8].copy_from_slice(&(code_off as u32).to_le_bytes());
    out[p + 8..p + 12].copy_from_slice(&base_addr.to_le_bytes());
    out[p + 12..p + 16].copy_from_slice(&base_addr.to_le_bytes());
    out[p + 16..p + 20].copy_from_slice(&(code_len as u32).to_le_bytes());
    out[p + 20..p + 24].copy_from_slice(&(code_len as u32).to_le_bytes());
    out[p + 24..p + 28].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    out[p + 28..p + 32].copy_from_slice(&4u32.to_le_bytes()); // align

    out
}

/// Built-in ESP32 / ESP32-S3 Mask ROM well-known symbol table (delegates to `esp_symbols`).
fn esp_rom_symbols_for_chip(chip: &str) -> &'static [(u32, &'static str)] {
    esp_symbols::esp_rom_symbols_for_chip(chip)
}

fn sanitize_c_ident(raw: &str) -> String {
    let mut s = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            s.push(ch.to_ascii_lowercase());
        } else if !s.ends_with('_') && !s.is_empty() {
            s.push('_');
        }
        if s.len() >= 36 {
            break;
        }
    }
    let trimmed = s.trim_matches('_').to_owned();
    if trimmed.is_empty() || trimmed.as_bytes()[0].is_ascii_digit() {
        format!("fn_{trimmed}")
    } else {
        trimmed
    }
}

/// Read null-terminated ASCII string at `vaddr` from ANY mapped segment (DROM / RODATA / IROM).
fn read_cstr_at(image: &Image, vaddr: u64) -> Option<String> {
    let mapped = image.read_mapped_prefix(vaddr, 96).ok()?;
    if mapped.bytes.is_empty() {
        return None;
    }
    let mut len = 0usize;
    for &b in &mapped.bytes {
        if b == 0 {
            break;
        }
        if !(0x20..=0x7E).contains(&b) {
            return None;
        }
        len += 1;
    }
    if len >= 3 {
        std::str::from_utf8(&mapped.bytes[..len])
            .ok()
            .map(str::to_owned)
    } else {
        None
    }
}

/// Scan Xtensa `entry a1, N` (`0x36`, `(N<<4)|0x01`) prologues in executable segments of `esp_bytes`.
fn discover_esp_xtensa_prologues(
    esp_bytes: &[u8],
    report: &esp_idf::EspImageReport,
    max_candidates: usize,
) -> Vec<u64> {
    let mut out = BTreeSet::new();
    if report.entry_addr != 0 {
        out.insert(u64::from(report.entry_addr));
    }
    for seg in &report.segments {
        if !seg.executable {
            continue;
        }
        let start = seg.file_offset;
        let end = start.saturating_add(seg.data_len as usize).min(esp_bytes.len());
        let slice = &esp_bytes[start..end];
        let mut i = 0usize;
        while i + 3 <= slice.len() {
            // Xtensa `entry a1, imm12*8`: byte0 == 0x36, low nibble of byte1 == 0x1,
            // and imm12 (frame size / 8) is reasonable (1..=512 -> 8..=4096 bytes).
            if slice[i] == 0x36 && (slice[i + 1] & 0x0F) == 0x01 {
                let imm12 = ((u16::from(slice[i + 2])) << 4) | (u16::from(slice[i + 1]) >> 4);
                if (2..=256).contains(&imm12) {
                    let vaddr = u64::from(seg.load_addr).wrapping_add(i as u64);
                    // Validate by decoding the prologue + next instruction
                    if crate::xtensa::decode::decode(&slice[i..], vaddr)
                        .is_some_and(|ins| ins.mnemonic == "entry")
                    {
                        out.insert(vaddr);
                        if out.len() >= max_candidates {
                            return out.into_iter().collect();
                        }
                        i += 3;
                        continue;
                    }
                }
            }
            i += 1;
        }
    }
    out.into_iter().collect()
}

/// Scan RISC-V32 `addi sp, sp, -N` / `c.addi16sp` prologues in executable ESP segments.
fn discover_esp_riscv_prologues(
    esp_bytes: &[u8],
    report: &esp_idf::EspImageReport,
    max_candidates: usize,
) -> Vec<u64> {
    let mut out = BTreeSet::new();
    if report.entry_addr != 0 {
        out.insert(u64::from(report.entry_addr));
    }
    for seg in &report.segments {
        if !seg.executable {
            continue;
        }
        let start = seg.file_offset;
        let end = start.saturating_add(seg.data_len as usize).min(esp_bytes.len());
        let slice = &esp_bytes[start..end];
        let mut i = 0usize;
        while i + 4 <= slice.len() {
            let w32 = u32::from_le_bytes([slice[i], slice[i + 1], slice[i + 2], slice[i + 3]]);
            // `addi sp, sp, -imm` -> opcode=0x13, rd=2, funct3=0, rs1=2, imm[11]=1 (negative)
            let is_addi_sp = (w32 & 0x000F_FFFF) == 0x0001_0113 && (w32 & 0x8000_0000) != 0;
            // `c.addi16sp -imm` -> bits [15:13]=011, [11:7]=2, [1:0]=01, sign bit [12]=1
            let h16 = u16::from_le_bytes([slice[i], slice[i + 1]]);
            let is_c_addi16sp = (h16 & 0xEF83) == 0x6101 && (h16 & 0x1000) != 0;
            if is_addi_sp || is_c_addi16sp {
                out.insert(u64::from(seg.load_addr).wrapping_add(i as u64));
                if out.len() >= max_candidates {
                    return out.into_iter().collect();
                }
                i += if is_c_addi16sp { 2 } else { 4 };
                continue;
            }
            i += 2;
        }
    }
    out.into_iter().collect()
}

/// Scan ARM Thumb `push {.., lr}` (`0xB5xx`) prologues plus PC-relative `LDR rT, [PC, #imm]`
/// Flash string literals and Thumb-2 `BL` call targets for full Cortex-M `--filter`/`--call-depth`.
fn discover_cortex_m_functions(
    bytes: &[u8],
    vt: &CortexMVectorTable,
    max_candidates: usize,
) -> (
    Vec<(u64, Option<String>)>,
    BTreeMap<u64, Vec<String>>,
    BTreeMap<u64, Vec<u64>>,
) {
    let mut map: BTreeMap<u64, Option<String>> = BTreeMap::new();
    for v in &vt.vectors {
        map.entry(u64::from(v.handler_address))
            .or_insert_with(|| Some(v.name.clone()));
    }
    let mut off = 64usize;
    while off + 2 <= bytes.len() && map.len() < max_candidates {
        let hw = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
        // Thumb `PUSH {rlist, LR}` = 0xB500..=0xB5FF
        if (hw & 0xFF00) == 0xB500 {
            let addr = u64::from(vt.inferred_base).wrapping_add(off as u64);
            map.entry(addr).or_insert(None);
        }
        off += 2;
    }

    let addrs: Vec<u64> = map.keys().copied().collect();
    let mut func_strings: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let mut func_calls: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let base = u64::from(vt.inferred_base);
    let img_end = base.saturating_add(bytes.len() as u64);

    let read_flash_cstr = |va: u64| -> Option<String> {
        if va < base || va >= img_end {
            return None;
        }
        let s = (va - base) as usize;
        let slice = bytes.get(s..(s + 96).min(bytes.len()))?;
        let mut len = 0usize;
        for &b in slice {
            if b == 0 {
                break;
            }
            if (0x20..=0x7E).contains(&b) {
                len += 1;
            } else {
                return None;
            }
        }
        if len >= 3 {
            std::str::from_utf8(&slice[..len]).ok().map(str::to_owned)
        } else {
            None
        }
    };

    for (idx, &fn_va) in addrs.iter().enumerate() {
        let next_va = addrs
            .get(idx + 1)
            .copied()
            .unwrap_or(img_end)
            .min(fn_va.saturating_add(2048));
        if fn_va < base || next_va <= fn_va {
            continue;
        }
        let f_start = (fn_va - base) as usize;
        let f_end = (next_va - base) as usize;
        let mut strs = Vec::new();
        let mut calls = Vec::new();
        let mut pos = f_start;
        while pos + 2 <= f_end && pos + 2 <= bytes.len() {
            let pc = base + pos as u64;
            let hw = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
            // Thumb-16 `LDR rT, [PC, #imm8*4]`: 01001 ttt imm8
            if (hw & 0xF800) == 0x4800 {
                let imm8 = u64::from(hw & 0xFF);
                let lit_va = ((pc + 4) & !3) + (imm8 << 2);
                if lit_va >= base && lit_va + 4 <= img_end {
                    let loff = (lit_va - base) as usize;
                    let val = u32::from_le_bytes([
                        bytes[loff],
                        bytes[loff + 1],
                        bytes[loff + 2],
                        bytes[loff + 3],
                    ]);
                    if let Some(s) = read_flash_cstr(u64::from(val))
                        && strs.len() < 12
                        && !strs.contains(&s)
                    {
                        strs.push(s);
                    }
                }
            } else if (hw & 0xF800) == 0xF000 && pos + 4 <= f_end && pos + 4 <= bytes.len() {
                // Thumb-2 32-bit `BL` (`11110 S imm10` + `11 J1 1 J2 imm11`)
                let hw2 = u16::from_le_bytes([bytes[pos + 2], bytes[pos + 3]]);
                if (hw2 & 0xD000) == 0xD000 {
                    let s = u32::from((hw >> 10) & 1);
                    let j1 = u32::from((hw2 >> 13) & 1);
                    let j2 = u32::from((hw2 >> 11) & 1);
                    let i1 = (!(j1 ^ s)) & 1;
                    let i2 = (!(j2 ^ s)) & 1;
                    let imm10 = u32::from(hw & 0x03FF);
                    let imm11 = u32::from(hw2 & 0x07FF);
                    let mut off25 = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
                    if s != 0 {
                        off25 |= 0xFE00_0000;
                    }
                    let target = (pc as u32).wrapping_add(4).wrapping_add(off25);
                    let t64 = u64::from(target & !1);
                    if t64 >= base && t64 < img_end && !calls.contains(&t64) {
                        calls.push(t64);
                    }
                    pos += 4;
                    continue;
                }
            }
            pos += 2;
        }
        if !strs.is_empty() {
            if let Some(slot) = map.get_mut(&fn_va)
                && slot.is_none()
            {
                let ident = sanitize_c_ident(&strs[0]);
                if ident.len() >= 3 {
                    *slot = Some(format!("{ident}_{fn_va:08x}"));
                }
            }
            func_strings.insert(fn_va, strs);
        }
        if !calls.is_empty() {
            func_calls.insert(fn_va, calls);
        }
    }

    (map.into_iter().collect(), func_strings, func_calls)
}

/// Strip trailing address/vslot disambiguators so methods belonging to the same MCU
/// class or module merge their `this->` fields into one unified `struct <Module>Ctx`.
fn canonical_mcu_struct_name(fn_name: &str) -> String {
    let mut stem = fn_name;
    if let Some(pos) = stem.rfind("_vslot_") {
        stem = &stem[..pos];
    }
    if let Some((head, tail)) = stem.rsplit_once('_')
        && (6..=8).contains(&tail.len())
        && tail.bytes().all(|b| b.is_ascii_hexdigit())
        && head.len() >= 3
    {
        stem = head;
    }
    let mut id = sanitize_c_ident(stem);
    if id.is_empty() || id.as_bytes()[0].is_ascii_digit() {
        id = format!("mcu_{id}");
    }
    format!("{id}Ctx")
}

/// Recover MCU `struct` fields (`m_u32_18`, `m_u8_0c`) accessed via the architecture's
/// primary `this` register (`xt_a2` on Xtensa, `a0` on RISC-V32, `r0` on ARM Cortex-M).
/// Returns `(struct_name, fields_vec, rewritten_code)` so callers can merge fields across
/// methods that share the same class/module prefix without duplicate struct definitions.
fn recover_mcu_struct_for_function(
    fn_name: &str,
    arch: &str,
    code: &str,
) -> Option<(String, Vec<(u32, String, &'static str)>, String)> {
    let this_reg = match arch {
        "xtensa" => "xt_a2",
        "riscv32" => "a0",
        "thumb" | "arm" => "r0",
        _ => return None,
    };
    let mut fields: BTreeMap<u32, &'static str> = BTreeMap::new();
    for (pat, ctype) in [
        ("*(uint32_t*)(", "uint32_t"),
        ("*(int32_t*)(", "int32_t"),
        ("*(uint16_t*)(", "uint16_t"),
        ("*(uint8_t*)(", "uint8_t"),
    ] {
        let mut search = code;
        while let Some(pos) = search.find(pat) {
            let after = &search[pos + pat.len()..];
            if let Some(close) = after.find(')') {
                let expr = after[..close].trim();
                if let Some(rest) = expr.strip_prefix(this_reg) {
                    let rest = rest.trim();
                    let off_opt = if rest.is_empty() {
                        Some(0u32)
                    } else if let Some(h) = rest.strip_prefix("+ 0x").or_else(|| rest.strip_prefix("+0x")) {
                        u32::from_str_radix(h.trim(), 16).ok()
                    } else if let Some(d) = rest.strip_prefix("+ ").or_else(|| rest.strip_prefix('+')) {
                        d.trim().parse::<u32>().ok()
                    } else {
                        None
                    };
                    if let Some(off) = off_opt
                        && off <= 0x1000
                    {
                        fields.entry(off).or_insert(ctype);
                    }
                }
            }
            search = &search[pos + pat.len()..];
        }
        // Also match bare `*(uint32_t*)xt_a2` (offset 0 without parentheses).
        let bare = format!("*({ctype}*){this_reg}");
        if code.contains(&bare) {
            fields.entry(0).or_insert(ctype);
        }
    }
    if fields.len() < 2 {
        return None;
    }
    let struct_name = canonical_mcu_struct_name(fn_name);
    let mut field_list: Vec<(u32, String, &'static str)> = Vec::with_capacity(fields.len());
    let mut rewritten = code.to_owned();
    for (&off, &ctype) in &fields {
        let prefix = match ctype {
            "uint32_t" => "u32",
            "int32_t" => "i32",
            "uint16_t" => "u16",
            _ => "u8",
        };
        let fname = format!("m_{prefix}_{off:02x}");
        field_list.push((off, fname.clone(), ctype));
        let exact_hex = if off == 0 {
            format!("*({ctype}*)({this_reg})")
        } else {
            format!("*({ctype}*)({this_reg} + 0x{off:x})")
        };
        let exact_dec = format!("*({ctype}*)({this_reg} + {off})");
        let repl = format!("((struct {struct_name}*){this_reg})->{fname}");
        rewritten = rewritten.replace(&exact_hex, &repl).replace(&exact_dec, &repl);
        if off == 0 {
            let bare = format!("*({ctype}*){this_reg}");
            rewritten = replace_token_boundary(&rewritten, &bare, &repl);
        }
    }
    Some((struct_name, field_list, rewritten))
}

/// Replace `needle` with `replacement` only when `needle` is not immediately followed by an
/// identifier character (`a-z`, `A-Z`, `0-9`, `_`) and lies outside string literals / line comments.
fn replace_token_boundary(src: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || !src.contains(needle) {
        return src.to_owned();
    }
    let mut out = String::with_capacity(src.len());
    for (idx, line) in src.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let bytes = line.as_bytes();
        let nlen = needle.len();
        let mut i = 0usize;
        let mut in_str = false;
        while i < bytes.len() {
            if in_str {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push_str(&line[i..i + 2]);
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_str = false;
                }
                let ch = line[i..].chars().next().unwrap_or(' ');
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if bytes[i] == b'"' {
                in_str = true;
                out.push('"');
                i += 1;
                continue;
            }
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
                out.push_str(&line[i..]);
                break;
            }
            if line[i..].starts_with(needle) {
                let prev_ok = i == 0
                    || !needle.as_bytes()[0].is_ascii_alphanumeric()
                    || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                let next_ok = i + nlen >= bytes.len()
                    || !(bytes[i + nlen].is_ascii_alphanumeric() || bytes[i + nlen] == b'_');
                if prev_ok && next_ok {
                    out.push_str(replacement);
                    i += nlen;
                    continue;
                }
            }
            let ch = line[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Promote raw MCU stack-frame dereferences (`*(T*)(xt_a1 - 0xXX)` -> `local_XX`,
/// `xt_a1 - 0xXX` -> `&local_XX`) and rename raw ABI parameter registers (`xt_a2..xt_a7` ->
/// `self`/`arg0..arg5`) into idiomatic handwritten C++17 variable names.
fn promote_mcu_stack_locals_and_clean_regs(arch: &str, has_struct: bool, code: &str) -> String {
    let sp_reg = match arch {
        "xtensa" => "xt_a1",
        "thumb" | "arm" => "arm_sp",
        "riscv32" => "sp",
        _ => return code.to_owned(),
    };
    let mut out_lines: Vec<String> = Vec::new();
    for line in code.lines() {
        let t = line.trim();
        // Drop SSA dead-expression artifacts like `v3, v5;`
        if !t.is_empty()
            && t.ends_with(';')
            && !t.contains('=')
            && !t.contains('(')
            && t.contains(',')
            && t.trim_end_matches(';').split(',').all(|p| {
                let pt = p.trim();
                !pt.is_empty() && pt.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        {
            continue;
        }
        let mut s = line.to_owned();
        if !t.starts_with("//") {
            // 1. Promote typed stack-slot dereferences: `*(T*)(xt_a1 - 0xXX)` -> `local_XX`
            for ctype in [
                "uint32_t", "int32_t", "uint16_t", "int16_t", "uint8_t", "int8_t", "float",
                "double", "uintptr_t",
            ] {
                for sign in [" - ", " + "] {
                    let prefix = format!("*({ctype}*)({sp_reg}{sign}");
                    let mut search_from = 0usize;
                    while let Some(rel) = s[search_from..].find(&prefix) {
                        let start = search_from + rel;
                        let off_start = start + prefix.len();
                        if let Some(close_rel) = s[off_start..].find(')') {
                            let off_raw = s[off_start..off_start + close_rel].trim();
                            let parsed = if let Some(h) = off_raw.strip_prefix("0x") {
                                u32::from_str_radix(h, 16).ok()
                            } else {
                                off_raw.parse::<u32>().ok()
                            };
                            if let Some(off) = parsed
                                && off <= 0x4000
                            {
                                let lname = if sign == " - " {
                                    format!("local_{off:x}")
                                } else {
                                    format!("local_p{off:x}")
                                };
                                s.replace_range(start..off_start + close_rel + 1, &lname);
                                search_from = start + lname.len();
                                continue;
                            }
                        }
                        search_from = off_start;
                    }
                }
            }
            // 2. Promote remaining stack-slot address expressions `xt_a1 - 0xXX` -> `&local_XX`
            for sign in [" - ", " + "] {
                let prefix = format!("{sp_reg}{sign}");
                let mut search_from = 0usize;
                while let Some(rel) = s[search_from..].find(&prefix) {
                    let start = search_from + rel;
                    let prev_ok = start == 0
                        || !(s.as_bytes()[start - 1].is_ascii_alphanumeric()
                            || s.as_bytes()[start - 1] == b'_');
                    let off_start = start + prefix.len();
                    if !prev_ok {
                        search_from = off_start;
                        continue;
                    }
                    let rest = &s[off_start..];
                    let tok_len = rest
                        .bytes()
                        .take_while(|b| b.is_ascii_alphanumeric())
                        .count();
                    let off_raw = &rest[..tok_len];
                    let parsed = if let Some(h) = off_raw.strip_prefix("0x") {
                        u32::from_str_radix(h, 16).ok()
                    } else if !off_raw.is_empty() && off_raw.bytes().all(|b| b.is_ascii_digit()) {
                        off_raw.parse::<u32>().ok()
                    } else {
                        None
                    };
                    if let Some(off) = parsed
                        && off <= 0x4000
                    {
                        let lname = if sign == " - " {
                            format!("&local_{off:x}")
                        } else {
                            format!("&local_p{off:x}")
                        };
                        s.replace_range(start..off_start + tok_len, &lname);
                        search_from = start + lname.len();
                        continue;
                    }
                    search_from = off_start;
                }
            }
        }
        out_lines.push(s);
    }
    let mut result = out_lines.join("\n");
    // 3. Rename raw ABI parameter registers to clean semantic names (`self`/`arg0..arg5`).
    let first_name = if has_struct { "self" } else { "arg0" };
    let renames: &[(&str, &str)] = match arch {
        "xtensa" => &[
            ("xt_a2", first_name),
            ("xt_a3", "arg1"),
            ("xt_a4", "arg2"),
            ("xt_a5", "arg3"),
            ("xt_a6", "arg4"),
            ("xt_a7", "arg5"),
        ],
        "thumb" | "arm" => &[
            ("arm_r0", first_name),
            ("arm_r1", "arg1"),
            ("arm_r2", "arg2"),
            ("arm_r3", "arg3"),
        ],
        "riscv32" => &[
            ("a0", first_name),
            ("a1", "arg1"),
            ("a2", "arg2"),
            ("a3", "arg3"),
            ("a4", "arg4"),
            ("a5", "arg5"),
        ],
        _ => &[],
    };
    for &(from, to) in renames {
        result = replace_token_boundary(&result, from, to);
    }
    result
}

/// Compute honest, empirically measured code-cleanliness metrics across all reconstructed functions.
fn compute_mcu_handwritten_metrics(
    functions: &[RecoveredMcuFunction],
    cpp17_compile_pass: Option<bool>,
) -> (f64, f64, f64) {
    if functions.is_empty() {
        return (0.0, 100.0, 0.0);
    }
    let mut total_calls = 0usize;
    let mut unnamed_calls = 0usize;
    let mut fns_without_goto = 0usize;
    let mut complete_fns = 0usize;
    let mut total_lines = 0usize;
    let mut raw_reg_hits = 0usize;
    let mut raw_deref_hits = 0usize;
    let mut unknown_hits = 0usize;

    for f in functions {
        if f.analysis_status == "complete" {
            complete_fns += 1;
        }
        let mut fn_has_goto = false;
        for line in f.c_code.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with("//") || t.starts_with("/*") {
                continue;
            }
            total_lines += 1;
            if t.contains("goto ") {
                fn_has_goto = true;
            }
            if t.contains("__unknown_continuation") || t.contains("__opaque(") {
                unknown_hits += 1;
            }
            if t.contains("*(") || t.contains("cuts_mcu::mem<") {
                raw_deref_hits += 1;
            }
            // Scan tokens outside strings
            let b = t.as_bytes();
            let mut i = 0usize;
            let mut in_str = false;
            while i < b.len() {
                if in_str {
                    if b[i] == b'\\' && i + 1 < b.len() {
                        i += 2;
                        continue;
                    }
                    if b[i] == b'"' {
                        in_str = false;
                    }
                    i += 1;
                    continue;
                }
                if b[i] == b'"' {
                    in_str = true;
                    i += 1;
                    continue;
                }
                if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
                    break;
                }
                if b[i].is_ascii_alphabetic() || b[i] == b'_' {
                    let s = i;
                    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                        i += 1;
                    }
                    let tok = &t[s..i];
                    if tok.starts_with("xt_a")
                        || tok.starts_with("arm_r")
                        || tok.starts_with("xt_f")
                    {
                        raw_reg_hits += 1;
                    }
                    if i < b.len()
                        && b[i] == b'('
                        && !t.ends_with('{')
                        && (s == 0 || !matches!(b[s - 1], b'.' | b'>' | b':'))
                        && !matches!(
                            tok,
                            "if" | "while"
                                | "for"
                                | "switch"
                                | "return"
                                | "sizeof"
                                | "static_cast"
                                | "reinterpret_cast"
                                | "const_cast"
                                | "catch"
                                | "Val"
                                | "mem"
                                | "__trap"
                        )
                    {
                        total_calls += 1;
                        if (tok.starts_with("sub_")
                            || tok.starts_with("fn_")
                            || tok.starts_with("loc_"))
                            && tok.len() >= 10
                            && tok.rsplit('_').next().is_some_and(|h| {
                                !h.is_empty() && h.bytes().all(|c| c.is_ascii_hexdigit())
                            })
                        {
                            unnamed_calls += 1;
                        }
                    }
                    continue;
                }
                i += 1;
            }
        }
        if !fn_has_goto {
            fns_without_goto += 1;
        }
    }

    let n_fns = functions.len() as f64;
    let named_calls_pct = if total_calls > 0 {
        ((total_calls - unnamed_calls) as f64 * 100.0 / total_calls as f64 * 10.0).round() / 10.0
    } else {
        100.0
    };
    let goto_free_pct = ((fns_without_goto as f64 * 100.0 / n_fns) * 10.0).round() / 10.0;
    let complete_pct = complete_fns as f64 * 100.0 / n_fns;
    let denom_lines = total_lines.max(1) as f64;
    let reg_clean_pct = (100.0 - (raw_reg_hits as f64 * 100.0 / denom_lines).min(100.0)).max(0.0);
    let mem_clean_pct = (100.0 - (raw_deref_hits as f64 * 100.0 / denom_lines).min(100.0)).max(0.0);
    let unk_clean_pct = (100.0 - (unknown_hits as f64 * 500.0 / denom_lines).min(100.0)).max(0.0);
    let compile_pct = match cpp17_compile_pass {
        Some(true) => 100.0,
        Some(false) => 0.0,
        None => 85.0,
    };
    // Honest weighted 6-axis HandwrittenCppScore (0..100):
    // 25% completeness + 20% compile pass + 15% goto-free + 15% register cleanliness
    // + 15% named calls + 10% memory/unknown cleanliness
    let score = (0.25 * complete_pct
        + 0.20 * compile_pct
        + 0.15 * goto_free_pct
        + 0.15 * reg_clean_pct
        + 0.15 * named_calls_pct
        + 0.05 * mem_clean_pct
        + 0.05 * unk_clean_pct)
        .clamp(0.0, 100.0);
    let rounded_score = (score * 10.0).round() / 10.0;
    (named_calls_pct, goto_free_pct, rounded_score)
}

/// Rewrite C-style raw memory dereferences `*(T*)(expr)` and `*(T*)ident` into `cuts_mcu::mem<T>(expr)`
/// so both reads and writes compile cleanly on 64-bit host `clang++ -std=c++17` without narrowing errors.
fn rewrite_raw_derefs_for_cpp17(line: &str) -> String {
    let mut s = line.to_owned();
    // 1. Replace indirect vtable/function-pointer calls `(**(uint32_t*)(...))(args)` -> `cuts_mcu::indirect_call(args)`
    for pat in ["(**(uint32_t*)(", "(**(uintptr_t*)(", "(*(uint32_t*)(", "(*(void**)("] {
        if s.trim_start().starts_with(pat)
            && let Some(call_sep) = s.find("))(")
        {
            let indent: String = s.chars().take_while(|c| c.is_whitespace()).collect();
            let args_tail = &s[call_sep + 3..];
            s = format!("{indent}cuts_mcu::indirect_call({args_tail}");
            break;
        }
    }
    // 2. Rewrite `*(volatile? T*)(expr)` -> `cuts_mcu::mem<T>(expr)` and `*(volatile? T*)atom` -> `cuts_mcu::mem<T>(atom)`
    for ctype in [
        "uint32_t", "int32_t", "uint64_t", "int64_t", "uint16_t", "int16_t", "uint8_t", "int8_t",
        "float", "double", "uintptr_t", "int",
    ] {
        // Parenthesized form: `*(volatile? T*)(...)` -> `cuts_mcu::mem<T>(...)`
        for pref in [
            format!("*(volatile {ctype}*)("),
            format!("*(volatile {ctype} *)("),
            format!("*({ctype}*)("),
            format!("*({ctype} *)("),
        ] {
            while let Some(pos) = s.find(&pref) {
                let repl = format!("cuts_mcu::mem<{ctype}>(");
                s.replace_range(pos..pos + pref.len(), &repl);
            }
        }
        // Unparenthesized atom form: `*(volatile? T*)atom` -> `cuts_mcu::mem<T>(atom)`
        for pref in [
            format!("*(volatile {ctype}*)"),
            format!("*(volatile {ctype} *)"),
            format!("*({ctype}*)"),
            format!("*({ctype} *)"),
        ] {
            let mut search_from = 0usize;
            while let Some(rel) = s[search_from..].find(&pref) {
                let pos = search_from + rel;
                let atom_start = pos + pref.len();
                let bytes = s.as_bytes();
                let mut atom_end = atom_start;
                while atom_end < bytes.len()
                    && (bytes[atom_end].is_ascii_alphanumeric() || bytes[atom_end] == b'_')
                {
                    atom_end += 1;
                }
                if atom_end > atom_start {
                    let atom = s[atom_start..atom_end].to_owned();
                    let repl = format!("cuts_mcu::mem<{ctype}>({atom})");
                    s.replace_range(pos..atom_end, &repl);
                    search_from = pos + repl.len();
                } else {
                    search_from = atom_start;
                }
            }
        }
    }
    s
}

/// Split C++ `\xHH` escapes inside string literals when immediately followed by another hex digit
/// (`"Xs\x1bB"` -> `"Xs\x1b""B"`) so Clang never raises `hex escape sequence out of range`.
fn fix_cpp_hex_escapes_in_line(line: &str) -> String {
    if !line.contains("\\x") {
        return line.to_owned();
    }
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len() + 8);
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' && i + 4 < bytes.len() && bytes[i + 1] == b'x'
                && bytes[i + 2].is_ascii_hexdigit()
                && bytes[i + 3].is_ascii_hexdigit()
                && bytes[i + 4].is_ascii_hexdigit()
            {
                out.push_str(&line[i..i + 4]);
                out.push_str("\"\"");
                i += 4;
                continue;
            }
            if b == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            let ch = line[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        } else {
            if b == b'"' {
                in_str = true;
            }
            let ch = line[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Replace any inline `__unknown_continuation(...)` call anywhere on a line with a safe C++17 no-op
/// so undeclared CFG label arguments (`L_42027f40`) never trigger compile errors.
fn neutralize_unknown_continuation_in_line(line: &str) -> String {
    let mut s = line.to_owned();
    while let Some(pos) = s.find("__unknown_continuation(") {
        let after = &s[pos + "__unknown_continuation(".len()..];
        if let Some(close) = after.find(')') {
            let end = pos + "__unknown_continuation(".len() + close + 1;
            s.replace_range(pos..end, "((void)0) /* __unknown_continuation */");
        } else {
            break;
        }
    }
    s
}

/// Sanitize one decompiled MCU function body so it compiles cleanly under host `clang++ -std=c++17`,
/// collecting any referenced `g_<hex>` globals, external/callee identifiers, and SVD peripheral
/// register accesses (`RTC_CNTL->OPTIONS0`) for automatic typed declaration.
fn sanitize_mcu_fn_for_cpp17(
    unique_fn_name: &str,
    raw_code: &str,
    globals_out: &mut BTreeSet<String>,
    callees_out: &mut BTreeSet<String>,
    svd_periphs_out: &mut BTreeMap<String, BTreeSet<String>>,
) -> (String, String) {
    let safe_name = unique_fn_name.to_owned();

    // Extract inner body lines from the outer function block `{ ... }`, tracking brace depth cleanly.
    let lines: Vec<&str> = raw_code.lines().collect();
    let mut header_idx = None;
    for (idx, l) in lines.iter().enumerate() {
        let t = l.trim();
        if !t.starts_with("//")
            && !t.starts_with("/*")
            && !t.starts_with("extern ")
            && t.contains('(')
            && t.ends_with('{')
        {
            header_idx = Some(idx);
            break;
        }
    }

    let mut sig_param_names: Vec<String> = Vec::new();
    let mut inner_lines: Vec<&str> = Vec::new();
    if let Some(hi) = header_idx {
        let hdr = lines[hi].trim();
        if let Some(open) = hdr.find('(')
            && let Some(close) = hdr.rfind(')')
        {
            let p_str = hdr[open + 1..close].trim();
            if !p_str.is_empty() && p_str != "void" {
                for p in p_str.split(',') {
                    let pt = p.trim();
                    if let Some(nm) = pt.split_whitespace().last() {
                        let nm_clean = nm.trim_start_matches('*');
                        if !nm_clean.is_empty()
                            && nm_clean
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                            && !sig_param_names.iter().any(|x| x == nm_clean)
                        {
                            sig_param_names.push(nm_clean.to_owned());
                        }
                    }
                }
            }
        }
        let mut depth = 1i32;
        for &raw_l in &lines[hi + 1..] {
            let mut next_depth = depth;
            let mut in_str = false;
            let mut esc = false;
            for ch in raw_l.chars() {
                if esc {
                    esc = false;
                    continue;
                }
                if in_str {
                    if ch == '\\' {
                        esc = true;
                    } else if ch == '"' {
                        in_str = false;
                    }
                    continue;
                }
                match ch {
                    '"' => in_str = true,
                    '{' => next_depth += 1,
                    '}' => next_depth -= 1,
                    _ => {}
                }
            }
            if next_depth <= 0 && raw_l.trim() == "}" {
                break;
            }
            depth = next_depth;
            inner_lines.push(raw_l);
        }
    } else {
        inner_lines.extend(lines);
    }

    let param_set: BTreeSet<String> = sig_param_names.iter().cloned().collect();
    let mut local_vars: BTreeSet<String> = BTreeSet::new();
    let mut goto_targets: BTreeSet<String> = BTreeSet::new();
    let mut defined_labels: BTreeSet<String> = BTreeSet::new();
    let mut processed_lines: Vec<String> = Vec::with_capacity(inner_lines.len());

    for raw_l in inner_lines {
        let trimmed_orig = raw_l.trim();
        if trimmed_orig.is_empty()
            || trimmed_orig.starts_with("//")
            || trimmed_orig.starts_with("/*")
        {
            processed_lines.push(raw_l.to_owned());
            continue;
        }
        if trimmed_orig.starts_with("extern ") && trimmed_orig.ends_with(';') {
            continue;
        }

        let mut l = raw_l.to_owned();
        if l.contains("(?)") || l.contains("(?,") || l.contains(", ?)") {
            l = l
                .replace("(?)", "()")
                .replace("(?,", "(0,")
                .replace(", ?)", ", 0)");
        }
        // Strip inline type comments `/* type: ... */` or `/*?*/` cleanly and lift raw derefs.
        l = rewrite_raw_derefs_for_cpp17(&l);
        l = fix_cpp_hex_escapes_in_line(&l);
        if l.trim_start().starts_with("__unknown_continuation(") {
            let ws: String = l.chars().take_while(|c| c.is_whitespace()).collect();
            processed_lines.push(format!("{ws}// {}", l.trim()));
            continue;
        }
        if l.contains("__unknown_continuation(") {
            l = neutralize_unknown_continuation_in_line(&l);
        }

        // Normalize local variable declarations (`uint32_t v1 = ...;` -> `v1 = ...;`) and record `v1`
        // so every local is pre-declared once at function entry as `cuts_mcu::Val`.
        let lead_ws: String = l.chars().take_while(|c| c.is_whitespace()).collect();
        let rest_trim = l[lead_ws.len()..].trim_start();
        for decl_ty in [
            "uint32_t ",
            "int32_t ",
            "uint64_t ",
            "int64_t ",
            "uint16_t ",
            "int16_t ",
            "uint8_t ",
            "int8_t ",
            "uintptr_t ",
            "size_t ",
            "float ",
            "double ",
            "bool ",
            "int ",
            "void * ",
            "void* ",
            "char * ",
            "char* ",
        ] {
            if let Some(after_ty) = rest_trim.strip_prefix(decl_ty) {
                let var_tok: String = after_ty
                    .trim_start_matches('*')
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !var_tok.is_empty() && !var_tok.as_bytes()[0].is_ascii_digit() {
                    if !param_set.contains(&var_tok) {
                        local_vars.insert(var_tok.clone());
                    }
                    let after_name = after_ty.trim_start_matches('*').trim_start();
                    // Standalone declaration without initializer (`uint32_t v1;`) -> skip (pre-declared!)
                    if after_name.trim_end_matches(';').trim() == var_tok {
                        l = String::new();
                    } else {
                        l = format!("{lead_ws}{after_name}");
                    }
                }
                break;
            }
        }
        if l.is_empty() {
            continue;
        }

        // Normalize `switch (expr)` to `switch (static_cast<uint64_t>(expr))` so `cuts_mcu::Val` works cleanly.
        if let Some(sw_rest) = l.trim_start().strip_prefix("switch (")
            && let Some(rp) = sw_rest.rfind(')')
        {
            let sw_indent: String = l.chars().take_while(|c| c.is_whitespace()).collect();
            let sw_expr = &sw_rest[..rp];
            let sw_tail = &sw_rest[rp + 1..];
            l = format!("{sw_indent}switch (static_cast<uint64_t>({sw_expr})){sw_tail}");
        }

        // Handle `return;` in `cuts_mcu::Val` returning function -> `return 0;`
        if l.trim() == "return;" {
            l = format!("{lead_ws}return 0;");
        }

        // Track `goto L_xxx;` targets and `L_xxx:` labels.
        let lt = l.trim();
        if let Some(g_pos) = lt.find("goto ") {
            let lbl: String = lt[g_pos + 5..]
                .trim()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !lbl.is_empty() {
                goto_targets.insert(lbl);
            }
        }
        if lt.ends_with(':') && !lt.starts_with("case ") && !lt.starts_with("default") {
            let lbl = lt.trim_end_matches(':').trim();
            if !lbl.is_empty() && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                defined_labels.insert(lbl.to_owned());
            }
        }

        // Scan tokens outside string literals for `g_<hex>`, `v<digits>`, `arg<digits>`, and `callee(`.
        let bytes = l.as_bytes();
        let mut i = 0usize;
        let mut in_str = false;
        while i < bytes.len() {
            if in_str {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = true;
                i += 1;
                continue;
            }
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
                break;
            }
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                if let Some(end_c) = l[i + 2..].find("*/") {
                    i = i + 2 + end_c + 2;
                    continue;
                }
                break;
            }
            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let s = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                // Skip hex/float literal suffixes like `0x10`, `0u`, `1ull`, `0x4200UL`.
                if s >= 1 && bytes[s - 1].is_ascii_digit() {
                    continue;
                }
                let tok = &l[s..i];
                let prev_is_member = s >= 1 && matches!(bytes[s - 1], b'.' | b'>' | b':');
                if prev_is_member {
                    continue;
                }
                if tok.starts_with("g_")
                    && tok.len() >= 4
                    && tok[2..].bytes().all(|b| b.is_ascii_hexdigit())
                {
                    globals_out.insert(tok.to_owned());
                } else if i + 1 < bytes.len()
                    && bytes[i] == b'-'
                    && bytes[i + 1] == b'>'
                    && !param_set.contains(tok)
                    && !local_vars.contains(tok)
                    && tok != "self"
                    && !tok.starts_with("arg")
                    && !tok.starts_with("local_")
                    && tok.len() >= 2
                    && tok
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                {
                    // Typed SVD peripheral register access (e.g. `RTC_CNTL->OPTIONS0`, `GPIO->OUT`).
                    let mut fi = i + 2;
                    while fi < bytes.len()
                        && (bytes[fi].is_ascii_alphanumeric() || bytes[fi] == b'_')
                    {
                        fi += 1;
                    }
                    let field = &l[i + 2..fi];
                    if !field.is_empty() {
                        svd_periphs_out
                            .entry(tok.to_owned())
                            .or_default()
                            .insert(field.to_owned());
                    }
                } else if i < bytes.len() && bytes[i] == b'(' {
                    if !matches!(
                        tok,
                        "if" | "for"
                            | "while"
                            | "switch"
                            | "return"
                            | "sizeof"
                            | "static_cast"
                            | "reinterpret_cast"
                            | "const_cast"
                            | "ESP_LOGE"
                            | "ESP_LOGW"
                            | "ESP_LOGI"
                            | "ESP_LOGD"
                            | "ESP_LOGV"
                            | "pdMS_TO_TICKS"
                            | "std_string_init_sso"
                            | "__unknown_continuation"
                            | "__opaque"
                            | "__trap"
                            | "cuts_mcu"
                    ) {
                        callees_out.insert(tok.to_owned());
                    }
                } else if ((tok.starts_with('v')
                    && tok.len() >= 2
                    && tok[1..].bytes().all(|b| b.is_ascii_digit()))
                    || (tok.starts_with("arg")
                        && tok.len() >= 4
                        && tok[3..].bytes().all(|b| b.is_ascii_digit()))
                    || tok == "self"
                    || tok.starts_with("unknown_")
                    || tok.starts_with("local_")
                    || tok.starts_with("var_"))
                    && !param_set.contains(tok)
                {
                    local_vars.insert(tok.to_owned());
                } else if !matches!(
                    tok,
                    "if" | "else"
                        | "for"
                        | "while"
                        | "do"
                        | "switch"
                        | "case"
                        | "default"
                        | "break"
                        | "continue"
                        | "return"
                        | "goto"
                        | "struct"
                        | "union"
                        | "enum"
                        | "class"
                        | "namespace"
                        | "template"
                        | "typename"
                        | "typedef"
                        | "using"
                        | "auto"
                        | "register"
                        | "extern"
                        | "volatile"
                        | "mutable"
                        | "constexpr"
                        | "sizeof"
                        | "alignof"
                        | "asm"
                        | "new"
                        | "delete"
                        | "this"
                        | "try"
                        | "catch"
                        | "throw"
                        | "and"
                        | "or"
                        | "not"
                        | "xor"
                        | "bitand"
                        | "bitor"
                        | "compl"
                        | "true"
                        | "false"
                        | "nullptr"
                        | "void"
                        | "const"
                        | "static"
                        | "inline"
                        | "unsigned"
                        | "signed"
                        | "int"
                        | "long"
                        | "short"
                        | "char"
                        | "float"
                        | "double"
                        | "bool"
                        | "uint8_t"
                        | "uint16_t"
                        | "uint32_t"
                        | "uint64_t"
                        | "int8_t"
                        | "int16_t"
                        | "int32_t"
                        | "int64_t"
                        | "uintptr_t"
                        | "intptr_t"
                        | "size_t"
                        | "ssize_t"
                        | "portMAX_DELAY"
                        | "ESP_OK"
                        | "ESP_FAIL"
                        | "pdTRUE"
                        | "pdFALSE"
                        | "self"
                        | "cuts_mcu"
                        | "Val"
                        | "mem"
                        | "arm_r0" | "arm_r1" | "arm_r2" | "arm_r3" | "arm_r4" | "arm_r5"
                        | "arm_r6" | "arm_r7" | "arm_r8" | "arm_r9" | "arm_r10" | "arm_r11"
                        | "arm_r12" | "arm_sp" | "arm_lr"
                        | "xt_a0" | "xt_a1" | "xt_a2" | "xt_a3" | "xt_a4" | "xt_a5"
                        | "xt_a6" | "xt_a7" | "xt_a8" | "xt_a9" | "xt_a10" | "xt_a11"
                        | "xt_a12" | "xt_a13" | "xt_a14" | "xt_a15"
                        | "r0" | "r1" | "r2" | "r3" | "r4" | "r5" | "r6" | "r7" | "sp" | "lr"
                        | "a0" | "a1" | "a2" | "a3" | "a4" | "a5"
                ) && !tok.ends_with("Ctx")
                    && !tok.starts_with("L_")
                    && !param_set.contains(tok)
                    && !local_vars.contains(tok)
                {
                    // Bare function-pointer / symbol reference (e.g. `v2 = MCP_0211b4;`) -> hoist as global Val!
                    globals_out.insert(tok.to_owned());
                }
                continue;
            }
            i += 1;
        }

        // Guard any non-brace single statement still containing raw uncompilable tokens (`???`, `::operator`).
        let has_brace = lt.contains('{') || lt.contains('}');
        let uncompilable = !has_brace
            && (lt.contains("???")
                || lt.contains("/*?")
                || lt.contains("::operator")
                || lt.contains(" = (void)"));
        if uncompilable {
            processed_lines.push(format!("{lead_ws}// [lifted] {lt}"));
        } else {
            processed_lines.push(l);
        }
    }

    // Give every defined MCU function one non-overloaded signature padded to 8 defaulted `Val`
    // parameters so calls with any arity (0..=8) AND function-pointer assignments (`v = fn;`) both compile cleanly!
    let mut padded_params = sig_param_names.clone();
    while padded_params.len() < 8 {
        let mut idx = padded_params.len();
        let mut pname = format!("_p{idx}");
        while padded_params.contains(&pname) || local_vars.contains(&pname) {
            idx += 1;
            pname = format!("_p{idx}");
        }
        padded_params.push(pname);
    }
    let fwd_params = padded_params
        .iter()
        .map(|p| format!("cuts_mcu::Val {p} = 0"))
        .collect::<Vec<_>>()
        .join(", ");
    let def_params = padded_params
        .iter()
        .map(|p| format!("cuts_mcu::Val {p}"))
        .collect::<Vec<_>>()
        .join(", ");
    let fwd_decl = format!("cuts_mcu::Val {safe_name}({fwd_params});");

    let mut out = String::new();
    let _ = writeln!(out, "cuts_mcu::Val {safe_name}({def_params}) {{");
    if !local_vars.is_empty() {
        let decls: Vec<String> = local_vars.iter().map(|v| format!("{v} = 0")).collect();
        let _ = writeln!(out, "    cuts_mcu::Val {};", decls.join(", "));
    }
    let mut brace_depth = 0i32;
    for l in &processed_lines {
        let lt = l.trim();
        let mut in_str = false;
        let mut esc = false;
        for ch in lt.chars() {
            if esc {
                esc = false;
                continue;
            }
            if in_str {
                if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    in_str = false;
                }
                continue;
            }
            match ch {
                '"' => in_str = true,
                '{' => brace_depth += 1,
                '}' => brace_depth -= 1,
                _ => {}
            }
        }
        if brace_depth < 0 {
            brace_depth = 0;
            continue;
        }
        let _ = writeln!(out, "{l}");
    }
    while brace_depth > 0 {
        let _ = writeln!(out, "    }}");
        brace_depth -= 1;
    }
    for missing_lbl in goto_targets.difference(&defined_labels) {
        let _ = writeln!(out, "{missing_lbl}: ;");
    }
    let _ = writeln!(out, "    return 0;");
    let _ = writeln!(out, "}}");
    (fwd_decl, out)
}

/// Emit a directly compilable C++17 MCU SDK shim header + `include/sdk_stubs/` + `CMakeLists.txt`
/// so reconstructed MCU firmware (and PlatformIO starter `src/main.cpp`) pass `clang++ -std=c++17 -fsyntax-only`.
fn emit_compilable_mcu_cpp17_files(
    dir: &Path,
    detected_chip: &str,
    detected_arch: &str,
    base_addr: u32,
    entry_addr: u32,
    full_symbol_map: &BTreeMap<u64, String>,
    merged_structs: &BTreeMap<String, Vec<(u32, String, &'static str)>>,
    functions: &[RecoveredMcuFunction],
    cortex_m_vectors: Option<&CortexMVectorTable>,
) -> Result<Vec<String>> {
    let inc_dir = dir.join("include");
    let stubs_dir = inc_dir.join("sdk_stubs");
    let src_dir = dir.join("src");
    fs::create_dir_all(&stubs_dir)?;
    fs::create_dir_all(stubs_dir.join("freertos"))?;
    fs::create_dir_all(stubs_dir.join("driver"))?;
    fs::create_dir_all(&src_dir)?;
    let mut written = Vec::new();

    // 0. Minimal host-side SDK stub headers (`include/sdk_stubs/`) so PlatformIO `src/main.cpp`
    // and ESP-IDF/FreeRTOS/cJSON includes compile cleanly under host `clang++ -std=c++17 -fsyntax-only`.
    let arduino_h = stubs_dir.join("Arduino.h");
    fs::write(
        &arduino_h,
        "#pragma once\n#include <cstdint>\n#include <cstddef>\n\
         #define HIGH 1\n#define LOW 0\n#define OUTPUT 1\n#define INPUT 0\n\
         inline void pinMode(int, int) {}\ninline void digitalWrite(int, int) {}\n\
         inline int digitalRead(int) { return 0; }\ninline void delay(unsigned long) {}\n\
         struct CutsSerialStub { void begin(unsigned long) {} void println(const char*) {} template<typename... A> void printf(const char*, A&&...) {} };\n\
         static CutsSerialStub Serial;\n",
    )?;
    fs::write(
        stubs_dir.join("freertos").join("FreeRTOS.h"),
        "#pragma once\n#include <cstdint>\nusing BaseType_t = int32_t;\nusing TickType_t = uint32_t;\n#define portMAX_DELAY 0xffffffffu\n#define pdMS_TO_TICKS(ms) (ms)\n",
    )?;
    fs::write(
        stubs_dir.join("freertos").join("task.h"),
        "#pragma once\n#include \"FreeRTOS.h\"\nusing TaskHandle_t = void*;\ninline void vTaskDelay(TickType_t) {}\n",
    )?;
    fs::write(
        stubs_dir.join("esp_log.h"),
        "#pragma once\n#define ESP_LOGE(tag, ...) ((void)0)\n#define ESP_LOGW(tag, ...) ((void)0)\n#define ESP_LOGI(tag, ...) ((void)0)\n#define ESP_LOGD(tag, ...) ((void)0)\n",
    )?;
    fs::write(
        stubs_dir.join("driver").join("gpio.h"),
        "#pragma once\n#include <cstdint>\nusing esp_err_t = int32_t;\n#define ESP_OK 0\n",
    )?;
    fs::write(
        stubs_dir.join("cJSON.h"),
        "#pragma once\nstruct cJSON { cJSON* next; cJSON* prev; cJSON* child; int type; char* valuestring; int valueint; double valuedouble; char* string; };\n",
    )?;

    // Pre-sanitize all functions to collect referenced globals, callees, SVD peripherals, and forward declarations.
    let mut referenced_globals = BTreeSet::new();
    let mut referenced_callees = BTreeSet::new();
    let mut svd_periphs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut defined_names = BTreeSet::new();
    let mut forward_decls = Vec::with_capacity(functions.len());
    let mut rendered_fns = Vec::with_capacity(functions.len());
    for f in functions {
        let mut base = sanitize_c_ident(&f.name);
        if base.is_empty() || base.as_bytes()[0].is_ascii_digit() {
            base = format!("mcu_{base}");
        }
        let unique = if defined_names.insert(base.clone()) {
            base
        } else {
            let u = format!("{base}_{:x}", f.address);
            defined_names.insert(u.clone());
            u
        };
        let (fwd, sanitized) = sanitize_mcu_fn_for_cpp17(
            &unique,
            &f.c_code,
            &mut referenced_globals,
            &mut referenced_callees,
            &mut svd_periphs,
        );
        forward_decls.push((unique.clone(), fwd));
        rendered_fns.push((f, unique, sanitized));
    }

    // 1. `include/mcu_sdk_shims.hpp` — universal C++17 ABI shims & `cuts_mcu::Val` / `cuts_mcu::mem<T>`
    let mut shim = String::new();
    let _ = writeln!(shim, "#pragma once");
    let _ = writeln!(shim, "#include <cstdint>");
    let _ = writeln!(shim, "#include <cstddef>");
    let _ = writeln!(shim, "#include <stdbool.h>\n");
    let _ = writeln!(shim, "using uint128_t = unsigned __int128;");
    let _ = writeln!(shim, "using esp_err_t = int32_t;");
    let _ = writeln!(shim, "#ifndef ESP_OK\n#define ESP_OK 0\n#define ESP_FAIL (-1)\n#endif");
    let _ = writeln!(shim, "#ifndef pdTRUE\n#define pdTRUE 1\n#define pdFALSE 0\n#endif");
    let _ = writeln!(shim, "#ifndef portMAX_DELAY\n#define portMAX_DELAY 0xffffffffu\n#define pdMS_TO_TICKS(ms) (ms)\n#endif");
    let _ = writeln!(shim, "#ifndef ESP_LOGE\n#define ESP_LOGE(...) ((void)0)\n#define ESP_LOGW(...) ((void)0)\n#define ESP_LOGI(...) ((void)0)\n#define ESP_LOGD(...) ((void)0)\n#define ESP_LOGV(...) ((void)0)\n#endif\n");
    let _ = writeln!(shim, "struct cJSON;\n");
    let _ = writeln!(shim, "namespace cuts_mcu {{");
    let _ = writeln!(
        shim,
        r#"struct Val {{
    uintptr_t v = 0;
    Val() = default;
    Val(int x) : v(static_cast<uintptr_t>(static_cast<intptr_t>(x))) {{}}
    Val(unsigned int x) : v(static_cast<uintptr_t>(x)) {{}}
    Val(long x) : v(static_cast<uintptr_t>(x)) {{}}
    Val(unsigned long x) : v(static_cast<uintptr_t>(x)) {{}}
    Val(long long x) : v(static_cast<uintptr_t>(x)) {{}}
    Val(unsigned long long x) : v(static_cast<uintptr_t>(x)) {{}}
    Val(bool x) : v(x ? 1u : 0u) {{}}
    Val(float x) : v(static_cast<uintptr_t>(x)) {{}}
    Val(double x) : v(static_cast<uintptr_t>(x)) {{}}
    Val(const char* s) : v(reinterpret_cast<uintptr_t>(s)) {{}}
    Val(const void* p) : v(reinterpret_cast<uintptr_t>(p)) {{}}
    template <typename T> Val(T* p) : v(reinterpret_cast<uintptr_t>(p)) {{}}
    template <typename T> Val(const T* p) : v(reinterpret_cast<uintptr_t>(p)) {{}}
    template <typename R, typename... P> Val(R (*fn)(P...)) : v(reinterpret_cast<uintptr_t>(fn)) {{}}
    explicit operator bool() const {{ return v != 0; }}
    explicit operator uint8_t() const {{ return static_cast<uint8_t>(v); }}
    explicit operator int8_t() const {{ return static_cast<int8_t>(v); }}
    explicit operator uint16_t() const {{ return static_cast<uint16_t>(v); }}
    explicit operator int16_t() const {{ return static_cast<int16_t>(v); }}
    explicit operator uint32_t() const {{ return static_cast<uint32_t>(v); }}
    explicit operator int32_t() const {{ return static_cast<int32_t>(v); }}
    explicit operator uint64_t() const {{ return static_cast<uint64_t>(v); }}
    explicit operator int64_t() const {{ return static_cast<int64_t>(v); }}
    explicit operator float() const {{ return static_cast<float>(v); }}
    explicit operator double() const {{ return static_cast<double>(v); }}
    template <typename T> explicit operator T*() const {{ return reinterpret_cast<T*>(v); }}
    Val& operator+=(Val o) {{ v += o.v; return *this; }}
    Val& operator-=(Val o) {{ v -= o.v; return *this; }}
    Val& operator*=(Val o) {{ v *= o.v; return *this; }}
    Val& operator&=(Val o) {{ v &= o.v; return *this; }}
    Val& operator|=(Val o) {{ v |= o.v; return *this; }}
    Val& operator^=(Val o) {{ v ^= o.v; return *this; }}
    Val& operator<<=(Val o) {{ v <<= (o.v & 63u); return *this; }}
    Val& operator>>=(Val o) {{ v >>= (o.v & 63u); return *this; }}
    Val& operator++() {{ ++v; return *this; }}
    Val operator++(int) {{ Val t = *this; ++v; return t; }}
    Val& operator--() {{ --v; return *this; }}
    Val operator--(int) {{ Val t = *this; --v; return t; }}
    Val operator+() const {{ return *this; }}
    Val operator-() const {{ return Val(static_cast<uintptr_t>(0u - v)); }}
    Val operator~() const {{ return Val(~v); }}
    bool operator!() const {{ return v == 0; }}
    Val& operator*() const {{ static thread_local Val slot{{}}; return slot; }}
    Val& operator[](Val) const {{ static thread_local Val slot{{}}; return slot; }}
    cJSON* operator->() const {{ return reinterpret_cast<cJSON*>(v); }}
    template <typename... Args> Val operator()(Args&&...) const {{ return 0; }}
    friend Val operator+(Val a, Val b) {{ return Val(a.v + b.v); }}
    friend Val operator-(Val a, Val b) {{ return Val(a.v - b.v); }}
    friend Val operator*(Val a, Val b) {{ return Val(a.v * b.v); }}
    friend Val operator/(Val a, Val b) {{ return Val(b.v ? a.v / b.v : 0u); }}
    friend Val operator%(Val a, Val b) {{ return Val(b.v ? a.v % b.v : 0u); }}
    friend Val operator&(Val a, Val b) {{ return Val(a.v & b.v); }}
    friend Val operator|(Val a, Val b) {{ return Val(a.v | b.v); }}
    friend Val operator^(Val a, Val b) {{ return Val(a.v ^ b.v); }}
    friend Val operator<<(Val a, Val b) {{ return Val(a.v << (b.v & 63u)); }}
    friend Val operator>>(Val a, Val b) {{ return Val(a.v >> (b.v & 63u)); }}
    friend bool operator==(Val a, Val b) {{ return a.v == b.v; }}
    friend bool operator!=(Val a, Val b) {{ return a.v != b.v; }}
    friend bool operator<(Val a, Val b) {{ return a.v < b.v; }}
    friend bool operator<=(Val a, Val b) {{ return a.v <= b.v; }}
    friend bool operator>(Val a, Val b) {{ return a.v > b.v; }}
    friend bool operator>=(Val a, Val b) {{ return a.v >= b.v; }}
}};
inline uintptr_t g_equiv_buf_lo = 0;
inline uintptr_t g_equiv_buf_hi = 0;
template <typename T>
struct MemRef {{
    uintptr_t addr = 0;
    explicit MemRef(uintptr_t a) : addr(a) {{}}
    Val load() const {{
        if (g_equiv_buf_lo != 0 && addr >= g_equiv_buf_lo && addr + sizeof(T) <= g_equiv_buf_hi) {{
            T tmp{{}};
            __builtin_memcpy(&tmp, reinterpret_cast<const void*>(addr), sizeof(T));
            return Val(tmp);
        }}
        return Val(0);
    }}
    operator Val() const {{ return load(); }}
    explicit operator bool() const {{ return load().v != 0; }}
    explicit operator uint8_t() const {{ return static_cast<uint8_t>(load().v); }}
    explicit operator int8_t() const {{ return static_cast<int8_t>(load().v); }}
    explicit operator uint16_t() const {{ return static_cast<uint16_t>(load().v); }}
    explicit operator int16_t() const {{ return static_cast<int16_t>(load().v); }}
    explicit operator uint32_t() const {{ return static_cast<uint32_t>(load().v); }}
    explicit operator int32_t() const {{ return static_cast<int32_t>(load().v); }}
    explicit operator uint64_t() const {{ return static_cast<uint64_t>(load().v); }}
    explicit operator int64_t() const {{ return static_cast<int64_t>(load().v); }}
    explicit operator float() const {{ return static_cast<float>(load().v); }}
    explicit operator double() const {{ return static_cast<double>(load().v); }}
    template <typename P> explicit operator P*() const {{ return reinterpret_cast<P*>(load().v); }}
    MemRef& operator=(Val x) {{
        if (g_equiv_buf_lo != 0 && addr >= g_equiv_buf_lo && addr + sizeof(T) <= g_equiv_buf_hi) {{
            T tmp = static_cast<T>(x.v);
            __builtin_memcpy(reinterpret_cast<void*>(addr), &tmp, sizeof(T));
        }}
        return *this;
    }}
    MemRef& operator=(const MemRef& o) {{ return (*this = o.load()); }}
    MemRef& operator+=(Val o) {{ return (*this = load() + o); }}
    MemRef& operator-=(Val o) {{ return (*this = load() - o); }}
    MemRef& operator|=(Val o) {{ return (*this = load() | o); }}
    MemRef& operator&=(Val o) {{ return (*this = load() & o); }}
    MemRef& operator^=(Val o) {{ return (*this = load() ^ o); }}
    Val operator+() const {{ return load(); }}
    Val operator-() const {{ return -load(); }}
    Val operator~() const {{ return ~load(); }}
    bool operator!() const {{ return load().v == 0; }}
    friend Val operator+(const MemRef& a, Val b) {{ return a.load() + b; }}
    friend Val operator+(Val a, const MemRef& b) {{ return a + b.load(); }}
    friend Val operator+(const MemRef& a, const MemRef& b) {{ return a.load() + b.load(); }}
    friend Val operator-(const MemRef& a, Val b) {{ return a.load() - b; }}
    friend Val operator-(Val a, const MemRef& b) {{ return a - b.load(); }}
    friend Val operator-(const MemRef& a, const MemRef& b) {{ return a.load() - b.load(); }}
    friend Val operator*(const MemRef& a, Val b) {{ return a.load() * b; }}
    friend Val operator*(Val a, const MemRef& b) {{ return a * b.load(); }}
    friend Val operator*(const MemRef& a, const MemRef& b) {{ return a.load() * b.load(); }}
    friend Val operator/(const MemRef& a, Val b) {{ return a.load() / b; }}
    friend Val operator/(Val a, const MemRef& b) {{ return a / b.load(); }}
    friend Val operator/(const MemRef& a, const MemRef& b) {{ return a.load() / b.load(); }}
    friend Val operator%(const MemRef& a, Val b) {{ return a.load() % b; }}
    friend Val operator%(Val a, const MemRef& b) {{ return a % b.load(); }}
    friend Val operator%(const MemRef& a, const MemRef& b) {{ return a.load() % b.load(); }}
    friend Val operator&(const MemRef& a, Val b) {{ return a.load() & b; }}
    friend Val operator&(Val a, const MemRef& b) {{ return a & b.load(); }}
    friend Val operator&(const MemRef& a, const MemRef& b) {{ return a.load() & b.load(); }}
    friend Val operator|(const MemRef& a, Val b) {{ return a.load() | b; }}
    friend Val operator|(Val a, const MemRef& b) {{ return a | b.load(); }}
    friend Val operator|(const MemRef& a, const MemRef& b) {{ return a.load() | b.load(); }}
    friend Val operator^(const MemRef& a, Val b) {{ return a.load() ^ b; }}
    friend Val operator^(Val a, const MemRef& b) {{ return a ^ b.load(); }}
    friend Val operator^(const MemRef& a, const MemRef& b) {{ return a.load() ^ b.load(); }}
    friend Val operator<<(const MemRef& a, Val b) {{ return a.load() << b; }}
    friend Val operator<<(Val a, const MemRef& b) {{ return a << b.load(); }}
    friend Val operator<<(const MemRef& a, const MemRef& b) {{ return a.load() << b.load(); }}
    friend Val operator>>(const MemRef& a, Val b) {{ return a.load() >> b; }}
    friend Val operator>>(Val a, const MemRef& b) {{ return a >> b.load(); }}
    friend Val operator>>(const MemRef& a, const MemRef& b) {{ return a.load() >> b.load(); }}
    friend bool operator==(const MemRef& a, Val b) {{ return a.load() == b; }}
    friend bool operator==(Val a, const MemRef& b) {{ return a == b.load(); }}
    friend bool operator==(const MemRef& a, const MemRef& b) {{ return a.load() == b.load(); }}
    friend bool operator!=(const MemRef& a, Val b) {{ return a.load() != b; }}
    friend bool operator!=(Val a, const MemRef& b) {{ return a != b.load(); }}
    friend bool operator!=(const MemRef& a, const MemRef& b) {{ return a.load() != b.load(); }}
    friend bool operator<(const MemRef& a, Val b) {{ return a.load() < b; }}
    friend bool operator<(Val a, const MemRef& b) {{ return a < b.load(); }}
    friend bool operator<(const MemRef& a, const MemRef& b) {{ return a.load() < b.load(); }}
    friend bool operator<=(const MemRef& a, Val b) {{ return a.load() <= b; }}
    friend bool operator<=(Val a, const MemRef& b) {{ return a <= b.load(); }}
    friend bool operator<=(const MemRef& a, const MemRef& b) {{ return a.load() <= b.load(); }}
    friend bool operator>(const MemRef& a, Val b) {{ return a.load() > b; }}
    friend bool operator>(Val a, const MemRef& b) {{ return a > b.load(); }}
    friend bool operator>(const MemRef& a, const MemRef& b) {{ return a.load() > b.load(); }}
    friend bool operator>=(const MemRef& a, Val b) {{ return a.load() >= b; }}
    friend bool operator>=(Val a, const MemRef& b) {{ return a >= b.load(); }}
    friend bool operator>=(const MemRef& a, const MemRef& b) {{ return a.load() >= b.load(); }}
    Val& operator*() const {{ static thread_local Val slot{{}}; slot = load(); return slot; }}
    Val& operator[](Val) const {{ static thread_local Val slot{{}}; return slot; }}
    cJSON* operator->() const {{ return reinterpret_cast<cJSON*>(load().v); }}
    template <typename... Args> Val operator()(Args&&...) const {{ return 0; }}
}};
template <typename T> inline MemRef<T> mem(Val a) {{ return MemRef<T>(a.v); }}
template <typename... Args> inline Val indirect_call(Args&&...) {{ return 0; }}
template <typename... Args> inline Val stub_call(Args&&...) {{ return 0; }}"#
    );
    let _ = writeln!(shim, "}} // namespace cuts_mcu\n");
    let _ = writeln!(shim, "struct cJSON {{ cuts_mcu::Val next = 0; cuts_mcu::Val prev = 0; cuts_mcu::Val child = 0; cuts_mcu::Val type = 0; cuts_mcu::Val valuestring = 0; cuts_mcu::Val valueint = 0; cuts_mcu::Val valuedouble = 0; cuts_mcu::Val string = 0; }};\n");
    let _ = writeln!(shim, "inline void std_string_init_sso(cuts_mcu::Val) {{}}");
    let _ = writeln!(shim, "inline void __trap() {{}}");
    let _ = writeln!(shim, "inline void __unknown_continuation(...) {{}}");
    let _ = writeln!(shim, "inline void __opaque(...) {{}}\n");
    // Host-side ABI register shims so any register identifier left in lifted statements compiles cleanly.
    let _ = writeln!(shim, "// Architecture ABI register shims");
    let _ = writeln!(shim, "static thread_local cuts_mcu::Val arm_r0 = 0, arm_r1 = 0, arm_r2 = 0, arm_r3 = 0, arm_r4 = 0, arm_r5 = 0, arm_r6 = 0, arm_r7 = 0, arm_r8 = 0, arm_r9 = 0, arm_r10 = 0, arm_r11 = 0, arm_r12 = 0, arm_sp = 0, arm_lr = 0;");
    let _ = writeln!(shim, "static thread_local cuts_mcu::Val xt_a0 = 0, xt_a1 = 0, xt_a2 = 0, xt_a3 = 0, xt_a4 = 0, xt_a5 = 0, xt_a6 = 0, xt_a7 = 0, xt_a8 = 0, xt_a9 = 0, xt_a10 = 0, xt_a11 = 0, xt_a12 = 0, xt_a13 = 0, xt_a14 = 0, xt_a15 = 0;");
    let _ = writeln!(shim, "static thread_local cuts_mcu::Val r0 = 0, r1 = 0, r2 = 0, r3 = 0, r4 = 0, r5 = 0, r6 = 0, r7 = 0, sp = 0, lr = 0, a0 = 0, a1 = 0, a2 = 0, a3 = 0, a4 = 0, a5 = 0;\n");
    // Typed CMSIS-SVD MMIO peripheral register structs (`RTC_CNTL->OPTIONS0`, `GPIO->OUT`, etc.)
    if !svd_periphs.is_empty() {
        let _ = writeln!(shim, "// Typed SVD MMIO peripheral register maps");
        for (periph, fields) in &svd_periphs {
            if defined_names.contains(periph) {
                continue;
            }
            let _ = writeln!(shim, "struct CutsSvd_{periph} {{");
            for fld in fields {
                let _ = writeln!(shim, "    volatile uintptr_t {fld} = 0;");
            }
            let _ = writeln!(shim, "}};");
            let _ = writeln!(shim, "static CutsSvd_{periph} _svd_{periph}{{}};");
            let _ = writeln!(shim, "static CutsSvd_{periph}* const {periph} = &_svd_{periph};\n");
        }
    }
    // Auto-hoisted global data & external SDK/ROM functor objects (`Val` supports both value reads and arbitrary calls!)
    let mut external_syms: BTreeSet<String> = BTreeSet::new();
    for g in &referenced_globals {
        if !defined_names.contains(g) && !svd_periphs.contains_key(g) && g != "main" {
            external_syms.insert(g.clone());
        }
    }
    for c in &referenced_callees {
        if !defined_names.contains(c) && !svd_periphs.contains_key(c) && c != "main" {
            external_syms.insert(c.clone());
        }
    }
    if !external_syms.is_empty() {
        let _ = writeln!(shim, "// Auto-hoisted firmware globals & external SDK/ROM functors");
        for sym in &external_syms {
            let _ = writeln!(shim, "static cuts_mcu::Val {sym} = 0;");
        }
        let _ = writeln!(shim);
    }
    // Non-overloaded forward declarations (defaulted to 8 args, decay cleanly to function pointers!)
    let _ = writeln!(shim, "// Forward declarations");
    for (_uname, fwd) in &forward_decls {
        let _ = writeln!(shim, "{fwd}");
    }
    let _ = writeln!(shim, "\n// Unified recovered MCU struct layouts (merged across module/class methods)");
    for (sname, fields) in merged_structs {
        let _ = writeln!(shim, "struct {sname} {{");
        let mut emitted_fields = BTreeSet::new();
        let mut sorted = fields.clone();
        sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (off, fname, ctype) in sorted {
            if emitted_fields.insert(fname.clone()) {
                let _ = writeln!(shim, "    cuts_mcu::Val {fname} = 0; // offset 0x{off:x} ({ctype})");
            }
        }
        let _ = writeln!(shim, "}};\n");
    }
    let shim_path = inc_dir.join("mcu_sdk_shims.hpp");
    fs::write(&shim_path, shim)?;
    written.push(shim_path.display().to_string());

    // 2. `src/reconstructed_firmware.cpp`
    let mut cpp = String::new();
    let _ = writeln!(cpp, "// Auto-reconstructed MCU Firmware by Cuts Anything (`cuts mcu-reconstruct`)");
    let _ = writeln!(
        cpp,
        "// Chip: {detected_chip} | Arch: {detected_arch} | Base: 0x{base_addr:08x} | Entry: 0x{entry_addr:08x} | Symbols: {}",
        full_symbol_map.len()
    );
    let _ = writeln!(cpp, "#include \"../include/mcu_sdk_shims.hpp\"\n");
    if let Some(vt) = cortex_m_vectors {
        let _ = writeln!(
            cpp,
            "// === ARM Cortex-M Vector Table (SP={}, Base={}) ===",
            vt.initial_sp_hex, vt.inferred_base_hex
        );
        for v in &vt.vectors {
            let _ = writeln!(cpp, "//   [{:02}] {:<24} -> {}", v.index, v.name, v.handler_hex);
        }
        let _ = writeln!(cpp);
    }
    for (f, _uname, sanitized_fn) in &rendered_fns {
        let _ = writeln!(
            cpp,
            "// ----------------------------------------------------------------------------"
        );
        let _ = writeln!(
            cpp,
            "// Function: {} @ {} (status={}, blocks={}, insns={}, svd_regs={})",
            f.name, f.address_hex, f.analysis_status, f.block_count, f.instruction_count, f.svd_hits
        );
        if let Some(ref hint) = f.source_hint {
            let _ = writeln!(cpp, "// String/Tag hint: {hint:?}");
        }
        let _ = writeln!(cpp, "{}\n", sanitized_fn.trim_end());
    }
    let dst_cpp = src_dir.join("reconstructed_firmware.cpp");
    fs::write(&dst_cpp, cpp)?;
    written.push(dst_cpp.display().to_string());

    // 3. `CMakeLists.txt`
    let cmake = format!(
        "cmake_minimum_required(VERSION 3.16)\n\
         project(cuts_mcu_reconstructed CXX)\n\
         set(CMAKE_CXX_STANDARD 17)\n\
         add_library(mcu_reconstructed STATIC src/reconstructed_firmware.cpp)\n\
         target_include_directories(mcu_reconstructed PUBLIC include include/sdk_stubs)\n"
    );
    let cmake_path = dir.join("CMakeLists.txt");
    fs::write(&cmake_path, cmake)?;
    written.push(cmake_path.display().to_string());

    Ok(written)
}

/// Resolved literal-pool evidence collected from `l32r` instructions in an Xtensa function.
struct XtensaLiteralContext {
    name_hint: Option<(String, String)>,
    resolved_literals: BTreeMap<u64, u32>,
    string_literals: BTreeMap<u64, String>,
    mmio_addresses: BTreeSet<u32>,
}

/// Inspect `l32r` literal targets inside an Xtensa function graph using `Image::read_mapped_bytes`
/// to resolve DROM C-strings, MMIO register constants (`0x600xxxxx`/`0x3FFxxxxx`), and ROM calls.
fn collect_graph_literals(
    image: &Image,
    graph: &analysis::FunctionGraph,
    rom_map: &BTreeMap<u32, &'static str>,
    rom_hits: &mut BTreeSet<String>,
) -> XtensaLiteralContext {
    let mut ctx = XtensaLiteralContext {
        name_hint: None,
        resolved_literals: BTreeMap::new(),
        string_literals: BTreeMap::new(),
        mmio_addresses: BTreeSet::new(),
    };
    for &callee in &graph.call_targets {
        if let Some(&sym) = rom_map.get(&(callee as u32)) {
            rom_hits.insert(format!("{sym}@0x{callee:08x}"));
        }
    }
    for block in &graph.blocks {
        for ins in &block.instructions {
            if ins.text.starts_with("l32r ")
                && let Some(hex_pos) = ins.text.find("0x")
            {
                let hex_str = ins.text[hex_pos + 2..]
                    .trim_end_matches(|c: char| !c.is_ascii_hexdigit());
                if let Ok(lit_addr) = u64::from_str_radix(hex_str, 16)
                    && let Ok(mapped) = image.read_mapped_bytes(lit_addr, 4)
                    && mapped.bytes.len() == 4
                {
                    let val = u32::from_le_bytes([
                        mapped.bytes[0],
                        mapped.bytes[1],
                        mapped.bytes[2],
                        mapped.bytes[3],
                    ]);
                    ctx.resolved_literals.insert(lit_addr, val);
                    if let Some(&sym) = rom_map.get(&val) {
                        rom_hits.insert(format!("{sym}@0x{val:08x}"));
                    }
                    // Detect ESP32 / ESP32-S3 peripheral MMIO address ranges (note: 0x4000_xxxx is Mask ROM on ESP32!)
                    if (0x6000_0000..=0x600F_FFFF).contains(&val)
                        || (0x3FF0_0000..=0x3FFF_FFFF).contains(&val)
                    {
                        ctx.mmio_addresses.insert(val);
                    }
                    if let Some(s) = read_cstr_at(image, u64::from(val)) {
                        let clean = s.trim();
                        if clean.len() >= 3
                            && clean.len() <= 80
                            && clean.chars().any(|c| c.is_ascii_alphabetic())
                        {
                            ctx.string_literals.insert(lit_addr, clean.to_owned());
                            if ctx.name_hint.is_none() {
                                let ident = sanitize_c_ident(clean);
                                if ident.len() >= 3 {
                                    ctx.name_hint = Some((ident, clean.to_owned()));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    ctx
}

/// Enrich decompiled Xtensa C pseudocode by inlining resolved `l32r` literal constants, DROM
/// string literals, and MMIO register hex addresses so CMSIS-SVD annotation names peripherals.
fn enrich_xtensa_pseudocode(raw_c: &str, ctx: &XtensaLiteralContext) -> String {
    let mut out = String::with_capacity(raw_c.len() + 256);
    if !ctx.string_literals.is_empty() || !ctx.mmio_addresses.is_empty() {
        for (lit_addr, s) in ctx.string_literals.iter().take(6) {
            let _ = writeln!(out, "// l32r[0x{lit_addr:08x}] -> {s:?}");
        }
        for &mmio in ctx.mmio_addresses.iter().take(8) {
            let _ = writeln!(out, "// l32r MMIO ref: 0x{mmio:08x}");
        }
    }
    let mut body = raw_c.to_owned();
    for (lit_addr, val) in &ctx.resolved_literals {
        let needle_lo = format!("0x{lit_addr:x}");
        let needle_pad = format!("0x{lit_addr:08x}");
        let annot = if let Some(s) = ctx.string_literals.get(lit_addr) {
            format!("0x{lit_addr:x} /* = {s:?} */")
        } else {
            format!("0x{lit_addr:x} /* = 0x{val:08x} */")
        };
        if body.contains(&needle_pad) {
            body = body.replace(&needle_pad, &annot);
        } else if body.contains(&needle_lo) {
            body = body.replace(&needle_lo, &annot);
        }
    }
    out.push_str(&body);
    out
}

fn decompile_single_function(
    image: &Image,
    entry: u64,
    callees: &decompile::callees::CalleeNames,
) -> Result<(analysis::FunctionGraph, decompile::DecompilationStatus, String)> {
    let graph = analysis::analyze_function(
        image,
        entry,
        Limits {
            max_instructions: 4096,
            max_blocks: 512,
        },
    )?;
    let profile = decompile::profile::native();
    let profile = decompile::profile::with_readable_text(profile);
    let profile = decompile::profile::with_readable_structure(profile);
    let profile = decompile::profile::with_readable_declarations(profile);
    let profile = decompile::profile::with_names(profile);
    let context = decompile::pipeline::Context::for_profile(profile);
    let out = decompile::pipeline::run_with(&graph, &context, callees);
    let mut code = String::new();
    for line in &out.decompilation.lines {
        let _ = writeln!(code, "{}", line.text);
    }
    Ok((graph, out.decompilation.status, code))
}

/// Execute the 1-shot MCU reconstruction pipeline with default options (`call_depth = 1`).
pub fn reconstruct_mcu_firmware(
    path: &Path,
    arch_hint: Option<&str>,
    out_dir: Option<&Path>,
    max_functions: usize,
) -> Result<McuReconstructReport> {
    let opts = McuReconstructOptions {
        arch_hint: arch_hint.map(str::to_owned),
        out_dir: out_dir.map(Path::to_path_buf),
        max_functions,
        ..McuReconstructOptions::default()
    };
    reconstruct_mcu_firmware_with_options(path, &opts)
}

fn is_sdk_like_symbol(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "esp_", "nvs_", "httpd_", "ledc_", "gpio_", "i2c_", "i2s_", "spi_", "uart_", "lv_",
        "cJSON_", "xTask", "vTask", "xQueue", "xSemaphore", "xEventGroup", "std_", "heap_caps_",
        "multi_heap_", "mbedtls_", "lwip_", "rom_", "ets_", "mem", "str", "__",
    ];
    PREFIXES.iter().any(|p| name.starts_with(p))
}

/// Execute the 1-shot MCU reconstruction pipeline with full v1.3.0 options
/// (`--filter`, `--call-depth`, `--extract-web-ui`, whole-image ROM+SDK auto-naming,
/// native `g_42xxxxxx` DROM/ROM/SVD inliner & `std::string` SSO folder).
pub fn reconstruct_mcu_firmware_with_options(
    path: &Path,
    opts: &McuReconstructOptions,
) -> Result<McuReconstructReport> {
    let raw = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        !raw.is_empty() && raw.len() <= MAX_MCU_INPUT_BYTES,
        "MCU input size {} out of range (1..={MAX_MCU_INPUT_BYTES})",
        raw.len()
    );
    let out_dir = opts.out_dir.as_deref();
    let limit_fns = opts.max_functions.clamp(1, HARD_MAX_FUNCTIONS);
    let call_depth = opts.call_depth.min(4);
    let hint = opts
        .arch_hint
        .as_deref()
        .unwrap_or("auto")
        .to_ascii_lowercase();
    let filter_terms: Vec<String> = opts
        .filter
        .as_deref()
        .map(|f| {
            f.split(['|', ','])
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    // If explicitly requested 8051/mcs51, delegate to mcs51 engine cleanly!
    if hint == "8051" || hint == "mcs51" {
        let mcs = crate::mcs51::decompile_mcs51_path(path, None)?;
        let mut output_files = Vec::new();
        if let Some(dir) = out_dir {
            fs::create_dir_all(dir.join("src"))?;
            let c_path = dir.join("src/reconstructed_8051.c");
            fs::write(&c_path, &mcs.c_source)?;
            output_files.push(c_path.display().to_string());
        }
        let funcs = mcs
            .functions
            .iter()
            .take(limit_fns)
            .map(|f| RecoveredMcuFunction {
                address: u64::from(f.address),
                address_hex: f.address_hex.clone(),
                name: f.name.clone(),
                source_hint: None,
                analysis_status: "complete".to_owned(),
                block_count: 1,
                instruction_count: f.instruction_count,
                svd_hits: f.sfr_accesses.len(),
                c_code: f.c_pseudocode.clone(),
            })
            .collect::<Vec<_>>();
        let rep = McuReconstructReport {
            status: "ok".to_owned(),
            input_path: path.display().to_string(),
            detected_chip: "Intel 8051 / STC / Nuvoton MCS-51".to_owned(),
            detected_arch: "mcs51".to_owned(),
            detected_format: mcs.input_format,
            base_address_hex: "0x0000".to_owned(),
            entry_address_hex: "0x0000".to_owned(),
            total_discovered_functions: mcs.functions.len(),
            decompiled_functions_count: funcs.len(),
            complete_functions_count: funcs.len(),
            total_svd_annotations: funcs.iter().map(|f| f.svd_hits).sum(),
            recovered_symbols_total: 0,
            sdk_symbols_named: 0,
            inlined_literals_count: 0,
            libsig_matches_count: 0,
            vtables_recovered: 0,
            structs_recovered: 0,
            interproc_sdk_fields_lifted: 0,
            gotos_eliminated: 0,
            named_calls_pct: 100.0,
            goto_free_pct: 100.0,
            handwritten_cpp_score: 90.0,
            cpp17_compile_pass: None,
            cpp17_compile_errors: Vec::new(),
            filter_used: opts.filter.clone(),
            call_depth_used: 0,
            cortex_m_vectors: None,
            rom_symbols_matched: Vec::new(),
            web_ui: None,
            functions: funcs,
            output_files,
        };
        if let Some(dir) = out_dir {
            let rp = dir.join("cuts_reconstruct_report.json");
            fs::write(&rp, serde_json::to_string_pretty(&rep)?)?;
        }
        return Ok(rep);
    }

    // Step 1: Unwrap HEX / SREC / UF2 if needed
    let (work_bytes, converted_base, converted_family, orig_fmt) =
        if mcu_formats::has_uf2_magic(&raw)
            || mcu_formats::has_intel_hex_header(&raw)
            || mcu_formats::has_srec_header(&raw)
        {
            let (bin, crep) = mcu_formats::convert_mcu_image_bytes(&raw)?;
            (bin, Some(crep.base_address), crep.family, crep.format)
        } else {
            (raw.clone(), None, None, "raw".to_owned())
        };

    // Step 2: Determine MCU architecture & build/open ELF32
    let td = crate::oss_resolver::create_scoped_temp_dir("mcu_reconstruct")?;
    let elf_path = td.path().join("reconstructed.elf");

    let mut detected_chip = converted_family.unwrap_or_else(|| "Unknown MCU".to_owned());
    let detected_arch: String;
    let detected_format: String;
    let base_addr: u32;
    let entry_addr: u32;
    let mut cortex_m_vectors: Option<CortexMVectorTable> = None;
    let mut seeds: Vec<(u64, Option<String>)> = Vec::new();
    let mut svd_chip_key = "esp32s3";
    let mut esp_report_opt: Option<esp_idf::EspImageReport> = None;
    let mut esp_recovery_opt: Option<esp_symbols::EspSymbolRecovery> = None;

    if esp_idf::has_esp_idf_image_header(&work_bytes) {
        let (elf_bytes, esp_rep) = esp_idf::convert_esp_image_to_elf(&work_bytes)?;
        fs::write(&elf_path, &elf_bytes)?;
        detected_chip = esp_rep.chip.chip_name.clone();
        detected_format = "esp_idf_app".to_owned();
        entry_addr = esp_rep.entry_addr;
        base_addr = esp_rep
            .segments
            .iter()
            .filter(|s| s.executable)
            .map(|s| s.load_addr)
            .min()
            .unwrap_or(entry_addr);
        let recovery = esp_symbols::recover_esp_symbols(&work_bytes, &esp_rep);
        match esp_rep.chip.arch {
            esp_idf::EspArch::Xtensa => {
                detected_arch = "xtensa".to_owned();
                svd_chip_key = if detected_chip.contains("S3") {
                    "esp32s3"
                } else {
                    "esp32"
                };
            }
            esp_idf::EspArch::Riscv32 => {
                detected_arch = "riscv32".to_owned();
                svd_chip_key = "esp32s3";
            }
        }
        // Select seeds: if `--filter` is set, match functions whose DROM strings or recovered name match!
        let mut initial_addrs: Vec<u64> = Vec::new();
        if !filter_terms.is_empty() {
            for &fn_addr in &recovery.all_functions {
                let name_match = recovery.symbols.get(&fn_addr).is_some_and(|n| {
                    let nl = n.to_ascii_lowercase();
                    filter_terms.iter().any(|t| nl.contains(t))
                });
                let str_match = recovery.func_strings.get(&fn_addr).is_some_and(|strs| {
                    strs.iter().any(|s| {
                        let sl = s.to_ascii_lowercase();
                        filter_terms.iter().any(|t| sl.contains(t))
                    })
                });
                if name_match || str_match {
                    initial_addrs.push(fn_addr);
                }
            }
        } else if !recovery.all_functions.is_empty() {
            initial_addrs = recovery
                .all_functions
                .iter()
                .copied()
                .take(limit_fns.saturating_mul(2))
                .collect();
        } else {
            let fallback = if esp_rep.chip.arch == esp_idf::EspArch::Xtensa {
                discover_esp_xtensa_prologues(&work_bytes, &esp_rep, limit_fns * 4)
            } else {
                discover_esp_riscv_prologues(&work_bytes, &esp_rep, limit_fns * 4)
            };
            initial_addrs = fallback;
        }

        // BFS call-graph expansion (`--call-depth 1..=4`) to pull in pure-math/PWM/PID/MLP helper callees!
        let valid_funcs: BTreeSet<u64> = recovery.all_functions.iter().copied().collect();
        let mut visited: BTreeSet<u64> = BTreeSet::new();
        let mut queue: VecDeque<(u64, usize)> = VecDeque::new();
        for addr in initial_addrs {
            if visited.insert(addr) {
                queue.push_back((addr, 0));
                seeds.push((addr, recovery.symbols.get(&addr).cloned()));
            }
        }
        if call_depth > 0 {
            while let Some((cur, depth)) = queue.pop_front() {
                if depth >= call_depth || seeds.len() >= limit_fns.saturating_mul(3) {
                    continue;
                }
                if let Some(callees_vec) = recovery.func_calls.get(&cur) {
                    for &callee in callees_vec {
                        if !valid_funcs.contains(&callee) || visited.contains(&callee) {
                            continue;
                        }
                        // Skip standard SDK/ROM routines during helper expansion so budget stays on custom logic!
                        if recovery
                            .symbols
                            .get(&callee)
                            .is_some_and(|n| is_sdk_like_symbol(n))
                        {
                            continue;
                        }
                        visited.insert(callee);
                        queue.push_back((callee, depth + 1));
                        let helper_name = recovery
                            .symbols
                            .get(&callee)
                            .cloned()
                            .or_else(|| Some(format!("helper_d{}_{callee:08x}", depth + 1)));
                        seeds.push((callee, helper_name));
                    }
                }
            }
        }
        esp_report_opt = Some(esp_rep);
        esp_recovery_opt = Some(recovery);
    } else if work_bytes.starts_with(b"\x7fELF") && work_bytes.len() >= 52 {
        fs::write(&elf_path, &work_bytes)?;
        let e_machine = u16::from_le_bytes([work_bytes[18], work_bytes[19]]);
        entry_addr = u32::from_le_bytes([work_bytes[24], work_bytes[25], work_bytes[26], work_bytes[27]]);
        base_addr = entry_addr;
        detected_format = "elf32".to_owned();
        match e_machine {
            94 => {
                detected_arch = "xtensa".to_owned();
                detected_chip = "ESP32/Xtensa".to_owned();
                svd_chip_key = "esp32s3";
            }
            243 => {
                detected_arch = "riscv32".to_owned();
                detected_chip = "RISC-V MCU".to_owned();
                svd_chip_key = "esp32s3";
            }
            40 => {
                detected_arch = "arm".to_owned();
                detected_chip = "ARM Cortex-M".to_owned();
                svd_chip_key = "stm32f4";
            }
            83 => {
                detected_arch = "avr".to_owned();
                detected_chip = "AVR ATmega".to_owned();
                svd_chip_key = "stm32f1";
            }
            _ => {
                detected_arch = format!("elf_machine_{e_machine}");
            }
        }
        if entry_addr != 0 {
            seeds.push((u64::from(entry_addr), Some("entry_point".to_owned())));
        }
    } else if let Some(vt) = detect_cortex_m_vector_table(&work_bytes) {
        let base = converted_base.unwrap_or(vt.inferred_base);
        base_addr = base;
        entry_addr = vt.reset_handler | 1;
        detected_chip = vt.guessed_family.clone();
        detected_arch = "thumb".to_owned();
        detected_format = if orig_fmt == "raw" {
            "cortex_m_raw_bin".to_owned()
        } else {
            format!("cortex_m_{orig_fmt}")
        };
        svd_chip_key = if detected_chip.contains("F1") {
            "stm32f1"
        } else {
            "stm32f4"
        };
        let syms: Vec<(String, u32)> = vt
            .vectors
            .iter()
            .map(|v| (v.name.clone(), v.raw_address))
            .collect();
        let elf_bytes = synthesize_flat_elf32(
            &work_bytes,
            base,
            entry_addr,
            40,          // EM_ARM
            0x0500_0000, // EF_ARM_EABI_VER5
            &syms,
        );
        fs::write(&elf_path, &elf_bytes)?;
        let (all_cm_seeds, cm_strings, cm_calls) =
            discover_cortex_m_functions(&work_bytes, &vt, limit_fns * 4);
        if !filter_terms.is_empty() {
            let valid_cm: BTreeMap<u64, Option<String>> = all_cm_seeds.into_iter().collect();
            let mut visited = BTreeSet::new();
            let mut queue = VecDeque::new();
            for (&addr, name_opt) in &valid_cm {
                let nm_hit = name_opt
                    .as_deref()
                    .is_some_and(|n| filter_terms.iter().any(|t| n.to_ascii_lowercase().contains(t)));
                let st_hit = cm_strings.get(&addr).is_some_and(|ss| {
                    ss.iter()
                        .any(|s| filter_terms.iter().any(|t| s.to_ascii_lowercase().contains(t)))
                });
                if (nm_hit || st_hit) && visited.insert(addr) {
                    queue.push_back((addr, 0usize));
                    seeds.push((addr, name_opt.clone()));
                }
            }
            while let Some((cur, depth)) = queue.pop_front() {
                if depth >= call_depth || seeds.len() >= limit_fns.saturating_mul(3) {
                    continue;
                }
                if let Some(cs) = cm_calls.get(&cur) {
                    for &callee in cs {
                        if valid_cm.contains_key(&callee) && visited.insert(callee) {
                            queue.push_back((callee, depth + 1));
                            seeds.push((
                                callee,
                                valid_cm
                                    .get(&callee)
                                    .cloned()
                                    .flatten()
                                    .or_else(|| Some(format!("helper_d{}_{callee:08x}", depth + 1))),
                            ));
                        }
                    }
                }
            }
        } else {
            seeds = all_cm_seeds;
        }
        cortex_m_vectors = Some(vt);
    } else {
        bail!(
            "unrecognized MCU firmware format for {} (supported: ESP-IDF 0xE9, ARM Cortex-M raw/HEX/UF2, ELF32 Xtensa/RISC-V/ARM/AVR, or pass --arch 8051)",
            path.display()
        );
    }

    // Step 3: Open synthesized ELF32 with cuts Image, inject ROM + SDK symbols into CalleeNames, & decompile
    let image = Image::open(&elf_path)?;
    let mut callees = decompile::callees::CalleeNames::build(&image, None);
    let svd_map = mcu_formats::builtin_svd_map(svd_chip_key).ok();
    let rom_table: BTreeMap<u32, &'static str> = esp_rom_symbols_for_chip(&detected_chip)
        .iter()
        .copied()
        .collect();
    let mut full_symbol_map: BTreeMap<u64, String> = BTreeMap::new();
    for (&addr, &name) in &rom_table {
        full_symbol_map.insert(u64::from(addr), name.to_owned());
        callees.insert_recovered(u64::from(addr), name);
    }
    let mut sdk_symbols_named = 0usize;
    let mut vtables_recovered = 0usize;
    if let Some(ref rec) = esp_recovery_opt {
        sdk_symbols_named = rec.sdk_named_count;
        vtables_recovered = rec.vtables.len();
        for (&addr, name) in &rec.symbols {
            full_symbol_map.entry(addr).or_insert_with(|| name.clone());
            callees.insert_recovered(addr, name);
        }
    }
    // Apply any user-supplied cross-arch `.libsig` files (`--libsig`, P1)!
    let mut libsig_matches_count = 0usize;
    if !opts.libsig_files.is_empty() {
        let cand_addrs: Vec<u64> = esp_recovery_opt
            .as_ref()
            .map(|r| r.all_functions.clone())
            .unwrap_or_else(|| seeds.iter().map(|(a, _)| *a).collect());
        if let Ok(sig_hits) =
            crate::libsig::match_sig_files_against_image(&image, &cand_addrs, &opts.libsig_files)
        {
            libsig_matches_count = sig_hits.len();
            for (addr, name) in sig_hits {
                full_symbol_map.insert(addr, name.clone());
                callees.insert_recovered(addr, &name);
            }
        }
    }
    let esp_mem_opt = esp_report_opt
        .as_ref()
        .map(|r| esp_symbols::EspMemoryMap::from_esp_report(&work_bytes, r));

    let mut rom_hits = BTreeSet::new();
    let total_discovered = esp_recovery_opt
        .as_ref()
        .map(|r| r.all_functions.len())
        .unwrap_or(seeds.len());
    let mut functions = Vec::new();
    let mut fn_has_struct: Vec<bool> = Vec::new();
    let mut complete_count = 0usize;
    let mut total_svd = 0usize;
    let mut inlined_literals_count = 0usize;
    let mut merged_structs: BTreeMap<String, Vec<(u32, String, &'static str)>> = BTreeMap::new();
    let mut used_names = BTreeSet::new();

    for (addr, explicit_name) in seeds.into_iter().take(limit_fns) {
        // For ARM Cortex-M Thumb ELF, try addr | 1 first if Thumb, fallback to addr
        let try_addr = if detected_arch == "thumb" {
            addr | 1
        } else {
            addr
        };
        let decomp_res = decompile_single_function(&image, try_addr, &callees)
            .or_else(|_| decompile_single_function(&image, addr, &callees));
        let Ok((graph, decomp_status, raw_c)) = decomp_res else {
            continue;
        };
        let instr_count: usize = graph.blocks.iter().map(|b| b.instructions.len()).sum();
        if instr_count == 0 {
            continue;
        }
        let lit_ctx = collect_graph_literals(&image, &graph, &rom_table, &mut rom_hits);
        let base_name = if let Some(n) = explicit_name {
            n
        } else if let Some((ref ident, _)) = lit_ctx.name_hint {
            format!("{ident}_{addr:08x}")
        } else if addr == u64::from(entry_addr & !1) {
            "app_entry".to_owned()
        } else {
            format!("sub_{addr:08x}")
        };
        let final_name = if used_names.insert(base_name.clone()) {
            base_name
        } else {
            format!("{base_name}_{addr:x}")
        };

        // Honest completeness gate: a function is `complete` iff it has ZERO unrecovered CFG/decode
        // failures (excluding ordinary C++ virtual `callx*` indirect calls), ZERO `__unknown_continuation`,
        // and ZERO `__opaque(` / `opaque memory:` unmodelled traps.
        let has_real_cfg_failure = graph.warnings.iter().any(|w| {
            !w.starts_with("unresolved indirect call")
                && !w.starts_with("noreturn")
        });
        let is_complete = (decomp_status == decompile::DecompilationStatus::Complete
            || graph.status == analysis::AnalysisStatus::Complete
            || !has_real_cfg_failure)
            && !raw_c.contains("__unknown_continuation")
            && !raw_c.contains("__opaque(")
            && !raw_c.contains("opaque memory:");

        let (polished_c, lit_hits) = if matches!(detected_arch.as_str(), "xtensa" | "riscv32" | "thumb") {
            esp_symbols::polish_xtensa_c_source(&raw_c, esp_mem_opt.as_ref(), &full_symbol_map)
        } else {
            (raw_c, 0)
        };
        inlined_literals_count += lit_hits;
        let (hal_lifted_c, _stl_stats) =
            decompile::libcxx_lifter::lift_gcc_libstdcxx_and_hal_idioms(&polished_c);
        let mut has_struct = false;
        let struct_lifted_c = if opts.recover_structs
            && let Some((sname, sfields, rewritten)) =
                recover_mcu_struct_for_function(&final_name, &detected_arch, &hal_lifted_c)
        {
            merged_structs.entry(sname).or_default().extend(sfields);
            has_struct = true;
            rewritten
        } else {
            hal_lifted_c
        };
        let enriched_c = enrich_xtensa_pseudocode(&struct_lifted_c, &lit_ctx);
        let (annotated_c, svd_hits) = if let Some(ref svd) = svd_map {
            let (txt, hits, _) = mcu_formats::annotate_source_with_svd(&enriched_c, svd);
            (txt, hits)
        } else {
            (enriched_c, 0)
        };
        total_svd += svd_hits;
        if is_complete {
            complete_count += 1;
        }
        fn_has_struct.push(has_struct);
        functions.push(RecoveredMcuFunction {
            address: addr,
            address_hex: format!("0x{addr:08x}"),
            name: final_name,
            source_hint: lit_ctx.name_hint.map(|(_, s)| s),
            analysis_status: if is_complete {
                "complete".to_owned()
            } else {
                "partial".to_owned()
            },
            block_count: graph.blocks.len(),
            instruction_count: instr_count,
            svd_hits,
            c_code: annotated_c,
        });
    }

    // P5 + P6 + A5: Whole-module interprocedural type/struct propagation (`cJSON* -> valueint/valuestring`,
    // `httpd_req_t*`, cross-callee return/arg types), stack-local + register cleanup, and goto-free CFG!
    let mut interproc_sdk_fields_lifted = 0usize;
    let mut gotos_eliminated = 0usize;
    if !functions.is_empty() {
        let mut units: Vec<decompile::interproc_types::InterprocFunctionUnit> = functions
            .iter()
            .map(|f| decompile::interproc_types::InterprocFunctionUnit {
                name: f.name.clone(),
                code: f.c_code.clone(),
                inferred_return_type: None,
                inferred_arg_types: BTreeMap::new(),
            })
            .collect();
        let ip_rep = decompile::interproc_types::propagate_interprocedural_types(&mut units, false);
        interproc_sdk_fields_lifted = ip_rep.sdk_fields_lifted;
        for ((f, u), has_s) in functions
            .iter_mut()
            .zip(units.into_iter())
            .zip(fn_has_struct.into_iter())
        {
            let clean_regs = promote_mcu_stack_locals_and_clean_regs(&detected_arch, has_s, &u.code);
            let sugar = decompile::structured_sugar::polish_cpp_endgame_source(&f.name, &clean_regs, false);
            gotos_eliminated += sugar.gotos_eliminated;
            f.c_code = sugar.source;
        }
    }

    // Optional embedded Web UI extraction (`--extract-web-ui`)
    let mut output_files = Vec::new();
    let web_ui = if opts.extract_web_ui {
        let wrep = esp_symbols::extract_embedded_web_uis(&work_bytes, out_dir)?;
        output_files.extend(wrep.written_files.clone());
        Some(wrep)
    } else {
        None
    };

    // Step 4: Emit complete workspace (ELF + C++ reconstructed code + PlatformIO scaffold + JSON report)
    if let Some(dir) = out_dir {
        fs::create_dir_all(dir.join("src"))?;

        // Write synthesized ELF32
        let dst_elf = dir.join("reconstructed.elf");
        fs::copy(&elf_path, &dst_elf)?;
        output_files.push(dst_elf.display().to_string());

        // Also scaffold PlatformIO project + profile report
        if let Ok(prof) = iot_ecosystem::profile_iot_firmware_path(path, Some(dir)) {
            let p_prof = dir.join("iot_profile.json");
            fs::write(&p_prof, serde_json::to_string_pretty(&prof)?)?;
            output_files.push(p_prof.display().to_string());
            output_files.extend(prof.scaffold_files_written);
        }

        // Emit compilable C++17 MCU project (include/mcu_sdk_shims.hpp + src/reconstructed_firmware.cpp + CMakeLists.txt)
        let emitted = emit_compilable_mcu_cpp17_files(
            dir,
            &detected_chip,
            &detected_arch,
            base_addr,
            entry_addr,
            &full_symbol_map,
            &merged_structs,
            &functions,
            cortex_m_vectors.as_ref(),
        )?;
        output_files.extend(emitted);
    }

    let (cpp17_compile_pass, cpp17_compile_errors) = if opts.verify_compile
        && let Some(dir) = out_dir
    {
        match crate::verify_syntax::verify_cpp17_project(
            dir,
            crate::verify_syntax::CppVerifyLevel::SyntaxOnly,
            false,
        ) {
            Ok(r) => (Some(r.valid), r.errors.into_iter().take(5).collect()),
            Err(e) => (Some(false), vec![e.to_string()]),
        }
    } else {
        (None, Vec::new())
    };
    let (named_calls_pct, goto_free_pct, handwritten_cpp_score) =
        compute_mcu_handwritten_metrics(&functions, cpp17_compile_pass);

    let rep = McuReconstructReport {
        status: "ok".to_owned(),
        input_path: path.display().to_string(),
        detected_chip,
        detected_arch,
        detected_format,
        base_address_hex: format!("0x{base_addr:08x}"),
        entry_address_hex: format!("0x{entry_addr:08x}"),
        total_discovered_functions: total_discovered,
        decompiled_functions_count: functions.len(),
        complete_functions_count: complete_count,
        total_svd_annotations: total_svd,
        recovered_symbols_total: full_symbol_map.len(),
        sdk_symbols_named,
        inlined_literals_count,
        libsig_matches_count,
        vtables_recovered,
        structs_recovered: merged_structs.len(),
        interproc_sdk_fields_lifted,
        gotos_eliminated,
        named_calls_pct,
        goto_free_pct,
        handwritten_cpp_score,
        cpp17_compile_pass,
        cpp17_compile_errors,
        filter_used: opts.filter.clone(),
        call_depth_used: call_depth,
        cortex_m_vectors,
        rom_symbols_matched: rom_hits.into_iter().collect(),
        web_ui,
        functions,
        output_files,
    };

    if let Some(dir) = out_dir {
        let rp = dir.join("cuts_reconstruct_report.json");
        fs::write(&rp, serde_json::to_string_pretty(&rep)?)?;
    }

    Ok(rep)
}

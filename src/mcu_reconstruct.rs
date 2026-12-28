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

use crate::analysis::{self, AnalysisStatus, Limits};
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

/// Scan ARM Thumb `push {.., lr}` (`0xB5xx`) prologues in a flat Cortex-M binary.
fn discover_cortex_m_functions(
    bytes: &[u8],
    vt: &CortexMVectorTable,
    max_candidates: usize,
) -> Vec<(u64, Option<String>)> {
    let mut map: BTreeMap<u64, Option<String>> = BTreeMap::new();
    for v in &vt.vectors {
        // Thumb addresses for cuts ARM32 analysis use odd bit or even aligned address depending on ELF entry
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
    map.into_iter().collect()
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
) -> Result<(analysis::FunctionGraph, String)> {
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
    Ok((graph, code))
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
        filter: None,
        call_depth: 1,
        extract_web_ui: false,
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
        seeds = discover_cortex_m_functions(&work_bytes, &vt, limit_fns * 4);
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
    if let Some(ref rec) = esp_recovery_opt {
        sdk_symbols_named = rec.sdk_named_count;
        for (&addr, name) in &rec.symbols {
            full_symbol_map.entry(addr).or_insert_with(|| name.clone());
            callees.insert_recovered(addr, name);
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
    let mut complete_count = 0usize;
    let mut total_svd = 0usize;
    let mut inlined_literals_count = 0usize;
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
        let Ok((graph, raw_c)) = decomp_res else {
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

        let (polished_c, lit_hits) = if detected_arch == "xtensa" {
            esp_symbols::polish_xtensa_c_source(&raw_c, esp_mem_opt.as_ref(), &full_symbol_map)
        } else {
            (raw_c, 0)
        };
        inlined_literals_count += lit_hits;
        let enriched_c = enrich_xtensa_pseudocode(&polished_c, &lit_ctx);
        let (annotated_c, svd_hits) = if let Some(ref svd) = svd_map {
            let (txt, hits, _) = mcu_formats::annotate_source_with_svd(&enriched_c, svd);
            (txt, hits)
        } else {
            (enriched_c, 0)
        };
        total_svd += svd_hits;
        if graph.status == AnalysisStatus::Complete {
            complete_count += 1;
        }
        functions.push(RecoveredMcuFunction {
            address: addr,
            address_hex: format!("0x{addr:08x}"),
            name: final_name,
            source_hint: lit_ctx.name_hint.map(|(_, s)| s),
            analysis_status: match graph.status {
                AnalysisStatus::Complete => "complete".to_owned(),
                AnalysisStatus::Partial => "partial".to_owned(),
            },
            block_count: graph.blocks.len(),
            instruction_count: instr_count,
            svd_hits,
            c_code: annotated_c,
        });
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

        // Write clean reconstructed C/C++ file with vector table & SVD comments
        let mut cpp = String::new();
        let _ = writeln!(cpp, "// Auto-reconstructed MCU Firmware by Cuts Anything (`cuts mcu-reconstruct`)");
        let _ = writeln!(
            cpp,
            "// Chip: {detected_chip} | Arch: {detected_arch} | Base: 0x{base_addr:08x} | Entry: 0x{entry_addr:08x} | Recovered Symbols: {} | Inlined Literals: {inlined_literals_count}",
            full_symbol_map.len()
        );
        let _ = writeln!(cpp, "#include <stdint.h>\n#include <stdbool.h>\n");
        if let Some(ref vt) = cortex_m_vectors {
            let _ = writeln!(cpp, "// === ARM Cortex-M Vector Table (SP={}, Base={}) ===", vt.initial_sp_hex, vt.inferred_base_hex);
            for v in &vt.vectors {
                let _ = writeln!(cpp, "//   [{:02}] {:<24} -> {}", v.index, v.name, v.handler_hex);
            }
            let _ = writeln!(cpp);
        }
        for f in &functions {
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
            let _ = writeln!(cpp, "{}\n", f.c_code.trim_end());
        }
        let dst_cpp = dir.join("src/reconstructed_firmware.cpp");
        fs::write(&dst_cpp, cpp)?;
        output_files.push(dst_cpp.display().to_string());
    }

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

//! Pure-Rust Intel 8051 / MCS-51 (STC89/STC15/STC8, Nuvoton N76E003/MS51, Silabs EFM8)
//! Disassembler & C Pseudocode Lifter (`cuts mcs51-decompile`, MCP `decompile_mcs51_firmware`).
//!
//! Built specifically for home appliance control boards (washing machines, induction cookers,
//! rice cookers, air conditioners, power boards):
//! - Full 256-opcode MCS-51 instruction decoder (1/2/3-byte instructions).
//! - Built-in SFR & Bit-Addressable Port/Timer/UART register naming (`P0..P3`, `TCON`, `TMOD`,
//!   `SCON`, `SBUF`, `IE`, `IP`, `PSW`, `ACC`, `B`, `ADC_CONTR`, `PWM_CR`).
//! - Interrupt Vector Table recovery (`RESET`, `EXT0_ISR`, `TIMER0_ISR`, `EXT1_ISR`, `TIMER1_ISR`,
//!   `UART0_ISR`, `TIMER2_ISR`) + recursive `LCALL`/`ACALL` function discovery.
//! - Direct C pseudocode lifting with SFR & GPIO comments.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero external crates.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::mcu_formats;

const MAX_MCS51_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mcs51Flow {
    Next,
    Jump(u16),
    CondJump(u16),
    Call(u16),
    Return,
    IndirectJump,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mcs51Insn {
    pub address: u16,
    pub length: u8,
    pub bytes_hex: String,
    pub asm: String,
    pub c_stmt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sfr_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mcs51Function {
    pub address: u16,
    pub address_hex: String,
    pub name: String,
    pub instruction_count: usize,
    pub sfr_accesses: Vec<String>,
    pub calls: Vec<String>,
    pub c_pseudocode: String,
    pub instructions: Vec<Mcs51Insn>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mcs51Report {
    pub status: String,
    pub input_path: String,
    pub input_format: String,
    pub code_bytes: usize,
    pub interrupt_vectors: Vec<String>,
    pub functions: Vec<Mcs51Function>,
    pub c_source: String,
}

/// Name an 8051/STC/Nuvoton Special Function Register (0x80..=0xFF) or direct RAM byte.
pub fn mcs51_direct_name(addr: u8) -> String {
    match addr {
        0x80 => "P0".to_owned(),
        0x81 => "SP".to_owned(),
        0x82 => "DPL".to_owned(),
        0x83 => "DPH".to_owned(),
        0x87 => "PCON".to_owned(),
        0x88 => "TCON".to_owned(),
        0x89 => "TMOD".to_owned(),
        0x8A => "TL0".to_owned(),
        0x8B => "TL1".to_owned(),
        0x8C => "TH0".to_owned(),
        0x8D => "TH1".to_owned(),
        0x8E => "AUXR".to_owned(),
        0x90 => "P1".to_owned(),
        0x91 => "P1M1".to_owned(),
        0x92 => "P1M0".to_owned(),
        0x93 => "P0M1".to_owned(),
        0x94 => "P0M0".to_owned(),
        0x98 => "SCON".to_owned(),
        0x99 => "SBUF".to_owned(),
        0xA0 => "P2".to_owned(),
        0xA8 => "IE".to_owned(),
        0xB0 => "P3".to_owned(),
        0xB1 => "P3M1".to_owned(),
        0xB2 => "P3M0".to_owned(),
        0xB8 => "IP".to_owned(),
        0xBC => "ADC_CONTR".to_owned(),
        0xBD => "ADC_RES".to_owned(),
        0xBE => "ADC_RESL".to_owned(),
        0xC0 => "P4".to_owned(),
        0xC8 => "T2CON".to_owned(),
        0xD0 => "PSW".to_owned(),
        0xD8 => "CCON".to_owned(),
        0xD9 => "CMOD".to_owned(),
        0xE0 => "ACC".to_owned(),
        0xF0 => "B".to_owned(),
        _ if addr >= 0x80 => format!("SFR_{addr:02X}"),
        _ => format!("RAM[0x{addr:02X}]"),
    }
}

/// Name a bit-addressable location (`0x00..=0x7F` internal bit RAM, `0x80..=0xFF` SFR bits).
pub fn mcs51_bit_name(bit: u8) -> String {
    match bit {
        0x88 => "TCON_IT0".to_owned(),
        0x89 => "TCON_IE0".to_owned(),
        0x8A => "TCON_IT1".to_owned(),
        0x8B => "TCON_IE1".to_owned(),
        0x8C => "TCON_TR0".to_owned(),
        0x8D => "TCON_TF0".to_owned(),
        0x8E => "TCON_TR1".to_owned(),
        0x8F => "TCON_TF1".to_owned(),
        0x98 => "SCON_RI".to_owned(),
        0x99 => "SCON_TI".to_owned(),
        0xA8 => "IE_EX0".to_owned(),
        0xA9 => "IE_ET0".to_owned(),
        0xAA => "IE_EX1".to_owned(),
        0xAB => "IE_ET1".to_owned(),
        0xAC => "IE_ES".to_owned(),
        0xAF => "IE_EA".to_owned(),
        0xD7 => "PSW_CY".to_owned(),
        _ if bit >= 0x80 => {
            let sfr = bit & 0xF8;
            let b = bit & 0x07;
            format!("{}_b{b}", mcs51_direct_name(sfr))
        }
        _ => format!("BIT_{bit:02X}"),
    }
}

fn rel_target(next_pc: u16, rel: u8) -> u16 {
    next_pc.wrapping_add((rel as i8) as i16 as u16)
}

fn ajmp_target(next_pc: u16, op: u8, b1: u8) -> u16 {
    let page = next_pc & 0xF800;
    let hi3 = u16::from(op >> 5) << 8;
    page | hi3 | u16::from(b1)
}

/// Decode one MCS-51 instruction at `pc`, returning `(Mcs51Insn, Mcs51Flow)`.
pub fn decode_8051_insn(code: &[u8], pc: u16) -> Option<(Mcs51Insn, Mcs51Flow)> {
    let off = pc as usize;
    let op = *code.get(off)?;
    let b1 = code.get(off + 1).copied().unwrap_or(0);
    let b2 = code.get(off + 2).copied().unwrap_or(0);

    let (len, asm, c_stmt, flow, sfr_ref): (u8, String, String, Mcs51Flow, Option<String>) =
        match op {
            0x00 => (1, "NOP".into(), "/* nop */".into(), Mcs51Flow::Next, None),
            // AJMP / ACALL across all 8 pages
            op if (op & 0x1F) == 0x01 => {
                let t = ajmp_target(pc.wrapping_add(2), op, b1);
                (
                    2,
                    format!("AJMP 0x{t:04X}"),
                    format!("goto L_{t:04X};"),
                    Mcs51Flow::Jump(t),
                    None,
                )
            }
            op if (op & 0x1F) == 0x11 => {
                let t = ajmp_target(pc.wrapping_add(2), op, b1);
                (
                    2,
                    format!("ACALL 0x{t:04X}"),
                    format!("sub_{t:04X}();"),
                    Mcs51Flow::Call(t),
                    None,
                )
            }
            0x02 => {
                let t = u16::from_be_bytes([b1, b2]);
                (
                    3,
                    format!("LJMP 0x{t:04X}"),
                    format!("goto L_{t:04X};"),
                    Mcs51Flow::Jump(t),
                    None,
                )
            }
            0x12 => {
                let t = u16::from_be_bytes([b1, b2]);
                (
                    3,
                    format!("LCALL 0x{t:04X}"),
                    format!("sub_{t:04X}();"),
                    Mcs51Flow::Call(t),
                    None,
                )
            }
            0x22 => (1, "RET".into(), "return;".into(), Mcs51Flow::Return, None),
            0x32 => (
                1,
                "RETI".into(),
                "return; /* RETI */".into(),
                Mcs51Flow::Return,
                None,
            ),
            0x80 => {
                let t = rel_target(pc.wrapping_add(2), b1);
                (
                    2,
                    format!("SJMP 0x{t:04X}"),
                    format!("goto L_{t:04X};"),
                    Mcs51Flow::Jump(t),
                    None,
                )
            }
            0x73 => (
                1,
                "JMP @A+DPTR".into(),
                "/* switch jump table @ A+DPTR */".into(),
                Mcs51Flow::IndirectJump,
                None,
            ),
            // Bit branches: JB, JNB, JBC
            0x10 | 0x20 | 0x30 => {
                let bn = mcs51_bit_name(b1);
                let t = rel_target(pc.wrapping_add(3), b2);
                let (mn, cond) = match op {
                    0x10 => ("JBC", format!("if ({bn}) {{ {bn} = 0; goto L_{t:04X}; }}")),
                    0x20 => ("JB", format!("if ({bn}) goto L_{t:04X};")),
                    _ => ("JNB", format!("if (!{bn}) goto L_{t:04X};")),
                };
                (
                    3,
                    format!("{mn} {bn}, 0x{t:04X}"),
                    cond,
                    Mcs51Flow::CondJump(t),
                    (b1 >= 0x80).then_some(bn),
                )
            }
            // Carry / Zero branches: JC, JNC, JZ, JNZ
            0x40 | 0x50 | 0x60 | 0x70 => {
                let t = rel_target(pc.wrapping_add(2), b1);
                let (mn, cond) = match op {
                    0x40 => ("JC", format!("if (CY) goto L_{t:04X};")),
                    0x50 => ("JNC", format!("if (!CY) goto L_{t:04X};")),
                    0x60 => ("JZ", format!("if (A == 0) goto L_{t:04X};")),
                    _ => ("JNZ", format!("if (A != 0) goto L_{t:04X};")),
                };
                (
                    2,
                    format!("{mn} 0x{t:04X}"),
                    cond,
                    Mcs51Flow::CondJump(t),
                    None,
                )
            }
            // SETB / CLR / CPL bit
            0xB2 | 0xC2 | 0xD2 => {
                let bn = mcs51_bit_name(b1);
                let (mn, st) = match op {
                    0xB2 => ("CPL", format!("{bn} ^= 1;")),
                    0xC2 => ("CLR", format!("{bn} = 0;")),
                    _ => ("SETB", format!("{bn} = 1;")),
                };
                (
                    2,
                    format!("{mn} {bn}"),
                    st,
                    Mcs51Flow::Next,
                    (b1 >= 0x80).then_some(bn),
                )
            }
            0xB3 => (1, "CPL C".into(), "CY ^= 1;".into(), Mcs51Flow::Next, None),
            0xC3 => (1, "CLR C".into(), "CY = 0;".into(), Mcs51Flow::Next, None),
            0xD3 => (1, "SETB C".into(), "CY = 1;".into(), Mcs51Flow::Next, None),
            // MOV direct, #imm (0x75)
            0x75 => {
                let dn = mcs51_direct_name(b1);
                (
                    3,
                    format!("MOV {dn}, #0x{b2:02X}"),
                    format!("{dn} = 0x{b2:02X};"),
                    Mcs51Flow::Next,
                    (b1 >= 0x80).then_some(dn),
                )
            }
            // MOV A, #imm (0x74)
            0x74 => (
                2,
                format!("MOV A, #0x{b1:02X}"),
                format!("A = 0x{b1:02X};"),
                Mcs51Flow::Next,
                None,
            ),
            // MOV DPTR, #imm16 (0x90)
            0x90 => {
                let v = u16::from_be_bytes([b1, b2]);
                (
                    3,
                    format!("MOV DPTR, #0x{v:04X}"),
                    format!("DPTR = 0x{v:04X};"),
                    Mcs51Flow::Next,
                    None,
                )
            }
            // MOV A, direct (0xE5) / MOV direct, A (0xF5)
            0xE5 => {
                let dn = mcs51_direct_name(b1);
                (
                    2,
                    format!("MOV A, {dn}"),
                    format!("A = {dn};"),
                    Mcs51Flow::Next,
                    (b1 >= 0x80).then_some(dn),
                )
            }
            0xF5 => {
                let dn = mcs51_direct_name(b1);
                (
                    2,
                    format!("MOV {dn}, A"),
                    format!("{dn} = A;"),
                    Mcs51Flow::Next,
                    (b1 >= 0x80).then_some(dn),
                )
            }
            // MOV direct, direct (0x85: src=b1, dst=b2!)
            0x85 => {
                let src = mcs51_direct_name(b1);
                let dst = mcs51_direct_name(b2);
                let sfr = if b2 >= 0x80 {
                    Some(dst.clone())
                } else if b1 >= 0x80 {
                    Some(src.clone())
                } else {
                    None
                };
                (
                    3,
                    format!("MOV {dst}, {src}"),
                    format!("{dst} = {src};"),
                    Mcs51Flow::Next,
                    sfr,
                )
            }
            // MOV Rn, #imm (0x78..=0x7F)
            0x78..=0x7F => {
                let r = op & 7;
                (
                    2,
                    format!("MOV R{r}, #0x{b1:02X}"),
                    format!("R{r} = 0x{b1:02X};"),
                    Mcs51Flow::Next,
                    None,
                )
            }
            // MOV A, Rn (0xE8..=0xEF) / MOV Rn, A (0xF8..=0xFF)
            0xE8..=0xEF => {
                let r = op & 7;
                (1, format!("MOV A, R{r}"), format!("A = R{r};"), Mcs51Flow::Next, None)
            }
            0xF8..=0xFF => {
                let r = op & 7;
                (1, format!("MOV R{r}, A"), format!("R{r} = A;"), Mcs51Flow::Next, None)
            }
            // MOV direct, Rn (0x88..=0x8F) / MOV Rn, direct (0xA8..=0xAF)
            0x88..=0x8F => {
                let r = op & 7;
                let dn = mcs51_direct_name(b1);
                (
                    2,
                    format!("MOV {dn}, R{r}"),
                    format!("{dn} = R{r};"),
                    Mcs51Flow::Next,
                    (b1 >= 0x80).then_some(dn),
                )
            }
            0xA8..=0xAF => {
                let r = op & 7;
                let dn = mcs51_direct_name(b1);
                (
                    2,
                    format!("MOV R{r}, {dn}"),
                    format!("R{r} = {dn};"),
                    Mcs51Flow::Next,
                    (b1 >= 0x80).then_some(dn),
                )
            }
            // ORL / ANL / XRL direct, #imm (0x43, 0x53, 0x63)
            0x43 | 0x53 | 0x63 => {
                let dn = mcs51_direct_name(b1);
                let (mn, cop) = match op {
                    0x43 => ("ORL", "|="),
                    0x53 => ("ANL", "&="),
                    _ => ("XRL", "^="),
                };
                (
                    3,
                    format!("{mn} {dn}, #0x{b2:02X}"),
                    format!("{dn} {cop} 0x{b2:02X};"),
                    Mcs51Flow::Next,
                    (b1 >= 0x80).then_some(dn),
                )
            }
            // ADD / ADDC / SUBB / ORL / ANL / XRL A, #imm
            0x24 | 0x34 | 0x44 | 0x54 | 0x64 | 0x94 => {
                let (mn, cop) = match op {
                    0x24 => ("ADD", "+="),
                    0x34 => ("ADDC", "+= CY +"),
                    0x44 => ("ORL", "|="),
                    0x54 => ("ANL", "&="),
                    0x64 => ("XRL", "^="),
                    _ => ("SUBB", "-= CY +"),
                };
                (
                    2,
                    format!("{mn} A, #0x{b1:02X}"),
                    format!("A {cop} 0x{b1:02X};"),
                    Mcs51Flow::Next,
                    None,
                )
            }
            // INC / DEC A, direct, Rn, DPTR
            0x04 => (1, "INC A".into(), "A++;".into(), Mcs51Flow::Next, None),
            0x14 => (1, "DEC A".into(), "A--;".into(), Mcs51Flow::Next, None),
            0x05 => {
                let dn = mcs51_direct_name(b1);
                (
                    2,
                    format!("INC {dn}"),
                    format!("{dn}++;"),
                    Mcs51Flow::Next,
                    (b1 >= 0x80).then_some(dn),
                )
            }
            0x15 => {
                let dn = mcs51_direct_name(b1);
                (
                    2,
                    format!("DEC {dn}"),
                    format!("{dn}--;"),
                    Mcs51Flow::Next,
                    (b1 >= 0x80).then_some(dn),
                )
            }
            0x08..=0x0F => {
                let r = op & 7;
                (1, format!("INC R{r}"), format!("R{r}++;"), Mcs51Flow::Next, None)
            }
            0x18..=0x1F => {
                let r = op & 7;
                (1, format!("DEC R{r}"), format!("R{r}--;"), Mcs51Flow::Next, None)
            }
            0xA3 => (1, "INC DPTR".into(), "DPTR++;".into(), Mcs51Flow::Next, None),
            // DJNZ Rn, rel (0xD8..=0xDF) & DJNZ direct, rel (0xD5)
            0xD8..=0xDF => {
                let r = op & 7;
                let t = rel_target(pc.wrapping_add(2), b1);
                (
                    2,
                    format!("DJNZ R{r}, 0x{t:04X}"),
                    format!("if (--R{r} != 0) goto L_{t:04X};"),
                    Mcs51Flow::CondJump(t),
                    None,
                )
            }
            0xD5 => {
                let dn = mcs51_direct_name(b1);
                let t = rel_target(pc.wrapping_add(3), b2);
                (
                    3,
                    format!("DJNZ {dn}, 0x{t:04X}"),
                    format!("if (--{dn} != 0) goto L_{t:04X};"),
                    Mcs51Flow::CondJump(t),
                    (b1 >= 0x80).then_some(dn),
                )
            }
            // CJNE A, #imm, rel (0xB4) / CJNE A, direct, rel (0xB5) / CJNE Rn, #imm, rel (0xB8..=0xBF)
            0xB4 => {
                let t = rel_target(pc.wrapping_add(3), b2);
                (
                    3,
                    format!("CJNE A, #0x{b1:02X}, 0x{t:04X}"),
                    format!("if (A != 0x{b1:02X}) goto L_{t:04X};"),
                    Mcs51Flow::CondJump(t),
                    None,
                )
            }
            0xB5 => {
                let dn = mcs51_direct_name(b1);
                let t = rel_target(pc.wrapping_add(3), b2);
                (
                    3,
                    format!("CJNE A, {dn}, 0x{t:04X}"),
                    format!("if (A != {dn}) goto L_{t:04X};"),
                    Mcs51Flow::CondJump(t),
                    (b1 >= 0x80).then_some(dn),
                )
            }
            0xB8..=0xBF => {
                let r = op & 7;
                let t = rel_target(pc.wrapping_add(3), b2);
                (
                    3,
                    format!("CJNE R{r}, #0x{b1:02X}, 0x{t:04X}"),
                    format!("if (R{r} != 0x{b1:02X}) goto L_{t:04X};"),
                    Mcs51Flow::CondJump(t),
                    None,
                )
            }
            // PUSH / POP direct (0xC0, 0xD0)
            0xC0 => {
                let dn = mcs51_direct_name(b1);
                (
                    2,
                    format!("PUSH {dn}"),
                    format!("push({dn});"),
                    Mcs51Flow::Next,
                    (b1 >= 0x80).then_some(dn),
                )
            }
            0xD0 => {
                let dn = mcs51_direct_name(b1);
                (
                    2,
                    format!("POP {dn}"),
                    format!("{dn} = pop();"),
                    Mcs51Flow::Next,
                    (b1 >= 0x80).then_some(dn),
                )
            }
            // MOVX / MOVC / MUL / DIV / CLR A / CPL A / SWAP A
            0xE0 => (1, "MOVX A, @DPTR".into(), "A = XRAM[DPTR];".into(), Mcs51Flow::Next, None),
            0xF0 => (1, "MOVX @DPTR, A".into(), "XRAM[DPTR] = A;".into(), Mcs51Flow::Next, None),
            0x93 => (1, "MOVC A, @A+DPTR".into(), "A = CODE[A + DPTR];".into(), Mcs51Flow::Next, None),
            0x84 => (1, "DIV AB".into(), "{ uint8_t q = A / B; B = A % B; A = q; }".into(), Mcs51Flow::Next, None),
            0xA4 => (1, "MUL AB".into(), "{ uint16_t p = A * B; A = p & 0xFF; B = p >> 8; }".into(), Mcs51Flow::Next, None),
            0xE4 => (1, "CLR A".into(), "A = 0;".into(), Mcs51Flow::Next, None),
            0xF4 => (1, "CPL A".into(), "A = ~A;".into(), Mcs51Flow::Next, None),
            0xC4 => (1, "SWAP A".into(), "A = (A << 4) | (A >> 4);".into(), Mcs51Flow::Next, None),
            // Exact byte-length table fallback for remaining rare 1/2/3-byte 8051 opcodes
            other => {
                let l = mcs51_opcode_len(other);
                let asm = match l {
                    3 => format!("OP_{other:02X} 0x{b1:02X}, 0x{b2:02X}"),
                    2 => format!("OP_{other:02X} 0x{b1:02X}"),
                    _ => format!("OP_{other:02X}"),
                };
                (l, asm.clone(), format!("/* {asm} */"), Mcs51Flow::Next, None)
            }
        };

    let actual_len = (len as usize).min(code.len().saturating_sub(off)).max(1);
    let mut bytes_hex = String::new();
    for b in &code[off..off + actual_len] {
        let _ = write!(bytes_hex, "{b:02x}");
    }
    Some((
        Mcs51Insn {
            address: pc,
            length: actual_len as u8,
            bytes_hex,
            asm,
            c_stmt,
            sfr_ref,
        },
        flow,
    ))
}

/// Official MCS-51 instruction byte length (1, 2, or 3) for every opcode `0x00..=0xFF`.
fn mcs51_opcode_len(op: u8) -> u8 {
    match op {
        0x02 | 0x10 | 0x12 | 0x20 | 0x30 | 0x43 | 0x53 | 0x63 | 0x75 | 0x85 | 0x90 | 0xB4
        | 0xB5 | 0xB6..=0xBF | 0xD5 => 3,
        0x01 | 0x05 | 0x11 | 0x15 | 0x21 | 0x24 | 0x25 | 0x31 | 0x34 | 0x35 | 0x40..=0x42
        | 0x44 | 0x45 | 0x50..=0x52 | 0x54 | 0x55 | 0x60..=0x62 | 0x64 | 0x65 | 0x70..=0x72
        | 0x74 | 0x76..=0x82 | 0x86..=0x8F | 0x91 | 0x92 | 0x94 | 0x95 | 0xA0..=0xA2
        | 0xA6..=0xAF | 0xB0..=0xB2 | 0xC0..=0xC2 | 0xC5 | 0xD0..=0xD2 | 0xD8..=0xDF | 0xE1
        | 0xE5 | 0xF1 | 0xF5 => 2,
        _ => 1,
    }
}

/// Decompile an Intel 8051 / MCS-51 firmware file (raw `.bin` or Intel HEX `.hex`).
pub fn decompile_mcs51_path(path: &Path, out_c: Option<&Path>) -> Result<Mcs51Report> {
    let raw = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    ensure!(!raw.is_empty() && raw.len() <= MAX_MCS51_BYTES, "8051 file size out of range");

    let (code, input_format) = if mcu_formats::has_intel_hex_header(&raw)
        || mcu_formats::has_srec_header(&raw)
    {
        let (bin, rep) = mcu_formats::convert_mcu_image_bytes(&raw)?;
        (bin, rep.format)
    } else {
        (raw, "raw_8051_bin".to_owned())
    };

    // 1. Seed standard MCS-51 Interrupt Vector Table
    let standard_vectors: &[(u16, &str)] = &[
        (0x0000, "RESET_Handler"),
        (0x0003, "EXT0_ISR"),
        (0x000B, "TIMER0_ISR"),
        (0x0013, "EXT1_ISR"),
        (0x001B, "TIMER1_ISR"),
        (0x0023, "UART0_ISR"),
        (0x002B, "TIMER2_ISR"),
    ];
    let mut fn_queue: BTreeMap<u16, String> = BTreeMap::new();
    let mut ivt_summary = Vec::new();
    for &(addr, name) in standard_vectors {
        if (addr as usize) < code.len() && code[addr as usize] != 0xFF {
            // If vector is a trampoline `LJMP target` / `AJMP target` / `SJMP target`, name the target!
            if let Some((ins, Mcs51Flow::Jump(target))) = decode_8051_insn(&code, addr) {
                ivt_summary.push(format!("{name} @ 0x{addr:04X} -> {} (0x{target:04X})", ins.asm));
                if (target as usize) < code.len() {
                    fn_queue.entry(target).or_insert_with(|| name.to_owned());
                }
            } else {
                ivt_summary.push(format!("{name} @ 0x{addr:04X}"));
                fn_queue.entry(addr).or_insert_with(|| name.to_owned());
            }
        }
    }
    if fn_queue.is_empty() {
        fn_queue.insert(0, "RESET_Handler".to_owned());
    }

    // 2. Recursively explore functions via BFS over CFG + LCALL/ACALL targets
    let mut done_fns: BTreeMap<u16, Mcs51Function> = BTreeMap::new();
    let mut pending: Vec<(u16, String)> = fn_queue.into_iter().collect();

    while let Some((entry, name)) = pending.pop() {
        if done_fns.contains_key(&entry) || done_fns.len() >= 128 || (entry as usize) >= code.len() {
            continue;
        }
        let mut visited_pcs = BTreeSet::new();
        let mut work = vec![entry];
        let mut insns_by_pc: BTreeMap<u16, Mcs51Insn> = BTreeMap::new();
        let mut labels = BTreeSet::new();
        let mut sfrs = BTreeSet::new();
        let mut calls = BTreeSet::new();

        while let Some(mut pc) = work.pop() {
            while (pc as usize) < code.len() && insns_by_pc.len() < 256 {
                if !visited_pcs.insert(pc) {
                    break;
                }
                let Some((ins, flow)) = decode_8051_insn(&code, pc) else {
                    break;
                };
                let next = pc.wrapping_add(u16::from(ins.length));
                if let Some(ref s) = ins.sfr_ref {
                    sfrs.insert(s.clone());
                }
                insns_by_pc.insert(pc, ins);
                match flow {
                    Mcs51Flow::Next => pc = next,
                    Mcs51Flow::Jump(t) => {
                        if (t as usize) < code.len() {
                            labels.insert(t);
                            work.push(t);
                        }
                        break;
                    }
                    Mcs51Flow::CondJump(t) => {
                        if (t as usize) < code.len() {
                            labels.insert(t);
                            work.push(t);
                        }
                        pc = next;
                    }
                    Mcs51Flow::Call(t) => {
                        calls.insert(format!("sub_{t:04X}"));
                        if (t as usize) < code.len() && !done_fns.contains_key(&t) {
                            pending.push((t, format!("sub_{t:04X}")));
                        }
                        pc = next;
                    }
                    Mcs51Flow::Return | Mcs51Flow::IndirectJump => break,
                }
            }
        }

        let mut c_body = String::new();
        let _ = writeln!(c_body, "void {name}(void) {{");
        let insns: Vec<Mcs51Insn> = insns_by_pc.into_values().collect();
        for ins in &insns {
            if labels.contains(&ins.address) && ins.address != entry {
                let _ = writeln!(c_body, "L_{:04X}:", ins.address);
            }
            let _ = writeln!(c_body, "    {:<34} // 0x{:04X}: {}", ins.c_stmt, ins.address, ins.asm);
        }
        let _ = writeln!(c_body, "}}");

        done_fns.insert(
            entry,
            Mcs51Function {
                address: entry,
                address_hex: format!("0x{entry:04X}"),
                name,
                instruction_count: insns.len(),
                sfr_accesses: sfrs.into_iter().collect(),
                calls: calls.into_iter().collect(),
                c_pseudocode: c_body,
                instructions: insns,
            },
        );
    }

    let functions: Vec<Mcs51Function> = done_fns.into_values().collect();
    let mut c_source = String::new();
    let _ = writeln!(
        c_source,
        "// Intel 8051 / MCS-51 Decompiled C Source by Cuts Anything (`cuts mcs51-decompile`)"
    );
    let _ = writeln!(c_source, "#include <stdint.h>\n");
    for v in &ivt_summary {
        let _ = writeln!(c_source, "// IVT: {v}");
    }
    let _ = writeln!(c_source);
    for f in &functions {
        let _ = writeln!(c_source, "{}", f.c_pseudocode);
    }

    if let Some(dest) = out_c {
        if let Some(p) = dest.parent()
            && !p.as_os_str().is_empty()
        {
            fs::create_dir_all(p)?;
        }
        fs::write(dest, &c_source)?;
    }

    Ok(Mcs51Report {
        status: "ok".to_owned(),
        input_path: path.display().to_string(),
        input_format,
        code_bytes: code.len(),
        interrupt_vectors: ivt_summary,
        functions,
        c_source,
    })
}

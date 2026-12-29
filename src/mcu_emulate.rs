//! Bounded Pure-Rust 32-Bit MCU Concrete Emulator (`Xtensa LX6/LX7` & `RISC-V32 RV32IMC`, `P7`).
//!
//! Executes lifted/decoded Xtensa (Windowed & Call0) and RISC-V32 (RV32I + M + C) functions
//! inside an isolated, bounded 32-bit address space (read-only image segments, 64 KiB stack,
//! 256-byte argument buffers) with zero unsafe code (`unsafe_code = "deny"`).
//!
//! Used by `src/verify_equivalence.rs` (`cuts verify-equiv` / MCP `verify_function_equivalence`)
//! to verify reconstructed C++17 firmware functions bit-for-bit against the original MCU machine code!

use std::collections::BTreeMap;

use anyhow::{Result, bail};

use crate::esp_idf;
use crate::image::Image;
use crate::riscv::{self, Xlen};
use crate::xtensa::decode::{self as xt_decode, Op as XtOp};

pub const MCU_STACK_BASE: u32 = 0x3FFC_0000;
pub const MCU_STACK_TOP: u32 = 0x3FFD_0000;
pub const MCU_BUF_BASE: u32 = 0x3F80_0000;
pub const MCU_BUF_STRIDE: u32 = 0x0000_1000;
pub const MCU_RETURN_SENTINEL: u32 = 0xDEAD_BEE0;
pub const DEFAULT_MCU_MAX_STEPS: usize = 50_000;

#[derive(Debug, Clone)]
pub enum McuArg {
    Scalar(u32),
    Buffer(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct McuEmuOutcome {
    pub returned: bool,
    pub return_value: u32,
    pub steps: usize,
    pub output_buffers: Vec<Vec<u8>>,
    pub stop_reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct McuMemory {
    segments: Vec<(u32, Vec<u8>)>,
    ram: BTreeMap<u32, u8>,
}

impl McuMemory {
    pub fn add_segment(&mut self, base: u32, data: Vec<u8>) {
        if !data.is_empty() {
            self.segments.push((base, data));
        }
    }

    pub fn from_image_and_bytes(image: &Image, file_bytes: &[u8]) -> Self {
        let mut mem = Self::default();
        for seg in &image.info.segments {
            if seg.address <= u64::from(u32::MAX) && seg.file_size > 0 {
                let start = seg.file_offset as usize;
                let end = start
                    .saturating_add((seg.file_size as usize).min(16 * 1024 * 1024))
                    .min(file_bytes.len());
                if start < end {
                    mem.add_segment(seg.address as u32, file_bytes[start..end].to_vec());
                }
            }
        }
        mem
    }

    pub fn from_esp_bytes(bytes: &[u8]) -> Result<(Self, esp_idf::EspArch)> {
        let rep = esp_idf::parse_esp_image_bytes(bytes)?;
        let mut mem = Self::default();
        for seg in &rep.segments {
            let end = seg
                .file_offset
                .saturating_add(seg.data_len as usize)
                .min(bytes.len());
            if seg.file_offset < end {
                mem.add_segment(seg.load_addr, bytes[seg.file_offset..end].to_vec());
            }
        }
        Ok((mem, rep.chip.arch))
    }

    pub fn write_bytes(&mut self, addr: u32, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            self.ram.insert(addr.wrapping_add(i as u32), b);
        }
    }

    pub fn read_u8(&self, addr: u32) -> Option<u8> {
        if let Some(&b) = self.ram.get(&addr) {
            return Some(b);
        }
        for (base, data) in &self.segments {
            if addr >= *base {
                let off = (addr - *base) as usize;
                if off < data.len() {
                    return Some(data[off]);
                }
            }
        }
        // Zero-initialized stack / scratch RAM region
        if (MCU_STACK_BASE..=MCU_STACK_TOP).contains(&addr)
            || (MCU_BUF_BASE..MCU_BUF_BASE.saturating_add(0x0010_0000)).contains(&addr)
        {
            return Some(0);
        }
        None
    }

    pub fn read_bytes(&self, addr: u32, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            out.push(self.read_u8(addr.wrapping_add(i as u32))?);
        }
        Some(out)
    }

    pub fn read_u16_le(&self, addr: u32) -> Option<u16> {
        let b0 = self.read_u8(addr)?;
        let b1 = self.read_u8(addr.wrapping_add(1))?;
        Some(u16::from_le_bytes([b0, b1]))
    }

    pub fn read_u32_le(&self, addr: u32) -> Option<u32> {
        let b0 = self.read_u8(addr)?;
        let b1 = self.read_u8(addr.wrapping_add(1))?;
        let b2 = self.read_u8(addr.wrapping_add(2))?;
        let b3 = self.read_u8(addr.wrapping_add(3))?;
        Some(u32::from_le_bytes([b0, b1, b2, b3]))
    }

    pub fn write_u8(&mut self, addr: u32, val: u8) {
        self.ram.insert(addr, val);
    }

    pub fn write_u16_le(&mut self, addr: u32, val: u16) {
        self.write_bytes(addr, &val.to_le_bytes());
    }

    pub fn write_u32_le(&mut self, addr: u32, val: u32) {
        self.write_bytes(addr, &val.to_le_bytes());
    }
}

fn setup_arg_buffers(mem: &mut McuMemory, args: &[McuArg]) -> (Vec<u32>, Vec<(u32, usize)>) {
    let mut vals = Vec::with_capacity(args.len());
    let mut bufs = Vec::new();
    for (idx, a) in args.iter().enumerate() {
        match a {
            McuArg::Scalar(v) => vals.push(*v),
            McuArg::Buffer(bytes) => {
                let addr = MCU_BUF_BASE.wrapping_add((idx as u32).saturating_mul(MCU_BUF_STRIDE));
                mem.write_bytes(addr, bytes);
                vals.push(addr);
                bufs.push((addr, bytes.len()));
            }
        }
    }
    (vals, bufs)
}

fn collect_buffers(mem: &McuMemory, bufs: &[(u32, usize)]) -> Vec<Vec<u8>> {
    bufs.iter()
        .map(|&(addr, len)| {
            mem.read_bytes(addr, len)
                .unwrap_or_else(|| vec![0u8; len])
        })
        .collect()
}

/// Concrete bounded emulator for Xtensa LX6/LX7 (Windowed & Call0 ABI).
/// Arguments enter in `a2..a7`; return value is read from `a2`.
pub fn emulate_xtensa_function(
    base_mem: &McuMemory,
    entry: u32,
    args: &[McuArg],
    max_steps: usize,
) -> McuEmuOutcome {
    let mut mem = base_mem.clone();
    let (arg_vals, buf_specs) = setup_arg_buffers(&mut mem, args);
    let mut a = [0u32; 16];
    a[0] = MCU_RETURN_SENTINEL;
    a[1] = MCU_STACK_TOP - 0x400;
    for (idx, &v) in arg_vals.iter().take(6).enumerate() {
        a[2 + idx] = v;
    }
    let mut sar: u32 = 0;
    let mut lbeg: u32 = 0;
    let mut lend: u32 = 0;
    let mut lcount: u32 = 0;
    let mut pc = entry;

    let read_reg = |op: XtOp, regs: &[u32; 16]| -> Option<u32> {
        match op {
            XtOp::A(r) if (r as usize) < 16 => Some(regs[r as usize]),
            _ => None,
        }
    };
    let reg_idx = |op: XtOp| -> Option<usize> {
        match op {
            XtOp::A(r) if (r as usize) < 16 => Some(r as usize),
            _ => None,
        }
    };
    let imm_val = |op: XtOp| -> Option<i64> {
        match op {
            XtOp::Imm(v) => Some(v),
            _ => None,
        }
    };
    let target_val = |op: XtOp| -> Option<u32> {
        match op {
            XtOp::Target(t) => Some(t as u32),
            _ => None,
        }
    };

    for step in 0..max_steps {
        let Some(raw_bytes) = mem.read_bytes(pc, 3).or_else(|| mem.read_bytes(pc, 2)) else {
            return McuEmuOutcome {
                returned: false,
                return_value: a[2],
                steps: step,
                output_buffers: collect_buffers(&mem, &buf_specs),
                stop_reason: format!("fetch_fault@0x{pc:08x}"),
            };
        };
        let Some(insn) = xt_decode::decode(&raw_bytes, u64::from(pc)) else {
            return McuEmuOutcome {
                returned: false,
                return_value: a[2],
                steps: step,
                output_buffers: collect_buffers(&mem, &buf_specs),
                stop_reason: format!("decode_fault@0x{pc:08x}"),
            };
        };
        let mut next_pc = pc.wrapping_add(u32::from(insn.len));
        let ops = insn.ops;

        match insn.mnemonic {
            "nop" | "nop.n" | "memw" | "isync" | "dsync" | "esync" | "rsync" => {}
            "entry" => {
                if let (Some(rd), Some(imm)) = (reg_idx(ops[0]), imm_val(ops[1])) {
                    a[rd] = a[rd].wrapping_sub(imm as u32);
                }
            }
            "ret" | "ret.n" | "retw" | "retw.n" => {
                return McuEmuOutcome {
                    returned: true,
                    return_value: a[2],
                    steps: step + 1,
                    output_buffers: collect_buffers(&mem, &buf_specs),
                    stop_reason: "returned".to_owned(),
                };
            }
            "mov" | "mov.n" => {
                if let (Some(rd), Some(vs)) = (reg_idx(ops[0]), read_reg(ops[1], &a)) {
                    a[rd] = vs;
                }
            }
            "movi" | "movi.n" => {
                if let (Some(rd), Some(imm)) = (reg_idx(ops[0]), imm_val(ops[1])) {
                    a[rd] = imm as u32;
                }
            }
            "moveqz" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                    && vt == 0
                {
                    a[rd] = vs;
                }
            }
            "movnez" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                    && vt != 0
                {
                    a[rd] = vs;
                }
            }
            "movltz" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                    && (vt as i32) < 0
                {
                    a[rd] = vs;
                }
            }
            "movgez" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                    && (vt as i32) >= 0
                {
                    a[rd] = vs;
                }
            }
            "addi" | "addi.n" | "addmi" => {
                if let (Some(rd), Some(vs), Some(imm)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), imm_val(ops[2]))
                {
                    a[rd] = vs.wrapping_add(imm as u32);
                }
            }
            "add" | "add.n" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = vs.wrapping_add(vt);
                }
            }
            "addx2" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = vs.wrapping_shl(1).wrapping_add(vt);
                }
            }
            "addx4" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = vs.wrapping_shl(2).wrapping_add(vt);
                }
            }
            "addx8" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = vs.wrapping_shl(3).wrapping_add(vt);
                }
            }
            "sub" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = vs.wrapping_sub(vt);
                }
            }
            "subx2" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = vs.wrapping_shl(1).wrapping_sub(vt);
                }
            }
            "subx4" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = vs.wrapping_shl(2).wrapping_sub(vt);
                }
            }
            "subx8" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = vs.wrapping_shl(3).wrapping_sub(vt);
                }
            }
            "neg" => {
                if let (Some(rd), Some(vt)) = (reg_idx(ops[0]), read_reg(ops[1], &a)) {
                    a[rd] = vt.wrapping_neg();
                }
            }
            "abs" => {
                if let (Some(rd), Some(vt)) = (reg_idx(ops[0]), read_reg(ops[1], &a)) {
                    a[rd] = (vt as i32).wrapping_abs() as u32;
                }
            }
            "and" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = vs & vt;
                }
            }
            "or" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = vs | vt;
                }
            }
            "xor" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = vs ^ vt;
                }
            }
            "mull" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = vs.wrapping_mul(vt);
                }
            }
            "muluh" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = ((u64::from(vs) * u64::from(vt)) >> 32) as u32;
                }
            }
            "mulsh" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = ((i64::from(vs as i32) * i64::from(vt as i32)) >> 32) as u32;
                }
            }
            "mul16u" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = (vs & 0xFFFF).wrapping_mul(vt & 0xFFFF);
                }
            }
            "mul16s" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = i32::from(vs as i16).wrapping_mul(i32::from(vt as i16)) as u32;
                }
            }
            "slli" => {
                if let (Some(rd), Some(vs), Some(sh)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), imm_val(ops[2]))
                {
                    a[rd] = vs.wrapping_shl(sh as u32);
                }
            }
            "srli" => {
                if let (Some(rd), Some(vt), Some(sh)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), imm_val(ops[2]))
                {
                    a[rd] = vt.wrapping_shr(sh as u32);
                }
            }
            "srai" => {
                if let (Some(rd), Some(vt), Some(sh)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), imm_val(ops[2]))
                {
                    a[rd] = ((vt as i32).wrapping_shr(sh as u32)) as u32;
                }
            }
            "ssl" => {
                if let Some(vs) = read_reg(ops[0], &a) {
                    sar = 32u32.wrapping_sub(vs & 31);
                }
            }
            "ssr" => {
                if let Some(vs) = read_reg(ops[0], &a) {
                    sar = vs & 31;
                }
            }
            "ssai" => {
                if let Some(imm) = imm_val(ops[0]) {
                    sar = (imm as u32) & 31;
                }
            }
            "sll" => {
                if let (Some(rd), Some(vs)) = (reg_idx(ops[0]), read_reg(ops[1], &a)) {
                    let sh = 32u32.wrapping_sub(sar) & 63;
                    a[rd] = if sh >= 32 { 0 } else { vs << sh };
                }
            }
            "srl" => {
                if let (Some(rd), Some(vt)) = (reg_idx(ops[0]), read_reg(ops[1], &a)) {
                    let sh = sar & 63;
                    a[rd] = if sh >= 32 { 0 } else { vt >> sh };
                }
            }
            "sra" => {
                if let (Some(rd), Some(vt)) = (reg_idx(ops[0]), read_reg(ops[1], &a)) {
                    let sh = (sar & 31).min(31);
                    a[rd] = ((vt as i32) >> sh) as u32;
                }
            }
            "extui" => {
                if let (Some(rd), Some(vt), Some(sh), Some(mb)) = (
                    reg_idx(ops[0]),
                    read_reg(ops[1], &a),
                    imm_val(ops[2]),
                    imm_val(ops[3]),
                ) {
                    let mask = if mb >= 32 { u32::MAX } else { (1u32 << mb) - 1 };
                    a[rd] = (vt.wrapping_shr(sh as u32)) & mask;
                }
            }
            "min" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = (vs as i32).min(vt as i32) as u32;
                }
            }
            "max" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = (vs as i32).max(vt as i32) as u32;
                }
            }
            "minu" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = vs.min(vt);
                }
            }
            "maxu" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = vs.max(vt);
                }
            }
            "salt" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = u32::from((vs as i32) < (vt as i32));
                }
            }
            "saltu" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                {
                    a[rd] = u32::from(vs < vt);
                }
            }
            "sext" => {
                if let (Some(rd), Some(vs), Some(bit)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), imm_val(ops[2]))
                {
                    let shift = 31u32.saturating_sub(bit as u32);
                    a[rd] = (((vs as i32) << shift) >> shift) as u32;
                }
            }
            "quou" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                    && vt != 0
                {
                    a[rd] = vs / vt;
                }
            }
            "quos" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                    && vt != 0
                {
                    a[rd] = (vs as i32).wrapping_div(vt as i32) as u32;
                }
            }
            "remu" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                    && vt != 0
                {
                    a[rd] = vs % vt;
                }
            }
            "rems" => {
                if let (Some(rd), Some(vs), Some(vt)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), read_reg(ops[2], &a))
                    && vt != 0
                {
                    a[rd] = (vs as i32).wrapping_rem(vt as i32) as u32;
                }
            }
            "nsau" => {
                if let (Some(rd), Some(vs)) = (reg_idx(ops[0]), read_reg(ops[1], &a)) {
                    a[rd] = vs.leading_zeros();
                }
            }
            "clamps" => {
                if let (Some(rd), Some(vs), Some(imm)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), imm_val(ops[2]))
                {
                    let b = (imm as u32).clamp(7, 22);
                    let hi = (1i32 << (b - 1)) - 1;
                    let lo = -(1i32 << (b - 1));
                    a[rd] = (vs as i32).clamp(lo, hi) as u32;
                }
            }
            "l32r" => {
                if let (Some(rd), Some(addr)) = (reg_idx(ops[0]), target_val(ops[1])) {
                    if let Some(v) = mem.read_u32_le(addr) {
                        a[rd] = v;
                    } else {
                        return McuEmuOutcome {
                            returned: false,
                            return_value: a[2],
                            steps: step,
                            output_buffers: collect_buffers(&mem, &buf_specs),
                            stop_reason: format!("l32r_fault@0x{addr:08x}"),
                        };
                    }
                }
            }
            "l32i" | "l32i.n" => {
                if let (Some(rd), Some(base), Some(off)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), imm_val(ops[2]))
                {
                    let addr = base.wrapping_add(off as u32);
                    if let Some(v) = mem.read_u32_le(addr) {
                        a[rd] = v;
                    } else {
                        return McuEmuOutcome {
                            returned: false,
                            return_value: a[2],
                            steps: step,
                            output_buffers: collect_buffers(&mem, &buf_specs),
                            stop_reason: format!("load_fault@0x{addr:08x}"),
                        };
                    }
                }
            }
            "l16ui" | "l16si" => {
                if let (Some(rd), Some(base), Some(off)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), imm_val(ops[2]))
                {
                    let addr = base.wrapping_add(off as u32);
                    if let Some(v) = mem.read_u16_le(addr) {
                        a[rd] = if insn.mnemonic == "l16si" {
                            i32::from(v as i16) as u32
                        } else {
                            u32::from(v)
                        };
                    } else {
                        return McuEmuOutcome {
                            returned: false,
                            return_value: a[2],
                            steps: step,
                            output_buffers: collect_buffers(&mem, &buf_specs),
                            stop_reason: format!("load_fault@0x{addr:08x}"),
                        };
                    }
                }
            }
            "l8ui" => {
                if let (Some(rd), Some(base), Some(off)) =
                    (reg_idx(ops[0]), read_reg(ops[1], &a), imm_val(ops[2]))
                {
                    let addr = base.wrapping_add(off as u32);
                    if let Some(v) = mem.read_u8(addr) {
                        a[rd] = u32::from(v);
                    } else {
                        return McuEmuOutcome {
                            returned: false,
                            return_value: a[2],
                            steps: step,
                            output_buffers: collect_buffers(&mem, &buf_specs),
                            stop_reason: format!("load_fault@0x{addr:08x}"),
                        };
                    }
                }
            }
            "s32i" | "s32i.n" => {
                if let (Some(val), Some(base), Some(off)) =
                    (read_reg(ops[0], &a), read_reg(ops[1], &a), imm_val(ops[2]))
                {
                    mem.write_u32_le(base.wrapping_add(off as u32), val);
                }
            }
            "s16i" => {
                if let (Some(val), Some(base), Some(off)) =
                    (read_reg(ops[0], &a), read_reg(ops[1], &a), imm_val(ops[2]))
                {
                    mem.write_u16_le(base.wrapping_add(off as u32), val as u16);
                }
            }
            "s8i" => {
                if let (Some(val), Some(base), Some(off)) =
                    (read_reg(ops[0], &a), read_reg(ops[1], &a), imm_val(ops[2]))
                {
                    mem.write_u8(base.wrapping_add(off as u32), val as u8);
                }
            }
            "j" => {
                if let Some(t) = insn.target {
                    next_pc = t as u32;
                }
            }
            "jx" => {
                if let Some(t) = read_reg(ops[0], &a) {
                    next_pc = t;
                }
            }
            "beq" | "bne" | "blt" | "bge" | "bltu" | "bgeu" | "bany" | "bnone" | "ball"
            | "bnall" => {
                if let (Some(vs), Some(vt), Some(t)) =
                    (read_reg(ops[0], &a), read_reg(ops[1], &a), insn.target)
                {
                    let take = match insn.mnemonic {
                        "beq" => vs == vt,
                        "bne" => vs != vt,
                        "blt" => (vs as i32) < (vt as i32),
                        "bge" => (vs as i32) >= (vt as i32),
                        "bltu" => vs < vt,
                        "bgeu" => vs >= vt,
                        "bany" => (vs & vt) != 0,
                        "bnone" => (vs & vt) == 0,
                        "ball" => (!vs & vt) == 0,
                        "bnall" => (!vs & vt) != 0,
                        _ => false,
                    };
                    if take {
                        next_pc = t as u32;
                    }
                }
            }
            "beqz" | "beqz.n" | "bnez" | "bnez.n" | "bltz" | "bgez" => {
                if let (Some(vs), Some(t)) = (read_reg(ops[0], &a), insn.target) {
                    let take = match insn.mnemonic {
                        "beqz" | "beqz.n" => vs == 0,
                        "bnez" | "bnez.n" => vs != 0,
                        "bltz" => (vs as i32) < 0,
                        "bgez" => (vs as i32) >= 0,
                        _ => false,
                    };
                    if take {
                        next_pc = t as u32;
                    }
                }
            }
            "beqi" | "bnei" | "blti" | "bgei" | "bltui" | "bgeui" | "bbsi" | "bbci" => {
                if let (Some(vs), Some(imm), Some(t)) =
                    (read_reg(ops[0], &a), imm_val(ops[1]), insn.target)
                {
                    let take = match insn.mnemonic {
                        "beqi" => (vs as i32) == (imm as i32),
                        "bnei" => (vs as i32) != (imm as i32),
                        "blti" => (vs as i32) < (imm as i32),
                        "bgei" => (vs as i32) >= (imm as i32),
                        "bltui" => vs < (imm as u32),
                        "bgeui" => vs >= (imm as u32),
                        "bbsi" => ((vs >> (imm as u32 & 31)) & 1) != 0,
                        "bbci" => ((vs >> (imm as u32 & 31)) & 1) == 0,
                        _ => false,
                    };
                    if take {
                        next_pc = t as u32;
                    }
                }
            }
            "loop" | "loopnez" | "loopgtz" => {
                if let (Some(cnt), Some(t)) = (read_reg(ops[0], &a), insn.target) {
                    let skip = (insn.mnemonic == "loopnez" && cnt == 0)
                        || (insn.mnemonic == "loopgtz" && (cnt as i32) <= 0);
                    if skip {
                        next_pc = t as u32;
                    } else {
                        lbeg = next_pc;
                        lend = t as u32;
                        lcount = cnt.saturating_sub(1);
                    }
                }
            }
            other => {
                return McuEmuOutcome {
                    returned: false,
                    return_value: a[2],
                    steps: step,
                    output_buffers: collect_buffers(&mem, &buf_specs),
                    stop_reason: format!("unmodeled_xtensa:{other}"),
                };
            }
        }

        // Zero-overhead loop back-edge check
        if next_pc == lend && lcount > 0 {
            lcount -= 1;
            pc = lbeg;
        } else {
            pc = next_pc;
        }
    }

    McuEmuOutcome {
        returned: false,
        return_value: a[2],
        steps: max_steps,
        output_buffers: collect_buffers(&mem, &buf_specs),
        stop_reason: "step_limit".to_owned(),
    }
}

/// Concrete bounded emulator for RISC-V32 (`RV32IMC`: ESP32-C3/C5/C6/P4/S31).
/// Arguments enter in `a0..a7` (`x10..x17`); return value is read from `a0` (`x10`).
pub fn emulate_riscv32_function(
    base_mem: &McuMemory,
    entry: u32,
    args: &[McuArg],
    max_steps: usize,
) -> McuEmuOutcome {
    let mut mem = base_mem.clone();
    let (arg_vals, buf_specs) = setup_arg_buffers(&mut mem, args);
    let mut x = [0u32; 32];
    x[1] = MCU_RETURN_SENTINEL; // ra
    x[2] = MCU_STACK_TOP - 0x400; // sp
    for (idx, &v) in arg_vals.iter().take(8).enumerate() {
        x[10 + idx] = v; // a0..a7
    }
    let mut pc = entry;

    for step in 0..max_steps {
        if pc == MCU_RETURN_SENTINEL {
            return McuEmuOutcome {
                returned: true,
                return_value: x[10],
                steps: step,
                output_buffers: collect_buffers(&mem, &buf_specs),
                stop_reason: "returned".to_owned(),
            };
        }
        let Some(raw_bytes) = mem.read_bytes(pc, 4).or_else(|| mem.read_bytes(pc, 2)) else {
            return McuEmuOutcome {
                returned: false,
                return_value: x[10],
                steps: step,
                output_buffers: collect_buffers(&mem, &buf_specs),
                stop_reason: format!("fetch_fault@0x{pc:08x}"),
            };
        };
        let (Some(insn), len) = riscv::decode(Xlen::Rv32, u64::from(pc), &raw_bytes) else {
            return McuEmuOutcome {
                returned: false,
                return_value: x[10],
                steps: step,
                output_buffers: collect_buffers(&mem, &buf_specs),
                stop_reason: format!("decode_fault@0x{pc:08x}"),
            };
        };
        let mut next_pc = pc.wrapping_add(len as u32);
        let rd = usize::from(insn.rd & 31);
        let rs1 = x[usize::from(insn.rs1 & 31)];
        let rs2 = x[usize::from(insn.rs2 & 31)];
        let imm = insn.imm as u32;

        match insn.mnemonic {
            "addi" => x[rd] = rs1.wrapping_add(imm),
            "slti" => x[rd] = u32::from((rs1 as i32) < (imm as i32)),
            "sltiu" => x[rd] = u32::from(rs1 < imm),
            "xori" => x[rd] = rs1 ^ imm,
            "ori" => x[rd] = rs1 | imm,
            "andi" => x[rd] = rs1 & imm,
            "slli" => x[rd] = rs1.wrapping_shl(imm & 31),
            "srli" => x[rd] = rs1.wrapping_shr(imm & 31),
            "srai" => x[rd] = ((rs1 as i32).wrapping_shr(imm & 31)) as u32,
            "add" => x[rd] = rs1.wrapping_add(rs2),
            "sub" => x[rd] = rs1.wrapping_sub(rs2),
            "sll" => x[rd] = rs1.wrapping_shl(rs2 & 31),
            "slt" => x[rd] = u32::from((rs1 as i32) < (rs2 as i32)),
            "sltu" => x[rd] = u32::from(rs1 < rs2),
            "xor" => x[rd] = rs1 ^ rs2,
            "srl" => x[rd] = rs1.wrapping_shr(rs2 & 31),
            "sra" => x[rd] = ((rs1 as i32).wrapping_shr(rs2 & 31)) as u32,
            "or" => x[rd] = rs1 | rs2,
            "and" => x[rd] = rs1 & rs2,
            "lui" => x[rd] = imm,
            "auipc" => x[rd] = pc.wrapping_add(imm),
            "mul" => x[rd] = rs1.wrapping_mul(rs2),
            "mulh" => x[rd] = ((i64::from(rs1 as i32) * i64::from(rs2 as i32)) >> 32) as u32,
            "mulhsu" => x[rd] = ((i64::from(rs1 as i32) * i64::from(rs2)) >> 32) as u32,
            "mulhu" => x[rd] = ((u64::from(rs1) * u64::from(rs2)) >> 32) as u32,
            "div" => {
                x[rd] = if rs2 == 0 {
                    u32::MAX
                } else {
                    (rs1 as i32).wrapping_div(rs2 as i32) as u32
                };
            }
            "divu" => x[rd] = if rs2 == 0 { u32::MAX } else { rs1 / rs2 },
            "rem" => {
                x[rd] = if rs2 == 0 {
                    rs1
                } else {
                    (rs1 as i32).wrapping_rem(rs2 as i32) as u32
                };
            }
            "remu" => x[rd] = if rs2 == 0 { rs1 } else { rs1 % rs2 },
            "lw" => {
                let addr = rs1.wrapping_add(imm);
                let Some(v) = mem.read_u32_le(addr) else {
                    return McuEmuOutcome {
                        returned: false,
                        return_value: x[10],
                        steps: step,
                        output_buffers: collect_buffers(&mem, &buf_specs),
                        stop_reason: format!("load_fault@0x{addr:08x}"),
                    };
                };
                x[rd] = v;
            }
            "lh" | "lhu" => {
                let addr = rs1.wrapping_add(imm);
                let Some(v) = mem.read_u16_le(addr) else {
                    return McuEmuOutcome {
                        returned: false,
                        return_value: x[10],
                        steps: step,
                        output_buffers: collect_buffers(&mem, &buf_specs),
                        stop_reason: format!("load_fault@0x{addr:08x}"),
                    };
                };
                x[rd] = if insn.mnemonic == "lh" {
                    i32::from(v as i16) as u32
                } else {
                    u32::from(v)
                };
            }
            "lb" | "lbu" => {
                let addr = rs1.wrapping_add(imm);
                let Some(v) = mem.read_u8(addr) else {
                    return McuEmuOutcome {
                        returned: false,
                        return_value: x[10],
                        steps: step,
                        output_buffers: collect_buffers(&mem, &buf_specs),
                        stop_reason: format!("load_fault@0x{addr:08x}"),
                    };
                };
                x[rd] = if insn.mnemonic == "lb" {
                    i32::from(v as i8) as u32
                } else {
                    u32::from(v)
                };
            }
            "sw" => mem.write_u32_le(rs1.wrapping_add(imm), rs2),
            "sh" => mem.write_u16_le(rs1.wrapping_add(imm), rs2 as u16),
            "sb" => mem.write_u8(rs1.wrapping_add(imm), rs2 as u8),
            "beq" => {
                if rs1 == rs2 {
                    next_pc = insn.target.map(|t| t as u32).unwrap_or(pc.wrapping_add(imm));
                }
            }
            "bne" => {
                if rs1 != rs2 {
                    next_pc = insn.target.map(|t| t as u32).unwrap_or(pc.wrapping_add(imm));
                }
            }
            "blt" => {
                if (rs1 as i32) < (rs2 as i32) {
                    next_pc = insn.target.map(|t| t as u32).unwrap_or(pc.wrapping_add(imm));
                }
            }
            "bge" => {
                if (rs1 as i32) >= (rs2 as i32) {
                    next_pc = insn.target.map(|t| t as u32).unwrap_or(pc.wrapping_add(imm));
                }
            }
            "bltu" => {
                if rs1 < rs2 {
                    next_pc = insn.target.map(|t| t as u32).unwrap_or(pc.wrapping_add(imm));
                }
            }
            "bgeu" => {
                if rs1 >= rs2 {
                    next_pc = insn.target.map(|t| t as u32).unwrap_or(pc.wrapping_add(imm));
                }
            }
            "jal" => {
                x[rd] = next_pc;
                next_pc = insn.target.map(|t| t as u32).unwrap_or(pc.wrapping_add(imm));
            }
            "jalr" => {
                let target = rs1.wrapping_add(imm) & !1;
                x[rd] = next_pc;
                next_pc = target;
            }
            "fence" | "fence.i" => {}
            other => {
                return McuEmuOutcome {
                    returned: false,
                    return_value: x[10],
                    steps: step,
                    output_buffers: collect_buffers(&mem, &buf_specs),
                    stop_reason: format!("unmodeled_riscv32:{other}"),
                };
            }
        }
        x[0] = 0; // x0 is hardwired zero
        pc = next_pc;
    }

    McuEmuOutcome {
        returned: false,
        return_value: x[10],
        steps: max_steps,
        output_buffers: collect_buffers(&mem, &buf_specs),
        stop_reason: "step_limit".to_owned(),
    }
}

/// Convenience helper: load an ELF32 or raw ESP-IDF `.bin` image into `McuMemory` and detect its MCU arch.
pub fn load_mcu_binary_for_emulation(path: &std::path::Path) -> Result<(McuMemory, &'static str)> {
    let bytes = std::fs::read(path)?;
    if esp_idf::has_esp_idf_image_header(&bytes) {
        let (mem, arch) = McuMemory::from_esp_bytes(&bytes)?;
        let label = match arch {
            esp_idf::EspArch::Xtensa => "xtensa",
            esp_idf::EspArch::Riscv32 => "riscv32",
        };
        return Ok((mem, label));
    }
    if let Ok(img) = Image::open(path) {
        let arch = img.info.architecture.as_str();
        if crate::xtensa::is_xtensa(arch) {
            return Ok((McuMemory::from_image_and_bytes(&img, &bytes), "xtensa"));
        }
        if arch == crate::riscv::RV32_ARCHITECTURE {
            return Ok((McuMemory::from_image_and_bytes(&img, &bytes), "riscv32"));
        }
    }
    bail!(
        "{} is not an Xtensa or RISC-V32 MCU binary",
        path.display()
    )
}

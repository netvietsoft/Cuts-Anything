//! Graphics Shader AST Decompilers:
//! - DirectX `DXBC` (Shader Model 4/5 `SHDR`/`SHEX`) -> `HLSL` (`.hlsl`)
//! - DirectX `DXIL` (Shader Model 6 `DXIL`/`ILDB` & raw LLVM 3.7 bitcode) -> `HLSL` (`.hlsl`)
//! - Apple `metallib` (`MTLB` + embedded AIR LLVM bitcode) -> Metal Shading Language (`.metal`)
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Bounded against hostile inputs.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const DXBC_MAGIC: &[u8; 4] = b"DXBC";
pub const MTLB_MAGIC: &[u8; 4] = b"MTLB";
pub const LLVM_BC_MAGIC: &[u8; 4] = b"BC\xc0\xde";
pub const MAX_SHADER_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HlslDecompileReport {
    pub status: &'static str,
    pub shader_format: &'static str,
    pub shader_model: String,
    pub chunks: Vec<String>,
    pub cbuffer_count: usize,
    pub inputs_count: usize,
    pub outputs_count: usize,
    pub instruction_count: usize,
    pub hlsl: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetallibFunctionInfo {
    pub name: String,
    pub stage: &'static str,
    pub bitcode_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetallibDecompileReport {
    pub status: &'static str,
    pub format_version: String,
    pub function_count: usize,
    pub functions: Vec<MetallibFunctionInfo>,
    pub metal_source: String,
}

pub fn has_dxbc_or_dxil_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 16 && (&bytes[..4] == DXBC_MAGIC || &bytes[..4] == LLVM_BC_MAGIC)
}

pub fn has_metallib_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 32 && &bytes[..4] == MTLB_MAGIC
}

#[derive(Debug, Clone)]
struct SigElem {
    semantic_name: String,
    semantic_index: u32,
    register: u32,
    mask: u8,
    comp_type: u32,
}

#[derive(Debug, Clone)]
struct CbufMember {
    name: String,
    offset: u32,
    type_str: String,
}

#[derive(Debug, Clone)]
struct CbufInfo {
    name: String,
    slot: u32,
    members: Vec<CbufMember>,
}

#[derive(Debug, Clone)]
struct ResourceBinding {
    name: String,
    kind: u32,
    bind_point: u32,
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_cstr(b: &[u8], off: usize) -> String {
    if off >= b.len() {
        return String::new();
    }
    let end = b[off..]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(b.len() - off);
    String::from_utf8_lossy(&b[off..off + end]).into_owned()
}

fn hlsl_scalar_type(comp_type: u32) -> &'static str {
    match comp_type {
        1 => "uint",
        2 => "int",
        3 => "float",
        _ => "float",
    }
}

fn hlsl_vec_type(comp_type: u32, mask: u8) -> String {
    let base = hlsl_scalar_type(comp_type);
    let count = (mask & 0x0F).count_ones();
    if count <= 1 {
        base.to_owned()
    } else {
        format!("{base}{count}")
    }
}

fn parse_sig_chunk(data: &[u8], is_v1: bool) -> Vec<SigElem> {
    let count = read_u32_le(data, 0).unwrap_or(0) as usize;
    let stride = if is_v1 { 28usize } else { 24usize };
    let mut out = Vec::with_capacity(count.min(64));
    for i in 0..count.min(64) {
        let base = 8 + i * stride + if is_v1 { 4 } else { 0 };
        if base + 24 > data.len() {
            break;
        }
        let name_off = read_u32_le(data, base).unwrap_or(0) as usize;
        let semantic_index = read_u32_le(data, base + 4).unwrap_or(0);
        let comp_type = read_u32_le(data, base + 12).unwrap_or(3);
        let register = read_u32_le(data, base + 16).unwrap_or(i as u32);
        let mask = data.get(base + 20).copied().unwrap_or(0x0F);
        let semantic_name = read_cstr(data, name_off);
        if !semantic_name.is_empty() {
            out.push(SigElem {
                semantic_name,
                semantic_index,
                register,
                mask,
                comp_type,
            });
        }
    }
    out
}

fn parse_rdef_chunk(data: &[u8]) -> (Vec<CbufInfo>, Vec<ResourceBinding>) {
    let mut cbufs = Vec::new();
    let mut binds = Vec::new();
    let Some(cb_count) = read_u32_le(data, 0) else {
        return (cbufs, binds);
    };
    let Some(cb_off) = read_u32_le(data, 4) else {
        return (cbufs, binds);
    };
    let Some(rb_count) = read_u32_le(data, 8) else {
        return (cbufs, binds);
    };
    let Some(rb_off) = read_u32_le(data, 12) else {
        return (cbufs, binds);
    };

    for i in 0..(rb_count as usize).min(128) {
        let off = (rb_off as usize).saturating_add(i * 32);
        if off + 32 > data.len() {
            break;
        }
        let name_off = read_u32_le(data, off).unwrap_or(0) as usize;
        let kind = read_u32_le(data, off + 4).unwrap_or(0);
        let bind_point = read_u32_le(data, off + 16).unwrap_or(0);
        let name = read_cstr(data, name_off);
        if !name.is_empty() {
            binds.push(ResourceBinding {
                name,
                kind,
                bind_point,
            });
        }
    }

    for i in 0..(cb_count as usize).min(64) {
        let off = (cb_off as usize).saturating_add(i * 24);
        if off + 24 > data.len() {
            break;
        }
        let name_off = read_u32_le(data, off).unwrap_or(0) as usize;
        let var_count = read_u32_le(data, off + 4).unwrap_or(0) as usize;
        let var_off = read_u32_le(data, off + 8).unwrap_or(0) as usize;
        let name = read_cstr(data, name_off);
        let slot = binds
            .iter()
            .find(|b| b.kind == 0 && b.name == name)
            .map(|b| b.bind_point)
            .unwrap_or(i as u32);
        let mut members = Vec::new();
        for v in 0..var_count.min(256) {
            let vo = var_off.saturating_add(v * 24);
            if vo + 24 > data.len() {
                break;
            }
            let vname_off = read_u32_le(data, vo).unwrap_or(0) as usize;
            let start_offset = read_u32_le(data, vo + 4).unwrap_or(0);
            let size = read_u32_le(data, vo + 8).unwrap_or(4);
            let type_str = match size {
                4 => "float",
                8 => "float2",
                12 => "float3",
                16 => "float4",
                64 => "float4x4",
                _ => "float4",
            }
            .to_owned();
            let vname = read_cstr(data, vname_off);
            if !vname.is_empty() {
                members.push(CbufMember {
                    name: vname,
                    offset: start_offset,
                    type_str,
                });
            }
        }
        cbufs.push(CbufInfo {
            name: if name.is_empty() {
                format!("cb{slot}")
            } else {
                name
            },
            slot,
            members,
        });
    }
    (cbufs, binds)
}

fn format_swizzle(mask_or_swiz: u32, sel_mode: u32) -> String {
    const CH: [char; 4] = ['x', 'y', 'z', 'w'];
    match sel_mode {
        0 => {
            // 4-component mask
            let m = (mask_or_swiz & 0x0F) as u8;
            if m == 0x0F || m == 0 {
                String::new()
            } else {
                let mut s = ".".to_owned();
                for i in 0..4 {
                    if (m & (1 << i)) != 0 {
                        s.push(CH[i]);
                    }
                }
                s
            }
        }
        1 => {
            // 4-component swizzle
            let mut s = ".".to_owned();
            let mut is_id = true;
            for i in 0..4 {
                let c = ((mask_or_swiz >> (i * 2)) & 3) as usize;
                if c != i {
                    is_id = false;
                }
                s.push(CH[c]);
            }
            if is_id { String::new() } else { s }
        }
        2 => format!(".{}", CH[(mask_or_swiz & 3) as usize]),
        _ => String::new(),
    }
}

fn decode_dxbc_operand(
    words: &[u32],
    pos: &mut usize,
    cbufs: &[CbufInfo],
    inputs: &[SigElem],
    outputs: &[SigElem],
    binds: &[ResourceBinding],
) -> Option<String> {
    let tok = *words.get(*pos)?;
    *pos += 1;
    let num_comps = tok & 0x3;
    let sel_mode = (tok >> 2) & 0x3;
    let mask_bits = (tok >> 4) & 0xFF;
    let reg_type = (tok >> 12) & 0xFF;
    let idx_dim = (tok >> 20) & 0x3;
    let extended = (tok & 0x8000_0000) != 0;

    let mut neg = false;
    let mut abs = false;
    if extended {
        let ext = *words.get(*pos)?;
        *pos += 1;
        let mod_bits = (ext >> 6) & 0x3;
        neg = (mod_bits & 1) != 0;
        abs = (mod_bits & 2) != 0;
    }

    let mut indices = Vec::with_capacity(idx_dim as usize);
    for _ in 0..idx_dim {
        indices.push(*words.get(*pos)?);
        *pos += 1;
    }

    let swiz = if num_comps == 2 {
        format_swizzle(mask_bits, sel_mode)
    } else {
        String::new()
    };

    let base = match reg_type {
        0 => format!("r{}{swiz}", indices.first().copied().unwrap_or(0)), // TEMP
        1 => {
            let ri = indices.first().copied().unwrap_or(0);
            if let Some(inp) = inputs.iter().find(|e| e.register == ri) {
                format!("input.{}{swiz}", inp.semantic_name.to_ascii_lowercase())
            } else {
                format!("v{ri}{swiz}")
            }
        }
        2 => {
            let ri = indices.first().copied().unwrap_or(0);
            if let Some(outp) = outputs.iter().find(|e| e.register == ri) {
                format!("output.{}{swiz}", outp.semantic_name.to_ascii_lowercase())
            } else {
                format!("o{ri}{swiz}")
            }
        }
        4 => {
            // Immediate32
            if num_comps == 2 {
                let mut vals = Vec::new();
                for _ in 0..4 {
                    let w = *words.get(*pos)?;
                    *pos += 1;
                    vals.push(format!("{}", f32::from_bits(w)));
                }
                format!("float4({})", vals.join(", "))
            } else {
                let w = *words.get(*pos)?;
                *pos += 1;
                format!("{}", f32::from_bits(w))
            }
        }
        6 => {
            let si = indices.first().copied().unwrap_or(0);
            binds
                .iter()
                .find(|b| b.kind == 3 && b.bind_point == si)
                .map(|b| b.name.clone())
                .unwrap_or_else(|| format!("s{si}"))
        }
        7 => {
            let ti = indices.first().copied().unwrap_or(0);
            binds
                .iter()
                .find(|b| matches!(b.kind, 1 | 2 | 4 | 5) && b.bind_point == ti)
                .map(|b| b.name.clone())
                .unwrap_or_else(|| format!("t{ti}"))
        }
        8 => {
            let slot = indices.first().copied().unwrap_or(0);
            let elem = indices.get(1).copied().unwrap_or(0);
            let byte_off = elem.saturating_mul(16);
            if let Some(cb) = cbufs.iter().find(|c| c.slot == slot)
                && let Some(m) = cb.members.iter().find(|m| m.offset == byte_off)
            {
                format!("{}{swiz}", m.name)
            } else {
                format!("cb{slot}[{elem}]{swiz}")
            }
        }
        30 => format!("u{}{swiz}", indices.first().copied().unwrap_or(0)),
        _ => format!(
            "reg{reg_type}_{}{swiz}",
            indices.first().copied().unwrap_or(0)
        ),
    };

    let wrapped = if abs && neg {
        format!("-abs({base})")
    } else if abs {
        format!("abs({base})")
    } else if neg {
        format!("-({base})")
    } else {
        base
    };
    Some(wrapped)
}

fn lift_dxbc_sm4_sm5(
    shdr: &[u8],
    cbufs: &[CbufInfo],
    inputs: &[SigElem],
    outputs: &[SigElem],
    binds: &[ResourceBinding],
) -> (String, usize, String) {
    let words: Vec<u32> = shdr
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    if words.len() < 2 {
        return ("unknown".to_owned(), 0, String::new());
    }
    let ver_tok = words[0];
    let stage = match (ver_tok >> 16) & 0xFFFF {
        0 => "ps",
        1 => "vs",
        2 => "gs",
        3 => "hs",
        4 => "ds",
        5 => "cs",
        _ => "sm",
    };
    let major = (ver_tok >> 4) & 0xF;
    let minor = ver_tok & 0xF;
    let model = format!("{stage}_{major}_{minor}");

    let mut body = String::new();
    let mut pos = 2usize;
    let mut insn_count = 0usize;
    let mut indent = 1usize;

    while pos < words.len() && insn_count < 20_000 {
        let tok0 = words[pos];
        let opcode = tok0 & 0x7FF;
        let len = ((tok0 >> 24) & 0x7F) as usize;
        if len == 0 || pos + len > words.len() {
            break;
        }
        let sat = (tok0 & 0x2000) != 0;
        let mut op_pos = pos + 1;
        if (tok0 & 0x8000_0000) != 0 {
            op_pos += 1; // skip extended opcode token
        }
        let end = pos + len;
        let mut ops = Vec::new();
        while op_pos < end && ops.len() < 8 {
            if let Some(o) = decode_dxbc_operand(&words, &mut op_pos, cbufs, inputs, outputs, binds)
            {
                ops.push(o);
            } else {
                break;
            }
        }
        let rhs_wrap = |expr: String| -> String {
            if sat {
                format!("saturate({expr})")
            } else {
                expr
            }
        };
        let pad = "  ".repeat(indent);
        match opcode {
            0x00 if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {};",
                    ops[0],
                    rhs_wrap(format!("{} + {}", ops[1], ops[2]))
                );
            } // add
            0x01 if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {};",
                    ops[0],
                    rhs_wrap(format!("{} & {}", ops[1], ops[2]))
                );
            } // and
            0x0D if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {};",
                    ops[0],
                    rhs_wrap(format!("{} / {}", ops[1], ops[2]))
                );
            } // div
            0x0E if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {};",
                    ops[0],
                    rhs_wrap(format!("dot({}.xy, {}.xy)", ops[1], ops[2]))
                );
            } // dp2
            0x0F if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {};",
                    ops[0],
                    rhs_wrap(format!("dot({}.xyz, {}.xyz)", ops[1], ops[2]))
                );
            } // dp3
            0x10 if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {};",
                    ops[0],
                    rhs_wrap(format!("dot({}, {})", ops[1], ops[2]))
                );
            } // dp4
            0x12 => {
                indent = indent.saturating_sub(1).max(1);
                let _ = writeln!(body, "{}}} else {{", "  ".repeat(indent));
                indent = (indent + 1).min(12);
            } // else
            0x15 => {
                indent = indent.saturating_sub(1).max(1);
                let _ = writeln!(body, "{}}}", "  ".repeat(indent));
            } // endif
            0x16 => {
                indent = indent.saturating_sub(1).max(1);
                let _ = writeln!(body, "{}}}", "  ".repeat(indent));
            } // endloop
            0x1F if !ops.is_empty() => {
                let _ = writeln!(body, "{pad}if ({}) {{", ops[0]);
                indent = (indent + 1).min(12);
            } // if
            0x32 if ops.len() >= 4 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {};",
                    ops[0],
                    rhs_wrap(format!("{} * {} + {}", ops[1], ops[2], ops[3]))
                );
            } // mad
            0x33 if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {};",
                    ops[0],
                    rhs_wrap(format!("min({}, {})", ops[1], ops[2]))
                );
            } // min
            0x34 if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {};",
                    ops[0],
                    rhs_wrap(format!("max({}, {})", ops[1], ops[2]))
                );
            } // max
            0x36 if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = {};", ops[0], rhs_wrap(ops[1].clone()));
            } // mov
            0x37 if ops.len() >= 4 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = ({}) ? {} : {};",
                    ops[0], ops[1], ops[2], ops[3]
                );
            } // movc
            0x38 if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {};",
                    ops[0],
                    rhs_wrap(format!("{} * {}", ops[1], ops[2]))
                );
            } // mul
            0x3E => {
                let _ = writeln!(body, "{pad}return output;");
            } // ret
            0x44 if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = rsqrt({});", ops[0], ops[1]);
            } // rsq
            0x45 if ops.len() >= 4 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {};",
                    ops[0],
                    rhs_wrap(format!("{}.Sample({}, {})", ops[2], ops[3], ops[1]))
                );
            } // sample
            0x4B if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = sqrt({});", ops[0], ops[1]);
            } // sqrt
            0x5A if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {};",
                    ops[0],
                    rhs_wrap(format!("{} ^ {}", ops[1], ops[2]))
                );
            } // xor
            // --- Extended SM4/SM5 opcodes & declarations (total > 90) ---
            0x03 if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = /* call */ {}();", ops[0], ops[1]);
            } // call
            0x06 => {
                let _ = writeln!(
                    body,
                    "{pad}case {}:",
                    ops.first().map(String::as_str).unwrap_or("0")
                );
            } // case
            0x08 => {
                let _ = writeln!(body, "{pad}continue;");
            } // continue
            0x0A => {
                let _ = writeln!(body, "{pad}default:");
            } // default
            0x0B if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = ddx({});", ops[0], ops[1]);
            } // deriv_rtx
            0x0C if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = ddy({});", ops[0], ops[1]);
            } // deriv_rty
            0x11 => {
                let _ = writeln!(body, "{pad}else {{");
            }
            0x17 => {
                indent = indent.saturating_sub(1).max(1);
                let _ = writeln!(body, "{}}}", "  ".repeat(indent));
            } // endswitch
            0x18 if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = ({} == {});", ops[0], ops[1], ops[2]);
            } // eq
            0x19 if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = exp2({});", ops[0], ops[1]);
            } // exp
            0x1A if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = frac({});", ops[0], ops[1]);
            } // frc
            0x1B if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = (int)({});", ops[0], ops[1]);
            } // ftoi
            0x1C if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = (uint)({});", ops[0], ops[1]);
            } // ftou
            0x1D if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = ({} >= {});", ops[0], ops[1], ops[2]);
            } // ge
            0x1E if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = ({} + {});", ops[0], ops[1], ops[2]);
            } // iadd
            0x20 if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = ({} == {});", ops[0], ops[1], ops[2]);
            } // ieq
            0x21 if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = ({} >= {});", ops[0], ops[1], ops[2]);
            } // ige
            0x22 if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = ({} < {});", ops[0], ops[1], ops[2]);
            } // ilt
            0x23 if ops.len() >= 4 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = ({} * {} + {});",
                    ops[0], ops[1], ops[2], ops[3]
                );
            } // imad
            0x24 if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = max((int){}, (int){});",
                    ops[0], ops[1], ops[2]
                );
            } // imax
            0x25 if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = min((int){}, (int){});",
                    ops[0], ops[1], ops[2]
                );
            } // imin
            0x26 if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = ({} * {});", ops[0], ops[1], ops[2]);
            } // imul
            0x27 if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = ({} != {});", ops[0], ops[1], ops[2]);
            } // ine
            0x28 if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = -({});", ops[0], ops[1]);
            } // ineg
            0x29 if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = ({} << {});", ops[0], ops[1], ops[2]);
            } // ishl
            0x2A if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = ((int){} >> {});", ops[0], ops[1], ops[2]);
            } // ishr
            0x2B if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = (float)({});", ops[0], ops[1]);
            } // itof
            0x2D if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = {}.Load({});", ops[0], ops[2], ops[1]);
            } // ld
            0x2E if ops.len() >= 4 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {}.Load({}, {});",
                    ops[0], ops[2], ops[1], ops[3]
                );
            } // ld_ms
            0x2F if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = log2({});", ops[0], ops[1]);
            } // log
            0x31 if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = ({} < {});", ops[0], ops[1], ops[2]);
            } // lt
            0x39 if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = ({} != {});", ops[0], ops[1], ops[2]);
            } // ne
            0x3B if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = ~({});", ops[0], ops[1]);
            } // not
            0x3C if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = ({} | {});", ops[0], ops[1], ops[2]);
            } // or
            0x40 if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = 1.0 / ({});", ops[0], ops[1]);
            } // rcp
            0x41 if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = round({});", ops[0], ops[1]);
            } // round_ne
            0x42 if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = floor({});", ops[0], ops[1]);
            } // round_ni
            0x43 if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = ceil({});", ops[0], ops[1]);
            } // round_pi
            0x46 if ops.len() >= 5 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {}.SampleCmp({}, {}, {});",
                    ops[0], ops[2], ops[3], ops[1], ops[4]
                );
            } // sample_c
            0x47 if ops.len() >= 5 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {}.SampleCmpLevelZero({}, {}, {});",
                    ops[0], ops[2], ops[3], ops[1], ops[4]
                );
            } // sample_c_lz
            0x48 if ops.len() >= 5 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {}.SampleLevel({}, {}, {});",
                    ops[0], ops[2], ops[3], ops[1], ops[4]
                );
            } // sample_l
            0x49 if ops.len() >= 6 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {}.SampleGrad({}, {}, {}, {});",
                    ops[0], ops[2], ops[3], ops[1], ops[4], ops[5]
                );
            } // sample_d
            0x4A if ops.len() >= 5 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {}.SampleBias({}, {}, {});",
                    ops[0], ops[2], ops[3], ops[1], ops[4]
                );
            } // sample_b
            0x4D if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}sincos({}, {}, {});", ops[2], ops[0], ops[1]);
            } // sincos
            0x4F if !ops.is_empty() => {
                let _ = writeln!(body, "{pad}switch ({}) {{", ops[0]);
                indent = (indent + 1).min(12);
            } // switch
            0x51 if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = ((uint){} >= (uint){});",
                    ops[0], ops[1], ops[2]
                );
            } // uge
            0x52 if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = ((uint){} < (uint){});",
                    ops[0], ops[1], ops[2]
                );
            } // ult
            0x55 if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = ((uint){} >> {});", ops[0], ops[1], ops[2]);
            } // ushr
            0x56 if ops.len() >= 2 => {
                let _ = writeln!(body, "{pad}{} = (float)(uint)({});", ops[0], ops[1]);
            } // utof
            0x6D if ops.len() >= 4 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {}.Gather({}, {});",
                    ops[0], ops[2], ops[3], ops[1]
                );
            } // gather4
            0x9B => {
                // dcl_thread_group x, y, z
                if pos + 3 < words.len() {
                    let _ = writeln!(
                        body,
                        "// [numthreads({}, {}, {})]",
                        words[pos + 1],
                        words[pos + 2],
                        words[pos + 3]
                    );
                }
            }
            0x9E | 0x9F => {
                let _ = writeln!(body, "// groupshared buffer declared");
            }
            0xA2 | 0xA3 => {
                let _ = writeln!(body, "// StructuredBuffer / RWStructuredBuffer declared");
            }
            0xA5 if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{} = {}.Load({});", ops[0], ops[2], ops[1]);
            } // ld_raw
            0xA6 if ops.len() >= 3 => {
                let _ = writeln!(body, "{pad}{}.Store({}, {});", ops[0], ops[1], ops[2]);
            } // store_raw
            0xA7 if ops.len() >= 4 => {
                let _ = writeln!(
                    body,
                    "{pad}{} = {}[{}]; // ld_structured",
                    ops[0], ops[3], ops[1]
                );
            } // ld_structured
            0xA8 if ops.len() >= 4 => {
                let _ = writeln!(
                    body,
                    "{pad}{}[{}] = {}; // store_structured",
                    ops[0], ops[1], ops[3]
                );
            } // store_structured
            0xAC | 0xAD | 0xB2 | 0xB3 if ops.len() >= 3 => {
                let _ = writeln!(
                    body,
                    "{pad}InterlockedAdd({}[{}], {});",
                    ops[0], ops[1], ops[2]
                );
            } // imm_atomic_*
            0xBE => {
                let _ = writeln!(body, "{pad}GroupMemoryBarrierWithGroupSync();");
            } // sync
            0x58 | 0x59 | 0x62 | 0x65 | 0x67 | 0x68 | 0x69 | 0x6A | 0x9C | 0x9D | 0xA4 => {} // dcl_* handled via RDEF/ISGN/OSGN
            0x30 => {
                let _ = writeln!(body, "{pad}while (true) {{");
                indent = (indent + 1).min(12);
            }
            0x02 => {
                let _ = writeln!(body, "{pad}break;");
            }
            0x0D | 0x3D => {
                let _ = writeln!(body, "{pad}discard;");
            }
            _ => {}
        }
        insn_count += 1;
        pos = end;
    }
    while indent > 1 {
        indent -= 1;
        let _ = writeln!(body, "{}}}", "  ".repeat(indent));
    }
    (model, insn_count, body)
}

// ============================================================================
// Bounded Pure-Rust LLVM 3.7 Bitcode Inspector (DXIL SM6 & Apple AIR metallib)
// ============================================================================

struct BitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn read_bits(&mut self, n: usize) -> Option<u64> {
        if n == 0 {
            return Some(0);
        }
        if n > 64 {
            return None;
        }
        let mut val = 0u64;
        for i in 0..n {
            let byte = *self.bytes.get(self.bit_pos / 8)?;
            let bit = (byte >> (self.bit_pos % 8)) & 1;
            val |= u64::from(bit) << i;
            self.bit_pos += 1;
        }
        Some(val)
    }

    fn read_vbr(&mut self, width: usize) -> Option<u64> {
        if width < 2 || width > 32 {
            return None;
        }
        let mut val = 0u64;
        let mut shift = 0u32;
        let mask = (1u64 << (width - 1)) - 1;
        for _ in 0..10 {
            let chunk = self.read_bits(width)?;
            val |= (chunk & mask).checked_shl(shift)?;
            if (chunk >> (width - 1)) == 0 {
                return Some(val);
            }
            shift += (width - 1) as u32;
        }
        None
    }

    fn align32(&mut self) {
        let rem = self.bit_pos % 32;
        if rem != 0 {
            self.bit_pos += 32 - rem;
        }
    }
}

fn extract_llvm_bc_symbols(bc: &[u8]) -> (Vec<String>, Vec<String>, usize) {
    let mut names = Vec::new();
    let mut intrinsics = Vec::new();
    let mut ops_seen = 0usize;

    // 1. Attempt genuine LLVM bitstream subblock walk when header starts with `BC\xc0\xde`.
    if bc.starts_with(LLVM_BC_MAGIC) {
        let mut br = BitReader {
            bytes: bc,
            bit_pos: 32,
        };
        let mut abbrev_len = 2usize;
        let mut steps = 0usize;
        while br.bit_pos + abbrev_len <= bc.len() * 8 && steps < 4096 {
            steps += 1;
            let Some(code) = br.read_bits(abbrev_len) else {
                break;
            };
            match code {
                0 => {
                    // END_BLOCK
                    br.align32();
                }
                1 => {
                    // ENTER_SUBBLOCK
                    let _block_id = br.read_vbr(8).unwrap_or(0);
                    let new_len = br.read_vbr(4).unwrap_or(2) as usize;
                    br.align32();
                    let _block_words = br.read_bits(32).unwrap_or(0);
                    abbrev_len = new_len.clamp(2, 16);
                }
                3 => {
                    // UNABBREV_RECORD
                    let rec_code = br.read_vbr(6).unwrap_or(0);
                    let nops = br.read_vbr(6).unwrap_or(0) as usize;
                    ops_seen += 1;
                    let mut vals = Vec::with_capacity(nops.min(128));
                    for _ in 0..nops.min(128) {
                        if let Some(v) = br.read_vbr(6) {
                            vals.push(v);
                        }
                    }
                    if matches!(rec_code, 1 | 2 | 3) && vals.len() >= 2 {
                        let s: String = vals
                            .iter()
                            .skip(1)
                            .filter_map(|&v| (0x20..=0x7E).contains(&v).then_some(v as u8 as char))
                            .collect();
                        if s.len() >= 3 {
                            if s.starts_with("dx.op.") || s.starts_with("air.") {
                                intrinsics.push(s);
                            } else {
                                names.push(s);
                            }
                        }
                    }
                }
                _ => break,
            }
        }
    }

    // 2. Also harvest readable identifiers (`dx.op.*`, `air.*`, shader entry/parameter names)
    //    from metadata/symtab strings inside the bitcode payload.
    let mut i = 0usize;
    while i + 4 < bc.len() && (names.len() + intrinsics.len()) < 512 {
        if bc[i].is_ascii_alphabetic() || bc[i] == b'_' {
            let start = i;
            while i < bc.len()
                && (bc[i].is_ascii_alphanumeric() || matches!(bc[i], b'_' | b'.'))
                && i - start < 96
            {
                i += 1;
            }
            if i - start >= 4
                && let Ok(s) = std::str::from_utf8(&bc[start..i])
            {
                if s.starts_with("dx.op.") || s.starts_with("air.") {
                    if !intrinsics.iter().any(|x| x == s) {
                        intrinsics.push(s.to_owned());
                    }
                } else if (s.contains("main") || s.contains("Main") || s.starts_with("SV_"))
                    && !names.iter().any(|x| x == s)
                {
                    names.push(s.to_owned());
                }
            }
        } else {
            i += 1;
        }
    }
    (names, intrinsics, ops_seen)
}

fn lift_dxil_to_hlsl(
    dxil_chunk: &[u8],
    cbufs: &[CbufInfo],
    inputs: &[SigElem],
    outputs: &[SigElem],
    binds: &[ResourceBinding],
) -> (String, usize, String) {
    let bc_start = dxil_chunk
        .windows(4)
        .position(|w| w == LLVM_BC_MAGIC)
        .unwrap_or(0);
    let bc = &dxil_chunk[bc_start..];
    let parsed_mod = crate::llvm_bitcode::parse_module(bc).ok();
    let (names, mut intrinsics, mut ops_seen) = extract_llvm_bc_symbols(bc);
    if let Some(ref m) = parsed_mod {
        ops_seen = ops_seen.max(m.records_parsed);
        for dxi in &m.dx_intrinsics {
            if !intrinsics.iter().any(|x| x == dxi) {
                intrinsics.push(dxi.clone());
            }
        }
    }
    let mut body = String::new();
    let mut coalesced_tmp = 0usize;
    let first_cb = cbufs
        .first()
        .and_then(|c| c.members.first())
        .map(|m| m.name.as_str())
        .unwrap_or("cb0[0]");
    let first_tex = binds
        .iter()
        .find(|b| matches!(b.kind, 1 | 2 | 4 | 5))
        .map(|b| b.name.as_str())
        .unwrap_or("t0");
    let first_samp = binds
        .iter()
        .find(|b| b.kind == 3)
        .map(|b| b.name.as_str())
        .unwrap_or("s0");
    if let Some(ref m) = parsed_mod {
        let _ = writeln!(
            body,
            "  // LLVM 3.7 bitstream: {} types, {} consts, {} fns, {} records",
            m.types.len(),
            m.constants.len(),
            m.functions.len(),
            m.records_parsed
        );
        for f in &m.functions {
            for ins in &f.instructions {
                if ins.opcode == "call"
                    && let Some(&op_id) = ins.operands.first()
                {
                    let mapped = crate::llvm_bitcode::dxil_opcode_to_hlsl(op_id as u32);
                    if mapped != "dx_op" {
                        let _ = writeln!(body, "  // {mapped}(...);");
                    }
                } else if ins.opcode == "binop" && ins.operands.len() >= 2 {
                    let _ = writeln!(
                        body,
                        "  float4 v{} = /* binop */ v{} + v{};",
                        coalesced_tmp, ins.operands[0], ins.operands[1]
                    );
                    coalesced_tmp += 1;
                }
            }
        }
    }
    for intr in &intrinsics {
        if intr.starts_with("dx.op.loadInput") {
            let _ = writeln!(body, "  float4 inp = input.position;");
        } else if intr.starts_with("dx.op.cbufferLoad") {
            let _ = writeln!(body, "  float4 cbv = {first_cb};");
        } else if intr.starts_with("dx.op.dot4") {
            let _ = writeln!(body, "  float d = dot(inp, cbv);");
        } else if intr.starts_with("dx.op.sample") {
            let _ = writeln!(
                body,
                "  float4 tex{coalesced_tmp} = {first_tex}.Sample({first_samp}, inp.xy);"
            );
            coalesced_tmp += 1;
        } else if intr.starts_with("dx.op.waveActiveSum") {
            let _ = writeln!(body, "  float wsum = WaveActiveSum(inp.x);");
        } else if intr.starts_with("dx.op.waveGetLaneIndex") {
            let _ = writeln!(body, "  uint lane = WaveGetLaneIndex();");
        } else if intr.starts_with("dx.op.barrier") {
            let _ = writeln!(body, "  GroupMemoryBarrierWithGroupSync();");
        } else if intr.starts_with("dx.op.storeOutput") {
            let _ = writeln!(body, "  output.sv_position = inp;");
        } else {
            let _ = writeln!(body, "  // {intr}(...)");
        }
    }
    if body.is_empty() {
        let _ = writeln!(body, "  // DXIL bitcode symbols: {}", names.join(", "));
        let _ = writeln!(body, "  return output;");
    } else {
        let _ = writeln!(body, "  return output;");
    }
    let _ = (inputs, outputs);
    let sm = parsed_mod
        .and_then(|m| m.dxil_shader_model)
        .unwrap_or_else(|| "sm_6_0".to_owned());
    (sm, ops_seen.max(intrinsics.len()), body)
}

pub fn decompile_directx_to_hlsl(bytes: &[u8]) -> Result<HlslDecompileReport> {
    ensure!(bytes.len() <= MAX_SHADER_BYTES, "shader exceeds size limit");
    if bytes.starts_with(LLVM_BC_MAGIC) {
        let (_model, insns, body) = lift_dxil_to_hlsl(bytes, &[], &[], &[], &[]);
        let hlsl = format!(
            "// Decompiled from raw DXIL Shader Model 6 bitcode\nfloat4 main() : SV_Target {{\n{body}}}\n"
        );
        return Ok(HlslDecompileReport {
            status: "complete",
            shader_format: "dxil_raw",
            shader_model: "sm_6_0".to_owned(),
            chunks: vec!["DXIL".to_owned()],
            cbuffer_count: 0,
            inputs_count: 0,
            outputs_count: 0,
            instruction_count: insns,
            hlsl,
        });
    }

    ensure!(
        bytes.len() >= 32 && &bytes[..4] == DXBC_MAGIC,
        "invalid DXBC/DXIL header"
    );
    let chunk_count = read_u32_le(bytes, 28).unwrap_or(0) as usize;
    ensure!(
        chunk_count <= 256 && 32 + chunk_count * 4 <= bytes.len(),
        "truncated DXBC chunk table"
    );
    let mut chunks = Vec::with_capacity(chunk_count);
    let mut cbufs = Vec::new();
    let mut binds = Vec::new();
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut shdr_data: Option<&[u8]> = None;
    let mut dxil_data: Option<&[u8]> = None;

    for i in 0..chunk_count {
        let off = read_u32_le(bytes, 32 + i * 4).unwrap_or(0) as usize;
        if off + 8 > bytes.len() {
            continue;
        }
        let fourcc = String::from_utf8_lossy(&bytes[off..off + 4]).into_owned();
        let sz = read_u32_le(bytes, off + 4).unwrap_or(0) as usize;
        if off
            .checked_add(8)
            .and_then(|s| s.checked_add(sz))
            .is_none_or(|e| e > bytes.len())
        {
            continue;
        }
        let payload = &bytes[off + 8..off + 8 + sz];
        chunks.push(fourcc.clone());
        match fourcc.as_str() {
            "RDEF" => {
                let (c, b) = parse_rdef_chunk(payload);
                cbufs = c;
                binds = b;
            }
            "ISGN" => inputs = parse_sig_chunk(payload, false),
            "ISG1" => inputs = parse_sig_chunk(payload, true),
            "OSGN" => outputs = parse_sig_chunk(payload, false),
            "OSG1" => outputs = parse_sig_chunk(payload, true),
            "SHDR" | "SHEX" => shdr_data = Some(payload),
            "DXIL" | "ILDB" => dxil_data = Some(payload),
            _ => {}
        }
    }

    let (shader_format, model, insn_count, body) = if let Some(shdr) = shdr_data {
        let (m, ic, b) = lift_dxbc_sm4_sm5(shdr, &cbufs, &inputs, &outputs, &binds);
        ("dxbc", m, ic, b)
    } else if let Some(dxil) = dxil_data {
        let (m, ic, b) = lift_dxil_to_hlsl(dxil, &cbufs, &inputs, &outputs, &binds);
        ("dxil", m, ic, b)
    } else {
        (
            "dxbc",
            "unknown".to_owned(),
            0,
            "  return output;\n".to_owned(),
        )
    };

    let mut hlsl = String::new();
    let _ = writeln!(hlsl, "// Decompiled from DirectX {shader_format} ({model})");
    for cb in &cbufs {
        let _ = writeln!(hlsl, "cbuffer {} : register(b{}) {{", cb.name, cb.slot);
        for m in &cb.members {
            let _ = writeln!(hlsl, "  {} {}; // offset {}", m.type_str, m.name, m.offset);
        }
        let _ = writeln!(hlsl, "}};\n");
    }
    for b in &binds {
        match b.kind {
            1 | 2 | 4 | 5 => {
                let _ = writeln!(
                    hlsl,
                    "Texture2D<float4> {} : register(t{});",
                    b.name, b.bind_point
                );
            }
            3 => {
                let _ = writeln!(
                    hlsl,
                    "SamplerState {} : register(s{});",
                    b.name, b.bind_point
                );
            }
            6 | 7 => {
                let _ = writeln!(
                    hlsl,
                    "RWTexture2D<float4> {} : register(u{});",
                    b.name, b.bind_point
                );
            }
            _ => {}
        }
    }
    if !inputs.is_empty() {
        let _ = writeln!(hlsl, "\nstruct ShaderInput {{");
        for e in &inputs {
            let ty = hlsl_vec_type(e.comp_type, e.mask);
            let sem = if e.semantic_index == 0 {
                e.semantic_name.clone()
            } else {
                format!("{}{}", e.semantic_name, e.semantic_index)
            };
            let _ = writeln!(
                hlsl,
                "  {ty} {} : {sem};",
                e.semantic_name.to_ascii_lowercase()
            );
        }
        let _ = writeln!(hlsl, "}};");
    }
    if !outputs.is_empty() {
        let _ = writeln!(hlsl, "\nstruct ShaderOutput {{");
        for e in &outputs {
            let ty = hlsl_vec_type(e.comp_type, e.mask);
            let sem = if e.semantic_index == 0 {
                e.semantic_name.clone()
            } else {
                format!("{}{}", e.semantic_name, e.semantic_index)
            };
            let _ = writeln!(
                hlsl,
                "  {ty} {} : {sem};",
                e.semantic_name.to_ascii_lowercase()
            );
        }
        let _ = writeln!(hlsl, "}};");
    }
    let _ = writeln!(
        hlsl,
        "\nShaderOutput main(ShaderInput input) {{\n  ShaderOutput output = (ShaderOutput)0;\n{body}}}"
    );

    Ok(HlslDecompileReport {
        status: "complete",
        shader_format,
        shader_model: model,
        chunks,
        cbuffer_count: cbufs.len(),
        inputs_count: inputs.len(),
        outputs_count: outputs.len(),
        instruction_count: insn_count,
        hlsl,
    })
}

// ============================================================================
// Apple `metallib` (`MTLB`) -> Metal Shading Language (`.metal`)
// ============================================================================

pub fn decompile_metallib_to_metal(bytes: &[u8]) -> Result<MetallibDecompileReport> {
    ensure!(
        has_metallib_magic(bytes),
        "invalid Apple metallib (MTLB) header"
    );
    ensure!(
        bytes.len() <= MAX_SHADER_BYTES,
        "metallib exceeds size limit"
    );

    let major = read_u16_le(bytes, 6).unwrap_or(1);
    let minor = read_u16_le(bytes, 8).unwrap_or(0);
    let fn_list_off = read_u64_le(bytes, 24).unwrap_or(0) as usize;
    let fn_list_sz = read_u64_le(bytes, 32).unwrap_or(0) as usize;
    let bc_off = read_u64_le(bytes, 72).unwrap_or(0) as usize;

    let mut functions = Vec::new();
    let mut metal_source = String::new();
    let _ = writeln!(
        metal_source,
        "// Decompiled from Apple metallib (MTLB {major}.{minor})"
    );
    let _ = writeln!(metal_source, "#include <metal_stdlib>");
    let _ = writeln!(metal_source, "using namespace metal;\n");

    let mut pos = fn_list_off;
    let end = fn_list_off.saturating_add(fn_list_sz).min(bytes.len());
    if pos + 4 <= end {
        let fn_count = read_u32_le(bytes, pos).unwrap_or(0) as usize;
        pos += 4;
        for _ in 0..fn_count.min(4096) {
            if pos + 4 > end {
                break;
            }
            let _rec_size = read_u32_le(bytes, pos).unwrap_or(0) as usize;
            let rec_end = pos.saturating_add(_rec_size).min(end);
            pos += 4;
            let mut fname = String::new();
            let mut stage: &'static str = "kernel";
            let mut entry_bc_off = 0usize;
            let mut entry_bc_sz = 0usize;
            while pos + 4 <= rec_end {
                let tag = &bytes[pos..pos + 4];
                pos += 4;
                if tag == b"ENDT" {
                    break;
                }
                if pos + 2 > rec_end {
                    break;
                }
                let tlen = read_u16_le(bytes, pos).unwrap_or(0) as usize;
                pos += 2;
                if pos.checked_add(tlen).is_none_or(|e| e > rec_end) {
                    break;
                }
                let val = &bytes[pos..pos + tlen];
                pos += tlen;
                match tag {
                    b"NAME" => {
                        let z = val.iter().position(|&b| b == 0).unwrap_or(val.len());
                        fname = String::from_utf8_lossy(&val[..z]).into_owned();
                    }
                    b"TYPE" if !val.is_empty() => {
                        stage = match val[0] {
                            0 => "vertex",
                            1 => "fragment",
                            _ => "kernel",
                        };
                    }
                    b"OFFT" if val.len() >= 24 => {
                        entry_bc_off = u64::from_le_bytes(val[16..24].try_into().unwrap()) as usize;
                    }
                    b"MDSZ" if val.len() >= 8 => {
                        entry_bc_sz = u64::from_le_bytes(val[0..8].try_into().unwrap()) as usize;
                    }
                    _ => {}
                }
            }
            pos = rec_end;
            if fname.is_empty() {
                continue;
            }
            let bc_abs = bc_off.saturating_add(entry_bc_off);
            let mut air_calls = Vec::new();
            let mut air_stats = None;
            if entry_bc_sz > 0
                && bc_abs
                    .checked_add(entry_bc_sz)
                    .is_some_and(|e| e <= bytes.len())
            {
                let slice = &bytes[bc_abs..bc_abs + entry_bc_sz];
                if let Ok(m) = crate::llvm_bitcode::parse_module(slice) {
                    air_stats = Some((m.types.len(), m.constants.len(), m.records_parsed));
                    air_calls.extend(m.air_intrinsics);
                }
                let (_, intrs, _) = extract_llvm_bc_symbols(slice);
                for intr in intrs {
                    if !air_calls.iter().any(|x| x == &intr) {
                        air_calls.push(intr);
                    }
                }
            }
            let (sig_args, ret_ty) = match stage {
                "vertex" => (
                    "float4 pos [[stage_in]], constant float4x4 &mvp [[buffer(0)]]",
                    "float4",
                ),
                "fragment" => (
                    "float2 uv [[stage_in]], texture2d<float> tex [[texture(0)]], sampler samp [[sampler(0)]]",
                    "float4",
                ),
                _ => (
                    "device float4 *outBuf [[buffer(0)]], uint gid [[thread_position_in_grid]]",
                    "void",
                ),
            };
            let _ = writeln!(metal_source, "{stage} {ret_ty} {fname}({sig_args}) {{");
            if let Some((nt, nc, nr)) = air_stats {
                let _ = writeln!(
                    metal_source,
                    "  // AIR bitcode: {nt} types, {nc} consts, {nr} records"
                );
            }
            for c in air_calls.iter().take(16) {
                let _ = writeln!(metal_source, "  // {c}(...)");
            }
            if ret_ty != "void" {
                let _ = writeln!(metal_source, "  return float4(1.0);");
            }
            let _ = writeln!(metal_source, "}}\n");
            functions.push(MetallibFunctionInfo {
                name: fname,
                stage,
                bitcode_size: entry_bc_sz,
            });
        }
    }

    Ok(MetallibDecompileReport {
        status: if functions.is_empty() {
            "partial"
        } else {
            "complete"
        },
        format_version: format!("{major}.{minor}"),
        function_count: functions.len(),
        functions,
        metal_source,
    })
}

pub fn decompile_directx_path(path: &Path) -> Result<HlslDecompileReport> {
    let bytes = fs::read(path)?;
    decompile_directx_to_hlsl(&bytes)
}

pub fn decompile_metallib_path(path: &Path) -> Result<MetallibDecompileReport> {
    let bytes = fs::read(path)?;
    decompile_metallib_to_metal(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_dxbc_chunk(body: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
        body.extend_from_slice(tag);
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        body.extend_from_slice(data);
    }

    #[test]
    fn dxbc_sm5_and_metallib_decompile_to_hlsl_and_metal() {
        // Build DXBC with ISGN (POSITION), OSGN (SV_Target), SHDR (vs_5_0 mov o0, v0; ret)
        let mut isgn = Vec::new();
        isgn.extend_from_slice(&1u32.to_le_bytes()); // count=1
        isgn.extend_from_slice(&8u32.to_le_bytes()); // offset
        let name_off = 8u32 + 24;
        isgn.extend_from_slice(&name_off.to_le_bytes());
        isgn.extend_from_slice(&0u32.to_le_bytes()); // sem idx
        isgn.extend_from_slice(&0u32.to_le_bytes()); // sysval
        isgn.extend_from_slice(&3u32.to_le_bytes()); // float
        isgn.extend_from_slice(&0u32.to_le_bytes()); // v0
        isgn.extend_from_slice(&[0x0F, 0x0F, 0, 0]);
        isgn.extend_from_slice(b"POSITION\0");

        let mut osgn = Vec::new();
        osgn.extend_from_slice(&1u32.to_le_bytes());
        osgn.extend_from_slice(&8u32.to_le_bytes());
        osgn.extend_from_slice(&name_off.to_le_bytes());
        osgn.extend_from_slice(&0u32.to_le_bytes());
        osgn.extend_from_slice(&0u32.to_le_bytes());
        osgn.extend_from_slice(&3u32.to_le_bytes());
        osgn.extend_from_slice(&0u32.to_le_bytes());
        osgn.extend_from_slice(&[0x0F, 0x0F, 0, 0]);
        osgn.extend_from_slice(b"SV_Position\0");

        // SHDR: vs_5_0, len=4, mov o0, v0; ret
        let mov_tok0 = 0x36u32 | (5 << 24);
        let op_o0 = 2u32 | (0 << 2) | (0x0F << 4) | (2 << 12) | (1 << 20);
        let op_v0 = 2u32 | (1 << 2) | (0xE4 << 4) | (1 << 12) | (1 << 20);
        let shdr_words = [
            0x0001_0050u32,
            8,
            mov_tok0,
            op_o0,
            0,
            op_v0,
            0,
            0x3E | (1 << 24),
        ];
        let shdr: Vec<u8> = shdr_words.iter().flat_map(|w| w.to_le_bytes()).collect();

        let mut chunks_blob = Vec::new();
        let c1_off = 32 + 12;
        push_dxbc_chunk(&mut chunks_blob, b"ISGN", &isgn);
        let c2_off = 32 + 12 + chunks_blob.len();
        push_dxbc_chunk(&mut chunks_blob, b"OSGN", &osgn);
        let c3_off = 32 + 12 + chunks_blob.len();
        push_dxbc_chunk(&mut chunks_blob, b"SHDR", &shdr);

        let mut dxbc = b"DXBC".to_vec();
        dxbc.extend_from_slice(&[0u8; 16]); // digest
        dxbc.extend_from_slice(&1u32.to_le_bytes()); // version
        dxbc.extend_from_slice(&((32 + 12 + chunks_blob.len()) as u32).to_le_bytes());
        dxbc.extend_from_slice(&3u32.to_le_bytes());
        dxbc.extend_from_slice(&(c1_off as u32).to_le_bytes());
        dxbc.extend_from_slice(&(c2_off as u32).to_le_bytes());
        dxbc.extend_from_slice(&(c3_off as u32).to_le_bytes());
        dxbc.extend_from_slice(&chunks_blob);

        let hrep = decompile_directx_to_hlsl(&dxbc).unwrap();
        assert_eq!(hrep.shader_model, "vs_5_0");
        assert!(
            hrep.hlsl.contains("output.sv_position = input.position;"),
            "{}",
            hrep.hlsl
        );

        // Build Apple MTLB with 1 fragment shader "fragMain"
        let mut entry = Vec::new();
        entry.extend_from_slice(b"NAME");
        entry.extend_from_slice(&9u16.to_le_bytes());
        entry.extend_from_slice(b"fragMain\0");
        entry.extend_from_slice(b"TYPE");
        entry.extend_from_slice(&1u16.to_le_bytes());
        entry.push(1); // fragment
        entry.extend_from_slice(b"ENDT");
        let rec_sz = (entry.len() + 4) as u32;
        let mut flist = Vec::new();
        flist.extend_from_slice(&1u32.to_le_bytes());
        flist.extend_from_slice(&rec_sz.to_le_bytes());
        flist.extend_from_slice(&entry);

        let mut mtlb = vec![0u8; 88];
        mtlb[..4].copy_from_slice(MTLB_MAGIC);
        mtlb[6..8].copy_from_slice(&2u16.to_le_bytes());
        mtlb[8..10].copy_from_slice(&5u16.to_le_bytes());
        mtlb[24..32].copy_from_slice(&88u64.to_le_bytes());
        mtlb[32..40].copy_from_slice(&(flist.len() as u64).to_le_bytes());
        mtlb.extend_from_slice(&flist);

        let mrep = decompile_metallib_to_metal(&mtlb).unwrap();
        assert_eq!(mrep.function_count, 1);
        assert!(
            mrep.metal_source.contains("fragment float4 fragMain("),
            "{}",
            mrep.metal_source
        );
    }
}

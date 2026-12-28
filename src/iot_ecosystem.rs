//! Distilled IoT Ecosystem Suite (`cuts mpy-decompile`, `cuts lvgl-decode`, `cuts iot-profile`).
//!
//! Clean-room distillation of 17 open-source IoT frameworks, libraries, and projects:
//! - **Frameworks & Runtimes**: ESP-IDF, Arduino-ESP32, ESP8266/Arduino, PlatformIO,
//!   MicroPython (`.mpy` v5/v6 bytecode parser & decompiler), TinyGo.
//! - **Automation & Smart Home**: ESPHome, Tasmota, WLED, ESP-Matter (CHIP).
//! - **Libraries & GUI**: LVGL (v8/v9 binary image -> PNG decoder + binary font inspector),
//!   ArduinoJson, FastLED, PubSubClient.
//! - **Projects**: Meshtastic (LoRa/Protobuf), Xiaozhi-ESP32 (AI voice/MCP), 100 Days IoT.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero new external crates.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde::{Deserialize, Serialize};

use crate::esp_idf;
use crate::mcu_formats;

// ============================================================================
// 1. MicroPython `.mpy` (v5 / v6) Bytecode Parser & Decompiler
// ============================================================================

pub const MPY_MAGIC: u8 = b'M';
const MAX_MPY_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MpyInsn {
    pub offset: usize,
    pub opcode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arg: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MpyCodeBlock {
    pub name: String,
    pub source_file: String,
    pub kind: String,
    pub pos_args: usize,
    pub kwonly_args: usize,
    pub bytecode_len: usize,
    pub instructions: Vec<MpyInsn>,
    pub python_pseudocode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MpyReport {
    pub status: String,
    pub version: u8,
    pub feature_flags: u8,
    pub small_int_bits: u8,
    pub qstrings: Vec<String>,
    pub constants: Vec<String>,
    pub code_blocks: Vec<MpyCodeBlock>,
    pub python_source: String,
}

/// Fast header probe for `cuts inspect` (`ArtifactKind::MicroPythonMpy`).
pub fn has_mpy_header(bytes: &[u8]) -> bool {
    if bytes.len() < 8 || bytes[0] != MPY_MAGIC {
        return false;
    }
    let ver = bytes[1];
    let small_int_bits = bytes[3];
    matches!(ver, 5 | 6) && matches!(small_int_bits, 15 | 31 | 63)
}

/// MicroPython big-endian 7-bit continuation varuint (`mp_decode_uint`).
fn read_mp_uint(bytes: &[u8], pos: &mut usize) -> Result<usize> {
    let mut val = 0usize;
    for _ in 0..9 {
        let b = *bytes
            .get(*pos)
            .with_context(|| format!("truncated MicroPython varuint at 0x{:x}", *pos))?;
        *pos += 1;
        val = (val << 7) | usize::from(b & 0x7F);
        if (b & 0x80) == 0 {
            return Ok(val);
        }
    }
    bail!("MicroPython varuint overflow")
}

fn read_mp_qstr(bytes: &[u8], pos: &mut usize, qstrs: &[String]) -> Result<String> {
    let idx = read_mp_uint(bytes, pos)?;
    if idx == 0 {
        return Ok(String::new());
    }
    if let Some(s) = qstrs.get(idx) {
        return Ok(s.clone());
    }
    Ok(format!("qstr_{idx}"))
}

fn disasm_and_lift_mpy_bytecode(
    bc: &[u8],
    qstrs: &[String],
    consts: &[String],
    func_name: &str,
    pos_args: usize,
) -> (Vec<MpyInsn>, String) {
    let mut insns = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    let mut i = 0usize;

    let arg_list = (0..pos_args)
        .map(|k| format!("arg{k}"))
        .collect::<Vec<_>>()
        .join(", ");
    let is_module = func_name == "<module>" || func_name.is_empty();
    if !is_module {
        lines.push(format!("def {func_name}({arg_list}):"));
    }
    let pad = if is_module { "" } else { "    " };

    while i < bc.len() && insns.len() < 4096 {
        let off = i;
        let op = bc[i];
        i += 1;
        let (mnem, arg_s) = match op {
            0x10 => {
                stack.push("False".to_owned());
                ("LOAD_CONST_FALSE", None)
            }
            0x11 => {
                stack.push("None".to_owned());
                ("LOAD_CONST_NONE", None)
            }
            0x12 => {
                stack.push("True".to_owned());
                ("LOAD_CONST_TRUE", None)
            }
            0x14 => {
                let v = read_mp_uint(bc, &mut i).unwrap_or(0) as isize;
                let s = v.to_string();
                stack.push(s.clone());
                ("LOAD_CONST_SMALL_INT", Some(s))
            }
            0x16 => {
                let q = read_mp_qstr(bc, &mut i, qstrs).unwrap_or_default();
                let lit = format!("{q:?}");
                stack.push(lit.clone());
                ("LOAD_CONST_STRING", Some(lit))
            }
            0x17 => {
                let idx = read_mp_uint(bc, &mut i).unwrap_or(0);
                let c = consts
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| format!("const_{idx}"));
                stack.push(c.clone());
                ("LOAD_CONST_OBJ", Some(c))
            }
            0x1B => {
                let idx = read_mp_uint(bc, &mut i).unwrap_or(0);
                let nm = if idx < pos_args {
                    format!("arg{idx}")
                } else {
                    format!("local_{idx}")
                };
                stack.push(nm.clone());
                ("LOAD_FAST_N", Some(nm))
            }
            0x1E => {
                let q = read_mp_qstr(bc, &mut i, qstrs).unwrap_or_default();
                stack.push(q.clone());
                ("LOAD_NAME", Some(q))
            }
            0x1F => {
                let q = read_mp_qstr(bc, &mut i, qstrs).unwrap_or_default();
                stack.push(q.clone());
                ("LOAD_GLOBAL", Some(q))
            }
            0x20 => {
                let q = read_mp_qstr(bc, &mut i, qstrs).unwrap_or_default();
                let obj = stack.pop().unwrap_or_else(|| "obj".to_owned());
                stack.push(format!("{obj}.{q}"));
                ("LOAD_ATTR", Some(q))
            }
            0x21 => {
                let q = read_mp_qstr(bc, &mut i, qstrs).unwrap_or_default();
                let obj = stack.pop().unwrap_or_else(|| "obj".to_owned());
                stack.push(format!("{obj}.{q}"));
                ("LOAD_METHOD", Some(q))
            }
            0x25 => {
                let q = read_mp_qstr(bc, &mut i, qstrs).unwrap_or_default();
                let v = stack.pop().unwrap_or_else(|| "None".to_owned());
                lines.push(format!("{pad}{q} = {v}"));
                ("STORE_NAME", Some(q))
            }
            0x26 => {
                let q = read_mp_qstr(bc, &mut i, qstrs).unwrap_or_default();
                let v = stack.pop().unwrap_or_else(|| "None".to_owned());
                lines.push(format!("{pad}{q} = {v}"));
                ("STORE_GLOBAL", Some(q))
            }
            0x27 => {
                let q = read_mp_qstr(bc, &mut i, qstrs).unwrap_or_default();
                let obj = stack.pop().unwrap_or_else(|| "obj".to_owned());
                let v = stack.pop().unwrap_or_else(|| "None".to_owned());
                lines.push(format!("{pad}{obj}.{q} = {v}"));
                ("STORE_ATTR", Some(q))
            }
            0x29 => {
                let idx = read_mp_uint(bc, &mut i).unwrap_or(0);
                let nm = if idx < pos_args {
                    format!("arg{idx}")
                } else {
                    format!("local_{idx}")
                };
                let v = stack.pop().unwrap_or_else(|| "None".to_owned());
                lines.push(format!("{pad}{nm} = {v}"));
                ("STORE_FAST_N", Some(nm))
            }
            0x30 | 0x31 => {
                let n = read_mp_uint(bc, &mut i).unwrap_or(0);
                let mut elems = Vec::new();
                for _ in 0..n {
                    elems.push(stack.pop().unwrap_or_else(|| "None".to_owned()));
                }
                elems.reverse();
                let expr = if op == 0x30 {
                    format!("({})", elems.join(", "))
                } else {
                    format!("[{}]", elems.join(", "))
                };
                stack.push(expr);
                (
                    if op == 0x30 {
                        "BUILD_TUPLE"
                    } else {
                        "BUILD_LIST"
                    },
                    Some(n.to_string()),
                )
            }
            0x34 | 0x36 => {
                let n = read_mp_uint(bc, &mut i).unwrap_or(0);
                let n_pos = n & 0xFF;
                let n_kw = (n >> 8) & 0xFF;
                let mut call_args = Vec::new();
                for _ in 0..n_kw {
                    let v = stack.pop().unwrap_or_else(|| "None".to_owned());
                    let k = stack.pop().unwrap_or_else(|| "kw".to_owned());
                    call_args.push(format!("{}={v}", k.trim_matches('"')));
                }
                for _ in 0..n_pos {
                    call_args.push(stack.pop().unwrap_or_else(|| "None".to_owned()));
                }
                call_args.reverse();
                let callee = stack.pop().unwrap_or_else(|| "fn".to_owned());
                stack.push(format!("{callee}({})", call_args.join(", ")));
                (
                    if op == 0x34 {
                        "CALL_FUNCTION"
                    } else {
                        "CALL_METHOD"
                    },
                    Some(format!("pos={n_pos},kw={n_kw}")),
                )
            }
            0x42..=0x45 => {
                let rel = if i + 2 <= bc.len() {
                    let raw = u16::from_le_bytes([bc[i], bc[i + 1]]) as i32 - 0x8000;
                    i += 2;
                    raw
                } else {
                    0
                };
                let tgt = (i as isize + rel as isize).max(0) as usize;
                let m = match op {
                    0x42 => "JUMP",
                    0x43 => {
                        let c = stack.pop().unwrap_or_else(|| "cond".to_owned());
                        lines.push(format!("{pad}if {c}:  # -> pc 0x{tgt:x}"));
                        "POP_JUMP_IF_TRUE"
                    }
                    0x44 => {
                        let c = stack.pop().unwrap_or_else(|| "cond".to_owned());
                        lines.push(format!("{pad}if not ({c}):  # -> pc 0x{tgt:x}"));
                        "POP_JUMP_IF_FALSE"
                    }
                    _ => "UNWIND_JUMP",
                };
                (m, Some(format!("0x{tgt:x}")))
            }
            0x58 => {
                let q = read_mp_qstr(bc, &mut i, qstrs).unwrap_or_default();
                let _fromlist = stack.pop();
                let _level = stack.pop();
                stack.push(format!("__import__({q:?})"));
                ("IMPORT_NAME", Some(q))
            }
            0x59 => {
                let q = read_mp_qstr(bc, &mut i, qstrs).unwrap_or_default();
                let mod_e = stack.last().cloned().unwrap_or_else(|| "mod".to_owned());
                stack.push(format!("{mod_e}.{q}"));
                ("IMPORT_FROM", Some(q))
            }
            0x5B => {
                if let Some(expr) = stack.pop() {
                    lines.push(format!("{pad}{expr}"));
                }
                ("POP_TOP", None)
            }
            0x63 => {
                let rv = stack.pop().unwrap_or_else(|| "None".to_owned());
                if !is_module || rv != "None" {
                    lines.push(format!("{pad}return {rv}"));
                }
                ("RETURN_VALUE", None)
            }
            0x80..=0xAF => {
                let v = (op as i32) - 0x80 - 16;
                let s = v.to_string();
                stack.push(s.clone());
                ("LOAD_CONST_SMALL_INT_MULTI", Some(s))
            }
            0xB0..=0xBF => {
                let idx = usize::from(op - 0xB0);
                let nm = if idx < pos_args {
                    format!("arg{idx}")
                } else {
                    format!("local_{idx}")
                };
                stack.push(nm.clone());
                ("LOAD_FAST_MULTI", Some(nm))
            }
            0xC0..=0xCF => {
                let idx = usize::from(op - 0xC0);
                let nm = if idx < pos_args {
                    format!("arg{idx}")
                } else {
                    format!("local_{idx}")
                };
                let v = stack.pop().unwrap_or_else(|| "None".to_owned());
                lines.push(format!("{pad}{nm} = {v}"));
                ("STORE_FAST_MULTI", Some(nm))
            }
            0xD6..=0xF5 => {
                let sym = match op - 0xD6 {
                    0 => "<",
                    1 => ">",
                    2 => "==",
                    3 => "<=",
                    4 => ">=",
                    5 => "!=",
                    6 => "in",
                    7 => "is",
                    18 => "|",
                    19 => "^",
                    20 => "&",
                    21 => "<<",
                    22 => ">>",
                    23 => "+",
                    24 => "-",
                    25 => "*",
                    27 => "//",
                    28 => "/",
                    29 => "%",
                    _ => "op",
                };
                let rhs = stack.pop().unwrap_or_else(|| "0".to_owned());
                let lhs = stack.pop().unwrap_or_else(|| "0".to_owned());
                stack.push(format!("({lhs} {sym} {rhs})"));
                ("BINARY_OP", Some(sym.to_owned()))
            }
            _ => ("OP_RAW", Some(format!("0x{op:02x}"))),
        };
        insns.push(MpyInsn {
            offset: off,
            opcode: mnem.to_owned(),
            arg: arg_s,
        });
    }

    if lines.is_empty() || (!is_module && lines.len() == 1) {
        lines.push(format!("{pad}pass"));
    }
    (insns, lines.join("\n"))
}

/// Parse & decompile a MicroPython `.mpy` v5/v6 compiled bytecode module into Python source.
pub fn decompile_mpy_bytes(bytes: &[u8]) -> Result<MpyReport> {
    ensure!(bytes.len() <= MAX_MPY_BYTES, ".mpy file exceeds 8 MiB limit");
    ensure!(
        has_mpy_header(bytes),
        "not a valid MicroPython v5/v6 .mpy file (expected 'M', version 5|6)"
    );
    let version = bytes[1];
    let feature_flags = bytes[2];
    let small_int_bits = bytes[3];
    let mut pos = 4usize;

    let mut qstrings: Vec<String> = vec![String::new()]; // index 0 = empty/null
    let mut constants: Vec<String> = Vec::new();
    let mut code_blocks: Vec<MpyCodeBlock> = Vec::new();

    if version >= 6 {
        // v6 layout: n_qstr, n_obj, qstr table, constant obj table, root raw_code
        let n_qstr = read_mp_uint(bytes, &mut pos)?.min(8192);
        let n_obj = read_mp_uint(bytes, &mut pos)?.min(8192);
        for _ in 0..n_qstr {
            let slen = read_mp_uint(bytes, &mut pos)?;
            let end = pos.saturating_add(slen).min(bytes.len());
            let s = String::from_utf8_lossy(&bytes[pos..end]).into_owned();
            qstrings.push(s);
            pos = end;
            if bytes.get(pos) == Some(&0) {
                pos += 1;
            }
        }
        for _ in 0..n_obj {
            let Some(&tag) = bytes.get(pos) else { break };
            pos += 1;
            match tag {
                b'e' => constants.push("...".to_owned()),
                b's' | b'b' | b'i' | b'f' => {
                    let slen = read_mp_uint(bytes, &mut pos)?;
                    let end = pos.saturating_add(slen).min(bytes.len());
                    let raw = String::from_utf8_lossy(&bytes[pos..end]).into_owned();
                    pos = end;
                    let rendered = match tag {
                        b's' => format!("{raw:?}"),
                        b'b' => format!("b{raw:?}"),
                        _ => raw,
                    };
                    constants.push(rendered);
                }
                _ => constants.push(format!("<const_0x{tag:02x}>")),
            }
        }
    } else {
        // v5 layout: qstr window size
        let _qstr_win = read_mp_uint(bytes, &mut pos)?;
    }

    // Parse root raw_code block (and any sequential child blocks)
    while pos < bytes.len() && code_blocks.len() < 128 {
        let header_word = match read_mp_uint(bytes, &mut pos) {
            Ok(w) => w,
            Err(_) => break,
        };
        let kind_id = header_word & 0x3;
        let payload_len = header_word >> 2;
        if payload_len == 0 || pos.saturating_add(payload_len) > bytes.len() {
            break;
        }
        let block_end = pos + payload_len;
        let kind_name = match kind_id {
            0 => "bytecode",
            1 => "native_py",
            2 => "native_viper",
            _ => "native_asm",
        };
        if kind_id == 0 && pos < block_end {
            // Bytecode prelude: S (n_state), E (n_exc_stack), F (scope_flags), A (n_pos_args), K (n_kwonly_args), D (n_def_pos_args)
            let mut bpos = pos;
            let _z1 = bytes.get(bpos).copied().unwrap_or(0);
            bpos += 1;
            // Decode simple prelude
            let pos_args = usize::from((_z1 >> 3) & 0x07);
            let kw_args = usize::from((_z1 >> 1) & 0x03);
            if (_z1 & 0x80) != 0 && bpos < block_end {
                bpos += 1;
            }
            let code_info_sz = read_mp_uint(bytes, &mut bpos).unwrap_or(0);
            let info_end = bpos.saturating_add(code_info_sz).min(block_end);
            let func_name = if bpos < info_end {
                read_mp_qstr(bytes, &mut bpos, &qstrings).unwrap_or_else(|_| "<module>".to_owned())
            } else {
                "<module>".to_owned()
            };
            let source_file = qstrings
                .get(1)
                .cloned()
                .unwrap_or_else(|| "module.py".to_owned());
            let bc_slice = &bytes[info_end..block_end];
            let (insns, py) =
                disasm_and_lift_mpy_bytecode(bc_slice, &qstrings, &constants, &func_name, pos_args);
            code_blocks.push(MpyCodeBlock {
                name: func_name,
                source_file,
                kind: kind_name.to_owned(),
                pos_args,
                kwonly_args: kw_args,
                bytecode_len: bc_slice.len(),
                instructions: insns,
                python_pseudocode: py,
            });
        } else {
            code_blocks.push(MpyCodeBlock {
                name: format!("native_{}", code_blocks.len()),
                source_file: "native.mpy".to_owned(),
                kind: kind_name.to_owned(),
                pos_args: 0,
                kwonly_args: 0,
                bytecode_len: payload_len,
                instructions: Vec::new(),
                python_pseudocode: format!("# [{kind_name}] {payload_len} bytes"),
            });
        }
        pos = block_end;
    }

    let mut python_source = format!(
        "# Decompiled from MicroPython .mpy v{version} (small_int_bits={small_int_bits}, qstrs={})\n\n",
        qstrings.len().saturating_sub(1)
    );
    for blk in &code_blocks {
        python_source.push_str(&blk.python_pseudocode);
        python_source.push_str("\n\n");
    }

    Ok(MpyReport {
        status: "ok".to_owned(),
        version,
        feature_flags,
        small_int_bits,
        qstrings: qstrings.into_iter().skip(1).collect(),
        constants,
        code_blocks,
        python_source,
    })
}

// ============================================================================
// 2. LVGL Binary Image (v8/v9 -> PNG) & Binary Font Inspector
// ============================================================================

pub const LVGL_V9_IMAGE_MAGIC: u8 = 0x19;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LvglAssetReport {
    pub status: String,
    pub kind: String,
    pub version: String,
    pub color_format: String,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub payload_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub png_output_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub font_info: Option<serde_json::Value>,
}

/// Detect Xiaozhi-ESP32 / `esp-lvgl-font` serialized `cbin_font` (`lv_font_t` + `lv_font_fmt_txt_dsc_t`).
pub fn has_cbin_font_header(bytes: &[u8]) -> bool {
    if bytes.len() < 0x48 {
        return false;
    }
    // `lv_font_t` starts with 3 NULL function pointers (filled at runtime by `cbin_font_create`).
    if bytes[0..12] != [0u8; 12] {
        return false;
    }
    let line_height = i32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let base_line = i32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let dsc_off = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]) as usize;
    if !(6..=256).contains(&line_height) || !(-64..=128).contains(&base_line) || dsc_off != 0x24 {
        return false;
    }
    if bytes[28..36] != [0u8; 8] {
        return false;
    }
    let bitmap_rel = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]) as usize;
    let gdsc_rel = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]) as usize;
    let cmaps_rel = u32::from_le_bytes([bytes[44], bytes[45], bytes[46], bytes[47]]) as usize;
    let bf16 = u16::from_le_bytes([bytes[54], bytes[55]]);
    let cmap_num = usize::from(bf16 & 0x01FF);
    let bpp = (bf16 >> 9) & 0x0F;
    let cmaps_abs = dsc_off.saturating_add(cmaps_rel);
    matches!(bpp, 1 | 2 | 4 | 8)
        && (1..=512).contains(&cmap_num)
        && bitmap_rel < gdsc_rel
        && gdsc_rel < cmaps_rel
        && cmaps_abs.saturating_add(cmap_num.saturating_mul(20)) <= bytes.len()
}

pub fn has_lvgl_binary_header(bytes: &[u8]) -> bool {
    if has_cbin_font_header(bytes) {
        return true;
    }
    if bytes.len() >= 16 && &bytes[4..8] == b"head" {
        let head_sz = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if (32..=512).contains(&head_sz) && head_sz <= bytes.len() {
            return true;
        }
    }
    if bytes.len() >= 16 && bytes[0] == LVGL_V9_IMAGE_MAGIC {
        let cf = bytes[1];
        let w = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
        let h = u16::from_le_bytes([bytes[6], bytes[7]]) as usize;
        return matches!(cf, 0x06..=0x14) && (1..=4096).contains(&w) && (1..=4096).contains(&h);
    }
    false
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn write_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut crc_in = Vec::with_capacity(4 + data.len());
    crc_in.extend_from_slice(tag);
    crc_in.extend_from_slice(data);
    out.extend_from_slice(&crc32_ieee(&crc_in).to_be_bytes());
}

fn encode_rgba8_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        rgba.len() == (width as usize) * (height as usize) * 4,
        "RGBA buffer size mismatch"
    );
    let mut raw = Vec::with_capacity((height as usize) * (1 + (width as usize) * 4));
    let row_bytes = (width as usize) * 4;
    for y in 0..height as usize {
        raw.push(0); // filter type None
        raw.extend_from_slice(&rgba[y * row_bytes..(y + 1) * row_bytes]);
    }
    let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
    z.write_all(&raw)?;
    let idat = z.finish()?;

    let mut png = Vec::with_capacity(idat.len() + 128);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // RGBA
    ihdr.push(0);
    ihdr.push(0);
    ihdr.push(0);
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &idat);
    write_png_chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

fn lvgl_v9_cf_name(cf: u8) -> &'static str {
    match cf {
        0x06 => "L8",
        0x07 => "I1",
        0x08 => "I2",
        0x09 => "I4",
        0x0A => "I8",
        0x0B => "A1",
        0x0C => "A2",
        0x0D => "A4",
        0x0E => "A8",
        0x0F => "RGB888",
        0x10 => "ARGB8888",
        0x11 => "XRGB8888",
        0x12 => "RGB565",
        0x14 => "RGB565A8",
        _ => "UNKNOWN",
    }
}

/// Decode an LVGL v9/v8 binary image (`.bin`/`.cbin`) into a standard PNG, or inspect an LVGL / Xiaozhi `cbin` binary font.
pub fn decode_lvgl_binary_bytes(
    bytes: &[u8],
    png_output: Option<&Path>,
) -> Result<LvglAssetReport> {
    // Case A0: Xiaozhi / esp-lvgl-font serialized `cbin_font` (`lv_font_t` + `lv_font_fmt_txt_dsc_t`)
    if has_cbin_font_header(bytes) {
        let line_height = i32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let base_line = i32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let subpx = bytes[20];
        let underline_position = bytes[21] as i8;
        let underline_thickness = bytes[22] as i8;
        let dsc_off = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]) as usize;
        let bitmap_abs = dsc_off.saturating_add(u32::from_le_bytes([
            bytes[36], bytes[37], bytes[38], bytes[39],
        ]) as usize);
        let gdsc_abs = dsc_off.saturating_add(u32::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43],
        ]) as usize);
        let cmaps_abs = dsc_off.saturating_add(u32::from_le_bytes([
            bytes[44], bytes[45], bytes[46], bytes[47],
        ]) as usize);
        let kern_scale = u16::from_le_bytes([bytes[52], bytes[53]]);
        let bf16 = u16::from_le_bytes([bytes[54], bytes[55]]);
        let cmap_num = usize::from(bf16 & 0x01FF);
        let bpp = (bf16 >> 9) & 0x0F;
        let kern_classes = ((bf16 >> 13) & 1) != 0;
        let bitmap_format = (bf16 >> 14) & 3;

        let mut unicode_ranges = Vec::new();
        let mut total_glyphs: usize = 0;
        for ci in 0..cmap_num {
            let off = cmaps_abs + ci * 20;
            if off + 20 > bytes.len() {
                break;
            }
            let range_start =
                u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
            let range_len = u16::from_le_bytes([bytes[off + 4], bytes[off + 5]]);
            let glyph_id_start = u16::from_le_bytes([bytes[off + 6], bytes[off + 7]]);
            let list_len = u16::from_le_bytes([bytes[off + 16], bytes[off + 17]]);
            let cmap_type = bytes[off + 18];
            let count = if list_len > 0 {
                usize::from(list_len)
            } else {
                usize::from(range_len)
            };
            total_glyphs = total_glyphs.max(usize::from(glyph_id_start).saturating_add(count));
            if unicode_ranges.len() < 32 {
                let end_cp = range_start.saturating_add(u32::from(range_len.saturating_sub(1)));
                unicode_ranges.push(serde_json::json!({
                    "range": format!("U+{range_start:04X}..U+{end_cp:04X}"),
                    "range_length": range_len,
                    "glyph_id_start": glyph_id_start,
                    "list_length": list_len,
                    "cmap_type": cmap_type,
                }));
            }
        }
        let approx_glyph_dsc_count = cmaps_abs.saturating_sub(gdsc_abs) / 16;
        if total_glyphs == 0 {
            total_glyphs = approx_glyph_dsc_count;
        }

        // Optional PNG Glyph Atlas rasterizer (`--out atlas.png`): renders up to 128 glyphs
        // (16x8 grid) from `glyph_dsc` (16B each) + `glyph_bitmap` (1/2/4/8 bpp packed MSB-first).
        let mut png_path = None;
        if let Some(dest) = png_output {
            let cell_w = (line_height.clamp(12, 48) as usize).max(16) + 4;
            let cell_h = (line_height.clamp(12, 48) as usize).max(16) + 4;
            let cols = 16usize;
            let rows = 8usize;
            let atlas_w = (cols * cell_w) as u32;
            let atlas_h = (rows * cell_h) as u32;
            let mut rgba = vec![0u8; (atlas_w as usize) * (atlas_h as usize) * 4];
            // Dark slate background + subtle grid lines
            for y in 0..atlas_h as usize {
                for x in 0..atlas_w as usize {
                    let d = (y * (atlas_w as usize) + x) * 4;
                    let is_grid = (x % cell_w == 0) || (y % cell_h == 0);
                    rgba[d] = if is_grid { 42 } else { 20 };
                    rgba[d + 1] = if is_grid { 48 } else { 24 };
                    rgba[d + 2] = if is_grid { 60 } else { 32 };
                    rgba[d + 3] = 255;
                }
            }
            let max_g = approx_glyph_dsc_count.min(cols * rows + 1);
            let bpp_u = (bpp as usize).clamp(1, 8);
            let max_val = ((1u32 << bpp_u) - 1).max(1);
            for gid in 1..max_g {
                let goff = gdsc_abs + gid * 16;
                if goff + 16 > bytes.len() {
                    break;
                }
                let bm_idx = u32::from_le_bytes([
                    bytes[goff],
                    bytes[goff + 1],
                    bytes[goff + 2],
                    bytes[goff + 3],
                ]) as usize;
                let bw = u16::from_le_bytes([bytes[goff + 8], bytes[goff + 9]]) as usize;
                let bh = u16::from_le_bytes([bytes[goff + 10], bytes[goff + 11]]) as usize;
                if bw == 0 || bh == 0 || bw > cell_w || bh > cell_h {
                    continue;
                }
                let slot = gid - 1;
                let cx = (slot % cols) * cell_w + (cell_w.saturating_sub(bw)) / 2;
                let cy = (slot / cols) * cell_h + (cell_h.saturating_sub(bh)) / 2;
                let bm_start = bitmap_abs.saturating_add(bm_idx);
                let mut bit_pos = 0usize;
                for gy in 0..bh {
                    for gx in 0..bw {
                        let byte_off = bm_start + (bit_pos / 8);
                        if byte_off >= bytes.len() {
                            break;
                        }
                        let shift = 8 - bpp_u - (bit_pos % 8);
                        let raw_px = (u32::from(bytes[byte_off]) >> shift) & max_val;
                        bit_pos += bpp_u;
                        if raw_px > 0 {
                            let alpha = ((raw_px * 255) / max_val) as u8;
                            let px = cx + gx;
                            let py = cy + gy;
                            if px < atlas_w as usize && py < atlas_h as usize {
                                let d = (py * (atlas_w as usize) + px) * 4;
                                // Alpha blend crisp white ink over dark background
                                let a = u16::from(alpha);
                                let inv = 255 - a;
                                rgba[d] = ((245 * a + u16::from(rgba[d]) * inv) / 255) as u8;
                                rgba[d + 1] =
                                    ((248 * a + u16::from(rgba[d + 1]) * inv) / 255) as u8;
                                rgba[d + 2] =
                                    ((255 * a + u16::from(rgba[d + 2]) * inv) / 255) as u8;
                                rgba[d + 3] = 255;
                            }
                        }
                    }
                }
            }
            let png = encode_rgba8_png(atlas_w, atlas_h, &rgba)?;
            if let Some(p) = dest.parent()
                && !p.as_os_str().is_empty()
            {
                fs::create_dir_all(p)?;
            }
            fs::write(dest, png)?;
            png_path = Some(dest.display().to_string());
        }

        return Ok(LvglAssetReport {
            status: "ok".to_owned(),
            kind: "xiaozhi_cbin_font".to_owned(),
            version: "lvgl_cbin_v9".to_owned(),
            color_format: format!("A{bpp}"),
            width: line_height.max(0) as u32,
            height: line_height.max(0) as u32,
            stride: 0,
            payload_bytes: bytes.len(),
            png_output_path: png_path,
            font_info: Some(serde_json::json!({
                "format": "cbin_font",
                "line_height": line_height,
                "base_line": base_line,
                "subpx": subpx,
                "underline_position": underline_position,
                "underline_thickness": underline_thickness,
                "bpp": bpp,
                "cmap_count": cmap_num,
                "glyph_count": total_glyphs,
                "bitmap_offset_hex": format!("0x{bitmap_abs:x}"),
                "glyph_dsc_offset_hex": format!("0x{gdsc_abs:x}"),
                "cmaps_offset_hex": format!("0x{cmaps_abs:x}"),
                "kern_scale": kern_scale,
                "kern_classes": kern_classes,
                "bitmap_format": bitmap_format,
                "unicode_ranges": unicode_ranges,
            })),
        });
    }

    // Case A: LVGL Binary Font (`head` chunk at offset 4)
    if bytes.len() >= 48 && &bytes[4..8] == b"head" {
        let head_len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let tables_count = u16::from_le_bytes([bytes[12], bytes[13]]);
        let font_size = u16::from_le_bytes([bytes[14], bytes[15]]);
        let ascent = i16::from_le_bytes([bytes[16], bytes[17]]);
        let descent = i16::from_le_bytes([bytes[18], bytes[19]]);
        let bpp = bytes.get(36).copied().unwrap_or(0);
        return Ok(LvglAssetReport {
            status: "ok".to_owned(),
            kind: "lvgl_binfont".to_owned(),
            version: format!("v{version}"),
            color_format: format!("A{bpp}"),
            width: u32::from(font_size),
            height: u32::from(font_size),
            stride: 0,
            payload_bytes: bytes.len(),
            png_output_path: None,
            font_info: Some(serde_json::json!({
                "head_bytes": head_len,
                "tables_count": tables_count,
                "font_size_px": font_size,
                "ascent": ascent,
                "descent": descent,
                "bpp": bpp,
            })),
        });
    }

    // Case B: LVGL v9 Image (`magic == 0x19`, 12-byte header)
    if bytes.len() >= 12 && bytes[0] == LVGL_V9_IMAGE_MAGIC {
        let cf = bytes[1];
        let w = u32::from(u16::from_le_bytes([bytes[4], bytes[5]]));
        let h = u32::from(u16::from_le_bytes([bytes[6], bytes[7]]));
        let stride = u32::from(u16::from_le_bytes([bytes[8], bytes[9]]));
        ensure!(w > 0 && h > 0 && w <= 4096 && h <= 4096, "invalid LVGL v9 image dimensions");
        let pix = &bytes[12..];
        let mut png_path = None;
        if let Some(dest) = png_output {
            let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
            let eff_stride = if stride > 0 { stride as usize } else {
                match cf {
                    0x12 | 0x14 => (w as usize) * 2,
                    0x0F => (w as usize) * 3,
                    0x10 | 0x11 => (w as usize) * 4,
                    _ => w as usize,
                }
            };
            for y in 0..h as usize {
                for x in 0..w as usize {
                    let dst = (y * (w as usize) + x) * 4;
                    match cf {
                        0x12 => {
                            // RGB565 LE
                            let s = y * eff_stride + x * 2;
                            if s + 2 <= pix.len() {
                                let v = u16::from_le_bytes([pix[s], pix[s + 1]]);
                                rgba[dst] = (((v >> 11) & 0x1F) * 255 / 31) as u8;
                                rgba[dst + 1] = (((v >> 5) & 0x3F) * 255 / 63) as u8;
                                rgba[dst + 2] = ((v & 0x1F) * 255 / 31) as u8;
                                rgba[dst + 3] = 255;
                            }
                        }
                        0x0F => {
                            let s = y * eff_stride + x * 3;
                            if s + 3 <= pix.len() {
                                rgba[dst] = pix[s + 2];
                                rgba[dst + 1] = pix[s + 1];
                                rgba[dst + 2] = pix[s];
                                rgba[dst + 3] = 255;
                            }
                        }
                        0x10 | 0x11 => {
                            let s = y * eff_stride + x * 4;
                            if s + 4 <= pix.len() {
                                rgba[dst] = pix[s + 2];
                                rgba[dst + 1] = pix[s + 1];
                                rgba[dst + 2] = pix[s];
                                rgba[dst + 3] = if cf == 0x10 { pix[s + 3] } else { 255 };
                            }
                        }
                        0x06 | 0x0E => {
                            let s = y * eff_stride + x;
                            if s < pix.len() {
                                let v = pix[s];
                                rgba[dst] = v;
                                rgba[dst + 1] = v;
                                rgba[dst + 2] = v;
                                rgba[dst + 3] = 255;
                            }
                        }
                        _ => {
                            rgba[dst + 3] = 255;
                        }
                    }
                }
            }
            let png = encode_rgba8_png(w, h, &rgba)?;
            if let Some(p) = dest.parent()
                && !p.as_os_str().is_empty()
            {
                fs::create_dir_all(p)?;
            }
            fs::write(dest, png)?;
            png_path = Some(dest.display().to_string());
        }
        return Ok(LvglAssetReport {
            status: "ok".to_owned(),
            kind: "lvgl_image".to_owned(),
            version: "v9".to_owned(),
            color_format: lvgl_v9_cf_name(cf).to_owned(),
            width: w,
            height: h,
            stride,
            payload_bytes: pix.len(),
            png_output_path: png_path,
            font_info: None,
        });
    }

    // Case C: LVGL v8 Image (4-byte bitfield header: cf:5 | always_zero:3 | reserved:2 | w:11 | h:11)
    if bytes.len() >= 8 {
        let hdr = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let cf = (hdr & 0x1F) as u8;
        let always_zero = (hdr >> 5) & 0x7;
        let w = (hdr >> 10) & 0x7FF;
        let h = (hdr >> 21) & 0x7FF;
        if always_zero == 0 && (1..=2048).contains(&w) && (1..=2048).contains(&h) && matches!(cf, 4 | 5) {
            let pix = &bytes[4..];
            let mut png_path = None;
            if let Some(dest) = png_output {
                let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
                let bpp = if cf == 4 { 2usize } else { 3usize };
                for idx in 0..(w as usize) * (h as usize) {
                    let s = idx * bpp;
                    let d = idx * 4;
                    if s + bpp <= pix.len() {
                        let v = u16::from_le_bytes([pix[s], pix[s + 1]]);
                        rgba[d] = (((v >> 11) & 0x1F) * 255 / 31) as u8;
                        rgba[d + 1] = (((v >> 5) & 0x3F) * 255 / 63) as u8;
                        rgba[d + 2] = ((v & 0x1F) * 255 / 31) as u8;
                        rgba[d + 3] = if cf == 5 { pix[s + 2] } else { 255 };
                    }
                }
                let png = encode_rgba8_png(w, h, &rgba)?;
                if let Some(p) = dest.parent()
                    && !p.as_os_str().is_empty()
                {
                    fs::create_dir_all(p)?;
                }
                fs::write(dest, png)?;
                png_path = Some(dest.display().to_string());
            }
            return Ok(LvglAssetReport {
                status: "ok".to_owned(),
                kind: "lvgl_image".to_owned(),
                version: "v8".to_owned(),
                color_format: if cf == 4 { "TRUE_COLOR_RGB565" } else { "TRUE_COLOR_ALPHA_RGB565A8" }.to_owned(),
                width: w,
                height: h,
                stride: w * if cf == 4 { 2 } else { 3 },
                payload_bytes: pix.len(),
                png_output_path: png_path,
                font_info: None,
            });
        }
    }

    bail!("input is not a recognized LVGL v8/v9 binary image or binary font")
}

// ============================================================================
// 3. Universal 17-Repo IoT Firmware Fingerprinter & PlatformIO Scaffold Emitter
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedIotStack {
    pub category: String,
    pub name: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XiaozhiBoardMatrixInfo {
    pub detected: bool,
    pub audio_engine: String,
    pub transport_protocols: Vec<String>,
    pub extensions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_board_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub board_family: Option<String>,
    pub psram_requirement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IotProfileReport {
    pub status: String,
    pub input_path: String,
    pub file_bytes: usize,
    pub detected_chip: String,
    pub detected_format: String,
    pub frameworks_and_projects: Vec<DetectedIotStack>,
    pub libraries: Vec<DetectedIotStack>,
    pub hardware_buses_and_drivers: Vec<String>,
    pub mqtt_topics: Vec<String>,
    pub endpoints_and_urls: Vec<String>,
    pub source_file_hints: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub esp_app_desc: Option<esp_idf::EspAppDesc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xiaozhi_matrix: Option<XiaozhiBoardMatrixInfo>,
    pub scaffold_files_written: Vec<String>,
}

fn contains_ci(haystack_lower: &str, needle: &str) -> bool {
    haystack_lower.contains(needle)
}

/// Deeply profile any IoT firmware (`.bin`, `.elf`, `.hex`, `.uf2`, `.mpy`) against signatures
/// distilled from 17 major open-source IoT frameworks, smart-home stacks, GUI libraries, and
/// embedded projects, and optionally emit a clean PlatformIO starter project (`--scaffold-pio`).
pub fn profile_iot_firmware_path(
    path: &Path,
    scaffold_pio_dir: Option<&Path>,
) -> Result<IotProfileReport> {
    let raw = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let mut detected_chip = "Unknown MCU".to_owned();
    let mut detected_format = "raw_binary".to_owned();
    let mut esp_app_desc = None;

    let scan_bytes: Vec<u8> = if esp_idf::has_esp_idf_image_header(&raw)
        || (raw.len() >= 32 && raw[0] == esp_idf::ESP_IMAGE_HEADER_MAGIC)
    {
        if let Ok(rep) = esp_idf::parse_esp_image_bytes(&raw) {
            detected_chip = rep.chip.chip_name.clone();
            detected_format = rep.kind.clone();
            esp_app_desc = rep.app_desc.clone();
        }
        raw.clone()
    } else if mcu_formats::has_uf2_magic(&raw)
        || mcu_formats::has_intel_hex_header(&raw)
        || mcu_formats::has_srec_header(&raw)
    {
        if let Ok((flat, mrep)) = mcu_formats::convert_mcu_image_bytes(&raw) {
            detected_format = mrep.format;
            if let Some(fam) = mrep.family {
                detected_chip = fam;
            }
            flat
        } else {
            raw.clone()
        }
    } else if has_mpy_header(&raw) {
        detected_format = "micropython_mpy".to_owned();
        raw.clone()
    } else if raw.starts_with(b"\x7fELF") {
        detected_format = "elf".to_owned();
        if raw.len() >= 20 {
            let mach = u16::from_le_bytes([raw[18], raw[19]]);
            detected_chip = match mach {
                94 => "ESP32/Xtensa".to_owned(),
                243 => "RISC-V MCU".to_owned(),
                40 => "ARM Cortex-M".to_owned(),
                83 => "AVR".to_owned(),
                _ => format!("ELF(machine={mach})"),
            };
        }
        raw.clone()
    } else {
        raw.clone()
    };

    // Extract printable ASCII strings once (capped at 16 MiB scan for fast execution)
    let cap = scan_bytes.len().min(16 * 1024 * 1024);
    let data = &scan_bytes[..cap];
    let mut all_strings = Vec::new();
    let mut mqtt_topics = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut source_hints = BTreeSet::new();

    let mut i = 0usize;
    while i < data.len() {
        if data[i].is_ascii_graphic() || data[i] == b' ' {
            let s = i;
            while i < data.len()
                && i - s < 384
                && (data[i].is_ascii_graphic() || data[i] == b' ')
            {
                i += 1;
            }
            if i - s >= 4
                && let Ok(txt) = std::str::from_utf8(&data[s..i])
            {
                let t = txt.trim();
                all_strings.push(t.to_owned());
                for raw_tok in t.split_whitespace() {
                    let tok = raw_tok.trim_matches(|c: char| {
                        matches!(
                            c,
                            '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>'
                        )
                    });
                    if tok.len() < 4 {
                        continue;
                    }
                    if (tok.starts_with("http://")
                        || tok.starts_with("https://")
                        || tok.starts_with("ws://")
                        || tok.starts_with("wss://")
                        || tok.starts_with("mqtt://")
                        || tok.starts_with("mqtts://"))
                        && endpoints.len() < 96
                    {
                        endpoints.insert(tok.chars().take(160).collect());
                    } else if (tok.starts_with("cmnd/")
                        || tok.starts_with("stat/")
                        || tok.starts_with("tele/")
                        || tok.starts_with("homeassistant/")
                        || tok.starts_with("esphome/"))
                        && tok.len() <= 96
                        && mqtt_topics.len() < 96
                    {
                        mqtt_topics.insert(tok.to_owned());
                    } else {
                        let base = tok.split(':').next().unwrap_or(tok);
                        if (base.ends_with(".c")
                            || base.ends_with(".cc")
                            || base.ends_with(".cpp")
                            || base.ends_with(".ino")
                            || base.ends_with(".go")
                            || base.ends_with(".py"))
                            && (base.contains('/') || base.contains('\\'))
                            && base.len() <= 140
                            && source_hints.len() < 96
                        {
                            source_hints.insert(base.to_owned());
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }

    let joined_lower = all_strings.join("\n").to_ascii_lowercase();

    let framework_rules: &[(&str, &str, &[&str])] = &[
        ("framework", "ESP-IDF", &["esp_wifi", "nvs_flash", "esp_ota_ops", "//idf/components/"]),
        ("framework", "Arduino-ESP32", &["arduino-esp32", "esp32-hal-gpio", "wificlientsecure", "arduinoota"]),
        ("framework", "ESP8266-Arduino", &["esp8266wifi", "esp8266webserver", "esp8266httpupdate"]),
        ("framework", "PlatformIO", &["platformio", ".pio/build/", "pio_env"]),
        ("runtime", "MicroPython", &["micropython", "mp_obj_", "py/runtime.c", "qstr"]),
        ("runtime", "TinyGo", &["tinygo", "runtime.runscheduler", "machine.pin"]),
        ("smart_home", "ESPHome", &["esphome", "nativeapiserver", "esphome/core/", "ota_esphome"]),
        ("smart_home", "Tasmota", &["tasmota", "setoption", "cmnd/", "tele/", "berry_vm"]),
        ("smart_home", "WLED", &["wled", "/json/state", "/json/info", "neopixelbus"]),
        ("smart_home", "ESP-Matter / CHIP", &["esp_matter", "connectedhomeip", "chip::", "qrcodesetuppayload", "openthread"]),
        ("project", "Meshtastic", &["meshtastic", "meshpacket", "loraconfig", "channelsettings"]),
        ("project", "Xiaozhi-ESP32 / AI Voice Robot", &["xiaozhi", "wake_word_detected", "\"type\":\"mcp\"", "esp_afe_sr", "srmodels"]),
    ];

    let library_rules: &[(&str, &str, &[&str])] = &[
        ("gui", "LVGL", &["lv_obj_", "lv_disp_", "lv_theme_", "lvgl", "lv_font_"]),
        ("serialization", "ArduinoJson", &["arduinojson", "deserializationerror", "jsondocument"]),
        ("led", "FastLED", &["fastled", "cfastled", "ws2812", "crgb"]),
        ("protocol", "PubSubClient / MQTT", &["pubsubclient", "esp_mqtt_client", "mqtt_event_"]),
        ("audio", "ESP-SR / Opus Audio", &["esp_afe_sr", "wakenet", "opus", "i2s_ll"]),
        ("connectivity", "Wi-Fi Captive Portal", &["wifi_configuration_ap", "ssid_manager", "192.168.4.1"]),
    ];

    let mut frameworks_and_projects = Vec::new();
    for &(cat, name, markers) in framework_rules {
        let hits: Vec<String> = markers
            .iter()
            .filter(|m| contains_ci(&joined_lower, m))
            .map(|m| (*m).to_owned())
            .collect();
        if !hits.is_empty() {
            frameworks_and_projects.push(DetectedIotStack {
                category: cat.to_owned(),
                name: name.to_owned(),
                evidence: hits,
            });
        }
    }

    let mut libraries = Vec::new();
    for &(cat, name, markers) in library_rules {
        let hits: Vec<String> = markers
            .iter()
            .filter(|m| contains_ci(&joined_lower, m))
            .map(|m| (*m).to_owned())
            .collect();
        if !hits.is_empty() {
            libraries.push(DetectedIotStack {
                category: cat.to_owned(),
                name: name.to_owned(),
                evidence: hits,
            });
        }
    }

    let hw_markers: &[(&str, &[&str])] = &[
        ("GPIO / LED", &["gpio_num", "esp_hal_gpio", "singleled", "lampcontroller"]),
        ("I2C Bus", &["i2c_master", "esp_lcd_panel_io_i2c", "wire.h"]),
        ("SPI / LCD Display", &["spi_master", "lcd_display", "st7789", "ili9341", "ssd1306"]),
        ("I2S Audio (Mic/Speaker)", &["i2s_ll", "audio_codec", "audio_speaker", "max98357", "inmp441"]),
        ("PWM / LEDC Backlight", &["ledc", "backlight"]),
        ("LoRa Radio", &["sx1262", "sx1276", "loraconfig"]),
        ("BLE / Thread", &["nimble", "bluedroid", "openthread"]),
        ("OTA Updater", &["esp_ota_ops", "/ota/", "arduinoota"]),
    ];
    let mut hardware_buses_and_drivers = Vec::new();
    for &(label, markers) in hw_markers {
        if markers.iter().any(|m| contains_ci(&joined_lower, m)) {
            hardware_buses_and_drivers.push(label.to_owned());
        }
    }

    if detected_chip == "Unknown MCU" {
        if contains_ci(&joined_lower, "esp32s31") || contains_ci(&joined_lower, "esp32-s31") {
            detected_chip = "ESP32-S31".to_owned();
        } else if contains_ci(&joined_lower, "esp32s3") || contains_ci(&joined_lower, "esp32-s3") {
            detected_chip = "ESP32-S3".to_owned();
        } else if contains_ci(&joined_lower, "esp32p4") || contains_ci(&joined_lower, "esp32-p4") {
            detected_chip = "ESP32-P4".to_owned();
        } else if contains_ci(&joined_lower, "esp32c5") || contains_ci(&joined_lower, "esp32-c5") {
            detected_chip = "ESP32-C5".to_owned();
        } else if contains_ci(&joined_lower, "esp32c6") || contains_ci(&joined_lower, "esp32-c6") {
            detected_chip = "ESP32-C6".to_owned();
        } else if contains_ci(&joined_lower, "esp32c3") || contains_ci(&joined_lower, "esp32-c3") {
            detected_chip = "ESP32-C3".to_owned();
        } else if contains_ci(&joined_lower, "esp8266") {
            detected_chip = "ESP8266".to_owned();
        } else if contains_ci(&joined_lower, "stm32") {
            detected_chip = "STM32".to_owned();
        }
    }

    let xiaozhi_matrix = classify_xiaozhi_v25_matrix(
        &joined_lower,
        &detected_chip,
        &source_hints,
        &frameworks_and_projects,
    );

    let mut scaffold_files_written = Vec::new();
    if let Some(dir) = scaffold_pio_dir {
        scaffold_files_written = emit_platformio_scaffold(
            dir,
            &detected_chip,
            &frameworks_and_projects,
            &libraries,
            esp_app_desc.as_ref(),
        )?;
    }

    Ok(IotProfileReport {
        status: "ok".to_owned(),
        input_path: path.display().to_string(),
        file_bytes: raw.len(),
        detected_chip,
        detected_format,
        frameworks_and_projects,
        libraries,
        hardware_buses_and_drivers,
        mqtt_topics: mqtt_topics.into_iter().collect(),
        endpoints_and_urls: endpoints.into_iter().collect(),
        source_file_hints: source_hints.into_iter().collect(),
        esp_app_desc,
        xiaozhi_matrix,
        scaffold_files_written,
    })
}

/// Classify Xiaozhi-ESP32 (`78/xiaozhi-esp32 v2.5.2` 154-board / 188-variant matrix):
/// Audio Engine (`AfeAudioEngine` vs `LiteAudioEngine`), transport (`WebSocket` vs `MQTT+UDP`),
/// extensions (`glyph-push`, `Tavily`/`Firecrawl`, `ML307`/`NT26`, `BluFi`), and board family.
fn classify_xiaozhi_v25_matrix(
    joined_lower: &str,
    detected_chip: &str,
    source_hints: &BTreeSet<String>,
    frameworks: &[DetectedIotStack],
) -> Option<XiaozhiBoardMatrixInfo> {
    let is_xiaozhi = frameworks.iter().any(|f| f.name.contains("Xiaozhi"))
        || contains_ci(joined_lower, "xiaozhi")
        || contains_ci(joined_lower, "tenclass.net")
        || contains_ci(joined_lower, "afe_audio")
        || contains_ci(joined_lower, "lite_audio")
        || contains_ci(joined_lower, "text_glyph_payload")
        || source_hints.iter().any(|h| h.contains("main/boards/"));
    if !is_xiaozhi {
        return None;
    }

    let chip_low = detected_chip.to_ascii_lowercase();
    let has_afe = contains_ci(joined_lower, "afe_audio")
        || contains_ci(joined_lower, "afeaudioengine")
        || contains_ci(joined_lower, "esp_afe_sr")
        || contains_ci(joined_lower, "afe_wake_word");
    let has_lite = contains_ci(joined_lower, "lite_audio")
        || contains_ci(joined_lower, "liteaudioengine")
        || contains_ci(joined_lower, "esp_wake_word");
    let audio_engine = if has_afe {
        "AfeAudioEngine (PSRAM + AEC/VAD/WakeNet)".to_owned()
    } else if has_lite
        || chip_low.contains("c3")
        || chip_low.contains("c5")
        || chip_low.contains("c6")
    {
        "LiteAudioEngine (no-PSRAM raw mono PCM)".to_owned()
    } else {
        "AfeAudioEngine / Standard ESP-SR".to_owned()
    };

    let mut transport_protocols = Vec::new();
    if contains_ci(joined_lower, "websocket") || contains_ci(joined_lower, "wss://") || contains_ci(joined_lower, "ws://") {
        transport_protocols.push("WebSocket".to_owned());
    }
    if (contains_ci(joined_lower, "mqtt") && contains_ci(joined_lower, "udp"))
        || contains_ci(joined_lower, "mqtt_protocol")
    {
        transport_protocols.push("MQTT + Encrypted UDP (Opus)".to_owned());
    }

    let mut extensions = Vec::new();
    if contains_ci(joined_lower, "text_glyph_payload") || contains_ci(joined_lower, "glyph-push") || contains_ci(joined_lower, "glyph_push") {
        extensions.push("glyph-push (dynamic remote font bitmap)".to_owned());
    }
    if contains_ci(joined_lower, "tavily") {
        extensions.push("MCP Tavily Web Search".to_owned());
    }
    if contains_ci(joined_lower, "firecrawl") {
        extensions.push("MCP Firecrawl Web Scraper".to_owned());
    }
    if contains_ci(joined_lower, "ml307") || contains_ci(joined_lower, "nt26") {
        extensions.push("4G Cellular Modem (ML307/NT26)".to_owned());
    }
    if contains_ci(joined_lower, "blufi") {
        extensions.push("BluFi BLE Provisioning".to_owned());
    }
    if contains_ci(joined_lower, "cbin_font") || contains_ci(joined_lower, "font_noto_sans") || contains_ci(joined_lower, "font_puhui") {
        extensions.push("Xiaozhi cbin_font".to_owned());
    }
    if contains_ci(joined_lower, "xiaozhi.vn") || contains_ci(joined_lower, "phatnguoi") {
        extensions.push("Xiaozhi-VN Regional Cloud APIs".to_owned());
    }

    // Match board directory from `main/boards/<vendor>/<board>/...` or `boards/<board>/...`
    // (skip generic `common/` base classes to find the actual hardware board directory!).
    let mut matched_board_dir: Option<String> = None;
    for hint in source_hints {
        let norm = hint.replace('\\', "/");
        if let Some(pos) = norm.find("main/boards/") {
            let sub = &norm[pos + "main/boards/".len()..];
            let parts: Vec<&str> = sub.split('/').collect();
            if parts.first().copied() == Some("common") {
                continue;
            }
            if parts.len() >= 3 {
                matched_board_dir = Some(format!("{}/{}", parts[0], parts[1]));
                break;
            } else if parts.len() == 2 {
                matched_board_dir = Some(parts[0].to_owned());
                break;
            }
        }
    }

    const XIAOZHI_FAMILIES: &[(&str, &str)] = &[
        ("waveshare", "Waveshare (35+ ESP32-S3/C5/C6/P4 LCD/AMOLED/ePaper boards)"),
        ("espressif", "Espressif Official (BOX/Korvo/SparkBot/P4/S31)"),
        ("m5stack", "M5Stack (CoreS3/AtomS3R/Cardputer/CoreP4/Tab5)"),
        ("guition", "Guition (JC4827W543 480x272 QSPI/NV3041A)"),
        ("otto-robot", "Otto-Robot / OttoNinja Bipedal Servo Robot"),
        ("ottoninja", "OttoNinja Custom Servo Robot"),
        ("alientek", "Alientek ATK-DNESP32S3 Box Series"),
        ("bread-compact", "Bread-Compact DIY (Wi-Fi / ML307 / NT26 / Cam)"),
        ("nologo", "NoLogo Xingzhi Cube / Metal Series"),
        ("lilygo", "LILYGO T-CameraPlus / T-Circle / T-Display-S3"),
        ("kevin", "Kevin Box-2 / C3 / SP-V4 / Yuying"),
        ("magiclick", "Magiclick 2p4 / 2p5 / C3"),
        ("movecall", "MoveCall Cuican / Moji / Moji2-C5"),
        ("spotpear", "Spotpear SP-ESP32-S3 Box / Muma"),
        ("zhengchen", "Zhengchen 1.54TFT / Cam / ML307"),
        ("lceda-course-examples", "LCEDA EDA Robot Pro / Super Bear / TV Pro"),
        ("vtg", "VTG Labs PRO MAX (ES3C28P)"),
        ("monter", "Monter Robot Car Chassis"),
        ("dfrobot", "DFRobot K10 / S3-AI-Cam"),
        ("sensecap-watcher", "Seeed SenseCAP Watcher"),
        ("maza-ai", "Maza-AI ESP32-S3 / ESP32-S31"),
    ];
    let search_target = matched_board_dir
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut board_family = None;
    for &(key, desc) in XIAOZHI_FAMILIES {
        if (!search_target.is_empty() && search_target.contains(key))
            || contains_ci(joined_lower, key)
        {
            board_family = Some(desc.to_owned());
            if matched_board_dir.is_none() {
                matched_board_dir = Some(key.to_owned());
            }
            break;
        }
    }

    let psram_requirement = if chip_low.contains("s3") || chip_low.contains("p4") {
        "PSRAM required (Octal/Quad PSRAM for AfeAudioEngine + LVGL framebuffer)".to_owned()
    } else if chip_low.contains("c3") || chip_low.contains("c5") || chip_low.contains("c6") {
        "No PSRAM required (LiteAudioEngine profile)".to_owned()
    } else {
        "Board-dependent (check sdkconfig CONFIG_SPIRAM)".to_owned()
    };

    Some(XiaozhiBoardMatrixInfo {
        detected: true,
        audio_engine,
        transport_protocols,
        extensions,
        matched_board_dir,
        board_family,
        psram_requirement,
    })
}

fn emit_platformio_scaffold(
    out_dir: &Path,
    chip: &str,
    frameworks: &[DetectedIotStack],
    libraries: &[DetectedIotStack],
    app_desc: Option<&esp_idf::EspAppDesc>,
) -> Result<Vec<String>> {
    fs::create_dir_all(out_dir.join("src"))?;
    let (platform, board, framework) = match chip.to_ascii_lowercase().as_str() {
        s if s.contains("s31") => ("espressif32", "esp32-s31-devkitc-1", "espidf"),
        s if s.contains("s3") => ("espressif32", "esp32-s3-devkitc-1", "espidf"),
        s if s.contains("p4") => ("espressif32", "esp32-p4-evboard", "espidf"),
        s if s.contains("c5") => ("espressif32", "esp32-c5-devkitc-1", "espidf"),
        s if s.contains("c3") => ("espressif32", "esp32-c3-devkitm-1", "espidf"),
        s if s.contains("c6") => ("espressif32", "esp32-c6-devkitc-1", "espidf"),
        s if s.contains("8266") => ("espressif8266", "esp12e", "arduino"),
        s if s.contains("stm32") => ("ststm32", "genericSTM32F401CC", "arduino"),
        _ => ("espressif32", "esp32dev", "arduino"),
    };
    let use_arduino = frameworks.iter().any(|f| f.name.contains("Arduino")) || framework == "arduino";
    let fw_final = if use_arduino { "arduino" } else { framework };

    let mut lib_deps = Vec::new();
    for lib in libraries {
        match lib.name.as_str() {
            "LVGL" => lib_deps.push("    lvgl/lvgl@^9.2.0"),
            "ArduinoJson" => lib_deps.push("    bblanchon/ArduinoJson@^7.2.0"),
            "FastLED" => lib_deps.push("    fastled/FastLED@^3.7.0"),
            "PubSubClient / MQTT" => lib_deps.push("    knolleary/PubSubClient@^2.8"),
            _ => {}
        }
    }

    let proj_title = app_desc
        .map(|d| d.project_name.as_str())
        .unwrap_or("custom_iot_firmware");
    let mut pio_ini = String::new();
    let _ = writeln!(pio_ini, "; Auto-generated by Cuts Anything IoT Profiler for {proj_title}");
    let _ = writeln!(pio_ini, "[env:{board}]");
    let _ = writeln!(pio_ini, "platform = {platform}");
    let _ = writeln!(pio_ini, "board = {board}");
    let _ = writeln!(pio_ini, "framework = {fw_final}");
    let _ = writeln!(pio_ini, "monitor_speed = 115200");
    if platform == "espressif32" {
        let _ = writeln!(pio_ini, "board_build.partitions = partitions.csv");
    }
    if !lib_deps.is_empty() {
        let _ = writeln!(pio_ini, "lib_deps =");
        for dep in &lib_deps {
            let _ = writeln!(pio_ini, "{dep}");
        }
    }

    let mut written = Vec::new();
    let p_ini = out_dir.join("platformio.ini");
    fs::write(&p_ini, pio_ini)?;
    written.push(p_ini.display().to_string());

    if platform == "espressif32" {
        let part_csv = "# Name,   Type, SubType, Offset,   Size,     Flags\n\
                        nvs,      data, nvs,     0x9000,   0x4000,\n\
                        otadata,  data, ota,     0xd000,   0x2000,\n\
                        phy_init, data, phy,     0xf000,   0x1000,\n\
                        ota_0,    app,  ota_0,   0x20000,  0x3F0000,\n\
                        ota_1,    app,  ota_1,   0x410000, 0x3F0000,\n\
                        assets,   data, spiffs,  0x800000, 0x800000,\n";
        let p_csv = out_dir.join("partitions.csv");
        fs::write(&p_csv, part_csv)?;
        written.push(p_csv.display().to_string());
    }

    let main_cpp = if fw_final == "espidf" {
        format!(
            "// Custom ESP-IDF Starter Firmware scaffolded by Cuts Anything ({chip})\n\
             #include <stdio.h>\n\
             #include \"freertos/FreeRTOS.h\"\n\
             #include \"freertos/task.h\"\n\
             #include \"esp_log.h\"\n\n\
             static const char *TAG = \"{proj_title}\";\n\n\
             extern \"C\" void app_main(void) {{\n\
                 ESP_LOGI(TAG, \"Custom IoT firmware started on {chip}\");\n\
                 while (1) {{\n\
                     vTaskDelay(pdMS_TO_TICKS(1000));\n\
                 }}\n\
             }}\n"
        )
    } else {
        format!(
            "// Custom Arduino/PlatformIO Starter Firmware scaffolded by Cuts Anything ({chip})\n\
             #include <Arduino.h>\n\n\
             void setup() {{\n\
                 Serial.begin(115200);\n\
                 Serial.println(\"{proj_title} started on {chip}\");\n\
             }}\n\n\
             void loop() {{\n\
                 delay(1000);\n\
             }}\n"
        )
    };
    let p_main = out_dir.join("src/main.cpp");
    fs::write(&p_main, main_cpp)?;
    written.push(p_main.display().to_string());

    let mut manifest = BTreeMap::new();
    manifest.insert("project", proj_title);
    manifest.insert("chip", chip);
    manifest.insert("framework", fw_final);
    let p_meta = out_dir.join("cuts_iot_scaffold.json");
    fs::write(&p_meta, serde_json::to_string_pretty(&manifest)?)?;
    written.push(p_meta.display().to_string());
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompiles_synthetic_micropython_v6_mpy() {
        // Minimal MicroPython v6 .mpy: x = 5; return x
        let mut mpy = vec![MPY_MAGIC, 6, 0, 31];
        // n_qstr = 2 ("main.py", "x"), n_obj = 0
        mpy.push(2);
        mpy.push(0);
        // qstr 1: "main.py"
        mpy.push(7);
        mpy.extend_from_slice(b"main.py\0");
        // qstr 2: "x"
        mpy.push(1);
        mpy.extend_from_slice(b"x\0");

        // Bytecode block: prelude byte (0), code_info_sz=1 (func_name qstr=0 -> <module>),
        // bytecode: LOAD_CONST_SMALL_INT_MULTI (0x80 + 16 + 5 = 0x95), STORE_NAME qstr 2, LOAD_NAME qstr 2, RETURN_VALUE
        let block = vec![0x00, 0x01, 0x00, 0x95, 0x25, 0x02, 0x1E, 0x02, 0x63];
        let header_word = (block.len() << 2) | 0; // kind=0 bytecode
        mpy.push(header_word as u8);
        mpy.extend_from_slice(&block);

        assert!(has_mpy_header(&mpy));
        let rep = decompile_mpy_bytes(&mpy).unwrap();
        assert_eq!(rep.version, 6);
        assert!(rep.python_source.contains("x = 5"), "{}", rep.python_source);
        assert!(rep.python_source.contains("return x"), "{}", rep.python_source);
    }

    #[test]
    fn decodes_lvgl_v9_rgb565_image_to_valid_png() {
        let mut img = vec![0u8; 12 + 4 * 2]; // 2x2 RGB565
        img[0] = LVGL_V9_IMAGE_MAGIC;
        img[1] = 0x12; // RGB565
        img[4..6].copy_from_slice(&2u16.to_le_bytes());
        img[6..8].copy_from_slice(&2u16.to_le_bytes());
        img[8..10].copy_from_slice(&4u16.to_le_bytes());
        // Red pixel (0xF800) x4
        for p in img[12..].chunks_exact_mut(2) {
            p.copy_from_slice(&0xF800u16.to_le_bytes());
        }
        assert!(has_lvgl_binary_header(&img));
        let td = crate::oss_resolver::create_scoped_temp_dir("lvgl_png_test").unwrap();
        let out_png = td.path().join("icon.png");
        let rep = decode_lvgl_binary_bytes(&img, Some(&out_png)).unwrap();
        assert_eq!(rep.color_format, "RGB565");
        assert_eq!((rep.width, rep.height), (2, 2));
        let png_bytes = fs::read(&out_png).unwrap();
        assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    #[test]
    fn profiles_iot_firmware_and_scaffolds_platformio_project() {
        let td = crate::oss_resolver::create_scoped_temp_dir("iot_profile_test").unwrap();
        let fw = td.path().join("smart_lamp.bin");
        fs::write(
            &fw,
            b"ESP-IDF esp_wifi nvs_flash Tasmota WLED LVGL lv_obj_ ArduinoJson FastLED PubSubClient cmnd/lamp/POWER https://ota.local/v1/fw",
        )
        .unwrap();
        let pio_dir = td.path().join("pio_proj");
        let rep = profile_iot_firmware_path(&fw, Some(&pio_dir)).unwrap();
        assert!(rep.frameworks_and_projects.iter().any(|f| f.name == "Tasmota"));
        assert!(rep.frameworks_and_projects.iter().any(|f| f.name == "WLED"));
        assert!(rep.libraries.iter().any(|l| l.name == "LVGL"));
        assert!(rep.libraries.iter().any(|l| l.name == "FastLED"));
        assert!(rep.mqtt_topics.iter().any(|t| t == "cmnd/lamp/POWER"));
        assert!(pio_dir.join("platformio.ini").is_file());
        assert!(pio_dir.join("src/main.cpp").is_file());
    }
}

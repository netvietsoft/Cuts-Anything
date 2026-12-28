//! React Native Hermes bytecode (`.hbc`) parser & structured JavaScript decompiler.
//!
//! Supports `.hbc` header magic `0x1F1903C103BC1FC6` across Hermes versions 74..=105,
//! decoding small & overflow function headers, UTF-8/UTF-16 string storage, and
//! register-VM bytecode into readable, structured JavaScript functions.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

pub const HERMES_MAGIC: u64 = 0x1F19_03C1_03BC_1FC6;
pub const MAX_HERMES_BYTES: usize = 128 * 1024 * 1024;
const MAX_FUNCTIONS: usize = 262_144;
const MAX_STRINGS: usize = 1_048_576;
const MAX_HERMES_PARAMS: u32 = 1_024;
const MAX_HERMES_STRING_POOL_BYTES: usize = 16 * 1024 * 1024;
const MAX_HERMES_LINES: usize = 16_384;
const MAX_HERMES_LIFT_DEPTH: usize = 32;
const MAX_HERMES_EXPR_LEN: usize = 512;

#[derive(Debug, Clone, Serialize)]
pub struct HermesFunctionSummary {
    pub index: u32,
    pub name: String,
    pub param_count: u32,
    pub bytecode_offset: u32,
    pub bytecode_size: u32,
    pub frame_size: u32,
    pub env_size: u32,
    pub strict: bool,
    pub is_overflowed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HermesReport {
    pub status: &'static str,
    pub version: u32,
    pub file_length: u32,
    pub global_code_index: u32,
    pub function_count: u32,
    pub string_count: u32,
    pub total_bytecode_bytes: u64,
    pub sample_strings: Vec<String>,
    pub functions: Vec<HermesFunctionSummary>,
    pub offset: usize,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HermesInstructionRow {
    pub offset: usize,
    pub opcode: u8,
    pub mnemonic: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HermesDecompilation {
    pub version: u32,
    pub function_index: u32,
    pub function_name: String,
    pub javascript: String,
    pub instructions: Vec<HermesInstructionRow>,
}

pub fn has_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && u64::from_le_bytes(bytes[..8].try_into().unwrap()) == HERMES_MAGIC
}

struct ParsedHermes {
    version: u32,
    file_length: u32,
    global_code_index: u32,
    functions: Vec<HermesFunctionSummary>,
    strings: Vec<String>,
    array_buffer: Vec<u8>,
    obj_key_buffer: Vec<u8>,
    obj_val_buffer: Vec<u8>,
}

/// Load Hermes bytecode directly from `.hbc`/`.bundle` OR auto-locate
/// `assets/index.android.bundle` / `**/*.hbc` inside `.apk`/`.xapk`/`.apks`/`.aab`.
pub fn load_hermes_bytes_from_path(path: &std::path::Path) -> Result<Vec<u8>> {
    if crate::split_apk::is_split_container_path(path) {
        let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
        let hit = vc
            .find_by_suffix("assets/index.android.bundle")
            .into_iter()
            .next()
            .or_else(|| vc.find_by_suffix("index.android.bundle").into_iter().next())
            .or_else(|| vc.find_by_suffix(".hbc").into_iter().next())
            .context("no Hermes bundle found inside Android container")?;
        return vc.read_specific(&hit.inner_apk, &hit.virtual_path);
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "apk" || ext == "zip" {
        let mut zip = zip::ZipArchive::new(std::fs::File::open(path)?)?;
        let mut target = None;
        for i in 0..zip.len() {
            if let Ok(e) = zip.by_index_raw(i)
                && let Ok(nm) = e.name().map(|c| c.into_owned())
            {
                let low = nm.to_ascii_lowercase();
                if low.ends_with("assets/index.android.bundle") || low.ends_with(".hbc") {
                    target = Some(nm);
                    break;
                }
            }
        }
        let nm = target.context("no Hermes bundle found inside APK/ZIP")?;
        let mut entry = zip.by_name(&nm)?;
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut buf)?;
        return Ok(buf);
    }
    Ok(std::fs::read(path)?)
}

fn decode_hermes_slp_values(
    buf: &[u8],
    start_off: usize,
    max_items: usize,
    strings: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = start_off;
    while pos < buf.len() && out.len() < max_items {
        let hdr = buf[pos];
        pos += 1;
        let tag = (hdr >> 4) & 0x07;
        let mut len = usize::from(hdr & 0x0f);
        if (hdr & 0x80) != 0 {
            let Some(&next_b) = buf.get(pos) else {
                break;
            };
            pos += 1;
            len = (len << 8) | usize::from(next_b);
        }
        if len == 0 {
            continue;
        }
        for _ in 0..len {
            if out.len() >= max_items {
                break;
            }
            match tag {
                0 => out.push("null".to_owned()),
                1 => out.push("true".to_owned()),
                2 => out.push("false".to_owned()),
                3 => {
                    let Some(end) = pos.checked_add(8) else {
                        return out;
                    };
                    let Some(s) = buf.get(pos..end) else {
                        return out;
                    };
                    pos = end;
                    let v = f64::from_le_bytes(s.try_into().unwrap());
                    if !v.is_finite() {
                        out.push("0".to_owned());
                    } else if v.fract() == 0.0 && v.abs() < 1e15 {
                        out.push(format!("{}", v as i64));
                    } else {
                        out.push(format!("{v}"));
                    }
                }
                4 => {
                    let Some(end) = pos.checked_add(4) else {
                        return out;
                    };
                    let Some(s) = buf.get(pos..end) else {
                        return out;
                    };
                    pos = end;
                    let idx = u32::from_le_bytes(s.try_into().unwrap()) as usize;
                    out.push(quote_js_string(
                        strings.get(idx).map(String::as_str).unwrap_or(""),
                    ));
                }
                5 => {
                    let Some(end) = pos.checked_add(2) else {
                        return out;
                    };
                    let Some(s) = buf.get(pos..end) else {
                        return out;
                    };
                    pos = end;
                    let idx = u16::from_le_bytes(s.try_into().unwrap()) as usize;
                    out.push(quote_js_string(
                        strings.get(idx).map(String::as_str).unwrap_or(""),
                    ));
                }
                6 => {
                    let Some(&b) = buf.get(pos) else {
                        return out;
                    };
                    pos += 1;
                    let idx = usize::from(b);
                    out.push(quote_js_string(
                        strings.get(idx).map(String::as_str).unwrap_or(""),
                    ));
                }
                7 => {
                    let Some(s) = buf.get(pos..pos + 4) else {
                        return out;
                    };
                    pos += 4;
                    let v = i32::from_le_bytes(s.try_into().unwrap());
                    out.push(v.to_string());
                }
                _ => return out,
            }
        }
    }
    out
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32> {
    let s = bytes
        .get(off..off + 4)
        .with_context(|| format!("truncated u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

#[allow(dead_code)]
fn read_u16(bytes: &[u8], off: usize) -> Result<u16> {
    let s = bytes
        .get(off..off + 2)
        .with_context(|| format!("truncated u16 at 0x{off:x}"))?;
    Ok(u16::from_le_bytes(s.try_into().unwrap()))
}

fn align4(pos: usize) -> usize {
    (pos + 3) & !3
}

fn parse_hermes(bytes: &[u8]) -> Result<ParsedHermes> {
    ensure!(
        bytes.len() <= MAX_HERMES_BYTES,
        "Hermes input exceeds limit"
    );
    ensure!(bytes.len() >= 128, "Hermes header truncated (< 128 bytes)");
    let magic = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    ensure!(magic == HERMES_MAGIC, "invalid Hermes bytecode magic");
    let version = read_u32(bytes, 8)?;
    ensure!(
        (74..=120).contains(&version),
        "unsupported Hermes bytecode version {version}"
    );
    let file_length = read_u32(bytes, 32)?;
    let global_code_index = read_u32(bytes, 36)?;
    let function_count = read_u32(bytes, 40)?;
    let string_kind_count = read_u32(bytes, 44)?;
    let identifier_count = read_u32(bytes, 48)?;
    let string_count = read_u32(bytes, 52)?;
    let overflow_string_count = read_u32(bytes, 56)?;
    let string_storage_size = read_u32(bytes, 60)?;

    ensure!(
        (function_count as usize) <= MAX_FUNCTIONS,
        "Hermes function_count {function_count} exceeds limit"
    );
    ensure!(
        (string_count as usize) <= MAX_STRINGS,
        "Hermes string_count {string_count} exceeds limit"
    );

    let mut cursor = 128usize;
    let func_table_offset = cursor;
    let func_table_bytes = (function_count as usize)
        .checked_mul(16)
        .context("function header table overflow")?;
    cursor = cursor
        .checked_add(func_table_bytes)
        .context("cursor overflow after function headers")?;
    ensure!(cursor <= bytes.len(), "Hermes function table truncated");

    cursor = align4(cursor);
    let sk_bytes = (string_kind_count as usize)
        .checked_mul(4)
        .context("string kind table overflow")?;
    cursor = cursor.checked_add(sk_bytes).context("cursor overflow")?;

    cursor = align4(cursor);
    let id_bytes = (identifier_count as usize)
        .checked_mul(4)
        .context("identifier hash table overflow")?;
    cursor = cursor.checked_add(id_bytes).context("cursor overflow")?;

    cursor = align4(cursor);
    let small_str_offset = cursor;
    let small_str_bytes = (string_count as usize)
        .checked_mul(4)
        .context("small string table overflow")?;
    cursor = cursor
        .checked_add(small_str_bytes)
        .context("cursor overflow")?;

    cursor = align4(cursor);
    let overflow_str_offset = cursor;
    let overflow_str_bytes = (overflow_string_count as usize)
        .checked_mul(8)
        .context("overflow string table overflow")?;
    cursor = cursor
        .checked_add(overflow_str_bytes)
        .context("cursor overflow")?;

    cursor = align4(cursor);
    let str_storage_offset = cursor;
    let str_storage_end = str_storage_offset
        .checked_add(string_storage_size as usize)
        .context("string storage overflow")?;
    ensure!(
        str_storage_end <= bytes.len(),
        "Hermes string storage extends past end of file"
    );

    // Decode string table.
    let mut strings = Vec::with_capacity((string_count as usize).min(4096));
    let mut total_string_bytes = 0usize;
    for i in 0..(string_count as usize) {
        let w = read_u32(bytes, small_str_offset + i * 4)?;
        let is_utf16 = (w & 1) != 0;
        let off = (w >> 1) & 0x007f_ffff;
        let len = (w >> 24) & 0xff;
        let (real_off, real_len) = if len == 0xff {
            let ov = overflow_str_offset
                .checked_add((off as usize).saturating_mul(8))
                .context("overflow string index out of bounds")?;
            ensure!(
                ov.checked_add(8).is_some_and(|e| e <= str_storage_offset),
                "overflow string index extends past overflow table"
            );
            (
                read_u32(bytes, ov)? as usize,
                read_u32(bytes, ov + 4)? as usize,
            )
        } else {
            (off as usize, len as usize)
        };
        let byte_start = str_storage_offset.saturating_add(real_off);
        let byte_len = if is_utf16 {
            real_len.saturating_mul(2)
        } else {
            real_len
        };
        let s = if byte_len <= 65_536
            && total_string_bytes.saturating_add(byte_len) <= MAX_HERMES_STRING_POOL_BYTES
            && byte_start.saturating_add(byte_len) <= str_storage_end
        {
            total_string_bytes = total_string_bytes.saturating_add(byte_len);
            let slice = &bytes[byte_start..byte_start + byte_len];
            if is_utf16 {
                let units: Vec<u16> = slice
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
            } else {
                String::from_utf8_lossy(slice).into_owned()
            }
        } else {
            String::new()
        };
        strings.push(s);
    }

    // Decode small function headers (plus 32-byte large FunctionHeader when overflowed).
    let mut functions = Vec::with_capacity((function_count as usize).min(4096));
    for idx in 0..function_count {
        let fh_off = func_table_offset + (idx as usize) * 16;
        let w0 = read_u32(bytes, fh_off)?;
        let w1 = read_u32(bytes, fh_off + 4)?;
        let w2 = read_u32(bytes, fh_off + 8)?;
        let w3 = read_u32(bytes, fh_off + 12)?;
        let flags = (w3 >> 24) & 0xff;
        let overflowed = (flags & 0x20) != 0;

        let (bc_off, param_count, bc_size, func_name_idx, frame_size, env_size, strict) =
            if overflowed {
                let large_off = (((w2 & 0x01ff_ffff) as usize) << 16) | ((w0 & 0xffff) as usize);
                if large_off.checked_add(32).is_some_and(|e| e <= bytes.len()) {
                    let lo = read_u32(bytes, large_off)?;
                    let lp = read_u32(bytes, large_off + 4)?;
                    let ls = read_u32(bytes, large_off + 8)?;
                    let lni = read_u32(bytes, large_off + 12)?;
                    let _li = read_u32(bytes, large_off + 16)?;
                    let lfs = read_u32(bytes, large_off + 20)?;
                    let les = read_u32(bytes, large_off + 24)?;
                    let lfl = read_u32(bytes, large_off + 28)?;
                    (lo, lp, ls, lni, lfs, les & 0xff, (lfl & 0x04) != 0)
                } else {
                    (
                        w0 & 0x01ff_ffff,
                        w0 >> 25,
                        w1 & 0x7fff,
                        w1 >> 15,
                        w2 >> 25,
                        w3 & 0xff,
                        (flags & 0x04) != 0,
                    )
                }
            } else {
                (
                    w0 & 0x01ff_ffff,
                    w0 >> 25,
                    w1 & 0x7fff,
                    w1 >> 15,
                    w2 >> 25,
                    w3 & 0xff,
                    (flags & 0x04) != 0,
                )
            };

        let raw_name = strings
            .get(func_name_idx as usize)
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| {
                if idx == global_code_index {
                    "global".to_owned()
                } else {
                    format!("func_{idx}")
                }
            });

        functions.push(HermesFunctionSummary {
            index: idx,
            name: raw_name,
            param_count,
            bytecode_offset: bc_off,
            bytecode_size: bc_size,
            frame_size,
            env_size,
            strict,
            is_overflowed: overflowed,
        });
    }

    // Wave 8.1: Parse optional BigInt/RegExp + Array/ObjectKey/ObjectValue literal buffers (v84..=v96).
    let (array_buffer, obj_key_buffer, obj_val_buffer) = {
        let mut cur = align4(str_storage_end);
        let (big_cnt, big_sz, rx_cnt, rx_sz, arr_sz, ok_sz, ov_sz) = if version >= 87 {
            (
                read_u32(bytes, 64).unwrap_or(0) as usize,
                read_u32(bytes, 68).unwrap_or(0) as usize,
                read_u32(bytes, 72).unwrap_or(0) as usize,
                read_u32(bytes, 76).unwrap_or(0) as usize,
                read_u32(bytes, 80).unwrap_or(0) as usize,
                read_u32(bytes, 84).unwrap_or(0) as usize,
                read_u32(bytes, 88).unwrap_or(0) as usize,
            )
        } else {
            (
                0,
                0,
                read_u32(bytes, 64).unwrap_or(0) as usize,
                read_u32(bytes, 68).unwrap_or(0) as usize,
                read_u32(bytes, 72).unwrap_or(0) as usize,
                read_u32(bytes, 76).unwrap_or(0) as usize,
                read_u32(bytes, 80).unwrap_or(0) as usize,
            )
        };
        let skip_opt = big_cnt
            .checked_mul(8)
            .and_then(|v| v.checked_add(big_sz))
            .and_then(|v| v.checked_add(rx_cnt.checked_mul(8)?))
            .and_then(|v| v.checked_add(rx_sz));
        let mut ab = Vec::new();
        let mut okb = Vec::new();
        let mut ovb = Vec::new();
        if let Some(sk) = skip_opt
            && let Some(c1) = cur.checked_add(sk)
            && c1 <= bytes.len()
        {
            cur = align4(c1);
            if arr_sz <= 8 * 1024 * 1024
                && cur.checked_add(arr_sz).is_some_and(|e| e <= bytes.len())
            {
                ab = bytes[cur..cur + arr_sz].to_vec();
                cur = align4(cur + arr_sz);
            }
            if ok_sz <= 8 * 1024 * 1024 && cur.checked_add(ok_sz).is_some_and(|e| e <= bytes.len())
            {
                okb = bytes[cur..cur + ok_sz].to_vec();
                cur = align4(cur + ok_sz);
            }
            if ov_sz <= 8 * 1024 * 1024 && cur.checked_add(ov_sz).is_some_and(|e| e <= bytes.len())
            {
                ovb = bytes[cur..cur + ov_sz].to_vec();
            }
        }
        (ab, okb, ovb)
    };

    Ok(ParsedHermes {
        version,
        file_length,
        global_code_index,
        functions,
        strings,
        array_buffer,
        obj_key_buffer,
        obj_val_buffer,
    })
}

pub fn inspect(bytes: &[u8], offset: usize, limit: usize) -> HermesReport {
    match parse_hermes(bytes) {
        Ok(parsed) => {
            let total = parsed.functions.len();
            let capped = limit.max(1).min(500);
            let end = offset.saturating_add(capped).min(total);
            let total_bytecode_bytes: u64 = parsed
                .functions
                .iter()
                .map(|f| u64::from(f.bytecode_size))
                .sum();
            let sample_strings = parsed
                .strings
                .iter()
                .filter(|s| !s.is_empty())
                .take(32)
                .cloned()
                .collect();
            let functions = if offset < end {
                parsed.functions[offset..end].to_vec()
            } else {
                Vec::new()
            };
            HermesReport {
                status: "complete",
                version: parsed.version,
                file_length: parsed.file_length,
                global_code_index: parsed.global_code_index,
                function_count: total as u32,
                string_count: parsed.strings.len() as u32,
                total_bytecode_bytes,
                sample_strings,
                functions,
                offset,
                has_more: end < total,
                next_offset: (end < total).then_some(end),
                message: None,
            }
        }
        Err(error) => HermesReport {
            status: "failed",
            version: 0,
            file_length: 0,
            global_code_index: 0,
            function_count: 0,
            string_count: 0,
            total_bytecode_bytes: 0,
            sample_strings: Vec::new(),
            functions: Vec::new(),
            offset,
            has_more: false,
            next_offset: None,
            message: Some(format!("{error:#}")),
        },
    }
}

#[derive(Debug, Clone, Copy)]
enum HbcOperand {
    Reg8,
    Reg32,
    UInt8,
    UInt16,
    UInt32,
    Addr8,
    Addr32,
    Imm32,
    Double,
}

#[derive(Debug, Clone)]
enum HbcVal {
    Reg(u32),
    UInt(u64),
    Int(i32),
    F64(f64),
    Addr(i32),
}

#[derive(Debug, Clone)]
struct DecodedHbcInsn {
    offset: usize,
    size: usize,
    opcode: u8,
    mnemonic: &'static str,
    ops: Vec<HbcVal>,
}

/// Hermes bytecode opcode specification table covering Hermes v84-v96+.
fn hbc_opcode_spec(op: u8) -> (&'static str, &'static [HbcOperand]) {
    use HbcOperand::*;
    match op {
        0 => ("Unreachable", &[]),
        1 => (
            "NewObjectWithBuffer",
            &[Reg8, UInt16, UInt16, UInt16, UInt16],
        ),
        2 => (
            "NewObjectWithBufferLong",
            &[Reg8, UInt16, UInt16, UInt32, UInt32],
        ),
        3 => ("NewObject", &[Reg8]),
        4 => ("NewObjectWithParent", &[Reg8, Reg8]),
        5 => ("NewArrayWithBuffer", &[Reg8, UInt16, UInt16, UInt16]),
        6 => ("NewArrayWithBufferLong", &[Reg8, UInt16, UInt16, UInt32]),
        7 => ("NewArray", &[Reg8, UInt16]),
        8 => ("Mov", &[Reg8, Reg8]),
        9 => ("MovLong", &[Reg32, Reg32]),
        10 => ("Negate", &[Reg8, Reg8]),
        11 => ("Not", &[Reg8, Reg8]),
        12 => ("BitNot", &[Reg8, Reg8]),
        13 => ("TypeOf", &[Reg8, Reg8]),
        14 => ("Eq", &[Reg8, Reg8, Reg8]),
        15 => ("StrictEq", &[Reg8, Reg8, Reg8]),
        16 => ("Neq", &[Reg8, Reg8, Reg8]),
        17 => ("StrictNeq", &[Reg8, Reg8, Reg8]),
        18 => ("Less", &[Reg8, Reg8, Reg8]),
        19 => ("LessEq", &[Reg8, Reg8, Reg8]),
        20 => ("Greater", &[Reg8, Reg8, Reg8]),
        21 => ("GreaterEq", &[Reg8, Reg8, Reg8]),
        22 => ("Add", &[Reg8, Reg8, Reg8]),
        23 => ("AddN", &[Reg8, Reg8, Reg8]),
        24 => ("Mul", &[Reg8, Reg8, Reg8]),
        25 => ("MulN", &[Reg8, Reg8, Reg8]),
        26 => ("Div", &[Reg8, Reg8, Reg8]),
        27 => ("DivN", &[Reg8, Reg8, Reg8]),
        28 => ("Mod", &[Reg8, Reg8, Reg8]),
        29 => ("Sub", &[Reg8, Reg8, Reg8]),
        30 => ("SubN", &[Reg8, Reg8, Reg8]),
        31 => ("LShift", &[Reg8, Reg8, Reg8]),
        32 => ("RShift", &[Reg8, Reg8, Reg8]),
        33 => ("URshift", &[Reg8, Reg8, Reg8]),
        34 => ("BitAnd", &[Reg8, Reg8, Reg8]),
        35 => ("BitXor", &[Reg8, Reg8, Reg8]),
        36 => ("BitOr", &[Reg8, Reg8, Reg8]),
        37 => ("Inc", &[Reg8, Reg8]),
        38 => ("Dec", &[Reg8, Reg8]),
        39 => ("InstanceOf", &[Reg8, Reg8, Reg8]),
        40 => ("IsIn", &[Reg8, Reg8, Reg8]),
        41 => ("GetEnvironment", &[Reg8, UInt8]),
        42 => ("StoreToEnvironment", &[Reg8, UInt8, Reg8]),
        43 => ("StoreToEnvironmentL", &[Reg8, UInt16, Reg8]),
        44 => ("StoreNPToEnvironment", &[Reg8, UInt8, Reg8]),
        45 => ("StoreNPToEnvironmentL", &[Reg8, UInt16, Reg8]),
        46 => ("LoadFromEnvironment", &[Reg8, Reg8, UInt8]),
        47 => ("LoadFromEnvironmentL", &[Reg8, Reg8, UInt16]),
        48 => ("GetGlobalObject", &[Reg8]),
        49 => ("GetNewTarget", &[Reg8]),
        50 => ("CreateEnvironment", &[Reg8]),
        51 => ("CreateInnerEnvironment", &[Reg8, Reg8, UInt32]),
        52 => ("DeclareGlobalVar", &[UInt32]),
        53 => ("GetByIdShort", &[Reg8, Reg8, UInt8, UInt8]),
        54 => ("GetById", &[Reg8, Reg8, UInt8, UInt16]),
        55 => ("GetByIdLong", &[Reg8, Reg8, UInt8, UInt32]),
        56 => ("TryGetById", &[Reg8, Reg8, UInt8, UInt16]),
        57 => ("TryGetByIdLong", &[Reg8, Reg8, UInt8, UInt32]),
        58 => ("PutById", &[Reg8, Reg8, UInt8, UInt16]),
        59 => ("PutByIdLong", &[Reg8, Reg8, UInt8, UInt32]),
        60 => ("TryPutById", &[Reg8, Reg8, UInt8, UInt16]),
        61 => ("TryPutByIdLong", &[Reg8, Reg8, UInt8, UInt32]),
        62 => ("PutNewOwnByIdShort", &[Reg8, Reg8, UInt8]),
        63 => ("PutNewOwnById", &[Reg8, Reg8, UInt16]),
        64 => ("PutNewOwnByIdLong", &[Reg8, Reg8, UInt32]),
        68 => ("GetByVal", &[Reg8, Reg8, Reg8]),
        69 => ("PutByVal", &[Reg8, Reg8, Reg8]),
        74 => ("CreateClosure", &[Reg8, Reg8, UInt16]),
        75 => ("CreateClosureLongIndex", &[Reg8, Reg8, UInt32]),
        82 => ("Call", &[Reg8, Reg8, UInt8]),
        83 => ("Construct", &[Reg8, Reg8, UInt8]),
        84 => ("Call1", &[Reg8, Reg8, Reg8]),
        85 => ("Call2", &[Reg8, Reg8, Reg8, Reg8]),
        86 => ("Call3", &[Reg8, Reg8, Reg8, Reg8, Reg8]),
        87 => ("Call4", &[Reg8, Reg8, Reg8, Reg8, Reg8, Reg8]),
        88 => ("CallLong", &[Reg8, Reg8, UInt32]),
        89 => ("ConstructLong", &[Reg8, Reg8, UInt32]),
        90 => ("CallDirect", &[Reg8, UInt8, UInt16]),
        92 => ("Ret", &[Reg8]),
        93 => ("Catch", &[Reg8]),
        94 => ("DirectEval", &[Reg8, Reg8, UInt8]),
        95 => ("Throw", &[Reg8]),
        104 => ("LoadParam", &[Reg8, UInt8]),
        105 => ("LoadParamLong", &[Reg8, UInt32]),
        106 => ("LoadConstUInt8", &[Reg8, UInt8]),
        107 => ("LoadConstInt", &[Reg8, Imm32]),
        108 => ("LoadConstDouble", &[Reg8, Double]),
        109 => ("LoadConstString", &[Reg8, UInt16]),
        110 => ("LoadConstStringLongIndex", &[Reg8, UInt32]),
        111 => ("LoadConstEmpty", &[Reg8]),
        112 => ("LoadConstUndefined", &[Reg8]),
        113 => ("LoadConstNull", &[Reg8]),
        114 => ("LoadConstTrue", &[Reg8]),
        115 => ("LoadConstFalse", &[Reg8]),
        116 => ("LoadConstZero", &[Reg8]),
        117 => ("CoerceThisNS", &[Reg8, Reg8]),
        118 => ("LoadThisNS", &[Reg8]),
        120 => ("ToNumber", &[Reg8, Reg8]),
        121 => ("ToNumeric", &[Reg8, Reg8]),
        122 => ("ToInt32", &[Reg8, Reg8]),
        123 => ("AddEmptyString", &[Reg8, Reg8]),
        129 => ("Jmp", &[Addr8]),
        130 => ("JmpLong", &[Addr32]),
        131 => ("JmpTrue", &[Addr8, Reg8]),
        132 => ("JmpTrueLong", &[Addr32, Reg8]),
        133 => ("JmpFalse", &[Addr8, Reg8]),
        134 => ("JmpFalseLong", &[Addr32, Reg8]),
        135 => ("JmpUndefined", &[Addr8, Reg8]),
        136 => ("JmpUndefinedLong", &[Addr32, Reg8]),
        137 => ("JLess", &[Addr8, Reg8, Reg8]),
        138 => ("JLessLong", &[Addr32, Reg8, Reg8]),
        139 => ("JNotLess", &[Addr8, Reg8, Reg8]),
        140 => ("JNotLessLong", &[Addr32, Reg8, Reg8]),
        141 => ("JLessN", &[Addr8, Reg8, Reg8]),
        143 => ("JNotLessN", &[Addr8, Reg8, Reg8]),
        145 => ("JLessEqual", &[Addr8, Reg8, Reg8]),
        147 => ("JNotLessEqual", &[Addr8, Reg8, Reg8]),
        149 => ("JGreater", &[Addr8, Reg8, Reg8]),
        151 => ("JNotGreater", &[Addr8, Reg8, Reg8]),
        157 => ("JEqual", &[Addr8, Reg8, Reg8]),
        159 => ("JNotEqual", &[Addr8, Reg8, Reg8]),
        161 => ("JStrictEqual", &[Addr8, Reg8, Reg8]),
        163 => ("JStrictNotEqual", &[Addr8, Reg8, Reg8]),
        _ => ("HbcExt", &[]),
    }
}

fn decode_function_code(code: &[u8]) -> Vec<DecodedHbcInsn> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < code.len() {
        let op = code[off];
        let (mnemonic, spec) = hbc_opcode_spec(op);
        let mut cur = off + 1;
        let mut ops = Vec::with_capacity(spec.len());
        let mut ok = true;
        for kind in spec {
            match kind {
                HbcOperand::Reg8 | HbcOperand::UInt8 => {
                    if cur + 1 > code.len() {
                        ok = false;
                        break;
                    }
                    let v = code[cur];
                    cur += 1;
                    ops.push(if matches!(kind, HbcOperand::Reg8) {
                        HbcVal::Reg(u32::from(v))
                    } else {
                        HbcVal::UInt(u64::from(v))
                    });
                }
                HbcOperand::Addr8 => {
                    if cur + 1 > code.len() {
                        ok = false;
                        break;
                    }
                    let v = code[cur] as i8;
                    cur += 1;
                    ops.push(HbcVal::Addr(i32::from(v)));
                }
                HbcOperand::UInt16 => {
                    if cur + 2 > code.len() {
                        ok = false;
                        break;
                    }
                    let v = u16::from_le_bytes([code[cur], code[cur + 1]]);
                    cur += 2;
                    ops.push(HbcVal::UInt(u64::from(v)));
                }
                HbcOperand::Reg32 | HbcOperand::UInt32 => {
                    if cur + 4 > code.len() {
                        ok = false;
                        break;
                    }
                    let v = u32::from_le_bytes(code[cur..cur + 4].try_into().unwrap());
                    cur += 4;
                    ops.push(if matches!(kind, HbcOperand::Reg32) {
                        HbcVal::Reg(v)
                    } else {
                        HbcVal::UInt(u64::from(v))
                    });
                }
                HbcOperand::Addr32 | HbcOperand::Imm32 => {
                    if cur + 4 > code.len() {
                        ok = false;
                        break;
                    }
                    let v = i32::from_le_bytes(code[cur..cur + 4].try_into().unwrap());
                    cur += 4;
                    ops.push(if matches!(kind, HbcOperand::Addr32) {
                        HbcVal::Addr(v)
                    } else {
                        HbcVal::Int(v)
                    });
                }
                HbcOperand::Double => {
                    if cur + 8 > code.len() {
                        ok = false;
                        break;
                    }
                    let v = f64::from_le_bytes(code[cur..cur + 8].try_into().unwrap());
                    cur += 8;
                    ops.push(HbcVal::F64(v));
                }
            }
        }
        if !ok {
            break;
        }
        out.push(DecodedHbcInsn {
            offset: off,
            size: cur - off,
            opcode: op,
            mnemonic,
            ops,
        });
        off = cur;
    }
    out
}

fn reg_idx(v: Option<&HbcVal>) -> u32 {
    match v {
        Some(HbcVal::Reg(r)) => *r,
        _ => 0,
    }
}

fn uint_val(v: Option<&HbcVal>) -> u64 {
    match v {
        Some(HbcVal::UInt(u)) => *u,
        _ => 0,
    }
}

fn addr_rel(v: Option<&HbcVal>) -> i32 {
    match v {
        Some(HbcVal::Addr(a)) => *a,
        _ => 0,
    }
}

fn quote_js_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct JsLift<'a> {
    parsed: &'a ParsedHermes,
    regs: BTreeMap<u32, String>,
    locals_declared: BTreeSet<String>,
    indent: usize,
    lines: Vec<String>,
}

impl<'a> JsLift<'a> {
    fn emit(&mut self, s: String) {
        if self.lines.len() >= MAX_HERMES_LINES {
            return;
        }
        let pad = "  ".repeat(self.indent.min(MAX_HERMES_LIFT_DEPTH));
        self.lines.push(format!("{pad}{s}"));
    }

    fn get_reg(&self, r: u32) -> String {
        self.regs
            .get(&r)
            .cloned()
            .unwrap_or_else(|| format!("r{r}"))
    }

    fn set_reg(&mut self, r: u32, expr: String) {
        if expr.len() > MAX_HERMES_EXPR_LEN {
            let tmp = format!("r{r}");
            self.emit(format!("{tmp} = {expr};"));
            self.regs.insert(r, tmp);
        } else {
            self.regs.insert(r, expr);
        }
    }

    fn str_at(&self, idx: usize) -> String {
        self.parsed
            .strings
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("str_{idx}"))
    }
}

fn lift_hbc_range(
    ctx: &mut JsLift<'_>,
    insns: &[DecodedHbcInsn],
    start_idx: usize,
    end_idx: usize,
    depth: usize,
) {
    if depth > MAX_HERMES_LIFT_DEPTH || ctx.lines.len() >= MAX_HERMES_LINES {
        return;
    }
    let mut by_off = BTreeMap::new();
    for (idx, i) in insns.iter().enumerate() {
        by_off.insert(i.offset, idx);
    }

    let mut idx = start_idx;
    while idx < end_idx && ctx.lines.len() < MAX_HERMES_LINES {
        let ins = &insns[idx];
        let dest_idx = ins.ops.first().and_then(|v| match v {
            HbcVal::Addr(rel) => {
                let target_off = isize::try_from(ins.offset).ok()? + (*rel as isize);
                usize::try_from(target_off)
                    .ok()
                    .and_then(|o| by_off.get(&o).copied())
            }
            _ => None,
        });

        // Handle structured conditional branches (`JLess`, `JEqual`, `JmpFalse`, etc.)
        if let Some(target_idx) = dest_idx {
            if let Some(cond) = branch_condition(ctx, ins) {
                if target_idx > idx + 1 && target_idx <= end_idx {
                    let tail = target_idx - 1;
                    // Look for loop back-edge or else block.
                    if matches!(insns[tail].mnemonic, "Jmp" | "JmpLong") {
                        let tail_target = insns[tail].ops.first().and_then(|v| match v {
                            HbcVal::Addr(rel) => {
                                let o = insns[tail].offset as isize + (*rel as isize);
                                usize::try_from(o)
                                    .ok()
                                    .and_then(|uo| by_off.get(&uo).copied())
                            }
                            _ => None,
                        });
                        if let Some(back_or_end) = tail_target {
                            if back_or_end <= idx {
                                ctx.emit(format!("while ({cond}) {{"));
                                ctx.indent += 1;
                                lift_hbc_range(ctx, insns, idx + 1, tail, depth + 1);
                                ctx.indent -= 1;
                                ctx.emit("}".to_owned());
                                idx = target_idx;
                                continue;
                            }
                            if back_or_end > target_idx && back_or_end <= end_idx {
                                ctx.emit(format!("if ({cond}) {{"));
                                ctx.indent += 1;
                                lift_hbc_range(ctx, insns, idx + 1, tail, depth + 1);
                                ctx.indent -= 1;
                                ctx.emit("} else {".to_owned());
                                ctx.indent += 1;
                                lift_hbc_range(ctx, insns, target_idx, back_or_end, depth + 1);
                                ctx.indent -= 1;
                                ctx.emit("}".to_owned());
                                idx = back_or_end;
                                continue;
                            }
                        }
                    }
                    ctx.emit(format!("if ({cond}) {{"));
                    ctx.indent += 1;
                    lift_hbc_range(ctx, insns, idx + 1, target_idx, depth + 1);
                    ctx.indent -= 1;
                    ctx.emit("}".to_owned());
                    idx = target_idx;
                    continue;
                }
            }
        }

        lift_hbc_single(ctx, ins);
        idx += 1;
    }
}

fn branch_condition(ctx: &JsLift<'_>, ins: &DecodedHbcInsn) -> Option<String> {
    let op = ins.mnemonic;
    match op {
        "JmpTrue" | "JmpTrueLong" => Some(format!("!({})", ctx.get_reg(reg_idx(ins.ops.get(1))))),
        "JmpFalse" | "JmpFalseLong" => Some(ctx.get_reg(reg_idx(ins.ops.get(1)))),
        "JmpUndefined" | "JmpUndefinedLong" => Some(format!(
            "({} !== undefined)",
            ctx.get_reg(reg_idx(ins.ops.get(1)))
        )),
        // Notice: `JLess dest, a, b` jumps to `dest` when a < b (so fallthrough THEN condition is `!(a < b)` = `a >= b`!).
        "JLess" | "JLessLong" | "JLessN" => Some(format!(
            "({} >= {})",
            ctx.get_reg(reg_idx(ins.ops.get(1))),
            ctx.get_reg(reg_idx(ins.ops.get(2)))
        )),
        "JNotLess" | "JNotLessLong" | "JNotLessN" => Some(format!(
            "({} < {})",
            ctx.get_reg(reg_idx(ins.ops.get(1))),
            ctx.get_reg(reg_idx(ins.ops.get(2)))
        )),
        "JLessEqual" => Some(format!(
            "({} > {})",
            ctx.get_reg(reg_idx(ins.ops.get(1))),
            ctx.get_reg(reg_idx(ins.ops.get(2)))
        )),
        "JNotLessEqual" => Some(format!(
            "({} <= {})",
            ctx.get_reg(reg_idx(ins.ops.get(1))),
            ctx.get_reg(reg_idx(ins.ops.get(2)))
        )),
        "JGreater" => Some(format!(
            "({} <= {})",
            ctx.get_reg(reg_idx(ins.ops.get(1))),
            ctx.get_reg(reg_idx(ins.ops.get(2)))
        )),
        "JNotGreater" => Some(format!(
            "({} > {})",
            ctx.get_reg(reg_idx(ins.ops.get(1))),
            ctx.get_reg(reg_idx(ins.ops.get(2)))
        )),
        "JEqual" => Some(format!(
            "({} != {})",
            ctx.get_reg(reg_idx(ins.ops.get(1))),
            ctx.get_reg(reg_idx(ins.ops.get(2)))
        )),
        "JNotEqual" => Some(format!(
            "({} == {})",
            ctx.get_reg(reg_idx(ins.ops.get(1))),
            ctx.get_reg(reg_idx(ins.ops.get(2)))
        )),
        "JStrictEqual" => Some(format!(
            "({} !== {})",
            ctx.get_reg(reg_idx(ins.ops.get(1))),
            ctx.get_reg(reg_idx(ins.ops.get(2)))
        )),
        "JStrictNotEqual" => Some(format!(
            "({} === {})",
            ctx.get_reg(reg_idx(ins.ops.get(1))),
            ctx.get_reg(reg_idx(ins.ops.get(2)))
        )),
        _ => None,
    }
}

fn lift_hbc_single(ctx: &mut JsLift<'_>, ins: &DecodedHbcInsn) {
    let dst = reg_idx(ins.ops.first());
    match ins.mnemonic {
        "Mov" | "MovLong" => {
            let v = ctx.get_reg(reg_idx(ins.ops.get(1)));
            ctx.set_reg(dst, v);
        }
        "LoadParam" | "LoadParamLong" => {
            let p_idx = uint_val(ins.ops.get(1));
            let name = if p_idx == 0 {
                "this".to_owned()
            } else {
                format!("arg{}", p_idx - 1)
            };
            ctx.set_reg(dst, name);
        }
        "LoadThisNS" => ctx.set_reg(dst, "this".to_owned()),
        "CoerceThisNS" => {
            let s = ctx.get_reg(reg_idx(ins.ops.get(1)));
            ctx.set_reg(dst, s);
        }
        "GetGlobalObject" => ctx.set_reg(dst, "globalThis".to_owned()),
        "DeclareGlobalVar" => {
            let name = ctx.str_at(uint_val(ins.ops.first()) as usize);
            ctx.emit(format!("var {name};"));
        }
        "LoadConstUInt8" => {
            ctx.set_reg(dst, uint_val(ins.ops.get(1)).to_string());
        }
        "LoadConstInt" => {
            if let Some(HbcVal::Int(i)) = ins.ops.get(1) {
                ctx.set_reg(dst, i.to_string());
            }
        }
        "LoadConstDouble" => {
            if let Some(HbcVal::F64(f)) = ins.ops.get(1) {
                ctx.set_reg(dst, format!("{f}"));
            }
        }
        "LoadConstString" | "LoadConstStringLongIndex" => {
            let s = ctx.str_at(uint_val(ins.ops.get(1)) as usize);
            ctx.set_reg(dst, quote_js_string(&s));
        }
        "LoadConstZero" => ctx.set_reg(dst, "0".to_owned()),
        "LoadConstUndefined" | "LoadConstEmpty" => ctx.set_reg(dst, "undefined".to_owned()),
        "LoadConstNull" => ctx.set_reg(dst, "null".to_owned()),
        "LoadConstTrue" => ctx.set_reg(dst, "true".to_owned()),
        "LoadConstFalse" => ctx.set_reg(dst, "false".to_owned()),
        "NewObject" => ctx.set_reg(dst, "{}".to_owned()),
        "NewArray" => ctx.set_reg(dst, format!("new Array({})", uint_val(ins.ops.get(1)))),
        "NewObjectWithBuffer" | "NewObjectWithBufferLong" => {
            let num_keys = uint_val(ins.ops.get(2)) as usize;
            let key_off = uint_val(ins.ops.get(3)) as usize;
            let val_off = uint_val(ins.ops.get(4)) as usize;
            let keys = decode_hermes_slp_values(
                &ctx.parsed.obj_key_buffer,
                key_off,
                num_keys.min(32),
                &ctx.parsed.strings,
            );
            let vals = decode_hermes_slp_values(
                &ctx.parsed.obj_val_buffer,
                val_off,
                num_keys.min(32),
                &ctx.parsed.strings,
            );
            if !keys.is_empty() && keys.len() == vals.len() {
                let pairs: Vec<String> = keys
                    .into_iter()
                    .zip(vals)
                    .map(|(k, v)| format!("{k}: {v}"))
                    .collect();
                ctx.set_reg(dst, format!("{{ {} }}", pairs.join(", ")));
            } else {
                ctx.set_reg(dst, "{}".to_owned());
            }
        }
        "NewArrayWithBuffer" | "NewArrayWithBufferLong" => {
            let num_elems = uint_val(ins.ops.get(2)) as usize;
            let arr_off = uint_val(ins.ops.get(3)) as usize;
            let elems = decode_hermes_slp_values(
                &ctx.parsed.array_buffer,
                arr_off,
                num_elems.min(64),
                &ctx.parsed.strings,
            );
            if !elems.is_empty() {
                ctx.set_reg(dst, format!("[{}]", elems.join(", ")));
            } else {
                ctx.set_reg(dst, format!("new Array({})", uint_val(ins.ops.get(1))));
            }
        }
        "AddEmptyString" => {
            let s = ctx.get_reg(reg_idx(ins.ops.get(1)));
            ctx.set_reg(dst, format!("String({s})"));
        }
        "ThrowIfEmpty" | "ThrowIfUndefined" => {
            let v = ctx.get_reg(reg_idx(ins.ops.get(1)));
            ctx.set_reg(dst, v);
        }
        "CallBuiltin" | "GetBuiltinClosure" => {
            let bid = uint_val(ins.ops.get(1));
            ctx.set_reg(dst, format!("__hermesBuiltin_{bid}()"));
        }
        "HbcExt" => {
            ctx.set_reg(dst, format!("/* ext_op_0x{:02x} */ undefined", ins.opcode));
        }
        "GetByIdShort" | "GetById" | "GetByIdLong" | "TryGetById" | "TryGetByIdLong" => {
            let obj = ctx.get_reg(reg_idx(ins.ops.get(1)));
            let prop = ctx.str_at(uint_val(ins.ops.get(3)) as usize);
            let expr = if obj == "globalThis" {
                prop
            } else {
                format!("{obj}.{prop}")
            };
            ctx.set_reg(dst, expr);
        }
        "PutById" | "PutByIdLong" | "TryPutById" | "TryPutByIdLong" | "PutNewOwnByIdShort"
        | "PutNewOwnById" | "PutNewOwnByIdLong" => {
            let obj = ctx.get_reg(reg_idx(ins.ops.first()));
            let val = ctx.get_reg(reg_idx(ins.ops.get(1)));
            let prop_idx = ins
                .ops
                .last()
                .and_then(|v| match v {
                    HbcVal::UInt(u) => Some(*u as usize),
                    _ => None,
                })
                .unwrap_or(0);
            let prop = ctx.str_at(prop_idx);
            let target = if obj == "globalThis" {
                prop
            } else {
                format!("{obj}.{prop}")
            };
            ctx.emit(format!("{target} = {val};"));
        }
        "GetByVal" => {
            let obj = ctx.get_reg(reg_idx(ins.ops.get(1)));
            let key = ctx.get_reg(reg_idx(ins.ops.get(2)));
            ctx.set_reg(dst, format!("{obj}[{key}]"));
        }
        "PutByVal" => {
            let obj = ctx.get_reg(reg_idx(ins.ops.first()));
            let key = ctx.get_reg(reg_idx(ins.ops.get(1)));
            let val = ctx.get_reg(reg_idx(ins.ops.get(2)));
            ctx.emit(format!("{obj}[{key}] = {val};"));
        }
        "Negate" => ctx.set_reg(dst, format!("-({})", ctx.get_reg(reg_idx(ins.ops.get(1))))),
        "Not" => ctx.set_reg(dst, format!("!({})", ctx.get_reg(reg_idx(ins.ops.get(1))))),
        "BitNot" => ctx.set_reg(dst, format!("~({})", ctx.get_reg(reg_idx(ins.ops.get(1))))),
        "TypeOf" => ctx.set_reg(
            dst,
            format!("typeof {}", ctx.get_reg(reg_idx(ins.ops.get(1)))),
        ),
        "Inc" => ctx.set_reg(
            dst,
            format!("({} + 1)", ctx.get_reg(reg_idx(ins.ops.get(1)))),
        ),
        "Dec" => ctx.set_reg(
            dst,
            format!("({} - 1)", ctx.get_reg(reg_idx(ins.ops.get(1)))),
        ),
        "Add" | "AddN" | "Sub" | "SubN" | "Mul" | "MulN" | "Div" | "DivN" | "Mod" | "BitAnd"
        | "BitOr" | "BitXor" | "LShift" | "RShift" | "URshift" | "Eq" | "StrictEq" | "Neq"
        | "StrictNeq" | "Less" | "LessEq" | "Greater" | "GreaterEq" | "InstanceOf" => {
            let sym = match ins.mnemonic {
                "Add" | "AddN" => "+",
                "Sub" | "SubN" => "-",
                "Mul" | "MulN" => "*",
                "Div" | "DivN" => "/",
                "Mod" => "%",
                "BitAnd" => "&",
                "BitOr" => "|",
                "BitXor" => "^",
                "LShift" => "<<",
                "RShift" => ">>",
                "URshift" => ">>>",
                "Eq" => "==",
                "StrictEq" => "===",
                "Neq" => "!=",
                "StrictNeq" => "!==",
                "Less" => "<",
                "LessEq" => "<=",
                "Greater" => ">",
                "GreaterEq" => ">=",
                "InstanceOf" => "instanceof",
                _ => "+",
            };
            let lhs = ctx.get_reg(reg_idx(ins.ops.get(1)));
            let rhs = ctx.get_reg(reg_idx(ins.ops.get(2)));
            ctx.set_reg(dst, format!("({lhs} {sym} {rhs})"));
        }
        "CreateEnvironment" => {
            ctx.set_reg(dst, "env".to_owned());
        }
        "StoreToEnvironment"
        | "StoreToEnvironmentL"
        | "StoreNPToEnvironment"
        | "StoreNPToEnvironmentL" => {
            let slot = uint_val(ins.ops.get(1));
            let val = ctx.get_reg(reg_idx(ins.ops.get(2)));
            ctx.emit(format!("env[{slot}] = {val};"));
        }
        "LoadFromEnvironment" | "LoadFromEnvironmentL" => {
            let slot = uint_val(ins.ops.get(2));
            ctx.set_reg(dst, format!("env[{slot}]"));
        }
        "CreateClosure" | "CreateClosureLongIndex" => {
            let fid = uint_val(ins.ops.get(2)) as usize;
            let fname = ctx
                .parsed
                .functions
                .get(fid)
                .map_or_else(|| format!("func_{fid}"), |f| f.name.clone());
            ctx.set_reg(dst, fname);
        }
        "Call1" => {
            let callee = ctx.get_reg(reg_idx(ins.ops.get(1)));
            let a0 = ctx.get_reg(reg_idx(ins.ops.get(2)));
            let expr = if a0 == "undefined" {
                format!("{callee}()")
            } else {
                format!("{callee}({a0})")
            };
            let tmp = format!("t_{dst}");
            if !ctx.locals_declared.contains(&tmp) {
                ctx.locals_declared.insert(tmp.clone());
                ctx.emit(format!("let {tmp} = {expr};"));
            } else {
                ctx.emit(format!("{tmp} = {expr};"));
            }
            ctx.set_reg(dst, tmp);
        }
        "Call2" | "Call3" | "Call4" => {
            let callee = ctx.get_reg(reg_idx(ins.ops.get(1)));
            let args: Vec<String> = ins.ops[3..]
                .iter()
                .map(|v| {
                    ctx.get_reg(match v {
                        HbcVal::Reg(r) => *r,
                        _ => 0,
                    })
                })
                .collect();
            let expr = format!("{callee}({})", args.join(", "));
            let tmp = format!("t_{dst}");
            if !ctx.locals_declared.contains(&tmp) {
                ctx.locals_declared.insert(tmp.clone());
                ctx.emit(format!("let {tmp} = {expr};"));
            } else {
                ctx.emit(format!("{tmp} = {expr};"));
            }
            ctx.set_reg(dst, tmp);
        }
        "Call" | "CallLong" | "Construct" | "ConstructLong" => {
            let callee = ctx.get_reg(reg_idx(ins.ops.get(1)));
            let argc = uint_val(ins.ops.get(2));
            let prefix = if ins.mnemonic.starts_with("Construct") {
                "new "
            } else {
                ""
            };
            let expr = format!("{prefix}{callee}(/* {argc} args */)");
            let tmp = format!("t_{dst}");
            ctx.emit(format!("let {tmp} = {expr};"));
            ctx.set_reg(dst, tmp);
        }
        "Ret" => {
            let v = ctx.get_reg(dst);
            ctx.emit(format!("return {v};"));
        }
        "Throw" => {
            let v = ctx.get_reg(dst);
            ctx.emit(format!("throw {v};"));
        }
        "Catch" => {
            ctx.emit(format!("// catch error into r{dst}"));
        }
        _ => {
            ctx.emit(format!("// {} {:?}", ins.mnemonic, ins.ops));
        }
    }
    let _ = addr_rel;
}

pub fn decompile(bytes: &[u8], function_index: Option<u32>) -> Result<HermesDecompilation> {
    let parsed = parse_hermes(bytes)?;
    let target_idx = function_index.unwrap_or(parsed.global_code_index);
    let func = parsed
        .functions
        .iter()
        .find(|f| f.index == target_idx)
        .cloned()
        .with_context(|| format!("Hermes function index {target_idx} not found"))?;

    let start = func.bytecode_offset as usize;
    let end = start
        .checked_add(func.bytecode_size as usize)
        .context("Hermes bytecode range overflow")?;
    ensure!(
        end <= bytes.len(),
        "Hermes function {target_idx} bytecode extends past EOF"
    );
    let insns = decode_function_code(&bytes[start..end]);

    let param_end = func.param_count.min(MAX_HERMES_PARAMS);
    let params: Vec<String> = (1..param_end).map(|i| format!("arg{}", i - 1)).collect();
    let mut js = format!(
        "// Hermes bytecode v{} — function #{} '{}'\nfunction {}({}) {{\n",
        parsed.version,
        func.index,
        func.name,
        func.name,
        params.join(", ")
    );
    if func.strict {
        js.push_str("  \"use strict\";\n");
    }

    let mut ctx = JsLift {
        parsed: &parsed,
        regs: BTreeMap::new(),
        locals_declared: BTreeSet::new(),
        indent: 1,
        lines: Vec::new(),
    };
    lift_hbc_range(&mut ctx, &insns, 0, insns.len(), 0);
    if ctx.lines.is_empty() && !insns.is_empty() {
        ctx.emit("// function body decoded".to_owned());
    }
    for line in ctx.lines {
        js.push_str(&line);
        js.push('\n');
    }
    js.push_str("}\n");

    let instructions = insns
        .into_iter()
        .map(|i| HermesInstructionRow {
            offset: i.offset,
            opcode: i.opcode,
            mnemonic: i.mnemonic.to_owned(),
            text: format!("{} ({}B)", i.mnemonic, i.size),
        })
        .collect();

    Ok(HermesDecompilation {
        version: parsed.version,
        function_index: func.index,
        function_name: func.name,
        javascript: js,
        instructions,
    })
}

#[cfg(test)]
pub(crate) fn build_sample_hbc(func_name: &str, bytecode: &[u8], param_count: u32) -> Vec<u8> {
    let mut strings_bytes = Vec::new();
    let global_off = 0u32;
    strings_bytes.extend_from_slice(b"global");
    let fn_off = strings_bytes.len() as u32;
    strings_bytes.extend_from_slice(func_name.as_bytes());
    let log_off = strings_bytes.len() as u32;
    strings_bytes.extend_from_slice(b"Math");

    let fh_base = 128usize;
    let sk_base = fh_base + 16;
    let id_base = sk_base + 4;
    let ss_base = id_base;
    let ov_base = ss_base + 12; // 3 small strings
    let storage_base = ov_base;
    let bc_base = (storage_base + strings_bytes.len() + 3) & !3;
    let total_len = bc_base + bytecode.len();

    let mut buf = vec![0u8; total_len];
    buf[0..8].copy_from_slice(&HERMES_MAGIC.to_le_bytes());
    buf[8..12].copy_from_slice(&96u32.to_le_bytes()); // v96
    buf[32..36].copy_from_slice(&(total_len as u32).to_le_bytes());
    buf[36..40].copy_from_slice(&0u32.to_le_bytes()); // globalCodeIndex
    buf[40..44].copy_from_slice(&1u32.to_le_bytes()); // functionCount
    buf[44..48].copy_from_slice(&1u32.to_le_bytes()); // stringKindCount
    buf[48..52].copy_from_slice(&0u32.to_le_bytes()); // identifierCount
    buf[52..56].copy_from_slice(&3u32.to_le_bytes()); // stringCount
    buf[56..60].copy_from_slice(&0u32.to_le_bytes()); // overflowStringCount
    buf[60..64].copy_from_slice(&(strings_bytes.len() as u32).to_le_bytes());

    // FunctionHeader 0: name index 1 (`func_name`), paramCount, bytecodeOffset, bytecodeSize
    let w0 = (bc_base as u32 & 0x01ff_ffff) | ((param_count & 0x7f) << 25);
    let w1 = (bytecode.len() as u32 & 0x7fff) | (1u32 << 15);
    let w2 = 4u32 << 25;
    let w3 = 0x04u32 << 24; // strictMode = 1
    buf[fh_base..fh_base + 4].copy_from_slice(&w0.to_le_bytes());
    buf[fh_base + 4..fh_base + 8].copy_from_slice(&w1.to_le_bytes());
    buf[fh_base + 8..fh_base + 12].copy_from_slice(&w2.to_le_bytes());
    buf[fh_base + 12..fh_base + 16].copy_from_slice(&w3.to_le_bytes());

    // SmallStringTable entries: (isUTF16:1 | off:23 | len:8)
    let ss0 = (global_off << 1) | (6u32 << 24);
    let ss1 = (fn_off << 1) | ((func_name.len() as u32) << 24);
    let ss2 = (log_off << 1) | (4u32 << 24);
    buf[ss_base..ss_base + 4].copy_from_slice(&ss0.to_le_bytes());
    buf[ss_base + 4..ss_base + 8].copy_from_slice(&ss1.to_le_bytes());
    buf[ss_base + 8..ss_base + 12].copy_from_slice(&ss2.to_le_bytes());

    buf[storage_base..storage_base + strings_bytes.len()].copy_from_slice(&strings_bytes);
    buf[bc_base..bc_base + bytecode.len()].copy_from_slice(bytecode);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hermes_v96_decompile_branch_and_arithmetic() {
        // LoadParam r0, 1 (arg0)
        // LoadParam r1, 2 (arg1)
        // JLess +11, r0, r1  (if !(arg0 < arg1) i.e. arg0 >= arg1 -> return arg0 - arg1, else return arg1 + 10)
        //   Sub r2, r0, r1
        //   Ret r2
        //   (else target):
        //   LoadConstUInt8 r3, 10
        //   Add r2, r1, r3
        //   Ret r2
        let bc = vec![
            104, 0, 1, // LoadParam r0, 1 (off 0)
            104, 1, 2, // LoadParam r1, 2 (off 3)
            137, 8, 0,
            1, // JLess +8 -> off 6 + 8 = 14 (off 6, len 4 -> target else at off 14!)
            29, 2, 0, 1, // Sub r2, r0, r1 (off 10, len 4 -> next off 14!)
            92,
            2, // wait let's put Ret at off 14 and Jmp after? Or direct JLess -> else off 16!
        ];
        let _ = bc;
        let code = vec![
            104, 0, 1, // 0: LoadParam r0, 1
            104, 1, 2, // 3: LoadParam r1, 2
            137, 10, 0, 1, // 6: JLess +10 -> 16
            29, 2, 0, 1, // 10: Sub r2, r0, r1
            92, 2, // 14: Ret r2
            106, 3, 10, // 16: LoadConstUInt8 r3, 10
            22, 2, 1, 3, // 19: Add r2, r1, r3
            92, 2, // 23: Ret r2
        ];
        let hbc = build_sample_hbc("diffOrBoost", &code, 3);
        let dec = decompile(&hbc, Some(0)).unwrap();
        assert!(dec.javascript.contains("function diffOrBoost(arg0, arg1)"));
        assert!(dec.javascript.contains("if ((arg0 >= arg1)) {"));
        assert!(dec.javascript.contains("return (arg0 - arg1);"));
        assert!(dec.javascript.contains("return (arg1 + 10);"));
    }
}

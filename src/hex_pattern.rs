//! Clean-room declarative binary struct/pattern evaluator (`cuts hex-struct`).
//!
//! Inspired by declarative binary template UX without copying any copyleft code.
//! Evaluates JSON struct schemas (`u8`, `i8`, `u16*`, `i16*`, `u32*`, `i32*`,
//! `u64*`, `i64*`, `f32*`, `f64*`, `ascii[N]`, `cstr`, `utf16le[N]`, `bytes[N]`,
//! and bounded dynamic `count` referencing prior integer fields).
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_ELEMENTS: usize = 4_096;
const MAX_SCHEMA_FIELDS: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HexFieldSpec {
    pub name: String,
    pub ty: String,
    #[serde(default)]
    pub count: Option<Value>,
    #[serde(default)]
    pub expected_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HexStructSchema {
    pub name: String,
    #[serde(default)]
    pub endian: Option<String>,
    pub fields: Vec<HexFieldSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HexFieldValue {
    pub name: String,
    pub ty: String,
    pub offset: u64,
    pub size: usize,
    pub raw_hex: String,
    pub value: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic_ok: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HexEvalReport {
    pub status: &'static str,
    pub struct_name: String,
    pub base_offset: u64,
    pub total_bytes_read: usize,
    pub all_magic_ok: bool,
    pub fields: Vec<HexFieldValue>,
}

fn to_hex(bytes: &[u8]) -> String {
    let cap = bytes.len().min(64);
    let mut s = String::with_capacity(cap * 2);
    for b in &bytes[..cap] {
        s.push_str(&format!("{b:02x}"));
    }
    if bytes.len() > 64 {
        s.push_str("...");
    }
    s
}

fn resolve_count(spec: &Option<Value>, ints: &BTreeMap<String, u64>) -> Result<Option<usize>> {
    let Some(v) = spec else {
        return Ok(None);
    };
    let n = if let Some(u) = v.as_u64() {
        u
    } else if let Some(name) = v.as_str() {
        *ints
            .get(name)
            .with_context(|| format!("dynamic count references unknown integer field '{name}'"))?
    } else {
        bail!("unsupported count specification: {v}");
    };
    let c = usize::try_from(n).context("count overflow")?;
    ensure!(
        c <= MAX_ELEMENTS,
        "element count {c} exceeds limit {MAX_ELEMENTS}"
    );
    Ok(Some(c))
}

fn parse_bracket_len(ty: &str) -> Option<(&str, usize)> {
    let (base, rest) = ty.split_once('[')?;
    let num = rest.strip_suffix(']')?;
    let n = num.parse::<usize>().ok()?;
    Some((base, n))
}

pub fn eval_hex_struct_bytes(
    bytes: &[u8],
    schema: &HexStructSchema,
    base_offset: u64,
) -> Result<HexEvalReport> {
    ensure!(
        schema.fields.len() <= MAX_SCHEMA_FIELDS,
        "schema exceeds {MAX_SCHEMA_FIELDS} fields"
    );
    let default_be = schema
        .endian
        .as_deref()
        .is_some_and(|e| e.eq_ignore_ascii_case("be") || e.eq_ignore_ascii_case("big"));
    let mut cur = usize::try_from(base_offset).context("base offset overflow")?;
    ensure!(cur <= bytes.len(), "base offset 0x{base_offset:x} past EOF");
    let start_cur = cur;

    let mut ints: BTreeMap<String, u64> = BTreeMap::new();
    let mut fields_out = Vec::with_capacity(schema.fields.len());
    let mut all_magic_ok = true;

    for f in &schema.fields {
        let f_off = cur as u64;
        let ty_lc = f.ty.trim().to_ascii_lowercase();
        let (raw_end, value, as_u64): (usize, Value, Option<u64>) =
            if let Some((base, n)) = parse_bracket_len(&ty_lc) {
                ensure!(n <= MAX_ELEMENTS, "array length {n} exceeds {MAX_ELEMENTS}");
                match base {
                    "ascii" => {
                        let end = cur.checked_add(n).context("ascii field overflow")?;
                        ensure!(end <= bytes.len(), "ascii field '{}' truncated", f.name);
                        let txt = String::from_utf8_lossy(&bytes[cur..end])
                            .trim_end_matches('\0')
                            .to_owned();
                        (end, json!(txt), None)
                    }
                    "utf16le" => {
                        let byte_len = n.checked_mul(2).context("utf16le overflow")?;
                        let end = cur.checked_add(byte_len).context("utf16le overflow")?;
                        ensure!(end <= bytes.len(), "utf16le field '{}' truncated", f.name);
                        let units: Vec<u16> = bytes[cur..end]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        let txt = String::from_utf16_lossy(&units)
                            .trim_end_matches('\0')
                            .to_owned();
                        (end, json!(txt), None)
                    }
                    "bytes" => {
                        let end = cur.checked_add(n).context("bytes overflow")?;
                        ensure!(end <= bytes.len(), "bytes field '{}' truncated", f.name);
                        (end, json!(to_hex(&bytes[cur..end])), None)
                    }
                    other => bail!("unsupported bracketed field type '{other}'"),
                }
            } else if ty_lc == "cstr" {
                let max_scan = (bytes.len() - cur).min(MAX_ELEMENTS);
                let nul_rel = bytes[cur..cur + max_scan]
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(max_scan);
                let end = (cur + nul_rel + usize::from(bytes.get(cur + nul_rel) == Some(&0)))
                    .min(bytes.len());
                let txt = String::from_utf8_lossy(&bytes[cur..cur + nul_rel]).into_owned();
                (end, json!(txt), None)
            } else if let Some(count) = resolve_count(&f.count, &ints)? {
                let (elem_sz, is_be) = scalar_size_and_endian(&ty_lc, default_be)?;
                let mut arr = Vec::with_capacity(count);
                let mut p = cur;
                for _ in 0..count {
                    let next = p.checked_add(elem_sz).context("array overflow")?;
                    ensure!(next <= bytes.len(), "array field '{}' truncated", f.name);
                    let (v, _) = decode_scalar(&ty_lc, &bytes[p..next], is_be)?;
                    arr.push(v);
                    p = next;
                }
                (p, Value::Array(arr), None)
            } else {
                let (elem_sz, is_be) = scalar_size_and_endian(&ty_lc, default_be)?;
                let end = cur.checked_add(elem_sz).context("field overflow")?;
                ensure!(
                    end <= bytes.len(),
                    "field '{}' truncated at 0x{cur:x}",
                    f.name
                );
                let (v, u) = decode_scalar(&ty_lc, &bytes[cur..end], is_be)?;
                (end, v, u)
            };

        let raw = &bytes[cur..raw_end];
        let raw_hex = to_hex(raw);
        let magic_ok = f.expected_hex.as_ref().map(|exp| {
            let norm: String = exp
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .map(|c| c.to_ascii_lowercase())
                .collect();
            let got: String = raw.iter().map(|b| format!("{b:02x}")).collect();
            let ok = got == norm;
            if !ok {
                all_magic_ok = false;
            }
            ok
        });
        if let Some(u) = as_u64 {
            ints.insert(f.name.clone(), u);
        }
        fields_out.push(HexFieldValue {
            name: f.name.clone(),
            ty: f.ty.clone(),
            offset: f_off,
            size: raw_end - cur,
            raw_hex,
            value,
            magic_ok,
        });
        cur = raw_end;
    }

    Ok(HexEvalReport {
        status: if all_magic_ok {
            "complete"
        } else {
            "magic_mismatch"
        },
        struct_name: schema.name.clone(),
        base_offset,
        total_bytes_read: cur - start_cur,
        all_magic_ok,
        fields: fields_out,
    })
}

fn scalar_size_and_endian(ty_lc: &str, default_be: bool) -> Result<(usize, bool)> {
    let is_be = if ty_lc.ends_with("be") {
        true
    } else if ty_lc.ends_with("le") {
        false
    } else {
        default_be
    };
    let stem = ty_lc
        .strip_suffix("le")
        .or_else(|| ty_lc.strip_suffix("be"))
        .unwrap_or(ty_lc);
    let sz = match stem {
        "u8" | "i8" => 1,
        "u16" | "i16" => 2,
        "u32" | "i32" | "f32" => 4,
        "u64" | "i64" | "f64" => 8,
        _ => bail!("unsupported hex struct scalar type '{ty_lc}'"),
    };
    Ok((sz, is_be))
}

fn decode_scalar(ty_lc: &str, raw: &[u8], is_be: bool) -> Result<(Value, Option<u64>)> {
    let stem = ty_lc
        .strip_suffix("le")
        .or_else(|| ty_lc.strip_suffix("be"))
        .unwrap_or(ty_lc);
    Ok(match stem {
        "u8" => (json!(raw[0]), Some(u64::from(raw[0]))),
        "i8" => (json!(raw[0] as i8), None),
        "u16" => {
            let v = if is_be {
                u16::from_be_bytes([raw[0], raw[1]])
            } else {
                u16::from_le_bytes([raw[0], raw[1]])
            };
            (json!(v), Some(u64::from(v)))
        }
        "i16" => {
            let v = if is_be {
                i16::from_be_bytes([raw[0], raw[1]])
            } else {
                i16::from_le_bytes([raw[0], raw[1]])
            };
            (json!(v), None)
        }
        "u32" => {
            let arr: [u8; 4] = raw.try_into()?;
            let v = if is_be {
                u32::from_be_bytes(arr)
            } else {
                u32::from_le_bytes(arr)
            };
            (json!(v), Some(u64::from(v)))
        }
        "i32" => {
            let arr: [u8; 4] = raw.try_into()?;
            let v = if is_be {
                i32::from_be_bytes(arr)
            } else {
                i32::from_le_bytes(arr)
            };
            (json!(v), None)
        }
        "u64" => {
            let arr: [u8; 8] = raw.try_into()?;
            let v = if is_be {
                u64::from_be_bytes(arr)
            } else {
                u64::from_le_bytes(arr)
            };
            (json!(v), Some(v))
        }
        "i64" => {
            let arr: [u8; 8] = raw.try_into()?;
            let v = if is_be {
                i64::from_be_bytes(arr)
            } else {
                i64::from_le_bytes(arr)
            };
            (json!(v), None)
        }
        "f32" => {
            let arr: [u8; 4] = raw.try_into()?;
            let v = if is_be {
                f32::from_be_bytes(arr)
            } else {
                f32::from_le_bytes(arr)
            };
            (json!(v), None)
        }
        "f64" => {
            let arr: [u8; 8] = raw.try_into()?;
            let v = if is_be {
                f64::from_be_bytes(arr)
            } else {
                f64::from_le_bytes(arr)
            };
            (json!(v), None)
        }
        _ => bail!("unsupported scalar type '{ty_lc}'"),
    })
}

pub fn eval_hex_struct_path(
    bin_path: &Path,
    schema_path: &Path,
    base_offset: u64,
) -> Result<HexEvalReport> {
    let schema_bytes =
        fs::read(schema_path).with_context(|| format!("read schema {}", schema_path.display()))?;
    let schema: HexStructSchema = serde_json::from_slice(&schema_bytes)
        .with_context(|| format!("parse hex struct schema {}", schema_path.display()))?;
    let bin_bytes = fs::read(bin_path).with_context(|| format!("read {}", bin_path.display()))?;
    eval_hex_struct_bytes(&bin_bytes, &schema, base_offset)
}

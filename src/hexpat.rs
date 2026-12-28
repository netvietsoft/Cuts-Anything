//! Declarative Binary Pattern Engine (`.hexpat` DSL, Wave W10).
//!
//! Clean-room distillation of `ImHex`'s pattern language (`cuts hexpat <file> --pattern <spec>`):
//! parses C/ImHex-like `struct` definitions (`u8`, `u16`, `u32`, `u64`, `i8..i64`, `f32`, `f64`,
//! `char[N]`, `u8[N]`, `le`/`be` endianness, nested structs, `@ offset` placement directives)
//! and decodes arbitrary binary headers (`.dat`, `.bin`, `.pak`, `.pk2`, firmware blobs) into
//! structured JSON without writing custom Rust code.
//!
//! 100% pure safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

const MAX_HEXPAT_FILE_BYTES: usize = 128 * 1024 * 1024;
const MAX_ARRAY_LEN: usize = 65_536;
const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

#[derive(Debug, Clone)]
enum FieldType {
    U8,
    I8,
    U16(Endian),
    I16(Endian),
    U32(Endian),
    I32(Endian),
    U64(Endian),
    I64(Endian),
    F32(Endian),
    F64(Endian),
    Char,
    Struct(String),
}

#[derive(Debug, Clone)]
struct PatternField {
    ty: FieldType,
    name: String,
    array_len: Option<ArrayLen>,
}

#[derive(Debug, Clone)]
enum ArrayLen {
    Fixed(usize),
    FieldRef(String),
}

#[derive(Debug, Clone)]
struct Placement {
    struct_name: String,
    var_name: String,
    offset: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HexPatReport {
    pub status: &'static str,
    pub structs_defined: usize,
    pub placements_evaluated: usize,
    pub bytes_consumed: usize,
    pub decoded: Value,
}

fn parse_prim_type(raw: &str, default_endian: Endian) -> FieldType {
    let (endian, base) = if let Some(r) = raw.strip_prefix("be ") {
        (Endian::Big, r.trim())
    } else if let Some(r) = raw.strip_prefix("le ") {
        (Endian::Little, r.trim())
    } else {
        (default_endian, raw.trim())
    };
    match base {
        "u8" | "uint8_t" | "byte" => FieldType::U8,
        "s8" | "i8" | "int8_t" => FieldType::I8,
        "u16" | "uint16_t" => FieldType::U16(endian),
        "s16" | "i16" | "int16_t" => FieldType::I16(endian),
        "u32" | "uint32_t" => FieldType::U32(endian),
        "s32" | "i32" | "int32_t" => FieldType::I32(endian),
        "u64" | "uint64_t" => FieldType::U64(endian),
        "s64" | "i64" | "int64_t" => FieldType::I64(endian),
        "float" | "f32" => FieldType::F32(endian),
        "double" | "f64" => FieldType::F64(endian),
        "char" => FieldType::Char,
        other => FieldType::Struct(other.to_owned()),
    }
}

fn parse_usize_lit(s: &str) -> Option<usize> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        usize::from_str_radix(h, 16).ok()
    } else {
        t.parse::<usize>().ok()
    }
}

fn parse_hexpat_spec(spec: &str) -> Result<(BTreeMap<String, Vec<PatternField>>, Vec<Placement>)> {
    let mut structs: BTreeMap<String, Vec<PatternField>> = BTreeMap::new();
    let mut placements = Vec::new();
    let mut default_endian = Endian::Little;

    let mut cur_struct: Option<String> = None;
    let mut cur_fields: Vec<PatternField> = Vec::new();

    // Normalize inline single-line specs (`struct Foo { u16 a; u16 b; } @ 0x0;`) into lines.
    let expanded = spec
        .replace('{', "{\n")
        .replace(';', ";\n")
        .replace('}', "\n}");

    for raw_line in expanded.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("#pragma endian big") {
            default_endian = Endian::Big;
            continue;
        }
        if line.starts_with("#pragma endian little") {
            default_endian = Endian::Little;
            continue;
        }
        if let Some(rest) = line.strip_prefix("struct ") {
            let name = rest.trim_end_matches('{').trim().to_owned();
            ensure!(!name.is_empty(), "empty struct name in hexpat spec");
            cur_struct = Some(name);
            cur_fields.clear();
            continue;
        }
        if cur_struct.is_some() {
            if line.starts_with('}') {
                if let Some(sn) = cur_struct.take() {
                    structs.insert(sn.clone(), std::mem::take(&mut cur_fields));
                    // Support inline placement right after struct close: `} @ 0x0;`
                    let after = line[1..].trim().trim_end_matches(';').trim();
                    if let Some(off_s) = after.strip_prefix('@')
                        && let Some(off) = parse_usize_lit(off_s.trim())
                    {
                        placements.push(Placement {
                            struct_name: sn.clone(),
                            var_name: sn.to_ascii_lowercase(),
                            offset: off,
                        });
                    }
                }
                continue;
            }
            let stmt = line.trim_end_matches(';').trim();
            if stmt.is_empty() {
                continue;
            }
            // Split `<type> <name>[<len>]`
            let (ty_part, name_part) = stmt
                .rsplit_once(' ')
                .with_context(|| format!("invalid hexpat field declaration: '{stmt}'"))?;
            let (name, array_len) = if let Some(b_start) = name_part.find('[')
                && let Some(b_end) = name_part.rfind(']')
            {
                let nm = name_part[..b_start].trim().to_owned();
                let len_s = name_part[b_start + 1..b_end].trim();
                let al = if let Some(n) = parse_usize_lit(len_s) {
                    ArrayLen::Fixed(n)
                } else {
                    ArrayLen::FieldRef(len_s.to_owned())
                };
                (nm, Some(al))
            } else {
                (name_part.trim().to_owned(), None)
            };
            cur_fields.push(PatternField {
                ty: parse_prim_type(ty_part.trim(), default_endian),
                name,
                array_len,
            });
            continue;
        }
        // Top-level placement: `Header hdr @ 0x00;`
        let stmt = line.trim_end_matches(';').trim();
        if let Some((decl, off_s)) = stmt.split_once('@') {
            let parts: Vec<&str> = decl.split_whitespace().collect();
            if parts.len() >= 2 {
                let offset = parse_usize_lit(off_s).unwrap_or(0);
                placements.push(Placement {
                    struct_name: parts[0].to_owned(),
                    var_name: parts[1].to_owned(),
                    offset,
                });
            }
        }
    }

    if placements.is_empty() && let Some(first_name) = structs.keys().next().cloned() {
        placements.push(Placement {
            struct_name: first_name.clone(),
            var_name: first_name.to_ascii_lowercase(),
            offset: 0,
        });
    }
    Ok((structs, placements))
}

fn eval_struct(
    bytes: &[u8],
    pos: &mut usize,
    struct_name: &str,
    structs: &BTreeMap<String, Vec<PatternField>>,
    depth: usize,
) -> Result<Value> {
    ensure!(depth <= MAX_DEPTH, "hexpat struct recursion depth exceeded");
    let fields = structs
        .get(struct_name)
        .with_context(|| format!("unknown hexpat struct '{struct_name}'"))?;
    let mut map = Map::new();
    let mut scalar_env: BTreeMap<String, usize> = BTreeMap::new();

    for f in fields {
        if let Some(ref al) = f.array_len {
            let count = match al {
                ArrayLen::Fixed(n) => (*n).min(MAX_ARRAY_LEN),
                ArrayLen::FieldRef(ref_nm) => scalar_env
                    .get(ref_nm)
                    .copied()
                    .unwrap_or(0)
                    .min(MAX_ARRAY_LEN),
            };
            match &f.ty {
                FieldType::Char => {
                    let end = pos.saturating_add(count).min(bytes.len());
                    let slice = &bytes[*pos..end];
                    *pos = end;
                    let trimmed = slice.split(|&b| b == 0).next().unwrap_or(slice);
                    map.insert(
                        f.name.clone(),
                        Value::String(String::from_utf8_lossy(trimmed).into_owned()),
                    );
                }
                FieldType::U8 => {
                    let end = pos.saturating_add(count).min(bytes.len());
                    let slice = &bytes[*pos..end];
                    *pos = end;
                    let hex: String = slice.iter().take(64).map(|b| format!("{b:02x}")).collect();
                    map.insert(
                        f.name.clone(),
                        json!({"len": slice.len(), "hex_preview": hex}),
                    );
                }
                _ => {
                    let mut arr = Vec::with_capacity(count.min(256));
                    for _ in 0..count.min(256) {
                        arr.push(eval_single(bytes, pos, &f.ty, structs, depth + 1)?);
                    }
                    map.insert(f.name.clone(), Value::Array(arr));
                }
            }
        } else {
            let v = eval_single(bytes, pos, &f.ty, structs, depth + 1)?;
            if let Some(u) = v.as_u64() {
                scalar_env.insert(f.name.clone(), u as usize);
            }
            map.insert(f.name.clone(), v);
        }
    }
    Ok(Value::Object(map))
}

fn hexpat_take<'a>(b: &'a [u8], p: &mut usize, n: usize) -> Result<&'a [u8]> {
    let end = p.checked_add(n).context("hexpat offset overflow")?;
    let s = b
        .get(*p..end)
        .with_context(|| format!("hexpat EOF at 0x{:x} (needed {n}B)", *p))?;
    *p = end;
    Ok(s)
}

fn eval_single(
    bytes: &[u8],
    pos: &mut usize,
    ty: &FieldType,
    structs: &BTreeMap<String, Vec<PatternField>>,
    depth: usize,
) -> Result<Value> {
    let take = hexpat_take;
    match ty {
        FieldType::U8 => Ok(json!(take(bytes, pos, 1)?[0])),
        FieldType::I8 => Ok(json!(take(bytes, pos, 1)?[0] as i8)),
        FieldType::Char => Ok(json!((take(bytes, pos, 1)?[0] as char).to_string())),
        FieldType::U16(Endian::Little) => {
            let s = take(bytes, pos, 2)?;
            Ok(json!(u16::from_le_bytes([s[0], s[1]])))
        }
        FieldType::U16(Endian::Big) => {
            let s = take(bytes, pos, 2)?;
            Ok(json!(u16::from_be_bytes([s[0], s[1]])))
        }
        FieldType::I16(Endian::Little) => {
            let s = take(bytes, pos, 2)?;
            Ok(json!(i16::from_le_bytes([s[0], s[1]])))
        }
        FieldType::I16(Endian::Big) => {
            let s = take(bytes, pos, 2)?;
            Ok(json!(i16::from_be_bytes([s[0], s[1]])))
        }
        FieldType::U32(Endian::Little) => {
            let s = take(bytes, pos, 4)?;
            Ok(json!(u32::from_le_bytes([s[0], s[1], s[2], s[3]])))
        }
        FieldType::U32(Endian::Big) => {
            let s = take(bytes, pos, 4)?;
            Ok(json!(u32::from_be_bytes([s[0], s[1], s[2], s[3]])))
        }
        FieldType::I32(Endian::Little) => {
            let s = take(bytes, pos, 4)?;
            Ok(json!(i32::from_le_bytes([s[0], s[1], s[2], s[3]])))
        }
        FieldType::I32(Endian::Big) => {
            let s = take(bytes, pos, 4)?;
            Ok(json!(i32::from_be_bytes([s[0], s[1], s[2], s[3]])))
        }
        FieldType::U64(Endian::Little) => {
            let s = take(bytes, pos, 8)?;
            Ok(json!(u64::from_le_bytes(s.try_into().unwrap())))
        }
        FieldType::U64(Endian::Big) => {
            let s = take(bytes, pos, 8)?;
            Ok(json!(u64::from_be_bytes(s.try_into().unwrap())))
        }
        FieldType::I64(Endian::Little) => {
            let s = take(bytes, pos, 8)?;
            Ok(json!(i64::from_le_bytes(s.try_into().unwrap())))
        }
        FieldType::I64(Endian::Big) => {
            let s = take(bytes, pos, 8)?;
            Ok(json!(i64::from_be_bytes(s.try_into().unwrap())))
        }
        FieldType::F32(e) => {
            let s = take(bytes, pos, 4)?;
            let v = if *e == Endian::Little {
                f32::from_le_bytes(s.try_into().unwrap())
            } else {
                f32::from_be_bytes(s.try_into().unwrap())
            };
            Ok(json!(v))
        }
        FieldType::F64(e) => {
            let s = take(bytes, pos, 8)?;
            let v = if *e == Endian::Little {
                f64::from_le_bytes(s.try_into().unwrap())
            } else {
                f64::from_be_bytes(s.try_into().unwrap())
            };
            Ok(json!(v))
        }
        FieldType::Struct(name) => eval_struct(bytes, pos, name, structs, depth + 1),
    }
}

pub fn evaluate_hexpat_bytes(bytes: &[u8], pattern_spec: &str) -> Result<HexPatReport> {
    ensure!(
        bytes.len() <= MAX_HEXPAT_FILE_BYTES,
        "binary input exceeds hexpat 128 MiB limit"
    );
    let (structs, placements) = parse_hexpat_spec(pattern_spec)?;
    if structs.is_empty() {
        bail!("hexpat pattern defined 0 structs");
    }
    let mut root = Map::new();
    let mut max_end = 0usize;
    for pl in &placements {
        let mut pos = pl.offset;
        let val = eval_struct(bytes, &mut pos, &pl.struct_name, &structs, 0)?;
        max_end = max_end.max(pos);
        root.insert(pl.var_name.clone(), val);
    }
    Ok(HexPatReport {
        status: "ok",
        structs_defined: structs.len(),
        placements_evaluated: placements.len(),
        bytes_consumed: max_end,
        decoded: Value::Object(root),
    })
}

pub fn evaluate_hexpat_path(binary_path: &Path, pattern_or_path: &str) -> Result<HexPatReport> {
    let bytes = fs::read(binary_path)
        .with_context(|| format!("reading binary {}", binary_path.display()))?;
    let spec = if Path::new(pattern_or_path).is_file() {
        fs::read_to_string(pattern_or_path)
            .with_context(|| format!("reading hexpat spec {pattern_or_path}"))?
    } else {
        pattern_or_path.to_owned()
    };
    evaluate_hexpat_bytes(&bytes, &spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_custom_binary_header_with_dynamic_array_length() {
        let mut data = Vec::new();
        data.extend_from_slice(b"PAK5");
        data.extend_from_slice(&5u32.to_le_bytes());
        data.extend_from_slice(&2u16.to_le_bytes());
        data.extend_from_slice(&100u32.to_le_bytes());
        data.extend_from_slice(&200u32.to_le_bytes());

        let spec = r#"
struct PakHdr {
    char magic[4];
    u32 version;
    u16 count;
    u32 offsets[count];
};
PakHdr hdr @ 0x00;
"#;
        let rep = evaluate_hexpat_bytes(&data, spec).unwrap();
        assert_eq!(rep.decoded["hdr"]["magic"], "PAK5");
        assert_eq!(rep.decoded["hdr"]["version"], 5);
        assert_eq!(rep.decoded["hdr"]["offsets"], json!([100, 200]));
    }
}

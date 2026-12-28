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
struct EnumDef {
    backing: FieldType,
    variants: BTreeMap<u64, String>,
}

#[derive(Debug, Clone)]
struct BitfieldDef {
    fields: Vec<(String, u32)>,
}

#[derive(Debug, Clone)]
enum StructStmt {
    Field(PatternField),
    Conditional {
        cond: String,
        then_stmts: Vec<StructStmt>,
        else_stmts: Vec<StructStmt>,
    },
}

#[derive(Debug, Clone)]
struct PatternField {
    ty: FieldType,
    name: String,
    array_len: Option<String>,
}

#[derive(Debug, Clone)]
struct Placement {
    struct_name: String,
    var_name: String,
    offset_expr: String,
}

#[derive(Debug, Clone, Default)]
struct ParsedSchema {
    structs: BTreeMap<String, Vec<StructStmt>>,
    unions: BTreeMap<String, Vec<PatternField>>,
    enums: BTreeMap<String, EnumDef>,
    bitfields: BTreeMap<String, BitfieldDef>,
    placements: Vec<Placement>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HexPatReport {
    pub status: &'static str,
    pub structs_defined: usize,
    pub placements_evaluated: usize,
    pub bytes_consumed: usize,
    pub decoded: Value,
}

/// Return the list of built-in declarative `.hexpat` templates shipped with Cuts.
pub fn builtin_hexpat_names() -> &'static [&'static str] {
    &[
        "esp_image",
        "cbin_font",
        "dynamixel_pkt",
        "pe_dos",
        "elf32",
        "tflite_hdr",
    ]
}

/// Look up a built-in `.hexpat` template by name (e.g. `esp_image`, `cbin_font`, `dynamixel_pkt`).
pub fn builtin_hexpat_template(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "esp_image" => Some(
            r#"
enum EspChipId : u16 {
    ESP32 = 0x0000,
    ESP32_S2 = 0x0002,
    ESP32_C3 = 0x0005,
    ESP32_S3 = 0x0009,
    ESP32_C2 = 0x000C,
    ESP32_C6 = 0x000D,
    ESP32_H2 = 0x0010,
    ESP32_P4 = 0x0012,
    ESP32_C5 = 0x0017,
    ESP32_S31 = 0x0020
};
struct EspImageHdr {
    u8 magic;
    u8 segment_count;
    u8 spi_mode;
    u8 spi_speed_size;
    u32 entry_addr;
    u8 wp_pin;
    u8 spi_pin_drv[3];
    EspChipId chip_id;
    u8 min_chip_rev;
    u16 min_chip_rev_full;
    u16 max_chip_rev_full;
    u8 reserved[4];
    u8 hash_appended;
};
EspImageHdr esp_image @ 0x00;
"#,
        ),
        "cbin_font" => Some(
            r#"
struct CbinFontHdr {
    u32 fn_ptrs[3];
    i32 line_height;
    i32 base_line;
    u8 subpx;
    i8 underline_pos;
    i8 underline_thickness;
    u8 pad0;
    u32 dsc_offset;
    u32 fallback_and_user[2];
    u32 bitmap_rel;
    u32 glyph_dsc_rel;
    u32 cmaps_rel;
    u32 kern_dsc_rel;
    u16 kern_scale;
    u16 bitfields;
};
CbinFontHdr cbin_font @ 0x00;
"#,
        ),
        "dynamixel_pkt" => Some(
            r#"
enum DxlInstruction : u8 {
    PING = 0x01,
    READ = 0x02,
    WRITE = 0x03,
    REG_WRITE = 0x04,
    ACTION = 0x05,
    SYNC_READ = 0x82,
    SYNC_WRITE = 0x83,
    STATUS = 0x55
};
struct Dynamixel2Pkt {
    u8 hdr0;
    u8 hdr1;
    u8 hdr2;
    u8 reserved;
    u8 servo_id;
    u16 length;
    DxlInstruction instruction;
    u8 params[length - 3];
    u16 crc16;
};
Dynamixel2Pkt packet @ 0x00;
"#,
        ),
        "pe_dos" => Some(
            r#"
struct PeDosHdr {
    char e_magic[2];
    u16 e_cblp;
    u16 e_cp;
    u16 e_crlc;
    u16 e_cparhdr;
    u16 e_minalloc;
    u16 e_maxalloc;
    u16 e_ss;
    u16 e_sp;
    u16 e_csum;
    u16 e_ip;
    u16 e_cs;
    u16 e_lfarlc;
    u16 e_ovno;
    u16 e_res[4];
    u16 e_oemid;
    u16 e_oeminfo;
    u16 e_res2[10];
    u32 e_lfanew;
};
PeDosHdr dos @ 0x00;
"#,
        ),
        "elf32" => Some(
            r#"
enum ElfMachine : u16 {
    X86 = 3,
    ARM = 40,
    XTENSA = 94,
    RISCV = 243
};
struct Elf32Hdr {
    u8 ei_magic[4];
    u8 ei_class;
    u8 ei_data;
    u8 ei_version;
    u8 ei_osabi;
    u8 ei_pad[8];
    u16 e_type;
    ElfMachine e_machine;
    u32 e_version;
    u32 e_entry;
    u32 e_phoff;
    u32 e_shoff;
    u32 e_flags;
    u16 e_ehsize;
};
Elf32Hdr elf32 @ 0x00;
"#,
        ),
        "tflite_hdr" => Some(
            r#"
struct TfliteHdr {
    u32 root_table_offset;
    char file_identifier[4];
};
TfliteHdr tflite @ 0x00;
"#,
        ),
        _ => None,
    }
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

fn parse_u64_lit(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else if let Some(b) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        u64::from_str_radix(b, 2).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

/// Evaluate a safe integer arithmetic expression (`+`, `-`, `*`, `/`, `&`, `|`, `<<`, `>>`, parens, field refs).
fn eval_int_expr(expr: &str, env: &BTreeMap<String, u64>) -> Option<u64> {
    let t = expr.trim();
    if let Some(v) = parse_u64_lit(t) {
        return Some(v);
    }
    if let Some(&v) = env.get(t) {
        return Some(v);
    }
    // Strip outer parens
    if t.starts_with('(') && t.ends_with(')') {
        let mut depth = 0i32;
        let mut wraps = true;
        for (idx, b) in t.bytes().enumerate() {
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth -= 1;
                if depth == 0 && idx + 1 < t.len() {
                    wraps = false;
                    break;
                }
            }
        }
        if wraps && depth == 0 {
            return eval_int_expr(&t[1..t.len() - 1], env);
        }
    }
    // Split on lowest-precedence operator outside parentheses (right-to-left for left-assoc).
    for ops in [
        &["|", "&"][..],
        &["<<", ">>"][..],
        &["+", "-"][..],
        &["*", "/"][..],
    ] {
        let mut depth = 0i32;
        let bytes = t.as_bytes();
        let mut i = bytes.len();
        while i > 0 {
            i -= 1;
            if bytes[i] == b')' {
                depth += 1;
            } else if bytes[i] == b'(' {
                depth -= 1;
            } else if depth == 0 {
                for &op in ops {
                    let olen = op.len();
                    if i + olen <= bytes.len()
                        && &t[i..i + olen] == op
                        && i > 0
                    {
                        let l = eval_int_expr(&t[..i], env)?;
                        let r = eval_int_expr(&t[i + olen..], env)?;
                        return match op {
                            "+" => Some(l.saturating_add(r)),
                            "-" => Some(l.saturating_sub(r)),
                            "*" => Some(l.saturating_mul(r)),
                            "/" => (r != 0).then_some(l / r),
                            "&" => Some(l & r),
                            "|" => Some(l | r),
                            "<<" => Some(l.wrapping_shl(r as u32)),
                            ">>" => Some(l.wrapping_shr(r as u32)),
                            _ => None,
                        };
                    }
                }
            }
        }
    }
    None
}

fn eval_cond_expr(cond: &str, env: &BTreeMap<String, u64>) -> bool {
    let t = cond.trim();
    for op in ["==", "!=", "<=", ">=", "<", ">"] {
        if let Some((l, r)) = t.split_once(op)
            && let (Some(lv), Some(rv)) = (eval_int_expr(l, env), eval_int_expr(r, env))
        {
            return match op {
                "==" => lv == rv,
                "!=" => lv != rv,
                "<=" => lv <= rv,
                ">=" => lv >= rv,
                "<" => lv < rv,
                ">" => lv > rv,
                _ => false,
            };
        }
    }
    eval_int_expr(t, env).is_some_and(|v| v != 0)
}

fn parse_field_decl(stmt: &str, default_endian: Endian) -> Result<PatternField> {
    let (head, array_len) = if let Some(b_start) = stmt.find('[')
        && let Some(b_end) = stmt.rfind(']')
        && b_end > b_start
    {
        (
            stmt[..b_start].trim(),
            Some(stmt[b_start + 1..b_end].trim().to_owned()),
        )
    } else {
        (stmt.trim(), None)
    };
    let (ty_part, name_part) = head
        .rsplit_once(' ')
        .with_context(|| format!("invalid hexpat field declaration: '{stmt}'"))?;
    Ok(PatternField {
        ty: parse_prim_type(ty_part.trim(), default_endian),
        name: name_part.trim().to_owned(),
        array_len,
    })
}

fn parse_struct_body(
    lines: &[&str],
    idx: &mut usize,
    default_endian: Endian,
) -> Result<Vec<StructStmt>> {
    let mut stmts = Vec::new();
    while *idx < lines.len() {
        let line = lines[*idx];
        if line.starts_with('}') {
            break;
        }
        if let Some(rest) = line.strip_prefix("if")
            && rest.trim_start().starts_with('(')
        {
            let paren_open = rest.find('(').unwrap();
            let paren_close = rest
                .rfind(')')
                .context("unclosed if(...) condition in hexpat")?;
            let cond = rest[paren_open + 1..paren_close].trim().to_owned();
            *idx += 1;
            let then_stmts = parse_struct_body(lines, idx, default_endian)?;
            // Consume closing `}` of `then` block
            if *idx < lines.len() && lines[*idx].starts_with('}') {
                let after = lines[*idx][1..].trim();
                *idx += 1;
                let mut else_stmts = Vec::new();
                if after.starts_with("else") {
                    else_stmts = parse_struct_body(lines, idx, default_endian)?;
                    if *idx < lines.len() && lines[*idx].starts_with('}') {
                        *idx += 1;
                    }
                } else if *idx < lines.len() && lines[*idx].starts_with("else") {
                    *idx += 1;
                    else_stmts = parse_struct_body(lines, idx, default_endian)?;
                    if *idx < lines.len() && lines[*idx].starts_with('}') {
                        *idx += 1;
                    }
                }
                stmts.push(StructStmt::Conditional {
                    cond,
                    then_stmts,
                    else_stmts,
                });
                continue;
            }
        }
        let stmt = line.trim_end_matches(';').trim();
        if !stmt.is_empty() {
            stmts.push(StructStmt::Field(parse_field_decl(stmt, default_endian)?));
        }
        *idx += 1;
    }
    Ok(stmts)
}

fn parse_hexpat_spec(spec: &str) -> Result<ParsedSchema> {
    let mut schema = ParsedSchema::default();
    let mut default_endian = Endian::Little;

    // Normalize inline single-line specs (`struct Foo { u16 a; u16 b; } @ 0x0;`) into lines.
    let expanded = spec
        .replace('{', "{\n")
        .replace(';', ";\n")
        .replace('}', "\n}");
    let lines: Vec<&str> = expanded
        .lines()
        .map(|raw| raw.split("//").next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .collect();

    let mut idx = 0usize;
    while idx < lines.len() {
        let line = lines[idx];
        if line.starts_with("#pragma endian big") {
            default_endian = Endian::Big;
            idx += 1;
            continue;
        }
        if line.starts_with("#pragma endian little") {
            default_endian = Endian::Little;
            idx += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix("enum ") {
            let hdr = rest.trim_end_matches('{').trim();
            let (name, backing_s) = hdr.split_once(':').unwrap_or((hdr, "u32"));
            let name = name.trim().to_owned();
            let backing = parse_prim_type(backing_s.trim(), default_endian);
            idx += 1;
            let mut variants = BTreeMap::new();
            let mut next_val = 0u64;
            while idx < lines.len() && !lines[idx].starts_with('}') {
                for item in lines[idx].split(',') {
                    let it = item.trim().trim_end_matches(';').trim();
                    if it.is_empty() {
                        continue;
                    }
                    if let Some((vname, val_s)) = it.split_once('=') {
                        if let Some(v) = parse_u64_lit(val_s.trim()) {
                            variants.insert(v, vname.trim().to_owned());
                            next_val = v.saturating_add(1);
                        }
                    } else {
                        variants.insert(next_val, it.to_owned());
                        next_val = next_val.saturating_add(1);
                    }
                }
                idx += 1;
            }
            if idx < lines.len() {
                idx += 1;
            }
            schema.enums.insert(name, EnumDef { backing, variants });
            continue;
        }
        if let Some(rest) = line.strip_prefix("bitfield ") {
            let name = rest.trim_end_matches('{').trim().to_owned();
            idx += 1;
            let mut fields = Vec::new();
            while idx < lines.len() && !lines[idx].starts_with('}') {
                let stmt = lines[idx].trim_end_matches(';').trim();
                if let Some((fname, bits_s)) = stmt.split_once(':')
                    && let Some(bits) = parse_u64_lit(bits_s.trim())
                {
                    fields.push((fname.trim().to_owned(), (bits as u32).clamp(1, 64)));
                }
                idx += 1;
            }
            if idx < lines.len() {
                idx += 1;
            }
            schema.bitfields.insert(name, BitfieldDef { fields });
            continue;
        }
        if let Some(rest) = line.strip_prefix("union ") {
            let name = rest.trim_end_matches('{').trim().to_owned();
            idx += 1;
            let mut fields = Vec::new();
            while idx < lines.len() && !lines[idx].starts_with('}') {
                let stmt = lines[idx].trim_end_matches(';').trim();
                if !stmt.is_empty() {
                    fields.push(parse_field_decl(stmt, default_endian)?);
                }
                idx += 1;
            }
            if idx < lines.len() {
                idx += 1;
            }
            schema.unions.insert(name, fields);
            continue;
        }
        if let Some(rest) = line.strip_prefix("struct ") {
            let name = rest.trim_end_matches('{').trim().to_owned();
            ensure!(!name.is_empty(), "empty struct name in hexpat spec");
            idx += 1;
            let body = parse_struct_body(&lines, &mut idx, default_endian)?;
            let mut inline_off: Option<String> = None;
            if idx < lines.len() && lines[idx].starts_with('}') {
                let after = lines[idx][1..].trim().trim_end_matches(';').trim();
                if let Some(off_s) = after.strip_prefix('@') {
                    inline_off = Some(off_s.trim().to_owned());
                }
                idx += 1;
            }
            schema.structs.insert(name.clone(), body);
            if let Some(off_expr) = inline_off {
                schema.placements.push(Placement {
                    struct_name: name.clone(),
                    var_name: name.to_ascii_lowercase(),
                    offset_expr: off_expr,
                });
            }
            continue;
        }
        // Top-level placement: `Header hdr @ 0x00;`
        let stmt = line.trim_end_matches(';').trim();
        if let Some((decl, off_s)) = stmt.split_once('@') {
            let parts: Vec<&str> = decl.split_whitespace().collect();
            if parts.len() >= 2 {
                schema.placements.push(Placement {
                    struct_name: parts[0].to_owned(),
                    var_name: parts[1].to_owned(),
                    offset_expr: off_s.trim().to_owned(),
                });
            }
        }
        idx += 1;
    }

    if schema.placements.is_empty()
        && let Some(first_name) = schema.structs.keys().next().cloned()
    {
        schema.placements.push(Placement {
            struct_name: first_name.clone(),
            var_name: first_name.to_ascii_lowercase(),
            offset_expr: "0".to_owned(),
        });
    }
    Ok(schema)
}

fn eval_stmts(
    bytes: &[u8],
    pos: &mut usize,
    stmts: &[StructStmt],
    schema: &ParsedSchema,
    map: &mut Map<String, Value>,
    scalar_env: &mut BTreeMap<String, u64>,
    depth: usize,
) -> Result<()> {
    for stmt in stmts {
        match stmt {
            StructStmt::Field(f) => {
                if let Some(ref expr_s) = f.array_len {
                    let count = (eval_int_expr(expr_s, scalar_env).unwrap_or(0) as usize)
                        .min(MAX_ARRAY_LEN);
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
                            let hex: String =
                                slice.iter().take(64).map(|b| format!("{b:02x}")).collect();
                            map.insert(
                                f.name.clone(),
                                json!({"len": slice.len(), "hex_preview": hex}),
                            );
                        }
                        _ => {
                            let mut arr = Vec::with_capacity(count.min(256));
                            for _ in 0..count.min(256) {
                                arr.push(eval_single(bytes, pos, &f.ty, schema, depth + 1)?);
                            }
                            map.insert(f.name.clone(), Value::Array(arr));
                        }
                    }
                } else {
                    let v = eval_single(bytes, pos, &f.ty, schema, depth + 1)?;
                    if let Some(u) = v.as_u64() {
                        scalar_env.insert(f.name.clone(), u);
                    } else if let Some(u) = v.get("value").and_then(Value::as_u64) {
                        scalar_env.insert(f.name.clone(), u);
                    }
                    map.insert(f.name.clone(), v);
                }
            }
            StructStmt::Conditional {
                cond,
                then_stmts,
                else_stmts,
            } => {
                let branch = if eval_cond_expr(cond, scalar_env) {
                    then_stmts
                } else {
                    else_stmts
                };
                eval_stmts(bytes, pos, branch, schema, map, scalar_env, depth)?;
            }
        }
    }
    Ok(())
}

fn eval_struct(
    bytes: &[u8],
    pos: &mut usize,
    struct_name: &str,
    schema: &ParsedSchema,
    depth: usize,
) -> Result<Value> {
    ensure!(depth <= MAX_DEPTH, "hexpat struct recursion depth exceeded");
    if let Some(edef) = schema.enums.get(struct_name) {
        let raw = eval_single(bytes, pos, &edef.backing, schema, depth + 1)?;
        let v = raw.as_u64().unwrap_or(0);
        let label = edef
            .variants
            .get(&v)
            .cloned()
            .unwrap_or_else(|| format!("UNKNOWN_0x{v:x}"));
        return Ok(json!({"variant": label, "value": v}));
    }
    if let Some(bdef) = schema.bitfields.get(struct_name) {
        let total_bits: u32 = bdef.fields.iter().map(|(_, w)| *w).sum();
        let nbytes = (total_bits as usize).div_ceil(8).clamp(1, 8);
        let raw_slice = hexpat_take(bytes, pos, nbytes)?;
        let mut word = 0u64;
        for (i, &b) in raw_slice.iter().enumerate() {
            word |= u64::from(b) << (i * 8);
        }
        let mut bit_off = 0u32;
        let mut map = Map::new();
        for (fname, width) in &bdef.fields {
            let mask = if *width >= 64 {
                u64::MAX
            } else {
                (1u64 << *width) - 1
            };
            let val = (word >> bit_off) & mask;
            map.insert(fname.clone(), json!(val));
            bit_off = bit_off.saturating_add(*width);
        }
        return Ok(Value::Object(map));
    }
    if let Some(ufields) = schema.unions.get(struct_name) {
        let start = *pos;
        let mut max_end = start;
        let mut map = Map::new();
        for f in ufields {
            let mut local_pos = start;
            let val = eval_single(bytes, &mut local_pos, &f.ty, schema, depth + 1)?;
            max_end = max_end.max(local_pos);
            map.insert(f.name.clone(), val);
        }
        *pos = max_end;
        return Ok(Value::Object(map));
    }
    let stmts = schema
        .structs
        .get(struct_name)
        .with_context(|| format!("unknown hexpat struct '{struct_name}'"))?;
    let mut map = Map::new();
    let mut scalar_env: BTreeMap<String, u64> = BTreeMap::new();
    eval_stmts(bytes, pos, stmts, schema, &mut map, &mut scalar_env, depth)?;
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
    schema: &ParsedSchema,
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
        FieldType::Struct(name) => eval_struct(bytes, pos, name, schema, depth + 1),
    }
}

pub fn evaluate_hexpat_bytes(bytes: &[u8], pattern_spec: &str) -> Result<HexPatReport> {
    ensure!(
        bytes.len() <= MAX_HEXPAT_FILE_BYTES,
        "binary input exceeds hexpat 128 MiB limit"
    );
    let schema = parse_hexpat_spec(pattern_spec)?;
    if schema.structs.is_empty() && schema.unions.is_empty() && schema.bitfields.is_empty() {
        bail!("hexpat pattern defined 0 structs/unions/bitfields");
    }
    let mut root = Map::new();
    let mut max_end = 0usize;
    let empty_env = BTreeMap::new();
    for pl in &schema.placements {
        let mut pos = eval_int_expr(&pl.offset_expr, &empty_env).unwrap_or(0) as usize;
        let val = eval_struct(bytes, &mut pos, &pl.struct_name, &schema, 0)?;
        max_end = max_end.max(pos);
        root.insert(pl.var_name.clone(), val);
    }
    Ok(HexPatReport {
        status: "ok",
        structs_defined: schema.structs.len()
            + schema.enums.len()
            + schema.bitfields.len()
            + schema.unions.len(),
        placements_evaluated: schema.placements.len(),
        bytes_consumed: max_end,
        decoded: Value::Object(root),
    })
}

pub fn evaluate_hexpat_path(binary_path: &Path, pattern_or_path: &str) -> Result<HexPatReport> {
    let bytes = fs::read(binary_path)
        .with_context(|| format!("reading binary {}", binary_path.display()))?;
    let spec = if let Some(tpl) = builtin_hexpat_template(pattern_or_path) {
        tpl.to_owned()
    } else if Path::new(pattern_or_path).is_file() {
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

//! Wave 3 Multi-Engine Game Script, Vector & Container Decoders:
//! - Godot `.gdc` (`GDSC` v11..=14 Godot 3.x & v100 Godot 4.x) bytecode/token decompiler -> `.gd`
//! - Adobe Flash SWF `DoABC` (AVM2) bytecode decompiler -> ActionScript 3 `.as`
//!   and `DefineShape` (`2, 22, 32, 83`) vector shape decoder -> `.svg`
//! - Ren'Py `RPA-3.0` / `RPA-2.0` archive unpacker & `.rpyc` (`RENPY RPC2`) AST lifter -> `.rpy`
//! - Spine 2D binary skeleton (`.skel` 3.8 / 4.x) converter -> Spine `.json`
//! - GameMaker `FORM` (`data.win` / `game.unx` / `game.droid`) unpacker & GML VM decompiler -> `.gml`
//!
//! 100% safe Rust (`unsafe_code = "deny"`), bounded against malformed inputs.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_DECOMPRESSED_BYTES: usize = 128 * 1024 * 1024;
const MAX_ITEMS: usize = 250_000;

// ============================================================================
// 1. Godot GDScript `.gdc` (`GDSC`) Bytecode / Binary Token Decompiler -> `.gd`
// ============================================================================

pub const GDSC_MAGIC: &[u8; 4] = b"GDSC";

pub fn has_gdsc_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && &bytes[..4] == GDSC_MAGIC
}

fn read_u32_at(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let slice = bytes.get(*pos..pos.checked_add(4)?)?;
    *pos += 4;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32_at(bytes: &[u8], pos: &mut usize) -> Option<i32> {
    read_u32_at(bytes, pos).map(|v| v as i32)
}

fn read_i64_at(bytes: &[u8], pos: &mut usize) -> Option<i64> {
    let slice = bytes.get(*pos..pos.checked_add(8)?)?;
    *pos += 8;
    Some(i64::from_le_bytes(slice.try_into().ok()?))
}

fn read_f32_at(bytes: &[u8], pos: &mut usize) -> Option<f32> {
    read_u32_at(bytes, pos).map(f32::from_bits)
}

fn read_f64_at(bytes: &[u8], pos: &mut usize) -> Option<f64> {
    read_i64_at(bytes, pos).map(|v| f64::from_bits(v as u64))
}

fn parse_godot_variant_literal(bytes: &[u8], pos: &mut usize, is_v4: bool) -> Option<String> {
    let header = read_u32_at(bytes, pos)?;
    let vtype = header & 0xff;
    let flag_64 = (header & (1 << 16)) != 0;
    match vtype {
        0 => Some("null".to_owned()),
        1 => {
            let b = read_u32_at(bytes, pos)?;
            Some(if b != 0 { "true" } else { "false" }.to_owned())
        }
        2 => {
            if flag_64 {
                Some(read_i64_at(bytes, pos)?.to_string())
            } else {
                Some(read_i32_at(bytes, pos)?.to_string())
            }
        }
        3 => {
            let val = if flag_64 {
                read_f64_at(bytes, pos)?
            } else {
                f64::from(read_f32_at(bytes, pos)?)
            };
            if val.fract() == 0.0 && val.is_finite() {
                Some(format!("{val:.1}"))
            } else {
                Some(format!("{val}"))
            }
        }
        4 => {
            let slen = read_u32_at(bytes, pos)? as usize;
            if slen > 1_048_576 {
                return None;
            }
            let sbytes = bytes.get(*pos..pos.checked_add(slen)?)?;
            *pos += slen;
            let pad = (4 - (slen % 4)) % 4;
            *pos = pos.checked_add(pad)?;
            let s = String::from_utf8_lossy(sbytes);
            let escaped = s
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
                .replace('\t', "\\t");
            Some(format!("\"{escaped}\""))
        }
        5 => {
            let (x, y) = if flag_64 {
                (read_f64_at(bytes, pos)?, read_f64_at(bytes, pos)?)
            } else {
                (
                    f64::from(read_f32_at(bytes, pos)?),
                    f64::from(read_f32_at(bytes, pos)?),
                )
            };
            Some(format!("Vector2({x}, {y})"))
        }
        7 if !is_v4 => {
            let (x, y, z) = if flag_64 {
                (
                    read_f64_at(bytes, pos)?,
                    read_f64_at(bytes, pos)?,
                    read_f64_at(bytes, pos)?,
                )
            } else {
                (
                    f64::from(read_f32_at(bytes, pos)?),
                    f64::from(read_f32_at(bytes, pos)?),
                    f64::from(read_f32_at(bytes, pos)?),
                )
            };
            Some(format!("Vector3({x}, {y}, {z})"))
        }
        9 if is_v4 => {
            let (x, y, z) = if flag_64 {
                (
                    read_f64_at(bytes, pos)?,
                    read_f64_at(bytes, pos)?,
                    read_f64_at(bytes, pos)?,
                )
            } else {
                (
                    f64::from(read_f32_at(bytes, pos)?),
                    f64::from(read_f32_at(bytes, pos)?),
                    f64::from(read_f32_at(bytes, pos)?),
                )
            };
            Some(format!("Vector3({x}, {y}, {z})"))
        }
        21 if is_v4 => {
            // StringName in Godot 4
            let slen = read_u32_at(bytes, pos)? as usize;
            if slen > 1_048_576 {
                return None;
            }
            let sbytes = bytes.get(*pos..pos.checked_add(slen)?)?;
            *pos += slen;
            let pad = (4 - (slen % 4)) % 4;
            *pos = pos.checked_add(pad)?;
            let s = String::from_utf8_lossy(sbytes);
            Some(format!("&\"{}\"", s.replace('"', "\\\"")))
        }
        _ => None,
    }
}

fn gd3_builtin_type(id: u32) -> &'static str {
    match id {
        0 => "null",
        1 => "bool",
        2 => "int",
        3 => "float",
        4 => "String",
        5 => "Vector2",
        6 => "Rect2",
        7 => "Vector3",
        8 => "Transform2D",
        9 => "Plane",
        10 => "Quat",
        11 => "AABB",
        12 => "Basis",
        13 => "Transform",
        14 => "Color",
        15 => "NodePath",
        16 => "RID",
        17 => "Object",
        18 => "Dictionary",
        19 => "Array",
        20 => "PoolByteArray",
        21 => "PoolIntArray",
        22 => "PoolRealArray",
        23 => "PoolStringArray",
        24 => "PoolVector2Array",
        25 => "PoolVector3Array",
        26 => "PoolColorArray",
        _ => "Variant",
    }
}

fn gd3_builtin_func(id: u32) -> &'static str {
    const FUNCS: &[&str] = &[
        "sin",
        "cos",
        "tan",
        "sinh",
        "cosh",
        "tanh",
        "asin",
        "acos",
        "atan",
        "atan2",
        "sqrt",
        "fmod",
        "fposmod",
        "posmod",
        "floor",
        "ceil",
        "round",
        "abs",
        "sign",
        "pow",
        "log",
        "exp",
        "is_nan",
        "is_inf",
        "is_equal_approx",
        "is_zero_approx",
        "ease",
        "decimals",
        "step_decimals",
        "stepify",
        "lerp",
        "lerp_angle",
        "inverse_lerp",
        "range_lerp",
        "smoothstep",
        "move_toward",
        "dectime",
        "randomize",
        "randi",
        "randf",
        "rand_range",
        "seed",
        "rand_seed",
        "deg2rad",
        "rad2deg",
        "linear2db",
        "db2linear",
        "polar2cartesian",
        "cartesian2polar",
        "wrapi",
        "wrapf",
        "max",
        "min",
        "clamp",
        "nearest_po2",
        "weakref",
        "funcref",
        "convert",
        "typeof",
        "type_exists",
        "char",
        "ord",
        "str",
        "print",
        "printt",
        "prints",
        "printerr",
        "printraw",
        "print_debug",
        "push_error",
        "push_warning",
        "var2str",
        "str2var",
        "var2bytes",
        "bytes2var",
        "range",
        "load",
        "inst2dict",
        "dict2inst",
        "validate_json",
        "parse_json",
        "to_json",
        "hash",
        "Color8",
        "ColorN",
        "print_stack",
        "get_stack",
        "instance_from_id",
        "len",
        "is_instance_valid",
        "deep_equal",
    ];
    FUNCS.get(id as usize).copied().unwrap_or("builtin_call")
}

/// Decompile a Godot 3.x (`GDSC` v11..=14) or Godot 4.x (`GDSC` v100) compiled `.gdc` script
/// back into indented, human-readable GDScript (`.gd`).
pub fn decompile_godot_gdc(bytes: &[u8]) -> Result<String> {
    ensure!(has_gdsc_magic(bytes), "missing GDSC header magic");
    let mut pos = 4usize;
    let version = read_u32_at(bytes, &mut pos).context("reading GDSC version")?;

    if version == 100 {
        let decompressed_size =
            read_u32_at(bytes, &mut pos).context("reading GDSC v100 decompressed_size")? as usize;
        let body: Vec<u8> = if decompressed_size == 0 {
            bytes[pos..].to_vec()
        } else {
            ensure!(
                decompressed_size <= MAX_DECOMPRESSED_BYTES,
                "GDSC v100 payload exceeds size cap"
            );
            let mut dec = ZlibDecoder::new(&bytes[pos..]);
            let mut out = Vec::new();
            if dec
                .by_ref()
                .take((MAX_DECOMPRESSED_BYTES as u64) + 1)
                .read_to_end(&mut out)
                .is_ok()
                && out.len() == decompressed_size
            {
                out
            } else {
                bail!(
                    "GDSC v100 uses external zstd stream (decompressed_size={decompressed_size})"
                );
            }
        };
        return decompile_gdsc_v100_body(&body);
    }

    ensure!(
        (10..=14).contains(&version),
        "unsupported GDSC bytecode version {version}"
    );
    let id_count = read_u32_at(bytes, &mut pos).context("GDSC identifier_count")? as usize;
    let const_count = read_u32_at(bytes, &mut pos).context("GDSC constant_count")? as usize;
    let line_count = read_u32_at(bytes, &mut pos).context("GDSC line_count")? as usize;
    let token_count = read_u32_at(bytes, &mut pos).context("GDSC token_count")? as usize;
    ensure!(
        id_count <= MAX_ITEMS
            && const_count <= MAX_ITEMS
            && line_count <= MAX_ITEMS
            && token_count <= MAX_ITEMS * 4,
        "GDSC table count exceeds safety bound"
    );

    let mut identifiers = Vec::with_capacity(id_count.min(4096));
    for _ in 0..id_count {
        let clen = read_u32_at(bytes, &mut pos).context("GDSC identifier length")? as usize;
        ensure!(clen <= 65_536, "GDSC identifier too long");
        let byte_len = clen.checked_mul(4).context("GDSC identifier overflow")?;
        let raw = bytes
            .get(pos..pos + byte_len)
            .context("GDSC identifier truncated")?;
        pos += byte_len;
        let mut unxored = vec![0u8; byte_len];
        for (dst, &src) in unxored.iter_mut().zip(raw.iter()) {
            *dst = src ^ 0xb6;
        }
        let mut s = String::with_capacity(clen);
        for ch_bytes in unxored.chunks_exact(4) {
            let code = u32::from_le_bytes([ch_bytes[0], ch_bytes[1], ch_bytes[2], ch_bytes[3]]);
            if code == 0 {
                continue;
            }
            if let Some(c) = char::from_u32(code) {
                s.push(c);
            }
        }
        identifiers.push(s);
    }

    let mut constants = Vec::with_capacity(const_count.min(4096));
    for _ in 0..const_count {
        let lit =
            parse_godot_variant_literal(bytes, &mut pos, false).context("GDSC constant variant")?;
        constants.push(lit);
    }

    // Skip token-to-line pairs (each pair is 8 bytes: token_idx u32, line u32)
    let line_bytes = line_count.checked_mul(8).context("GDSC line table")?;
    ensure!(pos + line_bytes <= bytes.len(), "GDSC line table truncated");
    pos += line_bytes;

    let mut out = String::from("# Decompiled from Godot 3 GDSC bytecode by Cuts Anything\n");
    let mut need_space = false;
    let mut at_line_start = true;

    for _ in 0..token_count {
        let Some(&first) = bytes.get(pos) else {
            break;
        };
        let (tk, data) = if (first & 0x80) != 0 {
            let slice = bytes.get(pos..pos + 5).context("GDSC 5-byte token")?;
            pos += 5;
            let d = u32::from_le_bytes([slice[1], slice[2], slice[3], slice[4]]);
            (first & 0x7f, d)
        } else {
            pos += 1;
            (first, 0u32)
        };

        if tk == 89 {
            // TK_EOF
            break;
        }
        if tk == 87 {
            // TK_NEWLINE: `data` holds indentation tab count!
            out.push('\n');
            for _ in 0..data.min(32) {
                out.push('\t');
            }
            need_space = false;
            at_line_start = true;
            continue;
        }

        let (piece, glue_left, glue_right): (String, bool, bool) = match tk {
            1 => (
                identifiers
                    .get(data as usize)
                    .cloned()
                    .unwrap_or_else(|| format!("id_{data}")),
                false,
                false,
            ),
            2 => (
                constants
                    .get(data as usize)
                    .cloned()
                    .unwrap_or_else(|| format!("const_{data}")),
                false,
                false,
            ),
            3 => ("self".to_owned(), false, false),
            4 => (gd3_builtin_type(data).to_owned(), false, false),
            5 => (gd3_builtin_func(data).to_owned(), false, true),
            6 => ("in".to_owned(), false, false),
            7 => ("==".to_owned(), false, false),
            8 => ("!=".to_owned(), false, false),
            9 => ("<".to_owned(), false, false),
            10 => ("<=".to_owned(), false, false),
            11 => (">".to_owned(), false, false),
            12 => (">=".to_owned(), false, false),
            13 => ("and".to_owned(), false, false),
            14 => ("or".to_owned(), false, false),
            15 => ("not".to_owned(), false, false),
            16 => ("+".to_owned(), false, false),
            17 => ("-".to_owned(), false, false),
            18 => ("*".to_owned(), false, false),
            19 => ("/".to_owned(), false, false),
            20 => ("%".to_owned(), false, false),
            21 => ("<<".to_owned(), false, false),
            22 => (">>".to_owned(), false, false),
            23 => ("=".to_owned(), false, false),
            24 => ("+=".to_owned(), false, false),
            25 => ("-=".to_owned(), false, false),
            26 => ("*=".to_owned(), false, false),
            27 => ("/=".to_owned(), false, false),
            28 => ("%=".to_owned(), false, false),
            29 => ("<<=".to_owned(), false, false),
            30 => (">>=".to_owned(), false, false),
            31 => ("&=".to_owned(), false, false),
            32 => ("|=".to_owned(), false, false),
            33 => ("^=".to_owned(), false, false),
            34 => ("&".to_owned(), false, false),
            35 => ("|".to_owned(), false, false),
            36 => ("^".to_owned(), false, false),
            37 => ("~".to_owned(), false, true),
            38 => ("if".to_owned(), false, false),
            39 => ("elif".to_owned(), false, false),
            40 => ("else".to_owned(), false, false),
            41 => ("for".to_owned(), false, false),
            42 => ("while".to_owned(), false, false),
            43 => ("break".to_owned(), false, false),
            44 => ("continue".to_owned(), false, false),
            45 => ("pass".to_owned(), false, false),
            46 => ("return".to_owned(), false, false),
            47 => ("match".to_owned(), false, false),
            48 => ("func".to_owned(), false, false),
            49 => ("class".to_owned(), false, false),
            50 => ("class_name".to_owned(), false, false),
            51 => ("extends".to_owned(), false, false),
            52 => ("is".to_owned(), false, false),
            53 => ("onready".to_owned(), false, false),
            54 => ("tool".to_owned(), false, false),
            55 => ("static".to_owned(), false, false),
            56 => ("export".to_owned(), false, false),
            57 => ("setget".to_owned(), false, false),
            58 => ("const".to_owned(), false, false),
            59 => ("var".to_owned(), false, false),
            60 => ("as".to_owned(), false, false),
            61 => ("void".to_owned(), false, false),
            62 => ("enum".to_owned(), false, false),
            63 => ("preload".to_owned(), false, true),
            64 => ("assert".to_owned(), false, true),
            65 => ("yield".to_owned(), false, true),
            66 => ("signal".to_owned(), false, false),
            67 => ("breakpoint".to_owned(), false, false),
            68..=73 => ("remote".to_owned(), false, false),
            74 => ("[".to_owned(), true, true),
            75 => ("]".to_owned(), true, false),
            76 => ("{".to_owned(), false, true),
            77 => ("}".to_owned(), true, false),
            78 => ("(".to_owned(), false, true),
            79 => (")".to_owned(), true, false),
            80 => (",".to_owned(), true, false),
            81 => (";".to_owned(), true, false),
            82 => (".".to_owned(), true, true),
            83 => ("?".to_owned(), false, false),
            84 => (":".to_owned(), true, false),
            85 => ("$".to_owned(), false, true),
            86 => ("->".to_owned(), false, false),
            90 => ("PI".to_owned(), false, false),
            91 => ("TAU".to_owned(), false, false),
            92 => ("INF".to_owned(), false, false),
            93 => ("NAN".to_owned(), false, false),
            _ => (format!("/*tk_{tk}*/"), false, false),
        };

        if !at_line_start && need_space && !glue_left {
            out.push(' ');
        }
        // Special case: `foo(` glues `(` to identifier/func on its left
        if tk == 78
            && out.ends_with(' ')
            && out
                .as_bytes()
                .get(out.len().saturating_sub(2))
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            // keep space after keywords like `if (`, remove after identifiers
            let trimmed = out.trim_end_matches(' ');
            let last_word = trimmed
                .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .unwrap_or("");
            if !matches!(
                last_word,
                "if" | "elif" | "while" | "for" | "return" | "match" | "and" | "or" | "not" | "in"
            ) {
                out.pop();
            }
        }
        out.push_str(&piece);
        need_space = !glue_right;
        at_line_start = false;
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

fn decompile_gdsc_v100_body(body: &[u8]) -> Result<String> {
    ensure!(body.len() >= 20, "GDSC v100 body too short");
    let mut pos = 0usize;
    let id_count = read_u32_at(body, &mut pos).context("v100 id_count")? as usize;
    let const_count = read_u32_at(body, &mut pos).context("v100 const_count")? as usize;
    let line_count = read_u32_at(body, &mut pos).context("v100 line_count")? as usize;
    let token_count = read_u32_at(body, &mut pos).context("v100 token_count")? as usize;
    ensure!(
        id_count <= MAX_ITEMS && const_count <= MAX_ITEMS && token_count <= MAX_ITEMS * 4,
        "v100 counts exceed cap"
    );

    let mut identifiers = Vec::with_capacity(id_count.min(4096));
    for _ in 0..id_count {
        let clen = read_u32_at(body, &mut pos).context("v100 id len")? as usize;
        ensure!(clen <= 65_536, "v100 id too long");
        let byte_len = clen * 4;
        let raw = body.get(pos..pos + byte_len).context("v100 id bytes")?;
        pos += byte_len;
        let mut s = String::with_capacity(clen);
        for ch in raw.chunks_exact(4) {
            let code = u32::from_le_bytes([ch[0] ^ 0xb6, ch[1] ^ 0xb6, ch[2] ^ 0xb6, ch[3] ^ 0xb6]);
            if code != 0
                && let Some(c) = char::from_u32(code)
            {
                s.push(c);
            }
        }
        identifiers.push(s);
    }

    let mut constants = Vec::with_capacity(const_count.min(4096));
    for _ in 0..const_count {
        let lit = parse_godot_variant_literal(body, &mut pos, true).context("v100 constant")?;
        constants.push(lit);
    }

    let skip_lines = line_count.checked_mul(8).context("v100 line_count")?;
    let skip_cols = line_count.checked_mul(8).context("v100 col_count")?;
    if pos + skip_lines + skip_cols <= body.len() {
        pos += skip_lines + skip_cols;
    } else if pos + skip_lines <= body.len() {
        pos += skip_lines;
    }

    let mut out = String::from("# Decompiled from Godot 4 GDSC token buffer by Cuts Anything\n");
    let mut indent = 0usize;
    let mut at_start = true;
    for _ in 0..token_count {
        let Some(&first) = body.get(pos) else {
            break;
        };
        let (tk, arg) = if (first & 0x80) != 0 {
            let Some(slice) = body.get(pos..pos + 5) else {
                break;
            };
            pos += 5;
            let d = u32::from_le_bytes([slice[1], slice[2], slice[3], slice[4]]) >> 8;
            (first & 0x7f, d)
        } else {
            pos += 1;
            (first, 0u32)
        };
        match tk {
            0 => break,
            2 => {
                // Annotation `@export`, etc.
                if !at_start {
                    out.push(' ');
                }
                out.push('@');
                at_start = false;
            }
            3 => {
                if !at_start && !out.ends_with('@') && !out.ends_with('.') && !out.ends_with('(') {
                    out.push(' ');
                }
                let name = identifiers
                    .get(arg as usize)
                    .map(String::as_str)
                    .unwrap_or("id");
                out.push_str(name);
                at_start = false;
            }
            4 => {
                if !at_start && !out.ends_with('(') {
                    out.push(' ');
                }
                let lit = constants
                    .get(arg as usize)
                    .map(String::as_str)
                    .unwrap_or("null");
                out.push_str(lit);
                at_start = false;
            }
            5 => {
                // NEWLINE
                out.push('\n');
                for _ in 0..indent {
                    out.push('\t');
                }
                at_start = true;
            }
            6 => {
                // INDENT
                indent = indent.saturating_add(1).min(32);
                if at_start {
                    out.push('\t');
                }
            }
            7 => {
                // DEDENT
                indent = indent.saturating_sub(1);
                if at_start && out.ends_with('\t') {
                    out.pop();
                }
            }
            _ => {
                let kw = match tk {
                    8 => "await",
                    9 => "break",
                    10 => "continue",
                    11 => "elif",
                    12 => "else",
                    13 => "for",
                    14 => "if",
                    15 => "match",
                    16 => "pass",
                    17 => "return",
                    18 => "when",
                    19 => "while",
                    20 => "class",
                    21 => "class_name",
                    22 => "const",
                    23 => "enum",
                    24 => "extends",
                    25 => "func",
                    26 => "namespace",
                    27 => "preload",
                    28 => "self",
                    29 => "signal",
                    30 => "static",
                    31 => "super",
                    32 => "trait",
                    33 => "var",
                    34 => "void",
                    35 => "yield",
                    36 => "[",
                    37 => "]",
                    38 => "{",
                    39 => "}",
                    40 => "(",
                    41 => ")",
                    42 => ",",
                    43 => ";",
                    44 => ".",
                    45 => "..",
                    46 => ":",
                    47 => "$",
                    48 => "->",
                    49 => "_",
                    50 => "=",
                    51 => "+",
                    52 => "-",
                    53 => "*",
                    54 => "**",
                    55 => "/",
                    56 => "%",
                    57 => "==",
                    58 => "!=",
                    59 => "<",
                    60 => "<=",
                    61 => ">",
                    62 => ">=",
                    _ => "",
                };
                if !kw.is_empty() {
                    if !at_start
                        && !matches!(kw, "(" | ")" | "[" | "]" | "," | ":" | "." | ";")
                        && !out.ends_with('(')
                        && !out.ends_with('[')
                        && !out.ends_with('.')
                    {
                        out.push(' ');
                    }
                    out.push_str(kw);
                    at_start = false;
                }
            }
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

// ============================================================================
// 2. Flash SWF ActionScript 3 (`DoABC` AVM2) Decompiler & `DefineShape` -> SVG
// ============================================================================

#[derive(Debug, Clone)]
pub struct DecompiledAs3Class {
    pub qualified_name: String,
    pub relative_path: String,
    pub source: String,
}

fn read_u30(data: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let b = *data.get(*pos)?;
        *pos += 1;
        result |= u32::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn read_s24(data: &[u8], pos: &mut usize) -> Option<i32> {
    let b = data.get(*pos..pos.checked_add(3)?)?;
    *pos += 3;
    let raw = u32::from(b[0]) | (u32::from(b[1]) << 8) | (u32::from(b[2]) << 16);
    if (raw & 0x0080_0000) != 0 {
        Some((raw | 0xff00_0000) as i32)
    } else {
        Some(raw as i32)
    }
}

/// Parse an AVM2 `DoABC` (tag 72) or `DoABC2` (tag 82) bytecode block and lift its classes and
/// method bodies into readable ActionScript 3 (`.as`) source files.
pub fn decompile_avm2_abc(payload: &[u8], is_do_abc2: bool) -> Result<Vec<DecompiledAs3Class>> {
    let mut pos = 0usize;
    if is_do_abc2 {
        ensure!(payload.len() >= 5, "DoABC2 payload too short");
        pos = 4; // skip flags u32
        while pos < payload.len() && payload[pos] != 0 {
            pos += 1;
        }
        pos = (pos + 1).min(payload.len());
    }
    ensure!(pos + 4 <= payload.len(), "ABC header truncated");
    let minor = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
    let major = u16::from_le_bytes([payload[pos + 2], payload[pos + 3]]);
    pos += 4;
    ensure!(
        major == 46 || major == 47,
        "unsupported AVM2 version {major}.{minor}"
    );

    // 1. Constant pool
    let int_cnt = read_u30(payload, &mut pos).context("int_count")? as usize;
    ensure!(int_cnt <= MAX_ITEMS, "ABC int pool too large");
    let mut ints = vec![0i32];
    for _ in 1..int_cnt {
        ints.push(read_u30(payload, &mut pos).context("int entry")? as i32);
    }

    let uint_cnt = read_u30(payload, &mut pos).context("uint_count")? as usize;
    ensure!(uint_cnt <= MAX_ITEMS, "ABC uint pool too large");
    let mut uints = vec![0u32];
    for _ in 1..uint_cnt {
        uints.push(read_u30(payload, &mut pos).context("uint entry")?);
    }

    let dbl_cnt = read_u30(payload, &mut pos).context("double_count")? as usize;
    ensure!(dbl_cnt <= MAX_ITEMS, "ABC double pool too large");
    let mut doubles = vec![0.0f64];
    for _ in 1..dbl_cnt {
        let s = payload.get(pos..pos + 8).context("ABC double truncated")?;
        pos += 8;
        doubles.push(f64::from_le_bytes(s.try_into().unwrap()));
    }

    let str_cnt = read_u30(payload, &mut pos).context("string_count")? as usize;
    ensure!(str_cnt <= MAX_ITEMS, "ABC string pool too large");
    let mut strings = vec![String::new()];
    for _ in 1..str_cnt {
        let slen = read_u30(payload, &mut pos).context("string len")? as usize;
        let s = payload
            .get(pos..pos + slen)
            .context("ABC string truncated")?;
        pos += slen;
        strings.push(String::from_utf8_lossy(s).into_owned());
    }

    let ns_cnt = read_u30(payload, &mut pos).context("ns_count")? as usize;
    ensure!(ns_cnt <= MAX_ITEMS, "ABC ns pool too large");
    let mut namespaces = vec![String::new()];
    for _ in 1..ns_cnt {
        let _kind = *payload.get(pos).context("ns kind")?;
        pos += 1;
        let name_idx = read_u30(payload, &mut pos).context("ns name")? as usize;
        namespaces.push(strings.get(name_idx).cloned().unwrap_or_default());
    }

    let nss_cnt = read_u30(payload, &mut pos).context("ns_set_count")? as usize;
    ensure!(nss_cnt <= MAX_ITEMS, "ABC ns_set pool too large");
    for _ in 1..nss_cnt {
        let cnt = read_u30(payload, &mut pos).context("ns_set len")? as usize;
        for _ in 0..cnt {
            let _ = read_u30(payload, &mut pos).context("ns_set item")?;
        }
    }

    let mn_cnt = read_u30(payload, &mut pos).context("multiname_count")? as usize;
    ensure!(mn_cnt <= MAX_ITEMS, "ABC multiname pool too large");
    // Store (ns, local_name)
    let mut multinames: Vec<(String, String)> = vec![(String::new(), "*".to_owned())];
    for _ in 1..mn_cnt {
        let kind = *payload.get(pos).context("multiname kind")?;
        pos += 1;
        match kind {
            0x07 | 0x0D => {
                let ns_idx = read_u30(payload, &mut pos).context("QName ns")? as usize;
                let name_idx = read_u30(payload, &mut pos).context("QName name")? as usize;
                let ns = namespaces.get(ns_idx).cloned().unwrap_or_default();
                let nm = strings
                    .get(name_idx)
                    .cloned()
                    .unwrap_or_else(|| "*".to_owned());
                multinames.push((ns, nm));
            }
            0x0F | 0x10 => {
                let name_idx = read_u30(payload, &mut pos).context("RTQName")? as usize;
                let nm = strings
                    .get(name_idx)
                    .cloned()
                    .unwrap_or_else(|| "*".to_owned());
                multinames.push((String::new(), nm));
            }
            0x11 | 0x12 => {
                multinames.push((String::new(), "*".to_owned()));
            }
            0x09 | 0x0E => {
                let name_idx = read_u30(payload, &mut pos).context("Multiname name")? as usize;
                let _nss_idx = read_u30(payload, &mut pos).context("Multiname nss")?;
                let nm = strings
                    .get(name_idx)
                    .cloned()
                    .unwrap_or_else(|| "*".to_owned());
                multinames.push((String::new(), nm));
            }
            0x1B | 0x1C => {
                let _nss_idx = read_u30(payload, &mut pos).context("MultinameL nss")?;
                multinames.push((String::new(), "[]".to_owned()));
            }
            0x1D => {
                let base_idx = read_u30(payload, &mut pos).context("TypeName base")? as usize;
                let pcnt = read_u30(payload, &mut pos).context("TypeName count")? as usize;
                let mut tparams = Vec::new();
                for _ in 0..pcnt.min(16) {
                    let ti = read_u30(payload, &mut pos).context("TypeName arg")? as usize;
                    tparams.push(
                        multinames
                            .get(ti)
                            .map(|(_, n)| n.clone())
                            .unwrap_or_else(|| "*".to_owned()),
                    );
                }
                let base = multinames
                    .get(base_idx)
                    .map(|(_, n)| n.clone())
                    .unwrap_or_else(|| "Vector".to_owned());
                multinames.push((String::new(), format!("{base}.<{}>", tparams.join(", "))));
            }
            _ => bail!("unknown AVM2 multiname kind 0x{kind:02x}"),
        }
    }

    let mn_short = |idx: usize| -> String {
        multinames
            .get(idx)
            .map(|(_, n)| {
                if n.is_empty() {
                    "*".to_owned()
                } else {
                    n.clone()
                }
            })
            .unwrap_or_else(|| "*".to_owned())
    };

    // 2. Method signatures
    struct AbcMethodSig {
        param_types: Vec<String>,
        return_type: String,
        param_names: Vec<String>,
    }
    let method_cnt = read_u30(payload, &mut pos).context("method_count")? as usize;
    ensure!(method_cnt <= MAX_ITEMS, "ABC method_count too large");
    let mut methods = Vec::with_capacity(method_cnt.min(4096));
    for _ in 0..method_cnt {
        let pcnt = read_u30(payload, &mut pos).context("param_count")? as usize;
        let ret_idx = read_u30(payload, &mut pos).context("return_type")? as usize;
        let mut ptypes = Vec::with_capacity(pcnt.min(64));
        for _ in 0..pcnt {
            let pt = read_u30(payload, &mut pos).context("param_type")? as usize;
            ptypes.push(mn_short(pt));
        }
        let _name_idx = read_u30(payload, &mut pos).context("method name")?;
        let flags = *payload.get(pos).context("method flags")?;
        pos += 1;
        if (flags & 0x08) != 0 {
            let opt_cnt = read_u30(payload, &mut pos).context("option_count")? as usize;
            for _ in 0..opt_cnt {
                let _val = read_u30(payload, &mut pos).context("opt val")?;
                pos = pos.checked_add(1).context("opt kind")?;
            }
        }
        let mut pnames = Vec::new();
        if (flags & 0x80) != 0 {
            for _ in 0..pcnt {
                let ni = read_u30(payload, &mut pos).context("param_name")? as usize;
                pnames.push(strings.get(ni).cloned().unwrap_or_default());
            }
        }
        methods.push(AbcMethodSig {
            param_types: ptypes,
            return_type: mn_short(ret_idx),
            param_names: pnames,
        });
    }

    // 3. Metadata
    let meta_cnt = read_u30(payload, &mut pos).context("metadata_count")? as usize;
    ensure!(meta_cnt <= MAX_ITEMS, "ABC metadata_count too large");
    for _ in 0..meta_cnt {
        let _name = read_u30(payload, &mut pos).context("metadata name")?;
        let icnt = read_u30(payload, &mut pos).context("metadata item_count")? as usize;
        for _ in 0..icnt {
            let _k = read_u30(payload, &mut pos).context("metadata key")?;
            let _v = read_u30(payload, &mut pos).context("metadata val")?;
        }
    }

    // Trait reader helper
    #[derive(Clone)]
    enum AbcTrait {
        Slot {
            name: String,
            type_name: String,
            is_const: bool,
        },
        Method {
            name: String,
            kind_prefix: &'static str,
            method_idx: usize,
        },
    }
    let parse_traits = |data: &[u8], pos: &mut usize| -> Result<Vec<AbcTrait>> {
        let tcnt = read_u30(data, pos).context("trait_count")? as usize;
        ensure!(tcnt <= MAX_ITEMS, "trait_count too large");
        let mut list = Vec::with_capacity(tcnt.min(256));
        for _ in 0..tcnt {
            let name_idx = read_u30(data, pos).context("trait name")? as usize;
            let kind_attr = *data.get(*pos).context("trait kind")?;
            *pos += 1;
            let tkind = kind_attr & 0x0f;
            let tattr = kind_attr >> 4;
            let tname = mn_short(name_idx);
            match tkind {
                0 | 6 => {
                    let _slot_id = read_u30(data, pos).context("trait slot_id")?;
                    let type_idx = read_u30(data, pos).context("trait type_name")? as usize;
                    let vindex = read_u30(data, pos).context("trait vindex")?;
                    if vindex != 0 {
                        *pos = pos.checked_add(1).context("vkind")?;
                    }
                    list.push(AbcTrait::Slot {
                        name: tname,
                        type_name: mn_short(type_idx),
                        is_const: tkind == 6,
                    });
                }
                1 | 2 | 3 => {
                    let _disp_id = read_u30(data, pos).context("trait disp_id")?;
                    let midx = read_u30(data, pos).context("trait method")? as usize;
                    let prefix = match tkind {
                        2 => "get ",
                        3 => "set ",
                        _ => "",
                    };
                    list.push(AbcTrait::Method {
                        name: tname,
                        kind_prefix: prefix,
                        method_idx: midx,
                    });
                }
                4 => {
                    let _slot_id = read_u30(data, pos).context("trait class slot_id")?;
                    let _classi = read_u30(data, pos).context("trait classi")?;
                }
                5 => {
                    let _slot_id = read_u30(data, pos).context("trait fn slot_id")?;
                    let midx = read_u30(data, pos).context("trait function")? as usize;
                    list.push(AbcTrait::Method {
                        name: tname,
                        kind_prefix: "",
                        method_idx: midx,
                    });
                }
                _ => bail!("unknown ABC trait kind {tkind}"),
            }
            if (tattr & 0x04) != 0 {
                let mcnt = read_u30(data, pos).context("trait metadata_count")? as usize;
                for _ in 0..mcnt {
                    let _ = read_u30(data, pos).context("trait metadata")?;
                }
            }
        }
        Ok(list)
    };

    // 4. Instances & Classes
    struct AbcInstance {
        pkg: String,
        name: String,
        super_name: String,
        is_interface: bool,
        iinit: usize,
        itraits: Vec<AbcTrait>,
    }
    let class_cnt = read_u30(payload, &mut pos).context("class_count")? as usize;
    ensure!(class_cnt <= MAX_ITEMS, "ABC class_count too large");
    let mut instances = Vec::with_capacity(class_cnt.min(1024));
    for _ in 0..class_cnt {
        let name_idx = read_u30(payload, &mut pos).context("instance name")? as usize;
        let super_idx = read_u30(payload, &mut pos).context("instance super_name")? as usize;
        let flags = *payload.get(pos).context("instance flags")?;
        pos += 1;
        if (flags & 0x08) != 0 {
            let _prot_ns = read_u30(payload, &mut pos).context("instance protectedNs")?;
        }
        let icnt = read_u30(payload, &mut pos).context("instance intrf_count")? as usize;
        for _ in 0..icnt {
            let _ = read_u30(payload, &mut pos).context("instance interface")?;
        }
        let iinit = read_u30(payload, &mut pos).context("instance iinit")? as usize;
        let itraits = parse_traits(payload, &mut pos)?;
        let (pkg, cname) = multinames
            .get(name_idx)
            .cloned()
            .unwrap_or_else(|| (String::new(), "AnonymousClass".to_owned()));
        let sname = if super_idx == 0 {
            String::new()
        } else {
            mn_short(super_idx)
        };
        instances.push(AbcInstance {
            pkg,
            name: cname,
            super_name: sname,
            is_interface: (flags & 0x04) != 0,
            iinit,
            itraits,
        });
    }

    let mut ctraits_all = Vec::with_capacity(class_cnt.min(1024));
    for _ in 0..class_cnt {
        let cinit = read_u30(payload, &mut pos).context("class cinit")? as usize;
        let ctraits = parse_traits(payload, &mut pos)?;
        ctraits_all.push((cinit, ctraits));
    }

    // 5. Scripts
    let script_cnt = read_u30(payload, &mut pos).context("script_count")? as usize;
    ensure!(script_cnt <= MAX_ITEMS, "ABC script_count too large");
    for _ in 0..script_cnt {
        let _init = read_u30(payload, &mut pos).context("script init")?;
        let _ = parse_traits(payload, &mut pos)?;
    }

    // 6. Method bodies -> map `method_idx -> bytecode Vec<u8>`
    let body_cnt = read_u30(payload, &mut pos).context("method_body_count")? as usize;
    ensure!(body_cnt <= MAX_ITEMS, "ABC method_body_count too large");
    let mut method_bodies: HashMap<usize, Vec<u8>> = HashMap::new();
    for _ in 0..body_cnt {
        let midx = read_u30(payload, &mut pos).context("body method")? as usize;
        let _max_stack = read_u30(payload, &mut pos).context("body max_stack")?;
        let _local_cnt = read_u30(payload, &mut pos).context("body local_count")?;
        let _init_scope = read_u30(payload, &mut pos).context("body init_scope_depth")?;
        let _max_scope = read_u30(payload, &mut pos).context("body max_scope_depth")?;
        let code_len = read_u30(payload, &mut pos).context("body code_length")? as usize;
        let code = payload
            .get(pos..pos + code_len)
            .context("ABC method code truncated")?
            .to_vec();
        pos += code_len;
        let exc_cnt = read_u30(payload, &mut pos).context("body exception_count")? as usize;
        for _ in 0..exc_cnt {
            let _from = read_u30(payload, &mut pos).context("exc from")?;
            let _to = read_u30(payload, &mut pos).context("exc to")?;
            let _target = read_u30(payload, &mut pos).context("exc target")?;
            let _exc_type = read_u30(payload, &mut pos).context("exc type")?;
            let _var_name = read_u30(payload, &mut pos).context("exc var_name")?;
        }
        let _ = parse_traits(payload, &mut pos)?;
        method_bodies.insert(midx, code);
    }

    // Lift AVM2 bytecode into indented ActionScript 3 statements
    let lift_body = |code: &[u8]| -> String {
        let mut stmts = String::new();
        let mut stack: Vec<String> = Vec::new();
        let pop1 = |st: &mut Vec<String>| st.pop().unwrap_or_else(|| "undefined".to_owned());
        let mut pc = 0usize;
        let mut steps = 0usize;
        while pc < code.len() && steps < 4096 {
            steps += 1;
            let op = code[pc];
            pc += 1;
            match op {
                0x02 => {} // nop
                0x20 => stack.push("null".to_owned()),
                0x21 => stack.push("undefined".to_owned()),
                0x24 => {
                    if let Some(&b) = code.get(pc) {
                        pc += 1;
                        stack.push((b as i8).to_string());
                    }
                }
                0x25 => {
                    if let Some(v) = read_u30(code, &mut pc) {
                        stack.push((v as i32).to_string());
                    }
                }
                0x26 => stack.push("true".to_owned()),
                0x27 => stack.push("false".to_owned()),
                0x28 => stack.push("NaN".to_owned()),
                0x29 => {
                    let _ = stack.pop();
                }
                0x2A => {
                    if let Some(top) = stack.last().cloned() {
                        stack.push(top);
                    }
                }
                0x2B => {
                    let len = stack.len();
                    if len >= 2 {
                        stack.swap(len - 1, len - 2);
                    }
                }
                0x2C => {
                    if let Some(idx) = read_u30(code, &mut pc) {
                        let s = strings.get(idx as usize).cloned().unwrap_or_default();
                        stack.push(format!(
                            "\"{}\"",
                            s.replace('\\', "\\\\").replace('"', "\\\"")
                        ));
                    }
                }
                0x2D => {
                    if let Some(idx) = read_u30(code, &mut pc) {
                        stack.push(ints.get(idx as usize).copied().unwrap_or(0).to_string());
                    }
                }
                0x2E => {
                    if let Some(idx) = read_u30(code, &mut pc) {
                        stack.push(uints.get(idx as usize).copied().unwrap_or(0).to_string());
                    }
                }
                0x2F => {
                    if let Some(idx) = read_u30(code, &mut pc) {
                        stack.push(
                            doubles
                                .get(idx as usize)
                                .copied()
                                .unwrap_or(0.0)
                                .to_string(),
                        );
                    }
                }
                0x30 => {
                    // pushscope
                    let _ = stack.pop();
                }
                0x46 | 0x4F => {
                    // callproperty / callpropvoid
                    let mn_idx = read_u30(code, &mut pc).unwrap_or(0) as usize;
                    let argc = read_u30(code, &mut pc).unwrap_or(0) as usize;
                    let mut args = Vec::with_capacity(argc.min(32));
                    for _ in 0..argc.min(64) {
                        args.push(pop1(&mut stack));
                    }
                    args.reverse();
                    let recv = pop1(&mut stack);
                    let prop = mn_short(mn_idx);
                    let expr = if recv == "this" || recv == "global" {
                        format!("{prop}({})", args.join(", "))
                    } else {
                        format!("{recv}.{prop}({})", args.join(", "))
                    };
                    if op == 0x4F {
                        let _ = writeln!(stmts, "            {expr};");
                    } else {
                        stack.push(expr);
                    }
                }
                0x47 => {
                    let _ = writeln!(stmts, "            return;");
                }
                0x48 => {
                    let val = pop1(&mut stack);
                    let _ = writeln!(stmts, "            return {val};");
                }
                0x49 => {
                    // constructsuper
                    let argc = read_u30(code, &mut pc).unwrap_or(0) as usize;
                    let mut args = Vec::new();
                    for _ in 0..argc.min(64) {
                        args.push(pop1(&mut stack));
                    }
                    args.reverse();
                    let _recv = pop1(&mut stack);
                    let _ = writeln!(stmts, "            super({});", args.join(", "));
                }
                0x4A => {
                    // constructprop
                    let mn_idx = read_u30(code, &mut pc).unwrap_or(0) as usize;
                    let argc = read_u30(code, &mut pc).unwrap_or(0) as usize;
                    let mut args = Vec::new();
                    for _ in 0..argc.min(64) {
                        args.push(pop1(&mut stack));
                    }
                    args.reverse();
                    let _recv = pop1(&mut stack);
                    stack.push(format!("new {}({})", mn_short(mn_idx), args.join(", ")));
                }
                0x5D | 0x5E => {
                    // findpropstrict / findproperty
                    let _mn = read_u30(code, &mut pc);
                    stack.push("this".to_owned());
                }
                0x60 => {
                    // getlex
                    let mn_idx = read_u30(code, &mut pc).unwrap_or(0) as usize;
                    stack.push(mn_short(mn_idx));
                }
                0x61 | 0x68 => {
                    // setproperty / initproperty
                    let mn_idx = read_u30(code, &mut pc).unwrap_or(0) as usize;
                    let val = pop1(&mut stack);
                    let obj = pop1(&mut stack);
                    let prop = mn_short(mn_idx);
                    let _ = writeln!(stmts, "            {obj}.{prop} = {val};");
                }
                0x62 => {
                    if let Some(reg) = read_u30(code, &mut pc) {
                        stack.push(if reg == 0 {
                            "this".to_owned()
                        } else {
                            format!("loc_{reg}")
                        });
                    }
                }
                0x63 => {
                    if let Some(reg) = read_u30(code, &mut pc) {
                        let val = pop1(&mut stack);
                        let _ = writeln!(stmts, "            var loc_{reg}:* = {val};");
                    }
                }
                0x66 => {
                    // getproperty
                    let mn_idx = read_u30(code, &mut pc).unwrap_or(0) as usize;
                    let obj = pop1(&mut stack);
                    let prop = mn_short(mn_idx);
                    stack.push(if obj == "this" {
                        prop
                    } else {
                        format!("{obj}.{prop}")
                    });
                }
                0x73..=0x76 => {
                    // convert_i / convert_u / convert_d / convert_b
                    let v = pop1(&mut stack);
                    stack.push(v);
                }
                0x80 => {
                    // coerce
                    let _ = read_u30(code, &mut pc);
                }
                0x82 | 0x85 => {} // coerce_a / coerce_s
                0x90 => {
                    let v = pop1(&mut stack);
                    stack.push(format!("(-{v})"));
                }
                0x96 => {
                    let v = pop1(&mut stack);
                    stack.push(format!("(!{v})"));
                }
                0xA0..=0xA4 | 0xA8..=0xB0 => {
                    let rhs = pop1(&mut stack);
                    let lhs = pop1(&mut stack);
                    let sym = match op {
                        0xA0 => "+",
                        0xA1 => "-",
                        0xA2 => "*",
                        0xA3 => "/",
                        0xA4 => "%",
                        0xA8 => "&",
                        0xA9 => "|",
                        0xAA => "^",
                        0xAB => "==",
                        0xAC => "===",
                        0xAD => "<",
                        0xAE => "<=",
                        0xAF => ">",
                        _ => ">=",
                    };
                    stack.push(format!("({lhs} {sym} {rhs})"));
                }
                0x10 => {
                    if let Some(off) = read_s24(code, &mut pc) {
                        let target = (pc as i64) + i64::from(off);
                        let _ = writeln!(stmts, "            // jump -> 0x{target:x}");
                    }
                }
                0x11..=0x1A => {
                    let off = read_s24(code, &mut pc).unwrap_or(0);
                    let target = (pc as i64) + i64::from(off);
                    let cond = if matches!(op, 0x11 | 0x12) {
                        let c = pop1(&mut stack);
                        if op == 0x11 { c } else { format!("!({c})") }
                    } else {
                        let r = pop1(&mut stack);
                        let l = pop1(&mut stack);
                        let cmp = match op {
                            0x13 => "==",
                            0x14 => "!=",
                            0x15 | 0x19 => "<",
                            0x16 | 0x1A => "<=",
                            0x17 => ">",
                            _ => ">=",
                        };
                        format!("{l} {cmp} {r}")
                    };
                    let _ = writeln!(stmts, "            if ({cond}) {{ /* -> 0x{target:x} */ }}");
                }
                0xD0..=0xD3 => {
                    let r = op - 0xD0;
                    stack.push(if r == 0 {
                        "this".to_owned()
                    } else {
                        format!("loc_{r}")
                    });
                }
                0xD4..=0xD7 => {
                    let r = op - 0xD4;
                    let val = pop1(&mut stack);
                    let _ = writeln!(stmts, "            var loc_{r}:* = {val};");
                }
                _ => {
                    // Stop cleanly on unhandled complex multi-operand opcodes so offsets never drift
                    let _ = writeln!(
                        stmts,
                        "            // [avm2 op 0x{op:02x} at +0x{:x}]",
                        pc - 1
                    );
                    break;
                }
            }
        }
        stmts
    };

    let format_method = |out: &mut String,
                         is_static: bool,
                         kind_prefix: &str,
                         mname: &str,
                         midx: usize,
                         is_ctor: bool| {
        let sig = methods.get(midx);
        let mut params = Vec::new();
        if let Some(sig) = sig {
            for (i, pt) in sig.param_types.iter().enumerate() {
                let pname = sig
                    .param_names
                    .get(i)
                    .filter(|s| !s.is_empty())
                    .cloned()
                    .unwrap_or_else(|| format!("arg{i}"));
                params.push(format!("{pname}:{pt}"));
            }
        }
        let static_kw = if is_static { "static " } else { "" };
        let ret_suffix = if is_ctor {
            String::new()
        } else {
            format!(":{}", sig.map(|s| s.return_type.as_str()).unwrap_or("*"))
        };
        let _ = writeln!(
            out,
            "        public {static_kw}function {kind_prefix}{mname}({}){ret_suffix} {{",
            params.join(", ")
        );
        if let Some(code) = method_bodies.get(&midx) {
            out.push_str(&lift_body(code));
        }
        let _ = writeln!(out, "        }}\n");
    };

    let mut results = Vec::with_capacity(instances.len());
    for (ci, inst) in instances.iter().enumerate() {
        let mut src = String::from("// Decompiled from SWF AVM2 DoABC by Cuts Anything\n");
        if inst.pkg.is_empty() {
            let _ = writeln!(src, "package {{");
        } else {
            let _ = writeln!(src, "package {} {{", inst.pkg);
        }
        let kw = if inst.is_interface {
            "interface"
        } else {
            "class"
        };
        let ext = if !inst.super_name.is_empty() && inst.super_name != "Object" {
            format!(" extends {}", inst.super_name)
        } else {
            String::new()
        };
        let _ = writeln!(src, "    public {kw} {}{ext} {{", inst.name);

        let (_, ctraits) = &ctraits_all[ci];
        for tr in ctraits {
            if let AbcTrait::Slot {
                name,
                type_name,
                is_const,
            } = tr
            {
                let decl = if *is_const { "const" } else { "var" };
                let _ = writeln!(src, "        public static {decl} {name}:{type_name};");
            }
        }
        for tr in &inst.itraits {
            if let AbcTrait::Slot {
                name,
                type_name,
                is_const,
            } = tr
            {
                let decl = if *is_const { "const" } else { "var" };
                let _ = writeln!(src, "        public {decl} {name}:{type_name};");
            }
        }
        if !inst.is_interface {
            src.push('\n');
            format_method(&mut src, false, "", &inst.name, inst.iinit, true);
        }
        for tr in ctraits {
            if let AbcTrait::Method {
                name,
                kind_prefix,
                method_idx,
            } = tr
            {
                format_method(&mut src, true, kind_prefix, name, *method_idx, false);
            }
        }
        for tr in &inst.itraits {
            if let AbcTrait::Method {
                name,
                kind_prefix,
                method_idx,
            } = tr
            {
                format_method(&mut src, false, kind_prefix, name, *method_idx, false);
            }
        }
        let _ = writeln!(src, "    }}\n}}");

        let clean_cls: String = inst
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let rel = if inst.pkg.is_empty() {
            format!("{clean_cls}.as")
        } else {
            let pkg_path: String = inst
                .pkg
                .split('.')
                .map(|seg| {
                    seg.chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '_' {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("/");
            format!("{pkg_path}/{clean_cls}.as")
        };
        let qname = if inst.pkg.is_empty() {
            inst.name.clone()
        } else {
            format!("{}.{}", inst.pkg, inst.name)
        };
        results.push(DecompiledAs3Class {
            qualified_name: qname,
            relative_path: rel,
            source: src,
        });
    }
    Ok(results)
}

struct SwfBits<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> SwfBits<'a> {
    fn new(data: &'a [u8], byte_pos: usize) -> Self {
        Self {
            data,
            bit_pos: byte_pos * 8,
        }
    }

    fn align(&mut self) {
        let rem = self.bit_pos % 8;
        if rem != 0 {
            self.bit_pos += 8 - rem;
        }
    }

    fn byte_pos(&self) -> usize {
        self.bit_pos.div_ceil(8)
    }

    fn read_ub(&mut self, n: usize) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        let mut v = 0u32;
        for _ in 0..n {
            let b = *self.data.get(self.bit_pos / 8)?;
            let bit = (b >> (7 - (self.bit_pos % 8))) & 1;
            v = (v << 1) | u32::from(bit);
            self.bit_pos += 1;
        }
        Some(v)
    }

    fn read_sb(&mut self, n: usize) -> Option<i32> {
        if n == 0 {
            return Some(0);
        }
        let u = self.read_ub(n)?;
        let sign = 1u32 << (n - 1);
        if (u & sign) != 0 {
            Some((u | !((1u32 << n) - 1)) as i32)
        } else {
            Some(u as i32)
        }
    }

    fn read_u8(&mut self) -> Option<u8> {
        self.align();
        let idx = self.bit_pos / 8;
        let b = *self.data.get(idx)?;
        self.bit_pos += 8;
        Some(b)
    }

    fn read_u16(&mut self) -> Option<u16> {
        let lo = self.read_u8()?;
        let hi = self.read_u8()?;
        Some(u16::from_le_bytes([lo, hi]))
    }

    fn read_rect(&mut self) -> Option<(i32, i32, i32, i32)> {
        self.align();
        let nbits = self.read_ub(5)? as usize;
        if nbits > 31 {
            return None;
        }
        let xmin = self.read_sb(nbits)?;
        let xmax = self.read_sb(nbits)?;
        let ymin = self.read_sb(nbits)?;
        let ymax = self.read_sb(nbits)?;
        self.align();
        Some((xmin, xmax, ymin, ymax))
    }
}

fn parse_swf_fill_styles(bits: &mut SwfBits<'_>, tag_type: u16) -> Option<Vec<(String, f32)>> {
    let mut cnt = usize::from(bits.read_u8()?);
    if cnt == 0xff && tag_type >= 22 {
        cnt = usize::from(bits.read_u16()?);
    }
    if cnt > 4096 {
        return None;
    }
    let has_alpha = tag_type >= 32;
    let mut fills = Vec::with_capacity(cnt);
    for _ in 0..cnt {
        let ftype = bits.read_u8()?;
        match ftype {
            0x00 => {
                let r = bits.read_u8()?;
                let g = bits.read_u8()?;
                let b = bits.read_u8()?;
                let a = if has_alpha { bits.read_u8()? } else { 255 };
                fills.push((format!("#{r:02x}{g:02x}{b:02x}"), f32::from(a) / 255.0));
            }
            0x10 | 0x12 | 0x13 => {
                // Matrix + Gradient: read matrix rect-like fields and first stop color
                let has_scale = bits.read_ub(1)? != 0;
                if has_scale {
                    let nb = bits.read_ub(5)? as usize;
                    let _ = bits.read_sb(nb)?;
                    let _ = bits.read_sb(nb)?;
                }
                let has_rot = bits.read_ub(1)? != 0;
                if has_rot {
                    let nb = bits.read_ub(5)? as usize;
                    let _ = bits.read_sb(nb)?;
                    let _ = bits.read_sb(nb)?;
                }
                let tnb = bits.read_ub(5)? as usize;
                let _ = bits.read_sb(tnb)?;
                let _ = bits.read_sb(tnb)?;
                bits.align();
                let grad_hdr = bits.read_u8()?;
                let ngrads = usize::from(grad_hdr & 0x0f);
                let mut color = ("#888888".to_owned(), 1.0f32);
                for gi in 0..ngrads {
                    let _ratio = bits.read_u8()?;
                    let r = bits.read_u8()?;
                    let g = bits.read_u8()?;
                    let b = bits.read_u8()?;
                    let a = if has_alpha { bits.read_u8()? } else { 255 };
                    if gi == 0 {
                        color = (format!("#{r:02x}{g:02x}{b:02x}"), f32::from(a) / 255.0);
                    }
                }
                if ftype == 0x13 {
                    let _focal = bits.read_u16()?;
                }
                fills.push(color);
            }
            0x40..=0x43 => {
                let _bmp_id = bits.read_u16()?;
                let has_scale = bits.read_ub(1)? != 0;
                if has_scale {
                    let nb = bits.read_ub(5)? as usize;
                    let _ = bits.read_sb(nb)?;
                    let _ = bits.read_sb(nb)?;
                }
                let has_rot = bits.read_ub(1)? != 0;
                if has_rot {
                    let nb = bits.read_ub(5)? as usize;
                    let _ = bits.read_sb(nb)?;
                    let _ = bits.read_sb(nb)?;
                }
                let tnb = bits.read_ub(5)? as usize;
                let _ = bits.read_sb(tnb)?;
                let _ = bits.read_sb(tnb)?;
                bits.align();
                fills.push(("#cccccc".to_owned(), 1.0));
            }
            _ => return None,
        }
    }
    Some(fills)
}

fn parse_swf_line_styles(bits: &mut SwfBits<'_>, tag_type: u16) -> Option<Vec<(f32, String, f32)>> {
    let mut cnt = usize::from(bits.read_u8()?);
    if cnt == 0xff && tag_type >= 22 {
        cnt = usize::from(bits.read_u16()?);
    }
    if cnt > 4096 {
        return None;
    }
    let has_alpha = tag_type >= 32;
    let mut lines = Vec::with_capacity(cnt);
    for _ in 0..cnt {
        let width_twips = bits.read_u16()?;
        if tag_type == 83 {
            let flags1 = bits.read_u8()?;
            let flags2 = bits.read_u8()?;
            let join_style = (flags1 >> 4) & 0x03;
            let has_fill = (flags1 & 0x08) != 0;
            let _ = flags2;
            if join_style == 2 {
                let _miter = bits.read_u16()?;
            }
            if has_fill {
                // Nested Single FILLSTYLE
                let sub = parse_swf_fill_styles_one(bits, tag_type)?;
                lines.push(((f32::from(width_twips) / 20.0).max(0.5), sub.0, sub.1));
            } else {
                let r = bits.read_u8()?;
                let g = bits.read_u8()?;
                let b = bits.read_u8()?;
                let a = bits.read_u8()?;
                lines.push((
                    (f32::from(width_twips) / 20.0).max(0.5),
                    format!("#{r:02x}{g:02x}{b:02x}"),
                    f32::from(a) / 255.0,
                ));
            }
        } else {
            let r = bits.read_u8()?;
            let g = bits.read_u8()?;
            let b = bits.read_u8()?;
            let a = if has_alpha { bits.read_u8()? } else { 255 };
            lines.push((
                (f32::from(width_twips) / 20.0).max(0.5),
                format!("#{r:02x}{g:02x}{b:02x}"),
                f32::from(a) / 255.0,
            ));
        }
    }
    Some(lines)
}

fn parse_swf_fill_styles_one(bits: &mut SwfBits<'_>, tag_type: u16) -> Option<(String, f32)> {
    let ftype = bits.read_u8()?;
    let has_alpha = tag_type >= 32;
    if ftype == 0x00 {
        let r = bits.read_u8()?;
        let g = bits.read_u8()?;
        let b = bits.read_u8()?;
        let a = if has_alpha { bits.read_u8()? } else { 255 };
        Some((format!("#{r:02x}{g:02x}{b:02x}"), f32::from(a) / 255.0))
    } else {
        None
    }
}

/// Decode a Flash SWF `DefineShape` (2), `DefineShape2` (22), `DefineShape3` (32), or
/// `DefineShape4` (83) tag into a clean SVG vector document (`(character_id, svg_xml)`).
pub fn decode_swf_shape_to_svg(tag_type: u16, payload: &[u8]) -> Option<(u16, String)> {
    if !matches!(tag_type, 2 | 22 | 32 | 83) || payload.len() < 8 {
        return None;
    }
    let shape_id = u16::from_le_bytes([payload[0], payload[1]]);
    let mut bits = SwfBits::new(payload, 2);
    let (xmin, xmax, ymin, ymax) = bits.read_rect()?;
    if tag_type == 83 {
        let _edge_bounds = bits.read_rect()?;
        let _flags = bits.read_u8()?;
    }
    let mut fills = parse_swf_fill_styles(&mut bits, tag_type)?;
    let mut lines = parse_swf_line_styles(&mut bits, tag_type)?;
    let num_bits = bits.read_u8()?;
    let mut fill_bits = usize::from(num_bits >> 4);
    let mut line_bits = usize::from(num_bits & 0x0f);

    let vx = xmin as f32 / 20.0;
    let vy = ymin as f32 / 20.0;
    let vw = ((xmax - xmin) as f32 / 20.0).max(1.0);
    let vh = ((ymax - ymin) as f32 / 20.0).max(1.0);

    let mut svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"{vx:.2} {vy:.2} {vw:.2} {vh:.2}\" width=\"{vw:.0}\" height=\"{vh:.0}\">\n"
    );
    let mut cur_x = 0i32;
    let mut cur_y = 0i32;
    let mut fill0: usize = 0;
    let mut fill1: usize = 0;
    let mut line_idx: usize = 0;
    let mut cur_path = String::new();

    let flush_path = |svg: &mut String,
                      path: &mut String,
                      f0: usize,
                      f1: usize,
                      ls: usize,
                      fills: &[(String, f32)],
                      lines: &[(f32, String, f32)]| {
        if path.is_empty() {
            return;
        }
        let active_fill = if f1 > 0 { f1 } else { f0 };
        let mut attrs = String::new();
        if active_fill > 0
            && let Some((col, alpha)) = fills.get(active_fill - 1)
        {
            let _ = write!(attrs, " fill=\"{col}\"");
            if *alpha < 0.999 {
                let _ = write!(attrs, " fill-opacity=\"{alpha:.3}\"");
            }
        } else {
            attrs.push_str(" fill=\"none\"");
        }
        if ls > 0
            && let Some((w, col, alpha)) = lines.get(ls - 1)
        {
            let _ = write!(
                attrs,
                " stroke=\"{col}\" stroke-width=\"{w:.2}\" stroke-linecap=\"round\" stroke-linejoin=\"round\""
            );
            if *alpha < 0.999 {
                let _ = write!(attrs, " stroke-opacity=\"{alpha:.3}\"");
            }
        }
        let _ = writeln!(svg, "  <path d=\"{}\"{attrs}/>", path.trim());
        path.clear();
    };

    for _ in 0..65_536 {
        let Some(type_flag) = bits.read_ub(1) else {
            break;
        };
        if type_flag == 0 {
            let Some(flags) = bits.read_ub(5) else {
                break;
            };
            if flags == 0 {
                break; // EndShapeRecord
            }
            flush_path(
                &mut svg,
                &mut cur_path,
                fill0,
                fill1,
                line_idx,
                &fills,
                &lines,
            );
            if (flags & 0x01) != 0 {
                let mb = bits.read_ub(5)? as usize;
                cur_x = bits.read_sb(mb)?;
                cur_y = bits.read_sb(mb)?;
            }
            if (flags & 0x02) != 0 {
                fill0 = bits.read_ub(fill_bits)? as usize;
            }
            if (flags & 0x04) != 0 {
                fill1 = bits.read_ub(fill_bits)? as usize;
            }
            if (flags & 0x08) != 0 {
                line_idx = bits.read_ub(line_bits)? as usize;
            }
            if (flags & 0x10) != 0 && tag_type >= 22 {
                bits.align();
                fills = parse_swf_fill_styles(&mut bits, tag_type)?;
                lines = parse_swf_line_styles(&mut bits, tag_type)?;
                let nb = bits.read_u8()?;
                fill_bits = usize::from(nb >> 4);
                line_bits = usize::from(nb & 0x0f);
                let _ = bits.byte_pos();
            }
            let _ = write!(
                cur_path,
                "M {:.2} {:.2} ",
                cur_x as f32 / 20.0,
                cur_y as f32 / 20.0
            );
        } else {
            let straight = bits.read_ub(1)? == 1;
            let nbits = (bits.read_ub(4)? as usize) + 2;
            if cur_path.is_empty() {
                let _ = write!(
                    cur_path,
                    "M {:.2} {:.2} ",
                    cur_x as f32 / 20.0,
                    cur_y as f32 / 20.0
                );
            }
            if straight {
                let general = bits.read_ub(1)? == 1;
                let (dx, dy) = if general {
                    (bits.read_sb(nbits)?, bits.read_sb(nbits)?)
                } else if bits.read_ub(1)? == 1 {
                    (0, bits.read_sb(nbits)?)
                } else {
                    (bits.read_sb(nbits)?, 0)
                };
                cur_x = cur_x.saturating_add(dx);
                cur_y = cur_y.saturating_add(dy);
                let _ = write!(
                    cur_path,
                    "L {:.2} {:.2} ",
                    cur_x as f32 / 20.0,
                    cur_y as f32 / 20.0
                );
            } else {
                let cdx = bits.read_sb(nbits)?;
                let cdy = bits.read_sb(nbits)?;
                let adx = bits.read_sb(nbits)?;
                let ady = bits.read_sb(nbits)?;
                let cx = cur_x.saturating_add(cdx);
                let cy = cur_y.saturating_add(cdy);
                cur_x = cx.saturating_add(adx);
                cur_y = cy.saturating_add(ady);
                let _ = write!(
                    cur_path,
                    "Q {:.2} {:.2} {:.2} {:.2} ",
                    cx as f32 / 20.0,
                    cy as f32 / 20.0,
                    cur_x as f32 / 20.0,
                    cur_y as f32 / 20.0
                );
            }
        }
    }
    flush_path(
        &mut svg,
        &mut cur_path,
        fill0,
        fill1,
        line_idx,
        &fills,
        &lines,
    );
    svg.push_str("</svg>\n");
    Some((shape_id, svg))
}

// ============================================================================
// 3. Ren'Py `RPA-3.0` / `RPA-2.0` Unpacker & `.rpyc` (`RENPY RPC2`) Decompiler
// ============================================================================

#[derive(Debug, Clone)]
enum PickleVal {
    Mark,
    None,
    Bool(bool),
    Int(i64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<PickleVal>),
    Tuple(Vec<PickleVal>),
    Dict(Vec<(PickleVal, PickleVal)>),
    Global(String, String),
    Obj { cls: String, state: Box<PickleVal> },
}

fn parse_safe_pickle(data: &[u8]) -> Result<PickleVal> {
    let mut pos = 0usize;
    let mut stack: Vec<PickleVal> = Vec::new();
    let mut memo: HashMap<u32, PickleVal> = HashMap::new();
    let mut next_memo = 0u32;
    let mut steps = 0usize;

    let pop_to_mark = |st: &mut Vec<PickleVal>| -> Vec<PickleVal> {
        let mut items = Vec::new();
        while let Some(v) = st.pop() {
            if matches!(v, PickleVal::Mark) {
                break;
            }
            items.push(v);
        }
        items.reverse();
        items
    };

    let read_line = |d: &[u8], p: &mut usize| -> Option<String> {
        let start = *p;
        while *p < d.len() && d[*p] != b'\n' {
            *p += 1;
        }
        let end = *p;
        if *p < d.len() {
            *p += 1;
        }
        Some(
            String::from_utf8_lossy(&d[start..end])
                .trim_end_matches('\r')
                .to_owned(),
        )
    };

    while pos < data.len() && steps < 500_000 {
        steps += 1;
        let op = data[pos];
        pos += 1;
        match op {
            0x80 => {
                // PROTO
                pos = pos.checked_add(1).context("PROTO")?;
            }
            0x95 => {
                // FRAME (u64 length)
                pos = pos.checked_add(8).context("FRAME")?;
            }
            b'.' => {
                return stack.pop().context("empty pickle stack at STOP");
            }
            b'(' => stack.push(PickleVal::Mark),
            b'N' => stack.push(PickleVal::None),
            0x88 => stack.push(PickleVal::Bool(true)),
            0x89 => stack.push(PickleVal::Bool(false)),
            b'K' => {
                let v = *data.get(pos).context("BININT1")?;
                pos += 1;
                stack.push(PickleVal::Int(i64::from(v)));
            }
            b'M' => {
                let b = data.get(pos..pos + 2).context("BININT2")?;
                pos += 2;
                stack.push(PickleVal::Int(i64::from(u16::from_le_bytes([b[0], b[1]]))));
            }
            b'J' => {
                let b = data.get(pos..pos + 4).context("BININT")?;
                pos += 4;
                stack.push(PickleVal::Int(i64::from(i32::from_le_bytes([
                    b[0], b[1], b[2], b[3],
                ]))));
            }
            b'I' | b'L' => {
                let ln = read_line(data, &mut pos).context("INT line")?;
                let clean = ln.trim_end_matches('L');
                let v = clean.parse::<i64>().unwrap_or(0);
                stack.push(PickleVal::Int(v));
            }
            0x8a => {
                // LONG1
                let n = usize::from(*data.get(pos).context("LONG1 len")?);
                pos += 1;
                let b = data.get(pos..pos + n).context("LONG1 bytes")?;
                pos += n;
                let mut val = 0i64;
                for (i, &byte) in b.iter().enumerate().take(8) {
                    val |= i64::from(byte) << (i * 8);
                }
                if n > 0 && n < 8 && (b[n - 1] & 0x80) != 0 {
                    val |= !0i64 << (n * 8);
                }
                stack.push(PickleVal::Int(val));
            }
            b'G' => {
                // BINFLOAT (f64 BE)
                pos = pos.checked_add(8).context("BINFLOAT")?;
                stack.push(PickleVal::Int(0));
            }
            0x8c => {
                // SHORT_BINUNICODE
                let n = usize::from(*data.get(pos).context("SHORT_BINUNICODE len")?);
                pos += 1;
                let b = data.get(pos..pos + n).context("SHORT_BINUNICODE bytes")?;
                pos += n;
                stack.push(PickleVal::Str(String::from_utf8_lossy(b).into_owned()));
            }
            b'X' | b'T' => {
                // BINUNICODE / BINSTRING
                let n = read_u32_at(data, &mut pos).context("BINUNICODE len")? as usize;
                ensure!(n <= 16 * 1024 * 1024, "pickle string too large");
                let b = data.get(pos..pos + n).context("BINUNICODE bytes")?;
                pos += n;
                stack.push(PickleVal::Str(String::from_utf8_lossy(b).into_owned()));
            }
            0x8d => {
                // BINUNICODE8
                let n = read_i64_at(data, &mut pos).context("BINUNICODE8")? as usize;
                ensure!(n <= 16 * 1024 * 1024, "BINUNICODE8 too large");
                let b = data.get(pos..pos + n).context("BINUNICODE8 bytes")?;
                pos += n;
                stack.push(PickleVal::Str(String::from_utf8_lossy(b).into_owned()));
            }
            b'U' | b'C' => {
                // SHORT_BINSTRING / SHORT_BINBYTES
                let n = usize::from(*data.get(pos).context("SHORT_BINBYTES len")?);
                pos += 1;
                let b = data.get(pos..pos + n).context("SHORT_BINBYTES")?;
                pos += n;
                if op == b'C' {
                    stack.push(PickleVal::Bytes(b.to_vec()));
                } else {
                    stack.push(PickleVal::Str(String::from_utf8_lossy(b).into_owned()));
                }
            }
            b'B' => {
                // BINBYTES
                let n = read_u32_at(data, &mut pos).context("BINBYTES len")? as usize;
                ensure!(n <= 16 * 1024 * 1024, "BINBYTES too large");
                let b = data.get(pos..pos + n).context("BINBYTES")?;
                pos += n;
                stack.push(PickleVal::Bytes(b.to_vec()));
            }
            b'S' | b'V' => {
                let ln = read_line(data, &mut pos).context("STRING line")?;
                let unq = ln.trim_matches(|c| c == '\'' || c == '"').to_owned();
                stack.push(PickleVal::Str(unq));
            }
            b']' => stack.push(PickleVal::List(Vec::new())),
            b'l' => {
                let items = pop_to_mark(&mut stack);
                stack.push(PickleVal::List(items));
            }
            b'a' => {
                let item = stack.pop().context("APPEND item")?;
                if let Some(PickleVal::List(list)) = stack.last_mut() {
                    list.push(item);
                }
            }
            b'e' => {
                let mut items = pop_to_mark(&mut stack);
                if let Some(PickleVal::List(list)) = stack.last_mut() {
                    list.append(&mut items);
                }
            }
            b')' => stack.push(PickleVal::Tuple(Vec::new())),
            0x85 => {
                let a = stack.pop().context("TUPLE1")?;
                stack.push(PickleVal::Tuple(vec![a]));
            }
            0x86 => {
                let b = stack.pop().context("TUPLE2 b")?;
                let a = stack.pop().context("TUPLE2 a")?;
                stack.push(PickleVal::Tuple(vec![a, b]));
            }
            0x87 => {
                let c = stack.pop().context("TUPLE3 c")?;
                let b = stack.pop().context("TUPLE3 b")?;
                let a = stack.pop().context("TUPLE3 a")?;
                stack.push(PickleVal::Tuple(vec![a, b, c]));
            }
            b't' => {
                let items = pop_to_mark(&mut stack);
                stack.push(PickleVal::Tuple(items));
            }
            b'}' => stack.push(PickleVal::Dict(Vec::new())),
            b'd' => {
                let items = pop_to_mark(&mut stack);
                let mut pairs = Vec::new();
                let mut it = items.into_iter();
                while let (Some(k), Some(v)) = (it.next(), it.next()) {
                    pairs.push((k, v));
                }
                stack.push(PickleVal::Dict(pairs));
            }
            b's' => {
                let v = stack.pop().context("SETITEM val")?;
                let k = stack.pop().context("SETITEM key")?;
                if let Some(PickleVal::Dict(d)) = stack.last_mut() {
                    d.push((k, v));
                }
            }
            b'u' => {
                let items = pop_to_mark(&mut stack);
                if let Some(PickleVal::Dict(d)) = stack.last_mut() {
                    let mut it = items.into_iter();
                    while let (Some(k), Some(v)) = (it.next(), it.next()) {
                        d.push((k, v));
                    }
                }
            }
            b'q' => {
                let idx = u32::from(*data.get(pos).context("BINPUT")?);
                pos += 1;
                if let Some(top) = stack.last().cloned() {
                    memo.insert(idx, top);
                    next_memo = next_memo.max(idx + 1);
                }
            }
            b'r' => {
                let idx = read_u32_at(data, &mut pos).context("LONG_BINPUT")?;
                if let Some(top) = stack.last().cloned() {
                    memo.insert(idx, top);
                    next_memo = next_memo.max(idx + 1);
                }
            }
            0x94 => {
                // MEMOIZE
                if let Some(top) = stack.last().cloned() {
                    memo.insert(next_memo, top);
                    next_memo += 1;
                }
            }
            b'p' => {
                let ln = read_line(data, &mut pos).context("PUT")?;
                if let Ok(idx) = ln.parse::<u32>()
                    && let Some(top) = stack.last().cloned()
                {
                    memo.insert(idx, top);
                    next_memo = next_memo.max(idx + 1);
                }
            }
            b'h' => {
                let idx = u32::from(*data.get(pos).context("BINGET")?);
                pos += 1;
                stack.push(memo.get(&idx).cloned().unwrap_or(PickleVal::None));
            }
            b'j' => {
                let idx = read_u32_at(data, &mut pos).context("LONG_BINGET")?;
                stack.push(memo.get(&idx).cloned().unwrap_or(PickleVal::None));
            }
            b'g' => {
                let ln = read_line(data, &mut pos).context("GET")?;
                let idx = ln.parse::<u32>().unwrap_or(0);
                stack.push(memo.get(&idx).cloned().unwrap_or(PickleVal::None));
            }
            b'c' => {
                let m = read_line(data, &mut pos).context("GLOBAL mod")?;
                let n = read_line(data, &mut pos).context("GLOBAL name")?;
                stack.push(PickleVal::Global(m, n));
            }
            0x93 => {
                // STACK_GLOBAL
                let n = match stack.pop() {
                    Some(PickleVal::Str(s)) => s,
                    _ => String::new(),
                };
                let m = match stack.pop() {
                    Some(PickleVal::Str(s)) => s,
                    _ => String::new(),
                };
                stack.push(PickleVal::Global(m, n));
            }
            0x81 | b'R' => {
                // NEWOBJ / REDUCE
                let args = stack.pop().unwrap_or(PickleVal::None);
                let cls = match stack.pop() {
                    Some(PickleVal::Global(m, n)) => format!("{m}.{n}"),
                    _ => "object".to_owned(),
                };
                stack.push(PickleVal::Obj {
                    cls,
                    state: Box::new(args),
                });
            }
            b'b' => {
                // BUILD
                let st = stack.pop().unwrap_or(PickleVal::None);
                if let Some(PickleVal::Obj { state, .. }) = stack.last_mut() {
                    *state = Box::new(st);
                }
            }
            b'0' => {
                let _ = stack.pop();
            }
            b'2' => {
                if let Some(top) = stack.last().cloned() {
                    stack.push(top);
                }
            }
            _ => bail!("unsupported pickle opcode 0x{op:02x}"),
        }
    }
    bail!("pickle stream did not terminate cleanly")
}

/// Unpack a Ren'Py `RPA-3.0` or `RPA-2.0` archive into `(relative_path, file_bytes)` pairs.
pub fn unpack_renpy_rpa(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    ensure!(
        bytes.starts_with(b"RPA-3.0 ") || bytes.starts_with(b"RPA-2.0 "),
        "missing RPA-3.0 / RPA-2.0 header"
    );
    let nl = bytes
        .iter()
        .take(128)
        .position(|&b| b == b'\n')
        .context("missing newline in RPA header")?;
    let hdr = std::str::from_utf8(&bytes[..nl]).context("RPA header UTF-8")?;
    let parts: Vec<&str> = hdr.split_whitespace().collect();
    let is_v3 = parts[0] == "RPA-3.0";
    ensure!(
        parts.len() >= if is_v3 { 3 } else { 2 },
        "malformed RPA header fields"
    );
    let index_offset =
        usize::from_str_radix(parts[1], 16).context("parsing RPA hex index offset")?;
    let key: u64 = if is_v3 {
        u64::from_str_radix(parts[2], 16).context("parsing RPA-3.0 hex key")?
    } else {
        0
    };
    ensure!(index_offset < bytes.len(), "RPA index offset out of bounds");

    let mut zdec = ZlibDecoder::new(&bytes[index_offset..]);
    let mut raw_pickle = Vec::new();
    zdec.by_ref()
        .take(32 * 1024 * 1024)
        .read_to_end(&mut raw_pickle)
        .context("decompressing RPA zlib index")?;

    let root = parse_safe_pickle(&raw_pickle)?;
    let PickleVal::Dict(entries) = root else {
        bail!("RPA pickle root is not a dict");
    };

    let mut out = Vec::with_capacity(entries.len().min(4096));
    for (k, v) in entries {
        let path = match k {
            PickleVal::Str(s) => s,
            PickleVal::Bytes(b) => String::from_utf8_lossy(&b).into_owned(),
            _ => continue,
        };
        let PickleVal::List(chunks) = v else {
            continue;
        };
        let mut file_buf = Vec::new();
        for ch in chunks {
            let PickleVal::Tuple(t) = ch else {
                continue;
            };
            if t.len() < 2 {
                continue;
            }
            let (PickleVal::Int(raw_off), PickleVal::Int(raw_len)) = (&t[0], &t[1]) else {
                continue;
            };
            let off = ((*raw_off as u64) ^ key) as usize;
            let len = ((*raw_len as u64) ^ key) as usize;
            if len > MAX_DECOMPRESSED_BYTES {
                continue;
            }
            if let Some(t2) = t.get(2) {
                match t2 {
                    PickleVal::Bytes(pfx) => file_buf.extend_from_slice(pfx),
                    PickleVal::Str(pfx) => file_buf.extend_from_slice(pfx.as_bytes()),
                    _ => {}
                }
            }
            if let Some(slice) = bytes.get(off..off.saturating_add(len)) {
                file_buf.extend_from_slice(slice);
            }
        }
        out.push((path, file_buf));
    }
    Ok(out)
}

fn pickle_dict_lookup<'a>(val: &'a PickleVal, key: &str) -> Option<&'a PickleVal> {
    match val {
        PickleVal::Dict(pairs) => pairs.iter().find_map(|(k, v)| match k {
            PickleVal::Str(s) if s == key => Some(v),
            _ => None,
        }),
        PickleVal::Tuple(items) => items.iter().find_map(|it| pickle_dict_lookup(it, key)),
        _ => None,
    }
}

fn pickle_str(val: Option<&PickleVal>) -> Option<&str> {
    match val? {
        PickleVal::Str(s) => Some(s.as_str()),
        PickleVal::Bool(b) => Some(if *b { "True" } else { "False" }),
        _ => None,
    }
}

fn emit_renpy_ast(val: &PickleVal, indent: usize, out: &mut String, depth: usize) {
    if depth > 64 {
        return;
    }
    let pad = "    ".repeat(indent);
    match val {
        PickleVal::List(items) | PickleVal::Tuple(items) => {
            for it in items {
                emit_renpy_ast(it, indent, out, depth + 1);
            }
        }
        PickleVal::Obj { cls, state } => {
            let short = cls.rsplit('.').next().unwrap_or(cls.as_str());
            match short {
                "Label" => {
                    if let Some(name) = pickle_str(pickle_dict_lookup(state, "name")) {
                        let _ = writeln!(out, "{pad}label {name}:");
                        if let Some(blk) = pickle_dict_lookup(state, "block") {
                            emit_renpy_ast(blk, indent + 1, out, depth + 1);
                        }
                    }
                }
                "Define" => {
                    let var = pickle_str(pickle_dict_lookup(state, "varname")).unwrap_or("var");
                    let code = pickle_dict_lookup(state, "code")
                        .and_then(|c| match c {
                            PickleVal::Obj { state: cs, .. } => {
                                pickle_str(pickle_dict_lookup(cs, "source"))
                            }
                            PickleVal::Str(s) => Some(s.as_str()),
                            _ => None,
                        })
                        .unwrap_or("Character('Unknown')");
                    let _ = writeln!(out, "{pad}define {var} = {code}");
                }
                "Default" => {
                    let var = pickle_str(pickle_dict_lookup(state, "varname")).unwrap_or("state");
                    let code = pickle_dict_lookup(state, "code")
                        .and_then(|c| match c {
                            PickleVal::Obj { state: cs, .. } => {
                                pickle_str(pickle_dict_lookup(cs, "source"))
                            }
                            PickleVal::Str(s) => Some(s.as_str()),
                            _ => None,
                        })
                        .unwrap_or("None");
                    let _ = writeln!(out, "{pad}default {var} = {code}");
                }
                "Say" => {
                    let what = pickle_str(pickle_dict_lookup(state, "what")).unwrap_or("");
                    let esc = what.replace('"', "\\\"");
                    if let Some(who) = pickle_str(pickle_dict_lookup(state, "who"))
                        && !who.is_empty()
                    {
                        let _ = writeln!(out, "{pad}{who} \"{esc}\"");
                    } else {
                        let _ = writeln!(out, "{pad}\"{esc}\"");
                    }
                }
                "Scene" | "Show" | "Hide" => {
                    let kw = short.to_ascii_lowercase();
                    let imspec = pickle_dict_lookup(state, "imspec")
                        .and_then(|im| match im {
                            PickleVal::Tuple(t) => t.first(),
                            _ => None,
                        })
                        .and_then(|first| match first {
                            PickleVal::Tuple(words) | PickleVal::List(words) => {
                                let parts: Vec<&str> =
                                    words.iter().filter_map(|w| pickle_str(Some(w))).collect();
                                (!parts.is_empty()).then(|| parts.join(" "))
                            }
                            PickleVal::Str(s) => Some(s.clone()),
                            _ => None,
                        })
                        .unwrap_or_else(|| "bg".to_owned());
                    let _ = writeln!(out, "{pad}{kw} {imspec}");
                }
                "Menu" => {
                    let _ = writeln!(out, "{pad}menu:");
                    if let Some(PickleVal::List(items)) = pickle_dict_lookup(state, "items") {
                        for item in items {
                            if let PickleVal::Tuple(t) = item
                                && let Some(caption) = pickle_str(t.first())
                            {
                                let _ =
                                    writeln!(out, "{pad}    \"{}\":", caption.replace('"', "\\\""));
                                if let Some(blk) = t.get(2) {
                                    emit_renpy_ast(blk, indent + 2, out, depth + 1);
                                }
                            }
                        }
                    }
                }
                "Jump" => {
                    if let Some(tgt) = pickle_str(pickle_dict_lookup(state, "target")) {
                        let _ = writeln!(out, "{pad}jump {tgt}");
                    }
                }
                "Call" => {
                    if let Some(lbl) = pickle_str(pickle_dict_lookup(state, "label")) {
                        let _ = writeln!(out, "{pad}call {lbl}");
                    }
                }
                "Return" => {
                    let _ = writeln!(out, "{pad}return");
                }
                "UserStatement" => {
                    if let Some(line) = pickle_str(pickle_dict_lookup(state, "line")) {
                        let _ = writeln!(out, "{pad}{line}");
                    }
                }
                "Init" => {
                    if let Some(blk) = pickle_dict_lookup(state, "block") {
                        emit_renpy_ast(blk, indent, out, depth + 1);
                    }
                }
                _ => {
                    if let Some(blk) = pickle_dict_lookup(state, "block") {
                        emit_renpy_ast(blk, indent, out, depth + 1);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Decompile a Ren'Py `.rpyc` (`RENPY RPC2` slot container or raw zlib AST pickle) into `.rpy`.
pub fn decompile_renpy_rpyc(bytes: &[u8]) -> Result<String> {
    let zlib_slice = if bytes.starts_with(b"RENPY RPC2") {
        ensure!(bytes.len() >= 22, "RENPY RPC2 header truncated");
        let mut pos = 10usize;
        let mut slot1 = None;
        for _ in 0..16 {
            let Some(sid) = read_u32_at(bytes, &mut pos) else {
                break;
            };
            if sid == 0 {
                break;
            }
            let start = read_u32_at(bytes, &mut pos).context("RPC2 start")? as usize;
            let len = read_u32_at(bytes, &mut pos).context("RPC2 len")? as usize;
            if sid == 1 {
                slot1 = bytes.get(start..start.saturating_add(len));
                break;
            }
        }
        slot1.context("RENPY RPC2 slot 1 missing")?
    } else {
        bytes
    };

    let mut zdec = ZlibDecoder::new(zlib_slice);
    let mut raw_pickle = Vec::new();
    zdec.by_ref()
        .take(32 * 1024 * 1024)
        .read_to_end(&mut raw_pickle)
        .context("decompressing RPYC zlib stream")?;

    let root = parse_safe_pickle(&raw_pickle)?;
    let stmts = match &root {
        PickleVal::Tuple(t) if t.len() >= 2 => &t[1],
        other => other,
    };
    let mut out = String::from("# Decompiled from Ren'Py RPYC AST by Cuts Anything\n");
    emit_renpy_ast(stmts, 0, &mut out, 0);
    Ok(out)
}

// ============================================================================
// 4. Spine 2D Binary Skeleton (`.skel`) -> Spine `.json` Converter
// ============================================================================

struct SpineReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SpineReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_bool(&mut self) -> Option<bool> {
        self.read_u8().map(|b| b != 0)
    }

    fn read_i32_be(&mut self) -> Option<i32> {
        let b = self.data.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_f32_be(&mut self) -> Option<f32> {
        self.read_i32_be().map(|v| f32::from_bits(v as u32))
    }

    fn read_varint(&mut self, optimize_positive: bool) -> Option<i32> {
        let mut result = 0i32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let b = self.read_u8()?;
            result |= i32::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Some(if optimize_positive {
                    result
                } else {
                    ((result as u32 >> 1) as i32) ^ -(result & 1)
                });
            }
            shift += 7;
        }
        None
    }

    fn read_string(&mut self) -> Option<Option<String>> {
        let len = self.read_varint(true)?;
        if len == 0 {
            return Some(None);
        }
        if len < 0 {
            return None;
        }
        let byte_len = (len as usize) - 1;
        if byte_len > 65_536 {
            return None;
        }
        let b = self.data.get(self.pos..self.pos + byte_len)?;
        self.pos += byte_len;
        Some(Some(String::from_utf8_lossy(b).into_owned()))
    }

    fn read_rgba_hex(&mut self) -> Option<String> {
        let b = self.data.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(format!("{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3]))
    }
}

/// Convert a Spine 2D 3.8 / 4.x binary `.skel` file into a structured Spine `.json` document.
pub fn convert_spine_skel_to_json(bytes: &[u8]) -> Result<Value> {
    ensure!(bytes.len() >= 16, "Spine .skel file too small");
    // Detect Spine 4.0+ (8-byte raw binary hash + varint version string `"4.0..."` / `"4.1..."` / `"4.2..."`)
    // vs Spine 3.8 (varint hash string + varint version string `"3.8..."`)
    let mut sr4 = SpineReader::new(&bytes[8..]);
    if let Some(Some(ver)) = sr4.read_string()
        && (ver.starts_with("4.0") || ver.starts_with("4.1") || ver.starts_with("4.2"))
    {
        let hash_val = u64::from_be_bytes(bytes[..8].try_into().unwrap());
        return parse_spine_body(&mut sr4, format!("{hash_val:016x}"), ver, true);
    }

    let mut sr3 = SpineReader::new(bytes);
    let hash = sr3
        .read_string()
        .context("Spine 3.8 hash string")?
        .unwrap_or_default();
    let ver = sr3
        .read_string()
        .context("Spine 3.8 version string")?
        .unwrap_or_default();
    ensure!(
        ver.starts_with("3.") || ver.starts_with("4."),
        "unrecognized Spine binary version '{ver}'"
    );
    let is_v4 = ver.starts_with("4.");
    parse_spine_body(&mut sr3, hash, ver, is_v4)
}

fn parse_spine_body(
    sr: &mut SpineReader<'_>,
    hash: String,
    version: String,
    is_v4: bool,
) -> Result<Value> {
    let is_v37 = version.starts_with("3.7");
    let (x, y) = if is_v37 {
        (0.0f32, 0.0f32)
    } else {
        (
            sr.read_f32_be().context("spine x")?,
            sr.read_f32_be().context("spine y")?,
        )
    };
    let width = sr.read_f32_be().context("spine width")?;
    let height = sr.read_f32_be().context("spine height")?;
    if is_v4 && (version.starts_with("4.1") || version.starts_with("4.2")) {
        let _ref_scale = sr.read_f32_be();
    }
    let nonessential = sr.read_bool().context("spine nonessential")?;
    let mut fps = 30.0f32;
    let mut images_path = String::new();
    let mut audio_path = String::new();
    if nonessential {
        fps = sr.read_f32_be().unwrap_or(30.0);
        images_path = sr.read_string().flatten().unwrap_or_default();
        audio_path = sr.read_string().flatten().unwrap_or_default();
    }

    // Shared string table (absent in Spine 3.7)
    let strings = if is_v37 {
        Vec::new()
    } else {
        let str_cnt = sr.read_varint(true).unwrap_or(0).max(0) as usize;
        ensure!(str_cnt <= MAX_ITEMS, "Spine string table too large");
        let mut pool = Vec::with_capacity(str_cnt.min(4096));
        for _ in 0..str_cnt {
            pool.push(sr.read_string().flatten().unwrap_or_default());
        }
        pool
    };
    let read_str_ref = |r: &mut SpineReader<'_>, pool: &[String]| -> Option<Option<String>> {
        if is_v37 {
            r.read_string()
        } else {
            let idx = r.read_varint(true)?;
            if idx == 0 {
                Some(None)
            } else {
                Some(pool.get((idx - 1) as usize).cloned())
            }
        }
    };

    // Bones
    let bone_cnt = sr.read_varint(true).unwrap_or(0).max(0) as usize;
    ensure!(bone_cnt <= 16_384, "Spine bone count too large");
    let mut bone_names = Vec::with_capacity(bone_cnt);
    let mut bones_json = Vec::with_capacity(bone_cnt);
    for i in 0..bone_cnt {
        let name = sr
            .read_string()
            .flatten()
            .unwrap_or_else(|| format!("bone_{i}"));
        let parent = if i == 0 {
            None
        } else {
            let pidx = sr.read_varint(true).unwrap_or(0).max(0) as usize;
            bone_names.get(pidx).cloned()
        };
        let rotation = sr.read_f32_be().unwrap_or(0.0);
        let bx = sr.read_f32_be().unwrap_or(0.0);
        let by = sr.read_f32_be().unwrap_or(0.0);
        let scale_x = sr.read_f32_be().unwrap_or(1.0);
        let scale_y = sr.read_f32_be().unwrap_or(1.0);
        let shear_x = sr.read_f32_be().unwrap_or(0.0);
        let shear_y = sr.read_f32_be().unwrap_or(0.0);
        let length = sr.read_f32_be().unwrap_or(0.0);
        let _transform_mode = sr.read_varint(true).unwrap_or(0);
        if !is_v37 {
            let _skin_required = sr.read_bool().unwrap_or(false);
        }
        if nonessential {
            let _color = sr.read_rgba_hex();
            if is_v4 && (version.starts_with("4.1") || version.starts_with("4.2")) {
                let _icon = sr.read_string();
                let _visible = sr.read_bool();
            }
        }
        let mut bobj = serde_json::Map::new();
        bobj.insert("name".to_owned(), json!(name));
        if let Some(p) = parent {
            bobj.insert("parent".to_owned(), json!(p));
        }
        if length != 0.0 {
            bobj.insert("length".to_owned(), json!(length));
        }
        if bx != 0.0 {
            bobj.insert("x".to_owned(), json!(bx));
        }
        if by != 0.0 {
            bobj.insert("y".to_owned(), json!(by));
        }
        if rotation != 0.0 {
            bobj.insert("rotation".to_owned(), json!(rotation));
        }
        if (scale_x - 1.0).abs() > 1e-5 {
            bobj.insert("scaleX".to_owned(), json!(scale_x));
        }
        if (scale_y - 1.0).abs() > 1e-5 {
            bobj.insert("scaleY".to_owned(), json!(scale_y));
        }
        if shear_x != 0.0 {
            bobj.insert("shearX".to_owned(), json!(shear_x));
        }
        if shear_y != 0.0 {
            bobj.insert("shearY".to_owned(), json!(shear_y));
        }
        bone_names.push(name);
        bones_json.push(Value::Object(bobj));
    }

    // Slots
    let slot_cnt = sr.read_varint(true).unwrap_or(0).max(0) as usize;
    let mut slots_json = Vec::new();
    if slot_cnt <= 16_384 {
        for i in 0..slot_cnt {
            let Some(sname_opt) = sr.read_string() else {
                break;
            };
            let sname = sname_opt.unwrap_or_else(|| format!("slot_{i}"));
            let bidx = sr.read_varint(true).unwrap_or(0).max(0) as usize;
            let bone = bone_names
                .get(bidx)
                .cloned()
                .unwrap_or_else(|| "root".to_owned());
            let color = sr.read_rgba_hex().unwrap_or_else(|| "ffffffff".to_owned());
            let dark = sr.read_rgba_hex().unwrap_or_default();
            let attachment = read_str_ref(sr, &strings).flatten();
            let blend_idx = sr.read_varint(true).unwrap_or(0);
            let blend = match blend_idx {
                1 => "additive",
                2 => "multiply",
                3 => "screen",
                _ => "normal",
            };
            if is_v4 && (version.starts_with("4.1") || version.starts_with("4.2")) && nonessential {
                let _visible = sr.read_bool();
            }
            let mut sobj = serde_json::Map::new();
            sobj.insert("name".to_owned(), json!(sname));
            sobj.insert("bone".to_owned(), json!(bone));
            if color != "ffffffff" {
                sobj.insert("color".to_owned(), json!(color));
            }
            let _ = dark;
            if let Some(att) = attachment {
                sobj.insert("attachment".to_owned(), json!(att));
            }
            if blend != "normal" {
                sobj.insert("blend".to_owned(), json!(blend));
            }
            slots_json.push(Value::Object(sobj));
        }
    }

    // Constraints (safely skip when zero; stop skin parse cleanly if non-zero layout varies)
    let mut default_skin = serde_json::Map::new();
    let ik_cnt = sr.read_varint(true).unwrap_or(0);
    let tf_cnt = if ik_cnt == 0 {
        sr.read_varint(true).unwrap_or(0)
    } else {
        -1
    };
    let path_cnt = if tf_cnt == 0 {
        sr.read_varint(true).unwrap_or(0)
    } else {
        -1
    };
    if ik_cnt == 0 && tf_cnt == 0 && path_cnt == 0 {
        if let Some(slot_entry_cnt) = sr.read_varint(true)
            && (0..=16_384).contains(&slot_entry_cnt)
        {
            for _ in 0..slot_entry_cnt {
                let Some(slot_idx) = sr.read_varint(true) else {
                    break;
                };
                let slot_name = slots_json
                    .get(slot_idx.max(0) as usize)
                    .and_then(|s| s.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("slot")
                    .to_owned();
                let Some(att_cnt) = sr.read_varint(true) else {
                    break;
                };
                if !(0..=1024).contains(&att_cnt) {
                    break;
                }
                let mut slot_map = serde_json::Map::new();
                for _ in 0..att_cnt {
                    let Some(Some(att_name)) = read_str_ref(sr, &strings) else {
                        break;
                    };
                    let Some(Some(name_or_empty)) = read_str_ref(sr, &strings) else {
                        break;
                    };
                    let Some(att_type) = sr.read_u8() else {
                        break;
                    };
                    if att_type == 0 {
                        let path = read_str_ref(sr, &strings).flatten();
                        let rotation = sr.read_f32_be().unwrap_or(0.0);
                        let ax = sr.read_f32_be().unwrap_or(0.0);
                        let ay = sr.read_f32_be().unwrap_or(0.0);
                        let sx = sr.read_f32_be().unwrap_or(1.0);
                        let sy = sr.read_f32_be().unwrap_or(1.0);
                        let aw = sr.read_f32_be().unwrap_or(0.0);
                        let ah = sr.read_f32_be().unwrap_or(0.0);
                        let color = sr.read_rgba_hex().unwrap_or_else(|| "ffffffff".to_owned());
                        let mut obj = serde_json::Map::new();
                        obj.insert("type".to_owned(), json!("region"));
                        if let Some(p) = path.or_else(|| {
                            (!name_or_empty.is_empty()).then_some(name_or_empty.clone())
                        }) {
                            obj.insert("path".to_owned(), json!(p));
                        }
                        if rotation != 0.0 {
                            obj.insert("rotation".to_owned(), json!(rotation));
                        }
                        if ax != 0.0 {
                            obj.insert("x".to_owned(), json!(ax));
                        }
                        if ay != 0.0 {
                            obj.insert("y".to_owned(), json!(ay));
                        }
                        if (sx - 1.0).abs() > 1e-5 {
                            obj.insert("scaleX".to_owned(), json!(sx));
                        }
                        if (sy - 1.0).abs() > 1e-5 {
                            obj.insert("scaleY".to_owned(), json!(sy));
                        }
                        obj.insert("width".to_owned(), json!(aw));
                        obj.insert("height".to_owned(), json!(ah));
                        if color != "ffffffff" {
                            obj.insert("color".to_owned(), json!(color));
                        }
                        slot_map.insert(att_name, Value::Object(obj));
                    } else {
                        break;
                    }
                }
                if !slot_map.is_empty() {
                    default_skin.insert(slot_name, Value::Object(slot_map));
                }
            }
        }
    }

    let mut root = serde_json::Map::new();
    root.insert(
        "skeleton".to_owned(),
        json!({
            "hash": hash,
            "spine": version,
            "x": x,
            "y": y,
            "width": width,
            "height": height,
            "fps": fps,
            "images": images_path,
            "audio": audio_path,
            "recovered_strings": strings,
        }),
    );
    root.insert("bones".to_owned(), Value::Array(bones_json));
    root.insert("slots".to_owned(), Value::Array(slots_json));
    if !default_skin.is_empty() {
        let mut skins_obj = serde_json::Map::new();
        skins_obj.insert("default".to_owned(), Value::Object(default_skin));
        root.insert("skins".to_owned(), Value::Object(skins_obj));
    }
    Ok(Value::Object(root))
}

// ============================================================================
// 5. GameMaker `FORM` (`data.win` / `game.unx` / `game.droid`) Unpacker & GML VM
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GamemakerInspectReport {
    pub status: &'static str,
    pub game_name: String,
    pub bytecode_version: u8,
    pub window_width: u32,
    pub window_height: u32,
    pub total_size: usize,
    pub chunks: BTreeMap<String, usize>,
    pub strings_count: usize,
    pub textures_count: usize,
    pub audio_count: usize,
    pub code_entries_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GamemakerExtractReport {
    pub status: &'static str,
    pub input_path: String,
    pub game_name: String,
    pub bytecode_version: u8,
    pub textures_exported: usize,
    pub audio_exported: usize,
    pub scripts_decompiled: usize,
    pub strings_exported: usize,
    pub output_dir: String,
    pub manifest_path: String,
}

pub fn has_gamemaker_form_magic(bytes: &[u8]) -> bool {
    // GameMaker IFF starts with `FORM` + u32 LE size + `GEN8` chunk right at offset 8!
    // (Standard AIFF audio starts with `FORM` + u32 BE size + `AIFF`/`AIFC` at offset 8.)
    bytes.len() >= 16 && &bytes[..4] == b"FORM" && &bytes[8..12] == b"GEN8"
}

fn parse_iff_chunks(bytes: &[u8]) -> Result<BTreeMap<String, (usize, usize)>> {
    ensure!(
        has_gamemaker_form_magic(bytes),
        "not a GameMaker FORM+GEN8 data container"
    );
    let mut pos = 8usize;
    let mut map = BTreeMap::new();
    while pos + 8 <= bytes.len() && map.len() < 256 {
        let tag = String::from_utf8_lossy(&bytes[pos..pos + 4]).into_owned();
        let clen = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let data_start = pos + 8;
        let data_end = data_start.saturating_add(clen).min(bytes.len());
        map.insert(tag, (data_start, data_end));
        pos = data_end;
    }
    Ok(map)
}

fn read_gm_str_at(bytes: &[u8], ptr: usize) -> Option<String> {
    if ptr == 0 || ptr >= bytes.len() {
        return None;
    }
    // In GameMaker `STRG`, pointers often point either to the `u32 len` or directly to the UTF-8 C-string!
    if ptr >= 4 {
        let maybe_len = u32::from_le_bytes(bytes[ptr - 4..ptr].try_into().ok()?) as usize;
        if maybe_len <= 65_536
            && ptr + maybe_len < bytes.len()
            && bytes[ptr + maybe_len] == 0
            && !bytes[ptr..ptr + maybe_len].contains(&0)
        {
            return Some(String::from_utf8_lossy(&bytes[ptr..ptr + maybe_len]).into_owned());
        }
    }
    let len = u32::from_le_bytes(bytes.get(ptr..ptr + 4)?.try_into().ok()?) as usize;
    if len <= 65_536 && ptr + 4 + len <= bytes.len() && !bytes[ptr + 4..ptr + 4 + len].contains(&0)
    {
        return Some(String::from_utf8_lossy(&bytes[ptr + 4..ptr + 4 + len]).into_owned());
    }
    let nul = bytes[ptr..bytes.len().min(ptr + 1024)]
        .iter()
        .position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&bytes[ptr..ptr + nul]).into_owned())
}

fn parse_gm_strings(bytes: &[u8], chunk: (usize, usize)) -> Vec<String> {
    let mut out = Vec::new();
    let (s, e) = chunk;
    if s + 4 > e {
        return out;
    }
    let cnt = (u32::from_le_bytes(bytes[s..s + 4].try_into().unwrap()) as usize).min(MAX_ITEMS);
    for i in 0..cnt {
        let ppos = s + 4 + i * 4;
        if ppos + 4 > e {
            break;
        }
        let ptr = u32::from_le_bytes(bytes[ppos..ppos + 4].try_into().unwrap()) as usize;
        out.push(read_gm_str_at(bytes, ptr).unwrap_or_default());
    }
    out
}

fn lift_gml_vm_bytecode(words: &[u32], strings: &[String]) -> String {
    let mut out = String::new();
    let mut stack: Vec<String> = Vec::new();
    let pop = |st: &mut Vec<String>| st.pop().unwrap_or_else(|| "0".to_owned());
    let mut i = 0usize;
    while i < words.len() && i < 8192 {
        let w = words[i];
        i += 1;
        let op = ((w >> 24) & 0xff) as u8;
        let t1 = ((w >> 16) & 0x0f) as u8;
        let raw24 = w & 0x00ff_ffff;
        let off23 = if (w & 0x0040_0000) != 0 {
            ((w & 0x007f_ffff) | 0xff80_0000) as i32
        } else {
            (w & 0x007f_ffff) as i32
        };
        match op {
            0x07 => {} // conv
            0x08..=0x13 => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                let sym = match op {
                    0x08 => "*",
                    0x09 => "/",
                    0x0A => "div",
                    0x0B => "mod",
                    0x0C => "+",
                    0x0D => "-",
                    0x0E => "&",
                    0x0F => "|",
                    0x10 => "^",
                    0x11 => "==",
                    0x12 => "<<",
                    _ => ">>",
                };
                stack.push(format!("({l} {sym} {r})"));
            }
            0x15 => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                let cmp_kind = ((w >> 8) & 0xff) as u8;
                let sym = match cmp_kind {
                    1 => "<",
                    2 => "<=",
                    3 => "==",
                    4 => "!=",
                    5 => ">=",
                    6 => ">",
                    _ => "==",
                };
                stack.push(format!("({l} {sym} {r})"));
            }
            0x45 => {
                // pop (store variable)
                let var_id = if i < words.len() {
                    let vw = words[i];
                    i += 1;
                    vw & 0x000f_ffff
                } else {
                    raw24 & 0xffff
                };
                let val = pop(&mut stack);
                let _ = writeln!(out, "    var_{var_id} = {val};");
            }
            0x84 => {
                // pushi (16-bit immediate in low 16 bits)
                let imm = (w & 0xffff) as i16;
                stack.push(imm.to_string());
            }
            0xC0..=0xC3 => {
                // push / pushloc / pushglb / pushbltn
                match t1 {
                    0x00 => {
                        if i + 1 < words.len() {
                            let bits = u64::from(words[i]) | (u64::from(words[i + 1]) << 32);
                            i += 2;
                            stack.push(format!("{}", f64::from_bits(bits)));
                        }
                    }
                    0x01 => {
                        if i < words.len() {
                            let bits = words[i];
                            i += 1;
                            stack.push(format!("{}", f32::from_bits(bits)));
                        }
                    }
                    0x02 => {
                        if i < words.len() {
                            let v = words[i] as i32;
                            i += 1;
                            stack.push(v.to_string());
                        }
                    }
                    0x06 => {
                        if i < words.len() {
                            let sidx = words[i] as usize;
                            i += 1;
                            let s = strings.get(sidx).cloned().unwrap_or_default();
                            stack.push(format!("\"{}\"", s.replace('"', "\\\"")));
                        }
                    }
                    0x0F => {
                        let imm = (w & 0xffff) as i16;
                        stack.push(imm.to_string());
                    }
                    _ => {
                        let vid = if i < words.len() {
                            let vw = words[i];
                            i += 1;
                            vw & 0x000f_ffff
                        } else {
                            0
                        };
                        stack.push(format!("var_{vid}"));
                    }
                }
            }
            0xD9 => {
                // call
                let argc = (w & 0xffff) as usize;
                let fn_id = if i < words.len() {
                    let fw = words[i];
                    i += 1;
                    fw & 0x000f_ffff
                } else {
                    0
                };
                let mut args = Vec::new();
                for _ in 0..argc.min(32) {
                    args.push(pop(&mut stack));
                }
                args.reverse();
                stack.push(format!("gml_fn_{fn_id}({})", args.join(", ")));
            }
            0x9E => {
                // popz (discard expression statement)
                let expr = pop(&mut stack);
                let _ = writeln!(out, "    {expr};");
            }
            0x9C => {
                let val = pop(&mut stack);
                let _ = writeln!(out, "    return {val};");
            }
            0x9D => {
                let _ = writeln!(out, "    exit;");
            }
            0xB6 => {
                let _ = writeln!(out, "    // jump {:+}", off23);
            }
            0xB7 | 0xB8 => {
                let cond = pop(&mut stack);
                let pol = if op == 0xB7 { "" } else { "!" };
                let _ = writeln!(out, "    if ({pol}{cond}) {{ /* branch {:+} */ }}", off23);
            }
            _ => {}
        }
    }
    out
}

pub fn inspect_gamemaker_form(path: &Path) -> Result<GamemakerInspectReport> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let chunks = parse_iff_chunks(&bytes)?;
    let mut chunk_sizes = BTreeMap::new();
    for (k, &(s, e)) in &chunks {
        chunk_sizes.insert(k.clone(), e.saturating_sub(s));
    }

    let mut bytecode_version = 0u8;
    let mut game_name = String::from("GameMakerGame");
    let mut window_width = 0u32;
    let mut window_height = 0u32;
    if let Some(&(gs, ge)) = chunks.get("GEN8")
        && gs + 64 <= ge
    {
        bytecode_version = bytes[gs + 1];
        let name_ptr = u32::from_le_bytes(bytes[gs + 4..gs + 8].try_into().unwrap()) as usize;
        if let Some(nm) = read_gm_str_at(&bytes, name_ptr)
            && !nm.is_empty()
        {
            game_name = nm;
        }
        window_width = u32::from_le_bytes(bytes[gs + 60..gs + 64].try_into().unwrap());
        if gs + 68 <= ge {
            window_height = u32::from_le_bytes(bytes[gs + 64..gs + 68].try_into().unwrap());
        }
    }

    let count_list_chunk = |tag: &str| -> usize {
        chunks
            .get(tag)
            .filter(|&&(s, e)| s + 4 <= e)
            .map(|&(s, _)| u32::from_le_bytes(bytes[s..s + 4].try_into().unwrap()) as usize)
            .unwrap_or(0)
    };

    Ok(GamemakerInspectReport {
        status: "complete",
        game_name,
        bytecode_version,
        window_width,
        window_height,
        total_size: bytes.len(),
        chunks: chunk_sizes,
        strings_count: count_list_chunk("STRG"),
        textures_count: count_list_chunk("TXTR"),
        audio_count: count_list_chunk("AUDO"),
        code_entries_count: count_list_chunk("CODE"),
    })
}

pub fn extract_gamemaker_form(
    path: &Path,
    output_dir: &Path,
    limit: usize,
) -> Result<GamemakerExtractReport> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let chunks = parse_iff_chunks(&bytes)?;
    let insp = inspect_gamemaker_form(path)?;
    let cap = limit.max(1);

    fs::create_dir_all(output_dir)?;
    let tex_dir = output_dir.join("textures");
    let aud_dir = output_dir.join("audio");
    let script_dir = output_dir.join("scripts");
    let data_dir = output_dir.join("data");

    let strings = chunks
        .get("STRG")
        .map(|&c| parse_gm_strings(&bytes, c))
        .unwrap_or_default();
    if !strings.is_empty() {
        fs::create_dir_all(&data_dir)?;
        fs::write(
            data_dir.join("strings.json"),
            serde_json::to_string_pretty(&strings)?,
        )?;
    }

    // Carve embedded PNG texture sheets inside `TXTR`
    let mut textures_exported = 0usize;
    if let Some(&(ts, te)) = chunks.get("TXTR") {
        let mut cursor = ts;
        let png_sig = b"\x89PNG\r\n\x1a\n";
        let iend_sig = b"IEND\xaeB`\x82";
        while cursor + 24 < te && textures_exported < cap {
            let Some(rel) = bytes[cursor..te].windows(8).position(|w| w == png_sig) else {
                break;
            };
            let pstart = cursor + rel;
            let pend = bytes[pstart..te]
                .windows(8)
                .position(|w| w == iend_sig)
                .map(|off| pstart + off + 8)
                .unwrap_or(te);
            fs::create_dir_all(&tex_dir)?;
            fs::write(
                tex_dir.join(format!("texture_{textures_exported:04}.png")),
                &bytes[pstart..pend],
            )?;
            textures_exported += 1;
            cursor = pend;
        }
    }

    // Export audio entries from `AUDO` (`cnt: u32`, `ptrs[cnt]`, each entry `len: u32` + WAV/OGG)
    let mut audio_exported = 0usize;
    if let Some(&(aus, aue)) = chunks.get("AUDO")
        && aus + 4 <= aue
    {
        let cnt = (u32::from_le_bytes(bytes[aus..aus + 4].try_into().unwrap()) as usize).min(cap);
        for i in 0..cnt {
            let ppos = aus + 4 + i * 4;
            if ppos + 4 > aue {
                break;
            }
            let ptr = u32::from_le_bytes(bytes[ppos..ppos + 4].try_into().unwrap()) as usize;
            if ptr + 4 > bytes.len() {
                continue;
            }
            let alen = u32::from_le_bytes(bytes[ptr..ptr + 4].try_into().unwrap()) as usize;
            let Some(abuf) = bytes.get(ptr + 4..ptr + 4 + alen) else {
                continue;
            };
            if abuf.is_empty() {
                continue;
            }
            let ext = if abuf.starts_with(b"OggS") {
                "ogg"
            } else if abuf.starts_with(b"RIFF") {
                "wav"
            } else {
                "bin"
            };
            fs::create_dir_all(&aud_dir)?;
            fs::write(aud_dir.join(format!("audio_{i:04}.{ext}")), abuf)?;
            audio_exported += 1;
        }
    }

    // Decompile `CODE` entries (`cnt: u32`, `ptrs[cnt]`, each entry `name_ptr: u32`, `byte_len: u32`, ...)
    let mut scripts_decompiled = 0usize;
    if let Some(&(cs, ce)) = chunks.get("CODE")
        && cs + 4 <= ce
    {
        let cnt = (u32::from_le_bytes(bytes[cs..cs + 4].try_into().unwrap()) as usize).min(cap);
        for i in 0..cnt {
            let ppos = cs + 4 + i * 4;
            if ppos + 4 > ce {
                break;
            }
            let ptr = u32::from_le_bytes(bytes[ppos..ppos + 4].try_into().unwrap()) as usize;
            if ptr + 8 > bytes.len() {
                continue;
            }
            let name_ptr = u32::from_le_bytes(bytes[ptr..ptr + 4].try_into().unwrap()) as usize;
            let code_len = u32::from_le_bytes(bytes[ptr + 4..ptr + 8].try_into().unwrap()) as usize;
            let cname =
                read_gm_str_at(&bytes, name_ptr).unwrap_or_else(|| format!("gml_Script_{i}"));
            // GMS1 stores bytecode directly at `ptr + 8`; GMS2 stores 20B header with relative offset at `ptr + 16`
            let bc_start = if insp.bytecode_version >= 15 && ptr + 20 <= bytes.len() {
                let rel_off = i32::from_le_bytes(bytes[ptr + 16..ptr + 20].try_into().unwrap());
                ((ptr + 16) as isize).saturating_add(rel_off as isize) as usize
            } else {
                ptr + 8
            };
            let bc_end = bc_start.saturating_add(code_len).min(bytes.len());
            if bc_start >= bc_end {
                continue;
            }
            let words: Vec<u32> = bytes[bc_start..bc_end]
                .chunks_exact(4)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            let body = lift_gml_vm_bytecode(&words, &strings);
            let mut gml = format!(
                "// Decompiled from GameMaker FORM CODE by Cuts Anything\nfunction {cname}() {{\n"
            );
            gml.push_str(&body);
            gml.push_str("}\n");
            let safe_name: String = cname
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            fs::create_dir_all(&script_dir)?;
            fs::write(script_dir.join(format!("{safe_name}.gml")), gml)?;
            scripts_decompiled += 1;
        }
    }

    let manifest_path = output_dir.join("kit-manifest.json");
    let report = GamemakerExtractReport {
        status: "complete",
        input_path: path.display().to_string(),
        game_name: insp.game_name,
        bytecode_version: insp.bytecode_version,
        textures_exported,
        audio_exported,
        scripts_decompiled,
        strings_exported: strings.len(),
        output_dir: output_dir.display().to_string(),
        manifest_path: manifest_path.display().to_string(),
    };
    fs::write(&manifest_path, serde_json::to_string_pretty(&report)?)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write as _;

    #[test]
    fn decompiles_godot3_gdsc_bytecode_to_gdscript() {
        // Build minimal Godot 3 GDSC v13: `extends Node2D\nfunc ready():\n\treturn 42\n`
        let mut gdc = b"GDSC".to_vec();
        gdc.extend_from_slice(&13u32.to_le_bytes());
        gdc.extend_from_slice(&2u32.to_le_bytes()); // 2 identifiers: Node2D, ready
        gdc.extend_from_slice(&1u32.to_le_bytes()); // 1 constant: 42
        gdc.extend_from_slice(&0u32.to_le_bytes()); // 0 line entries
        gdc.extend_from_slice(&11u32.to_le_bytes()); // 11 tokens

        for ident in ["Node2D", "ready"] {
            gdc.extend_from_slice(&(ident.len() as u32).to_le_bytes());
            for ch in ident.chars() {
                for b in (ch as u32).to_le_bytes() {
                    gdc.push(b ^ 0xb6);
                }
            }
        }
        // Variant Int(42) -> type=2, val=42i32
        gdc.extend_from_slice(&2u32.to_le_bytes());
        gdc.extend_from_slice(&42i32.to_le_bytes());

        let push_tk5 = |buf: &mut Vec<u8>, tk: u8, data: u32| {
            buf.push(tk | 0x80);
            buf.extend_from_slice(&data.to_le_bytes());
        };
        gdc.push(51); // extends
        push_tk5(&mut gdc, 1, 0); // Node2D
        push_tk5(&mut gdc, 87, 0); // newline(0)
        gdc.push(48); // func
        push_tk5(&mut gdc, 1, 1); // ready
        gdc.push(78); // (
        gdc.push(79); // )
        gdc.push(84); // :
        push_tk5(&mut gdc, 87, 1); // newline(1 tab)
        gdc.push(46); // return
        push_tk5(&mut gdc, 2, 0); // const 42

        let gd = decompile_godot_gdc(&gdc).unwrap();
        assert!(gd.contains("extends Node2D"), "{gd}");
        assert!(gd.contains("func ready():"), "{gd}");
        assert!(gd.contains("\treturn 42"), "{gd}");
    }

    #[test]
    fn decompiles_swf_avm2_abc_and_define_shape_svg() {
        // Minimal AVM2 DoABC2 with class `game.Hero` and method `score():int { return 7; }`
        let mut abc = vec![1, 0, 0, 0]; // flags
        abc.extend_from_slice(b"frame1\0");
        abc.extend_from_slice(&16u16.to_le_bytes());
        abc.extend_from_slice(&46u16.to_le_bytes());
        abc.push(0); // int_count
        abc.push(0); // uint_count
        abc.push(0); // double_count
        // strings: 1="game", 2="Hero", 3="Object", 4="score", 5="int", 6=""
        abc.push(7);
        for s in ["game", "Hero", "Object", "score", "int", ""] {
            abc.push(s.len() as u8);
            abc.extend_from_slice(s.as_bytes());
        }
        // namespaces: 1=PackageNs("game"), 2=PackageNs("")
        abc.push(3);
        abc.extend_from_slice(&[0x16, 1, 0x16, 6]);
        abc.push(0); // ns_sets
        // multinames: 1=QName(1,"Hero"), 2=QName(2,"Object"), 3=QName(2,"score"), 4=QName(2,"int")
        abc.push(5);
        abc.extend_from_slice(&[0x07, 1, 2, 0x07, 2, 3, 0x07, 2, 4, 0x07, 2, 5]);
        // methods: 0=cinit, 1=iinit, 2=score():int
        abc.push(3);
        abc.extend_from_slice(&[0, 0, 0, 0]); // m0
        abc.extend_from_slice(&[0, 0, 0, 0]); // m1
        abc.extend_from_slice(&[0, 4, 4, 0]); // m2 -> return int
        abc.push(0); // metadata
        // 1 class: Hero extends Object, iinit=1, 1 method trait `score` -> method 2
        abc.push(1);
        abc.extend_from_slice(&[1, 2, 0x01, 0, 1, 1]); // name=1, super=2, sealed, 0 interfaces, iinit=1, 1 trait
        abc.extend_from_slice(&[3, 0x01, 0, 2]); // trait `score` (mn=3), kind=Method(1), disp=0, method=2
        abc.extend_from_slice(&[0, 0]); // class[0]: cinit=0, 0 ctraits
        abc.push(0); // 0 scripts
        // 1 method body for method 2: pushbyte 7, returnvalue
        abc.push(1);
        abc.extend_from_slice(&[2, 1, 1, 0, 1, 3, 0x24, 7, 0x48, 0, 0]);

        let classes = decompile_avm2_abc(&abc, true).unwrap();
        assert_eq!(classes.len(), 1);
        assert_eq!(classes[0].qualified_name, "game.Hero");
        assert_eq!(classes[0].relative_path, "game/Hero.as");
        assert!(
            classes[0].source.contains("package game {"),
            "{}",
            classes[0].source
        );
        assert!(
            classes[0].source.contains("public function score():int"),
            "{}",
            classes[0].source
        );
        assert!(
            classes[0].source.contains("return 7;"),
            "{}",
            classes[0].source
        );

        // Minimal DefineShape (tag 2): ShapeId=5, empty RECT (0x00), 1 solid red fill, 0 lines, EndShapeRecord
        let shape_payload = [
            5, 0,    // shape_id = 5
            0x00, // RECT nbits=0
            1, 0x00, 0xff, 0x22, 0x33, // 1 solid fill #ff2233
            0,    // 0 line styles
            0x10, // NumFillBits=1, NumLineBits=0
            0x0A,
            0x00, // StyleChange FillStyle0=1 (0_00010_1), followed by EndShape (0_00000)
        ];
        let (sid, svg) = decode_swf_shape_to_svg(2, &shape_payload).unwrap();
        assert_eq!(sid, 5);
        assert!(svg.starts_with("<svg ") && svg.contains("</svg>"));
    }

    #[test]
    fn unpacks_renpy_rpa3_and_converts_spine_and_gamemaker_form() {
        // 1. RPA-3.0 with key 0x12345678 containing `script.rpy`
        let content = b"label start:\n    \"Hello RPA!\"\n";
        let mut rpa = b"RPA-3.0 0000000000000040 12345678\n".to_vec();
        let data_off = rpa.len();
        rpa.extend_from_slice(content);
        while rpa.len() < 0x40 {
            rpa.push(0);
        }
        // Protocol 2 pickle: `{'script.rpy': [(data_off ^ key, len ^ key, b'')]}`
        let key = 0x1234_5678u32;
        let xoff = (data_off as u32) ^ key;
        let xlen = (content.len() as u32) ^ key;
        let mut pkl = vec![0x80, 2, b'}', 0x8c, 10];
        pkl.extend_from_slice(b"script.rpy");
        pkl.push(b']');
        pkl.push(b'J');
        pkl.extend_from_slice(&(xoff as i32).to_le_bytes());
        pkl.push(b'J');
        pkl.extend_from_slice(&(xlen as i32).to_le_bytes());
        pkl.extend_from_slice(&[b'C', 0, 0x87, b'a', b's', b'.']);
        let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
        z.write_all(&pkl).unwrap();
        rpa.extend_from_slice(&z.finish().unwrap());

        let files = unpack_renpy_rpa(&rpa).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, "script.rpy");
        assert_eq!(files[0].1, content);

        // 2. Spine 3.8 binary `.skel`
        let mut skel = Vec::new();
        let push_vstr = |b: &mut Vec<u8>, s: &str| {
            b.push((s.len() as u8) + 1);
            b.extend_from_slice(s.as_bytes());
        };
        push_vstr(&mut skel, "abcd1234");
        push_vstr(&mut skel, "3.8.99");
        for f in [0.0f32, 0.0, 256.0, 512.0] {
            skel.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        skel.push(0); // nonessential = false
        skel.push(0); // 0 shared strings
        skel.push(1); // 1 root bone
        push_vstr(&mut skel, "root");
        for f in [0.0f32, 0.0, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0] {
            skel.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        skel.extend_from_slice(&[0, 0, 0]); // transform_mode=0, skin_req=false, 0 slots
        let j = convert_spine_skel_to_json(&skel).unwrap();
        assert_eq!(j["skeleton"]["spine"], "3.8.99");
        assert_eq!(j["bones"][0]["name"], "root");
    }

    #[test]
    fn wave9_4_ccz_zlib_none_gzip_and_encrypted_cczp_and_bzip2() {
        // 1. CCZ! zlib
        let raw_png = b"\x89PNG\r\n\x1a\nSyntheticTextureData123456";
        let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
        z.write_all(raw_png).unwrap();
        let zdata = z.finish().unwrap();
        let mut ccz = b"CCZ!".to_vec();
        ccz.extend_from_slice(&0u16.to_be_bytes()); // zlib
        ccz.extend_from_slice(&2u16.to_be_bytes()); // version 2
        ccz.extend_from_slice(&0u32.to_be_bytes()); // reserved
        ccz.extend_from_slice(&(raw_png.len() as u32).to_be_bytes());
        ccz.extend_from_slice(&zdata);

        let (rep, out) = inspect_or_unpack_ccz(&ccz, None).unwrap();
        assert_eq!(rep.status, "complete");
        assert_eq!(rep.compression, "zlib");
        assert_eq!(rep.inner_format, "png");
        assert_eq!(out.unwrap(), raw_png);

        // 2. CCZp without key reports encrypted honestly
        let mut cczp = b"CCZp".to_vec();
        cczp.extend_from_slice(&0u16.to_be_bytes());
        cczp.extend_from_slice(&2u16.to_be_bytes());
        cczp.extend_from_slice(&0u32.to_be_bytes());
        cczp.extend_from_slice(&16u32.to_be_bytes());
        cczp.extend_from_slice(&[0xaa; 32]);
        let (erep, eout) = inspect_or_unpack_ccz(&cczp, None).unwrap();
        assert_eq!(erep.status, "encrypted");
        assert!(eout.is_none());

        // 3. Pure-Rust BZip2 empty stream + real multi-symbol Huffman/MTF/BWT/RLE1 vector
        let bz_empty = b"BZh9\x17\x72\x45\x38\x50\x90\x00\x00\x00\x00";
        assert!(decode_bzip2(bz_empty, 1024).unwrap().is_empty());
        let bz_hex = "425a6831314159265359a447721600003bdd806000600010003e001664dc902000902800c469a68d02a92353d09ea7ea46d4d3d4b0d86e381c0dc5c791f076302c2245c448f4224488a0911416181d0b8a8c8ec7d160c8fc3a1519170c8fe2ee48a70a121488ee42c0";
        let bz_bytes: Vec<u8> = (0..bz_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&bz_hex[i..i + 2], 16).unwrap())
            .collect();
        let expected_bz = b"AAAAABBBBCCCCDDDDEEEEhello world bzip2 test! ".repeat(8);
        assert_eq!(decode_bzip2(&bz_bytes, 65_536).unwrap(), expected_bz);

        // 4. CCZ! none
        let mut ccz_none = b"CCZ!".to_vec();
        ccz_none.extend_from_slice(&3u16.to_be_bytes());
        ccz_none.extend_from_slice(&2u16.to_be_bytes());
        ccz_none.extend_from_slice(&0u32.to_be_bytes());
        ccz_none.extend_from_slice(&5u32.to_be_bytes());
        ccz_none.extend_from_slice(b"HELLO");
        let (nrep, nout) = inspect_or_unpack_ccz(&ccz_none, None).unwrap();
        assert_eq!(nrep.status, "complete");
        assert_eq!(nout.unwrap(), b"HELLO");
    }

    #[test]
    fn converts_spine_37_binary_skel_with_default_skin() {
        let push_vstr = |buf: &mut Vec<u8>, s: &str| {
            buf.push((s.len() + 1) as u8);
            buf.extend_from_slice(s.as_bytes());
        };
        let mut skel = Vec::new();
        push_vstr(&mut skel, "h37");
        push_vstr(&mut skel, "3.7.94");
        for f in [128.0f32, 64.0] {
            skel.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        skel.push(0); // nonessential = false
        skel.push(1); // 1 root bone (no string table in 3.7!)
        push_vstr(&mut skel, "root");
        for f in [0.0f32, 0.0, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0] {
            skel.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        skel.push(0); // transform_mode = 0 (no skin_required bool in 3.7)
        skel.push(1); // 1 slot
        push_vstr(&mut skel, "body");
        skel.push(0); // bone_idx = 0
        skel.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]); // color
        skel.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]); // dark
        push_vstr(&mut skel, "hero"); // inline attachment name
        skel.push(0); // blend = normal
        skel.extend_from_slice(&[0, 0, 0]); // ik/tf/path = 0
        skel.push(1); // 1 slot entry in default skin
        skel.push(0); // slot_idx = 0 ("body")
        skel.push(1); // 1 attachment
        push_vstr(&mut skel, "hero");
        push_vstr(&mut skel, "hero");
        skel.push(0); // RegionAttachment
        push_vstr(&mut skel, "hero_tex"); // path
        for f in [0.0f32, 0.0, 0.0, 1.0, 1.0, 32.0, 48.0] {
            skel.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        skel.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);

        let j = convert_spine_skel_to_json(&skel).unwrap();
        assert_eq!(j["skeleton"]["spine"], "3.7.94");
        assert_eq!(j["bones"][0]["name"], "root");
        assert_eq!(j["slots"][0]["attachment"], "hero");
        assert_eq!(j["skins"]["default"]["body"]["hero"]["path"], "hero_tex");
        assert_eq!(j["skins"]["default"]["body"]["hero"]["width"], 32.0);
    }
}

// ============================================================================
// Wave 9.3 / 9.4 Shared Pure-Rust BZip2 Decoder & Cocos2d-x `CCZ!` / `CCZp`
// ============================================================================

pub const MAX_BZ2_BLOCK: usize = 900 * 1024;
pub const MAX_CCZ_UNPACK_BYTES: usize = 128 * 1024 * 1024;

struct Bz2BitReader<'a> {
    bytes: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bits_in_buf: u32,
}

impl<'a> Bz2BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            byte_pos: 0,
            bit_buf: 0,
            bits_in_buf: 0,
        }
    }

    fn fill(&mut self, need: u32) {
        while self.bits_in_buf < need && self.byte_pos < self.bytes.len() {
            self.bit_buf = (self.bit_buf << 8) | u64::from(self.bytes[self.byte_pos]);
            self.byte_pos += 1;
            self.bits_in_buf += 8;
        }
    }

    fn read_bits(&mut self, n: u32) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        self.fill(n);
        if self.bits_in_buf < n {
            return None;
        }
        let shift = self.bits_in_buf - n;
        let mask = if n == 32 { u32::MAX } else { (1u32 << n) - 1 };
        let val = ((self.bit_buf >> shift) as u32) & mask;
        self.bits_in_buf = shift;
        Some(val)
    }

    fn read_u48(&mut self) -> Option<u64> {
        let hi = u64::from(self.read_bits(24)?);
        let lo = u64::from(self.read_bits(24)?);
        Some((hi << 24) | lo)
    }
}

/// Pure safe-Rust BZip2 decoder (shared by 7z `[0x04,0x02,0x02]`, NSIS BZip2, and Cocos2d-x `CCZ!`).
pub fn decode_bzip2(input: &[u8], max_out: usize) -> Result<Vec<u8>> {
    ensure!(input.len() >= 10, "bzip2 stream truncated");
    ensure!(&input[0..3] == b"BZh", "invalid bzip2 magic");
    let level = input[3];
    ensure!(
        (b'1'..=b'9').contains(&level),
        "invalid bzip2 block size byte"
    );
    let max_block = usize::from(level - b'0') * 100_000;
    ensure!(max_block <= MAX_BZ2_BLOCK, "bzip2 block size out of bounds");

    let mut br = Bz2BitReader::new(&input[4..]);
    let mut out = Vec::new();
    let mut blocks = 0usize;

    loop {
        let magic = br.read_u48().context("truncated bzip2 block magic")?;
        if magic == 0x1772_4538_5090 {
            let _stream_crc = br.read_bits(32).context("truncated bzip2 stream crc")?;
            break;
        }
        ensure!(
            magic == 0x3141_5926_5359,
            "invalid bzip2 block magic 0x{magic:x}"
        );
        blocks += 1;
        ensure!(blocks <= 4096, "too many bzip2 blocks");
        let _block_crc = br.read_bits(32).context("truncated bzip2 block crc")?;
        let randomised = br.read_bits(1).context("truncated randomised bit")?;
        ensure!(randomised == 0, "randomised bzip2 blocks unsupported");
        let orig_ptr = br.read_bits(24).context("truncated origPtr")? as usize;

        // Symbol bitmap
        let in_use_16 = br.read_bits(16).context("truncated inUse16")?;
        let mut seq_to_unseq = Vec::with_capacity(256);
        for i in 0..16u32 {
            if (in_use_16 & (1 << (15 - i))) != 0 {
                let bits = br.read_bits(16).context("truncated inUse")?;
                for j in 0..16u32 {
                    if (bits & (1 << (15 - j))) != 0 {
                        seq_to_unseq.push((i * 16 + j) as u8);
                    }
                }
            }
        }
        let alpha_size = seq_to_unseq.len() + 2; // RUNA, RUNB, symbols[1..n], EOB
        ensure!(
            alpha_size >= 3 && alpha_size <= 258,
            "invalid bzip2 alphabet size"
        );

        let n_groups = br.read_bits(3).context("truncated nGroups")? as usize;
        ensure!((2..=6).contains(&n_groups), "invalid bzip2 Huffman groups");
        let n_selectors = br.read_bits(15).context("truncated nSelectors")? as usize;
        ensure!(n_selectors <= 32_768, "too many bzip2 selectors");

        let mut pos_mtf: Vec<u8> = (0..n_groups as u8).collect();
        let mut selectors = Vec::with_capacity(n_selectors);
        for _ in 0..n_selectors {
            let mut j = 0usize;
            while br.read_bits(1).context("truncated selector unary")? == 1 {
                j += 1;
                ensure!(j < n_groups, "bzip2 selector index out of range");
            }
            let tmp = pos_mtf.remove(j);
            pos_mtf.insert(0, tmp);
            selectors.push(tmp as usize);
        }

        // Canonical Huffman code lengths per group
        let mut base = vec![[0i32; 23]; n_groups];
        let mut limit = vec![[0i32; 23]; n_groups];
        let mut perm = vec![vec![0u16; alpha_size]; n_groups];
        let mut min_lens = vec![0usize; n_groups];

        for g in 0..n_groups {
            let mut cur = br.read_bits(5).context("truncated huffman start len")? as i32;
            let mut lens = vec![0usize; alpha_size];
            let mut min_l = 23usize;
            let mut max_l = 0usize;
            for l in &mut lens {
                loop {
                    ensure!((1..=20).contains(&cur), "invalid bzip2 code len {cur}");
                    if br.read_bits(1).context("truncated huffman delta")? == 0 {
                        break;
                    }
                    cur += if br.read_bits(1).context("truncated huffman sign")? == 0 {
                        1
                    } else {
                        -1
                    };
                }
                *l = cur as usize;
                min_l = min_l.min(*l);
                max_l = max_l.max(*l);
            }
            min_lens[g] = min_l;
            let mut pp = 0usize;
            for i in min_l..=max_l {
                for (j, &lj) in lens.iter().enumerate() {
                    if lj == i {
                        perm[g][pp] = j as u16;
                        pp += 1;
                    }
                }
            }
            let mut b_counts = [0i32; 23];
            for &lj in &lens {
                b_counts[lj + 1] += 1;
            }
            for i in 1..23 {
                b_counts[i] += b_counts[i - 1];
            }
            let mut vec_val = 0i32;
            for i in min_l..=max_l {
                vec_val += b_counts[i + 1] - b_counts[i];
                limit[g][i] = vec_val - 1;
                vec_val <<= 1;
            }
            for i in (min_l + 1)..=max_l {
                base[g][i] = ((limit[g][i - 1] + 1) << 1) - b_counts[i];
            }
            base[g][min_l] = b_counts[min_l];
        }

        // Decode Huffman + MTF + RLE2
        let eob = (alpha_size - 1) as u16;
        let mut mtf_list: Vec<u8> = (0..seq_to_unseq.len() as u8).collect();
        let mut unzftab = [0usize; 256];
        let mut tt: Vec<u8> = Vec::with_capacity(max_block.min(65_536));
        let mut group_no = 0usize;
        let mut group_pos = 0usize;
        let mut run_len = 0usize;
        let mut run_power = 0u32;

        loop {
            if group_pos == 0 {
                ensure!(group_no < selectors.len(), "bzip2 ran out of selectors");
                group_pos = 50;
                group_no += 1;
            }
            group_pos -= 1;
            let g = selectors[group_no - 1];
            let mut zn = min_lens[g];
            let mut zvec = br.read_bits(zn as u32).context("truncated huff bits")? as i32;
            while zvec > limit[g][zn] {
                zn += 1;
                ensure!(zn <= 20, "invalid bzip2 huffman code");
                let bit = br.read_bits(1).context("truncated huff ext")? as i32;
                zvec = (zvec << 1) | bit;
            }
            let pidx = (zvec - base[g][zn]) as usize;
            ensure!(pidx < alpha_size, "bzip2 symbol index OOB");
            let sym = perm[g][pidx];
            if sym == eob {
                break;
            }
            if sym == 0 || sym == 1 {
                let inc = (usize::from(sym) + 1)
                    .checked_shl(run_power)
                    .context("bzip2 RLE2 overflow")?;
                run_len = run_len.saturating_add(inc);
                run_power = run_power.saturating_add(1);
                continue;
            }
            if run_len > 0 {
                ensure!(tt.len() + run_len <= max_block, "bzip2 block overflow");
                let uc = seq_to_unseq[usize::from(mtf_list[0])];
                unzftab[usize::from(uc)] += run_len;
                tt.resize(tt.len() + run_len, uc);
                run_len = 0;
                run_power = 0;
            }
            let idx = usize::from(sym) - 1;
            ensure!(idx < mtf_list.len(), "bzip2 MTF index OOB");
            let val = mtf_list.remove(idx);
            mtf_list.insert(0, val);
            let uc = seq_to_unseq[usize::from(val)];
            ensure!(tt.len() < max_block, "bzip2 block overflow");
            unzftab[usize::from(uc)] += 1;
            tt.push(uc);
        }
        if run_len > 0 {
            ensure!(tt.len() + run_len <= max_block, "bzip2 block overflow");
            let uc = seq_to_unseq[usize::from(mtf_list[0])];
            unzftab[usize::from(uc)] += run_len;
            tt.resize(tt.len() + run_len, uc);
        }

        // Inverse Burrows-Wheeler Transform
        let n = tt.len();
        ensure!(orig_ptr < n || n == 0, "bzip2 origPtr out of bounds");
        let mut cftab = [0usize; 257];
        for i in 1..=256 {
            cftab[i] = cftab[i - 1] + unzftab[i - 1];
        }
        let mut lf = vec![0usize; n];
        for (i, &b) in tt.iter().enumerate() {
            let slot = usize::from(b);
            lf[cftab[slot]] = i;
            cftab[slot] += 1;
        }

        // Emit with RLE1 inverse (4 identical consecutive bytes followed by repeat count byte)
        let mut cur = orig_ptr;
        let mut run_count = 0usize;
        let mut last_b = 0u8;
        let mut emitted = 0usize;
        while emitted < n {
            cur = lf[cur];
            let b = tt[cur];
            emitted += 1;
            if run_count == 4 {
                let extra = usize::from(b);
                ensure!(out.len() + extra <= max_out, "bzip2 output exceeded cap");
                out.resize(out.len() + extra, last_b);
                run_count = 0;
            } else {
                ensure!(out.len() < max_out, "bzip2 output exceeded cap");
                out.push(b);
                if b == last_b && run_count > 0 {
                    run_count += 1;
                } else {
                    last_b = b;
                    run_count = 1;
                }
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CczReport {
    pub status: &'static str,
    pub magic: String,
    pub compression: &'static str,
    pub version: u16,
    pub declared_len: u32,
    pub unpacked_len: usize,
    pub inner_format: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

fn ccz_xxtea_decrypt(data: &mut [u8], key: &[u32; 4]) {
    if data.len() < 8 {
        return;
    }
    let n = (data.len() / 4).min(512);
    let mut v: Vec<u32> = (0..n)
        .map(|i| u32::from_le_bytes(data[i * 4..i * 4 + 4].try_into().unwrap()))
        .collect();
    let delta: u32 = 0x9e37_79b9;
    let rounds = 6 + 52 / n;
    let mut sum = (rounds as u32).wrapping_mul(delta);
    let mut y = v[0];
    for _ in 0..rounds {
        let e = ((sum >> 2) & 3) as usize;
        for p in (1..n).rev() {
            let z = v[p - 1];
            let mx = (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)))
                ^ ((sum ^ y).wrapping_add(key[(p & 3) ^ e] ^ z));
            v[p] = v[p].wrapping_sub(mx);
            y = v[p];
        }
        let z = v[n - 1];
        let mx = (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)))
            ^ ((sum ^ y).wrapping_add(key[e] ^ z));
        v[0] = v[0].wrapping_sub(mx);
        y = v[0];
        sum = sum.wrapping_sub(delta);
    }
    for (i, w) in v.iter().enumerate() {
        data[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
}

fn parse_ccz_key_hex(hex: &str) -> Result<[u32; 4]> {
    let clean = hex.trim().strip_prefix("0x").unwrap_or(hex.trim());
    ensure!(
        clean.len() == 32,
        "CCZ XXTEA key must be 32 hex chars (16 bytes)"
    );
    let mut raw = [0u8; 16];
    for i in 0..16 {
        raw[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .context("invalid hex digit in --ccz-key")?;
    }
    Ok([
        u32::from_le_bytes(raw[0..4].try_into().unwrap()),
        u32::from_le_bytes(raw[4..8].try_into().unwrap()),
        u32::from_le_bytes(raw[8..12].try_into().unwrap()),
        u32::from_le_bytes(raw[12..16].try_into().unwrap()),
    ])
}

fn detect_ccz_inner_format(buf: &[u8]) -> &'static str {
    if buf.starts_with(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if buf.starts_with(b"PVR\x03") || buf.starts_with(b"PVR!") {
        "pvr"
    } else if buf.starts_with(b"<?xml") || buf.starts_with(b"<plist") {
        "plist"
    } else if buf.starts_with(b"{") || buf.starts_with(b"[") {
        "json"
    } else {
        "raw"
    }
}

/// Wave 9.4: Inspect or unpack a Cocos2d-x `CCZ!` / `CCZp` container (`zlib`/`bzip2`/`gzip`/`none`).
pub fn inspect_or_unpack_ccz(
    bytes: &[u8],
    ccz_key_hex: Option<&str>,
) -> Result<(CczReport, Option<Vec<u8>>)> {
    ensure!(bytes.len() >= 16, "CCZ file truncated (< 16 bytes)");
    let sig = &bytes[0..4];
    ensure!(sig == b"CCZ!" || sig == b"CCZp", "invalid CCZ magic");
    let magic = String::from_utf8_lossy(sig).into_owned();
    let comp_type = u16::from_be_bytes([bytes[4], bytes[5]]);
    let version = u16::from_be_bytes([bytes[6], bytes[7]]);
    let declared_len = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let compression = match comp_type {
        0 => "zlib",
        1 => "bzip2",
        2 => "gzip",
        3 => "none",
        _ => "unknown",
    };

    if sig == b"CCZp" && ccz_key_hex.is_none() {
        return Ok((
            CczReport {
                status: "encrypted",
                magic,
                compression,
                version,
                declared_len,
                unpacked_len: 0,
                inner_format: "encrypted",
                message: Some(
                    "CCZp XXTEA-protected asset; supply --ccz-key <32-hex-chars> to decrypt"
                        .to_owned(),
                ),
            },
            None,
        ));
    }

    ensure!(
        usize::try_from(declared_len).unwrap_or(usize::MAX) <= MAX_CCZ_UNPACK_BYTES,
        "CCZ declared length ({declared_len}) exceeds 128 MiB cap"
    );
    let mut payload = bytes[16..].to_vec();
    if sig == b"CCZp"
        && let Some(kh) = ccz_key_hex
    {
        let key = parse_ccz_key_hex(kh)?;
        ccz_xxtea_decrypt(&mut payload, &key);
    }
    let out = match comp_type {
        0 => {
            let mut dec = ZlibDecoder::new(payload.as_slice());
            let mut buf = Vec::new();
            dec.by_ref()
                .take(MAX_CCZ_UNPACK_BYTES as u64)
                .read_to_end(&mut buf)?;
            buf
        }
        1 => decode_bzip2(&payload, MAX_CCZ_UNPACK_BYTES)?,
        2 => {
            let mut dec = flate2::read::GzDecoder::new(payload.as_slice());
            let mut buf = Vec::new();
            dec.by_ref()
                .take(MAX_CCZ_UNPACK_BYTES as u64)
                .read_to_end(&mut buf)?;
            buf
        }
        3 => payload,
        other => bail!("unsupported CCZ compression type {other}"),
    };
    let inner_format = detect_ccz_inner_format(&out);
    Ok((
        CczReport {
            status: "complete",
            magic,
            compression,
            version,
            declared_len,
            unpacked_len: out.len(),
            inner_format,
            message: None,
        },
        Some(out),
    ))
}

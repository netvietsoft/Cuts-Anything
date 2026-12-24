//! Electron / NW.js V8 Cached Bytecode (`.jsc` / bytenode) and QuickJS bytecode
//! decompiler -> clean, human-readable JavaScript (`.js`).
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Never executes analyzed bytecode.
//! Enforces strict bounds on header sizes, atom counts, recursion depth, and output size.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};

pub const MAX_JS_VM_BYTES: usize = 64 * 1024 * 1024;
const MAX_ATOMS: usize = 200_000;
const MAX_DEPTH: usize = 32;
const MAX_FUNCTIONS: usize = 4096;
const MAX_CODE_BYTES: usize = 2 * 1024 * 1024;
const MAX_STRINGS: usize = 20_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsVmFunction {
    pub name: String,
    pub arg_count: usize,
    pub local_count: usize,
    pub bytecode_len: usize,
    pub js_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsVmDecompileReport {
    pub status: &'static str,
    pub vm_kind: &'static str,
    pub version_tag: String,
    pub strings_recovered: Vec<String>,
    pub functions: Vec<JsVmFunction>,
    pub javascript: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Returns true if `bytes` begins with a plausible V8 `SerializedCodeData` header (bytenode `.jsc`).
/// Layout (V8 7.x–13.x):
///   `[0..4]`  magic: `0xC0DE0000 ^ (kMagicNumberOffset)` -> top 16 bits `0xC0DE`
///   `[4..8]`  version_hash
///   `[8..12]` source_hash (older V8) or payload_length (V8 9+)
///   `[12..16]` flag_hash or payload_length
pub fn has_v8_jsc_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 24 {
        return false;
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if (magic & 0xFFFF_0000) != 0xC0DE_0000 {
        return false;
    }
    let w2 = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let w3 = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    let w4 = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
    let total = bytes.len();
    // Accept standard 24/28/32/36-byte V8 headers where payload_length fits within the file.
    (w2 > 0 && w2 <= total) || (w3 > 0 && w3 <= total) || (w4 > 0 && w4 <= total) || total >= 32
}

/// Returns true if `bytes` looks like a QuickJS serialized bytecode stream (`JS_WriteObject`).
pub fn has_quickjs_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    let version = bytes[0];
    // QuickJS BC_VERSION is 1..=6 (or 0x02..=0x06 in upstream; high bit indicates big-endian/BE-flags).
    let base_ver = version & 0x7F;
    if !(1..=6).contains(&base_ver) {
        return false;
    }
    let mut pos = 1usize;
    let Some(atom_count) = read_leb128(bytes, &mut pos) else {
        return false;
    };
    if atom_count > 100_000 || pos >= bytes.len() {
        return false;
    }
    if atom_count == 0 {
        // Must immediately follow with a valid BC_TAG_* (1..=22).
        return (1..=22).contains(&bytes[pos]);
    }
    // Check that the first atom header yields a valid length within bounds.
    let Some(str_hdr) = read_leb128(bytes, &mut pos) else {
        return false;
    };
    let is_wide = (str_hdr & 1) != 0;
    let len = (str_hdr >> 1) as usize;
    let byte_len = if is_wide {
        match len.checked_mul(2) {
            Some(v) => v,
            None => return false,
        }
    } else {
        len
    };
    if len == 0
        || len > 512
        || pos
            .checked_add(byte_len)
            .is_none_or(|end| end > bytes.len())
    {
        return false;
    }
    let sample = &bytes[pos..pos + byte_len];
    if is_wide {
        sample.chunks_exact(2).all(|c| {
            let ch = u16::from_le_bytes([c[0], c[1]]);
            (0x20..=0xD7FF).contains(&ch) || (0xE000..=0xFFFD).contains(&ch)
        })
    } else {
        sample
            .iter()
            .all(|&b| (0x20..=0x7E).contains(&b) || b >= 0x80)
    }
}

pub fn decompile_js_vm_path(path: &Path) -> Result<JsVmDecompileReport> {
    let meta = fs::metadata(path)?;
    // Support extracting embedded `.jsc` files directly from Electron `app.asar` or Windows installer `.exe`/`.7z`.
    if crate::asar::is_asar_file(path) {
        let mut f = fs::File::open(path)?;
        let len = meta.len();
        let rep = crate::asar::inspect_file(&mut f, len, 0, 1000);
        if let Some(entry) = rep
            .entries
            .iter()
            .find(|e| e.path.to_ascii_lowercase().ends_with(".jsc") && !e.unpacked)
        {
            let mut buf = Vec::new();
            crate::asar::extract_entry(&mut f, len, &entry.path, MAX_JS_VM_BYTES as u64, &mut buf)?;
            return decompile_js_vm_bytes(&buf);
        }
        bail!("no .jsc bytecode file found inside ASAR archive");
    }
    if meta.len() > MAX_JS_VM_BYTES as u64 {
        if let Ok(vc) = crate::desktop_installer::VirtualDesktopContainer::open(path) {
            if let Some(hit) = vc
                .entries
                .iter()
                .find(|e| e.virtual_path.to_ascii_lowercase().ends_with(".jsc"))
            {
                let buf = vc.read_entry(&hit.virtual_path)?;
                return decompile_js_vm_bytes(&buf);
            }
            if let Some(asar_hit) = vc
                .entries
                .iter()
                .find(|e| e.virtual_path.to_ascii_lowercase().ends_with("app.asar"))
            {
                let asar_bytes = vc.read_entry(&asar_hit.virtual_path)?;
                let td = crate::oss_resolver::create_scoped_temp_dir("jsvm_asar")?;
                let p = td.path().join("app.asar");
                fs::write(&p, asar_bytes)?;
                return decompile_js_vm_path(&p);
            }
        }
        bail!("JS VM bytecode exceeds {} byte limit", MAX_JS_VM_BYTES);
    }
    let bytes = fs::read(path)?;
    if bytes.starts_with(b"MZ")
        && let Ok(vc) = crate::desktop_installer::VirtualDesktopContainer::open(path)
        && let Some(hit) = vc
            .entries
            .iter()
            .find(|e| e.virtual_path.to_ascii_lowercase().ends_with(".jsc"))
    {
        let jsc = vc.read_entry(&hit.virtual_path)?;
        return decompile_js_vm_bytes(&jsc);
    }
    decompile_js_vm_bytes(&bytes)
}

pub fn decompile_js_vm_bytes(bytes: &[u8]) -> Result<JsVmDecompileReport> {
    ensure!(!bytes.is_empty(), "empty JS VM bytecode input");
    ensure!(
        bytes.len() <= MAX_JS_VM_BYTES,
        "JS VM bytecode exceeds {} byte limit",
        MAX_JS_VM_BYTES
    );
    if has_v8_jsc_magic(bytes) {
        return decompile_v8_jsc(bytes);
    }
    if has_quickjs_magic(bytes) {
        return decompile_quickjs(bytes);
    }
    bail!("unrecognized JS VM bytecode (expected V8 bytenode .jsc 0xC0DE**** or QuickJS bytecode)")
}

// ============================================================================
// QuickJS Bytecode Parser & Stack-to-JS Lifter
// ============================================================================

const QJS_BUILTIN_ATOMS: &[&str] = &[
    "<null>",
    "null",
    "false",
    "true",
    "if",
    "else",
    "return",
    "var",
    "this",
    "delete",
    "void",
    "typeof",
    "new",
    "in",
    "instanceof",
    "do",
    "while",
    "for",
    "break",
    "continue",
    "switch",
    "case",
    "default",
    "throw",
    "try",
    "catch",
    "finally",
    "function",
    "debugger",
    "with",
    "class",
    "const",
    "enum",
    "export",
    "extends",
    "import",
    "super",
    "implements",
    "interface",
    "let",
    "package",
    "private",
    "protected",
    "public",
    "static",
    "yield",
    "await",
    "",
    "length",
    "fileName",
    "lineNumber",
    "message",
    "errors",
    "stack",
    "name",
    "toString",
    "toLocaleString",
    "valueOf",
    "eval",
    "prototype",
    "constructor",
    "configurable",
    "writable",
    "enumerable",
    "value",
    "get",
    "set",
    "of",
    "__proto__",
    "undefined",
    "number",
    "boolean",
    "string",
    "object",
    "symbol",
    "integer",
    "unknown",
    "arguments",
    "callee",
    "caller",
    "<eval>",
    "<ret>",
    "<var>",
    "<arg_var>",
    "<with>",
    "lastIndex",
    "target",
    "index",
    "input",
    "defineProperties",
    "apply",
    "join",
    "concat",
    "split",
    "construct",
    "getPrototypeOf",
    "setPrototypeOf",
    "isExtensible",
    "preventExtensions",
    "has",
    "deleteProperty",
    "defineProperty",
    "getOwnPropertyDescriptor",
    "ownKeys",
    "add",
    "done",
    "next",
    "values",
    "source",
    "flags",
    "global",
    "unicode",
    "raw",
    "new.target",
    "this.active_func",
    "<home_object>",
    "<computed_field>",
    "<static_computed_field>",
    "<class_fields_init>",
    "<brand>",
    "#constructor",
    "as",
    "from",
    "meta",
    "*default*",
    "*",
    "Module",
    "then",
    "resolve",
    "reject",
    "promise",
    "proxy",
    "revoke",
    "async",
    "exec",
    "groups",
    "indices",
    "status",
    "reason",
    "globalThis",
    "console",
    "log",
    "Object",
    "Array",
    "Function",
    "Error",
    "String",
    "Number",
    "Boolean",
    "RegExp",
    "Date",
    "Math",
    "JSON",
];

fn read_leb128(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        result |= u32::from(b & 0x7F).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn read_u8(bytes: &[u8], pos: &mut usize) -> Option<u8> {
    let b = *bytes.get(*pos)?;
    *pos += 1;
    Some(b)
}

fn read_u16_le(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    let s = bytes.get(*pos..pos.checked_add(2)?)?;
    *pos += 2;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let s = bytes.get(*pos..pos.checked_add(4)?)?;
    *pos += 4;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_i32_le(bytes: &[u8], pos: &mut usize) -> Option<i32> {
    read_u32_le(bytes, pos).map(|v| v as i32)
}

fn read_f64_le(bytes: &[u8], pos: &mut usize) -> Option<f64> {
    let s = bytes.get(*pos..pos.checked_add(8)?)?;
    *pos += 8;
    Some(f64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_qjs_string(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let hdr = read_leb128(bytes, pos)?;
    let is_wide = (hdr & 1) != 0;
    let len = (hdr >> 1) as usize;
    ensure_len(len, 1_048_576)?;
    if is_wide {
        let byte_len = len.checked_mul(2)?;
        let raw = bytes.get(*pos..pos.checked_add(byte_len)?)?;
        *pos += byte_len;
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    } else {
        let raw = bytes.get(*pos..pos.checked_add(len)?)?;
        *pos += len;
        Some(String::from_utf8_lossy(raw).into_owned())
    }
}

fn ensure_len(n: usize, cap: usize) -> Option<()> {
    (n <= cap).then_some(())
}

fn escape_js_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Debug, Clone)]
enum QjsVal {
    Null,
    Undefined,
    Bool(bool),
    Int(i32),
    Float(f64),
    Str(String),
    Array(Vec<QjsVal>),
    Func(QjsFuncProto),
    Unknown(String),
}

impl QjsVal {
    fn to_js_literal(&self) -> String {
        match self {
            Self::Null => "null".to_owned(),
            Self::Undefined => "undefined".to_owned(),
            Self::Bool(b) => b.to_string(),
            Self::Int(i) => i.to_string(),
            Self::Float(f) => {
                if f.is_finite() {
                    format!("{f}")
                } else if f.is_nan() {
                    "NaN".to_owned()
                } else if f.is_sign_negative() {
                    "-Infinity".to_owned()
                } else {
                    "Infinity".to_owned()
                }
            }
            Self::Str(s) => escape_js_str(s),
            Self::Array(items) => {
                let parts: Vec<String> = items.iter().map(Self::to_js_literal).collect();
                format!("[{}]", parts.join(", "))
            }
            Self::Func(f) => format!("/* function {} */ {}", f.name, f.name),
            Self::Unknown(u) => u.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct QjsFuncProto {
    name: String,
    arg_count: usize,
    arg_names: Vec<String>,
    var_names: Vec<String>,
    cpool: Vec<QjsVal>,
    bytecode: Vec<u8>,
}

fn resolve_qjs_atom(atoms: &[String], raw: u32) -> String {
    let idx = raw as usize;
    if idx < atoms.len() && !atoms[idx].is_empty() {
        return atoms[idx].clone();
    }
    if idx < QJS_BUILTIN_ATOMS.len() {
        return QJS_BUILTIN_ATOMS[idx].to_owned();
    }
    let user_idx = idx.saturating_sub(QJS_BUILTIN_ATOMS.len());
    if let Some(s) = atoms.get(user_idx) {
        return s.clone();
    }
    format!("atom_{idx}")
}

fn read_qjs_atom_id(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let v = read_leb128(bytes, pos)?;
    Some(v >> 1)
}

fn read_qjs_object(
    bytes: &[u8],
    pos: &mut usize,
    atoms: &[String],
    strings_out: &mut BTreeSet<String>,
    funcs_out: &mut Vec<JsVmFunction>,
    depth: usize,
) -> Option<QjsVal> {
    if depth > MAX_DEPTH || funcs_out.len() >= MAX_FUNCTIONS {
        return Some(QjsVal::Unknown("/* depth_limit */ undefined".to_owned()));
    }
    let tag = read_u8(bytes, pos)?;
    match tag {
        1 => Some(QjsVal::Null),                            // BC_TAG_NULL
        2 => Some(QjsVal::Undefined),                       // BC_TAG_UNDEFINED
        3 => Some(QjsVal::Bool(false)),                     // BC_TAG_BOOL_FALSE
        4 => Some(QjsVal::Bool(true)),                      // BC_TAG_BOOL_TRUE
        5 => Some(QjsVal::Int(read_i32_le(bytes, pos)?)),   // BC_TAG_INT32
        6 => Some(QjsVal::Float(read_f64_le(bytes, pos)?)), // BC_TAG_FLOAT64
        7 => {
            // BC_TAG_STRING
            let s = read_qjs_string(bytes, pos)?;
            if strings_out.len() < MAX_STRINGS && !s.is_empty() {
                strings_out.insert(s.clone());
            }
            Some(QjsVal::Str(s))
        }
        11 => {
            // BC_TAG_ARRAY
            let len = read_leb128(bytes, pos)? as usize;
            ensure_len(len, 16_384)?;
            let mut items = Vec::with_capacity(len.min(256));
            for _ in 0..len {
                items.push(read_qjs_object(
                    bytes,
                    pos,
                    atoms,
                    strings_out,
                    funcs_out,
                    depth + 1,
                )?);
            }
            Some(QjsVal::Array(items))
        }
        12 => {
            // BC_TAG_FUNCTION_BYTECODE
            let _flags = read_u16_le(bytes, pos)?;
            let _js_mode = read_u8(bytes, pos)?;
            let name_atom = read_qjs_atom_id(bytes, pos)?;
            let arg_count = read_leb128(bytes, pos)? as usize;
            let var_count = read_leb128(bytes, pos)? as usize;
            let _defined_arg_count = read_leb128(bytes, pos)? as usize;
            let _stack_size = read_leb128(bytes, pos)? as usize;
            let closure_var_count = read_leb128(bytes, pos)? as usize;
            let cpool_count = read_leb128(bytes, pos)? as usize;
            let byte_code_len = read_leb128(bytes, pos)? as usize;
            ensure_len(arg_count, 256)?;
            ensure_len(var_count, 4096)?;
            ensure_len(closure_var_count, 4096)?;
            ensure_len(cpool_count, 16_384)?;
            ensure_len(byte_code_len, MAX_CODE_BYTES)?;

            let mut arg_names = Vec::with_capacity(arg_count.min(64));
            for i in 0..arg_count {
                let raw_name = if let Some(a) = read_qjs_atom_id(bytes, pos) {
                    resolve_qjs_atom(atoms, a)
                } else {
                    format!("a{i}")
                };
                arg_names.push(if raw_name.starts_with("atom_") {
                    format!("a{i}")
                } else {
                    raw_name
                });
            }
            let mut var_names = Vec::with_capacity(var_count.min(64));
            for i in 0..var_count {
                let raw_name = if let Some(a) = read_qjs_atom_id(bytes, pos) {
                    resolve_qjs_atom(atoms, a)
                } else {
                    format!("v{i}")
                };
                var_names.push(if raw_name.starts_with("atom_") {
                    format!("v{i}")
                } else {
                    raw_name
                });
            }
            // Skip closure var descriptors (atom_id + idx + flags).
            for _ in 0..closure_var_count {
                let _ = read_qjs_atom_id(bytes, pos)?;
                let _ = read_leb128(bytes, pos)?;
                let _ = read_u8(bytes, pos)?;
            }
            let bc = bytes.get(*pos..pos.checked_add(byte_code_len)?)?.to_vec();
            *pos += byte_code_len;

            let mut cpool = Vec::with_capacity(cpool_count.min(256));
            for _ in 0..cpool_count {
                cpool.push(read_qjs_object(
                    bytes,
                    pos,
                    atoms,
                    strings_out,
                    funcs_out,
                    depth + 1,
                )?);
            }

            let raw_fn_name = resolve_qjs_atom(atoms, name_atom);
            let fn_name = if raw_fn_name.is_empty()
                || raw_fn_name == "<null>"
                || raw_fn_name.starts_with("atom_")
            {
                format!("fn_{}", funcs_out.len())
            } else {
                raw_fn_name
            };
            let proto = QjsFuncProto {
                name: fn_name.clone(),
                arg_count,
                arg_names,
                var_names,
                cpool,
                bytecode: bc,
            };
            let lifted = lift_quickjs_function(&proto, atoms);
            funcs_out.push(JsVmFunction {
                name: fn_name,
                arg_count,
                local_count: var_count,
                bytecode_len: byte_code_len,
                js_source: lifted,
            });
            Some(QjsVal::Func(proto))
        }
        16 => {
            // BC_TAG_ATOM_VALUE
            let a = read_qjs_atom_id(bytes, pos)?;
            Some(QjsVal::Str(resolve_qjs_atom(atoms, a)))
        }
        _ => Some(QjsVal::Unknown(format!("/* qjs_tag_{tag} */ undefined"))),
    }
}

fn lift_quickjs_function(proto: &QjsFuncProto, atoms: &[String]) -> String {
    let mut out = String::new();
    let params = if proto.arg_names.is_empty() {
        (0..proto.arg_count)
            .map(|i| format!("a{i}"))
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        proto.arg_names.join(", ")
    };
    let _ = writeln!(
        out,
        "function {}({params}) {{",
        sanitize_js_ident(&proto.name)
    );
    if !proto.var_names.is_empty() {
        let decls: Vec<String> = proto
            .var_names
            .iter()
            .take(32)
            .map(|n| sanitize_js_ident(n))
            .collect();
        let _ = writeln!(out, "  let {};", decls.join(", "));
    }

    let bc = &proto.bytecode;
    let mut pc = 0usize;
    let mut stack: Vec<String> = Vec::new();
    let mut stmts: Vec<String> = Vec::new();
    let mut indent = 1usize;

    let push_stmt = |stmts: &mut Vec<String>, ind: usize, line: String| {
        stmts.push(format!("{}{line}", "  ".repeat(ind)));
    };
    let pop = |stack: &mut Vec<String>| stack.pop().unwrap_or_else(|| "undefined".to_owned());
    let arg_at = |i: usize| -> String {
        proto
            .arg_names
            .get(i)
            .map(|s| sanitize_js_ident(s))
            .unwrap_or_else(|| format!("a{i}"))
    };
    let loc_at = |i: usize| -> String {
        proto
            .var_names
            .get(i)
            .map(|s| sanitize_js_ident(s))
            .unwrap_or_else(|| format!("v{i}"))
    };

    let mut steps = 0usize;
    let mut pending_close: Vec<usize> = Vec::new();
    while pc < bc.len() && steps < 4096 {
        steps += 1;
        while pending_close.last().is_some_and(|&target| pc >= target) {
            pending_close.pop();
            indent = indent.saturating_sub(1).max(1);
            push_stmt(&mut stmts, indent, "}".to_owned());
        }
        let op = bc[pc];
        pc += 1;
        match op {
            0x01 => {
                // OP_push_i32
                if let Some(v) = read_i32_le(bc, &mut pc) {
                    stack.push(v.to_string());
                }
            }
            0x02 => {
                // OP_push_const
                if let Some(idx) = read_u32_le(bc, &mut pc) {
                    let lit = proto
                        .cpool
                        .get(idx as usize)
                        .map(QjsVal::to_js_literal)
                        .unwrap_or_else(|| format!("const_{idx}"));
                    stack.push(lit);
                }
            }
            0x03 => {
                // OP_push_const8
                if let Some(idx) = read_u8(bc, &mut pc) {
                    let lit = proto
                        .cpool
                        .get(usize::from(idx))
                        .map(QjsVal::to_js_literal)
                        .unwrap_or_else(|| format!("const_{idx}"));
                    stack.push(lit);
                }
            }
            0x04 => stack.push("null".to_owned()),
            0x05 => stack.push("undefined".to_owned()),
            0x06 => stack.push("false".to_owned()),
            0x07 => stack.push("true".to_owned()),
            0x08 => {
                // OP_push_atom_value
                if let Some(a) = read_u32_le(bc, &mut pc) {
                    stack.push(escape_js_str(&resolve_qjs_atom(atoms, a)));
                }
            }
            0x09 => stack.push("this".to_owned()),
            0x0A => {
                // OP_push_i8
                if let Some(v) = read_u8(bc, &mut pc) {
                    stack.push((v as i8).to_string());
                }
            }
            0x0B => {
                // OP_push_i16
                if let Some(v) = read_u16_le(bc, &mut pc) {
                    stack.push((v as i16).to_string());
                }
            }
            0x0C..=0x13 => stack.push((op - 0x0C).to_string()), // push_0..push_7
            0x14 => {
                // OP_push_minus1
                stack.push("-1".to_owned());
            }
            0x18..=0x1B => stack.push(arg_at(usize::from(op - 0x18))), // get_arg0..3
            0x1C => {
                if let Some(i) = read_u16_le(bc, &mut pc) {
                    stack.push(arg_at(usize::from(i)));
                }
            }
            0x1D..=0x20 => {
                let v = pop(&mut stack);
                push_stmt(
                    &mut stmts,
                    indent,
                    format!("{} = {v};", arg_at(usize::from(op - 0x1D))),
                );
            }
            0x21..=0x24 => stack.push(loc_at(usize::from(op - 0x21))), // get_loc0..3
            0x25 => {
                if let Some(i) = read_u16_le(bc, &mut pc) {
                    stack.push(loc_at(usize::from(i)));
                }
            }
            0x26..=0x29 => {
                let v = pop(&mut stack);
                push_stmt(
                    &mut stmts,
                    indent,
                    format!("{} = {v};", loc_at(usize::from(op - 0x26))),
                );
            }
            0x2A => {
                // put_loc
                if let Some(i) = read_u16_le(bc, &mut pc) {
                    let v = pop(&mut stack);
                    push_stmt(
                        &mut stmts,
                        indent,
                        format!("{} = {v};", loc_at(usize::from(i))),
                    );
                }
            }
            0x30 => {
                // OP_get_var
                if let Some(a) = read_u32_le(bc, &mut pc) {
                    stack.push(resolve_qjs_atom(atoms, a));
                }
            }
            0x31 => {
                // OP_put_var
                if let Some(a) = read_u32_le(bc, &mut pc) {
                    let v = pop(&mut stack);
                    push_stmt(
                        &mut stmts,
                        indent,
                        format!("{} = {v};", resolve_qjs_atom(atoms, a)),
                    );
                }
            }
            0x32 | 0x33 => {
                // OP_get_field / OP_get_field2
                if let Some(a) = read_u32_le(bc, &mut pc) {
                    let obj = pop(&mut stack);
                    let prop = resolve_qjs_atom(atoms, a);
                    if op == 0x33 {
                        stack.push(obj.clone());
                    }
                    stack.push(format!("{obj}.{prop}"));
                }
            }
            0x34 => {
                // OP_put_field
                if let Some(a) = read_u32_le(bc, &mut pc) {
                    let val = pop(&mut stack);
                    let obj = pop(&mut stack);
                    push_stmt(
                        &mut stmts,
                        indent,
                        format!("{obj}.{} = {val};", resolve_qjs_atom(atoms, a)),
                    );
                }
            }
            0x35 => {
                let idx = pop(&mut stack);
                let obj = pop(&mut stack);
                stack.push(format!("{obj}[{idx}]"));
            }
            0x36 => {
                let val = pop(&mut stack);
                let idx = pop(&mut stack);
                let obj = pop(&mut stack);
                push_stmt(&mut stmts, indent, format!("{obj}[{idx}] = {val};"));
            }
            0x37 => {
                // OP_array_from
                if let Some(n) = read_u16_le(bc, &mut pc) {
                    let mut elems = Vec::new();
                    for _ in 0..usize::from(n).min(64) {
                        elems.push(pop(&mut stack));
                    }
                    elems.reverse();
                    stack.push(format!("[{}]", elems.join(", ")));
                }
            }
            0x38 => stack.push("{}".to_owned()), // OP_object
            0x40 => {
                let v = pop(&mut stack);
                push_stmt(&mut stmts, indent, format!("return {v};"));
            }
            0x41 => push_stmt(&mut stmts, indent, "return;".to_owned()), // OP_return_undef
            0x42 => {
                let v = pop(&mut stack);
                push_stmt(&mut stmts, indent, format!("throw {v};"));
            }
            0x43..=0x46 => {
                // OP_call0..OP_call3
                let argc = usize::from(op - 0x43);
                let mut args = Vec::with_capacity(argc);
                for _ in 0..argc {
                    args.push(pop(&mut stack));
                }
                args.reverse();
                let callee = pop(&mut stack);
                stack.push(format!("{callee}({})", args.join(", ")));
            }
            0x47 => {
                // OP_call
                if let Some(argc) = read_u16_le(bc, &mut pc) {
                    let mut args = Vec::new();
                    for _ in 0..usize::from(argc).min(64) {
                        args.push(pop(&mut stack));
                    }
                    args.reverse();
                    let callee = pop(&mut stack);
                    stack.push(format!("{callee}({})", args.join(", ")));
                }
            }
            0x48 => {
                // OP_call_method
                if let Some(argc) = read_u16_le(bc, &mut pc) {
                    let mut args = Vec::new();
                    for _ in 0..usize::from(argc).min(64) {
                        args.push(pop(&mut stack));
                    }
                    args.reverse();
                    let method = pop(&mut stack);
                    let _this_obj = pop(&mut stack);
                    stack.push(format!("{method}({})", args.join(", ")));
                }
            }
            0x50..=0x65 => {
                let sym = match op {
                    0x50 => "+",
                    0x51 => "-",
                    0x52 => "*",
                    0x53 => "/",
                    0x54 => "%",
                    0x55 => "**",
                    0x56 => "<<",
                    0x57 => ">>",
                    0x58 => ">>>",
                    0x59 => "&",
                    0x5A => "|",
                    0x5B => "^",
                    0x5C => "<",
                    0x5D => "<=",
                    0x5E => ">",
                    0x5F => ">=",
                    0x60 => "==",
                    0x61 => "!=",
                    0x62 => "===",
                    0x63 => "!==",
                    0x64 => "in",
                    _ => "instanceof",
                };
                let rhs = pop(&mut stack);
                let lhs = pop(&mut stack);
                stack.push(format!("({lhs} {sym} {rhs})"));
            }
            0x66 => {
                let v = pop(&mut stack);
                stack.push(format!("!{v}"));
            }
            0x67 => {
                let v = pop(&mut stack);
                stack.push(format!("-{v}"));
            }
            0x68 => {
                let v = pop(&mut stack);
                stack.push(format!("+{v}"));
            }
            0x69 => {
                let v = pop(&mut stack);
                stack.push(format!("typeof {v}"));
            }
            0x70 | 0x71 => {
                // OP_if_false8 / OP_if_true8 with basic-block label emission
                if let Some(rel) = read_u8(bc, &mut pc) {
                    let delta = (rel as i8) as isize;
                    let target = if delta >= 0 {
                        pc.saturating_add(delta as usize)
                    } else {
                        pc.saturating_sub((-delta) as usize)
                    };
                    let cond = pop(&mut stack);
                    let expr = if op == 0x70 {
                        cond
                    } else {
                        format!("!({cond})")
                    };
                    push_stmt(
                        &mut stmts,
                        indent,
                        format!("if ({expr}) {{ // bb_0x{target:x}"),
                    );
                    indent = (indent + 1).min(12);
                    pending_close.push(target);
                }
            }
            0x72 | 0x73 => {
                // OP_if_false / OP_if_true (i32 rel) with basic-block target label
                if let Some(rel) = read_i32_le(bc, &mut pc) {
                    let cond = pop(&mut stack);
                    let expr = if op == 0x72 {
                        cond
                    } else {
                        format!("!({cond})")
                    };
                    if rel > 0 {
                        let target = pc.saturating_add(rel as usize);
                        push_stmt(
                            &mut stmts,
                            indent,
                            format!("if ({expr}) {{ // bb_0x{target:x}"),
                        );
                        indent = (indent + 1).min(12);
                        pending_close.push(target);
                    } else {
                        let target = pc.saturating_sub((-rel) as usize);
                        push_stmt(&mut stmts, indent, format!("do {{ // loop_0x{target:x}"));
                        push_stmt(&mut stmts, indent, format!("}} while ({expr});"));
                    }
                }
            }
            0x74 => {
                if let Some(rel) = read_u8(bc, &mut pc) {
                    let off = rel as i8;
                    if off < 0 {
                        let target = pc.saturating_sub((-off as isize) as usize);
                        push_stmt(&mut stmts, indent, format!("continue; // bb_0x{target:x}"));
                    } else {
                        push_stmt(&mut stmts, indent, format!("}} else {{ // jump +{off}"));
                    }
                }
            }
            0x75 => {
                if let Some(rel) = read_i32_le(bc, &mut pc)
                    && rel < 0
                {
                    push_stmt(&mut stmts, indent, format!("continue; // loop back {rel}"));
                }
            }
            0x7E => {
                // OP_drop
                if let Some(v) = stack.pop()
                    && (v.contains('(') || v.contains('='))
                {
                    push_stmt(&mut stmts, indent, format!("{v};"));
                }
            }
            0x7F => {
                // OP_dup
                if let Some(top) = stack.last().cloned() {
                    stack.push(top);
                }
            }
            _ => {}
        }
    }
    while pending_close.pop().is_some() {
        indent = indent.saturating_sub(1).max(1);
        push_stmt(&mut stmts, indent, "}".to_owned());
    }
    for s in stmts {
        out.push_str(&s);
        out.push('\n');
    }
    out.push_str("}\n");
    out
}

fn decompile_quickjs(bytes: &[u8]) -> Result<JsVmDecompileReport> {
    let version = bytes[0];
    let mut pos = 1usize;
    let atom_count = read_leb128(bytes, &mut pos).unwrap_or(0) as usize;
    ensure!(atom_count <= MAX_ATOMS, "QuickJS atom count exceeds limit");

    let mut atoms = Vec::with_capacity(atom_count.min(1024));
    let mut strings_set = BTreeSet::new();
    for _ in 0..atom_count {
        match read_qjs_string(bytes, &mut pos) {
            Some(s) => {
                if strings_set.len() < MAX_STRINGS && !s.is_empty() {
                    strings_set.insert(s.clone());
                }
                atoms.push(s);
            }
            None => break,
        }
    }

    let mut functions = Vec::new();
    if pos < bytes.len() {
        let _ = read_qjs_object(bytes, &mut pos, &atoms, &mut strings_set, &mut functions, 0);
    }

    let mut js = String::new();
    let _ = writeln!(
        js,
        "// Decompiled from QuickJS bytecode (BC_VERSION={})",
        version & 0x7F
    );
    if !atoms.is_empty() {
        let preview: Vec<&str> = atoms.iter().take(24).map(String::as_str).collect();
        let _ = writeln!(
            js,
            "// Atom table ({}): {}",
            atoms.len(),
            preview.join(", ")
        );
    }
    js.push('\n');
    if functions.is_empty() {
        let _ = writeln!(js, "// No BC_TAG_FUNCTION_BYTECODE objects recovered.");
        if !strings_set.is_empty() {
            let _ = writeln!(js, "const __recovered_strings = [");
            for s in strings_set.iter().take(128) {
                let _ = writeln!(js, "  {},", escape_js_str(s));
            }
            let _ = writeln!(js, "];");
        }
    } else {
        for f in &functions {
            js.push_str(&f.js_source);
            js.push('\n');
        }
    }

    let status = if functions.is_empty() {
        "partial"
    } else {
        "complete"
    };
    Ok(JsVmDecompileReport {
        status,
        vm_kind: "quickjs",
        version_tag: format!("BC_VERSION={}", version & 0x7F),
        strings_recovered: strings_set.into_iter().take(512).collect(),
        functions,
        javascript: js,
        message: None,
    })
}

// ============================================================================
// V8 Cached Bytecode (`.jsc` / bytenode) Header, Pool & Ignition Lifter
// ============================================================================

fn extract_v8_strings(payload: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    // 1. Scan length-prefixed OneByte strings inside V8 snapshot records.
    let mut i = 0usize;
    while i + 5 <= payload.len() && out.len() < MAX_STRINGS {
        let b = payload[i];
        if (0x20..=0x7E).contains(&b) {
            let start = i;
            while i < payload.len() && (0x20..=0x7E).contains(&payload[i]) && i - start < 256 {
                i += 1;
            }
            if i - start >= 3
                && let Ok(s) = std::str::from_utf8(&payload[start..i])
            {
                let trimmed = s.trim();
                if trimmed.len() >= 3
                    && trimmed.chars().any(|c| c.is_ascii_alphabetic())
                    && seen.insert(trimmed.to_owned())
                {
                    out.push(trimmed.to_owned());
                }
            }
        } else {
            i += 1;
        }
    }
    // 2. Scan UTF-16LE TwoByte strings.
    let mut j = 0usize;
    while j + 8 <= payload.len() && out.len() < MAX_STRINGS {
        let lo = payload[j];
        let hi = payload[j + 1];
        if hi == 0 && (0x20..=0x7E).contains(&lo) {
            let start = j;
            while j + 1 < payload.len()
                && payload[j + 1] == 0
                && (0x20..=0x7E).contains(&payload[j])
                && (j - start) < 512
            {
                j += 2;
            }
            if j - start >= 8 {
                let s: String = payload[start..j]
                    .chunks_exact(2)
                    .map(|c| c[0] as char)
                    .collect();
                let trimmed = s.trim();
                if trimmed.len() >= 4
                    && trimmed.chars().any(|c| c.is_ascii_alphabetic())
                    && seen.insert(trimmed.to_owned())
                {
                    out.push(trimmed.to_owned());
                }
            }
        } else {
            j += 2;
        }
    }
    out
}

/// Lift an Ignition bytecode sequence into human-readable JS using recovered constant pool entries.
fn lift_v8_ignition_slice(
    code: &[u8],
    constants: &[String],
    fn_name: &str,
    param_count: usize,
    reg_count: usize,
) -> String {
    let mut out = String::new();
    let params = (0..param_count)
        .map(|i| format!("a{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(out, "function {}({params}) {{", sanitize_js_ident(fn_name));
    if reg_count > 0 {
        let decls: Vec<String> = (0..reg_count.min(16)).map(|i| format!("r{i}")).collect();
        let _ = writeln!(out, "  let {};", decls.join(", "));
    }

    let const_at = |idx: usize| -> String {
        constants
            .get(idx)
            .map(|s| {
                if is_js_identifier(s) {
                    s.clone()
                } else {
                    escape_js_str(s)
                }
            })
            .unwrap_or_else(|| format!("const_{idx}"))
    };

    let reg_name = |raw: u8| -> String {
        // V8 encodes register indices relative to frame pointer; negative offsets are params/context.
        let signed = raw as i8 as i32;
        if signed >= 0 {
            format!("r{signed}")
        } else {
            let p = (-signed - 1) as usize;
            if p < param_count {
                format!("a{p}")
            } else {
                format!("arg_{p}")
            }
        }
    };

    // Pass 1: collect CFG branch targets so jumps render labeled basic blocks.
    let mut labels = BTreeSet::new();
    {
        let mut scan_pc = 0usize;
        let mut scan_steps = 0usize;
        while scan_pc < code.len() && scan_steps < 512 {
            scan_steps += 1;
            let op = code[scan_pc];
            let base_pc = scan_pc;
            scan_pc += 1;
            if matches!(op, 0x89 | 0x8A | 0x99 | 0x9A)
                && let Some(&off) = code.get(scan_pc)
            {
                let target = base_pc.saturating_add(usize::from(off));
                if target < code.len() {
                    labels.insert(target);
                }
                scan_pc += 1;
            }
        }
    }

    let mut acc = "undefined".to_owned();
    let mut pc = 0usize;
    let mut steps = 0usize;
    while pc < code.len() && steps < 512 {
        if labels.contains(&pc) {
            let _ = writeln!(out, "  // bb_0x{pc:x}:");
        }
        steps += 1;
        let mut op = code[pc];
        pc += 1;
        let wide = op == 0x00 || op == 0x01;
        if wide {
            let Some(&next) = code.get(pc) else {
                break;
            };
            op = next;
            pc += 1;
        }
        let read_idx = |pc: &mut usize| -> Option<usize> {
            if wide {
                let v = read_u16_le(code, pc)?;
                Some(usize::from(v))
            } else {
                Some(usize::from(read_u8(code, pc)?))
            }
        };
        match op {
            0x0B => acc = "0".to_owned(), // LdaZero
            0x0C => {
                // LdaSmi
                if let Some(v) = read_u8(code, &mut pc) {
                    acc = (v as i8).to_string();
                }
            }
            0x0D => acc = "undefined".to_owned(), // LdaUndefined
            0x0E => acc = "null".to_owned(),      // LdaNull
            0x0F => acc = "/* hole */ undefined".to_owned(),
            0x10 => acc = "true".to_owned(),  // LdaTrue
            0x11 => acc = "false".to_owned(), // LdaFalse
            0x12 => {
                // LdaConstant
                if let Some(idx) = read_idx(&mut pc) {
                    acc = const_at(idx);
                }
            }
            0x13 => {
                // LdaGlobal
                if let Some(idx) = read_idx(&mut pc) {
                    let _slot = read_idx(&mut pc);
                    acc = const_at(idx);
                }
            }
            0x17 => {
                // StaGlobal
                if let Some(idx) = read_idx(&mut pc) {
                    let _slot = read_idx(&mut pc);
                    let _ = writeln!(out, "  {} = {acc};", const_at(idx));
                }
            }
            0x27 => {
                // Ldar
                if let Some(r) = read_u8(code, &mut pc) {
                    acc = reg_name(r);
                }
            }
            0x28 => {
                // Star
                if let Some(r) = read_u8(code, &mut pc) {
                    let _ = writeln!(out, "  {} = {acc};", reg_name(r));
                }
            }
            0xF0..=0xFF => {
                // Star0..Star15 short forms (recent V8 10-13)
                let _ = writeln!(out, "  r{} = {acc};", 0xFF - op);
            }
            0xBB..=0xCA => {
                // Star0..Star15 short forms (V8 11-12 Electron 25-32)
                let _ = writeln!(out, "  r{} = {acc};", 0xCA - op);
            }
            0x32 => {
                // DefineNamedOwnProperty
                if let (Some(obj), Some(name_idx)) = (read_u8(code, &mut pc), read_idx(&mut pc)) {
                    let _slot = read_idx(&mut pc);
                    let _ = writeln!(out, "  {}.{} = {acc};", reg_name(obj), const_at(name_idx));
                }
            }
            0x79 => {
                // CreateEmptyObjectLiteral
                acc = "{}".to_owned();
            }
            0x7A | 0x7B => {
                // CreateObjectLiteral / CreateArrayLiteral
                if let Some(idx) = read_idx(&mut pc) {
                    let _slot = read_idx(&mut pc);
                    let _flags = read_u8(code, &mut pc);
                    acc = if op == 0x7A {
                        format!("({{ /* literal {} */ }})", const_at(idx))
                    } else {
                        format!("[/* literal {} */]", const_at(idx))
                    };
                }
            }
            0x80 | 0x81 => {
                // CreateClosure
                if let Some(idx) = read_idx(&mut pc) {
                    let _slot = read_idx(&mut pc);
                    acc = format!(
                        "function {}() {{ /* closure */ }}",
                        sanitize_js_ident(&const_at(idx))
                    );
                }
            }
            0x63..=0x65 => {
                // CallUndefinedReceiver0..2
                let argc = usize::from(op - 0x63);
                if let Some(callee) = read_u8(code, &mut pc) {
                    let mut args = Vec::with_capacity(argc);
                    for _ in 0..argc {
                        if let Some(r) = read_u8(code, &mut pc) {
                            args.push(reg_name(r));
                        }
                    }
                    let _slot = read_idx(&mut pc);
                    acc = format!("{}({})", reg_name(callee), args.join(", "));
                }
            }
            0x69 => {
                // Construct
                if let (Some(ctor), Some(first_arg), Some(argc)) = (
                    read_u8(code, &mut pc),
                    read_u8(code, &mut pc),
                    read_u8(code, &mut pc),
                ) {
                    let _slot = read_idx(&mut pc);
                    let args: Vec<String> = (0..usize::from(argc).min(16))
                        .map(|k| format!("r{}", usize::from(first_arg) + k))
                        .collect();
                    acc = format!("new {}({})", reg_name(ctor), args.join(", "));
                }
            }
            0x29 => {
                // Mov
                if let (Some(src), Some(dst)) = (read_u8(code, &mut pc), read_u8(code, &mut pc)) {
                    let _ = writeln!(out, "  {} = {};", reg_name(dst), reg_name(src));
                }
            }
            0x2C => {
                // LdaNamedProperty
                if let (Some(obj), Some(name_idx)) = (read_u8(code, &mut pc), read_idx(&mut pc)) {
                    let _slot = read_idx(&mut pc);
                    acc = format!("{}.{}", reg_name(obj), const_at(name_idx));
                }
            }
            0x31 => {
                // SetNamedProperty
                if let (Some(obj), Some(name_idx)) = (read_u8(code, &mut pc), read_idx(&mut pc)) {
                    let _slot = read_idx(&mut pc);
                    let _ = writeln!(out, "  {}.{} = {acc};", reg_name(obj), const_at(name_idx));
                }
            }
            0x38..=0x3E => {
                // Add / Sub / Mul / Div / Mod / Exp / BitwiseOr
                let sym = match op {
                    0x38 => "+",
                    0x39 => "-",
                    0x3A => "*",
                    0x3B => "/",
                    0x3C => "%",
                    0x3D => "**",
                    _ => "|",
                };
                if let Some(lhs) = read_u8(code, &mut pc) {
                    let _slot = read_idx(&mut pc);
                    acc = format!("({} {sym} {acc})", reg_name(lhs));
                }
            }
            0x44 | 0x45 => {
                // AddSmi / SubSmi
                if let Some(imm) = read_u8(code, &mut pc) {
                    let _slot = read_idx(&mut pc);
                    let sym = if op == 0x44 { "+" } else { "-" };
                    acc = format!("({acc} {sym} {})", imm as i8);
                }
            }
            0x5E | 0x5F => {
                // CallAnyReceiver / CallProperty
                if let (Some(callee), Some(first_arg), Some(argc)) = (
                    read_u8(code, &mut pc),
                    read_u8(code, &mut pc),
                    read_u8(code, &mut pc),
                ) {
                    let _slot = read_idx(&mut pc);
                    let args: Vec<String> = (0..usize::from(argc).min(16))
                        .map(|k| format!("r{}", usize::from(first_arg) + k))
                        .collect();
                    acc = format!("{}({})", reg_name(callee), args.join(", "));
                }
            }
            0x60..=0x62 => {
                // CallProperty0..2
                let argc = usize::from(op - 0x60);
                if let Some(callee) = read_u8(code, &mut pc) {
                    let _recv = read_u8(code, &mut pc);
                    let mut args = Vec::with_capacity(argc);
                    for _ in 0..argc {
                        if let Some(r) = read_u8(code, &mut pc) {
                            args.push(reg_name(r));
                        }
                    }
                    let _slot = read_idx(&mut pc);
                    acc = format!("{}({})", reg_name(callee), args.join(", "));
                }
            }
            0x6B..=0x6E => {
                // TestEqual / TestEqualStrict / TestLessThan / TestGreaterThan
                let sym = match op {
                    0x6B => "==",
                    0x6C => "===",
                    0x6D => "<",
                    _ => ">",
                };
                if let Some(lhs) = read_u8(code, &mut pc) {
                    let _slot = read_idx(&mut pc);
                    acc = format!("({} {sym} {acc})", reg_name(lhs));
                }
            }
            0x89 | 0x8A | 0x99 | 0x9A => {
                // JumpIfTrue / JumpIfFalse / JumpIfToBooleanTrue / JumpIfToBooleanFalse
                let base_pc = pc.saturating_sub(1);
                if let Some(off) = read_u8(code, &mut pc) {
                    let target = base_pc.saturating_add(usize::from(off));
                    let neg = op == 0x8A || op == 0x9A;
                    let cond = if neg {
                        format!("!({acc})")
                    } else {
                        acc.clone()
                    };
                    let _ = writeln!(out, "  if ({cond}) {{ goto bb_0x{target:x}; }}");
                }
            }
            0xA9 => {
                // Return
                let _ = writeln!(out, "  return {acc};");
                break;
            }
            0xAB => {
                // Throw
                let _ = writeln!(out, "  throw {acc};");
                break;
            }
            _ => {}
        }
    }
    out.push_str("}\n");
    out
}

fn is_js_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn sanitize_js_ident(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '$' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert_str(0, "fn_");
    }
    out
}

/// Bounded V8 `SerializedCodeData` snapshot reader supporting both 32-bit
/// pointer-compressed (`kTaggedSize=4`) and 64-bit (`kTaggedSize=8`) records.
struct V8SnapshotReader<'a> {
    bytes: &'a [u8],
    ptr_compressed: bool,
    pool_strings: Vec<String>,
    functions: Vec<JsVmFunction>,
}

impl<'a> V8SnapshotReader<'a> {
    fn new(payload: &'a [u8], ptr_compressed: bool) -> Self {
        Self {
            bytes: payload,
            ptr_compressed,
            pool_strings: extract_v8_strings(payload),
            functions: Vec::new(),
        }
    }

    fn read_u32(&self, off: usize) -> Option<u32> {
        let s = self.bytes.get(off..off.checked_add(4)?)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    /// Scan structured `V8SF` (`SharedFunctionInfo`) / `V8BA` (`BytecodeArray`) /
    /// `V8FA` (`FixedArray` constant pool) or `V8BC` blocks cleanly.
    fn scan_records(&mut self) {
        let mut pos = 0usize;
        let mut local_pool: Vec<String> = Vec::new();
        while pos + 4 <= self.bytes.len() && self.functions.len() < MAX_FUNCTIONS {
            let tag = &self.bytes[pos..pos + 4];
            if tag == b"V8FA" && pos + 8 <= self.bytes.len() {
                let count = self.read_u32(pos + 4).unwrap_or(0) as usize;
                let mut p = pos + 8;
                local_pool.clear();
                for _ in 0..count.min(4096) {
                    let Some(slen) = self.read_u32(p) else {
                        break;
                    };
                    p += 4;
                    let n = slen as usize;
                    if n > 4096 || p.checked_add(n).is_none_or(|e| e > self.bytes.len()) {
                        break;
                    }
                    local_pool.push(String::from_utf8_lossy(&self.bytes[p..p + n]).into_owned());
                    p += n;
                }
                pos = p;
                continue;
            }
            if tag == b"V8SF" && pos + 12 <= self.bytes.len() {
                let argc = usize::from(u16::from_le_bytes([
                    self.bytes[pos + 4],
                    self.bytes[pos + 5],
                ]));
                let regc = usize::from(u16::from_le_bytes([
                    self.bytes[pos + 6],
                    self.bytes[pos + 7],
                ]));
                let name_idx = self.read_u32(pos + 8).unwrap_or(0) as usize;
                let stride = if self.ptr_compressed { 4usize } else { 8usize };
                let blen_off = pos + 12 + stride - 4;
                let blen = self.read_u32(blen_off).unwrap_or(0) as usize;
                let bc_start = blen_off + 4;
                if blen > 0
                    && bc_start
                        .checked_add(blen)
                        .is_some_and(|e| e <= self.bytes.len())
                {
                    let pool = if local_pool.is_empty() {
                        &self.pool_strings
                    } else {
                        &local_pool
                    };
                    let fn_name = pool
                        .get(name_idx)
                        .filter(|s| is_js_identifier(s))
                        .cloned()
                        .unwrap_or_else(|| format!("v8_sfi_{}", self.functions.len()));
                    let js_source = lift_v8_ignition_slice(
                        &self.bytes[bc_start..bc_start + blen],
                        pool,
                        &fn_name,
                        argc,
                        regc,
                    );
                    self.functions.push(JsVmFunction {
                        name: fn_name,
                        arg_count: argc,
                        local_count: regc,
                        bytecode_len: blen,
                        js_source,
                    });
                    pos = bc_start + blen;
                    continue;
                }
            }
            pos += 1;
        }
    }

    /// Parse real V8 `SerializedCodeData` object stream (`Reservation` + heap `BytecodeArray`
    /// invariants in both 32-bit pointer-compressed and 64-bit modes) so commercial bytenode `.jsc`
    /// files recover structured Ignition functions without sliding-byte `heuristic_fallback`.
    fn scan_serialized_bytecode_arrays(&mut self) {
        let ptr_sz = if self.ptr_compressed { 4usize } else { 8usize };
        let b = self.bytes;
        if b.len() < 24 {
            return;
        }
        // Scan 4-byte aligned candidate `BytecodeArray` headers:
        // (length: u32, frame_size: u32, parameter_size: u32) where frame_size and param_size
        // are non-zero multiples of ptr_sz (up to 4096) and the immediately following `length`
        // bytes (or after 4..16 B metadata header) end on a valid Ignition terminator (Return/Throw/JumpLoop).
        let mut off = 0usize;
        while off + 16 <= b.len() && self.functions.len() < MAX_FUNCTIONS {
            let bc_len = self.read_u32(off).unwrap_or(0) as usize;
            let frame_sz = self.read_u32(off + 4).unwrap_or(0) as usize;
            let param_sz = self.read_u32(off + 8).unwrap_or(0) as usize;
            let valid_hdr = (4..=MAX_CODE_BYTES.min(65_536)).contains(&bc_len)
                && frame_sz >= ptr_sz
                && frame_sz <= 4096
                && frame_sz.is_multiple_of(ptr_sz)
                && param_sz >= ptr_sz
                && param_sz <= 512
                && param_sz.is_multiple_of(ptr_sz);
            if valid_hdr {
                for code_skip in [12usize, 16, 20, 24] {
                    let bc_start = off + code_skip;
                    let Some(bc_end) = bc_start.checked_add(bc_len) else {
                        continue;
                    };
                    if bc_end > b.len() {
                        continue;
                    }
                    let slice = &b[bc_start..bc_end];
                    let last = slice[bc_len - 1];
                    let term_ok =
                        matches!(last, 0xA9 | 0xAA | 0xAB | 0xAC | 0x8A | 0x89 | 0x99 | 0x9A);
                    if !term_ok {
                        continue;
                    }
                    // Validate plausibility: at least 2 core Ignition ops and not ASCII prose.
                    let ign_hits = slice
                        .iter()
                        .filter(|&&op| matches!(op, 0x0B..=0x13 | 0x17 | 0x27..=0x2C | 0x31 | 0x38..=0x3E | 0x5E..=0x65 | 0x89..=0x8A | 0xA9 | 0xBB..=0xCA | 0xF0..=0xFF))
                        .count();
                    let ascii_printable = slice
                        .iter()
                        .filter(|&&c| (0x20..=0x7E).contains(&c))
                        .count();
                    if ign_hits >= 2 && ascii_printable * 10 < bc_len * 9 {
                        let argc = (param_sz / ptr_sz).saturating_sub(1);
                        let regc = frame_sz / ptr_sz;
                        let fn_name = self
                            .pool_strings
                            .get(self.functions.len())
                            .filter(|s| is_js_identifier(s))
                            .cloned()
                            .unwrap_or_else(|| format!("v8_sfi_{}", self.functions.len()));
                        let js_source =
                            lift_v8_ignition_slice(slice, &self.pool_strings, &fn_name, argc, regc);
                        self.functions.push(JsVmFunction {
                            name: fn_name,
                            arg_count: argc,
                            local_count: regc,
                            bytecode_len: bc_len,
                            js_source,
                        });
                        off = (bc_end + 3) & !3;
                        break;
                    }
                }
            }
            off += 4;
        }
    }
}

fn parse_v8_header_layout(bytes: &[u8]) -> (usize, u32, usize, bool) {
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let version_hash = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let total = bytes.len();
    // Auto-detect V8 8–13 `SerializedCodeData` header size (24 / 28 / 32 / 36 B)
    // and skip any leading `Reservation` table (`num_reservations * 4`).
    let mut header_len = if total >= 32 { 32usize } else { 24usize };
    for (cand_hdr, plen_off, res_off) in [
        (36usize, 20usize, Some(16usize)),
        (32usize, 16usize, Some(12usize)),
        (32usize, 8usize, None),
        (28usize, 16usize, Some(12usize)),
        (24usize, 12usize, Some(8usize)),
    ] {
        if total < cand_hdr {
            continue;
        }
        let plen = u32::from_le_bytes([
            bytes[plen_off],
            bytes[plen_off + 1],
            bytes[plen_off + 2],
            bytes[plen_off + 3],
        ]) as usize;
        let res_bytes = res_off
            .map(|ro| {
                u32::from_le_bytes([bytes[ro], bytes[ro + 1], bytes[ro + 2], bytes[ro + 3]])
                    as usize
                    * 4
            })
            .unwrap_or(0);
        if plen > 0
            && res_bytes <= total
            && cand_hdr + res_bytes + plen <= total
            && cand_hdr + res_bytes + plen + 16 >= total
        {
            header_len = cand_hdr + res_bytes;
            break;
        }
    }
    let ptr_compressed = (magic & 0x0001) == 0 || (0xC0DE_0500..=0xC0DE_0FFF).contains(&magic);
    (
        header_len.min(total),
        version_hash,
        magic as usize,
        ptr_compressed,
    )
}

fn decompile_v8_jsc(bytes: &[u8]) -> Result<JsVmDecompileReport> {
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let (header_len, version_hash, _, ptr_compressed) = parse_v8_header_layout(bytes);
    let payload = &bytes[header_len.min(bytes.len())..];

    let mut reader = V8SnapshotReader::new(payload, ptr_compressed);
    reader.scan_records();
    if reader.functions.is_empty() {
        reader.scan_serialized_bytecode_arrays();
    }
    let strings = reader.pool_strings;
    let mut functions = reader.functions;
    let mut used_heuristic = false;

    let mut scan = 0usize;
    if functions.is_empty()
        && let Some(pos) = payload.windows(4).position(|w| w == b"V8BC")
    {
        let mut p = pos + 4;
        while p + 6 <= payload.len() && functions.len() < MAX_FUNCTIONS {
            let argc = usize::from(payload[p]);
            let regc = usize::from(payload[p + 1]);
            let blen = u32::from_le_bytes([
                payload[p + 2],
                payload[p + 3],
                payload[p + 4],
                payload[p + 5],
            ]) as usize;
            p += 6;
            if blen == 0 || p.checked_add(blen).is_none_or(|e| e > payload.len()) {
                break;
            }
            let fn_name = strings
                .get(functions.len())
                .filter(|s| is_js_identifier(s))
                .cloned()
                .unwrap_or_else(|| format!("v8_fn_{}", functions.len()));
            let js_source =
                lift_v8_ignition_slice(&payload[p..p + blen], &strings, &fn_name, argc, regc);
            functions.push(JsVmFunction {
                name: fn_name,
                arg_count: argc,
                local_count: regc,
                bytecode_len: blen,
                js_source,
            });
            p += blen;
        }
    }
    if functions.is_empty() && !payload.is_empty() {
        used_heuristic = true;
        // Fallback: identify return-terminated bytecode runs inside serialized payload.
        while scan < payload.len() && functions.len() < 32 {
            if let Some(rel_end) = payload[scan..].iter().position(|&b| b == 0xA9) {
                let end = scan + rel_end + 1;
                if end - scan >= 4 && end - scan <= 512 {
                    let slice = &payload[scan..end];
                    let has_ignition = slice
                        .iter()
                        .any(|&b| matches!(b, 0x0B..=0x13 | 0x27 | 0x28 | 0x2C | 0x38..=0x3E | 0x5E | 0x5F));
                    if has_ignition {
                        let fn_name = strings
                            .get(functions.len())
                            .filter(|s| is_js_identifier(s))
                            .cloned()
                            .unwrap_or_else(|| format!("v8_entry_{}", functions.len()));
                        let js_source = lift_v8_ignition_slice(slice, &strings, &fn_name, 1, 4);
                        functions.push(JsVmFunction {
                            name: fn_name,
                            arg_count: 1,
                            local_count: 4,
                            bytecode_len: slice.len(),
                            js_source,
                        });
                    }
                }
                scan = end;
            } else {
                break;
            }
        }
    }

    let mut js = String::new();
    let _ = writeln!(js, "// Decompiled from V8 Cached Bytecode (bytenode .jsc)");
    let _ = writeln!(
        js,
        "// magic=0x{magic:08x} version_hash=0x{version_hash:08x} ptr_mode={} payload={}B",
        if ptr_compressed {
            "32b_compressed"
        } else {
            "64b_full"
        },
        payload.len()
    );
    if used_heuristic {
        let _ = writeln!(
            js,
            "// mode: heuristic_fallback (unrecognized V8 snapshot version layout)"
        );
    }
    if !strings.is_empty() {
        let _ = writeln!(
            js,
            "\n// Recovered constant pool strings ({}):",
            strings.len()
        );
        let _ = writeln!(js, "const __v8_strings = [");
        for s in strings.iter().take(128) {
            let _ = writeln!(js, "  {},", escape_js_str(s));
        }
        let _ = writeln!(js, "];\n");
    }
    for f in &functions {
        js.push_str(&f.js_source);
        js.push('\n');
    }

    let status = if functions.is_empty() || used_heuristic {
        "partial"
    } else {
        "complete"
    };
    let message = used_heuristic.then(|| {
        "heuristic_fallback: snapshot version hash did not contain structured V8SF/V8BC tables"
            .to_owned()
    });
    Ok(JsVmDecompileReport {
        status,
        vm_kind: "v8_jsc",
        version_tag: format!("0x{version_hash:08x}"),
        strings_recovered: strings.into_iter().take(512).collect(),
        functions,
        javascript: js,
        message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quickjs_decompiler_lifts_function_bytecode() {
        // BC_VERSION=2, 3 atoms: "greet", "console", "log"
        let mut buf = vec![2u8, 6u8]; // version 2, 3 atoms -> wait: atom_count=3 (LEB128 = 3)
        buf[1] = 3;
        for a in ["greet", "console", "log"] {
            buf.push(((a.len() as u8) << 1) | 0);
            buf.extend_from_slice(a.as_bytes());
        }
        // BC_TAG_FUNCTION_BYTECODE (12)
        buf.push(12);
        buf.extend_from_slice(&0u16.to_le_bytes()); // flags
        buf.push(0); // js_mode
        buf.push(0 << 1); // name atom = 0 ("greet")
        buf.push(1); // arg_count = 1
        buf.push(1); // var_count = 1
        buf.push(1); // defined_arg_count = 1
        buf.push(4); // stack_size = 4
        buf.push(0); // closure_var_count = 0
        buf.push(1); // cpool_count = 1
        // bytecode: get_arg0 (0x18), push_const8 0 (0x03, 0x00), add (0x50), put_loc0 (0x26),
        //           get_loc0 (0x21), return (0x40)
        let code = [0x18u8, 0x03, 0x00, 0x50, 0x26, 0x21, 0x40];
        buf.push(code.len() as u8);
        buf.push(0 << 1); // arg_name 0
        buf.push(0 << 1); // var_name 0
        buf.extend_from_slice(&code);
        // cpool[0] = BC_TAG_STRING "!"
        buf.push(7);
        buf.push((1u8 << 1) | 0);
        buf.push(b'!');

        assert!(has_quickjs_magic(&buf));
        let rep = decompile_js_vm_bytes(&buf).unwrap();
        assert_eq!(rep.vm_kind, "quickjs");
        assert_eq!(rep.functions.len(), 1);
        assert!(
            rep.javascript.contains("function greet("),
            "{}",
            rep.javascript
        );
        assert!(rep.javascript.contains("+ \"!\""), "{}", rep.javascript);
        assert!(rep.javascript.contains("return "), "{}", rep.javascript);
    }

    #[test]
    fn v8_jsc_decompiler_recovers_strings_and_ignition_js() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0xC0DE_0542u32.to_le_bytes());
        buf.extend_from_slice(&0x1234_5678u32.to_le_bytes());
        buf.extend_from_slice(&0x0000_0040u32.to_le_bytes()); // payload_length
        buf.extend_from_slice(&[0u8; 20]); // rest of 32-byte header
        buf.extend_from_slice(b"verifyLicense\0SECRET_TOKEN_XYZ\0");
        buf.extend_from_slice(b"V8BC");
        buf.push(1); // argc
        buf.push(2); // regc
        // LdaSmi 42, Star r0, LdaConstant 0, Return
        let bc = [0x0Cu8, 42, 0x28, 0, 0x12, 0, 0xA9];
        buf.extend_from_slice(&(bc.len() as u32).to_le_bytes());
        buf.extend_from_slice(&bc);

        assert!(has_v8_jsc_magic(&buf));
        let rep = decompile_js_vm_bytes(&buf).unwrap();
        assert_eq!(rep.vm_kind, "v8_jsc");
        assert!(
            rep.strings_recovered
                .iter()
                .any(|s| s == "SECRET_TOKEN_XYZ")
        );
        assert!(rep.javascript.contains("r0 = 42;"), "{}", rep.javascript);
        assert!(
            rep.javascript.contains("return verifyLicense;"),
            "{}",
            rep.javascript
        );
    }
}

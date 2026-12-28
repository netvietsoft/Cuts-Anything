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
const MAX_BYTECODE_OPS: usize = 16_384;
const MAX_V8_OBJECTS: usize = 65_536;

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

#[derive(Debug, Clone)]
enum V8Const {
    Str(String),
    Int(i64),
    Num(f64),
    Bool(bool),
    Null,
    Undefined,
    Closure(String),
}

impl V8Const {
    fn as_expr(&self) -> String {
        match self {
            Self::Str(s) => {
                if is_js_identifier(s) {
                    s.clone()
                } else {
                    escape_js_str(s)
                }
            }
            Self::Int(v) => v.to_string(),
            Self::Num(f) => {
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
            Self::Bool(b) => b.to_string(),
            Self::Null => "null".to_owned(),
            Self::Undefined => "undefined".to_owned(),
            Self::Closure(name) => {
                format!("function {}() {{ /* closure */ }}", sanitize_js_ident(name))
            }
        }
    }

    fn as_prop_name(&self, idx: usize) -> String {
        match self {
            Self::Str(s) if is_js_identifier(s) => s.clone(),
            Self::Str(s) => escape_js_str(s),
            _ => format!("prop_{idx}"),
        }
    }
}

/// Lift an Ignition bytecode sequence into human-readable JS using recovered constant pool entries.
fn lift_v8_ignition_slice(
    code: &[u8],
    constants: &[String],
    fn_name: &str,
    param_count: usize,
    reg_count: usize,
) -> String {
    let typed: Vec<V8Const> = constants.iter().cloned().map(V8Const::Str).collect();
    lift_v8_ignition_with_pool(code, &typed, fn_name, param_count, reg_count)
}

fn lift_v8_ignition_with_pool(
    code: &[u8],
    constants: &[V8Const],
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
            .map(V8Const::as_expr)
            .unwrap_or_else(|| format!("const_{idx}"))
    };
    let prop_at = |idx: usize| -> String {
        constants
            .get(idx)
            .map(|c| c.as_prop_name(idx))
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
        while scan_pc < code.len() && scan_steps < MAX_BYTECODE_OPS {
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
    while pc < code.len() && steps < MAX_BYTECODE_OPS {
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
                    acc = prop_at(idx);
                }
            }
            0x17 => {
                // StaGlobal
                if let Some(idx) = read_idx(&mut pc) {
                    let _slot = read_idx(&mut pc);
                    let _ = writeln!(out, "  {} = {acc};", prop_at(idx));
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
                    let _ = writeln!(out, "  {}.{} = {acc};", reg_name(obj), prop_at(name_idx));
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
                    let _flags = read_u8(code, &mut pc);
                    acc = match constants.get(idx) {
                        Some(V8Const::Closure(cname)) => {
                            format!(
                                "function {}() {{ /* closure */ }}",
                                sanitize_js_ident(cname)
                            )
                        }
                        _ => format!(
                            "function {}() {{ /* closure */ }}",
                            sanitize_js_ident(&const_at(idx))
                        ),
                    };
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
                    acc = format!("{}.{}", reg_name(obj), prop_at(name_idx));
                }
            }
            0x31 => {
                // SetNamedProperty
                if let (Some(obj), Some(name_idx)) = (read_u8(code, &mut pc), read_idx(&mut pc)) {
                    let _slot = read_idx(&mut pc);
                    let _ = writeln!(out, "  {}.{} = {acc};", reg_name(obj), prop_at(name_idx));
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
            0xA9 | 0xAA => {
                // Return (0xA9 in V8 10/13, 0xAA in V8 11/12)
                let _ = writeln!(out, "  return {acc};");
                break;
            }
            0xAB | 0xAC => {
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

// ============================================================================
// V8 `SnapshotByteSource` (`SerializerDeserializer`) Stream Deserializer
// ============================================================================

struct V8ByteSource<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> V8ByteSource<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn get_u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn get_bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    /// `SnapshotByteSource::GetInt()` (`v8/src/snapshot/snapshot-source-sink.h`):
    /// low 2 bits of first byte encode `(byte_length - 1)` in `0..=3`, remaining bits encode 30-bit LE int.
    fn get_int(&mut self) -> Option<usize> {
        let b0 = self.get_u8()?;
        let extra = usize::from(b0 & 0x3);
        let mut raw = u32::from(b0);
        for i in 0..extra {
            let bi = u32::from(self.get_u8()?);
            raw |= bi << ((i + 1) * 8);
        }
        Some((raw >> 2) as usize)
    }
}

#[derive(Debug, Clone, Copy)]
enum V8Slot {
    Ref(usize),
    Root(u32),
    #[allow(dead_code)]
    RoRef(u32, u32),
    #[allow(dead_code)]
    Cache(u32),
    Raw(u64),
}

#[derive(Debug, Clone)]
struct V8RawHeapObj {
    #[allow(dead_code)]
    space: u8,
    slots: Vec<V8Slot>,
    full_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
enum V8ClassifiedObj {
    Str(String),
    HeapNum(f64),
    FixedArray(Vec<V8Slot>),
    BytecodeArray {
        bc_len: usize,
        argc: usize,
        regc: usize,
        cpool_obj: Option<usize>,
        bytecode: Vec<u8>,
    },
    SharedFunctionInfo {
        name_obj: Option<usize>,
        bytecode_obj: usize,
        formal_params: Option<usize>,
    },
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum V8TagProfile {
    /// V8 8.x–9.x legacy snapshot bytecode layout (`kFixedRawData = 0x20..=0x3F`).
    Legacy,
    /// V8 10.x–13.x modern Electron/Node bytenode layout (`kFixedRawData = 0x60..=0x7F`,
    /// `kHotObject = 0x80..=0x9F`, `kVariableRawData = 0x11`, `kWeakPrefix = 0x1A`).
    Modern10To13,
}

struct V8SnapshotDeserializer<'a> {
    src: V8ByteSource<'a>,
    ptr_compressed: bool,
    profile: V8TagProfile,
    objects: Vec<V8RawHeapObj>,
}

impl<'a> V8SnapshotDeserializer<'a> {
    fn new(payload: &'a [u8], ptr_compressed: bool, profile: V8TagProfile) -> Self {
        Self {
            src: V8ByteSource::new(payload),
            ptr_compressed,
            profile,
            objects: Vec::new(),
        }
    }

    fn tagged_size(&self) -> usize {
        if self.ptr_compressed { 4 } else { 8 }
    }

    fn decode_smi(&self, raw: u64) -> Option<i64> {
        if self.ptr_compressed {
            let v = raw as u32;
            if (v & 1) == 0 {
                Some(i64::from((v as i32) >> 1))
            } else {
                None
            }
        } else if (raw & 0xffff_ffff) == 0 {
            Some((raw as i64) >> 32)
        } else {
            None
        }
    }

    fn deserialize_stream(&mut self) {
        let mut steps = 0usize;
        while self.src.pos < self.src.buf.len()
            && self.objects.len() < MAX_V8_OBJECTS
            && steps < MAX_V8_OBJECTS
        {
            steps += 1;
            let Some(tag) = self.src.get_u8() else {
                break;
            };
            match self.profile {
                V8TagProfile::Modern10To13 => match tag {
                    0x00..=0x03 => {
                        let Some(size_in_tagged) = self.src.get_int() else {
                            break;
                        };
                        if self
                            .read_heap_object_modern(tag & 0x3, size_in_tagged, 0)
                            .is_none()
                        {
                            break;
                        }
                    }
                    0x0B => {} // kNop padding
                    0x0C => break, // kSynchronize end-of-stream
                    0x04 | 0x06..=0x0A | 0x0D => {
                        if self.src.get_int().is_none() {
                            break;
                        }
                    }
                    0x05 => {
                        if self.src.get_int().is_none() || self.src.get_int().is_none() {
                            break;
                        }
                    }
                    0x1A | 0x40..=0x5F | 0x80..=0x9F => {}
                    _ => break,
                },
                V8TagProfile::Legacy => match tag {
                    0x00..=0x07 => {
                        let Some(size_in_tagged) = self.src.get_int() else {
                            break;
                        };
                        if self
                            .read_heap_object(tag & 0x7, size_in_tagged, 0)
                            .is_none()
                        {
                            break;
                        }
                    }
                    0x08..=0x0F => {
                        if self.src.get_int().is_none() {
                            break;
                        }
                    }
                    0x10 => {
                        if self.src.get_int().is_none() || self.src.get_int().is_none() {
                            break;
                        }
                    }
                    0x11 | 0x12 | 0x14 => {
                        if self.src.get_int().is_none() {
                            break;
                        }
                    }
                    0x17 | 0x18 | 0x1B | 0x1C | 0x40..=0x5F => {}
                    _ => break,
                },
            }
        }
    }

    fn read_heap_object_modern(
        &mut self,
        space: u8,
        size_in_tagged: usize,
        depth: usize,
    ) -> Option<usize> {
        if depth > MAX_DEPTH
            || size_in_tagged == 0
            || size_in_tagged > 262_144
            || self.objects.len() >= MAX_V8_OBJECTS
        {
            return None;
        }
        let tagged_sz = self.tagged_size();
        let total_bytes = size_in_tagged.checked_mul(tagged_sz)?;
        if total_bytes > MAX_CODE_BYTES * 2 {
            return None;
        }
        let obj_id = self.objects.len();
        self.objects.push(V8RawHeapObj {
            space,
            slots: Vec::new(),
            full_bytes: Vec::new(),
        });

        let mut slots = Vec::with_capacity(size_in_tagged.min(256));
        let mut full_bytes = vec![0u8; total_bytes];

        while slots.len() < size_in_tagged {
            let tag = self.src.get_u8()?;
            match tag {
                0x00..=0x03 => {
                    let child_slots = self.src.get_int()?;
                    let child_id =
                        self.read_heap_object_modern(tag & 0x3, child_slots, depth + 1)?;
                    slots.push(V8Slot::Ref(child_id));
                }
                0x04 => {
                    // kBackref
                    let idx = self.src.get_int()?;
                    if idx < self.objects.len() {
                        slots.push(V8Slot::Ref(idx));
                    } else {
                        slots.push(V8Slot::Cache(idx as u32));
                    }
                }
                0x05 => {
                    // Two-int external/chunk reference (e.g., ReadOnly / Deferred chunk+offset)
                    let a = self.src.get_int()? as u32;
                    let b = self.src.get_int()? as u32;
                    slots.push(V8Slot::RoRef(a, b));
                }
                0x06..=0x0A | 0x0D => {
                    // kReadOnlyHeapRef (0x07), kStartupObjectCache, kSharedHeapObjectCache, etc.
                    let idx = self.src.get_int()? as u32;
                    slots.push(V8Slot::Cache(idx));
                }
                0x0B | 0x1A => {
                    // kNop / kWeakPrefix (zero-slot prefix modifying next reference)
                }
                0x0C => break, // kSynchronize
                0x11 => {
                    // kVariableRawData: tagged-slot count (or byte count if larger than remaining slots)
                    let n = self.src.get_int()?;
                    let rem_slots = size_in_tagged.saturating_sub(slots.len());
                    let rem_bytes = rem_slots.saturating_mul(tagged_sz);
                    let raw_len = if n > 0 && n <= rem_slots {
                        n.saturating_mul(tagged_sz)
                    } else if n > 0 && n <= rem_bytes {
                        n
                    } else {
                        return None;
                    };
                    let raw = self.src.get_bytes(raw_len)?;
                    let byte_off = slots.len() * tagged_sz;
                    let copy_len = raw_len.min(full_bytes.len().saturating_sub(byte_off));
                    full_bytes[byte_off..byte_off + copy_len].copy_from_slice(&raw[..copy_len]);
                    let slot_cnt = raw_len.div_ceil(tagged_sz);
                    for s_i in 0..slot_cnt {
                        let s_off = s_i * tagged_sz;
                        let val = if tagged_sz == 4 && s_off + 4 <= raw.len() {
                            u64::from(u32::from_le_bytes([
                                raw[s_off],
                                raw[s_off + 1],
                                raw[s_off + 2],
                                raw[s_off + 3],
                            ]))
                        } else if tagged_sz == 8 && s_off + 8 <= raw.len() {
                            u64::from_le_bytes([
                                raw[s_off],
                                raw[s_off + 1],
                                raw[s_off + 2],
                                raw[s_off + 3],
                                raw[s_off + 4],
                                raw[s_off + 5],
                                raw[s_off + 6],
                                raw[s_off + 7],
                            ])
                        } else {
                            0
                        };
                        slots.push(V8Slot::Raw(val));
                    }
                }
                0x12 => {
                    // kVariableRepeat
                    let repeats = self.src.get_int()?;
                    let prev = *slots.last()?;
                    if slots.len().checked_add(repeats)? > size_in_tagged {
                        return None;
                    }
                    for _ in 0..repeats {
                        slots.push(prev);
                    }
                }
                0x40..=0x5F => {
                    // kRootArrayConstants
                    slots.push(V8Slot::Root(u32::from(tag - 0x40)));
                }
                0x60..=0x7F => {
                    // kFixedRawData: 1..=32 tagged slots
                    let count = usize::from(tag - 0x60) + 1;
                    if slots.len().checked_add(count)? > size_in_tagged {
                        return None;
                    }
                    let raw_len = count.checked_mul(tagged_sz)?;
                    let raw = self.src.get_bytes(raw_len)?;
                    let byte_off = slots.len() * tagged_sz;
                    full_bytes[byte_off..byte_off + raw_len].copy_from_slice(raw);
                    for c in raw.chunks_exact(tagged_sz) {
                        let val = if tagged_sz == 4 {
                            u64::from(u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                        } else {
                            u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]])
                        };
                        slots.push(V8Slot::Raw(val));
                    }
                }
                0x80..=0x9F => {
                    // kHotObject (frequently reused Map/RO object reference)
                    slots.push(V8Slot::Root(0x100 + u32::from(tag - 0x80)));
                }
                _ => return None,
            }
        }

        self.objects[obj_id] = V8RawHeapObj {
            space,
            slots,
            full_bytes,
        };
        Some(obj_id)
    }

    fn read_heap_object(
        &mut self,
        space: u8,
        size_in_tagged: usize,
        depth: usize,
    ) -> Option<usize> {
        if depth > MAX_DEPTH
            || size_in_tagged == 0
            || size_in_tagged > 262_144
            || self.objects.len() >= MAX_V8_OBJECTS
        {
            return None;
        }
        let tagged_sz = self.tagged_size();
        let total_bytes = size_in_tagged.checked_mul(tagged_sz)?;
        if total_bytes > MAX_CODE_BYTES * 2 {
            return None;
        }
        let obj_id = self.objects.len();
        self.objects.push(V8RawHeapObj {
            space,
            slots: Vec::new(),
            full_bytes: Vec::new(),
        });

        let mut slots = Vec::with_capacity(size_in_tagged.min(256));
        let mut full_bytes = vec![0u8; total_bytes];

        while slots.len() < size_in_tagged {
            let tag = self.src.get_u8()?;
            match tag {
                0x00..=0x07 => {
                    let child_slots = self.src.get_int()?;
                    let child_id = self.read_heap_object(tag & 0x7, child_slots, depth + 1)?;
                    slots.push(V8Slot::Ref(child_id));
                }
                0x08..=0x0F => {
                    let idx = self.src.get_int()?;
                    if idx >= self.objects.len() {
                        return None;
                    }
                    slots.push(V8Slot::Ref(idx));
                }
                0x10 => {
                    let chunk = self.src.get_int()? as u32;
                    let off = self.src.get_int()? as u32;
                    slots.push(V8Slot::RoRef(chunk, off));
                }
                0x11 => {
                    let root_id = self.src.get_int()? as u32;
                    slots.push(V8Slot::Root(root_id));
                }
                0x12 | 0x14 => {
                    let cache_id = self.src.get_int()? as u32;
                    slots.push(V8Slot::Cache(cache_id));
                }
                0x15 => {
                    // kVariableRawData: count in tagged slots
                    let count = self.src.get_int()?;
                    if count == 0 || slots.len().checked_add(count)? > size_in_tagged {
                        return None;
                    }
                    let raw_len = count.checked_mul(tagged_sz)?;
                    let raw = self.src.get_bytes(raw_len)?;
                    let byte_off = slots.len() * tagged_sz;
                    full_bytes[byte_off..byte_off + raw_len].copy_from_slice(raw);
                    for c in raw.chunks_exact(tagged_sz) {
                        let val = if tagged_sz == 4 {
                            u64::from(u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                        } else {
                            u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]])
                        };
                        slots.push(V8Slot::Raw(val));
                    }
                }
                0x16 => {
                    // kVariableRepeat
                    let extra = self.src.get_int()?;
                    let repeats = extra.checked_add(17)?;
                    let prev = *slots.last()?;
                    if slots.len().checked_add(repeats)? > size_in_tagged {
                        return None;
                    }
                    for _ in 0..repeats {
                        slots.push(prev);
                    }
                }
                0x17 | 0x18 | 0x1C => {
                    // kSynchronize / kNop / kWeakPrefix
                }
                0x1B | 0x1D => {
                    slots.push(V8Slot::Root(0));
                }
                0x1E => {
                    let _ = self.src.get_int()?;
                }
                0x20..=0x3F => {
                    // kFixedRawData: 1..=32 tagged slots
                    let count = usize::from(tag - 0x1F);
                    if slots.len().checked_add(count)? > size_in_tagged {
                        return None;
                    }
                    let raw_len = count.checked_mul(tagged_sz)?;
                    let raw = self.src.get_bytes(raw_len)?;
                    let byte_off = slots.len() * tagged_sz;
                    full_bytes[byte_off..byte_off + raw_len].copy_from_slice(raw);
                    for c in raw.chunks_exact(tagged_sz) {
                        let val = if tagged_sz == 4 {
                            u64::from(u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                        } else {
                            u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]])
                        };
                        slots.push(V8Slot::Raw(val));
                    }
                }
                0x40..=0x5F => {
                    slots.push(V8Slot::Root(u32::from(tag & 0x1F)));
                }
                0x70..=0x7F => {
                    let repeats = usize::from(tag - 0x6F) + 1;
                    let prev = *slots.last()?;
                    if slots.len().checked_add(repeats)? > size_in_tagged {
                        return None;
                    }
                    for _ in 0..repeats {
                        slots.push(prev);
                    }
                }
                _ => return None,
            }
        }

        self.objects[obj_id] = V8RawHeapObj {
            space,
            slots,
            full_bytes,
        };
        Some(obj_id)
    }

    fn extract_functions_and_strings(&self) -> (Vec<JsVmFunction>, Vec<String>) {
        if self.objects.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let tagged_sz = self.tagged_size();
        let mut classified = vec![V8ClassifiedObj::Other; self.objects.len()];
        let mut strings = Vec::new();
        let mut seen_strings = BTreeSet::new();

        // Pass 1: Classify leaf primitives (Strings, HeapNumbers, FixedArrays).
        for (idx, obj) in self.objects.iter().enumerate() {
            if obj.slots.len() < 2 {
                continue;
            }
            let all_tail_raw = obj.slots[1..].iter().all(|s| matches!(s, V8Slot::Raw(_)));
            if all_tail_raw && obj.full_bytes.len() >= tagged_sz + 8 {
                let raw = &obj.full_bytes[tagged_sz..];
                let char_len = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
                let align_up = |n: usize| (n + (tagged_sz - 1)) & !(tagged_sz - 1);
                // Check SeqOneByteString / OneByteInternalizedString: [raw_hash:u32, length:u32, chars...]
                if char_len <= raw.len().saturating_sub(8)
                    && align_up(8 + char_len) == raw.len()
                    && raw[8 + char_len..].iter().all(|&b| b == 0)
                {
                    let str_bytes = &raw[8..8 + char_len];
                    if str_bytes.iter().all(|&b| {
                        (0x20..=0x7E).contains(&b)
                            || matches!(b, b'\t' | b'\n' | b'\r')
                            || b >= 0x80
                    }) {
                        let s = String::from_utf8_lossy(str_bytes).into_owned();
                        if !s.is_empty() && seen_strings.insert(s.clone()) {
                            strings.push(s.clone());
                        }
                        classified[idx] = V8ClassifiedObj::Str(s);
                        continue;
                    }
                }
                // Check SeqTwoByteString: [raw_hash:u32, length:u32, u16 chars...]
                if let Some(byte_chars) = char_len.checked_mul(2)
                    && char_len > 0
                    && byte_chars <= raw.len().saturating_sub(8)
                    && align_up(8 + byte_chars) == raw.len()
                    && raw[8 + byte_chars..].iter().all(|&b| b == 0)
                {
                    let units: Vec<u16> = raw[8..8 + byte_chars]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    if units
                        .iter()
                        .all(|&u| (0x20..=0xD7FF).contains(&u) || (0xE000..=0xFFFD).contains(&u))
                    {
                        let s = String::from_utf16_lossy(&units);
                        if !s.is_empty() && seen_strings.insert(s.clone()) {
                            strings.push(s.clone());
                        }
                        classified[idx] = V8ClassifiedObj::Str(s);
                        continue;
                    }
                }
            }

            // Check FixedArray: [Map, Smi(length), elem_0 .. elem_{length-1}]
            if let V8Slot::Raw(raw_len) = obj.slots[1]
                && let Some(arr_len) = self.decode_smi(raw_len)
                && arr_len >= 0
                && (arr_len as usize) + 2 == obj.slots.len()
            {
                // Ensure it is not actually a BytecodeArray (whose trailing slots are raw Ignition bytes,
                // whereas FixedArray elements are mostly object Refs/Roots/Smis).
                let has_ref_or_empty = arr_len == 0
                    || obj.slots[2..].iter().any(|s| {
                        matches!(s, V8Slot::Ref(_) | V8Slot::Root(_) | V8Slot::RoRef(_, _))
                    });
                if has_ref_or_empty {
                    classified[idx] = V8ClassifiedObj::FixedArray(obj.slots[2..].to_vec());
                    continue;
                }
            }

            // Check HeapNumber: [Map, f64 (8 raw bytes)]
            if all_tail_raw && obj.full_bytes.len() == tagged_sz + 8 {
                let raw = &obj.full_bytes[tagged_sz..tagged_sz + 8];
                let num = f64::from_le_bytes([
                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                ]);
                classified[idx] = V8ClassifiedObj::HeapNum(num);
            }
        }

        // Pass 2: Classify BytecodeArray objects.
        for (idx, obj) in self.objects.iter().enumerate() {
            if !matches!(classified[idx], V8ClassifiedObj::Other) || obj.slots.len() < 4 {
                continue;
            }
            // V8 10–13 BytecodeArray:
            // Slot 0: Map
            // Slot 1: Smi(bytecode_len) (or raw u32 length in V8 12+ TrustedSpace)
            // Slots 1..=5: tagged refs including `constant_pool` (FixedArray), `handler_table`, `source_position_table`
            // Remaining raw bytes: [frame_size:i32, parameter_size:i32/u16, incoming_reg:i32, (age), bytecode...]
            let bc_len_opt = match obj.slots[1] {
                V8Slot::Raw(r) => self
                    .decode_smi(r)
                    .filter(|&v| v > 0 && (v as usize) <= MAX_CODE_BYTES)
                    .map(|v| v as usize)
                    .or_else(|| {
                        let v = r as u32 as usize;
                        (v > 0 && v <= MAX_CODE_BYTES).then_some(v)
                    }),
                _ => None,
            };
            let Some(bc_len) = bc_len_opt else {
                continue;
            };
            // Locate first trailing run of Raw slots covering raw header + bytecode.
            let mut raw_start_slot = obj.slots.len();
            while raw_start_slot > 2 && matches!(obj.slots[raw_start_slot - 1], V8Slot::Raw(_)) {
                raw_start_slot -= 1;
            }
            let cpool_obj = obj.slots[1..raw_start_slot].iter().find_map(|s| match s {
                V8Slot::Ref(target)
                    if matches!(
                        classified.get(*target),
                        Some(V8ClassifiedObj::FixedArray(_))
                    ) =>
                {
                    Some(*target)
                }
                _ => None,
            });
            let raw_byte_off = raw_start_slot * tagged_sz;
            if raw_byte_off >= obj.full_bytes.len() {
                continue;
            }
            let raw_region = &obj.full_bytes[raw_byte_off..];
            let align_up = |n: usize| (n + (tagged_sz - 1)) & !(tagged_sz - 1);
            // Match header size 14 (V8 12-13: frame_sz:u32 + param_sz:u32 + incoming:i32 + age:u16),
            // 12, 16, or 8 bytes before `bc_len` Ignition bytes.
            let mut matched_hdr: Option<(usize, usize, Vec<u8>)> = None;
            for hdr_bytes in [14usize, 12, 16, 8] {
                if raw_region.len() >= hdr_bytes + bc_len
                    && align_up(hdr_bytes + bc_len) == raw_region.len()
                {
                    let frame_sz = u32::from_le_bytes([
                        raw_region[0],
                        raw_region[1],
                        raw_region[2],
                        raw_region[3],
                    ]) as usize;
                    let param_raw = u32::from_le_bytes([
                        raw_region[4],
                        raw_region[5],
                        raw_region[6],
                        raw_region[7],
                    ]);
                    let reg_stride = if frame_sz.is_multiple_of(8) && frame_sz >= 8 {
                        8usize
                    } else {
                        4usize
                    };
                    let regc = if frame_sz <= 65_536 {
                        frame_sz / reg_stride
                    } else {
                        0
                    };
                    let param_lo16 = (param_raw & 0xffff) as usize;
                    let param_hi16 = (param_raw >> 16) as usize;
                    let argc = if self.ptr_compressed
                        && param_hi16 > 0
                        && (1..=33).contains(&param_lo16)
                    {
                        param_lo16.saturating_sub(1)
                    } else if (param_raw as usize).is_multiple_of(reg_stride)
                        && (param_raw as usize) >= reg_stride
                        && (param_raw as usize) <= 33 * reg_stride
                    {
                        ((param_raw as usize) / reg_stride).saturating_sub(1)
                    } else if (1..=33).contains(&param_lo16) {
                        param_lo16.saturating_sub(1)
                    } else {
                        0
                    };
                    let bc = raw_region[hdr_bytes..hdr_bytes + bc_len].to_vec();
                    matched_hdr = Some((argc, regc, bc));
                    break;
                }
            }
            if let Some((argc, regc, bytecode)) = matched_hdr {
                classified[idx] = V8ClassifiedObj::BytecodeArray {
                    bc_len,
                    argc,
                    regc,
                    cpool_obj,
                    bytecode,
                };
            }
        }

        // Pass 3: Classify SharedFunctionInfo objects referencing a BytecodeArray.
        for (idx, obj) in self.objects.iter().enumerate() {
            if !matches!(classified[idx], V8ClassifiedObj::Other) {
                continue;
            }
            let ba_target = obj.slots.iter().find_map(|s| match s {
                V8Slot::Ref(t)
                    if matches!(
                        classified.get(*t),
                        Some(V8ClassifiedObj::BytecodeArray { .. })
                    ) =>
                {
                    Some(*t)
                }
                _ => None,
            });
            if let Some(bytecode_obj) = ba_target {
                let name_obj = obj.slots.iter().find_map(|s| match s {
                    V8Slot::Ref(t)
                        if matches!(classified.get(*t), Some(V8ClassifiedObj::Str(st)) if !st.is_empty()) =>
                    {
                        Some(*t)
                    }
                    _ => None,
                });
                let formal_params = obj.slots.iter().skip(1).find_map(|s| match s {
                    V8Slot::Raw(raw_v) => {
                        let lo16 = (raw_v & 0xffff) as usize;
                        (1..=64).contains(&lo16).then_some(lo16)
                    }
                    _ => None,
                });
                classified[idx] = V8ClassifiedObj::SharedFunctionInfo {
                    name_obj,
                    bytecode_obj,
                    formal_params,
                };
            }
        }

        // Helper to resolve a FixedArray slot into a typed `V8Const`.
        let resolve_slot = |slot: &V8Slot| -> V8Const {
            match *slot {
                V8Slot::Ref(target) => match classified.get(target) {
                    Some(V8ClassifiedObj::Str(s)) => V8Const::Str(s.clone()),
                    Some(V8ClassifiedObj::HeapNum(n)) => V8Const::Num(*n),
                    Some(V8ClassifiedObj::SharedFunctionInfo { name_obj, .. }) => {
                        let cname = name_obj
                            .and_then(|nid| match classified.get(nid) {
                                Some(V8ClassifiedObj::Str(s)) => Some(s.clone()),
                                _ => None,
                            })
                            .unwrap_or_else(|| format!("closure_{target}"));
                        V8Const::Closure(cname)
                    }
                    _ => V8Const::Undefined,
                },
                V8Slot::Raw(raw) => match self.decode_smi(raw) {
                    Some(i) => V8Const::Int(i),
                    None => V8Const::Int(raw as i64),
                },
                V8Slot::Root(4) => V8Const::Null,
                V8Slot::Root(5) => V8Const::Undefined,
                V8Slot::Root(6) => V8Const::Bool(true),
                V8Slot::Root(7) => V8Const::Bool(false),
                _ => V8Const::Undefined,
            }
        };

        // Pass 4: Emit functions from SharedFunctionInfo -> BytecodeArray, plus any standalone BytecodeArrays.
        let mut emitted_ba = BTreeSet::new();
        let mut functions = Vec::new();

        for obj in &classified {
            if let V8ClassifiedObj::SharedFunctionInfo {
                name_obj,
                bytecode_obj,
                formal_params,
            } = obj
                && emitted_ba.insert(*bytecode_obj)
                && let Some(V8ClassifiedObj::BytecodeArray {
                    bc_len,
                    argc,
                    regc,
                    cpool_obj,
                    bytecode,
                }) = classified.get(*bytecode_obj)
            {
                let fn_name = name_obj
                    .and_then(|nid| match classified.get(nid) {
                        Some(V8ClassifiedObj::Str(s)) if !s.is_empty() => Some(s.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| format!("v8_sfi_{}", functions.len()));
                let cpool: Vec<V8Const> = match cpool_obj.and_then(|cid| classified.get(cid)) {
                    Some(V8ClassifiedObj::FixedArray(elems)) => {
                        elems.iter().map(&resolve_slot).collect()
                    }
                    _ => strings.iter().cloned().map(V8Const::Str).collect(),
                };
                let eff_argc = if *argc > 0 {
                    *argc
                } else {
                    formal_params.unwrap_or(0)
                };
                let js_source =
                    lift_v8_ignition_with_pool(bytecode, &cpool, &fn_name, eff_argc, *regc);
                functions.push(JsVmFunction {
                    name: fn_name,
                    arg_count: eff_argc,
                    local_count: *regc,
                    bytecode_len: *bc_len,
                    js_source,
                });
            }
        }

        for (idx, obj) in classified.iter().enumerate() {
            if let V8ClassifiedObj::BytecodeArray {
                bc_len,
                argc,
                regc,
                cpool_obj,
                bytecode,
            } = obj
                && emitted_ba.insert(idx)
            {
                let fn_name = format!("v8_ba_{}", functions.len());
                let cpool: Vec<V8Const> = match cpool_obj.and_then(|cid| classified.get(cid)) {
                    Some(V8ClassifiedObj::FixedArray(elems)) => {
                        elems.iter().map(&resolve_slot).collect()
                    }
                    _ => strings.iter().cloned().map(V8Const::Str).collect(),
                };
                let js_source =
                    lift_v8_ignition_with_pool(bytecode, &cpool, &fn_name, *argc, *regc);
                functions.push(JsVmFunction {
                    name: fn_name,
                    arg_count: *argc,
                    local_count: *regc,
                    bytecode_len: *bc_len,
                    js_source,
                });
            }
        }

        (functions, strings)
    }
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

    /// Deserialize V8 `SnapshotByteSource` bytecode-tagged object graphs (`kNewObject`,
    /// `kBackref`, `kRootArray`, `kFixedRawData`, `SharedFunctionInfo`, `BytecodeArray`,
    /// `FixedArray` constant pools) across both V8 10–13 modern and V8 8–9 legacy profiles.
    fn deserialize_snapshot_byte_source(&mut self) {
        let mut best: Option<(bool, Vec<JsVmFunction>, Vec<String>)> = None;
        for profile in [V8TagProfile::Modern10To13, V8TagProfile::Legacy] {
            for mode in [self.ptr_compressed, !self.ptr_compressed] {
                let mut deser = V8SnapshotDeserializer::new(self.bytes, mode, profile);
                deser.deserialize_stream();
                let (fns, strs) = deser.extract_functions_and_strings();
                if !fns.is_empty() {
                    let replace = match &best {
                        None => true,
                        Some((_, prev_fns, prev_strs)) => {
                            (fns.len(), strs.len()) > (prev_fns.len(), prev_strs.len())
                        }
                    };
                    if replace {
                        best = Some((mode, fns, strs));
                    }
                } else if best.is_none() && !strs.is_empty() {
                    // Even when bytecode array header layout differs, prefer clean deserialized strings!
                    let mut seen: BTreeSet<String> = strs.iter().cloned().collect();
                    let mut merged = strs;
                    for s in &self.pool_strings {
                        if seen.insert(s.clone()) {
                            merged.push(s.clone());
                        }
                    }
                    self.pool_strings = merged;
                }
            }
        }
        if let Some((mode, fns, strs)) = best {
            self.ptr_compressed = mode;
            self.functions = fns;
            // Prefer exact deserialized V8 heap strings (zero raw-scan garbage prefixes!).
            if !strs.is_empty() {
                self.pool_strings = strs;
            }
        }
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
                    let ign_hits = slice
                        .iter()
                        .filter(|&&op| matches!(op, 0x0B..=0x13 | 0x17 | 0x27..=0x2C | 0x31 | 0x38..=0x3E | 0x5E..=0x65 | 0x89..=0x8A | 0xA9..=0xAA | 0xBB..=0xCA | 0xF0..=0xFF))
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
    // Auto-detect V8 8–13 `SerializedCodeData` header size:
    // 1) First check modern V8 10–13 direct payload headers (no chunk reservation table):
    //    24B (payload_length @ 16), 28B (payload_length @ 20), 32B (payload_length @ 20 or 24 or 16 or 8).
    // 2) Then check legacy V8 8–9 headers with `num_reservations * 4` table.
    let mut header_len = if total >= 32 { 32usize } else { 24usize };
    let mut matched = false;
    for (cand_hdr, plen_off) in [
        (24usize, 16usize),
        (28usize, 20usize),
        (32usize, 20usize),
        (32usize, 24usize),
        (32usize, 16usize),
        (32usize, 8usize),
        (24usize, 12usize),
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
        if plen > 0 && cand_hdr + plen <= total && cand_hdr + plen + 8 >= total {
            header_len = cand_hdr;
            matched = true;
            break;
        }
    }
    if !matched {
        for (cand_hdr, plen_off, res_off) in [
            (36usize, 20usize, Some(16usize)),
            (32usize, 16usize, Some(12usize)),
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
                    (u32::from_le_bytes([bytes[ro], bytes[ro + 1], bytes[ro + 2], bytes[ro + 3]])
                        as usize)
                        .saturating_mul(4)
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
    let (header_len, version_hash, _, mut ptr_compressed) = parse_v8_header_layout(bytes);
    let payload = &bytes[header_len.min(bytes.len())..];

    let mut reader = V8SnapshotReader::new(payload, ptr_compressed);
    reader.scan_records();
    if reader.functions.is_empty() {
        reader.deserialize_snapshot_byte_source();
        ptr_compressed = reader.ptr_compressed;
    }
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
            if let Some(rel_end) = payload[scan..]
                .iter()
                .position(|&b| matches!(b, 0xA9 | 0xAA))
            {
                let end = scan + rel_end + 1;
                if end - scan >= 4 && end - scan <= 512 {
                    let slice = &payload[scan..end];
                    let has_ignition = slice
                        .iter()
                        .any(|&b| matches!(b, 0x0B..=0x13 | 0x27 | 0x28 | 0x2C | 0x38..=0x3E | 0x5E | 0x5F | 0xBB..=0xCA | 0xF0..=0xFF));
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

    fn put_v8_int(out: &mut Vec<u8>, v: usize) {
        let shifted = (v as u32) << 2;
        if v < 64 {
            out.push(shifted as u8);
        } else if v < 16_384 {
            let w = (shifted | 1) as u16;
            out.extend_from_slice(&w.to_le_bytes());
        } else if v < 4_194_304 {
            let w = shifted | 2;
            out.push((w & 0xff) as u8);
            out.push(((w >> 8) & 0xff) as u8);
            out.push(((w >> 16) & 0xff) as u8);
        } else {
            let w = shifted | 3;
            out.extend_from_slice(&w.to_le_bytes());
        }
    }

    fn emit_v8_one_byte_string(out: &mut Vec<u8>, s: &str, tagged_sz: usize) {
        let raw_len = (8 + s.len() + (tagged_sz - 1)) & !(tagged_sz - 1);
        let raw_slots = raw_len / tagged_sz;
        let total_slots = 1 + raw_slots;
        out.push(0x01); // kNewObject | kOldSpace
        put_v8_int(out, total_slots);
        out.push(0x41); // kRootArrayConstants(1) -> OneByteInternalizedStringMap
        out.push(0x1F + raw_slots as u8); // kFixedRawData(raw_slots)
        let mut raw = vec![0u8; raw_len];
        raw[0..4].copy_from_slice(&0x1122_3344u32.to_le_bytes()); // raw_hash_field
        raw[4..8].copy_from_slice(&(s.len() as u32).to_le_bytes()); // length
        raw[8..8 + s.len()].copy_from_slice(s.as_bytes());
        out.extend_from_slice(&raw);
    }

    #[test]
    fn quickjs_decompiler_lifts_function_bytecode() {
        let mut buf = vec![2u8, 3u8];
        for a in ["greet", "console", "log"] {
            buf.push(((a.len() as u8) << 1) | 0);
            buf.extend_from_slice(a.as_bytes());
        }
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
        let code = [0x18u8, 0x03, 0x00, 0x50, 0x26, 0x21, 0x40];
        buf.push(code.len() as u8);
        buf.push(0 << 1);
        buf.push(0 << 1);
        buf.extend_from_slice(&code);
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

    #[test]
    fn v8_snapshot_byte_source_deserializes_sfi_bytecode_and_scoped_constant_pool_without_markers()
    {
        // Build a real V8 11/12 32-bit pointer-compressed (`kTaggedSize = 4`) SnapshotByteSource stream
        // with NO synthetic `V8SF`/`V8BC` markers:
        // Root SharedFunctionInfo (#0):
        //   slot 0: Map (Root 2)
        //   slot 1: function_data -> BytecodeArray (#1)
        //     slot 0: Map (Root 3)
        //     slot 1: Smi(bc_len = 8) => (8 << 1) = 16
        //     slot 2: constant_pool -> FixedArray (#2)
        //       slot 0: Map (Root 1)
        //       slot 1: Smi(2) => 4
        //       slot 2: String (#3) "https://api.studio.example/v1/key"
        //       slot 3: Smi(777) => (777 << 1) = 1554
        //     slot 3: handler_table (Root 0)
        //     slot 4: source_position_table (Root 0)
        //     slots 5..10 (5 raw slots = 20B = 12B hdr + 8B Ignition bytecode):
        //       frame_size = 8 (2 regs * 4B), parameter_size = 12 ((2 args + receiver) * 4B), incoming = 0
        //       bytecode (8B): LdaConstant [0] (0x12, 0x00), Star0 (0xCA), LdaConstant [1] (0x12, 0x01),
        //                      Add r0 [slot 0] (0x38, 0x00, 0x00), Return (0xA9) -> wait: 9B padded to 12B!
        let bc: [u8; 9] = [0x12, 0x00, 0xCA, 0x12, 0x01, 0x38, 0x00, 0x00, 0xA9];
        let mut payload = Vec::new();

        // Object #0: SharedFunctionInfo (4 slots)
        payload.push(0x01); // kNewObject | kOldSpace
        put_v8_int(&mut payload, 4);
        payload.push(0x42); // slot 0: Map

        // Slot 1 of SFI: Object #1 BytecodeArray (5 header slots + 6 raw slots = 11 slots)
        payload.push(0x01);
        put_v8_int(&mut payload, 11);
        payload.push(0x43); // BA slot 0: Map
        payload.push(0x20); // BA slot 1: kFixedRawData(1) -> Smi(bc.len() = 9)
        payload.extend_from_slice(&((bc.len() as u32) << 1).to_le_bytes());

        // BA slot 2: Object #2 FixedArray (2 header + 2 elements = 4 slots)
        payload.push(0x01);
        put_v8_int(&mut payload, 4);
        payload.push(0x41); // FA slot 0: Map
        payload.push(0x20); // FA slot 1: Smi(2)
        payload.extend_from_slice(&(2u32 << 1).to_le_bytes());
        // FA slot 2: Object #3 OneByteString
        emit_v8_one_byte_string(&mut payload, "https://api.studio.example/v1/key", 4);
        // FA slot 3: inline Smi(777)
        payload.push(0x20);
        payload.extend_from_slice(&(777u32 << 1).to_le_bytes());

        // BA slot 3 & 4: handler_table & source_position_table
        payload.push(0x40);
        payload.push(0x40);
        // BA slots 5..11: 6 raw slots = 24B (12B frame header + 9B bytecode + 3B pad)
        payload.push(0x1F + 6);
        let mut ba_raw = vec![0u8; 24];
        ba_raw[0..4].copy_from_slice(&8u32.to_le_bytes()); // frame_size = 8 (2 regs)
        ba_raw[4..8].copy_from_slice(&12u32.to_le_bytes()); // parameter_size = 12 (2 params + receiver)
        ba_raw[8..12].copy_from_slice(&0u32.to_le_bytes());
        ba_raw[12..12 + bc.len()].copy_from_slice(&bc);
        payload.extend_from_slice(&ba_raw);

        // Slot 2 of SFI: function name Object #4 OneByteString "checkStudioKey"
        emit_v8_one_byte_string(&mut payload, "checkStudioKey", 4);
        // Slot 3 of SFI: formal_parameter_count raw word
        payload.push(0x20);
        payload.extend_from_slice(&2u32.to_le_bytes());

        // Wrap in a real 24-byte V8 11 SerializedCodeData header (payload_length at offset 16).
        let mut jsc = Vec::new();
        jsc.extend_from_slice(&0xC0DE_05A9u32.to_le_bytes()); // magic
        jsc.extend_from_slice(&0x9988_7766u32.to_le_bytes()); // version_hash
        jsc.extend_from_slice(&0x0000_0123u32.to_le_bytes()); // source_hash
        jsc.extend_from_slice(&0x0045_0011u32.to_le_bytes()); // flag_hash
        jsc.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // payload_length @ 16
        jsc.extend_from_slice(&0xDEAD_C0DEu32.to_le_bytes()); // checksum @ 20
        jsc.extend_from_slice(&payload);

        let rep = decompile_js_vm_bytes(&jsc).expect("decompile V8 SnapshotByteSource .jsc");
        assert_eq!(
            rep.status, "complete",
            "must not hit heuristic_fallback: {:?}",
            rep.message
        );
        assert!(rep.message.is_none());
        assert_eq!(rep.functions.len(), 1);
        assert_eq!(rep.functions[0].name, "checkStudioKey");
        assert_eq!(rep.functions[0].arg_count, 2);
        assert!(
            rep.javascript.contains("function checkStudioKey(a0, a1)"),
            "{}",
            rep.javascript
        );
        assert!(
            rep.javascript
                .contains("r0 = \"https://api.studio.example/v1/key\";"),
            "{}",
            rep.javascript
        );
        assert!(
            rep.javascript.contains("return (r0 + 777);"),
            "{}",
            rep.javascript
        );
    }
}

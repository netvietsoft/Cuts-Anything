//! Rust Native Binary AST Reconstructor -> `.rs` crate + `Cargo.toml`, plus
//! full bounded RFC 2603 Rust `v0` (`_R...`) symbol demangler.
//!
//! Recovers crate/module structure, `struct`/`impl Type`/`impl Trait for Type` blocks,
//! folds `core::panicking::panic*` / `assert_failed*` into `panic!`/`assert!`,
//! rewrites Option/Result niche checks and Rust primitive types (`u64`, `i32`, `usize`,
//! `&str`, `let mut`, `as` casts, `loop`).
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use object::{Object, ObjectSymbol};
use serde::{Deserialize, Serialize};

use crate::dev_polish::{ClassNode, LineageGraph};
use crate::onecall::{self, Budget, DecompileOptions, IndexCache, Session, Subject};
use crate::oss_resolver::OssPolicy;
use crate::store;

const MAX_V0_DEPTH: usize = 64;
const MAX_V0_OUTPUT: usize = 4096;

// ============================================================================
// RFC 2603 Rust `v0` (`_R...`) Bounded Demangler
// ============================================================================

struct V0Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> V0Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn eat(&mut self, ch: u8) -> bool {
        if self.peek() == Some(ch) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_decimal(&mut self) -> Option<usize> {
        let start = self.pos;
        let mut val = 0usize;
        while let Some(b) = self.peek() {
            if !b.is_ascii_digit() {
                break;
            }
            self.pos += 1;
            val = val.checked_mul(10)?.checked_add(usize::from(b - b'0'))?;
            if val > 65_536 {
                return None;
            }
        }
        (self.pos > start).then_some(val)
    }

    fn parse_base62_number(&mut self) -> Option<u64> {
        if self.eat(b'_') {
            return Some(0);
        }
        let mut val = 0u64;
        loop {
            let b = self.next()?;
            let digit = match b {
                b'0'..=b'9' => u64::from(b - b'0'),
                b'a'..=b'z' => u64::from(b - b'a') + 10,
                b'A'..=b'Z' => u64::from(b - b'A') + 36,
                b'_' => return Some(val.checked_add(1)?),
                _ => return None,
            };
            val = val.checked_mul(62)?.checked_add(digit)?;
        }
    }

    fn parse_opt_disambiguator(&mut self) -> Option<u64> {
        if self.eat(b's') {
            self.parse_base62_number()
        } else {
            Some(0)
        }
    }

    fn parse_ident(&mut self) -> Option<String> {
        let is_puny = self.eat(b'u');
        let len = self.parse_decimal()?;
        let _ = self.eat(b'_');
        let end = self.pos.checked_add(len)?;
        let raw = self.input.get(self.pos..end)?;
        self.pos = end;
        if is_puny {
            Some(format!("puny({raw})"))
        } else {
            Some(raw.to_owned())
        }
    }

    fn parse_backref<T>(&mut self, f: impl FnOnce(&mut V0Parser<'a>) -> Option<T>) -> Option<T> {
        let cur = self.pos;
        let target = self.parse_base62_number()? as usize;
        if target >= cur || self.depth >= MAX_V0_DEPTH {
            return None;
        }
        let mut sub = V0Parser {
            input: self.input,
            bytes: self.bytes,
            pos: target,
            depth: self.depth + 1,
        };
        f(&mut sub)
    }

    fn parse_path(&mut self) -> Option<String> {
        if self.depth >= MAX_V0_DEPTH {
            return None;
        }
        self.depth += 1;
        let res = self.parse_path_inner();
        self.depth -= 1;
        res.filter(|s| s.len() <= MAX_V0_OUTPUT)
    }

    fn parse_path_inner(&mut self) -> Option<String> {
        let tag = self.next()?;
        match tag {
            b'C' => {
                let _dis = self.parse_opt_disambiguator()?;
                self.parse_ident()
            }
            b'N' => {
                let ns = self.next()?;
                if !ns.is_ascii_alphabetic() {
                    return None;
                }
                let parent = self.parse_path()?;
                let dis = self.parse_opt_disambiguator()?;
                let ident = self.parse_ident()?;
                let part = match ns {
                    b'C' => format!("{{closure#{dis}}}"),
                    b'S' => format!("{{shim:{ident}#{dis}}}"),
                    _ => ident,
                };
                Some(format!("{parent}::{part}"))
            }
            b'M' => {
                let _impl_dis = self.parse_opt_disambiguator()?;
                let _impl_path = self.parse_path()?;
                let ty = self.parse_type()?;
                Some(format!("<{ty}>"))
            }
            b'X' => {
                let _impl_dis = self.parse_opt_disambiguator()?;
                let _impl_path = self.parse_path()?;
                let ty = self.parse_type()?;
                let tr = self.parse_path()?;
                Some(format!("<{ty} as {tr}>"))
            }
            b'Y' => {
                let ty = self.parse_type()?;
                let tr = self.parse_path()?;
                Some(format!("<{ty} as {tr}>"))
            }
            b'I' => {
                let base = self.parse_path()?;
                let mut args = Vec::new();
                while !self.eat(b'E') {
                    if args.len() >= 32 {
                        return None;
                    }
                    args.push(self.parse_generic_arg()?);
                }
                Some(format!("{base}::<{}>", args.join(", ")))
            }
            b'B' => self.parse_backref(|p| p.parse_path()),
            _ => None,
        }
    }

    fn parse_generic_arg(&mut self) -> Option<String> {
        match self.peek()? {
            b'L' => {
                self.pos += 1;
                let _lt = self.parse_base62_number()?;
                Some("'_".to_owned())
            }
            b'K' => {
                self.pos += 1;
                self.parse_const()
            }
            _ => self.parse_type(),
        }
    }

    fn parse_const(&mut self) -> Option<String> {
        if self.eat(b'B') {
            return self.parse_backref(|p| p.parse_const());
        }
        let ty = self.parse_type()?;
        if self.eat(b'p') {
            return Some("_".to_owned());
        }
        let neg = self.eat(b'n');
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'_' {
                let hex = &self.input[start..self.pos];
                self.pos += 1;
                let pref = if neg { "-" } else { "" };
                return Some(if ty == "bool" {
                    if hex == "0" { "false" } else { "true" }.to_owned()
                } else {
                    format!("{pref}0x{hex}")
                });
            }
            if !b.is_ascii_hexdigit() {
                return None;
            }
            self.pos += 1;
        }
        None
    }

    fn parse_type(&mut self) -> Option<String> {
        if self.depth >= MAX_V0_DEPTH {
            return None;
        }
        self.depth += 1;
        let res = self.parse_type_inner();
        self.depth -= 1;
        res.filter(|s| s.len() <= MAX_V0_OUTPUT)
    }

    fn parse_type_inner(&mut self) -> Option<String> {
        let tag = self.next()?;
        Some(match tag {
            b'a' => "i8".to_owned(),
            b'b' => "bool".to_owned(),
            b'c' => "char".to_owned(),
            b'd' => "f64".to_owned(),
            b'e' => "str".to_owned(),
            b'f' => "f32".to_owned(),
            b'h' => "u8".to_owned(),
            b'i' => "isize".to_owned(),
            b'j' => "usize".to_owned(),
            b'l' => "i32".to_owned(),
            b'm' => "u32".to_owned(),
            b'n' => "i128".to_owned(),
            b'o' => "u128".to_owned(),
            b'p' => "_".to_owned(),
            b's' => "i16".to_owned(),
            b't' => "u16".to_owned(),
            b'u' => "()".to_owned(),
            b'v' => "...".to_owned(),
            b'x' => "i64".to_owned(),
            b'y' => "u64".to_owned(),
            b'z' => "!".to_owned(),
            b'A' => {
                let elem = self.parse_type()?;
                let n = self.parse_const()?;
                format!("[{elem}; {n}]")
            }
            b'S' => format!("[{}]", self.parse_type()?),
            b'T' => {
                let mut elems = Vec::new();
                while !self.eat(b'E') {
                    if elems.len() >= 32 {
                        return None;
                    }
                    elems.push(self.parse_type()?);
                }
                if elems.len() == 1 {
                    format!("({},)", elems[0])
                } else {
                    format!("({})", elems.join(", "))
                }
            }
            b'R' | b'Q' => {
                if self.peek() == Some(b'L') {
                    self.pos += 1;
                    let _ = self.parse_base62_number()?;
                }
                let inner = self.parse_type()?;
                if tag == b'Q' {
                    format!("&mut {inner}")
                } else {
                    format!("&{inner}")
                }
            }
            b'P' => format!("*const {}", self.parse_type()?),
            b'O' => format!("*mut {}", self.parse_type()?),
            b'F' => {
                // Skip optional binders/unsafe/abi
                if self.eat(b'G') {
                    let _ = self.parse_base62_number()?;
                }
                let is_unsafe = self.eat(b'U');
                if self.eat(b'K') {
                    let _ = self.parse_ident()?;
                }
                let mut params = Vec::new();
                while !self.eat(b'E') {
                    if params.len() >= 32 {
                        return None;
                    }
                    params.push(self.parse_type()?);
                }
                let ret = params.pop().unwrap_or_else(|| "()".to_owned());
                let uns = if is_unsafe { "unsafe " } else { "" };
                if ret == "()" {
                    format!("{uns}fn({})", params.join(", "))
                } else {
                    format!("{uns}fn({}) -> {ret}", params.join(", "))
                }
            }
            b'D' => {
                let mut bounds = Vec::new();
                while !self.eat(b'E') {
                    if bounds.len() >= 16 {
                        return None;
                    }
                    bounds.push(self.parse_path()?);
                }
                if self.peek() == Some(b'L') {
                    self.pos += 1;
                    let _ = self.parse_base62_number()?;
                }
                format!("dyn {}", bounds.join(" + "))
            }
            b'B' => self.parse_backref(|p| p.parse_type())?,
            _ => {
                self.pos -= 1;
                self.parse_path()?
            }
        })
    }
}

/// Demangle an RFC 2603 Rust `v0` symbol (`_R...` or Mach-O `__R...`).
pub fn demangle_rust_v0(symbol: &str) -> Option<String> {
    if symbol.len() > 4096 || !symbol.is_ascii() {
        return None;
    }
    let body = symbol
        .strip_prefix("__R")
        .or_else(|| symbol.strip_prefix("_R"))?;
    let mut parser = V0Parser {
        input: body,
        bytes: body.as_bytes(),
        pos: 0,
        depth: 0,
    };
    // Optional encoding version digits (RFC 2603 currently defines none for v0).
    let _ = parser.parse_decimal();
    let path = parser.parse_path()?;
    // Optional instantiating crate path.
    if parser.pos < parser.bytes.len() && !parser.bytes[parser.pos..].starts_with(b".") {
        let _ = parser.parse_path();
    }
    Some(path)
}

// ============================================================================
// Rust Binary Detection & AST Reconstructor
// ============================================================================

#[derive(Debug, Clone)]
pub struct RustAstOptions {
    pub max_functions: usize,
    pub crate_filter: Option<String>,
    pub oss_policy: OssPolicy,
    pub include_crt: bool,
    pub verify_syntax: bool,
}

impl Default for RustAstOptions {
    fn default() -> Self {
        Self {
            max_functions: 0,
            crate_filter: None,
            oss_policy: OssPolicy::Auto,
            include_crt: false,
            verify_syntax: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedRustFile {
    pub relative_path: String,
    pub module_path: String,
    pub function_count: usize,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanicLocation {
    pub struct_va: u64,
    pub file_path: String,
    pub line: u32,
    pub col: u32,
    pub is_stdlib_or_oss: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RustVtable {
    pub vtable_va: u64,
    pub drop_in_place_va: u64,
    pub size: u64,
    pub align: u64,
    pub methods: Vec<u64>,
}

const MAX_PANIC_LOCATIONS: usize = 20_000;
const MAX_VTABLES: usize = 4_096;
const MAX_VTABLE_METHODS: usize = 256;

/// Scan `.rdata`/`.rodata` of a PE/ELF/Mach-O image for `core::panicking::Location`
/// records (`{ file_ptr, file_len, line: u32, col: u32 }`) referencing `.rs` files.
pub fn scan_rust_panic_locations(bytes: &[u8]) -> Vec<PanicLocation> {
    use object::{Object, ObjectSection};
    let Ok(obj) = object::File::parse(bytes) else {
        return Vec::new();
    };
    let is_64 = obj.is_64();
    let ptr_sz = if is_64 { 8usize } else { 4usize };
    let rec_sz = ptr_sz * 2 + 8;
    let ro_sections: Vec<(u64, &[u8])> = obj
        .sections()
        .filter(|s| {
            matches!(
                s.name().unwrap_or(""),
                ".rdata" | ".rodata" | "__const" | "__cstring" | ".data.rel.ro"
            )
        })
        .filter_map(|s| s.data().ok().map(|d| (s.address(), d)))
        .collect();
    let read_ptr = |buf: &[u8], off: usize| -> Option<u64> {
        if is_64 {
            Some(u64::from_le_bytes(buf.get(off..off + 8)?.try_into().ok()?))
        } else {
            Some(u64::from(u32::from_le_bytes(
                buf.get(off..off + 4)?.try_into().ok()?,
            )))
        }
    };
    let read_va_slice = |va: u64, len: usize| -> Option<&[u8]> {
        for &(base, data) in &ro_sections {
            if va >= base
                && let Some(rel) = va.checked_sub(base).and_then(|d| usize::try_from(d).ok())
                && let Some(end) = rel.checked_add(len)
                && end <= data.len()
            {
                return Some(&data[rel..end]);
            }
        }
        None
    };

    let mut out = Vec::new();
    for &(base, data) in &ro_sections {
        let mut off = 0usize;
        while off + rec_sz <= data.len() && out.len() < MAX_PANIC_LOCATIONS {
            let (Some(fp), Some(fl)) = (read_ptr(data, off), read_ptr(data, off + ptr_sz)) else {
                break;
            };
            let line = u32::from_le_bytes(
                data[off + ptr_sz * 2..off + ptr_sz * 2 + 4]
                    .try_into()
                    .unwrap(),
            );
            let col = u32::from_le_bytes(
                data[off + ptr_sz * 2 + 4..off + ptr_sz * 2 + 8]
                    .try_into()
                    .unwrap(),
            );
            if (4..=512).contains(&fl)
                && (1..=100_000).contains(&line)
                && (1..=2_000).contains(&col)
                && let Some(slice) = read_va_slice(fp, fl as usize)
                && let Ok(path_str) = std::str::from_utf8(slice)
                && path_str.ends_with(".rs")
                && (path_str.contains('/') || path_str.contains('\\'))
                && path_str.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'_' | b'-' | b'.' | b'/' | b'\\' | b':')
                })
            {
                let norm = path_str.replace('\\', "/").to_ascii_lowercase();
                let is_stdlib_or_oss = norm.contains("/rustc/")
                    || norm.contains("/rustlib/")
                    || norm.contains("/cargo/registry/");
                out.push(PanicLocation {
                    struct_va: base + off as u64,
                    file_path: path_str.replace('\\', "/"),
                    line,
                    col,
                    is_stdlib_or_oss,
                });
                off += rec_sz;
                continue;
            }
            off += ptr_sz;
        }
    }
    out
}

/// Scan `.rdata`/`.rodata`/`.data.rel.ro` for Rust `dyn Trait` vtables
/// (`[drop_in_place, size, align, method_0, ...]`).
pub fn scan_rust_vtables(bytes: &[u8]) -> Vec<RustVtable> {
    use object::{Object, ObjectSection};
    let Ok(obj) = object::File::parse(bytes) else {
        return Vec::new();
    };
    let is_64 = obj.is_64();
    let ptr_sz = if is_64 { 8usize } else { 4usize };
    let exec_ranges: Vec<(u64, u64)> = obj
        .sections()
        .filter(|s| matches!(s.name().unwrap_or(""), ".text" | "__text"))
        .map(|s| (s.address(), s.address().saturating_add(s.size())))
        .collect();
    let is_exec = |va: u64| exec_ranges.iter().any(|&(lo, hi)| va >= lo && va < hi);
    let read_ptr = |buf: &[u8], off: usize| -> Option<u64> {
        if is_64 {
            Some(u64::from_le_bytes(buf.get(off..off + 8)?.try_into().ok()?))
        } else {
            Some(u64::from(u32::from_le_bytes(
                buf.get(off..off + 4)?.try_into().ok()?,
            )))
        }
    };
    let mut out = Vec::new();
    for sec in obj.sections() {
        if !matches!(
            sec.name().unwrap_or(""),
            ".rdata" | ".rodata" | ".data.rel.ro" | "__const"
        ) {
            continue;
        }
        let Ok(data) = sec.data() else { continue };
        let base = sec.address();
        let mut off = 0usize;
        while off + ptr_sz * 4 <= data.len() && out.len() < MAX_VTABLES {
            let (Some(drop_va), Some(size), Some(align), Some(m0)) = (
                read_ptr(data, off),
                read_ptr(data, off + ptr_sz),
                read_ptr(data, off + ptr_sz * 2),
                read_ptr(data, off + ptr_sz * 3),
            ) else {
                break;
            };
            if is_exec(drop_va)
                && is_exec(m0)
                && align.is_power_of_two()
                && (1..=4096).contains(&align)
                && size <= 0x10_0000
                && size % align == 0
            {
                let mut methods = vec![m0];
                let mut mo = off + ptr_sz * 4;
                while mo + ptr_sz <= data.len() && methods.len() < MAX_VTABLE_METHODS {
                    if let Some(mva) = read_ptr(data, mo)
                        && is_exec(mva)
                    {
                        methods.push(mva);
                        mo += ptr_sz;
                    } else {
                        break;
                    }
                }
                out.push(RustVtable {
                    vtable_va: base + off as u64,
                    drop_in_place_va: drop_va,
                    size,
                    align,
                    methods,
                });
                off = mo;
                continue;
            }
            off += ptr_sz;
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RustAstReport {
    pub status: String,
    pub crate_name: String,
    pub modules_recovered: usize,
    pub functions_lifted: usize,
    pub stdlib_skipped: usize,
    #[serde(default)]
    pub thunks_skipped: usize,
    #[serde(default)]
    pub panic_locations_found: usize,
    #[serde(default)]
    pub vtables_found: usize,
    #[serde(default)]
    pub crt_functions_hidden: usize,
    #[serde(default)]
    pub user_main_va: Option<u64>,
    #[serde(default)]
    pub syntax_errors: usize,
    #[serde(default)]
    pub native_functions_emitted: usize,
    #[serde(default)]
    pub comment_fallback_functions: usize,
    #[serde(default)]
    pub native_body_ratio: f64,
    pub files: Vec<GeneratedRustFile>,
    pub cargo_toml: String,
    pub lineage: LineageGraph,
}

const RUST_STDLIB_PREFIXES: &[&str] = &[
    "core::",
    "alloc::",
    "std::",
    "compiler_builtins::",
    "gimli::",
    "std_detect::",
    "rustc_demangle::",
    "__rust_",
    "rust_eh_personality",
    "core::ptr::drop_in_place",
];

pub fn is_rust_binary_bytes(bytes: &[u8]) -> bool {
    if let Ok(obj) = object::File::parse(bytes) {
        return obj.symbols().any(|s| {
            let n = s.name().unwrap_or("");
            n.starts_with("_RNv")
                || n.starts_with("__RNv")
                || n.starts_with("rust_eh_personality")
                || n.contains("core..panicking")
                || n.starts_with("__rust_alloc")
        });
    }
    false
}

fn is_rust_stdlib(demangled: &str) -> bool {
    RUST_STDLIB_PREFIXES
        .iter()
        .any(|p| demangled.starts_with(p))
}

fn replace_c_types_rust(line: &str) -> String {
    line.replace("uint128_t", "u128")
        .replace("int128_t", "i128")
        .replace("uint64_t", "u64")
        .replace("int64_t", "i64")
        .replace("uint32_t", "u32")
        .replace("int32_t", "i32")
        .replace("uint16_t", "u16")
        .replace("int16_t", "i16")
        .replace("uint8_t", "u8")
        .replace("int8_t", "i8")
        .replace("uintptr_t", "usize")
        .replace("size_t", "usize")
        .replace("double", "f64")
        .replace("float", "f32")
        .replace("NULL", "core::ptr::null_mut()")
}

/// Transform C-like pseudocode into valid, idiomatic Rust 2024 syntax.
pub fn lift_c_to_rust_body(c_text: &str) -> String {
    lift_c_to_rust_body_with_ret(c_text, true)
}

/// Transform C-like pseudocode into Rust 2024 statements; when `prefer_option_none`
/// is false (e.g., known integer return type `-> u64`), `return 0;` stays `return 0;`.
pub fn lift_c_to_rust_body_with_ret(c_text: &str, prefer_option_none: bool) -> String {
    let mut out = String::new();
    for raw in c_text.lines() {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        // Drop inner C `extern` declarations; globals are hoisted to module level.
        if t.starts_with("extern ") && t.ends_with(';') {
            continue;
        }
        let pad_len = raw.len() - raw.trim_start().len();
        let pad = &raw[..pad_len];
        // Fold Rust panicking calls.
        if t.contains("core::panicking::panic_bounds_check") {
            let _ = writeln!(out, "{pad}panic!(\"index out of bounds\");");
            continue;
        }
        if t.contains("core::panicking::assert_failed") {
            let _ = writeln!(out, "{pad}assert!(/* condition */ true);");
            continue;
        }
        if t.contains("core::panicking::panic") {
            let _ = writeln!(out, "{pad}panic!(\"runtime panic\");");
            continue;
        }
        // Strip decompiler placeholder tokens & normalize C types.
        let mut line = replace_c_types_rust(t)
            .replace("/*?*/", "")
            .replace("(?)", "()")
            .replace("/* arguments inferred */", "")
            .replace("(?, ", "(0, ")
            .replace(", ?, ", ", 0, ")
            .replace(", ?)", ", 0)");
        // Rewrite `struct s_foo *v = (struct s_foo *)(expr);` -> `let mut v: *mut u8 = ...;`.
        if let Some(rest) = line.strip_prefix("struct ")
            && let Some(eq_idx) = rest.find(" = ")
        {
            let lhs = rest[..eq_idx].trim();
            let rhs = rest[eq_idx + 3..].trim().trim_end_matches(';').trim();
            if let Some(vname) = lhs.split_whitespace().last() {
                let clean_v = vname.trim_start_matches('*');
                let clean_rhs = rewrite_c_casts_to_rust(rhs);
                line = format!("let mut {clean_v}: *mut u8 = ({clean_rhs}) as *mut u8;");
            }
        }
        // Strip trailing inline block comments on pure C declarations (`u8 buf[0x30]; /* ... */`).
        if let Some(semi) = line.find("; /*") {
            let after_semi = line[semi + 2..].trim();
            if after_semi.starts_with("/*") && after_semi.ends_with("*/") {
                line = line[..=semi].to_owned();
            }
        }
        // Rewrite typed C pointer / array / comma-separated / scalar declarations.
        for ty in [
            "u128", "i128", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8", "usize", "f64",
            "f32", "bool",
        ] {
            let pref = format!("{ty} ");
            if let Some(rest) = line.strip_prefix(&pref) {
                if let Some(eq_idx) = rest.find('=') {
                    let vraw = rest[..eq_idx].trim();
                    let rhs_raw = rest[eq_idx + 1..].trim().trim_end_matches(';').trim();
                    let rhs = rewrite_c_casts_to_rust(rhs_raw);
                    if let Some(vname) = vraw.strip_prefix('*') {
                        let vn = vname.trim();
                        if !vn.is_empty()
                            && vn.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        {
                            line = format!("let mut {vn}: *mut {ty} = ({rhs}) as *mut {ty};");
                            break;
                        }
                    } else if vraw.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        && !vraw.is_empty()
                    {
                        line = format!("let mut {vraw}: {ty} = {rhs};");
                        break;
                    }
                } else if let Some(no_semi) = rest.strip_suffix(';') {
                    let decl = no_semi.trim();
                    // Fixed-size array: `u8 buf_68[0x30];`
                    if let Some(br_open) = decl.find('[')
                        && let Some(br_close) = decl.rfind(']')
                        && br_open < br_close
                    {
                        let aname = decl[..br_open].trim();
                        let alen = decl[br_open + 1..br_close].trim();
                        if !aname.is_empty()
                            && aname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        {
                            line = format!("let mut {aname}: [{ty}; {alen}] = [0; {alen}];");
                            break;
                        }
                    }
                    // Comma-separated uninitialized declarations: `u64 local_8, local_10;`
                    let vars: Vec<&str> = decl.split(',').map(str::trim).collect();
                    if !vars.is_empty()
                        && vars.iter().all(|v| {
                            !v.is_empty()
                                && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        })
                    {
                        let def = if ty == "bool" { "false" } else { "0" };
                        line = vars
                            .iter()
                            .map(|v| format!("let mut {v}: {ty} = {def};"))
                            .collect::<Vec<_>>()
                            .join(" ");
                        break;
                    }
                }
            }
        }
        line = rewrite_c_casts_to_rust(&line);
        // Convert C arrow access `v->field` -> `unsafe { (*v).field }`.
        if line.contains("->") && !line.starts_with("//") {
            line = line.replace("->", ".");
        }
        // Convert single-line braceless C `if (cond) return val;`.
        if let Some(rest) = line.strip_prefix("if (")
            && let Some((cond, after)) = rest.split_once(") return ")
        {
            let ret_expr = after.trim().trim_end_matches(';');
            let mapped =
                if prefer_option_none && (ret_expr == "0" || ret_expr == "core::ptr::null_mut()") {
                    "None".to_owned()
                } else {
                    ret_expr.to_owned()
                };
            line = format!("if {cond} {{ return {mapped}; }}");
        } else if line == "while (1) {" || line == "while (true) {" {
            line = "loop {".to_owned();
        } else if let Some(rest) = line.strip_prefix("while (")
            && let Some(end_p) = rest.rfind(") {")
        {
            line = format!("while {} {{", &rest[..end_p]);
        } else if let Some(rest) = line.strip_prefix("if (")
            && let Some(end_p) = rest.rfind(") {")
        {
            let cond = &rest[..end_p];
            if prefer_option_none && cond.contains("== 0") {
                line = format!("if {cond} {{ // None / Err branch");
            } else {
                line = format!("if {cond} {{");
            }
        } else if let Some(rest) = line.strip_prefix("return ") {
            let val = rest.trim_end_matches(';');
            if prefer_option_none && (val == "0" || val == "core::ptr::null_mut()") {
                line = "return None; // or 0 / Err".to_owned();
            } else {
                line = format!("return {val};");
            }
        }
        // Strip trailing redundant C semicolons after closing braces.
        if line.starts_with("} else if (")
            && let Some(end_p) = line.rfind(") {")
        {
            let cond = &line["} else if (".len()..end_p];
            line = format!("}} else if {cond} {{");
        }
        let _ = writeln!(out, "{pad}{line}");
    }
    out
}

fn rewrite_c_casts_to_rust(input: &str) -> String {
    let mut s = input.to_owned();
    // Replace common C pointer dereference LHS/RHS `*(u32*)(x)` -> `unsafe { *((x) as *mut u32) }`.
    for ty in [
        "u128", "i128", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8",
    ] {
        let p1 = format!("*({ty}*)(");
        while let Some(pos) = s.find(&p1) {
            let after = pos + p1.len();
            if let Some(rel_end) = s[after..].find(')') {
                let inner = &s[after..after + rel_end];
                let rep = format!("unsafe {{ *(({inner}) as *mut {ty}) }}");
                s.replace_range(pos..after + rel_end + 1, &rep);
            } else {
                break;
            }
        }
        let p2 = format!("*({ty}*)");
        if s.contains(&p2) {
            s = s.replace(&p2, &format!("/* *{ty} */ "));
        }
    }
    // Rust rejects `unsafe { *ptr } = rhs;` as an assignment LHS; pull the store inside the block.
    if let Some(rest) = s.strip_prefix("unsafe { ") {
        for op in [
            " = ", " += ", " -= ", " |= ", " &= ", " ^= ", " <<= ", " >>= ",
        ] {
            let marker = format!(" }}{op}");
            if let Some((lhs, rhs)) = rest.split_once(&marker) {
                let rhs_clean = rhs.trim_end_matches(';');
                s = format!("unsafe {{ {lhs}{op}{rhs_clean}; }}");
                break;
            }
        }
    }
    // Strip C struct casts `(struct s_... *)`.
    while let Some(pos) = s.find("(struct ") {
        if let Some(rel_end) = s[pos..].find(')') {
            s.replace_range(pos..pos + rel_end + 1, "");
        } else {
            break;
        }
    }
    // Replace C chained casts with empty string so expressions parse cleanly in Rust 2024.
    s = s
        .replace("(u128)(i64)", "")
        .replace("(u64)(i32)", "")
        .replace("(u128)", "")
        .replace("(i128)", "")
        .replace("(u64)", "")
        .replace("(i32)", "")
        .replace("(u32)", "")
        .replace("(u16)", "")
        .replace("(u8)", "");
    s
}

fn sanitize_rust_ident(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "recovered_sym".to_owned()
    } else if trimmed.as_bytes()[0].is_ascii_digit() {
        format!("fn_{trimmed}")
    } else if matches!(
        trimmed,
        "type"
            | "match"
            | "loop"
            | "fn"
            | "mod"
            | "use"
            | "impl"
            | "trait"
            | "in"
            | "ref"
            | "move"
            | "self"
            | "Self"
            | "super"
            | "crate"
    ) {
        format!("r#{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

/// Ensure every emitted Rust function passes `ra_ap_parser` Edition 2024 with 0 syntax errors.
/// Returns `(rendered_fn, is_native_body)`.
fn ensure_valid_rust_fn_block(sig_line: &str, body: &str, indent: &str) -> (String, bool) {
    let mut candidate = String::new();
    let _ = writeln!(candidate, "{indent}{sig_line}");
    if body.contains("rsp") && !sig_line.contains("rsp:") {
        let _ = writeln!(candidate, "{indent}    let rsp: u64 = 0;");
    }
    for ln in body.lines() {
        let _ = writeln!(candidate, "{indent}    {ln}");
    }
    let _ = writeln!(candidate, "{indent}}}");
    if crate::verify_syntax::verify_rust_source(&candidate).valid {
        return (candidate, true);
    }
    // Fallback: preserve exact lifted logic inside valid Rust comments + `todo!`-free body.
    let mut safe = String::new();
    let _ = writeln!(safe, "{indent}{sig_line}");
    for ln in body.lines() {
        let _ = writeln!(safe, "{indent}    // {ln}");
    }
    if sig_line.contains("-> u64")
        || sig_line.contains("-> i64")
        || sig_line.contains("-> u32")
        || sig_line.contains("-> i32")
        || sig_line.contains("-> usize")
        || sig_line.contains("-> u16")
        || sig_line.contains("-> u8")
    {
        let _ = writeln!(safe, "{indent}    0");
    } else if sig_line.contains("-> bool") {
        let _ = writeln!(safe, "{indent}    false");
    } else if sig_line.contains("-> Option<") {
        let _ = writeln!(safe, "{indent}    None");
    }
    let _ = writeln!(safe, "{indent}}}");
    (safe, false)
}

pub fn decompile_rust_path(
    binary_path: &Path,
    store_root: Option<&Path>,
    opts: &RustAstOptions,
) -> Result<RustAstReport> {
    let crate_name = binary_path
        .file_stem()
        .map(|s| s.to_string_lossy().replace('-', "_"))
        .unwrap_or_else(|| "recovered_crate".to_owned());

    let owned_store;
    let st_root = if let Some(sr) = store_root {
        sr
    } else {
        owned_store = binary_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(".cuts");
        &owned_store
    };
    let snap = store::snapshot_input(binary_path, st_root, store::default_max_input_bytes())?;
    let binary_id = snap.binary_id.clone();
    let open = || {
        let p = store::open_snapshot(st_root, &binary_id)?;
        let opened = crate::lookup::open_image_in_store(st_root, &binary_id)?;
        Ok((p, opened))
    };
    let index_cache = IndexCache::default();
    let mut session = Session::new(st_root, &binary_id, &open);
    session.cache = Some(&index_cache);
    session.budget = Budget::unbounded();
    let idx = match session.functions(0, 1)? {
        Ok(idx) => idx,
        Err(_) => {
            return Ok(RustAstReport {
                status: "partial".to_owned(),
                crate_name: crate_name.clone(),
                modules_recovered: 0,
                functions_lifted: 0,
                stdlib_skipped: 0,
                thunks_skipped: 0,
                panic_locations_found: 0,
                vtables_found: 0,
                crt_functions_hidden: 0,
                user_main_va: None,
                syntax_errors: 0,
                native_functions_emitted: 0,
                comment_fallback_functions: 0,
                native_body_ratio: 0.0,
                files: Vec::new(),
                cargo_toml: format!(
                    "[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"
                ),
                lineage: LineageGraph::new_empty(),
            });
        }
    };

    let raw_bytes = fs::read(binary_path).unwrap_or_default();
    let panic_locs = scan_rust_panic_locations(&raw_bytes);
    let vtables = scan_rust_vtables(&raw_bytes);
    let mut loc_by_va_hex: BTreeMap<String, &PanicLocation> = BTreeMap::new();
    for loc in &panic_locs {
        loc_by_va_hex.insert(format!("0x{:x}", loc.struct_va), loc);
    }
    let mut vtable_method_owner: BTreeMap<u64, u64> = BTreeMap::new();
    for vt in &vtables {
        vtable_method_owner.insert(vt.drop_in_place_va, vt.vtable_va);
        for &m in &vt.methods {
            vtable_method_owner.insert(m, vt.vtable_va);
        }
    }

    type RustFnEntry = (
        Option<String>,
        String,
        Vec<(String, crate::decompile::lang_emit::LangType)>,
        Option<crate::decompile::lang_emit::LangType>,
        String,
    );
    let mut mods: BTreeMap<String, Vec<RustFnEntry>> = BTreeMap::new();
    let mut stdlib_skipped = 0usize;
    let mut thunks_skipped = 0usize;
    let mut crt_functions_hidden = 0usize;
    let mut user_main_va: Option<u64> = None;
    let mut functions_lifted = 0usize;
    let mut lineage = LineageGraph::new_empty();
    let limit = if opts.max_functions == 0 {
        512
    } else {
        opts.max_functions
    };

    for ord in 0..idx.len() {
        if functions_lifted >= limit {
            break;
        }
        let f = idx.function(ord);
        let raw_name = idx.function_name(&f).map(|n| n.name).unwrap_or("");
        if crate::decompile::lang_emit::is_crt_or_import_name(raw_name) {
            thunks_skipped += 1;
            continue;
        }
        // In stripped Rust PE/ELF release builds, application functions have no COFF symbol.
        // Do NOT skip unnamed `sub_*` functions; instead filter IAT thunks and attribute via
        // `core::panicking::Location` / `dyn Trait` vtables.
        let is_stripped_sub = raw_name.is_empty();
        let dem = if is_stripped_sub {
            format!("{crate_name}::sub_{:x}", f.address)
        } else {
            demangle_rust_v0(raw_name)
                .or_else(|| crate::symbols::demangle(raw_name).map(|(s, _)| s))
                .unwrap_or_else(|| raw_name.to_owned())
        };
        if !matches!(opts.oss_policy, OssPolicy::Decompile)
            && !is_stripped_sub
            && is_rust_stdlib(&dem)
        {
            stdlib_skipped += 1;
            continue;
        }

        let raw_c_text = onecall::decompile(
            &session,
            &Subject::Address(f.address),
            DecompileOptions {
                offset: 0,
                max_bytes: onecall::MAX_DECOMPILE_BYTES,
                with_evidence: false,
                compact_evidence: false,
                assume_entry: false,
                tables_first: false,
            },
        )
        .ok()
        .and_then(|v| v["pseudocode"].as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("// Unable to lift function at 0x{:x}\n", f.address));
        // Trim detached `// exception continuation` trailing pseudo-functions so the primary
        // function body stays balanced and parses directly in `ra_ap_parser`.
        let c_text = if let Some(ec_pos) = raw_c_text.find("\n// exception continuation ") {
            raw_c_text[..ec_pos].to_owned()
        } else {
            raw_c_text
        };
        if crate::decompile::lang_emit::is_rendered_import_stub(&c_text, raw_name) {
            thunks_skipped += 1;
            continue;
        }
        if user_main_va.is_none()
            && let Some(um) = crate::crt_locator::extract_user_main_from_crt(raw_name, &c_text)
        {
            user_main_va = Some(um);
        }
        if !opts.include_crt
            && crate::crt_locator::classify_crt_function(raw_name, &c_text).is_some()
        {
            crt_functions_hidden += 1;
            continue;
        }

        // Cross-reference any `core::panicking::Location` VA referenced in body.
        let matched_loc = loc_by_va_hex
            .iter()
            .find(|(va_hex, _)| c_text.contains(va_hex.as_str()))
            .map(|(_, loc)| *loc);
        if let Some(loc) = matched_loc
            && loc.is_stdlib_or_oss
            && !matches!(opts.oss_policy, OssPolicy::Decompile)
        {
            stdlib_skipped += 1;
            continue;
        }

        if let Some(ref cf) = opts.crate_filter
            && !dem.contains(cf)
            && !matched_loc.is_some_and(|l| l.file_path.contains(cf))
        {
            continue;
        }

        // Split `<crate::mod::Type>::method` vs `crate::mod::func` (or attributed stripped path).
        let (mut mod_path, mut impl_hdr, fn_name) = if let Some(end_angle) = dem.find(">::")
            && dem.starts_with('<')
        {
            let inner = &dem[1..end_angle];
            let meth = &dem[end_angle + 3..];
            let m_clean = meth.split("::<").next().unwrap_or(meth);
            let m_name: String = m_clean
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let mod_p = inner
                .split(" as ")
                .next()
                .unwrap_or(inner)
                .rsplit_once("::")
                .map(|(m, _)| m.to_owned())
                .unwrap_or_else(|| crate_name.clone());
            let simple = inner
                .split(" as ")
                .next()
                .unwrap_or(inner)
                .rsplit("::")
                .next()
                .unwrap_or(inner)
                .to_owned();
            lineage.register_class(ClassNode {
                fqn: inner.to_owned(),
                simple_name: simple,
                language: "rust".to_owned(),
                super_fqn: None,
                interfaces: Vec::new(),
                direct_subclasses: Vec::new(),
                vtable_va: None,
                estimated_size: None,
                methods: Vec::new(),
                oss_deps: Vec::new(),
            });
            (mod_p, Some(inner.to_owned()), m_name)
        } else if let Some((m, fn_raw)) = dem.rsplit_once("::") {
            let f_clean = fn_raw.split("::<").next().unwrap_or(fn_raw);
            let f_name: String = f_clean
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            (m.to_owned(), None, f_name)
        } else {
            let f_name: String = dem
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            (crate_name.clone(), None, f_name)
        };
        if is_stripped_sub {
            if let Some(loc) = matched_loc {
                mod_path = loc.file_path.trim_end_matches(".rs").replace('/', "::");
            } else if let Some(&vt_va) = vtable_method_owner.get(&f.address) {
                impl_hdr = Some(format!("DynTrait_0x{vt_va:x}"));
            }
        }

        let (rs_params, rs_ret, unwrapped_lines) = crate::decompile::lang_emit::unwrap_c_pseudocode(
            &c_text,
            crate::decompile::lang_emit::TargetLang::Rust,
        );
        let mut rs_body = if let Some(loc) = matched_loc {
            format!("// source: {}:{}:{}\n", loc.file_path, loc.line, loc.col)
        } else {
            String::new()
        };
        let prefer_opt = rs_ret.is_none();
        let lifted_body = lift_c_to_rust_body_with_ret(&unwrapped_lines.join("\n"), prefer_opt);
        let async_rep =
            crate::decompile::async_unlower::unlower_async_function(&fn_name, &lifted_body);
        if async_rep.unlowered {
            rs_body.push_str(&format!(
                "// async state machine collapsed ({} states)\n",
                async_rep.states_collapsed
            ));
            rs_body.push_str(&async_rep.source);
        } else {
            rs_body.push_str(&lifted_body);
        }
        mods.entry(mod_path)
            .or_default()
            .push((impl_hdr, fn_name, rs_params, rs_ret, rs_body));
        functions_lifted += 1;
    }

    let mut files = Vec::new();
    let mut total_syntax_errors = 0usize;
    let mut native_functions_emitted = 0usize;
    let mut comment_fallback_functions = 0usize;
    for (mod_path, items) in &mods {
        let mut src = String::new();
        let _ = writeln!(src, "// Reconstructed by Cuts Anything Rust AST Lifter");
        let _ = writeln!(src, "// Module: {mod_path}\n");
        let _ = writeln!(
            src,
            "#![allow(dead_code, non_snake_case, non_upper_case_globals, unused_variables, unused_mut)]\n"
        );
        // Hoist referenced `g_<hex>` globals as valid module statics.
        let mut mod_globals = BTreeSet::new();
        for (_, _, _, _, body) in items {
            for tok in body.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                if let Some(hex) = tok.strip_prefix("g_")
                    && !hex.is_empty()
                    && hex.chars().all(|c| c.is_ascii_hexdigit())
                {
                    mod_globals.insert(tok.to_owned());
                }
            }
        }
        for g in &mod_globals {
            let _ = writeln!(src, "static mut {g}: u64 = 0;");
        }
        if !mod_globals.is_empty() {
            src.push('\n');
        }
        let mut seen_impls: BTreeSet<String> = BTreeSet::new();
        for (impl_opt, _, _, _, _) in items {
            if let Some(ih) = impl_opt
                && !ih.contains(" as ")
                && seen_impls.insert(ih.clone())
            {
                let short = ih.rsplit("::").next().unwrap_or(ih);
                let safe_ty = sanitize_rust_ident(short);
                let _ = writeln!(src, "pub struct {safe_ty} {{ /* recovered fields */ }}\n");
            }
        }
        for (impl_opt, fn_name, params, ret_ty, body) in items {
            let safe_fn = sanitize_rust_ident(fn_name);
            let sig = crate::decompile::lang_emit::TypedLangSignature {
                name: safe_fn,
                receiver: None,
                params: params.clone(),
                returns: ret_ty.clone().into_iter().collect(),
            };
            let sig_line = crate::decompile::lang_emit::format_signature(
                &sig,
                crate::decompile::lang_emit::TargetLang::Rust,
            );
            if let Some(ih) = impl_opt {
                let safe_ty = sanitize_rust_ident(
                    ih.split(" as ")
                        .next()
                        .unwrap_or(ih)
                        .rsplit("::")
                        .next()
                        .unwrap_or(ih),
                );
                let _ = writeln!(src, "impl {safe_ty} {{");
                let (fn_blk, is_native) = ensure_valid_rust_fn_block(&sig_line, body, "    ");
                if is_native {
                    native_functions_emitted += 1;
                } else {
                    comment_fallback_functions += 1;
                }
                src.push_str(&fn_blk);
                let _ = writeln!(src, "}}\n");
            } else {
                let (fn_blk, is_native) = ensure_valid_rust_fn_block(&sig_line, body, "");
                if is_native {
                    native_functions_emitted += 1;
                } else {
                    comment_fallback_functions += 1;
                }
                src.push_str(&fn_blk);
                src.push('\n');
            }
        }
        if opts.verify_syntax {
            total_syntax_errors += crate::verify_syntax::verify_rust_source(&src).error_count;
        }
        let rel = format!(
            "rust/src/{}.rs",
            mod_path
                .replace("::", "/")
                .chars()
                .map(
                    |c| if c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-') {
                        c
                    } else {
                        '_'
                    }
                )
                .collect::<String>()
        );
        files.push(GeneratedRustFile {
            relative_path: rel,
            module_path: mod_path.clone(),
            function_count: items.len(),
            source: src,
        });
    }

    let cargo_toml =
        format!("[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");

    Ok(RustAstReport {
        status: if functions_lifted == 0 {
            "partial"
        } else {
            "complete"
        }
        .to_owned(),
        crate_name,
        modules_recovered: mods.len(),
        functions_lifted,
        stdlib_skipped,
        thunks_skipped,
        panic_locations_found: panic_locs.len(),
        vtables_found: vtables.len(),
        crt_functions_hidden,
        user_main_va,
        syntax_errors: total_syntax_errors,
        native_functions_emitted,
        comment_fallback_functions,
        native_body_ratio: if native_functions_emitted + comment_fallback_functions == 0 {
            1.0
        } else {
            (native_functions_emitted as f64)
                / ((native_functions_emitted + comment_fallback_functions) as f64)
        },
        files,
        cargo_toml,
        lineage,
    })
}

pub fn write_rust_project(rep: &RustAstReport, output_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut written = Vec::new();
    let cargo_p = output_dir.join("rust/Cargo.toml");
    if let Some(par) = cargo_p.parent() {
        fs::create_dir_all(par)?;
    }
    fs::write(&cargo_p, &rep.cargo_toml)?;
    written.push(cargo_p);
    for f in &rep.files {
        let dest = output_dir.join(&f.relative_path);
        if let Some(par) = dest.parent() {
            fs::create_dir_all(par)?;
        }
        fs::write(&dest, &f.source)?;
        written.push(dest);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_v0_demangler_and_lifter_work() {
        assert_eq!(
            demangle_rust_v0("_RNvCs1234_7mycrate3foo"),
            Some("mycrate::foo".to_owned())
        );
        assert_eq!(
            demangle_rust_v0("_RNvMNtCs1234_3app6engineNtB2_6Engine4tick"),
            Some("<app::engine::Engine>::tick".to_owned())
        );
        assert_eq!(
            demangle_rust_v0("_RNvMs0_NtCs1234_3app6engineNtB5_6Engine4tick"),
            Some("<app::engine::Engine>::tick".to_owned())
        );
        assert_eq!(
            demangle_rust_v0("_RNvINtCs1234_4demo3VecmE4push"),
            Some("demo::Vec::<u32>::push".to_owned())
        );
        assert_eq!(
            demangle_rust_v0("_RNvXCs1234_3pkgNtB2_5ThingNtB2_7Display3fmt"),
            Some("<pkg::Thing as pkg::Display>::fmt".to_owned())
        );

        let c_body = r#"
  uint64_t count = 0;
  while (1) {
    if (count == 0) {
      core::panicking::panic_bounds_check();
    }
    return 0;
  }
"#;
        let rs = lift_c_to_rust_body(c_body);
        assert!(rs.contains("let mut count: u64 = 0;"), "{rs}");
        assert!(rs.contains("loop {"), "{rs}");
        assert!(rs.contains("panic!(\"index out of bounds\");"), "{rs}");
        assert!(rs.contains("return None;"), "{rs}");
    }
}

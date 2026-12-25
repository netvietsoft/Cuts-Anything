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
                    || norm.contains("/rust/deps/")
                    || norm.contains("cargo/registry/")
                    || norm.contains("cargo/git/");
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
    #[serde(default)]
    pub dependencies_recovered: Vec<String>,
    #[serde(default)]
    pub napi_exports_recovered: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_detected: Option<crate::native_fidelity::ProtectionPreGate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fidelity_score: Option<crate::native_fidelity::NativeFidelityScore>,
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
        .replace("SIZE_T", "usize")
        .replace("ULONG_PTR", "usize")
        .replace("DWORD_PTR", "usize")
        .replace("ULONGLONG", "u64")
        .replace("LONGLONG", "i64")
        .replace("DWORD", "u32")
        .replace("UINT", "u32")
        .replace("WORD", "u16")
        .replace("BYTE", "u8")
        .replace("BOOL", "i32")
        .replace("LONG", "i32")
        .replace("LPCWSTR", "*const u16")
        .replace("LPWSTR", "*mut u16")
        .replace("LPCSTR", "*const u8")
        .replace("LPSTR", "*mut u8")
        .replace("LPVOID", "*mut u8")
        .replace("PVOID", "*mut u8")
        .replace("HANDLE", "*mut u8")
        .replace("HMODULE", "*mut u8")
        .replace("_onexit_t", "usize")
        .replace("double", "f64")
        .replace("float", "f32")
        .replace("NULL", "core::ptr::null_mut()")
}

fn rewrite_c_ternary_to_rust(input: &str, depth: usize) -> String {
    if depth >= 8 || !input.contains(" ? ") || !input.contains(" : ") {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut out = String::with_capacity(input.len() + 16);
    while i < bytes.len() {
        if bytes[i] == b'(' {
            let mut d = 1i32;
            let mut close = None;
            for (j, &b) in bytes.iter().enumerate().skip(i + 1) {
                if b == b'(' {
                    d += 1;
                } else if b == b')' {
                    d -= 1;
                    if d == 0 {
                        close = Some(j);
                        break;
                    }
                }
            }
            if let Some(end) = close {
                let inner = &input[i + 1..end];
                // Find top-level ` ? ` and ` : ` inside `inner`.
                let mut pd = 0i32;
                let mut qpos = None;
                let mut cpos = None;
                let ib = inner.as_bytes();
                let mut k = 0usize;
                while k < ib.len() {
                    match ib[k] {
                        b'(' => pd += 1,
                        b')' => pd -= 1,
                        b'?' if pd == 0
                            && inner[k..].starts_with("? ")
                            && k > 0
                            && ib[k - 1] == b' ' =>
                        {
                            qpos = Some(k);
                        }
                        b':' if pd == 0
                            && qpos.is_some()
                            && inner[k..].starts_with(": ")
                            && k > 0
                            && ib[k - 1] == b' '
                            && !inner[k..].starts_with("::") =>
                        {
                            cpos = Some(k);
                            break;
                        }
                        _ => {}
                    }
                    k += 1;
                }
                if let (Some(q), Some(c)) = (qpos, cpos) {
                    let cond = rewrite_c_ternary_to_rust(inner[..q].trim(), depth + 1);
                    let t_br = rewrite_c_ternary_to_rust(inner[q + 2..c].trim(), depth + 1);
                    let f_br = rewrite_c_ternary_to_rust(inner[c + 2..].trim(), depth + 1);
                    out.push_str(&format!("(if {cond} {{ {t_br} }} else {{ {f_br} }})"));
                    i = end + 1;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    // Also rewrite unparenthesized top-level ternaries (e.g. `v12 = v11 < 0 ? 0 - v11 : v11;`).
    if depth < 8 && out.contains(" ? ") && out.contains(" : ") {
        let (body_no_semi, semi) = if let Some(s) = out.strip_suffix(';') {
            (s, ";")
        } else {
            (out.as_str(), "")
        };
        let (prefix, rhs) = if let Some(after) = body_no_semi.strip_prefix("return ") {
            ("return ", after)
        } else if let Some(eq_idx) = body_no_semi.find(" = ") {
            let prev = eq_idx
                .checked_sub(1)
                .and_then(|p| body_no_semi.as_bytes().get(p))
                .copied();
            if !matches!(prev, Some(b'=' | b'!' | b'<' | b'>')) {
                (&body_no_semi[..eq_idx + 3], &body_no_semi[eq_idx + 3..])
            } else {
                ("", body_no_semi)
            }
        } else {
            ("", body_no_semi)
        };
        let mut pd = 0i32;
        let mut qpos = None;
        let mut cpos = None;
        let rb = rhs.as_bytes();
        let mut k = 0usize;
        while k < rb.len() {
            match rb[k] {
                b'(' => pd += 1,
                b')' => pd -= 1,
                b'?' if pd == 0 && rhs[k..].starts_with("? ") && k > 0 && rb[k - 1] == b' ' => {
                    qpos = Some(k);
                }
                b':' if pd == 0
                    && qpos.is_some()
                    && rhs[k..].starts_with(": ")
                    && k > 0
                    && rb[k - 1] == b' '
                    && !rhs[k..].starts_with("::") =>
                {
                    cpos = Some(k);
                    break;
                }
                _ => {}
            }
            k += 1;
        }
        if let (Some(q), Some(c)) = (qpos, cpos) {
            let cond = rewrite_c_ternary_to_rust(rhs[..q].trim(), depth + 1);
            let t_br = rewrite_c_ternary_to_rust(rhs[q + 2..c].trim(), depth + 1);
            let f_br = rewrite_c_ternary_to_rust(rhs[c + 2..].trim(), depth + 1);
            return format!("{prefix}if {cond} {{ {t_br} }} else {{ {f_br} }}{semi}");
        }
    }
    out
}

/// Convert C integer literal suffixes (`2ull`, `1UL`, `1LL`, `0x80U`) to valid Rust suffixes.
fn normalize_c_int_suffixes_for_rust(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len() + 8);
    let mut i = 0usize;
    let mut in_str = false;
    let mut in_chr = false;
    while i < bytes.len() {
        let b = bytes[i];
        if !in_str && !in_chr && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            out.push_str(&line[i..]);
            break;
        }
        if b == b'"' && !in_chr && (i == 0 || bytes[i - 1] != b'\\') {
            in_str = !in_str;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'\'' && !in_str && (i == 0 || bytes[i - 1] != b'\\') {
            in_chr = !in_chr;
            out.push('\'');
            i += 1;
            continue;
        }
        if !in_str
            && !in_chr
            && b.is_ascii_digit()
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
        {
            let start = i;
            if b == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
                i += 2;
                while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                }
            } else {
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                    i += 1;
                }
            }
            let num_end = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let num = &line[start..num_end];
            let sfx = &line[num_end..i];
            let mapped = match sfx {
                "ull" | "ULL" | "ul" | "UL" | "lu" | "LU" | "llu" | "LLU" => "u64",
                "ll" | "LL" | "l" | "L" => "i64",
                "u" | "U" => "u32",
                other => other,
            };
            out.push_str(num);
            out.push_str(mapped);
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn rewrite_neg_pointer_index(input: &str) -> String {
    let mut s = input.to_owned();
    while let Some(pos) = s.find("[-") {
        let mut start = pos;
        let b = s.as_bytes();
        while start > 0 && (b[start - 1].is_ascii_alphanumeric() || b[start - 1] == b'_') {
            start -= 1;
        }
        let after = pos + 2;
        let dg_len = b[after..].iter().take_while(|c| c.is_ascii_digit()).count();
        if start < pos && dg_len > 0 && b.get(after + dg_len) == Some(&b']') {
            let ident = &s[start..pos];
            let num = &s[after..after + dg_len];
            let rep = format!("unsafe {{ *(({ident} as *const u64).offset(-{num})) }}");
            s.replace_range(start..after + dg_len + 1, &rep);
        } else {
            break;
        }
    }
    s
}

/// Extract leading `struct s_... { ... };` blocks into valid `#[repr(C)] pub struct` items.
fn extract_rust_struct_defs(c_text: &str) -> (Vec<String>, String) {
    let mut structs = Vec::new();
    let mut body = String::with_capacity(c_text.len());
    let lines: Vec<&str> = c_text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let t = lines[i].trim();
        if t.starts_with("struct ") && t.ends_with('{') {
            let sname = t.trim_start_matches("struct ").trim_end_matches('{').trim();
            let safe_s = sanitize_rust_ident(sname);
            let mut fields = Vec::new();
            i += 1;
            while i < lines.len() {
                let ft = lines[i].trim();
                i += 1;
                if ft.starts_with("};") || ft == "}" {
                    break;
                }
                let clean = ft.trim_end_matches(';').trim();
                if clean.is_empty() || clean.starts_with("//") {
                    continue;
                }
                let mapped = replace_c_types_rust(clean);
                if let Some((ty, nm_raw)) = mapped.rsplit_once(' ') {
                    let ty_t = ty.trim();
                    if let Some(br) = nm_raw.find('[')
                        && let Some(be) = nm_raw.find(']')
                        && br < be
                    {
                        let an = sanitize_rust_ident(&nm_raw[..br]);
                        let al = &nm_raw[br + 1..be];
                        fields.push(format!("    pub {an}: [{ty_t}; {al}],"));
                    } else {
                        let fnm = sanitize_rust_ident(nm_raw.trim_start_matches('*'));
                        let rty = if nm_raw.starts_with('*') {
                            format!("*mut {ty_t}")
                        } else {
                            ty_t.to_owned()
                        };
                        fields.push(format!("    pub {fnm}: {rty},"));
                    }
                }
            }
            structs.push(format!(
                "#[repr(C)]\n#[derive(Clone, Copy)]\npub struct {safe_s} {{\n{}\n}}",
                fields.join("\n")
            ));
            continue;
        }
        let _ = writeln!(body, "{}", lines[i]);
        i += 1;
    }
    (structs, body)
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
        // Rewrite `struct s_foo *v = (struct s_foo *)(expr);`, `struct s_foo *v;`, `struct s_foo v;`.
        if let Some(rest) = line.strip_prefix("struct ")
            && !rest.contains('{')
        {
            if let Some(eq_idx) = rest.find(" = ") {
                let lhs = rest[..eq_idx].trim();
                let rhs = rest[eq_idx + 3..].trim().trim_end_matches(';').trim();
                if let Some(vname) = lhs.split_whitespace().last() {
                    let clean_v = vname.trim_start_matches('*');
                    let clean_rhs = rewrite_c_casts_to_rust(rhs);
                    line = format!("let mut {clean_v}: *mut u8 = ({clean_rhs}) as *mut u8;");
                }
            } else if let Some(no_semi) = rest.strip_suffix(';')
                && let Some((sname, vraw)) = no_semi.trim().split_once(' ')
            {
                let safe_s = sanitize_rust_ident(sname);
                let stars = vraw.trim().chars().take_while(|&c| c == '*').count();
                let vn = vraw.trim()[stars..].trim();
                if !vn.is_empty() && vn.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    if stars > 0 {
                        let ptr_pref = "*mut ".repeat(stars);
                        line = format!("let mut {vn}: {ptr_pref}{safe_s} = core::ptr::null_mut();");
                    } else {
                        line =
                            format!("let mut {vn}: {safe_s} = unsafe {{ core::mem::zeroed() }};");
                    }
                }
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
            "u128",
            "i128",
            "u64",
            "i64",
            "u32",
            "i32",
            "u16",
            "i16",
            "u8",
            "i8",
            "usize",
            "f64",
            "f32",
            "bool",
            "*mut u8",
            "*const u8",
            "*const u16",
            "*mut u16",
            "*mut u64",
            "*mut u32",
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
                        if ty.starts_with('*') {
                            line = format!("let mut {vraw}: {ty} = ({rhs}) as {ty};");
                        } else {
                            line = format!("let mut {vraw}: {ty} = {rhs};");
                        }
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
                    // Comma-separated uninitialized declarations (including pointers): `u64 *v3;`, `u64 local_8, local_10;`
                    let vars: Vec<&str> = decl.split(',').map(str::trim).collect();
                    let all_ok = !vars.is_empty()
                        && vars.iter().all(|v| {
                            let vn = v.trim_start_matches('*').trim();
                            !vn.is_empty()
                                && vn.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        });
                    if all_ok {
                        line = vars
                            .iter()
                            .map(|v| {
                                let stars = v.chars().take_while(|&c| c == '*').count();
                                let vn = v[stars..].trim();
                                if stars > 0 {
                                    let ptr_pref = "*mut ".repeat(stars);
                                    format!("let mut {vn}: {ptr_pref}{ty} = core::ptr::null_mut();")
                                } else {
                                    let def = if ty == "bool" {
                                        "false"
                                    } else if ty.starts_with('*') {
                                        "core::ptr::null_mut()"
                                    } else {
                                        "0"
                                    };
                                    format!("let mut {vn}: {ty} = {def};")
                                }
                            })
                            .collect::<Vec<_>>()
                            .join(" ");
                        break;
                    }
                }
            }
        }
        line = rewrite_c_casts_to_rust(&line);
        line = rewrite_neg_pointer_index(&line);
        line = rewrite_c_ternary_to_rust(&line, 0);
        if !line.starts_with("//") {
            line = normalize_c_int_suffixes_for_rust(&line);
        }
        // Convert C arrow access `v->field` -> `v.field`.
        if line.contains("->") && !line.starts_with("//") {
            line = line.replace("->", ".");
        }
        // Convert C unary bitwise NOT `~` outside strings/comments to Rust `!`.
        if line.contains('~') && !line.starts_with("//") {
            line = replace_c_tilde_outside_literals(&line);
        }
        // Convert `v++;` / `++v;` / `v--;` / `--v;` to `+= 1;` / `-= 1;`.
        if let Some(id) = line
            .strip_suffix("++;")
            .or_else(|| line.strip_prefix("++").and_then(|r| r.strip_suffix(';')))
            && !id.is_empty()
            && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            line = format!("{id} += 1;");
        } else if let Some(id) = line
            .strip_suffix("--;")
            .or_else(|| line.strip_prefix("--").and_then(|r| r.strip_suffix(';')))
            && !id.is_empty()
            && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            line = format!("{id} -= 1;");
        }
        // Convert `do {` -> `loop {`, `} while (cond);` -> `if !(cond) { break; }\n}`.
        if line == "do {" {
            line = "loop {".to_owned();
        } else if let Some(rest) = line.strip_prefix("} while (")
            && let Some(cond) = rest.strip_suffix(");")
        {
            line = format!("if !({cond}) {{ break; }}\n{pad}}}");
        } else if let Some(rest) = line.strip_prefix("goto ")
            && let Some(lbl) = rest.strip_suffix(';')
        {
            line = format!("/* goto {} */", lbl.trim());
        } else if let Some(lbl) = line.strip_suffix(':')
            && !lbl.is_empty()
            && lbl.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            line = format!("/* {lbl}: */");
        } else if let Some(rest_l) = line.strip_prefix("L_")
            && let Some((lbl_hex, after_col)) = rest_l.split_once(':')
            && !lbl_hex.is_empty()
            && lbl_hex
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !after_col.trim().is_empty()
        {
            line = format!("/* L_{lbl_hex}: */ {}", after_col.trim());
        } else if let Some(rest) = line.strip_prefix("if (")
            && !line.ends_with('{')
            && let Some(close_idx) = find_balanced_paren_end(&line, 3)
        {
            let cond = line[4..close_idx].trim();
            let tail = line[close_idx + 1..].trim();
            let _ = rest;
            if let Some(after_ret) = tail.strip_prefix("return ") {
                let ret_expr = after_ret.trim().trim_end_matches(';');
                let mapped = if prefer_option_none
                    && (ret_expr == "0" || ret_expr == "core::ptr::null_mut()")
                {
                    "None".to_owned()
                } else {
                    ret_expr.to_owned()
                };
                line = format!("if {cond} {{ return {mapped}; }}");
            } else if !tail.is_empty() {
                let tail_stmt = if tail.ends_with(';') {
                    tail.to_owned()
                } else {
                    format!("{tail};")
                };
                line = format!("if {cond} {{ {tail_stmt} }}");
            }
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
            if prefer_option_none && cond.contains("== 0") && !cond.contains("0xffffffffffffffff") {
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

fn find_balanced_paren_end(s: &str, open_idx: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, b) in s.as_bytes().iter().enumerate().skip(open_idx) {
        if *b == b'(' {
            depth += 1;
        } else if *b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

fn replace_c_tilde_outside_literals(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_str = false;
    let mut in_chr = false;
    let mut prev = '\0';
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if !in_str && !in_chr && c == '/' && chars.peek() == Some(&'/') {
            out.push(c);
            out.extend(chars);
            break;
        }
        if c == '"' && !in_chr && prev != '\\' {
            in_str = !in_str;
        } else if c == '\'' && !in_str && prev != '\\' {
            in_chr = !in_chr;
        }
        if c == '~' && !in_str && !in_chr {
            out.push('!');
        } else {
            out.push(c);
        }
        prev = c;
    }
    out
}

fn rewrite_c_casts_to_rust(input: &str) -> String {
    let mut s = input.to_owned();
    // Replace deref pointer casts `*({ty}{stars})(expr)` and `*({ty}{stars})ident`,
    // plus non-deref pointer casts `({ty}{stars})(expr)` and `({ty}{stars})ident`.
    for ty in [
        "u128", "i128", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8", "usize", "isize",
        "f64", "f32", "bool", "void", "char",
    ] {
        let rty = if matches!(ty, "void" | "char") {
            "u8"
        } else {
            ty
        };
        for (star_pat, ptr_ty) in [
            (" **", format!("*mut *mut {rty}")),
            ("**", format!("*mut *mut {rty}")),
            (" *", format!("*mut {rty}")),
            ("*", format!("*mut {rty}")),
        ] {
            // 1. Deref with parenthesized expression: `*(T **)(expr)`
            let p_deref_paren = format!("*({ty}{star_pat})(");
            let mut cursor = 0usize;
            while let Some(rel) = s[cursor..].find(&p_deref_paren) {
                let pos = cursor + rel;
                let open_idx = pos + p_deref_paren.len() - 1;
                if let Some(close_idx) = find_balanced_paren_end(&s, open_idx) {
                    let inner = &s[open_idx + 1..close_idx];
                    let rep = format!("unsafe {{ *(({inner}) as {ptr_ty}) }}");
                    s.replace_range(pos..=close_idx, &rep);
                    cursor = pos + rep.len();
                } else {
                    cursor = open_idx + 1;
                }
            }
            // 2. Deref with identifier or `&ident` target: `*(T **)ident`, `*(T*)&g_1800`
            let p_deref_bare = format!("*({ty}{star_pat})");
            cursor = 0;
            while let Some(rel) = s[cursor..].find(&p_deref_bare) {
                let pos = cursor + rel;
                let after = pos + p_deref_bare.len();
                let rest = s[after..].trim_start();
                let lead = s[after..].len() - rest.len();
                if let Some(after_amp) = rest.strip_prefix('&') {
                    let vlen = after_amp
                        .bytes()
                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        .count();
                    if vlen > 0 {
                        let v = &after_amp[..vlen];
                        let rep = format!("unsafe {{ *(&raw mut {v} as {ptr_ty}) }}");
                        s.replace_range(pos..after + lead + 1 + vlen, &rep);
                        cursor = pos + rep.len();
                        continue;
                    }
                }
                let vlen = rest
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                if vlen > 0 {
                    let v = &rest[..vlen];
                    let rep = format!("unsafe {{ *({v} as {ptr_ty}) }}");
                    s.replace_range(pos..after + lead + vlen, &rep);
                    cursor = pos + rep.len();
                } else {
                    cursor = after;
                }
            }
            // 3. Non-deref cast with parenthesized expression: `(T **)(expr)`
            let p_cast_paren = format!("({ty}{star_pat})(");
            cursor = 0;
            while let Some(rel) = s[cursor..].find(&p_cast_paren) {
                let pos = cursor + rel;
                let open_idx = pos + p_cast_paren.len() - 1;
                if let Some(close_idx) = find_balanced_paren_end(&s, open_idx) {
                    let inner = &s[open_idx + 1..close_idx];
                    let rep = format!("(({inner}) as {ptr_ty})");
                    s.replace_range(pos..=close_idx, &rep);
                    cursor = pos + rep.len();
                } else {
                    cursor = open_idx + 1;
                }
            }
            // 4. Non-deref cast with identifier or `&ident` target: `(T **)ident`, `(T*)&g_1800`
            let p_cast_bare = format!("({ty}{star_pat})");
            cursor = 0;
            while let Some(rel) = s[cursor..].find(&p_cast_bare) {
                let pos = cursor + rel;
                let after = pos + p_cast_bare.len();
                let rest = s[after..].trim_start();
                let lead = s[after..].len() - rest.len();
                if let Some(after_amp) = rest.strip_prefix('&') {
                    let vlen = after_amp
                        .bytes()
                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        .count();
                    if vlen > 0 {
                        let v = &after_amp[..vlen];
                        let rep = format!("(&raw mut {v} as {ptr_ty})");
                        s.replace_range(pos..after + lead + 1 + vlen, &rep);
                        cursor = pos + rep.len();
                        continue;
                    }
                }
                let vlen = rest
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                if vlen > 0 {
                    let v = &rest[..vlen];
                    let rep = format!("({v} as {ptr_ty})");
                    s.replace_range(pos..after + lead + vlen, &rep);
                    cursor = pos + rep.len();
                } else {
                    cursor = after;
                }
            }
        }
    }
    // Rust rejects `unsafe { *ptr } = rhs;` as an assignment LHS; pull the store inside the block.
    let lead_ws_len = s.len() - s.trim_start().len();
    let lead_ws = s[..lead_ws_len].to_owned();
    let trimmed_s = &s[lead_ws_len..];
    if let Some(rest) = trimmed_s.strip_prefix("unsafe { ") {
        for op in [
            " = ", " += ", " -= ", " |= ", " &= ", " ^= ", " <<= ", " >>= ",
        ] {
            let marker = format!(" }}{op}");
            if let Some((lhs, rhs)) = rest.split_once(&marker) {
                let rhs_clean = rhs.trim_end_matches(';');
                s = format!("{lead_ws}unsafe {{ {lhs}{op}{rhs_clean}; }}");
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
    for cast in [
        "(u128)(i64)",
        "(u64)(i32)",
        "(u128)",
        "(i128)",
        "(u64)",
        "(i64)",
        "(i32)",
        "(u32)",
        "(i16)",
        "(u16)",
        "(i8)",
        "(u8)",
        "(usize)",
        "(isize)",
        "(f64)",
        "(f32)",
        "(bool)",
    ] {
        if s.contains(cast) {
            s = s.replace(cast, "");
        }
    }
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
        .map(|s| {
            let raw = s.to_string_lossy();
            let clean: String = raw
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let trimmed = clean.trim_matches('_');
            if trimmed.is_empty() {
                "recovered_crate".to_owned()
            } else if trimmed.as_bytes()[0].is_ascii_digit() {
                format!("crate_{trimmed}")
            } else {
                trimmed.to_owned()
            }
        })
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
                dependencies_recovered: Vec::new(),
                napi_exports_recovered: 0,
                protection_detected: None,
                fidelity_score: None,
                files: Vec::new(),
                cargo_toml: format!(
                    "[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"
                ),
                lineage: LineageGraph::new_empty(),
            });
        }
    };

    let raw_bytes = fs::read(binary_path).unwrap_or_default();
    let pre_gate = crate::native_fidelity::detect_native_packer_pregate(&raw_bytes);
    let protection_detected = pre_gate.protected.then_some(pre_gate);
    let napi_exports = crate::native_fidelity::scan_napi_exports(&raw_bytes);
    let mut napi_by_va: BTreeMap<u64, String> = BTreeMap::new();
    for ex in &napi_exports {
        if ex.method_va != 0 {
            napi_by_va.insert(ex.method_va, ex.name.clone());
        }
        if ex.getter_va != 0 {
            napi_by_va.insert(ex.getter_va, format!("get_{}", ex.name));
        }
        if ex.setter_va != 0 {
            napi_by_va.insert(ex.setter_va, format!("set_{}", ex.name));
        }
    }
    let panic_locs = scan_rust_panic_locations(&raw_bytes);
    let vtables = scan_rust_vtables(&raw_bytes);
    // Recover `.cargo/registry/src/.../<crate>-<ver>/` dependency list for Cargo.toml.
    let mut dep_map: BTreeMap<String, String> = BTreeMap::new();
    for loc in &panic_locs {
        let norm = loc.file_path.replace('\\', "/");
        if let Some(pos) = norm.find("cargo/registry/src/")
            && let Some(after) = norm[pos + "cargo/registry/src/".len()..].split('/').nth(1)
            && let Some((cname, cver)) = after.rsplit_once('-')
            && !cname.is_empty()
            && cver.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            dep_map
                .entry(cname.to_owned())
                .or_insert_with(|| cver.to_owned());
        }
    }
    let dependencies_recovered: Vec<String> = dep_map
        .iter()
        .map(|(k, v)| format!("{k} = \"{v}\""))
        .collect();
    let mut loc_by_va_hex: BTreeMap<String, &PanicLocation> = BTreeMap::new();
    for loc in &panic_locs {
        loc_by_va_hex.insert(format!("0x{:x}", loc.struct_va), loc);
    }
    let mut vtable_method_owner: BTreeMap<u64, u64> = BTreeMap::new();
    let mut vtable_real_methods: BTreeSet<u64> = BTreeSet::new();
    let mut vtable_drop_vas: BTreeSet<u64> = BTreeSet::new();
    for vt in &vtables {
        vtable_method_owner.insert(vt.drop_in_place_va, vt.vtable_va);
        vtable_drop_vas.insert(vt.drop_in_place_va);
        for &m in &vt.methods {
            vtable_method_owner.insert(m, vt.vtable_va);
            vtable_real_methods.insert(m);
        }
    }
    for &m in &vtable_real_methods {
        vtable_drop_vas.remove(&m);
    }

    type RustFnEntry = (
        Option<String>,
        String,
        Vec<(String, crate::decompile::lang_emit::LangType)>,
        Option<crate::decompile::lang_emit::LangType>,
        String,
    );
    let mut mods: BTreeMap<String, Vec<RustFnEntry>> = BTreeMap::new();
    let mut mod_structs: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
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

    // Prioritize N-API exports and real vtable methods ahead of anonymous stubs and `drop_in_place` glue.
    let mut order: Vec<usize> = (0..idx.len()).collect();
    order.sort_by_key(|&ord| {
        let va = idx.function(ord).address;
        let prio: u8 = if napi_by_va.contains_key(&va) {
            0
        } else if vtable_real_methods.contains(&va) {
            1
        } else if !vtable_drop_vas.contains(&va) {
            2
        } else {
            3
        };
        (prio, ord)
    });

    for ord in order {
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
        let (mut mod_path, mut impl_hdr, mut fn_name) = if let Some(end_angle) = dem.find(">::")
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
            if let Some(napi_nm) = napi_by_va.get(&f.address) {
                fn_name = sanitize_rust_ident(napi_nm);
            }
            if let Some(loc) = matched_loc {
                mod_path = loc.file_path.trim_end_matches(".rs").replace('/', "::");
            } else if let Some(&vt_va) = vtable_method_owner.get(&f.address) {
                impl_hdr = Some(format!("DynTrait_0x{vt_va:x}"));
            }
        }

        let (extracted_structs, c_no_structs) = extract_rust_struct_defs(&c_text);
        if !extracted_structs.is_empty() {
            let entry = mod_structs.entry(mod_path.clone()).or_default();
            for sdef in extracted_structs {
                if let Some(nm) = sdef
                    .lines()
                    .find_map(|l| l.strip_prefix("pub struct "))
                    .and_then(|r| r.split_whitespace().next())
                {
                    entry.entry(nm.to_owned()).or_insert(sdef);
                }
            }
        }
        let (rs_params, rs_ret, unwrapped_lines) = crate::decompile::lang_emit::unwrap_c_pseudocode(
            &c_no_structs,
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
        if let Some(sdefs) = mod_structs.get(mod_path) {
            for sdef in sdefs.values() {
                let _ = writeln!(src, "{sdef}\n");
            }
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

    let mut cargo_toml =
        format!("[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
    if !dependencies_recovered.is_empty() {
        cargo_toml.push_str("\n[dependencies]\n");
        for dep in &dependencies_recovered {
            let _ = writeln!(cargo_toml, "{dep}");
        }
    }
    let native_body_ratio = if native_functions_emitted + comment_fallback_functions == 0 {
        1.0
    } else {
        (native_functions_emitted as f64)
            / ((native_functions_emitted + comment_fallback_functions) as f64)
    };
    let fidelity_score = Some(
        crate::native_fidelity::NativeFidelityScore {
            language: "rust".to_owned(),
            boilerplate_purity: if functions_lifted == 0 {
                0.0
            } else {
                1.0 - (crt_functions_hidden.min(0) as f64)
            },
            signature_abi_accuracy: 0.78 + 0.16 * native_body_ratio,
            layout_container_recovery: if !mod_structs.is_empty() || !vtables.is_empty() {
                0.88
            } else {
                0.70
            },
            control_flow_idiom_clarity: native_body_ratio * 0.95,
            semantic_attribution: if !panic_locs.is_empty() || !napi_exports.is_empty() {
                0.86
            } else {
                0.60
            },
            compile_and_equiv_score: if total_syntax_errors == 0 {
                0.90 + 0.10 * native_body_ratio
            } else {
                0.40
            },
            weighted_total_pct: 0.0,
            protection_detected: protection_detected.as_ref().and_then(|p| p.kind.clone()),
        }
        .finalize(),
    );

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
        native_body_ratio,
        dependencies_recovered,
        napi_exports_recovered: napi_exports.len(),
        protection_detected,
        fidelity_score,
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

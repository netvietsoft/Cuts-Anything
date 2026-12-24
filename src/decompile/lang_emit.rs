//! Shared typed native-language AST emitter & thunk/CRT filter for Wave 1.
//!
//! Used by `go_ast`, `rust_ast`, `delphi_vb6_ast`, `dotnet_aot`/`csharp_ast`,
//! and `systems_func_ast` so reconstructed functions:
//! - Never emit nested C headers (`u64 sub_XXXX(...) { ... }`) inside target wrappers.
//! - Recover parameter lists and return types directly from `FunctionSummary` / `CallTable`
//!   or the outer rendered C prototype signature before lifting body statements.
//! - Skip PE IAT import thunks, ELF PLT stubs, and CRT startup boilerplate.
//! - Substitute struct/class field offsets (`base + 0xOFF -> base.field`) and string
//!   literal VAs from `TypeCatalog`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::analysis::FunctionGraph;
use crate::decompile::pipeline;
use crate::decompile::summary::Returns;
use crate::pe_metadata::PeImportIndex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetLang {
    Go,
    Rust,
    CSharp,
    DelphiPascal,
    Zig,
    Nim,
    Dlang,
    Ocaml,
    Haskell,
    Fortran,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LangType {
    Unit,
    Bool,
    Int {
        bits: u16,
        signed: bool,
    },
    Float {
        bits: u16,
    },
    Ptr {
        mutable: bool,
        inner: Box<LangType>,
    },
    Slice {
        elem: Box<LangType>,
        has_cap: bool,
    },
    Str {
        owned: bool,
    },
    Option(Box<LangType>),
    Result {
        ok: Box<LangType>,
        err: Box<LangType>,
    },
    Error,
    Named(String),
    Unknown,
}

impl LangType {
    pub fn from_c_type(raw: &str, lang: TargetLang) -> Self {
        let s = raw.trim();
        if s.is_empty() || s == "void" {
            return Self::Unit;
        }
        if s == "bool" || s == "BOOLEAN" || s == "BOOL" {
            return Self::Bool;
        }
        if s.contains('*')
            || s.starts_with("LP")
            || s.starts_with("P")
                && s.len() > 2
                && s.chars().nth(1).is_some_and(|c| c.is_ascii_uppercase())
        {
            let base = s
                .trim_end_matches('*')
                .trim()
                .trim_start_matches("const")
                .trim();
            if matches!(base, "char" | "unsigned char" | "WCHAR" | "wchar_t") {
                return Self::Str { owned: false };
            }
            let inner = if base.is_empty() || base == "void" {
                Self::Unknown
            } else {
                Self::from_c_type(base, lang)
            };
            return Self::Ptr {
                mutable: !s.starts_with("const "),
                inner: Box::new(inner),
            };
        }
        match s {
            "u8" | "uint8_t" | "unsigned char" | "BYTE" => Self::Int {
                bits: 8,
                signed: false,
            },
            "i8" | "int8_t" | "char" => Self::Int {
                bits: 8,
                signed: true,
            },
            "u16" | "uint16_t" | "unsigned short" | "WORD" => Self::Int {
                bits: 16,
                signed: false,
            },
            "i16" | "int16_t" | "short" => Self::Int {
                bits: 16,
                signed: true,
            },
            "u32" | "uint32_t" | "unsigned int" | "DWORD" | "UINT" => Self::Int {
                bits: 32,
                signed: false,
            },
            "i32" | "int32_t" | "int" | "LONG" | "INT" => Self::Int {
                bits: 32,
                signed: true,
            },
            "u64" | "uint64_t" | "unsigned long long" | "size_t" | "uintptr_t" | "DWORD_PTR"
            | "QWORD" => Self::Int {
                bits: 64,
                signed: false,
            },
            "i64" | "int64_t" | "long long" | "ssize_t" | "ptrdiff_t" => Self::Int {
                bits: 64,
                signed: true,
            },
            "f32" | "float" => Self::Float { bits: 32 },
            "f64" | "double" => Self::Float { bits: 64 },
            other => {
                let _ = lang;
                Self::Named(other.to_owned())
            }
        }
    }

    pub fn format_for(&self, lang: TargetLang) -> String {
        match (self, lang) {
            (Self::Unit, TargetLang::Go) => String::new(),
            (Self::Unit, TargetLang::Rust) => "()".to_owned(),
            (Self::Unit, TargetLang::CSharp | TargetLang::Dlang | TargetLang::Zig) => {
                "void".to_owned()
            }
            (Self::Unit, TargetLang::DelphiPascal | TargetLang::Nim | TargetLang::Fortran) => {
                String::new()
            }
            (Self::Unit, TargetLang::Ocaml) => "unit".to_owned(),
            (Self::Unit, TargetLang::Haskell) => "()".to_owned(),
            (Self::Bool, TargetLang::DelphiPascal) => "Boolean".to_owned(),
            (Self::Bool, TargetLang::Ocaml) => "bool".to_owned(),
            (Self::Bool, TargetLang::Haskell) => "Bool".to_owned(),
            (Self::Bool, TargetLang::Fortran) => "logical".to_owned(),
            (Self::Bool, _) => "bool".to_owned(),
            (Self::Int { bits, signed }, TargetLang::Go) => {
                if *signed {
                    format!("int{bits}")
                } else {
                    format!("uint{bits}")
                }
            }
            (Self::Int { bits, signed }, TargetLang::Rust | TargetLang::Zig) => {
                if *signed {
                    format!("i{bits}")
                } else {
                    format!("u{bits}")
                }
            }
            (Self::Int { bits, signed }, TargetLang::CSharp) => match (bits, signed) {
                (8, false) => "byte",
                (8, true) => "sbyte",
                (16, false) => "ushort",
                (16, true) => "short",
                (32, false) => "uint",
                (32, true) => "int",
                (64, false) => "ulong",
                _ => "long",
            }
            .to_owned(),
            (Self::Int { bits, signed }, TargetLang::DelphiPascal) => match (bits, signed) {
                (8, false) => "Byte",
                (8, true) => "ShortInt",
                (16, false) => "Word",
                (16, true) => "SmallInt",
                (32, false) => "Cardinal",
                (32, true) => "Integer",
                (64, false) => "UInt64",
                _ => "Int64",
            }
            .to_owned(),
            (Self::Int { bits, signed }, TargetLang::Nim) => {
                if *signed {
                    format!("int{bits}")
                } else {
                    format!("uint{bits}")
                }
            }
            (Self::Int { bits, signed }, TargetLang::Dlang) => {
                let p = if *signed { "int" } else { "uint" };
                match bits {
                    8 => if *signed { "byte" } else { "ubyte" }.to_owned(),
                    16 => if *signed { "short" } else { "ushort" }.to_owned(),
                    32 => p.to_owned(),
                    _ => if *signed { "long" } else { "ulong" }.to_owned(),
                }
            }
            (Self::Int { .. }, TargetLang::Ocaml) => "int".to_owned(),
            (Self::Int { .. }, TargetLang::Haskell) => "Int".to_owned(),
            (Self::Int { bits, .. }, TargetLang::Fortran) => format!("integer(kind={})", bits / 8),
            (Self::Float { bits }, TargetLang::Go) => format!("float{bits}"),
            (Self::Float { bits }, TargetLang::Rust | TargetLang::Zig) => format!("f{bits}"),
            (Self::Float { bits }, TargetLang::CSharp | TargetLang::Dlang) => {
                if *bits <= 32 { "float" } else { "double" }.to_owned()
            }
            (Self::Float { bits }, TargetLang::DelphiPascal) => {
                if *bits <= 32 { "Single" } else { "Double" }.to_owned()
            }
            (Self::Float { bits }, TargetLang::Nim) => format!("float{bits}"),
            (Self::Float { .. }, TargetLang::Ocaml) => "float".to_owned(),
            (Self::Float { .. }, TargetLang::Haskell) => "Double".to_owned(),
            (Self::Float { bits }, TargetLang::Fortran) => format!("real(kind={})", bits / 8),
            (Self::Str { owned }, TargetLang::Rust) => {
                if *owned { "String" } else { "&str" }.to_owned()
            }
            (
                Self::Str { .. },
                TargetLang::Go | TargetLang::Nim | TargetLang::Dlang | TargetLang::CSharp,
            ) => "string".to_owned(),
            (Self::Str { .. }, TargetLang::DelphiPascal | TargetLang::Haskell) => {
                "String".to_owned()
            }
            (Self::Str { .. }, TargetLang::Zig) => "[]const u8".to_owned(),
            (Self::Str { .. }, TargetLang::Ocaml) => "string".to_owned(),
            (Self::Str { .. }, TargetLang::Fortran) => "character(len=*)".to_owned(),
            (Self::Slice { elem, has_cap }, TargetLang::Rust) => {
                let e = elem.format_for(lang);
                if *has_cap {
                    format!("Vec<{e}>")
                } else {
                    format!("&[{e}]")
                }
            }
            (Self::Slice { elem, .. }, TargetLang::Go | TargetLang::Zig) => {
                format!("[]{}", elem.format_for(lang))
            }
            (Self::Slice { elem, .. }, TargetLang::CSharp | TargetLang::Dlang) => {
                format!("{}[]", elem.format_for(lang))
            }
            (Self::Slice { elem, .. }, TargetLang::DelphiPascal) => {
                format!("TArray<{}>", elem.format_for(lang))
            }
            (Self::Slice { elem, .. }, TargetLang::Nim) => {
                format!("seq[{}]", elem.format_for(lang))
            }
            (Self::Slice { elem, .. }, TargetLang::Ocaml) => {
                format!("{} list", elem.format_for(lang))
            }
            (Self::Slice { elem, .. }, TargetLang::Haskell) => {
                format!("[{}]", elem.format_for(lang))
            }
            (Self::Slice { elem, .. }, TargetLang::Fortran) => {
                format!("{}(:)", elem.format_for(lang))
            }
            (Self::Ptr { mutable, inner }, TargetLang::Rust) => {
                let kw = if *mutable { "*mut" } else { "*const" };
                format!("{kw} {}", inner.format_for(lang))
            }
            (Self::Ptr { inner, .. }, TargetLang::Go | TargetLang::Zig) => {
                format!("*{}", inner.format_for(lang))
            }
            (Self::Ptr { inner, .. }, TargetLang::DelphiPascal) => {
                format!("^{}", inner.format_for(lang))
            }
            (Self::Ptr { inner, .. }, _) => inner.format_for(lang),
            (Self::Option(inner), TargetLang::Rust) => {
                format!("Option<{}>", inner.format_for(lang))
            }
            (Self::Option(inner), TargetLang::Zig) => format!("?{}", inner.format_for(lang)),
            (Self::Option(inner), TargetLang::CSharp) => format!("{}?", inner.format_for(lang)),
            (Self::Option(inner), _) => inner.format_for(lang),
            (Self::Result { ok, err }, TargetLang::Rust) => {
                format!("Result<{}, {}>", ok.format_for(lang), err.format_for(lang))
            }
            (Self::Result { ok, .. }, TargetLang::Go) => {
                format!("({}, error)", ok.format_for(lang))
            }
            (Self::Result { ok, .. }, TargetLang::Zig) => format!("!{}", ok.format_for(lang)),
            (Self::Result { ok, .. }, _) => ok.format_for(lang),
            (Self::Error, TargetLang::Go) => "error".to_owned(),
            (Self::Error, _) => "Error".to_owned(),
            (Self::Named(n), TargetLang::Rust) => n
                .strip_prefix("struct ")
                .or_else(|| n.strip_prefix("union "))
                .or_else(|| n.strip_prefix("enum "))
                .unwrap_or(n)
                .to_owned(),
            (Self::Named(n), _) => n.clone(),
            (Self::Unknown, TargetLang::Go | TargetLang::Nim) => "any".to_owned(),
            (Self::Unknown, TargetLang::Rust) => "usize".to_owned(),
            (Self::Unknown, TargetLang::CSharp) => "object".to_owned(),
            (Self::Unknown, TargetLang::DelphiPascal) => "Pointer".to_owned(),
            (Self::Unknown, TargetLang::Zig) => "usize".to_owned(),
            (Self::Unknown, TargetLang::Dlang) => "size_t".to_owned(),
            (Self::Unknown, TargetLang::Ocaml) => "'a".to_owned(),
            (Self::Unknown, TargetLang::Haskell) => "a".to_owned(),
            (Self::Unknown, TargetLang::Fortran) => "integer(kind=8)".to_owned(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TypedLangSignature {
    pub name: String,
    pub receiver: Option<(String, String, bool)>,
    pub params: Vec<(String, LangType)>,
    pub returns: Vec<LangType>,
}

impl TypedLangSignature {
    pub fn simple(name: String) -> Self {
        Self {
            name,
            receiver: None,
            params: Vec::new(),
            returns: Vec::new(),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct TypeCatalog {
    /// struct_name -> byte_offset -> (field_name, field_type)
    pub struct_fields: BTreeMap<String, BTreeMap<u64, (String, LangType)>>,
    /// vtable / type VA -> class or struct name
    pub type_by_va: BTreeMap<u64, String>,
    /// function VA -> resolved signature override
    pub func_by_va: BTreeMap<u64, TypedLangSignature>,
    /// string literal VA -> decoded UTF-8 text
    pub string_by_va: BTreeMap<u64, String>,
}

const CRT_BOILERPLATE_NAMES: &[&str] = &[
    "_CRT_INIT",
    "__tmainCRTStartup",
    "WinMainCRTStartup",
    "mainCRTStartup",
    "_pei386_runtime_relocator",
    "__security_check_cookie",
    "__security_init_cookie",
    "frame_dummy",
    "register_tm_clones",
    "deregister_tm_clones",
    "atexit",
    "rust_eh_personality",
    "_Unwind_Resume",
    "__register_frame_info",
    "__deregister_frame_info",
];

const CRT_BOILERPLATE_PREFIXES: &[&str] = &[
    "__scrt_",
    "mingw_",
    "__mingw_",
    "__chkstk",
    "___chkstk",
    "_RTC_",
    "__do_global_",
    "__gcc_",
    "__imp_",
    "__report_",
    "__C_specific_handler",
    "__GSHandlerCheck",
];

pub fn is_crt_or_import_name(raw_name: &str) -> bool {
    let trimmed = raw_name.trim();
    if trimmed.is_empty() {
        return false;
    }
    if CRT_BOILERPLATE_NAMES.contains(&trimmed) {
        return true;
    }
    CRT_BOILERPLATE_PREFIXES
        .iter()
        .any(|p| trimmed.starts_with(p))
}

/// Returns `true` when a function is a PE IAT thunk, ELF PLT stub, or CRT boilerplate.
pub fn is_import_or_crt_thunk(
    graph: Option<&FunctionGraph>,
    pe_imports: Option<&PeImportIndex>,
    section_name: Option<&str>,
    raw_name: &str,
) -> bool {
    if is_crt_or_import_name(raw_name) {
        return true;
    }
    if let Some(sec) = section_name
        && matches!(sec, ".plt" | ".plt.sec" | ".plt.got" | ".idata")
    {
        return true;
    }
    if let Some(imp) = pe_imports {
        let base = raw_name.strip_prefix("j_").unwrap_or(raw_name);
        if imp.values().any(|e| {
            e.name
                .as_ref()
                .is_some_and(|n| n.text == base || n.text == raw_name)
        }) {
            return true;
        }
    }
    if let Some(g) = graph
        && g.blocks.len() == 1
        && g.blocks[0].instructions.len() <= 2
    {
        let insns = &g.blocks[0].instructions;
        if let Some(last) = insns.last()
            && (last.flow == "indirect_jump" || last.text.trim_start().starts_with("jmp"))
            && last.text.contains("rip")
            && insns.len() == 1
        {
            return true;
        }
    }
    false
}

/// Detect whether rendered C pseudocode text is purely a 1-line external import tail-call stub.
pub fn is_rendered_import_stub(c_text: &str, raw_name: &str) -> bool {
    if is_crt_or_import_name(raw_name) {
        return true;
    }
    let body_lines: Vec<&str> = c_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .collect();
    // Typical IAT stub:
    //   u64 sub_14009fbc0(LPCWSTR rcx) {
    //       return lstrlenW(rcx); /* tail call */;
    //   }
    if body_lines.len() == 3
        && body_lines[0].ends_with('{')
        && body_lines[1].starts_with("return ")
        && body_lines[1].contains("/* tail call */")
        && body_lines[2] == "}"
    {
        return true;
    }
    if body_lines.len() == 3
        && body_lines[0].ends_with('{')
        && body_lines[1].starts_with("/* indirect")
        && body_lines[2] == "}"
    {
        return true;
    }
    false
}

/// Strip outer C function header (`<ret> <name>(<params>) { ... }`) and recover
/// typed parameters & return type so no nested C header appears inside native output.
pub fn unwrap_c_pseudocode(
    c_text: &str,
    lang: TargetLang,
) -> (Vec<(String, LangType)>, Option<LangType>, Vec<String>) {
    let lines: Vec<&str> = c_text.lines().collect();
    let mut header_idx = None;
    let mut params = Vec::new();
    let mut ret_ty = None;

    let mut leading_decls = Vec::new();
    let mut in_decl_block = false;
    let mut brace_depth: i32 = 0;

    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if in_decl_block {
            leading_decls.push((*line).to_owned());
            for ch in t.chars() {
                if ch == '{' {
                    brace_depth += 1;
                } else if ch == '}' {
                    brace_depth -= 1;
                }
            }
            if brace_depth <= 0 && t.ends_with(';') {
                in_decl_block = false;
                brace_depth = 0;
            }
            continue;
        }
        if t.is_empty() || t.starts_with("//") {
            continue;
        }
        // Skip leading local `struct`/`union`/`enum`/`typedef` declarations that precede
        // the real C function prototype (fixes nested `u64 sub_...() {` wrappers).
        if t.starts_with("struct ")
            || t.starts_with("union ")
            || t.starts_with("enum ")
            || t.starts_with("typedef ")
        {
            leading_decls.push((*line).to_owned());
            if t.contains('{') {
                for ch in t.chars() {
                    if ch == '{' {
                        brace_depth += 1;
                    } else if ch == '}' {
                        brace_depth -= 1;
                    }
                }
                if brace_depth > 0 || !t.ends_with(';') {
                    in_decl_block = true;
                } else {
                    brace_depth = 0;
                }
            } else if !t.ends_with(';') {
                in_decl_block = true;
            }
            continue;
        }
        if t.ends_with('{')
            && t.contains('(')
            && t.contains(')')
            && !t.starts_with("if ")
            && !t.starts_with("while ")
            && !t.starts_with("for ")
            && !t.starts_with("switch ")
        {
            if let Some(open_p) = t.find('(')
                && let Some(close_p) = t.rfind(')')
                && close_p > open_p
            {
                let before = t[..open_p].trim();
                let p_str = t[open_p + 1..close_p].trim();
                // Extract return type (everything before last whitespace/ident).
                if let Some((rt_raw, _fn_name)) = before.rsplit_once(' ') {
                    let rt_clean = rt_raw.trim().trim_end_matches('*');
                    let ptr_suffix = if rt_raw.trim().ends_with('*')
                        || before
                            .rsplit(' ')
                            .next()
                            .is_some_and(|w| w.starts_with('*'))
                    {
                        "*"
                    } else {
                        ""
                    };
                    let parsed_rt = LangType::from_c_type(&format!("{rt_clean}{ptr_suffix}"), lang);
                    if parsed_rt != LangType::Unit {
                        ret_ty = Some(parsed_rt);
                    }
                }
                if !p_str.is_empty() && p_str != "void" {
                    for (pi, part) in p_str.split(',').enumerate() {
                        let p_trim = part.trim();
                        if p_trim.is_empty() || p_trim == "..." {
                            continue;
                        }
                        if let Some((ty_part, nm_part)) = p_trim.rsplit_once(' ') {
                            let clean_nm = nm_part.trim_start_matches('*').trim();
                            let star = if nm_part.starts_with('*') { "*" } else { "" };
                            let ty =
                                LangType::from_c_type(&format!("{}{star}", ty_part.trim()), lang);
                            let final_nm = if clean_nm.is_empty() {
                                format!("arg{pi}")
                            } else {
                                clean_nm.to_owned()
                            };
                            params.push((final_nm, ty));
                        } else {
                            params.push((format!("arg{pi}"), LangType::from_c_type(p_trim, lang)));
                        }
                    }
                }
                header_idx = Some(idx);
            }
        }
        break;
    }

    let mut body = Vec::new();
    let mut skip_trailing_close = false;
    let start = if let Some(hi) = header_idx {
        skip_trailing_close = true;
        // Preserve leading local struct/enum declarations as comments/items before body.
        for decl in leading_decls {
            body.push(format!("// {decl}"));
        }
        hi + 1
    } else {
        0
    };
    for line in &lines[start..] {
        let t = line.trim();
        // Skip emitter provenance meta-comments that add clutter for human readers.
        if t.starts_with("// assumes:") || t.starts_with("// name:") {
            continue;
        }
        body.push((*line).to_owned());
    }
    if skip_trailing_close {
        while body.last().is_some_and(|l| l.trim().is_empty()) {
            body.pop();
        }
        if body.last().is_some_and(|l| l.trim() == "}") {
            body.pop();
        }
    }
    // Trim common leading indentation.
    let min_indent = body
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    let dedented = body
        .into_iter()
        .map(|l| {
            if l.len() >= min_indent && !l.trim().is_empty() {
                l[min_indent..].to_owned()
            } else {
                l.trim_start().to_owned()
            }
        })
        .collect();
    (params, ret_ty, dedented)
}

/// Apply `TypeCatalog` field-offset and string-literal substitutions to one statement line.
pub fn apply_catalog_substitutions(
    line: &str,
    receiver_type: Option<&str>,
    receiver_name: &str,
    catalog: &TypeCatalog,
) -> String {
    let mut out = line.to_owned();
    // Replace known string literal VAs (`0x140012340` -> `"hello"`).
    if !catalog.string_by_va.is_empty() && out.contains("0x") {
        let mut cursor = 0usize;
        while let Some(rel) = out[cursor..].find("0x") {
            let at = cursor + rel;
            let hex: String = out[at + 2..]
                .chars()
                .take_while(|c| c.is_ascii_hexdigit())
                .collect();
            if hex.len() >= 4
                && let Ok(va) = u64::from_str_radix(&hex, 16)
                && let Some(lit) = catalog.string_by_va.get(&va)
            {
                let escaped = lit
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n")
                    .replace('\r', "\\r");
                let rep = format!("\"{escaped}\"");
                let end = at + 2 + hex.len();
                out.replace_range(at..end, &rep);
                cursor = at + rep.len();
                continue;
            }
            cursor = at + 2 + hex.len().max(1);
        }
    }
    // Replace `*(base + 0xOFF)` -> `self.field_name` when `receiver_type` has offset metadata.
    if let Some(rt) = receiver_type
        && let Some(fields) = catalog.struct_fields.get(rt)
    {
        for (&off, (fname, _)) in fields {
            let pat_hex = format!(" + 0x{off:x})");
            let pat_dec = format!(" + {off})");
            if out.contains(&pat_hex) {
                for base in [
                    receiver_name,
                    "rcx",
                    "rax",
                    "rdi",
                    "x0",
                    "this",
                    "self",
                    "Self",
                ] {
                    let full = format!("*({base}{pat_hex}");
                    if out.contains(&full) {
                        out = out.replace(&full, &format!("{receiver_name}.{fname}"));
                    }
                    let cast_pat = format!("*)({base}{pat_hex}");
                    if let Some(cp) = out.find(&cast_pat)
                        && let Some(open) = out[..cp].rfind("*(")
                    {
                        out.replace_range(
                            open..cp + cast_pat.len(),
                            &format!("{receiver_name}.{fname}"),
                        );
                    }
                }
            } else if off > 0 && out.contains(&pat_dec) {
                for base in [
                    receiver_name,
                    "rcx",
                    "rax",
                    "rdi",
                    "x0",
                    "this",
                    "self",
                    "Self",
                ] {
                    let full = format!("*({base}{pat_dec}");
                    if out.contains(&full) {
                        out = out.replace(&full, &format!("{receiver_name}.{fname}"));
                    }
                }
            }
        }
    }
    out
}

/// Format a typed signature + indented body directly from a `pipeline::Output`
/// (preferred path) using `FunctionSummary` parameter/return facts.
pub fn emit_from_pipeline_output(
    output: &pipeline::Output,
    types: &TypeCatalog,
    sig: &TypedLangSignature,
    dialect: TargetLang,
) -> String {
    let mut resolved = sig.clone();
    if let Some(emitted) = output.emitted.as_deref() {
        if resolved.params.is_empty() {
            for p in &emitted.summary.params {
                resolved.params.push((p.name.clone(), LangType::Unknown));
            }
        }
        if resolved.returns.is_empty()
            && matches!(emitted.summary.returns, Returns::Value | Returns::Sometimes)
        {
            resolved.returns.push(LangType::Unknown);
        }
    }
    let pseudo = output
        .decompilation
        .lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let (parsed_params, parsed_ret, body) = unwrap_c_pseudocode(&pseudo, dialect);
    if resolved.params.is_empty() {
        resolved.params = parsed_params;
    }
    if resolved.returns.is_empty()
        && let Some(rt) = parsed_ret
    {
        resolved.returns.push(rt);
    }
    let recv_ty = resolved.receiver.as_ref().map(|(_, t, _)| t.as_str());
    let recv_nm = resolved
        .receiver
        .as_ref()
        .map(|(n, _, _)| n.as_str())
        .unwrap_or("self");
    let mut out = String::new();
    let _ = writeln!(out, "{}", format_signature(&resolved, dialect));
    for ln in body {
        let sub = apply_catalog_substitutions(&ln, recv_ty, recv_nm, types);
        let _ = writeln!(out, "    {sub}");
    }
    match dialect {
        TargetLang::Go
        | TargetLang::Rust
        | TargetLang::CSharp
        | TargetLang::Zig
        | TargetLang::Dlang => {
            out.push('}');
        }
        TargetLang::DelphiPascal => out.push_str("end;"),
        TargetLang::Fortran => out.push_str("end function"),
        TargetLang::Nim | TargetLang::Ocaml | TargetLang::Haskell => {}
    }
    out
}

pub fn format_signature(sig: &TypedLangSignature, lang: TargetLang) -> String {
    let params_fmt = |sep: &str, f: &dyn Fn(&str, &LangType) -> String| -> String {
        sig.params
            .iter()
            .map(|(n, t)| f(n, t))
            .collect::<Vec<_>>()
            .join(sep)
    };
    match lang {
        TargetLang::Go => {
            let p = params_fmt(", ", &|n, t| format!("{n} {}", t.format_for(lang)));
            let ret = match sig.returns.len() {
                0 => String::new(),
                1 => {
                    let s = sig.returns[0].format_for(lang);
                    if s.is_empty() {
                        String::new()
                    } else {
                        format!(" {s}")
                    }
                }
                _ => format!(
                    " ({})",
                    sig.returns
                        .iter()
                        .map(|t| t.format_for(lang))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            };
            if let Some((rn, rt, is_ptr)) = &sig.receiver {
                let star = if *is_ptr { "*" } else { "" };
                format!("func ({rn} {star}{rt}) {}({p}){ret} {{", sig.name)
            } else {
                format!("func {}({p}){ret} {{", sig.name)
            }
        }
        TargetLang::Rust => {
            let mut p_parts = Vec::new();
            if let Some((_, _, is_ptr)) = &sig.receiver {
                p_parts.push(if *is_ptr {
                    "&mut self".to_owned()
                } else {
                    "&self".to_owned()
                });
            }
            for (n, t) in &sig.params {
                p_parts.push(format!("{n}: {}", t.format_for(lang)));
            }
            let ret = sig
                .returns
                .first()
                .filter(|t| **t != LangType::Unit)
                .map(|t| format!(" -> {}", t.format_for(lang)))
                .unwrap_or_default();
            format!("pub fn {}({}){ret} {{", sig.name, p_parts.join(", "))
        }
        TargetLang::CSharp => {
            let p = params_fmt(", ", &|n, t| format!("{} {n}", t.format_for(lang)));
            let ret = sig
                .returns
                .first()
                .map(|t| t.format_for(lang))
                .unwrap_or_else(|| "void".to_owned());
            format!("public {ret} {}({p}) {{", sig.name)
        }
        TargetLang::DelphiPascal => {
            let p = params_fmt("; ", &|n, t| format!("{n}: {}", t.format_for(lang)));
            if let Some(rt) = sig.returns.first().filter(|t| **t != LangType::Unit) {
                format!(
                    "function {}({p}): {};\nbegin",
                    sig.name,
                    rt.format_for(lang)
                )
            } else {
                format!("procedure {}({p});\nbegin", sig.name)
            }
        }
        TargetLang::Zig => {
            let p = params_fmt(", ", &|n, t| format!("{n}: {}", t.format_for(lang)));
            let ret = sig
                .returns
                .first()
                .map(|t| t.format_for(lang))
                .unwrap_or_else(|| "void".to_owned());
            format!("pub fn {}({p}) {ret} {{", sig.name)
        }
        TargetLang::Nim => {
            let p = params_fmt(", ", &|n, t| format!("{n}: {}", t.format_for(lang)));
            let ret = sig
                .returns
                .first()
                .filter(|t| **t != LangType::Unit)
                .map(|t| format!(": {}", t.format_for(lang)))
                .unwrap_or_default();
            format!("proc {}*({p}){ret} =", sig.name)
        }
        TargetLang::Dlang => {
            let p = params_fmt(", ", &|n, t| format!("{} {n}", t.format_for(lang)));
            let ret = sig
                .returns
                .first()
                .map(|t| t.format_for(lang))
                .unwrap_or_else(|| "void".to_owned());
            format!("{ret} {}({p}) {{", sig.name)
        }
        TargetLang::Ocaml => {
            let p = if sig.params.is_empty() {
                "()".to_owned()
            } else {
                params_fmt(" ", &|n, t| format!("({n} : {})", t.format_for(lang)))
            };
            format!("let {} {p} =", sig.name)
        }
        TargetLang::Haskell => {
            let p = params_fmt(" ", &|n, _| n.to_owned());
            if p.is_empty() {
                format!("{} =", sig.name)
            } else {
                format!("{} {p} =", sig.name)
            }
        }
        TargetLang::Fortran => {
            let p = params_fmt(", ", &|n, _| n.to_owned());
            format!("subroutine {}({p})", sig.name)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwrap_c_header_and_catalog_substitution_remove_nested_sub() {
        let c_text = "// assumes: microsoft_x64 at 1 call\n// name: demo\nu64 sub_140001000(u64 rcx, u32 edx) {\n    return *(rcx + 0x18) + edx;\n}\n";
        let (params, ret, body) = unwrap_c_pseudocode(c_text, TargetLang::Rust);
        assert_eq!(params.len(), 2);
        assert_eq!(params[0].0, "rcx");
        assert_eq!(
            ret,
            Some(LangType::Int {
                bits: 64,
                signed: false
            })
        );
        assert!(
            !body.iter().any(|l| l.contains("sub_140001000")),
            "{body:?}"
        );

        let mut cat = TypeCatalog::default();
        cat.struct_fields
            .entry("Player".to_owned())
            .or_default()
            .insert(
                0x18,
                (
                    "hp".to_owned(),
                    LangType::Int {
                        bits: 32,
                        signed: true,
                    },
                ),
            );
        cat.string_by_va.insert(0x140012000, "ready".to_owned());
        let rewritten = apply_catalog_substitutions(
            "log(0x140012000, *(rcx + 0x18));",
            Some("Player"),
            "self",
            &cat,
        );
        assert_eq!(rewritten, "log(\"ready\", self.hp);");
    }

    #[test]
    fn filters_crt_and_import_stubs_cleanly() {
        assert!(is_crt_or_import_name("__scrt_common_main_seh"));
        assert!(is_crt_or_import_name("__security_check_cookie"));
        assert!(is_rendered_import_stub(
            "u64 sub_14009fbc0(LPCWSTR rcx) {\n    return lstrlenW(rcx); /* tail call */;\n}\n",
            "lstrlenW"
        ));
        assert!(!is_rendered_import_stub(
            "u64 sub_140001234(u64 rcx) {\n    u64 v1 = rcx + 1;\n    return v1 * 2;\n}\n",
            "app_compute"
        ));
    }

    #[test]
    fn unwrap_c_pseudocode_skips_leading_local_struct_before_outer_header() {
        let c_text = "struct s_140001010_1 {\n    u32 field_0;\n    u8 pad_4[0x14];\n};\nu64 sub_140001010(u64 rcx) {\n    return rcx + 1;\n}\n";
        let (params, ret, body) = unwrap_c_pseudocode(c_text, TargetLang::Rust);
        assert_eq!(params.len(), 1);
        assert_eq!(params[0].0, "rcx");
        assert_eq!(
            ret,
            Some(LangType::Int {
                bits: 64,
                signed: false
            })
        );
        assert!(
            !body.iter().any(|l| l.contains("u64 sub_140001010")),
            "{body:?}"
        );
        assert!(
            body.iter().any(|l| l.contains("return rcx + 1;")),
            "{body:?}"
        );
    }
}

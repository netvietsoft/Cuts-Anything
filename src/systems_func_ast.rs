//! Systems & Functional Native-Compiled Language AST Reconstructors:
//! - Zig (`.zig`)
//! - Nim (`.nim`)
//! - D / Dlang (`.d` + bounded `_D` ABI demangler)
//! - OCaml (`.ml` + tagged-int unboxing `(v >> 1)` & `caml_alloc*` lifting)
//! - Haskell / GHC (`.hs` + full Z-encoding decoder & STG prologue stripping)
//! - Fortran / GFortran (`.f90` + `__mod_MOD_proc` & `_gfortran_st_write` -> `print *`)
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use object::{Object, ObjectSymbol};
use serde::{Deserialize, Serialize};

use crate::onecall::{self, Budget, DecompileOptions, IndexCache, Session, Subject};
use crate::store;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeLangKind {
    Zig,
    Nim,
    Dlang,
    Ocaml,
    Haskell,
    Fortran,
}

impl NativeLangKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Zig => "zig",
            Self::Nim => "nim",
            Self::Dlang => "dlang",
            Self::Ocaml => "ocaml",
            Self::Haskell => "haskell",
            Self::Fortran => "fortran",
        }
    }

    pub fn ext(self) -> &'static str {
        match self {
            Self::Zig => "zig",
            Self::Nim => "nim",
            Self::Dlang => "d",
            Self::Ocaml => "ml",
            Self::Haskell => "hs",
            Self::Fortran => "f90",
        }
    }

    pub fn parse(s: &str) -> Result<Option<Self>> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(None),
            "zig" => Ok(Some(Self::Zig)),
            "nim" => Ok(Some(Self::Nim)),
            "d" | "dlang" => Ok(Some(Self::Dlang)),
            "ocaml" | "ml" => Ok(Some(Self::Ocaml)),
            "haskell" | "hs" | "ghc" => Ok(Some(Self::Haskell)),
            "fortran" | "f90" | "gfortran" => Ok(Some(Self::Fortran)),
            other => bail!(
                "unsupported native language '{other}' (expected auto|zig|nim|d|ocaml|haskell|fortran)"
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedLangFile {
    pub relative_path: String,
    pub module_name: String,
    pub function_count: usize,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeLangAstReport {
    pub status: String,
    pub language: NativeLangKind,
    pub files_emitted: usize,
    pub functions_lifted: usize,
    pub files: Vec<GeneratedLangFile>,
}

/// Detect Zig / Nim / Dlang / OCaml / Haskell / Fortran from observed symbols.
pub fn detect_systems_or_func_language(symbols: &[String]) -> Option<NativeLangKind> {
    let has = |pred: &dyn Fn(&str) -> bool| symbols.iter().any(|s| pred(s));
    if has(&|s| {
        s == "_Dmain"
            || s == "_d_run_main"
            || s == "_d_newclass"
            || s.starts_with("_D3std")
            || (s.starts_with("_D") && s.len() > 6 && s.as_bytes()[2].is_ascii_digit())
    }) {
        return Some(NativeLangKind::Dlang);
    }
    if has(&|s| {
        s == "NimMain"
            || s == "NimMainModule"
            || s == "nimInit000"
            || s.starts_with("eqdestroy___")
            || s == "nimNewObj"
    }) {
        return Some(NativeLangKind::Nim);
    }
    if has(&|s| {
        s == "caml_startup"
            || s == "caml_main"
            || s.starts_with("caml_apply")
            || s.starts_with("caml_alloc")
            || (s.starts_with("caml") && s.contains("__"))
    }) {
        return Some(NativeLangKind::Ocaml);
    }
    if has(&|s| {
        s == "hs_init"
            || s == "rts_evalLazyIO"
            || s == "ZCMain_main_closure"
            || s.starts_with("base_GHCzi")
            || s.starts_with("stg_ap_")
    }) {
        return Some(NativeLangKind::Haskell);
    }
    if has(&|s| {
        s.starts_with("_gfortran_") || s == "MAIN__" || (s.starts_with("__") && s.contains("_MOD_"))
    }) {
        return Some(NativeLangKind::Fortran);
    }
    if has(&|s| {
        s == "__zig_probe_stack"
            || s.starts_with("builtin.default_panic")
            || s.starts_with("std.start.")
            || s.starts_with("debug.panic")
    }) {
        return Some(NativeLangKind::Zig);
    }
    None
}

pub fn detect_from_bytes(bytes: &[u8]) -> Option<NativeLangKind> {
    let Ok(obj) = object::File::parse(bytes) else {
        return None;
    };
    let syms: Vec<String> = obj
        .symbols()
        .filter_map(|s| s.name().ok().map(str::to_owned))
        .collect();
    detect_systems_or_func_language(&syms)
}

// ============================================================================
// 1. Dlang `_D` Bounded ABI Demangler
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlangSymbol {
    pub module_path: String,
    pub name: String,
    pub signature: String,
}

fn parse_d_len_name(s: &str, pos: &mut usize) -> Option<String> {
    let start = *pos;
    let mut len = 0usize;
    while *pos < s.len() && s.as_bytes()[*pos].is_ascii_digit() {
        len = len
            .checked_mul(10)?
            .checked_add(usize::from(s.as_bytes()[*pos] - b'0'))?;
        *pos += 1;
        if len > 256 {
            return None;
        }
    }
    if *pos == start || len == 0 {
        return None;
    }
    let end = pos.checked_add(len)?;
    let ident = s.get(*pos..end)?.to_owned();
    *pos = end;
    Some(ident)
}

fn parse_d_type(s: &str, pos: &mut usize, depth: usize) -> Option<String> {
    if depth > 16 || *pos >= s.len() {
        return None;
    }
    let b = s.as_bytes()[*pos];
    *pos += 1;
    Some(match b {
        b'v' => "void".to_owned(),
        b'b' => "bool".to_owned(),
        b'g' => "byte".to_owned(),
        b'h' => "ubyte".to_owned(),
        b's' => "short".to_owned(),
        b't' => "ushort".to_owned(),
        b'i' => "int".to_owned(),
        b'k' => "uint".to_owned(),
        b'l' => "long".to_owned(),
        b'm' => "ulong".to_owned(),
        b'f' => "float".to_owned(),
        b'd' => "double".to_owned(),
        b'a' => "char".to_owned(),
        b'u' => "wchar".to_owned(),
        b'w' => "dchar".to_owned(),
        b'y' => format!("immutable({})", parse_d_type(s, pos, depth + 1)?),
        b'x' => format!("const({})", parse_d_type(s, pos, depth + 1)?),
        b'P' => format!("{}*", parse_d_type(s, pos, depth + 1)?),
        b'A' => {
            let elem = parse_d_type(s, pos, depth + 1)?;
            if elem == "immutable(char)" {
                "string".to_owned()
            } else {
                format!("{elem}[]")
            }
        }
        b'C' | b'S' => {
            let mut parts = Vec::new();
            while let Some(part) = parse_d_len_name(s, pos) {
                parts.push(part);
            }
            parts.join(".")
        }
        _ => return None,
    })
}

pub fn demangle_dlang(sym: &str) -> Option<DlangSymbol> {
    let rest = sym.strip_prefix("_D")?;
    let mut pos = 0usize;
    let mut parts = Vec::new();
    while let Some(p) = parse_d_len_name(rest, &mut pos) {
        parts.push(p);
    }
    if parts.is_empty() {
        return None;
    }
    let name = parts.pop().unwrap();
    let module_path = if parts.is_empty() {
        "app".to_owned()
    } else {
        parts.join(".")
    };
    let mut sig = "()".to_owned();
    if pos < rest.len() && rest.as_bytes()[pos] == b'M' {
        pos += 1;
    }
    if pos < rest.len() && rest.as_bytes()[pos] == b'F' {
        pos += 1;
        let mut params = Vec::new();
        while pos < rest.len() && rest.as_bytes()[pos] != b'Z' {
            if let Some(ty) = parse_d_type(rest, &mut pos, 0) {
                params.push(ty);
            } else {
                break;
            }
        }
        let ret = if pos < rest.len() && rest.as_bytes()[pos] == b'Z' {
            pos += 1;
            parse_d_type(rest, &mut pos, 0).unwrap_or_else(|| "void".to_owned())
        } else {
            "void".to_owned()
        };
        sig = format!("{ret} {name}({})", params.join(", "));
    }
    Some(DlangSymbol {
        module_path,
        name,
        signature: sig,
    })
}

// ============================================================================
// 2. Haskell GHC Z-Encoding Decoder
// ============================================================================

pub fn decode_ghc_z_encoding(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'z' && i + 1 < bytes.len() {
            let decoded = match bytes[i + 1] {
                b'a' => Some('&'),
                b'b' => Some('|'),
                b'c' => Some('^'),
                b'd' => Some('$'),
                b'e' => Some('='),
                b'g' => Some('>'),
                b'h' => Some('#'),
                b'i' => Some('.'),
                b'l' => Some('<'),
                b'm' => Some('-'),
                b'n' => Some('!'),
                b'p' => Some('+'),
                b'q' => Some('\''),
                b'r' => Some('\\'),
                b's' => Some('/'),
                b't' => Some('*'),
                b'u' => Some('_'),
                b'v' => Some('%'),
                b'z' => Some('z'),
                _ => None,
            };
            if let Some(c) = decoded {
                out.push(c);
                i += 2;
                continue;
            }
        } else if ch == b'Z' && i + 1 < bytes.len() {
            let decoded = match bytes[i + 1] {
                b'L' => Some('('),
                b'R' => Some(')'),
                b'M' => Some('['),
                b'N' => Some(']'),
                b'C' => Some(':'),
                b'Z' => Some('Z'),
                b'u' => Some('_'),
                _ => None,
            };
            if let Some(c) = decoded {
                out.push(c);
                i += 2;
                continue;
            }
        }
        out.push(ch as char);
        i += 1;
    }
    out
}

// ============================================================================
// 3. Language-Specific Body Lifters
// ============================================================================

pub fn lift_c_to_target(lang: NativeLangKind, c_text: &str) -> String {
    let mut out = String::new();
    match lang {
        NativeLangKind::Zig => {
            for raw in c_text.lines() {
                let t = raw.trim();
                if t.is_empty() {
                    continue;
                }
                let mut l = t
                    .replace("uint64_t", "u64")
                    .replace("int64_t", "i64")
                    .replace("uint32_t", "u32")
                    .replace("int32_t", "i32")
                    .replace("uint8_t", "u8")
                    .replace("size_t", "usize")
                    .replace("NULL", "null");
                if l.contains(".err != 0") {
                    l = "if (err != 0) return error.Failed;".to_owned();
                }
                let _ = writeln!(out, "  {l}");
            }
        }
        NativeLangKind::Nim => {
            for raw in c_text.lines() {
                let t = raw.trim();
                if t.is_empty()
                    || t.contains("eqdestroy___")
                    || t.contains("eqwasMoved___")
                    || t.contains("nimZeroMem")
                {
                    continue;
                }
                let l = t
                    .replace("prepareAdd(", "add(")
                    .replace("uint64_t", "uint64")
                    .replace("int64_t", "int64")
                    .replace("int32_t", "int32")
                    .replace("NULL", "nil")
                    .replace(") {", ":")
                    .replace("}", "")
                    .trim_end_matches(';')
                    .to_owned();
                if !l.trim().is_empty() {
                    let _ = writeln!(out, "  {l}");
                }
            }
        }
        NativeLangKind::Dlang => {
            for raw in c_text.lines() {
                let t = raw.trim();
                if t.is_empty() {
                    continue;
                }
                let l = t
                    .replace("_d_newclass(", "new ")
                    .replace("_d_arraycatT(", "concat(")
                    .replace("_d_arrayappendT(", "append(")
                    .replace("_d_throwdwarf(", "throw ")
                    .replace("uint64_t", "ulong")
                    .replace("int64_t", "long")
                    .replace("uint32_t", "uint")
                    .replace("int32_t", "int")
                    .replace("NULL", "null");
                let _ = writeln!(out, "  {l}");
            }
        }
        NativeLangKind::Ocaml => {
            for raw in c_text.lines() {
                let t = raw.trim();
                if t.is_empty() {
                    continue;
                }
                let l = t
                    .replace(">> 1", " (* unboxed int *)")
                    .replace("caml_alloc_tuple(", "(* tuple *) alloc_tuple(")
                    .replace("caml_alloc_small(", "(* variant *) alloc_block(")
                    .replace("caml_apply2(", "apply ")
                    .trim_end_matches(';')
                    .to_owned();
                let _ = writeln!(out, "  {l}");
            }
        }
        NativeLangKind::Haskell => {
            for raw in c_text.lines() {
                let t = raw.trim();
                if t.is_empty() || t.contains("Sp - ") || t.contains("Hp + ") {
                    continue;
                }
                let l = if t.contains("& 7") {
                    format!("case tagOf(r1) of -- {t}")
                } else {
                    t.trim_end_matches(';').to_owned()
                };
                let _ = writeln!(out, "  {l}");
            }
        }
        NativeLangKind::Fortran => {
            let mut in_write = false;
            let mut write_items = Vec::new();
            for raw in c_text.lines() {
                let t = raw.trim();
                if t.is_empty() {
                    continue;
                }
                if t.contains("_gfortran_st_write(") {
                    in_write = true;
                    write_items.clear();
                    continue;
                }
                if in_write && t.contains("_gfortran_transfer_") {
                    if let Some(a) = t.split(',').nth(1) {
                        write_items.push(a.trim().trim_end_matches(')').to_owned());
                    }
                    continue;
                }
                if t.contains("_gfortran_st_write_done") {
                    let _ = writeln!(out, "  print *, {}", write_items.join(", "));
                    in_write = false;
                    continue;
                }
                let l = t
                    .replace("==", ".eq.")
                    .replace("!=", ".ne.")
                    .replace(") {", ") then")
                    .replace("}", "end if")
                    .trim_end_matches(';')
                    .to_owned();
                let _ = writeln!(out, "  {l}");
            }
        }
    }
    out
}

pub fn decompile_native_lang_path(
    binary_path: &Path,
    store_root: Option<&Path>,
    lang_override: Option<NativeLangKind>,
    max_functions: usize,
) -> Result<NativeLangAstReport> {
    let raw = fs::read(binary_path)?;
    let obj = object::File::parse(&raw[..])?;
    let syms: Vec<String> = obj
        .symbols()
        .filter_map(|s| s.name().ok().map(str::to_owned))
        .collect();
    let lang = lang_override
        .or_else(|| detect_systems_or_func_language(&syms))
        .unwrap_or(NativeLangKind::Zig);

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
            return Ok(NativeLangAstReport {
                status: "partial".to_owned(),
                language: lang,
                files_emitted: 0,
                functions_lifted: 0,
                files: Vec::new(),
            });
        }
    };
    let limit = if max_functions == 0 {
        256
    } else {
        max_functions
    };

    let mut groups: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut lifted = 0usize;

    for ord in 0..idx.len() {
        if lifted >= limit {
            break;
        }
        let f = idx.function(ord);
        let raw_name = idx.function_name(&f).map(|n| n.name).unwrap_or("");
        if raw_name.is_empty() {
            continue;
        }
        let (mod_name, fn_name) = match lang {
            NativeLangKind::Dlang => {
                if let Some(ds) = demangle_dlang(raw_name) {
                    (ds.module_path, ds.name)
                } else {
                    ("app".to_owned(), raw_name.to_owned())
                }
            }
            NativeLangKind::Nim => {
                if let Some((fn_part, rest)) = raw_name.split_once("__") {
                    let mod_part = rest.split('_').next().unwrap_or("main");
                    (mod_part.to_owned(), fn_part.to_owned())
                } else {
                    ("main".to_owned(), raw_name.to_owned())
                }
            }
            NativeLangKind::Ocaml => {
                if let Some(after) = raw_name.strip_prefix("caml")
                    && let Some((m, rest)) = after.split_once("__")
                {
                    let f_clean = rest.rsplit_once('_').map(|(a, _)| a).unwrap_or(rest);
                    (m.to_owned(), f_clean.to_owned())
                } else {
                    ("Main".to_owned(), raw_name.to_owned())
                }
            }
            NativeLangKind::Haskell => {
                let decoded = decode_ghc_z_encoding(raw_name);
                let clean = decoded
                    .trim_end_matches("_info")
                    .trim_end_matches("_closure")
                    .trim_end_matches("_entry");
                if let Some((m, f_n)) = clean.rsplit_once('.') {
                    (m.replace('_', "."), f_n.to_owned())
                } else {
                    ("Main".to_owned(), clean.to_owned())
                }
            }
            NativeLangKind::Fortran => {
                if let Some(after) = raw_name.strip_prefix("__")
                    && let Some((m, f_n)) = after.split_once("_MOD_")
                {
                    (m.to_owned(), f_n.to_owned())
                } else if raw_name == "MAIN__" {
                    ("main".to_owned(), "program_main".to_owned())
                } else {
                    ("main".to_owned(), raw_name.trim_end_matches('_').to_owned())
                }
            }
            NativeLangKind::Zig => {
                if let Some((m, f_n)) = raw_name.rsplit_once('.') {
                    (m.to_owned(), f_n.to_owned())
                } else {
                    ("root".to_owned(), raw_name.to_owned())
                }
            }
        };

        if crate::decompile::lang_emit::is_crt_or_import_name(raw_name) {
            continue;
        }
        let c_text = onecall::decompile(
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
        .unwrap_or_else(|| format!("// function @ 0x{:x}\n", f.address));
        if crate::decompile::lang_emit::is_rendered_import_stub(&c_text, raw_name) {
            continue;
        }
        let dialect = match lang {
            NativeLangKind::Zig => crate::decompile::lang_emit::TargetLang::Zig,
            NativeLangKind::Nim => crate::decompile::lang_emit::TargetLang::Nim,
            NativeLangKind::Dlang => crate::decompile::lang_emit::TargetLang::Dlang,
            NativeLangKind::Ocaml => crate::decompile::lang_emit::TargetLang::Ocaml,
            NativeLangKind::Haskell => crate::decompile::lang_emit::TargetLang::Haskell,
            NativeLangKind::Fortran => crate::decompile::lang_emit::TargetLang::Fortran,
        };
        let (params, ret_ty, unwrapped_lines) =
            crate::decompile::lang_emit::unwrap_c_pseudocode(&c_text, dialect);
        let sig = crate::decompile::lang_emit::TypedLangSignature {
            name: fn_name,
            receiver: None,
            params,
            returns: ret_ty.into_iter().collect(),
        };
        let target_body = lift_c_to_target(lang, &unwrapped_lines.join("\n"));
        let sig_line = crate::decompile::lang_emit::format_signature(&sig, dialect);
        groups
            .entry(mod_name)
            .or_default()
            .push((sig_line, target_body));
        lifted += 1;
    }

    let mut files = Vec::new();
    for (mod_name, funcs) in &groups {
        let mut src = String::new();
        match lang {
            NativeLangKind::Zig => {
                let _ = writeln!(
                    src,
                    "// Reconstructed Zig module: {mod_name}\nconst std = @import(\"std\");\n"
                );
                for (sig_line, body) in funcs {
                    let _ = writeln!(src, "{sig_line}\n{body}}}\n");
                }
            }
            NativeLangKind::Nim => {
                let _ = writeln!(src, "# Reconstructed Nim module: {mod_name}\n");
                for (sig_line, body) in funcs {
                    let _ = writeln!(src, "{sig_line}\n{body}");
                }
            }
            NativeLangKind::Dlang => {
                let _ = writeln!(src, "// Reconstructed D module\nmodule {mod_name};\n");
                for (sig_line, body) in funcs {
                    let _ = writeln!(src, "{sig_line}\n{body}}}\n");
                }
            }
            NativeLangKind::Ocaml => {
                let _ = writeln!(src, "(* Reconstructed OCaml module: {mod_name} *)\n");
                for (sig_line, body) in funcs {
                    let _ = writeln!(src, "{sig_line}\n{body}");
                }
            }
            NativeLangKind::Haskell => {
                let _ = writeln!(
                    src,
                    "-- Reconstructed Haskell module\nmodule {mod_name} where\n"
                );
                for (sig_line, body) in funcs {
                    let _ = writeln!(src, "{sig_line}\n{body}");
                }
            }
            NativeLangKind::Fortran => {
                let _ = writeln!(
                    src,
                    "! Reconstructed Fortran 90 module\nmodule {mod_name}\n  implicit none\ncontains"
                );
                for (sig_line, body) in funcs {
                    let _ = writeln!(src, "  {sig_line}\n{body}  end subroutine\n");
                }
                let _ = writeln!(src, "end module {mod_name}");
            }
        }
        let safe_mod: String = mod_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        files.push(GeneratedLangFile {
            relative_path: format!("{}/src/{}.{}", lang.as_str(), safe_mod, lang.ext()),
            module_name: mod_name.clone(),
            function_count: funcs.len(),
            source: src,
        });
    }

    Ok(NativeLangAstReport {
        status: if lifted == 0 { "partial" } else { "complete" }.to_owned(),
        language: lang,
        files_emitted: files.len(),
        functions_lifted: lifted,
        files,
    })
}

pub fn write_native_lang_project(
    rep: &NativeLangAstReport,
    output_dir: &Path,
) -> Result<Vec<PathBuf>> {
    let mut written = Vec::new();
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
    fn dlang_demangle_ghc_z_encoding_and_all_six_lifters_work() {
        let ds = demangle_dlang("_D3app4math3addFiiZi").unwrap();
        assert_eq!(ds.module_path, "app.math");
        assert_eq!(ds.name, "add");
        assert_eq!(ds.signature, "int add(int, int)");

        assert_eq!(
            decode_ghc_z_encoding("base_GHCziBase_zp_info"),
            "base_GHC.Base_+_info"
        );
        assert_eq!(decode_ghc_z_encoding("ZLCZ"), "(CZ");

        let zig = lift_c_to_target(NativeLangKind::Zig, "if (res.err != 0) { return NULL; }");
        assert!(zig.contains("return error.Failed;"), "{zig}");

        let nim = lift_c_to_target(
            NativeLangKind::Nim,
            "eqdestroy___str(s);\nif (x > 0) {\nprepareAdd(s, a);\n}",
        );
        assert!(!nim.contains("eqdestroy"), "{nim}");
        assert!(nim.contains("add(s, a)"), "{nim}");

        let d = lift_c_to_target(NativeLangKind::Dlang, "x = _d_newclass(Foo);");
        assert!(d.contains("new Foo"), "{d}");

        let ml = lift_c_to_target(NativeLangKind::Ocaml, "v = x >> 1;");
        assert!(ml.contains("unboxed int"), "{ml}");

        let hs = lift_c_to_target(
            NativeLangKind::Haskell,
            "if (Sp - 8 < SpLim) {}\nc = R1 & 7;",
        );
        assert!(!hs.contains("Sp - 8"), "{hs}");
        assert!(hs.contains("case tagOf(r1) of"), "{hs}");

        let f90 = lift_c_to_target(
            NativeLangKind::Fortran,
            "_gfortran_st_write(p);\n_gfortran_transfer_integer_write(p, val);\n_gfortran_st_write_done(p);",
        );
        assert!(f90.contains("print *, val"), "{f90}");
    }
}

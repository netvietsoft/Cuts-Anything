//! Developer-grade Native C++ `.hpp` / `.cpp` AST recovery and class reconstructor.
//!
//! Combines `classes::model_for` (MSVC & Itanium RTTI + vtable recovery) with symbol
//! demangling (`itanium_symbol` and MSVC `@` scope recovery), infers `this` member
//! field offsets from decompiled native bodies, resolves base/derived `virtual` and
//! `override` vtable slots, normalizes verbose STL templates (`std::string`,
//! `std::vector`), applies `oss_resolver` policies, and renders Doxygen comments.

#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity)]

use crate::classes::{self, ClassModel, SlotTarget};
use crate::dev_polish::{self, ClassNode, DocStyle, LineageGraph, MethodDocContext, MethodSigNode};
use crate::image::Image;
use crate::onecall::{Budget, Session};
use crate::oss_resolver::{self, ItemDisposition, OssPolicy, OssResolutionReport};
use crate::reconstruct;
use crate::store;
use object::{Object, ObjectSymbol};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct CppDecompileOptions {
    pub max_functions: usize,
    pub class_filter: Option<String>,
    pub oss_policy: OssPolicy,
    pub oss_cache: Option<PathBuf>,
    pub normalize_stl: bool,
}

impl Default for CppDecompileOptions {
    fn default() -> Self {
        Self {
            max_functions: 128,
            class_filter: None,
            oss_policy: OssPolicy::Auto,
            oss_cache: None,
            normalize_stl: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveredCppField {
    pub offset: u64,
    pub c_type: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedCppFile {
    pub relative_path: String,
    pub class_name: String,
    #[serde(default)]
    pub disposition: ItemDisposition,
    pub method_count: usize,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CppAstReport {
    pub status: String,
    pub abi: String,
    pub classes_recovered: usize,
    pub fields_inferred: usize,
    pub vtable_overrides_resolved: usize,
    pub functions_lifted: usize,
    pub oss_functions_skipped: usize,
    pub headers: Vec<GeneratedCppFile>,
    pub sources: Vec<GeneratedCppFile>,
    pub oss_report: OssResolutionReport,
    pub lineage: LineageGraph,
}

#[derive(Debug, Clone)]
struct CppMethodWork {
    va: u64,
    name: String,
    params: Vec<String>,
    return_type: String,
    is_ctor: bool,
    is_dtor: bool,
    is_const: bool,
    vtable_slot: Option<usize>,
    body: String,
}

#[derive(Debug, Clone)]
struct CppClassWork {
    fqn: String,
    simple_name: String,
    bases: Vec<String>,
    vtable_va: Option<u64>,
    fields: BTreeMap<u64, RecoveredCppField>,
    methods: Vec<CppMethodWork>,
    disposition: ItemDisposition,
}

/// Collapse compiler-specific inline namespace & allocator boilerplate into clean STL types.
pub fn normalize_stl_types(text: &str) -> String {
    let mut s = text.to_owned();
    for pat in [
        "std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >",
        "std::__ndk1::basic_string<char,std::__ndk1::char_traits<char>,std::__ndk1::allocator<char>>",
        "std::__1::basic_string<char, std::__1::char_traits<char>, std::__1::allocator<char> >",
        "std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>>",
        "std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >",
        "std::basic_string<char,std::char_traits<char>,std::allocator<char> >",
    ] {
        s = s.replace(pat, "std::string");
    }
    for pat in [
        "std::__ndk1::basic_string_view<char, std::__ndk1::char_traits<char> >",
        "std::__1::basic_string_view<char, std::__1::char_traits<char> >",
        "std::basic_string_view<char,std::char_traits<char> >",
    ] {
        s = s.replace(pat, "std::string_view");
    }
    for pat in ["::__ndk1::", "::__1::", "::__cxx11::"] {
        s = s.replace(pat, "::");
    }
    s
}

fn sanitize_cpp_ident(raw: &str) -> String {
    let last = raw.rsplit("::").next().unwrap_or(raw);
    let mut out = String::with_capacity(last.len());
    for (i, ch) in last.chars().enumerate() {
        if i == 0 && ch.is_ascii_digit() {
            out.push('_');
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '~' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "member_fn".into()
    } else {
        out
    }
}

fn is_windows_reserved_stem(s: &str) -> bool {
    let upper = s.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.as_bytes()[3].is_ascii_digit()
            && upper.as_bytes()[3] != b'0')
}

fn file_stem_for_class(fqn: &str) -> String {
    const MAX_STEM_LEN: usize = 96;
    let mut clean: String = fqn
        .replace("::", "_")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() {
        return "GlobalClass".into();
    }
    if is_windows_reserved_stem(&clean) {
        clean.push_str("_cls");
    }
    if clean.len() > MAX_STEM_LEN {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in fqn.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let prefix = &clean[..79];
        format!("{prefix}_{h:016x}")
    } else {
        clean
    }
}

fn strip_leading_c_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("//") {
            if let Some(nl) = rest.find('\n') {
                s = &rest[nl + 1..];
                continue;
            }
            return "";
        }
        if let Some(rest) = s.strip_prefix("/*") {
            if let Some(end) = rest.find("*/") {
                s = &rest[end + 2..];
                continue;
            }
            return "";
        }
        return s;
    }
}

/// Split lifted C output into leading `struct`/`union` helper definitions and
/// the inner body of the target C function, preserving all internal braces.
fn extract_c_preamble_and_function_body(raw_c: &str) -> (Vec<(String, String)>, String) {
    let bytes = raw_c.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut in_string: Option<u8> = None;
    let mut escaped = false;

    let mut header_start = 0usize;
    let mut top_open = 0usize;
    let mut preamble_types: Vec<(String, String)> = Vec::new();
    let mut last_fn_inner: Option<(usize, usize)> = None;

    while i < len {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(q) = in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                in_string = None;
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < len {
            if bytes[i + 1] == b'/' {
                in_line_comment = true;
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'*' {
                in_block_comment = true;
                i += 2;
                continue;
            }
        }
        if b == b'"' || b == b'\'' {
            in_string = Some(b);
            i += 1;
            continue;
        }
        if b == b'{' {
            if depth == 0 {
                top_open = i;
            }
            depth += 1;
        } else if b == b'}' && depth > 0 {
            depth -= 1;
            if depth == 0 {
                let hdr = strip_leading_c_comments(&raw_c[header_start..top_open]);
                let is_type_decl = hdr.starts_with("struct ") || hdr.starts_with("union ");
                let mut after = i + 1;
                while after < len && bytes[after].is_ascii_whitespace() {
                    after += 1;
                }
                if is_type_decl && after < len && bytes[after] == b';' {
                    let decl_end = after + 1;
                    if let Some(tname) = hdr.split_whitespace().nth(1) {
                        let clean_name = sanitize_cpp_ident(tname);
                        let decl_text = raw_c[header_start..decl_end].trim().to_owned();
                        preamble_types.push((clean_name, decl_text));
                    }
                    header_start = decl_end;
                    i = decl_end;
                    continue;
                } else {
                    last_fn_inner = Some((top_open + 1, i));
                    header_start = i + 1;
                }
            }
        }
        i += 1;
    }

    let body = match last_fn_inner {
        Some((s, e)) => {
            let trimmed = raw_c[s..e].trim_matches(&['\r', '\n'][..]);
            if trimmed.trim().is_empty() {
                "    // (empty lifted body)".to_owned()
            } else {
                trimmed.to_owned()
            }
        }
        None => "    // (empty or unlifted body)".to_owned(),
    };
    (preamble_types, body)
}

/// Demangle both Itanium `_Z...` and MSVC `?method@Class@@...` member symbols cleanly.
fn parse_cpp_symbol(raw: &str) -> Option<(Option<String>, String, Vec<String>, bool, bool, bool)> {
    if raw.starts_with("_Z")
        && let Some(it) = classes::demangle::itanium_symbol(raw)
    {
        if it.special.is_some() {
            return None;
        }
        let is_ctor = matches!(
            it.structor,
            Some(classes::demangle::Structor::Constructor(_))
        );
        let is_dtor = matches!(
            it.structor,
            Some(classes::demangle::Structor::Destructor(_))
        );
        let method_name = it
            .qualified
            .rsplit("::")
            .next()
            .unwrap_or(&it.qualified)
            .to_owned();
        let params: Vec<String> = it
            .params
            .into_iter()
            .map(|p| normalize_stl_types(&p))
            .collect();
        let scope = it.scope.map(|s| normalize_stl_types(&s));
        return Some((scope, method_name, params, is_ctor, is_dtor, it.is_const));
    }

    // Minimal MSVC `?method@Class@Ns@@...` scope extraction
    if let Some(body) = raw.strip_prefix('?')
        && !body.starts_with('?')
        && let Some((before_at_at, tail)) = body.split_once("@@")
    {
        let mut parts: Vec<&str> = before_at_at.split('@').filter(|s| !s.is_empty()).collect();
        if parts.len() >= 2 {
            let mut mname = parts.remove(0).to_owned();
            let is_ctor = mname == "?0";
            let is_dtor = mname == "?1";
            if is_ctor {
                mname = parts.first().copied().unwrap_or("ctor").to_owned();
            } else if is_dtor {
                mname = format!("~{}", parts.first().copied().unwrap_or("dtor"));
            }
            parts.reverse();
            let scope = parts.join("::");
            let is_const = tail.contains("BA") || tail.contains("EB");
            return Some((Some(scope), mname, Vec::new(), is_ctor, is_dtor, is_const));
        } else if parts.len() == 1 {
            return Some((None, parts[0].to_owned(), Vec::new(), false, false, false));
        }
    }

    None
}

fn infer_type_from_cast_prefix(prefix: &str) -> &'static str {
    let low = prefix.to_ascii_lowercase();
    if low.contains("double") || low.contains("f64") {
        "double"
    } else if low.contains("float") || low.contains("f32") {
        "float"
    } else if low.contains("uint64") || low.contains("int64") || low.contains("size_t") {
        "uint64_t"
    } else if low.contains("uint16") || low.contains("int16") {
        "uint16_t"
    } else if low.contains("uint8") || low.contains("int8") || low.contains("char*") {
        "uint8_t"
    } else if low.contains("void*") || low.contains("**") {
        "void*"
    } else {
        "uint32_t"
    }
}

/// Scan a decompiled C body for `this` (`arg0`/`a1`/`param_1`) field offsets like `*(T*)(arg0 + 0x10)`
/// and rewrite raw arithmetic into readable `this->field_0x10` accesses.
pub fn recover_and_rewrite_this_fields(
    body: &str,
    fields: &mut BTreeMap<u64, RecoveredCppField>,
) -> String {
    let mut rewritten = body.to_owned();
    let aliases = ["arg0", "a1", "param_1", "this"];

    for alias in aliases {
        let mut cursor = 0usize;
        while let Some(rel) = rewritten[cursor..].find(alias) {
            let pos = cursor + rel;
            let after_alias = &rewritten[pos + alias.len()..];
            // Match optional `) + 0xNN` or ` + 0xNN`
            let trimmed = after_alias.trim_start_matches(')').trim_start();
            if let Some(plus_rest) = trimmed.strip_prefix('+') {
                let num_part = plus_rest.trim_start();
                let digits_len = num_part
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != 'x' && c != 'X')
                    .unwrap_or(num_part.len());
                let tok = &num_part[..digits_len];
                let parsed_off =
                    if let Some(h) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
                        u64::from_str_radix(h, 16).ok()
                    } else {
                        tok.parse::<u64>().ok()
                    };
                if let Some(off) = parsed_off
                    && off < 0x10_000
                {
                    let prefix_ctx = &rewritten[pos.saturating_sub(28)..pos];
                    let c_type = infer_type_from_cast_prefix(prefix_ctx).to_owned();
                    let fname = if off == 0 {
                        "vptr".to_owned()
                    } else {
                        format!("field_0x{off:x}")
                    };
                    fields.entry(off).or_insert_with(|| RecoveredCppField {
                        offset: off,
                        c_type,
                        name: fname.clone(),
                    });
                }
            }
            cursor = pos + alias.len();
        }
    }

    // Perform clean structural substitution `*(T*)((char*)arg0 + 0xNN)` -> `this->field_0xNN`
    for (&off, field) in fields.iter() {
        for alias in aliases {
            for hex_lit in [format!("0x{off:x}"), format!("0x{off:X}"), format!("{off}")] {
                for pat in [
                    format!("*(uint64_t*)((char*){alias} + {hex_lit})"),
                    format!("*(uint32_t*)((char*){alias} + {hex_lit})"),
                    format!("*(int32_t*)((char*){alias} + {hex_lit})"),
                    format!("*(int*)((char*){alias} + {hex_lit})"),
                    format!("*(float*)((char*){alias} + {hex_lit})"),
                    format!("*(double*)((char*){alias} + {hex_lit})"),
                    format!("*(uint8_t*)((char*){alias} + {hex_lit})"),
                    format!("*(uint64_t*)({alias} + {hex_lit})"),
                    format!("*(uint32_t*)({alias} + {hex_lit})"),
                    format!("*(int*)({alias} + {hex_lit})"),
                    format!("({alias} + {hex_lit})"),
                ] {
                    let target = if off == 0 {
                        "this->vptr".to_owned()
                    } else {
                        format!("this->{}", field.name)
                    };
                    if rewritten.contains(&pat) {
                        rewritten = rewritten.replace(&pat, &target);
                    }
                }
            }
        }
    }

    rewritten
}

fn collect_exported_or_symbol_names(path: &Path) -> Vec<String> {
    let mut syms = Vec::new();
    let Ok(bytes) = fs::read(path) else {
        return syms;
    };
    let Ok(obj) = object::File::parse(&*bytes) else {
        return syms;
    };
    for s in obj.symbols().chain(obj.dynamic_symbols()) {
        if let Ok(name) = s.name()
            && !name.is_empty()
            && syms.len() < 8192
        {
            syms.push(name.to_owned());
        }
    }
    if let Ok(exps) = obj.exports() {
        for e in exps.flatten() {
            if let object::NameOrOrdinal::Name(b) = e.name()
                && let Ok(name) = std::str::from_utf8(b)
                && !name.is_empty()
                && syms.len() < 8192
            {
                syms.push(name.to_owned());
            }
        }
    }
    syms
}

pub fn decompile_cpp_path(
    path: &Path,
    store_root: Option<&Path>,
    opts: &CppDecompileOptions,
) -> Result<CppAstReport, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let image =
        Image::open(path).map_err(|e| format!("failed to open {}: {e:#}", path.display()))?;
    let strings = oss_resolver::extract_ascii_strings_bounded(&bytes, 1024);
    let symbols = collect_exported_or_symbol_names(path);
    let oss_report = oss_resolver::detect_native_oss(
        &symbols,
        &strings,
        &[],
        opts.oss_policy,
        opts.oss_cache.as_deref(),
    );

    let temp_dir_guard;
    let active_store = if let Some(sr) = store_root {
        sr.to_path_buf()
    } else {
        temp_dir_guard = oss_resolver::create_scoped_temp_dir("cpp_ast")
            .map_err(|e| format!("tempdir error: {e}"))?;
        temp_dir_guard.path().to_path_buf()
    };

    let snap = store::snapshot_input(path, &active_store, store::default_max_input_bytes())
        .map_err(|e| format!("snapshot failed: {e:#}"))?;
    let binary_id = snap.binary_id.clone();
    let store_ref = &active_store;

    let open = || {
        let p = store::open_snapshot(store_ref, &binary_id)?;
        let opened = crate::lookup::open_image_in_store(store_ref, &binary_id)?;
        Ok((p, opened))
    };
    let mut session = Session::new(&active_store, &binary_id, &open);
    session.budget = Budget::unbounded();

    let mut model: Option<ClassModel> = None;
    for with_refs in [true, false] {
        if let Ok(Ok((_, m))) = classes::tools::prepared(&session, with_refs) {
            model = Some((*m).clone());
            break;
        }
    }

    let abi_label = match model.as_ref().map(|m| m.abi) {
        Some(classes::Abi::Msvc) => "msvc",
        Some(classes::Abi::Itanium) => "itanium",
        _ => "native",
    }
    .to_owned();

    let mut class_map: BTreeMap<String, CppClassWork> = BTreeMap::new();
    let mut assigned_vas: BTreeSet<u64> = BTreeSet::new();

    if let Some(ref cm) = model {
        for cls in &cm.classes {
            let fqn = normalize_stl_types(&cls.name);
            let bases: Vec<String> = cls
                .bases
                .iter()
                .filter(|b| b.direct)
                .map(|b| normalize_stl_types(&b.name))
                .collect();
            let vtable_va = cls
                .vtables
                .first()
                .and_then(|&vi| cm.vtables.get(vi))
                .map(|v| v.address);
            let mut slot_by_va = BTreeMap::new();
            for &vi in &cls.vtables {
                if let Some(vt) = cm.vtables.get(vi) {
                    for (slot, target) in vt.slots.iter().enumerate() {
                        if let &SlotTarget::Code(va) = target {
                            slot_by_va.entry(va).or_insert(slot);
                        }
                    }
                }
            }
            let entry = class_map
                .entry(fqn.clone())
                .or_insert_with(|| CppClassWork {
                    fqn: fqn.clone(),
                    simple_name: sanitize_cpp_ident(&fqn),
                    bases,
                    vtable_va,
                    fields: BTreeMap::new(),
                    methods: Vec::new(),
                    disposition: ItemDisposition::AppCode,
                });
            for &(va, _) in &cls.constructors {
                if va != 0 && assigned_vas.insert(va) {
                    entry.methods.push(CppMethodWork {
                        va,
                        name: entry.simple_name.clone(),
                        params: Vec::new(),
                        return_type: String::new(),
                        is_ctor: true,
                        is_dtor: false,
                        is_const: false,
                        vtable_slot: slot_by_va.get(&va).copied(),
                        body: String::new(),
                    });
                }
            }
            for &(va, _) in &cls.destructors {
                if va != 0 && assigned_vas.insert(va) {
                    entry.methods.push(CppMethodWork {
                        va,
                        name: format!("~{}", entry.simple_name),
                        params: Vec::new(),
                        return_type: String::new(),
                        is_ctor: false,
                        is_dtor: true,
                        is_const: false,
                        vtable_slot: slot_by_va.get(&va).copied(),
                        body: String::new(),
                    });
                }
            }
            for (va, mraw) in &cls.methods {
                if *va != 0 && assigned_vas.insert(*va) {
                    let parsed = parse_cpp_symbol(mraw);
                    let (mname, params, is_const) = match parsed {
                        Some((_, mn, ps, _, _, ic)) => (mn, ps, ic),
                        None => (sanitize_cpp_ident(mraw), Vec::new(), false),
                    };
                    entry.methods.push(CppMethodWork {
                        va: *va,
                        name: mname,
                        params,
                        return_type: "uint64_t".into(),
                        is_ctor: false,
                        is_dtor: false,
                        is_const,
                        vtable_slot: slot_by_va.get(va).copied(),
                        body: String::new(),
                    });
                }
            }
            // Any pure vtable slots without symbol names become `virtual slot_N`
            for &vi in &cls.vtables {
                if let Some(vt) = cm.vtables.get(vi) {
                    for (slot, target) in vt.slots.iter().enumerate() {
                        if let &SlotTarget::Code(va) = target
                            && va != 0
                            && assigned_vas.insert(va)
                        {
                            entry.methods.push(CppMethodWork {
                                va,
                                name: format!("vfunc_slot_{slot}"),
                                params: Vec::new(),
                                return_type: "uint64_t".into(),
                                is_ctor: false,
                                is_dtor: false,
                                is_const: false,
                                vtable_slot: Some(slot),
                                body: String::new(),
                            });
                        }
                    }
                }
            }
        }
        // Recover unowned vtables (common on `-fno-rtti` stripped C++ libraries like Android `.so`s)
        let vtable_class_cap = opts.max_functions.clamp(4, 256);
        for vt in &cm.vtables {
            if class_map.len() >= vtable_class_cap {
                break;
            }
            if vt.class.is_some() {
                continue;
            }
            let fqn = format!("vtable_{:x}", vt.address);
            let entry = class_map
                .entry(fqn.clone())
                .or_insert_with(|| CppClassWork {
                    fqn: fqn.clone(),
                    simple_name: sanitize_cpp_ident(&fqn),
                    bases: Vec::new(),
                    vtable_va: Some(vt.address),
                    fields: BTreeMap::new(),
                    methods: Vec::new(),
                    disposition: ItemDisposition::AppCode,
                });
            for &store_va in vt.stores.iter().take(4) {
                if store_va != 0 && assigned_vas.insert(store_va) {
                    entry.methods.push(CppMethodWork {
                        va: store_va,
                        name: entry.simple_name.clone(),
                        params: Vec::new(),
                        return_type: String::new(),
                        is_ctor: true,
                        is_dtor: false,
                        is_const: false,
                        vtable_slot: None,
                        body: String::new(),
                    });
                }
            }
            for (slot, target) in vt.slots.iter().enumerate() {
                if let &SlotTarget::Code(va) = target
                    && va != 0
                    && assigned_vas.insert(va)
                {
                    entry.methods.push(CppMethodWork {
                        va,
                        name: format!("vfunc_slot_{slot}"),
                        params: Vec::new(),
                        return_type: "uint64_t".into(),
                        is_ctor: false,
                        is_dtor: false,
                        is_const: false,
                        vtable_slot: Some(slot),
                        body: String::new(),
                    });
                }
            }
        }
    }

    // Supplement with demangled symbol candidates (works even when binary built with -fno-rtti / /GR-)
    let candidates =
        reconstruct::collect_native_candidates(&image, path, opts.max_functions.clamp(1, 2048));
    let mut free_functions: Vec<(u64, String, Vec<String>)> = Vec::new();
    for (va, raw_name, _) in &candidates {
        if assigned_vas.contains(va) {
            continue;
        }
        if let Some((Some(scope), mname, params, is_ctor, is_dtor, is_const)) =
            parse_cpp_symbol(raw_name)
        {
            assigned_vas.insert(*va);
            let cls = class_map
                .entry(scope.clone())
                .or_insert_with(|| CppClassWork {
                    fqn: scope.clone(),
                    simple_name: sanitize_cpp_ident(&scope),
                    bases: Vec::new(),
                    vtable_va: None,
                    fields: BTreeMap::new(),
                    methods: Vec::new(),
                    disposition: ItemDisposition::AppCode,
                });
            cls.methods.push(CppMethodWork {
                va: *va,
                name: mname,
                params,
                return_type: if is_ctor || is_dtor {
                    String::new()
                } else {
                    "uint64_t".into()
                },
                is_ctor,
                is_dtor,
                is_const,
                vtable_slot: None,
                body: String::new(),
            });
        } else if let Some((None, fname, params, _, _, _)) = parse_cpp_symbol(raw_name) {
            assigned_vas.insert(*va);
            free_functions.push((*va, fname, params));
        } else {
            assigned_vas.insert(*va);
            free_functions.push((*va, sanitize_cpp_ident(raw_name), Vec::new()));
        }
    }

    // Register all classes in LineageGraph & classify OSS policies
    let has_app_or_mod = !free_functions.is_empty()
        || class_map.keys().any(|k| {
            oss_report
                .detected_libraries
                .iter()
                .all(|l| !l.matched_prefixes.iter().any(|p| k.contains(p)))
        })
        || oss_report.modified_oss_items > 0;

    let mut lineage = LineageGraph::new();
    for cls in class_map.values_mut() {
        cls.disposition = oss_resolver::classify_symbol_or_class(
            &cls.fqn,
            &oss_report,
            opts.oss_policy,
            has_app_or_mod,
            opts.class_filter.is_some(),
        );
        let m_sigs: Vec<MethodSigNode> = cls
            .methods
            .iter()
            .map(|m| MethodSigNode {
                name: m.name.clone(),
                arity: m.params.len(),
                vtable_slot: m.vtable_slot,
                is_abstract: false,
                is_static: false,
                param_names: Vec::new(),
            })
            .collect();
        lineage.register_class(ClassNode {
            fqn: cls.fqn.clone(),
            simple_name: cls.simple_name.clone(),
            language: "cpp".into(),
            super_fqn: cls.bases.first().cloned(),
            interfaces: cls.bases.iter().skip(1).cloned().collect(),
            direct_subclasses: Vec::new(),
            vtable_va: cls.vtable_va.map(|v| format!("0x{v:x}")),
            estimated_size: None,
            methods: m_sigs,
            oss_deps: Vec::new(),
        });
    }
    lineage.finalize();

    // Lift functions (respecting max_functions and OSS skip policy)
    let mut headers = Vec::new();
    let mut sources = Vec::new();
    let mut budget_left = opts.max_functions.clamp(1, 2048);
    let mut functions_lifted = 0usize;
    let mut oss_functions_skipped = 0usize;
    let mut vtable_overrides_resolved = 0usize;
    let mut fields_inferred = 0usize;

    for cls in class_map.values_mut() {
        if let Some(ref flt) = opts.class_filter
            && !cls.fqn.contains(flt.as_str())
        {
            continue;
        }
        if matches!(cls.disposition, ItemDisposition::SkipUnmodifiedOss(_)) {
            oss_functions_skipped += cls.methods.len();
            continue;
        }
        if cls.methods.is_empty() {
            continue;
        }

        for m in &mut cls.methods {
            if budget_left == 0 {
                break;
            }
            budget_left -= 1;
            let (raw_body, _status) = reconstruct::decompile_one_to_clean_c(
                &active_store,
                &binary_id,
                &image,
                m.va,
                &sanitize_cpp_ident(&m.name),
            );
            let norm = if opts.normalize_stl {
                normalize_stl_types(&raw_body)
            } else {
                raw_body
            };
            let cleaned = recover_and_rewrite_this_fields(&norm, &mut cls.fields);
            m.body = cleaned;
            functions_lifted += 1;
        }

        fields_inferred += cls.fields.len();

        let stem = file_stem_for_class(&cls.fqn);
        let h_rel = format!("cpp/include/{stem}.hpp");
        let c_rel = format!("cpp/src/{stem}.cpp");

        // Emit .hpp header
        let mut hpp = String::from(
            "#pragma once\n#include <cstdint>\n#include <cstddef>\n#include <string>\n#include <vector>\n\n",
        );
        for b in &cls.bases {
            let _ = writeln!(hpp, "#include \"{}.hpp\"", file_stem_for_class(b));
        }
        if !cls.bases.is_empty() {
            hpp.push('\n');
        }
        if let Some(cnode) = lineage.classes.get(&cls.fqn) {
            hpp.push_str(&dev_polish::render_class_doc(
                DocStyle::Doxygen,
                cnode,
                &lineage,
                None,
            ));
        }
        let inherit = if cls.bases.is_empty() {
            String::new()
        } else {
            let bs: Vec<String> = cls.bases.iter().map(|b| format!("public {b}")).collect();
            format!(" : {}", bs.join(", "))
        };
        let _ = writeln!(hpp, "class {}{inherit} {{", cls.simple_name);
        if !cls.fields.is_empty() {
            hpp.push_str("public:\n");
            for f in cls.fields.values() {
                let _ = writeln!(hpp, "    {} {}; // +0x{:x}", f.c_type, f.name, f.offset);
            }
            hpp.push('\n');
        }
        hpp.push_str("public:\n");
        for m in &cls.methods {
            let ovr = lineage.resolve_override(&cls.fqn, &m.name, m.params.len(), m.vtable_slot);
            if ovr.is_some() {
                vtable_overrides_resolved += 1;
            }
            let plist: Vec<String> = m
                .params
                .iter()
                .enumerate()
                .map(|(i, p)| format!("{p} a{i}"))
                .collect();
            let c_suf = if m.is_const { " const" } else { "" };
            let virt_pre = if m.vtable_slot.is_some() {
                "virtual "
            } else {
                ""
            };
            let ovr_suf = if ovr.is_some() { " override" } else { "" };
            if m.is_ctor || m.is_dtor {
                let _ = writeln!(
                    hpp,
                    "    {virt_pre}{}({}){ovr_suf};",
                    m.name,
                    plist.join(", ")
                );
            } else {
                let _ = writeln!(
                    hpp,
                    "    {virt_pre}{} {}({}){c_suf}{ovr_suf};",
                    m.return_type,
                    m.name,
                    plist.join(", ")
                );
            }
        }
        hpp.push_str("};\n");

        // Emit .cpp implementation
        let mut cpp = format!("#include \"../include/{stem}.hpp\"\n\n");
        let mut emitted_helper_types: BTreeSet<String> = BTreeSet::new();
        for m in &cls.methods {
            if m.body.is_empty() {
                continue;
            }
            let (preamble_types, inner_body) = extract_c_preamble_and_function_body(&m.body);
            for (tname, tdecl) in preamble_types {
                if emitted_helper_types.insert(tname) {
                    cpp.push_str(&tdecl);
                    cpp.push_str("\n\n");
                }
            }
            let ovr = lineage.resolve_override(&cls.fqn, &m.name, m.params.len(), m.vtable_slot);
            let callers = lineage.callers_of(&format!("{}.{}", cls.fqn, m.name));
            let va_note = format!("Native VA: 0x{:x}", m.va);
            let doc = dev_polish::render_method_doc(
                DocStyle::Doxygen,
                0,
                &MethodDocContext {
                    summary: Some(&va_note),
                    overrides: ovr.as_ref(),
                    callers: &callers,
                    resource_refs: &[],
                    jni_library: None,
                    jni_va: None,
                    jni_symbol: None,
                    jni_c_file: None,
                    native_crypto: &[],
                    managed_crypto: &[],
                    channel_links: &[],
                },
            );
            cpp.push_str(&doc);
            let plist: Vec<String> = m
                .params
                .iter()
                .enumerate()
                .map(|(i, p)| format!("{p} a{i}"))
                .collect();
            let c_suf = if m.is_const { " const" } else { "" };
            let ret_pre = if m.is_ctor || m.is_dtor {
                String::new()
            } else {
                format!("{} ", m.return_type)
            };
            let _ = writeln!(
                cpp,
                "{ret_pre}{}::{}({}){c_suf} {{",
                cls.simple_name,
                m.name,
                plist.join(", ")
            );
            cpp.push_str(&inner_body);
            cpp.push_str("\n}\n\n");
        }

        let mcnt = cls.methods.len();
        headers.push(GeneratedCppFile {
            relative_path: h_rel,
            class_name: cls.fqn.clone(),
            disposition: cls.disposition.clone(),
            method_count: mcnt,
            source: hpp,
        });
        sources.push(GeneratedCppFile {
            relative_path: c_rel,
            class_name: cls.fqn.clone(),
            disposition: cls.disposition.clone(),
            method_count: mcnt,
            source: cpp,
        });
    }

    // Emit free functions module if any remain within budget
    if !free_functions.is_empty() && budget_left > 0 {
        let mut hpp = String::from("#pragma once\n#include <cstdint>\n#include <cstddef>\n\n");
        let mut cpp = String::from("#include \"../include/free_functions.hpp\"\n\n");
        let mut emitted_free = 0usize;
        for (va, fname, params) in &free_functions {
            if budget_left == 0 {
                break;
            }
            let disp = oss_resolver::classify_symbol_or_class(
                fname,
                &oss_report,
                opts.oss_policy,
                true,
                opts.class_filter.is_some(),
            );
            if matches!(disp, ItemDisposition::SkipUnmodifiedOss(_)) {
                oss_functions_skipped += 1;
                continue;
            }
            if let Some(ref flt) = opts.class_filter
                && !fname.contains(flt.as_str())
            {
                continue;
            }
            budget_left -= 1;
            let (raw_body, _) = reconstruct::decompile_one_to_clean_c(
                &active_store,
                &binary_id,
                &image,
                *va,
                fname,
            );
            let body = if opts.normalize_stl {
                normalize_stl_types(&raw_body)
            } else {
                raw_body
            };
            let plist: Vec<String> = params
                .iter()
                .enumerate()
                .map(|(i, p)| format!("{p} a{i}"))
                .collect();
            let _ = writeln!(
                hpp,
                "// VA 0x{va:x}\nuint64_t {fname}({});",
                plist.join(", ")
            );
            let _ = writeln!(cpp, "/// Free native routine @ 0x{va:x}\n{body}\n");
            functions_lifted += 1;
            emitted_free += 1;
        }
        if emitted_free > 0 {
            headers.push(GeneratedCppFile {
                relative_path: "cpp/include/free_functions.hpp".into(),
                class_name: "GlobalFreeFunctions".into(),
                disposition: ItemDisposition::AppCode,
                method_count: emitted_free,
                source: hpp,
            });
            sources.push(GeneratedCppFile {
                relative_path: "cpp/src/free_functions.cpp".into(),
                class_name: "GlobalFreeFunctions".into(),
                disposition: ItemDisposition::AppCode,
                method_count: emitted_free,
                source: cpp,
            });
        }
    }

    Ok(CppAstReport {
        status: "ok".into(),
        abi: abi_label,
        classes_recovered: class_map.len(),
        fields_inferred,
        vtable_overrides_resolved,
        functions_lifted,
        oss_functions_skipped,
        headers,
        sources,
        oss_report,
        lineage,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_stl_and_recovers_this_fields() {
        let noisy = "std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > s;";
        assert_eq!(normalize_stl_types(noisy), "std::string s;");

        let body = "uint64_t Dog_bark(uint64_t arg0) {\n  *(int32_t*)((char*)arg0 + 0x10) = 42;\n  return *(int32_t*)((char*)arg0 + 0x10);\n}";
        let mut fields = BTreeMap::new();
        let rewritten = recover_and_rewrite_this_fields(body, &mut fields);
        assert!(fields.contains_key(&0x10));
        assert!(rewritten.contains("this->field_0x10"));
    }

    #[test]
    fn bounds_long_template_file_stems_and_balances_struct_preambles() {
        let long_tpl = format!(
            "std::__compressed_pair<float, std::__unordered_map_equal<std::string, {}>>",
            "VeryLongNestedTemplateComponent::".repeat(12)
        );
        let stem_a = file_stem_for_class(&long_tpl);
        let stem_b = file_stem_for_class(&(long_tpl.clone() + "_variant"));
        assert!(stem_a.len() <= 96);
        assert!(stem_b.len() <= 96);
        assert_ne!(stem_a, stem_b);
        assert_eq!(stem_a, file_stem_for_class(&long_tpl));
        assert_eq!(file_stem_for_class("CON"), "CON_cls");

        let raw_c = "\
struct s_175fc_1 {\n    uint8_t field_0;\n    uint64_t field_10;\n};\n\
// comment header\n\
struct s_175fc_2 {\n    uint32_t x;\n};\n\
uint64_t sub_175fc(uint64_t arg0) {\n    if (arg0 != 0) {\n        return 1;\n    }\n    return 0;\n}\n";
        let (types, inner) = extract_c_preamble_and_function_body(raw_c);
        assert_eq!(types.len(), 2);
        assert_eq!(types[0].0, "s_175fc_1");
        assert_eq!(types[1].0, "s_175fc_2");
        assert!(inner.contains("if (arg0 != 0) {\n        return 1;\n    }"));
        assert_eq!(inner.matches('{').count(), inner.matches('}').count());
    }
}

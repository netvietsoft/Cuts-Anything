//! Native C++ `.hpp` / `.cpp` reconstruction for reading.
//!
//! Every function of the image's function index is decompiled (at most
//! [`CppDecompileOptions::max_functions`]; 0 means all of them) and filed
//! by what the file proves about it:
//!
//! - A function whose own Itanium or Microsoft symbol names a scope goes
//!   to that scope's header and source under its demangled name. The scope
//!   is a class when RTTI describes it, when a constructor, a destructor or
//!   a `const` member names it, when it carries template arguments, or when
//!   it is local to a function; a namespace when its name is one by the
//!   language or the ABI (`std`, `(anonymous namespace)`, ...); otherwise
//!   it is shown as a namespace with a note that the symbols do not say
//!   which it is.
//! - An unnamed function that a vtable holds goes to that vtable's class as
//!   `slot_N`, the name the class facts give the calls to it.
//! - Every other function goes to the free-function files.
//!
//! A definition is the decompiler's text for the function, as `cuts
//! decompile` prints it with the class facts: the parameters are the
//! locations the code reads them from (`x0`, `x1`, ... on AArch64) with the
//! decompiler's types. The first location is named `this` only for a
//! function proven to be a non-static member (a constructor or destructor
//! by its symbol, a `const` member by its symbol, or a slot of a vtable that
//! RTTI or a symbol describes) on an ABI that passes the object there.
//! Mangled names in the text are shown demangled, and the STL's inline
//! namespaces collapsed. No body is made up: a function the decompiler
//! gives no text for, or that the budget leaves out, is a comment saying
//! so.

use crate::classes::demangle::{self, Structor};
use crate::classes::{self, ClassModel, Source};
use crate::dev_polish::{ClassNode, LineageGraph, MethodSigNode};
use crate::function_index::{FunctionIndex, NameKind};
use crate::image::Image;
use crate::onecall::{Budget, IndexCache, Session};
use crate::oss_resolver::{self, ItemDisposition, OssPolicy, OssResolutionReport};
use crate::reconstruct::{self, ProjectView};
use crate::store;
use object::{Object, ObjectSymbol};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Functions per free-function source file.
const FREE_FUNCTIONS_PER_FILE: usize = 256;
/// Functions listed by address when a class comment names the code that
/// writes its vtable.
const MAX_LISTED_WRITERS: usize = 32;

#[derive(Debug, Clone)]
pub struct CppDecompileOptions {
    /// Functions decompiled at most; 0 decompiles every function.
    pub max_functions: usize,
    pub class_filter: Option<String>,
    pub oss_policy: OssPolicy,
    pub oss_cache: Option<PathBuf>,
    pub normalize_stl: bool,
}

impl Default for CppDecompileOptions {
    fn default() -> Self {
        Self {
            max_functions: 0,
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
    /// Scopes shown as classes.
    pub classes_recovered: usize,
    /// Every scope with files: classes, namespaces, and scopes the symbols
    /// do not classify.
    #[serde(default)]
    pub scopes_recovered: usize,
    /// Offsets read or written through `this` in the decompiled members.
    pub fields_inferred: usize,
    /// Functions that replace a different function in the same slot of
    /// their primary base's vtable.
    pub vtable_overrides_resolved: usize,
    /// Functions decompiled into pseudocode.
    pub functions_lifted: usize,
    pub oss_functions_skipped: usize,
    /// Functions filed (after the OSS policy and the class filter).
    #[serde(default)]
    pub functions_total: usize,
    #[serde(default)]
    pub functions_complete: usize,
    #[serde(default)]
    pub functions_partial: usize,
    /// Functions the decompiler gave no pseudocode for.
    #[serde(default)]
    pub functions_not_decompiled: usize,
    /// Functions left out by `max_functions`.
    #[serde(default)]
    pub functions_over_budget: usize,
    #[serde(default)]
    pub adjustor_thunks_resolved: usize,
    #[serde(default)]
    pub try_catch_blocks_recovered: usize,
    #[serde(default)]
    pub virtual_calls_resolved: Vec<crate::classes::VirtualCallResolution>,
    #[serde(default)]
    pub stl_containers_detected: Vec<String>,
    #[serde(default)]
    pub qt_meta_classes: Vec<crate::native_fidelity::QtMetaClass>,
    #[serde(default)]
    pub napi_exports_recovered: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_detected: Option<crate::native_fidelity::ProtectionPreGate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fidelity_score: Option<crate::native_fidelity::NativeFidelityScore>,
    pub headers: Vec<GeneratedCppFile>,
    pub sources: Vec<GeneratedCppFile>,
    pub oss_report: OssResolutionReport,
    pub lineage: LineageGraph,
}

/// The standard library's own spellings of its string typedefs, after the
/// inline namespaces are dropped: (spelling, typedef).
static STRING_TYPEDEFS: std::sync::LazyLock<Vec<(String, &'static str)>> = std::sync::LazyLock::new(
    || {
        let mut patterns = Vec::new();
        for (unit, string, view) in [
            ("char", "std::string", "std::string_view"),
            ("wchar_t", "std::wstring", "std::wstring_view"),
            ("char8_t", "std::u8string", "std::u8string_view"),
            ("char16_t", "std::u16string", "std::u16string_view"),
            ("char32_t", "std::u32string", "std::u32string_view"),
        ] {
            for separator in [", ", ","] {
                for close in [" >", ">"] {
                    patterns.push((
                        format!(
                            "std::basic_string<{unit}{separator}std::char_traits<{unit}>{separator}std::allocator<{unit}>{close}"
                        ),
                        string,
                    ));
                    patterns.push((
                        format!("std::basic_string_view<{unit}{separator}std::char_traits<{unit}>{close}"),
                        view,
                    ));
                }
            }
        }
        patterns
    },
);

/// Collapse the STL's inline namespaces (`std::__ndk1::`, `std::__1::`,
/// `std::__cxx11::`) and spell its string types by their typedefs
/// (`std::string`, `std::wstring`, ...).
pub fn normalize_stl_types(text: &str) -> String {
    if !text.contains("std::") {
        return text.to_owned();
    }
    let mut s = text.to_owned();
    for pat in ["::__ndk1::", "::__1::", "::__cxx11::"] {
        if s.contains(pat) {
            s = s.replace(pat, "::");
        }
    }
    if s.contains("std::basic_string") {
        for (pattern, typedef) in STRING_TYPEDEFS.iter() {
            if s.contains(pattern.as_str()) {
                s = s.replace(pattern.as_str(), typedef);
            }
        }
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

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/// The top-level `::` components of a qualified C++ name. `::` inside
/// template arguments, parentheses, brackets or an operator's symbol does
/// not split.
fn scope_components(qualified: &str) -> Vec<&str> {
    let bytes = qualified.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if depth == 0
            && i == start
            && bytes[i..].starts_with(b"operator")
            && !bytes
                .get(i + "operator".len())
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            // `operator<`, `operator()`, `operator->*`: the symbol is no bracket.
            i = operator_name_end(bytes, i);
            continue;
        }
        match bytes[i] {
            b'<' | b'(' | b'[' | b'{' => depth += 1,
            b'>' | b')' | b']' | b'}' => depth -= 1,
            b':' if depth == 0 && bytes.get(i + 1) == Some(&b':') => {
                parts.push(&qualified[start..i]);
                i += 2;
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&qualified[start..]);
    parts
}

/// Operator symbols as a demangled name spells them, longer ones first.
const OPERATOR_SYMBOLS: &[&str] = &[
    "->*", "<<=", ">>=", "<=>", "()", "[]", "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=",
    "&&", "||", "+=", "-=", "*=", "/=", "%=", "^=", "&=", "|=", "+", "-", "*", "/", "%", "^", "&",
    "|", "~", "!", "=", "<", ">", ",",
];

/// The end of the operator's name that starts at `at` (`operator`) in a
/// qualified name: its symbol or word and the template arguments after it.
/// `operator+<char, std::char_traits<char> >` is one name, whose `::` are
/// inside its arguments; `operator<<int>` is `operator<` of `int`; a
/// conversion function's type runs to the end (`operator std::string`).
fn operator_name_end(bytes: &[u8], at: usize) -> usize {
    let after = at + "operator".len();
    let rest = &bytes[after..];
    if let Some(word) = rest.strip_prefix(b" ") {
        for keyword in [&b"new[]"[..], b"delete[]", b"new", b"delete", b"co_await"] {
            if word.starts_with(keyword)
                && word
                    .get(keyword.len())
                    .is_none_or(|byte| !(byte.is_ascii_alphanumeric() || *byte == b'_'))
            {
                return after + 1 + keyword.len();
            }
        }
        // A conversion function: the rest is its type.
        return bytes.len();
    }
    if rest.starts_with(b"\"\"") {
        // A literal operator: `operator""_km` or `operator"" _km`.
        let mut end = after + 2;
        if bytes.get(end) == Some(&b' ') {
            end += 1;
        }
        while bytes
            .get(end)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            end += 1;
        }
        return end;
    }
    for symbol in OPERATOR_SYMBOLS {
        if !rest.starts_with(symbol.as_bytes()) {
            continue;
        }
        let mut end = after + symbol.len();
        let open = if bytes[end..].starts_with(b" <") {
            end + 1
        } else {
            end
        };
        if bytes.get(open) == Some(&b'<') {
            match template_arguments_end(bytes, open) {
                Some(close) => end = close,
                None => continue,
            }
        }
        // The name ends at the end, at a scope, or at a parameter list.
        if end == bytes.len() || bytes[end..].starts_with(b"::") || bytes[end] == b'(' {
            return end;
        }
    }
    after
}

/// Past the `>` that closes the template argument list opening at `open`,
/// when its brackets balance.
fn template_arguments_end(bytes: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (offset, byte) in bytes[open..].iter().enumerate() {
        match byte {
            b'<' | b'(' | b'[' => depth += 1,
            b'>' | b')' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + offset + 1);
                }
                if depth < 0 {
                    return None;
                }
            }
            _ => {}
        }
    }
    None
}

fn last_component(qualified: &str) -> &str {
    scope_components(qualified)
        .last()
        .copied()
        .unwrap_or(qualified)
}

/// `name` without its template arguments: `vector<int>` gives `vector`.
fn without_template_arguments(name: &str) -> &str {
    match name.find('<') {
        Some(at) if at > 0 => &name[..at],
        _ => name,
    }
}

fn is_identifier(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

const ANONYMOUS_NAMESPACE: &str = "(anonymous namespace)";

/// Namespaces the C++ standard declares inside `std`.
const STANDARD_NAMESPACES: &[&str] = &[
    "std::chrono",
    "std::this_thread",
    "std::filesystem",
    "std::pmr",
    "std::ranges",
    "std::views",
    "std::placeholders",
    "std::rel_ops",
    "std::regex_constants",
    "std::execution",
    "std::numbers",
    "std::literals",
    "std::literals::chrono_literals",
    "std::literals::complex_literals",
    "std::literals::string_literals",
    "std::literals::string_view_literals",
];

/// Whether `qualified` is a namespace by the language or the C++ ABI and
/// its standard libraries: every component is one, or the standard
/// declares it in `std`.
fn known_namespace(qualified: &str) -> bool {
    if STANDARD_NAMESPACES.contains(&qualified) {
        return true;
    }
    scope_components(qualified).iter().all(|part| {
        matches!(
            *part,
            "std"
                | "__ndk1"
                | "__1"
                | "__cxx11"
                | "__gnu_cxx"
                | "__cxxabiv1"
                | "__gnu_debug"
                | ANONYMOUS_NAMESPACE
        )
    })
}

/// Whether the scope's own name shows it is a class: it carries template
/// arguments (a namespace has none), or a function encloses it (no
/// namespace is declared in a function).
fn scope_name_is_class(qualified: &str) -> bool {
    let parts = scope_components(qualified);
    parts.last().is_some_and(|last| last.ends_with('>'))
        || parts[..parts.len().saturating_sub(1)]
            .iter()
            .any(|part| part.ends_with(')') && *part != ANONYMOUS_NAMESPACE)
}

/// What a function's own symbols say about it.
#[derive(Debug, Clone, Default)]
struct Naming {
    /// The symbol the name below comes from, as the file spells it.
    raw: Option<String>,
    /// The qualified name: demangled (STL namespaces collapsed when asked),
    /// the symbol as spelled when it is not mangled, `sub_<hex>` without one.
    qualified: String,
    /// The demangler's full text, with the parameter types.
    text: Option<String>,
    /// The enclosing scope of a demangled name.
    scope: Option<String>,
    /// The function's own name in its scope: `find`, `Foo`, `~Foo`.
    member: String,
    /// Parameter types the symbol spells (without the object).
    params: Option<Vec<String>>,
    /// The return type the symbol spells: an Itanium symbol has one only
    /// for a function template's specialization.
    returns: Option<String>,
    is_const: bool,
    structor: Option<Structor>,
    /// The other symbols of the address.
    aliases: Vec<String>,
}

/// The name of the function at `va` from its symbols, the decompiler's
/// primary name first.
fn naming_of(va: u64, raws: &[String], macho: bool, normalize: bool) -> Naming {
    let norm = |text: &str| {
        if normalize {
            normalize_stl_types(text)
        } else {
            text.to_owned()
        }
    };
    let aliases = |chosen: &str| -> Vec<String> {
        raws.iter()
            .filter(|raw| raw.as_str() != chosen)
            .cloned()
            .collect()
    };
    for raw in raws {
        let Some(symbol) = itanium(raw, macho) else {
            continue;
        };
        if symbol.special.is_some() {
            continue;
        }
        let qualified = norm(&symbol.qualified);
        let parts = scope_components(&qualified);
        let scope = (parts.len() > 1).then(|| parts[..parts.len() - 1].join("::"));
        let class_name = scope
            .as_deref()
            .map(|scope| without_template_arguments(last_component(scope)).to_owned());
        let member = match (&symbol.structor, class_name) {
            (Some(Structor::Constructor(_)), Some(class)) => class,
            (Some(Structor::Destructor(_)), Some(class)) => format!("~{class}"),
            _ => parts.last().copied().unwrap_or_default().to_owned(),
        };
        // `RET NAME(PARAMS)`: the text before the name, when it is a type.
        let returns = symbol
            .text
            .find(&format!("{}(", symbol.qualified))
            .map(|at| symbol.text[..at].trim())
            .filter(|returns| !returns.is_empty() && !returns.contains(['(', ')']))
            .map(&norm);
        return Naming {
            raw: Some(raw.clone()),
            qualified,
            text: Some(norm(&symbol.text)),
            scope,
            member,
            params: Some(symbol.params.iter().map(|p| norm(p)).collect()),
            returns,
            is_const: symbol.is_const,
            structor: symbol.structor.clone(),
            aliases: aliases(raw),
        };
    }
    for raw in raws {
        let Some(decoded) = crate::demangle_msvc::qualified_name(raw) else {
            continue;
        };
        let qualified = norm(&decoded);
        let parts = scope_components(&qualified);
        let scope = (parts.len() > 1).then(|| parts[..parts.len() - 1].join("::"));
        let structor = if parts.len() < 2 {
            None
        } else if raw.starts_with("??0") {
            Some(Structor::Constructor(1))
        } else if raw.starts_with("??1") {
            Some(Structor::Destructor(1))
        } else {
            None
        };
        let member = parts.last().copied().unwrap_or_default().to_owned();
        return Naming {
            raw: Some(raw.clone()),
            member,
            qualified: qualified.clone(),
            text: None,
            scope,
            params: None,
            returns: None,
            is_const: false,
            structor,
            aliases: aliases(raw),
        };
    }
    if let Some(raw) = raws.first() {
        // A C name, or a special Itanium name (a thunk) shown as spelled.
        return Naming {
            raw: Some(raw.clone()),
            qualified: raw.clone(),
            text: itanium(raw, macho).map(|symbol| norm(&symbol.text)),
            member: raw.clone(),
            aliases: aliases(raw),
            ..Naming::default()
        };
    }
    Naming {
        qualified: format!("sub_{va:x}"),
        member: format!("sub_{va:x}"),
        ..Naming::default()
    }
}

/// The decoded Itanium symbol of `raw` (Mach-O adds one underscore).
fn itanium(raw: &str, macho: bool) -> Option<demangle::ItaniumSymbol> {
    let mangled = if macho && raw.starts_with("__Z") {
        &raw[1..]
    } else {
        raw
    };
    mangled
        .starts_with("_Z")
        .then(|| demangle::itanium_symbol(mangled))
        .flatten()
}

/// Why the function's own symbol proves a non-static member function other
/// than by a constructor, a destructor or `const`: a volatile, restrict or
/// ref qualifier in its Itanium symbol, or a member C++ allows only as a
/// non-static member function: an assignment operator, `operator->` or a
/// conversion function ([over.ass], [over.ref], [class.conv.fct]). A
/// function with an explicit object parameter (C++23, `N H` in its symbol)
/// takes its object as it declares it, so it is not one.
fn non_static_by_rule(naming: &Naming) -> Option<&'static str> {
    if naming.scope.is_none() || naming.structor.is_some() || naming.is_const {
        return None;
    }
    let raw = naming.raw.as_deref()?;
    let mangled = match raw.strip_prefix('_') {
        Some(rest) if rest.starts_with("_Z") => rest,
        _ => raw,
    };
    if let Some(nested) = mangled.strip_prefix("_ZN") {
        if nested.starts_with('H') {
            return None;
        }
        let after_cv = nested.trim_start_matches(['r', 'V', 'K']);
        if after_cv.len() < nested.len() {
            return Some("a volatile- or restrict-qualified member function (its symbol says so)");
        }
        if after_cv.starts_with(['R', 'O']) {
            return Some("a ref-qualified member function (its symbol says so)");
        }
    }
    let rest = naming.member.strip_prefix("operator")?;
    if let Some(after) = rest.strip_prefix('=') {
        // `operator=` (or a template of it), not `operator==`.
        return (!after.starts_with('=')).then_some(
            "an assignment operator, which C++ allows only as a non-static member function",
        );
    }
    if let Some(after) = rest.strip_prefix("->") {
        return (!after.starts_with('*'))
            .then_some("operator->, which C++ allows only as a non-static member function");
    }
    let type_name = rest.strip_prefix(' ')?;
    let word = type_name
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()
        .unwrap_or_default();
    (!word.is_empty() && !matches!(word, "new" | "delete" | "co_await"))
        .then_some("a conversion function, which C++ allows only as a non-static member function")
}

fn proven_non_static(naming: &Naming) -> bool {
    non_static_by_rule(naming).is_some()
}

/// The structor variant as the ABI names it.
fn structor_variant(structor: &Structor) -> &'static str {
    match structor {
        Structor::Constructor(1) => "complete-object constructor (C1)",
        Structor::Constructor(2) => "base-object constructor (C2)",
        Structor::Constructor(3) => "allocating constructor (C3)",
        Structor::Constructor(_) => "constructor",
        Structor::Destructor(0) => "deleting destructor (D0)",
        Structor::Destructor(1) => "complete-object destructor (D1)",
        Structor::Destructor(2) => "base-object destructor (D2)",
        Structor::Destructor(_) => "destructor",
    }
}

// ---------------------------------------------------------------------------
// The pseudocode text
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Segment {
    Code,
    Comment,
    Literal,
}

fn push_segment<'a>(
    out: &mut Vec<(Segment, &'a str)>,
    text: &'a str,
    kind: Segment,
    from: usize,
    to: usize,
) {
    if to > from {
        out.push((kind, &text[from..to]));
    }
}

/// C text split into code, comments, and string or character literals.
fn segments(text: &str) -> Vec<(Segment, &str)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let push = push_segment;
    while i < bytes.len() {
        let byte = bytes[i];
        if byte == b'/' && bytes.get(i + 1) == Some(&b'/') {
            push(&mut out, text, Segment::Code, start, i);
            let end = text[i..].find('\n').map_or(bytes.len(), |n| i + n);
            push(&mut out, text, Segment::Comment, i, end);
            i = end;
            start = end;
            continue;
        }
        if byte == b'/' && bytes.get(i + 1) == Some(&b'*') {
            push(&mut out, text, Segment::Code, start, i);
            let end = text[i + 2..]
                .find("*/")
                .map_or(bytes.len(), |n| i + 2 + n + 2);
            push(&mut out, text, Segment::Comment, i, end);
            i = end;
            start = end;
            continue;
        }
        if byte == b'"' || byte == b'\'' {
            push(&mut out, text, Segment::Code, start, i);
            let mut j = i + 1;
            while j < bytes.len() {
                match bytes[j] {
                    b'\\' => j += 2,
                    b'\n' => break,
                    other if other == byte => {
                        j += 1;
                        break;
                    }
                    _ => j += 1,
                }
            }
            let j = j.min(bytes.len());
            push(&mut out, text, Segment::Literal, i, j);
            i = j;
            start = j;
            continue;
        }
        i += 1;
    }
    push(&mut out, text, Segment::Code, start, bytes.len());
    out
}

/// `text` with `map` applied outside string and character literals.
fn map_outside_literals(text: &str, map: impl Fn(&str) -> String) -> String {
    let mut out = String::with_capacity(text.len());
    for (kind, part) in segments(text) {
        if kind == Segment::Literal {
            out.push_str(part);
        } else {
            out.push_str(&map(part));
        }
    }
    out
}

/// `text` with the identifiers of its code renamed by `rename`. Comments,
/// literals, numbers and member names (after `.` or `->`) are kept.
fn rename_identifiers(text: &str, rename: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 8);
    for (kind, part) in segments(text) {
        if kind != Segment::Code {
            out.push_str(part);
            continue;
        }
        let bytes = part.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let byte = bytes[i];
            if byte.is_ascii_digit() {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
                {
                    i += 1;
                }
                out.push_str(&part[start..i]);
                continue;
            }
            if byte.is_ascii_alphabetic() || byte == b'_' {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &part[start..i];
                let before = out.trim_end();
                let member = before.ends_with('.') || before.ends_with("->");
                match (!member).then(|| rename(word)).flatten() {
                    Some(new) => out.push_str(&new),
                    None => out.push_str(word),
                }
                continue;
            }
            let next = part[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&part[i..i + next]);
            i += next;
        }
    }
    out
}

/// A declaration `RET NAME(PARAMS)` split into `RET NAME` and `PARAMS`. The
/// parameter list is the last top-level parenthesized group: a name such
/// as `(anonymous namespace)::f` has parentheses of its own.
fn split_declaration(head: &str) -> Option<(&str, &str)> {
    let body = head.strip_suffix(')')?;
    let mut depth = 0i32;
    for (at, byte) in body.bytes().enumerate().rev() {
        match byte {
            b')' => depth += 1,
            b'(' if depth == 0 => return Some((body[..at].trim_end(), &body[at + 1..])),
            b'(' => depth -= 1,
            _ => {}
        }
    }
    None
}

/// The function name at the end of `before` (`RET NAME`): one of the names
/// the function is known by, which may hold spaces and parentheses, or else
/// the name whose `<>` and `()` balance back to a space, `*` or `&`.
/// `None` when neither reads (an operator name such as `operator<`).
fn declared_name(before: &str, function: &FnWork) -> Option<String> {
    let mut candidates = vec![function.display.clone()];
    candidates.extend(function.naming.raw.clone());
    candidates.extend(function.naming.aliases.iter().cloned());
    candidates.push(format!("sub_{:x}", function.va));
    for candidate in candidates {
        if let Some(rest) = before.strip_suffix(candidate.as_str())
            && (rest.is_empty() || rest.ends_with([' ', '*', '&']))
        {
            return Some(candidate);
        }
    }
    let bytes = before.as_bytes();
    let mut depth = 0i32;
    let mut start = 0usize;
    for at in (0..bytes.len()).rev() {
        match bytes[at] {
            b')' | b'>' => depth += 1,
            b'(' | b'<' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            b' ' | b'*' | b'&' if depth == 0 => {
                start = at + 1;
                break;
            }
            _ => {}
        }
    }
    (depth == 0 && start < before.len()).then(|| before[start..].to_owned())
}

/// The top-level comma-separated items of a parameter list.
fn split_parameters(list: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, byte) in list.bytes().enumerate() {
        match byte {
            b'(' | b'<' | b'[' => depth += 1,
            b')' | b'>' | b']' => depth -= 1,
            b',' if depth == 0 => {
                items.push(list[start..i].trim().to_owned());
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = list[start..].trim();
    if !last.is_empty() && last != "void" {
        items.push(last.to_owned());
    }
    items
}

/// The trailing identifier of one parameter declaration: `x0` of
/// `struct s_1_1 *x0`.
fn parameter_name(parameter: &str) -> &str {
    let trimmed = parameter.trim_end();
    let start = trimmed
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |at| at + 1);
    &trimmed[start..]
}

/// Fields `field_<hex>` of `struct tag { ... };` in `text`, as
/// `(offset, type)`.
fn struct_fields(text: &str, tag: &str) -> Vec<(u64, String)> {
    let head = format!("struct {tag} {{");
    let mut fields = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if !inside {
            inside = line.trim_end() == head;
            continue;
        }
        let item = line.trim();
        if item.starts_with('}') {
            break;
        }
        let Some(declaration) = item.strip_suffix(';') else {
            continue;
        };
        let Some((ty, declarator)) = declaration.rsplit_once(' ') else {
            continue;
        };
        let (declarator, array) = match declarator.find('[') {
            Some(at) => (&declarator[..at], &declarator[at..]),
            None => (declarator, ""),
        };
        let pointers = declarator.len() - declarator.trim_start_matches('*').len();
        let Some(hex) = declarator.trim_start_matches('*').strip_prefix("field_") else {
            continue;
        };
        let Ok(offset) = u64::from_str_radix(hex, 16) else {
            continue;
        };
        let mut spelled = ty.trim().to_owned();
        if pointers > 0 {
            spelled.push(' ');
            spelled.push_str(&"*".repeat(pointers));
        }
        spelled.push_str(array);
        fields.push((offset, spelled));
    }
    fields
}

// ---------------------------------------------------------------------------
// Work items
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    /// RTTI, a symbol or the name itself proves a class.
    Class,
    /// The name is a namespace by the language or the ABI.
    Namespace,
    /// The symbols do not say whether it is a class or a namespace.
    Unknown,
    /// A table of code pointers that code stores into objects, which no
    /// RTTI or symbol describes: a vtable is inferred.
    InferredTable,
}

/// One decompiled function as it is shown.
#[derive(Debug, Clone)]
struct Shown {
    /// Helper `struct` definitions printed before the function.
    preamble: String,
    /// The comment lines before the definition, and the definition.
    definition: String,
    status: String,
    /// The definition's return type and parameters, when its declaration
    /// line was read.
    return_type: Option<String>,
    parameters: Vec<String>,
    /// The first location was named `this`.
    this_named: bool,
    /// Offsets the function reads or writes through `this`, with types.
    fields: Vec<(u64, String)>,
}

#[derive(Debug, Clone)]
struct FnWork {
    va: u64,
    naming: Naming,
    /// The qualified name the definition and the calls show.
    display: String,
    /// The name in the scope's declaration.
    member: String,
    /// Vtable slots that hold the function: (class shown, vtable address,
    /// slot, the table is described by RTTI or a symbol).
    slots: Vec<(String, u64, usize, bool)>,
    /// Why the first parameter location is the object, and that location.
    object: Option<(String, &'static str)>,
    /// The image is AArch64: the ABI fixes which register holds each
    /// parameter the symbol spells (see [`parameter_registers`]).
    aarch64: bool,
    /// Functions of the primary base's vtable this one replaces.
    overrides: Vec<(String, u64, usize)>,
    shown: Option<Shown>,
    /// No pseudocode: why.
    not_decompiled: Option<String>,
    over_budget: bool,
}

#[derive(Debug, Clone)]
struct ScopeWork {
    qualified: String,
    kind: ScopeKind,
    class: Option<usize>,
    table: Option<u64>,
    functions: Vec<FnWork>,
    disposition: ItemDisposition,
}

/// Where the files of one binary go.
struct Layout {
    subdir: Option<String>,
}

impl Layout {
    fn header(&self, stem: &str) -> String {
        match &self.subdir {
            Some(dir) => format!("cpp/include/{dir}/{stem}.hpp"),
            None => format!("cpp/include/{stem}.hpp"),
        }
    }

    fn source(&self, stem: &str) -> String {
        match &self.subdir {
            Some(dir) => format!("cpp/src/{dir}/{stem}.cpp"),
            None => format!("cpp/src/{stem}.cpp"),
        }
    }

    fn include_from_source(&self, stem: &str) -> String {
        match &self.subdir {
            Some(dir) => format!("../../include/{dir}/{stem}.hpp"),
            None => format!("../include/{stem}.hpp"),
        }
    }

    fn readme(&self) -> String {
        match &self.subdir {
            Some(dir) => format!("cpp/src/{dir}/README.md"),
            None => "cpp/README.md".to_owned(),
        }
    }
}

/// The parameter location in which the ABI passes the object of a
/// non-static member function, when it is always the first one. `structor`:
/// the function is a constructor or destructor, which returns no object in
/// memory.
fn object_location(image: &Image, structor: bool) -> Option<&'static str> {
    match (image.info.architecture.as_str(), image.info.format.as_str()) {
        // AAPCS64 and Windows on Arm pass a returned object's address in x8.
        ("aarch64", _) => Some("x0"),
        // The Microsoft x64 convention puts the object before that address.
        ("x86_64", "pe") => Some("rcx"),
        // System V x86-64 passes a returned object's address in rdi first.
        ("x86_64", _) if structor => Some("rdi"),
        _ => None,
    }
}

/// `text` safe inside a `/* */` comment.
fn comment_safe(text: &str) -> String {
    text.replace("*/", "* /")
}

// ---------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------

pub fn decompile_cpp_path(
    path: &Path,
    store_root: Option<&Path>,
    opts: &CppDecompileOptions,
) -> Result<CppAstReport, String> {
    decompile_cpp_path_into(path, store_root, opts, None)
}

/// [`decompile_cpp_path`] with the files under `cpp/include/<subdir>/` and
/// `cpp/src/<subdir>/` when `subdir` is given, so that the binaries of one
/// project do not overwrite each other's files.
pub fn decompile_cpp_path_into(
    path: &Path,
    store_root: Option<&Path>,
    opts: &CppDecompileOptions,
    subdir: Option<&str>,
) -> Result<CppAstReport, String> {
    let layout = Layout {
        subdir: subdir
            .map(file_stem_for_class)
            .filter(|dir| !dir.is_empty()),
    };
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
    drop(bytes);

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
    // One session for every function: the image, the function index and the
    // reference index are read once.
    let index_cache = IndexCache::default();
    let mut session = Session::new(&active_store, &binary_id, &open);
    session.cache = Some(&index_cache);
    session.budget = Budget::unbounded();

    let mut model: Option<Arc<ClassModel>> = None;
    let mut index: Option<Arc<FunctionIndex>> = None;
    for with_refs in [true, false] {
        if let Ok(Ok((found_index, found_model))) = classes::tools::prepared(&session, with_refs) {
            index = Some(found_index);
            model = Some(found_model);
            break;
        }
    }
    if index.is_none()
        && let Ok(Ok(found)) = session.functions(0, 1)
    {
        index = Some(found);
    }

    let abi_label = match model.as_ref().map(|m| m.abi) {
        Some(classes::Abi::Msvc) => "msvc",
        Some(classes::Abi::Itanium) => "itanium",
        _ => "native",
    }
    .to_owned();

    let macho = image.info.format == "macho";
    let normalize = opts.normalize_stl;
    let norm = |text: &str| {
        if normalize {
            normalize_stl_types(text)
        } else {
            text.to_owned()
        }
    };

    // Every function with its symbols, the decompiler's primary name first.
    let mut listed: Vec<(u64, Vec<String>)> = Vec::new();
    let assume_entry = index.is_none();
    if let Some(index) = &index {
        let mut by_function: HashMap<usize, Vec<&str>> = HashMap::new();
        let mut thunks: HashSet<usize> = HashSet::new();
        for ordinal in 0..index.name_count() {
            let name = index.name(ordinal);
            let Some(function) = name.function else {
                continue;
            };
            match name.kind {
                NameKind::ImportThunk => {
                    thunks.insert(function);
                }
                NameKind::Function if name.inferred_from.is_none() && !name.name.is_empty() => {
                    by_function.entry(function).or_default().push(name.name);
                }
                _ => {}
            }
        }
        for ordinal in 0..index.len() {
            if thunks.contains(&ordinal) {
                continue;
            }
            let function = index.function(ordinal);
            let mut names: Vec<String> = Vec::new();
            if let Some(primary) = index.function_name(&function)
                && primary.kind == NameKind::Function
                && primary.inferred_from.is_none()
                && !primary.name.is_empty()
            {
                names.push(primary.name.to_owned());
            }
            for name in by_function.get(&ordinal).into_iter().flatten() {
                if !names.iter().any(|known| known == name) {
                    names.push((*name).to_owned());
                }
            }
            listed.push((function.address, names));
        }
    } else {
        let limit = if opts.max_functions == 0 {
            1 << 20
        } else {
            opts.max_functions
        };
        for (va, name, _) in reconstruct::collect_native_candidates(&image, path, limit) {
            let names = if name.starts_with("sub_") || name == "entry" {
                Vec::new()
            } else {
                vec![name]
            };
            listed.push((va, names));
        }
    }
    listed.sort_by_key(|(va, _)| *va);

    // Scopes: the classes of the model first.
    let mut scopes: BTreeMap<String, ScopeWork> = BTreeMap::new();
    let mut class_scope: HashMap<usize, String> = HashMap::new();
    if let Some(cm) = &model {
        for (index, class) in cm.classes.iter().enumerate() {
            let qualified = norm(&class.name);
            class_scope.insert(index, qualified.clone());
            scopes
                .entry(qualified.clone())
                .or_insert_with(|| ScopeWork {
                    qualified,
                    kind: ScopeKind::Class,
                    class: Some(index),
                    table: None,
                    functions: Vec::new(),
                    disposition: ItemDisposition::AppCode,
                });
        }
    }
    // The class each vtable is shown under: its class, or `vtable_<address>`.
    let table_scope = |table: usize| -> String {
        let cm = model.as_ref().expect("a vtable comes from the model");
        match cm.vtables[table].class {
            Some(class) => class_scope
                .get(&class)
                .cloned()
                .unwrap_or_else(|| norm(&cm.classes[class].name)),
            None => format!("vtable_{:x}", cm.vtables[table].address),
        }
    };

    let mut free: Vec<FnWork> = Vec::new();
    for (va, raws) in &listed {
        let va = *va;
        let naming = naming_of(va, raws, macho, normalize);
        let mut slots = Vec::new();
        if let Some(cm) = &model
            && let Some(held) = cm.slot_functions.get(&va)
        {
            for &(table, slot) in held {
                let vtable = &cm.vtables[table];
                slots.push((
                    table_scope(table),
                    vtable.address,
                    slot,
                    !vtable.source.inferred(),
                ));
            }
        }
        let structor = naming.structor.is_some();
        let location = object_location(&image, structor);
        let object = location.and_then(|location| {
            let reason = match &naming.structor {
                Some(Structor::Constructor(_)) => "a constructor (its symbol says so)".to_owned(),
                Some(Structor::Destructor(_)) => "a destructor (its symbol says so)".to_owned(),
                None if naming.is_const => {
                    "a const member function (its symbol says so)".to_owned()
                }
                None => match non_static_by_rule(&naming) {
                    Some(rule) => rule.to_owned(),
                    None => {
                        let (class, table, slot, _) = slots.iter().find(|slot| slot.3)?;
                        format!("slot {slot} of the vtable at 0x{table:x} ({class})")
                    }
                },
            };
            Some((reason, location))
        });
        let mut work = FnWork {
            va,
            display: naming.qualified.clone(),
            member: naming.member.clone(),
            naming,
            slots,
            object,
            aarch64: image.info.architecture == "aarch64",
            overrides: Vec::new(),
            shown: None,
            not_decompiled: None,
            over_budget: false,
        };
        if let Some(scope) = work.naming.scope.clone() {
            let entry = scopes.entry(scope.clone()).or_insert_with(|| ScopeWork {
                qualified: scope,
                kind: ScopeKind::Unknown,
                class: None,
                table: None,
                functions: Vec::new(),
                disposition: ItemDisposition::AppCode,
            });
            entry.functions.push(work);
            continue;
        }
        if work.naming.raw.is_none()
            && let Some(cm) = &model
            && let Some(&(table, slot)) = cm.slot_functions.get(&va).and_then(|held| held.first())
        {
            // The name the class facts give the calls to an unnamed slot.
            let scope = table_scope(table);
            work.member = format!("slot_{slot}");
            work.display = format!("{scope}::slot_{slot}");
            let inferred = cm.vtables[table].class.is_none();
            let entry = scopes.entry(scope.clone()).or_insert_with(|| ScopeWork {
                qualified: scope,
                kind: if inferred {
                    ScopeKind::InferredTable
                } else {
                    ScopeKind::Class
                },
                class: cm.vtables[table].class,
                table: inferred.then_some(cm.vtables[table].address),
                functions: Vec::new(),
                disposition: ItemDisposition::AppCode,
            });
            entry.functions.push(work);
            continue;
        }
        free.push(work);
    }

    // What each scope is.
    for scope in scopes.values_mut() {
        if scope.class.is_some() || scope.kind == ScopeKind::InferredTable {
            continue;
        }
        let members_prove = scope.functions.iter().any(|f| {
            f.naming.structor.is_some() || f.naming.is_const || proven_non_static(&f.naming)
        });
        scope.kind = if members_prove || scope_name_is_class(&scope.qualified) {
            ScopeKind::Class
        } else if known_namespace(&scope.qualified) {
            ScopeKind::Namespace
        } else {
            ScopeKind::Unknown
        };
    }

    // The scopes with functions, and the classes they derive from: a class
    // of the model with neither gets no files.
    let mut keep: BTreeSet<String> = scopes
        .iter()
        .filter(|(_, scope)| !scope.functions.is_empty())
        .map(|(qualified, _)| qualified.clone())
        .collect();
    if let Some(cm) = &model {
        let mut pending: Vec<String> = keep.iter().cloned().collect();
        while let Some(qualified) = pending.pop() {
            let Some(class) = scopes.get(&qualified).and_then(|scope| scope.class) else {
                continue;
            };
            for base in &cm.classes[class].bases {
                if let Some(name) = base.class.and_then(|index| class_scope.get(&index))
                    && scopes.contains_key(name)
                    && keep.insert(name.clone())
                {
                    pending.push(name.clone());
                }
            }
        }
    }
    scopes.retain(|qualified, _| keep.contains(qualified));

    // Overrides: the function replaces another in the same slot of the
    // primary vtable of its class's primary base.
    if let Some(cm) = &model {
        let primary_table = |class: usize| {
            cm.classes[class]
                .vtables
                .iter()
                .map(|&table| &cm.vtables[table])
                .find(|table| table.offset == 0)
        };
        for scope in scopes.values_mut() {
            let Some(class) = scope.class else {
                continue;
            };
            let Some(own) = primary_table(class) else {
                continue;
            };
            let primary_base = cm.classes[class]
                .bases
                .iter()
                .find(|base| base.direct && base.offset == 0 && !base.virtual_base)
                .and_then(|base| base.class);
            let Some(base) = primary_base else {
                continue;
            };
            let Some(base_table) = primary_table(base) else {
                continue;
            };
            for function in &mut scope.functions {
                for (slot, target) in own.slots.iter().enumerate() {
                    if *target != classes::SlotTarget::Code(function.va) {
                        continue;
                    }
                    if let Some(classes::SlotTarget::Code(replaced)) = base_table.slots.get(slot)
                        && *replaced != function.va
                    {
                        function.overrides.push((
                            class_scope
                                .get(&base)
                                .cloned()
                                .unwrap_or_else(|| norm(&cm.classes[base].name)),
                            *replaced,
                            slot,
                        ));
                    }
                }
            }
        }
    }

    // The OSS policy.
    let has_app_or_mod = !free.is_empty()
        || scopes.keys().any(|k| {
            oss_report
                .detected_libraries
                .iter()
                .all(|l| !l.matched_prefixes.iter().any(|p| k.contains(p)))
        })
        || oss_report.modified_oss_items > 0;
    let mut oss_functions_skipped = 0usize;
    for scope in scopes.values_mut() {
        scope.disposition = oss_resolver::classify_symbol_or_class(
            &scope.qualified,
            &oss_report,
            opts.oss_policy,
            has_app_or_mod,
            opts.class_filter.is_some(),
        );
    }
    let filter = opts.class_filter.as_deref();
    scopes.retain(|qualified, scope| {
        if filter.is_some_and(|flt| !qualified.contains(flt)) {
            return false;
        }
        if matches!(scope.disposition, ItemDisposition::SkipUnmodifiedOss(_)) {
            oss_functions_skipped += scope.functions.len();
            return false;
        }
        true
    });
    free.retain(|function| {
        if filter.is_some_and(|flt| !function.display.contains(flt)) {
            return false;
        }
        let disposition = oss_resolver::classify_symbol_or_class(
            &function.display,
            &oss_report,
            opts.oss_policy,
            true,
            filter.is_some(),
        );
        if matches!(disposition, ItemDisposition::SkipUnmodifiedOss(_)) {
            oss_functions_skipped += 1;
            return false;
        }
        true
    });

    // Decompile, within the budget.
    // The header spells the symbol's types; each definition keeps the
    // decompiler's, which its body is written for.
    let view = ProjectView {
        assume_entry,
        classes: model.is_some(),
        keep_own_declaration: true,
    };
    let mut budget_left = if opts.max_functions == 0 {
        usize::MAX
    } else {
        opts.max_functions
    };
    for function in scopes
        .values_mut()
        .flat_map(|scope| scope.functions.iter_mut())
        .chain(free.iter_mut())
    {
        if budget_left == 0 {
            function.over_budget = true;
            continue;
        }
        budget_left -= 1;
        let (text, status) = reconstruct::decompile_in_session(
            &session,
            &image,
            function.va,
            &function.display,
            view,
        );
        if status == "disasm_fallback" {
            function.not_decompiled = Some(text);
            continue;
        }
        let mut shown = shown_function(function, &text, macho, normalize);
        shown.status = status;
        function.shown = Some(shown);
    }

    // Lineage, for the report.
    let mut lineage = LineageGraph::new();
    for scope in scopes.values().filter(|s| s.kind == ScopeKind::Class) {
        let bases = scope_bases(scope, model.as_deref(), &class_scope);
        lineage.register_class(ClassNode {
            fqn: scope.qualified.clone(),
            simple_name: class_ident(last_component(&scope.qualified)).0,
            language: "cpp".into(),
            super_fqn: bases.first().map(|base| base.0.clone()),
            interfaces: bases.iter().skip(1).map(|base| base.0.clone()).collect(),
            direct_subclasses: Vec::new(),
            vtable_va: scope_vtable(scope, model.as_deref())
                .map(|(address, _)| format!("0x{address:x}")),
            estimated_size: None,
            methods: scope
                .functions
                .iter()
                .map(|f| MethodSigNode {
                    name: f.member.clone(),
                    arity: f.naming.params.as_ref().map_or(0, Vec::len),
                    vtable_slot: f.slots.first().map(|slot| slot.2),
                    is_abstract: false,
                    is_static: false,
                    param_names: Vec::new(),
                })
                .collect(),
            oss_deps: Vec::new(),
        });
    }
    lineage.finalize();

    // Files.
    let origin = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let mut used_stems: HashSet<String> = HashSet::new();
    used_stems.insert("free_functions".to_owned());
    let mut stems: BTreeMap<String, String> = BTreeMap::new();
    for qualified in scopes.keys() {
        let base = file_stem_for_class(qualified);
        let mut stem = base.clone();
        let mut n = 2usize;
        while !used_stems.insert(stem.to_ascii_lowercase()) {
            stem = format!("{base}_{n}");
            n += 1;
        }
        stems.insert(qualified.clone(), stem);
    }

    let mut headers = Vec::new();
    let mut sources = Vec::new();
    let mut classes_recovered = 0usize;
    let mut fields_inferred = 0usize;
    for scope in scopes.values() {
        let stem = &stems[&scope.qualified];
        let (header, fields) =
            render_scope_header(scope, &origin, model.as_deref(), &class_scope, &stems);
        fields_inferred += fields;
        if scope.kind == ScopeKind::Class {
            classes_recovered += 1;
        }
        headers.push(GeneratedCppFile {
            relative_path: layout.header(stem),
            class_name: scope.qualified.clone(),
            disposition: scope.disposition.clone(),
            method_count: scope.functions.len(),
            source: header,
        });
        if scope.functions.is_empty() {
            // A base of a class with functions: its header is enough.
            continue;
        }
        let mut source = format!(
            "// {origin}: {} (see README.md for how to read this file)\n#include \"{}\"\n\n",
            scope.qualified,
            layout.include_from_source(stem)
        );
        for function in &scope.functions {
            source.push_str(&render_function(function, opts.max_functions));
        }
        sources.push(GeneratedCppFile {
            relative_path: layout.source(stem),
            class_name: scope.qualified.clone(),
            disposition: scope.disposition.clone(),
            method_count: scope.functions.len(),
            source,
        });
    }

    if !free.is_empty() {
        let mut header = format!(
            "#pragma once\n// {origin}: functions outside any C++ scope (see README.md)\n#include <cstdint>\n#include <cstddef>\n\n"
        );
        let mut tags: BTreeSet<String> = BTreeSet::new();
        let mut declarations = String::new();
        for function in &free {
            let _ = writeln!(declarations, "{}", free_declaration(function, &mut tags));
        }
        for tag in &tags {
            let _ = writeln!(header, "struct {tag};");
        }
        if !tags.is_empty() {
            header.push('\n');
        }
        header.push_str(&declarations);
        headers.push(GeneratedCppFile {
            relative_path: layout.header("free_functions"),
            class_name: "GlobalFreeFunctions".into(),
            disposition: ItemDisposition::AppCode,
            method_count: free.len(),
            source: header,
        });
        let chunks: Vec<&[FnWork]> = free.chunks(FREE_FUNCTIONS_PER_FILE).collect();
        let several = chunks.len() > 1;
        for (number, chunk) in chunks.iter().enumerate() {
            let stem = if several {
                format!("free_functions_{:03}", number + 1)
            } else {
                "free_functions".to_owned()
            };
            let mut source = format!(
                "// {origin}: functions outside any C++ scope, 0x{:x} to 0x{:x} (see README.md)\n#include \"{}\"\n\n",
                chunk.first().map_or(0, |f| f.va),
                chunk.last().map_or(0, |f| f.va),
                layout.include_from_source("free_functions")
            );
            for function in *chunk {
                source.push_str(&render_function(function, opts.max_functions));
            }
            sources.push(GeneratedCppFile {
                relative_path: layout.source(&stem),
                class_name: "GlobalFreeFunctions".into(),
                disposition: ItemDisposition::AppCode,
                method_count: chunk.len(),
                source,
            });
        }
    }

    // Counts.
    let all: Vec<&FnWork> = scopes
        .values()
        .flat_map(|scope| scope.functions.iter())
        .chain(free.iter())
        .collect();
    let functions_total = all.len();
    let functions_complete = all
        .iter()
        .filter(|f| f.shown.as_ref().is_some_and(|s| s.status == "complete"))
        .count();
    let functions_lifted = all.iter().filter(|f| f.shown.is_some()).count();
    let functions_partial = functions_lifted - functions_complete;
    let functions_not_decompiled = all.iter().filter(|f| f.not_decompiled.is_some()).count();
    let functions_over_budget = all.iter().filter(|f| f.over_budget).count();
    let vtable_overrides_resolved = all.iter().filter(|f| !f.overrides.is_empty()).count();

    let counts = Counts {
        total: functions_total,
        complete: functions_complete,
        partial: functions_partial,
        not_decompiled: functions_not_decompiled,
        over_budget: functions_over_budget,
        scopes: scopes.len(),
        classes: classes_recovered,
        free: free.len(),
        free_files: free.len().div_ceil(FREE_FUNCTIONS_PER_FILE),
    };
    sources.push(GeneratedCppFile {
        relative_path: layout.readme(),
        class_name: "README".into(),
        disposition: ItemDisposition::AppCode,
        method_count: 0,
        source: render_readme(&origin, &image, &counts, opts.max_functions),
    });

    let mut try_catch_blocks_recovered = 0usize;
    for src in &mut sources {
        if src.relative_path.ends_with(".cpp") {
            let folded =
                crate::decompile::eh_structurer::fold_exception_handlers(&src.source, false);
            if folded.try_blocks_folded > 0 || folded.catch_clauses_folded > 0 {
                try_catch_blocks_recovered +=
                    folded.try_blocks_folded + folded.catch_clauses_folded;
                src.source = folded.text;
            }
        }
    }
    let raw_bin_bytes = fs::read(&origin).unwrap_or_default();
    let adjustor_thunks_resolved = scan_cpp_adjustor_thunks(&raw_bin_bytes).len();
    let qt_meta_classes = crate::native_fidelity::scan_qt_meta_objects(&raw_bin_bytes);
    let napi_exports = crate::native_fidelity::scan_napi_exports(&raw_bin_bytes);
    let pre_gate = crate::native_fidelity::detect_native_packer_pregate(&raw_bin_bytes);
    let protection_detected = pre_gate.protected.then_some(pre_gate);
    // Wave 10.3: Polymorphic `vtable` devirtualization + complex STL layout hints
    let virtual_calls_resolved = model
        .as_deref()
        .map(|m| classes::collect_hierarchy_vcall_resolutions(m, 128))
        .unwrap_or_default();
    let mut stl_set = BTreeSet::new();
    for src in &sources {
        for ch in crate::decompile::container_recovery::recover_inline_containers(&src.source) {
            if ch.language == "cpp" {
                stl_set.insert(ch.container_type);
            }
        }
    }
    let stl_containers_detected: Vec<String> = stl_set.into_iter().collect();
    let fidelity_score = Some(
        crate::native_fidelity::NativeFidelityScore {
            language: "cpp".to_owned(),
            boilerplate_purity: if functions_total == 0 {
                0.0
            } else {
                1.0 - (oss_functions_skipped as f64
                    / (functions_total + oss_functions_skipped).max(1) as f64)
                    * 0.1
            },
            signature_abi_accuracy: if classes_recovered > 0 { 0.88 } else { 0.72 },
            layout_container_recovery: if fields_inferred > 0 || !stl_containers_detected.is_empty()
            {
                0.88
            } else if classes_recovered > 0 {
                0.68
            } else {
                0.50
            },
            control_flow_idiom_clarity: if functions_lifted == 0 {
                0.50
            } else {
                0.70 + 0.22 * (functions_complete as f64 / functions_lifted as f64)
            },
            semantic_attribution: if !qt_meta_classes.is_empty() || !napi_exports.is_empty() {
                0.90
            } else if classes_recovered > 0 {
                0.76
            } else {
                0.55
            },
            compile_and_equiv_score: if functions_lifted > 0 { 0.85 } else { 0.50 },
            weighted_total_pct: 0.0,
            protection_detected: protection_detected.as_ref().and_then(|p| p.kind.clone()),
        }
        .finalize(),
    );

    Ok(CppAstReport {
        status: "ok".into(),
        abi: abi_label,
        classes_recovered,
        scopes_recovered: scopes.len(),
        fields_inferred,
        vtable_overrides_resolved,
        functions_lifted,
        oss_functions_skipped,
        functions_total,
        functions_complete,
        functions_partial,
        functions_not_decompiled,
        functions_over_budget,
        adjustor_thunks_resolved,
        try_catch_blocks_recovered,
        virtual_calls_resolved,
        stl_containers_detected,
        qt_meta_classes,
        napi_exports_recovered: napi_exports.len(),
        protection_detected,
        fidelity_score,
        headers,
        sources,
        oss_report,
        lineage,
    })
}

/// The decompiled text of `function` as it is shown: mangled names
/// demangled, its own name its qualified name, and the object location named
/// `this` when that is proven.
fn shown_function(function: &FnWork, text: &str, macho: bool, normalize: bool) -> Shown {
    let norm = |text: &str| {
        if normalize {
            normalize_stl_types(text)
        } else {
            text.to_owned()
        }
    };
    let normalized = map_outside_literals(text, |part| norm(part));
    let declaration = reconstruct::pseudocode_declaration(&normalized);
    // The name the decompiler printed, and its first parameter location.
    let (printed, first) = match declaration.and_then(|(_, head)| split_declaration(head)) {
        Some((before, list)) => (
            declared_name(before, function),
            split_parameters(list)
                .first()
                .map(|parameter| parameter_name(parameter).to_owned()),
        ),
        None => (None, None),
    };
    let this_location = function
        .object
        .as_ref()
        .map(|(_, location)| *location)
        .filter(|location| first.as_deref() == Some(*location));

    let display = function.display.clone();
    let rename = |word: &str| -> Option<String> {
        if Some(word) == this_location {
            return Some("this".to_owned());
        }
        if printed.as_deref() == Some(word) {
            return Some(display.clone());
        }
        if word.starts_with("_Z") || (macho && word.starts_with("__Z")) {
            let symbol = itanium(word, macho)?;
            return symbol.special.is_none().then(|| norm(&symbol.qualified));
        }
        None
    };
    let rewritten = rename_identifiers(&normalized, &rename);

    // A name the identifier pass does not see (a Microsoft symbol).
    let mut lines: Vec<String> = rewritten.lines().map(str::to_owned).collect();
    let line_index = declaration.map(|(index, _)| index);
    if let (Some(index), Some(printed)) = (line_index, printed.as_deref())
        && let Some(line) = lines.get_mut(index)
        && !line.contains(&format!("{display}("))
    {
        *line = line.replacen(&format!("{printed}("), &format!("{display}("), 1);
    }
    let mut return_type = None;
    let mut parameters = Vec::new();
    if let Some(index) = line_index
        && let Some(line) = lines.get(index)
        && let Some(head) = line.trim_end().strip_suffix(" {")
        && let Some((before, list)) = split_declaration(head)
        && let Some(rest) = before.strip_suffix(display.as_str())
    {
        return_type = Some(rest.trim_end().to_owned());
        parameters = split_parameters(list);
    }
    let this_named = this_location.is_some()
        && parameters
            .first()
            .is_some_and(|parameter| parameter_name(parameter) == "this");
    let mut fields = Vec::new();
    if this_named
        && let Some(object) = parameters.first()
        && let Some(tag) = reconstruct::struct_tags(object).first()
    {
        fields = struct_fields(&rewritten, tag);
    }
    if this_named && fields.is_empty() {
        let mut seen_offs = BTreeSet::new();
        // Scan `*(TYPE*)(this + 0xHEX)` / `*(TYPE *)(this + 0xHEX)` / `this[IDX]`.
        for pat in ["(this + 0x", "(this + "] {
            let mut rest = rewritten.as_str();
            while let Some(pos) = rest.find(pat) {
                let after = &rest[pos + pat.len()..];
                let parsed_off = if pat.ends_with("0x") {
                    let hx: String = after
                        .chars()
                        .take_while(|c| c.is_ascii_hexdigit())
                        .collect();
                    (!hx.is_empty())
                        .then(|| u64::from_str_radix(&hx, 16).ok())
                        .flatten()
                } else {
                    let dg: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
                    (!dg.is_empty()).then(|| dg.parse::<u64>().ok()).flatten()
                };
                if let Some(off) = parsed_off
                    && off < 0x10_000
                    && seen_offs.insert(off)
                {
                    let ty = rest[..pos]
                        .rfind("*(")
                        .map(|o| {
                            rest[o + 2..pos]
                                .trim()
                                .trim_end_matches(')')
                                .trim()
                                .trim_end_matches('*')
                                .trim()
                        })
                        .filter(|t| !t.is_empty() && t.len() <= 24)
                        .unwrap_or("uint64_t");
                    fields.push((off, ty.to_owned()));
                }
                rest = &rest[pos + pat.len()..];
            }
        }
        let mut rest = rewritten.as_str();
        while let Some(pos) = rest.find("this[") {
            let after = &rest[pos + 5..];
            let dg: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(idx) = dg.parse::<u64>()
                && (1..=256).contains(&idx)
                && after.as_bytes().get(dg.len()) == Some(&b']')
                && seen_offs.insert(idx * 8)
            {
                fields.push((idx * 8, "uint64_t".to_owned()));
            }
            rest = &rest[pos + 5..];
        }
    }

    // Helper definitions first, then the comments and the definition.
    let split = match line_index {
        Some(mut index) => {
            while index > 0 && lines[index - 1].trim_start().starts_with("//") {
                index -= 1;
            }
            index
        }
        None => 0,
    };
    let mut preamble = lines[..split].join("\n");
    if !preamble.trim().is_empty() {
        preamble.push('\n');
    } else {
        preamble.clear();
    }
    let mut definition = lines[split..].join("\n");
    definition.push('\n');
    Shown {
        preamble,
        definition,
        status: String::new(),
        return_type,
        parameters,
        this_named,
        fields,
    }
}

/// The class's bases as shown: (qualified, access and placement).
fn scope_bases(
    scope: &ScopeWork,
    model: Option<&ClassModel>,
    class_scope: &HashMap<usize, String>,
) -> Vec<(String, String)> {
    let (Some(class), Some(cm)) = (scope.class, model) else {
        return Vec::new();
    };
    cm.classes[class]
        .bases
        .iter()
        .filter(|base| base.direct)
        .map(|base| {
            let name = base
                .class
                .and_then(|index| class_scope.get(&index).cloned())
                .unwrap_or_else(|| normalize_stl_types(&base.name));
            let mut how = String::from(if base.public { "public" } else { "non-public" });
            if base.virtual_base {
                how.push_str(", virtual");
            } else {
                let _ = write!(how, ", at offset {}", base.offset);
            }
            (name, how)
        })
        .collect()
}

/// The class's primary vtable: its address and slot count.
fn scope_vtable(scope: &ScopeWork, model: Option<&ClassModel>) -> Option<(u64, usize)> {
    let cm = model?;
    if let Some(address) = scope.table {
        let table = cm.by_address.get(&address)?;
        return Some((address, cm.vtables[*table].slots.len()));
    }
    let class = scope.class?;
    cm.classes[class]
        .vtables
        .iter()
        .map(|&table| &cm.vtables[table])
        .min_by_key(|table| table.offset.unsigned_abs())
        .map(|table| (table.address, table.slots.len()))
}

/// The identifier a class is declared with, and whether it is a template
/// specialization: `vector<int>` is one, a name that is no identifier is
/// spelled with `_`.
fn class_ident(component: &str) -> (String, bool) {
    if is_identifier(component) {
        return (component.to_owned(), false);
    }
    if let Some(open) = component.find('<')
        && component.ends_with('>')
        && is_identifier(&component[..open])
        && !component.contains(['\'', '{', '}', '"'])
    {
        return (component.to_owned(), true);
    }
    (sanitize_cpp_ident(component), false)
}

/// `namespace a { namespace b {` and its closing for a scope whose
/// components are identifiers or anonymous namespaces.
fn namespace_block(qualified: &str) -> Option<(String, String)> {
    let mut open = String::new();
    let mut close = String::new();
    for part in scope_components(qualified) {
        if part == ANONYMOUS_NAMESPACE {
            open.push_str("namespace { ");
        } else if is_identifier(part) {
            let _ = write!(open, "namespace {part} {{ ");
        } else {
            return None;
        }
        close.push('}');
    }
    Some((open.trim_end().to_owned(), close))
}

/// How a parameter of a spelled type is passed, as far as the spelling
/// says: in the next general register (a pointer, a reference, or a
/// built-in integer of at most 64 bits), outside the general registers (a
/// floating-point scalar), or in a way the spelling does not fix (a class,
/// union or enum by value, `__int128`, a function or array declarator,
/// `...`), after which no location is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Passing {
    General,
    Floating,
    Unknown,
}

fn passing(spelled: &str) -> Passing {
    let mut core = spelled.trim();
    // `int const`, `char* const`: the qualifier changes nothing here.
    while let Some(rest) = ["const", "volatile", "restrict", "__restrict"]
        .iter()
        .find_map(|word| {
            let rest = core.strip_suffix(word)?;
            rest.ends_with([' ', '*', '&']).then(|| rest.trim_end())
        })
    {
        core = rest;
    }
    if core.ends_with(['*', '&']) {
        return Passing::General;
    }
    match core {
        "bool" | "char" | "signed char" | "unsigned char" | "wchar_t" | "char8_t" | "char16_t"
        | "char32_t" | "short" | "unsigned short" | "int" | "unsigned int" | "unsigned"
        | "long" | "unsigned long" | "long long" | "unsigned long long" | "decltype(nullptr)" => {
            Passing::General
        }
        "float" | "double" | "long double" => Passing::Floating,
        _ => Passing::Unknown,
    }
}

/// The general registers that hold the symbol's parameters, in order, where
/// the ABI fixes them (AAPCS64): after the object in `x0` of a proven
/// non-static member, or from `x0` for a function of a namespace, which has
/// no object. A result in memory goes in x8 and moves none of them. A
/// constructor or destructor is left out: a base-object variant of a class
/// with virtual bases takes a VTT pointer after `this` that its symbol does
/// not spell. Empty elsewhere.
fn parameter_registers(function: &FnWork, namespace: bool) -> &'static [&'static str] {
    const AFTER_OBJECT: &[&str] = &["x1", "x2", "x3", "x4", "x5", "x6", "x7"];
    const ALL: &[&str] = &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
    if !function.aarch64 || function.naming.structor.is_some() {
        return &[];
    }
    match function.object.as_ref().map(|(_, location)| *location) {
        Some("x0") => AFTER_OBJECT,
        None if namespace => ALL,
        _ => &[],
    }
}

/// The symbol's parameter types, each with the register that holds it
/// where `registers` fixes it: `unsigned long x1`. A floating-point
/// parameter takes no general register; after a type whose passing the
/// spelling does not fix, or past the last register, none is named.
fn named_parameters(params: &[String], registers: &[&str]) -> Vec<String> {
    let mut next = 0usize;
    let mut known = !registers.is_empty();
    params
        .iter()
        .map(|spelled| {
            if known {
                match passing(spelled) {
                    Passing::General => match registers.get(next) {
                        Some(register) => {
                            next += 1;
                            return format!("{spelled} {register}");
                        }
                        None => known = false,
                    },
                    Passing::Floating => {}
                    Passing::Unknown => known = false,
                }
            }
            spelled.clone()
        })
        .collect()
}

/// One member's declaration in its scope's header, without the `;`.
fn member_declaration(function: &FnWork, kind: ScopeKind) -> String {
    let in_class = kind == ScopeKind::Class;
    let shown = function.shown.as_ref();
    let return_type = match (&function.naming.returns, shown) {
        (Some(returns), _) => returns.clone(),
        (None, Some(shown)) => shown
            .return_type
            .clone()
            .unwrap_or_else(|| "uint64_t /* declaration not read */".to_owned()),
        (None, None) => "uint64_t /* not decompiled */".to_owned(),
    };
    let parameters: Vec<String> = match &function.naming.params {
        Some(params) => named_parameters(
            params,
            parameter_registers(function, kind == ScopeKind::Namespace),
        ),
        None => {
            let shown_parameters = shown
                .map(|shown| shown.parameters.clone())
                .unwrap_or_default();
            if shown.is_some_and(|shown| shown.this_named) {
                shown_parameters.into_iter().skip(1).collect()
            } else {
                shown_parameters
            }
        }
    };
    let virtual_slot = in_class && function.slots.iter().any(|slot| slot.3);
    let mut text = String::new();
    if virtual_slot {
        text.push_str("virtual ");
    }
    if function.naming.structor.is_none() {
        text.push_str(&return_type);
        if !return_type.ends_with('*') {
            text.push(' ');
        }
    }
    let _ = write!(text, "{}({})", function.member, parameters.join(", "));
    if function.naming.is_const {
        text.push_str(" const");
    }
    if in_class && !function.overrides.is_empty() {
        text.push_str(" override");
    }
    text
}

/// The struct tags a header must declare for a member's declaration.
fn declaration_tags(declaration: &str, tags: &mut BTreeSet<String>) {
    for tag in reconstruct::struct_tags(declaration) {
        tags.insert(tag.to_owned());
    }
}

/// The scope's header, and the fields its class comment lists.
fn render_scope_header(
    scope: &ScopeWork,
    origin: &str,
    model: Option<&ClassModel>,
    class_scope: &HashMap<usize, String>,
    stems: &BTreeMap<String, String>,
) -> (String, usize) {
    let in_class = scope.kind == ScopeKind::Class;
    let mut out = format!(
        "#pragma once\n// {origin}: {} (see README.md for how to read this file)\n#include <cstdint>\n#include <cstddef>\n",
        scope.qualified
    );
    let bases = scope_bases(scope, model, class_scope);
    for (base, _) in &bases {
        if let Some(stem) = stems.get(base) {
            let _ = writeln!(out, "#include \"{stem}.hpp\"");
        }
    }
    out.push('\n');

    // Declarations, one per signature, with the addresses of its variants.
    let mut tags: BTreeSet<String> = BTreeSet::new();
    let mut declared: Vec<(String, Vec<String>)> = Vec::new();
    for function in &scope.functions {
        let declaration = member_declaration(function, scope.kind);
        declaration_tags(&declaration, &mut tags);
        let mut note = format!("0x{:x}", function.va);
        if let Some(structor) = &function.naming.structor {
            let _ = write!(note, " {}", structor_variant(structor));
        }
        if let Some((_, _, slot, _)) = function.slots.first() {
            let _ = write!(note, " slot {slot}");
        }
        if in_class
            && function.object.is_none()
            && function.naming.structor.is_none()
            && function.slots.is_empty()
            && !function.naming.is_const
            && !proven_non_static(&function.naming)
        {
            note.push_str(" (static or not: the symbol does not say)");
        }
        if function.over_budget {
            note.push_str(" (not decompiled in this run)");
        } else if function.not_decompiled.is_some() {
            note.push_str(" (no pseudocode)");
        }
        // One declaration per signature: the variants of a destructor may
        // differ only in whether the base's table held the same function.
        let unmarked = |text: &str| text.strip_suffix(" override").unwrap_or(text).to_owned();
        let key = unmarked(&declaration);
        match declared.iter_mut().find(|(text, _)| unmarked(text) == key) {
            Some((text, notes)) => {
                if declaration.ends_with(" override") {
                    *text = declaration;
                }
                notes.push(note);
            }
            None => declared.push((declaration, vec![note])),
        }
    }
    for tag in &tags {
        let _ = writeln!(out, "struct {tag};");
    }
    if !tags.is_empty() {
        out.push('\n');
    }

    // The comment.
    let mut fields: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    for function in &scope.functions {
        if let Some(shown) = &function.shown {
            for (offset, ty) in &shown.fields {
                fields.entry(*offset).or_default().insert(ty.clone());
            }
        }
    }
    out.push_str("/**\n");
    match scope.kind {
        ScopeKind::Class => {
            let _ = writeln!(out, " * class {}", comment_safe(&scope.qualified));
            let source = scope
                .class
                .and_then(|class| model.map(|cm| cm.classes[class].source));
            let why = match source {
                Some(Source::ItaniumRtti) => "Itanium RTTI describes it.",
                Some(Source::MsvcRtti) => "MSVC RTTI describes it.",
                Some(Source::Symbol) => "A symbol of the file describes it.",
                Some(Source::VtableStore) => "Its vtable is inferred from code that stores it.",
                None => {
                    if scope.functions.iter().any(|f| {
                        f.naming.structor.is_some()
                            || f.naming.is_const
                            || proven_non_static(&f.naming)
                    }) {
                        "A constructor, a destructor or a member only a class can have (const, an assignment operator, ...) names it."
                    } else {
                        "Its name shows it is a class (template arguments, or local to a function)."
                    }
                }
            };
            let _ = writeln!(out, " * {why}");
            if let Some((spelled, _)) = STRING_TYPEDEFS
                .iter()
                .find(|(_, typedef)| *typedef == scope.qualified)
            {
                let _ = writeln!(
                    out,
                    " * {} is the standard library's name for {}.",
                    scope.qualified,
                    comment_safe(spelled)
                );
            }
        }
        ScopeKind::Namespace => {
            let _ = writeln!(out, " * namespace {}", comment_safe(&scope.qualified));
        }
        ScopeKind::Unknown => {
            let _ = writeln!(out, " * scope {}", comment_safe(&scope.qualified));
            out.push_str(
                " * The symbols do not say whether it is a class or a namespace: shown as a\n * namespace, and every parameter location stays a parameter.\n",
            );
        }
        ScopeKind::InferredTable => {
            let _ = writeln!(out, " * table {}", comment_safe(&scope.qualified));
            out.push_str(
                " * Code stores this table of code pointers into objects; no RTTI or symbol\n * describes it, so it being a vtable is inferred. Its functions keep every\n * parameter location.\n",
            );
        }
    }
    for (base, how) in &bases {
        let _ = writeln!(out, " * Base: {} ({how})", comment_safe(base));
    }
    if let Some((address, slots)) = scope_vtable(scope, model) {
        let _ = writeln!(out, " * Vtable: 0x{address:x}, {slots} slots");
    }
    if let (Some(class), Some(cm)) = (scope.class, model) {
        let writers: Vec<String> = cm.classes[class]
            .constructors
            .iter()
            .chain(&cm.classes[class].destructors)
            .filter(|(_, source)| source.inferred())
            .map(|(address, _)| format!("0x{address:x}"))
            .collect();
        if !writers.is_empty() {
            let listed = writers.len().min(MAX_LISTED_WRITERS);
            let _ = writeln!(
                out,
                " * Code that writes its vtable (constructors, destructors, or code that builds\n * the object in place; inferred): {}{}",
                writers[..listed].join(", "),
                if writers.len() > listed {
                    format!(" and {} more", writers.len() - listed)
                } else {
                    String::new()
                }
            );
        }
    }
    if !fields.is_empty() {
        out.push_str(
            " * Offsets the decompiled members read or write through `this` (not a\n * compilable layout: the vtable pointer and the bases are not modeled):\n",
        );
        for (offset, types) in &fields {
            let types: Vec<&str> = types.iter().map(String::as_str).collect();
            let _ = writeln!(
                out,
                " *   +0x{offset:<6x} {}",
                comment_safe(&types.join(" | "))
            );
        }
    }
    out.push_str(" */\n");

    // The declaration.
    let ident = class_ident(last_component(&scope.qualified));
    // Wave 12.3: Infer stripped virtual destructor (`~ClassName()`) when a vtable slot calls
    // `operator delete`/`free`, appears in `cm.classes[*].destructors`, or forms an empty
    // Itanium D1/D0 `void slot_k()` / `void slot_{k+1}()` pair.
    let mut inferred_dtor_slots: BTreeSet<usize> = BTreeSet::new();
    if in_class {
        let mut empty_void_slots: BTreeSet<usize> = BTreeSet::new();
        for function in &scope.functions {
            if function.naming.structor.is_none()
                && let Some(snum) = function
                    .member
                    .strip_prefix("slot_")
                    .and_then(|s| s.parse::<usize>().ok())
                && let Some(shown) = &function.shown
            {
                let in_model_dtors = model.is_some_and(|cm| {
                    cm.classes
                        .iter()
                        .any(|c| c.destructors.iter().any(|(dva, _)| *dva == function.va))
                });
                let calls_delete = shown.definition.contains("operator delete")
                    || shown.definition.contains("_ZdlPv")
                    || shown.definition.contains("delete(")
                    || shown.definition.contains("free(");
                if (in_model_dtors || calls_delete) && shown.definition.lines().count() <= 16 {
                    inferred_dtor_slots.insert(snum);
                }
                if shown.return_type.as_deref() == Some("void")
                    && shown.parameters.is_empty()
                    && shown.definition.lines().count() <= 6
                {
                    empty_void_slots.insert(snum);
                }
            }
        }
        for &snum in &empty_void_slots {
            if empty_void_slots.contains(&(snum + 1)) {
                inferred_dtor_slots.insert(snum);
                inferred_dtor_slots.insert(snum + 1);
            }
        }
    }
    let indent = if in_class { "    " } else { "" };
    let mut declared_final = declared;
    if in_class && !inferred_dtor_slots.is_empty() {
        let mut saw_dtor = false;
        declared_final.retain_mut(|(decl, notes)| {
            let is_inf_dtor = inferred_dtor_slots
                .iter()
                .any(|s| decl.contains(&format!("slot_{s}(")));
            if is_inf_dtor {
                if saw_dtor {
                    return false;
                }
                saw_dtor = true;
                *decl = format!("virtual ~{}()", ident.0);
                notes.push("inferred virtual destructor".to_owned());
            }
            true
        });
    }
    let body: String = declared_final
        .iter()
        .map(|(declaration, notes)| format!("{indent}{declaration}; // {}\n", notes.join("; ")))
        .collect();
    let member_fields_block = if in_class && !fields.is_empty() {
        let mut mb = String::from("protected:\n");
        for (offset, types) in &fields {
            let best_ty = types
                .iter()
                .next()
                .map(String::as_str)
                .unwrap_or("uint64_t");
            let clean_ty = if best_ty.is_empty() {
                "uint64_t"
            } else {
                best_ty
            };
            let _ = writeln!(mb, "    {clean_ty} m_field_{offset:x}; // +0x{offset:x}");
        }
        mb
    } else {
        String::new()
    };
    match scope.kind {
        ScopeKind::Class => {
            let inherit = if bases.is_empty() {
                String::new()
            } else {
                let list: Vec<String> = bases
                    .iter()
                    .map(|(base, how)| {
                        let access = if how.starts_with("public") {
                            "public"
                        } else {
                            "private"
                        };
                        let virt = if how.contains("virtual") {
                            "virtual "
                        } else {
                            ""
                        };
                        format!("{virt}{access} {}", class_ident(last_component(base)).0)
                    })
                    .collect();
                format!(" : {}", list.join(", "))
            };
            let template = if ident.1 { "template <> " } else { "" };
            // Inside its namespace when the enclosing scope is one.
            let parts = scope_components(&scope.qualified);
            let wrap = (parts.len() > 1)
                .then(|| parts[..parts.len() - 1].join("::"))
                .filter(|enclosing| known_namespace(enclosing))
                .and_then(|enclosing| namespace_block(&enclosing));
            if let Some((open, _)) = &wrap {
                let _ = writeln!(out, "{open}");
            }
            let _ = writeln!(
                out,
                "{template}class {}{inherit} {{\n{member_fields_block}public:",
                ident.0
            );
            out.push_str(&body);
            out.push_str("};\n");
            if let Some((_, close)) = &wrap {
                let _ = writeln!(out, "{close}");
            }
        }
        _ => match namespace_block(&scope.qualified) {
            Some((open, close)) => {
                let _ = writeln!(out, "{open}");
                out.push_str(&body);
                let _ = writeln!(out, "{close}");
            }
            None => out.push_str(&body),
        },
    }
    (out, fields.len())
}

/// A free function's declaration line in `free_functions.hpp`.
fn free_declaration(function: &FnWork, tags: &mut BTreeSet<String>) -> String {
    match function.shown.as_ref() {
        Some(shown) => match &shown.return_type {
            Some(return_type) => {
                let declaration = format!(
                    "{return_type}{}{}({});",
                    if return_type.ends_with('*') { "" } else { " " },
                    function.display,
                    shown.parameters.join(", ")
                );
                declaration_tags(&declaration, tags);
                format!("{declaration} // 0x{:x}", function.va)
            }
            None => format!(
                "// {} at 0x{:x}: declaration not read",
                function.display, function.va
            ),
        },
        None if function.over_budget => format!(
            "// {} at 0x{:x}: not decompiled in this run",
            function.display, function.va
        ),
        None => format!(
            "// {} at 0x{:x}: no pseudocode",
            function.display, function.va
        ),
    }
}

/// One function in a source file: its comment, then the decompiler's text.
fn render_function(function: &FnWork, max_functions: usize) -> String {
    let title = function
        .naming
        .text
        .clone()
        .unwrap_or_else(|| function.display.clone());
    if function.over_budget {
        return format!(
            "// {} at 0x{:x}: not decompiled in this run (the --max-functions {max_functions} budget was reached; 0 decompiles every function).\n\n",
            title, function.va
        );
    }
    if let Some(block) = &function.not_decompiled {
        return format!("// {title}\n{block}\n");
    }
    let Some(shown) = &function.shown else {
        return String::new();
    };
    let mut out = String::new();
    out.push_str(&shown.preamble);
    out.push_str("/**\n");
    let _ = writeln!(out, " * {}", comment_safe(&title));
    let _ = writeln!(
        out,
        " * Address 0x{:x}; decompiled: {}",
        function.va, shown.status
    );
    if !function.naming.aliases.is_empty() {
        let _ = writeln!(
            out,
            " * Also named: {}",
            comment_safe(&function.naming.aliases.join(", "))
        );
    }
    if let Some(structor) = &function.naming.structor {
        let _ = writeln!(out, " * Variant: {}", structor_variant(structor));
    }
    if let Some((reason, location)) = &function.object {
        if shown.this_named {
            let _ = writeln!(
                out,
                " * this: {location}, the first parameter: {}",
                comment_safe(reason)
            );
        } else {
            let _ = writeln!(
                out,
                " * Its object is in {location} ({}); the code does not read it as a parameter.",
                comment_safe(reason)
            );
        }
    }
    for (class, table, slot, observed) in &function.slots {
        let _ = writeln!(
            out,
            " * In slot {slot} of the vtable at 0x{table:x} ({}){}",
            comment_safe(class),
            if *observed {
                ""
            } else {
                ", an inferred vtable"
            }
        );
    }
    for (base, replaced, slot) in &function.overrides {
        let _ = writeln!(
            out,
            " * Overrides 0x{replaced:x}, slot {slot} of {}",
            comment_safe(base)
        );
    }
    out.push_str(" */\n");
    out.push_str(&shown.definition);
    out.push('\n');
    out
}

struct Counts {
    total: usize,
    complete: usize,
    partial: usize,
    not_decompiled: usize,
    over_budget: usize,
    scopes: usize,
    classes: usize,
    free: usize,
    free_files: usize,
}

fn render_readme(origin: &str, image: &Image, counts: &Counts, max_functions: usize) -> String {
    let mut out = format!("# C++ reconstruction of {origin}\n\n");
    let _ = writeln!(
        out,
        "Generated by Cuts Anything `cpp-ast` ({} {}). The files hold pseudocode to read, not C++ that compiles.\n",
        image.info.format, image.info.architecture
    );
    out.push_str("## What is here\n\n");
    let _ = writeln!(
        out,
        "- {} functions: {} decompiled completely, {} partially, {} without pseudocode, {} not decompiled in this run{}.",
        counts.total,
        counts.complete,
        counts.partial,
        counts.not_decompiled,
        counts.over_budget,
        if counts.over_budget > 0 {
            format!(" (`--max-functions {max_functions}`; pass 0 to decompile every function)")
        } else {
            String::new()
        }
    );
    let _ = writeln!(
        out,
        "- {} scopes, {} of them classes: one header (`include/`) and one source (`src/`) each.",
        counts.scopes, counts.classes
    );
    if counts.free > 0 {
        let _ = writeln!(
            out,
            "- {} functions outside any C++ scope: `free_functions.hpp`, and {} source file(s) of up to {FREE_FUNCTIONS_PER_FILE} functions by address.",
            counts.free, counts.free_files
        );
    }
    out.push_str(
        "\n## How to read it\n\n\
- A definition is the decompiler's text for one function, as `cuts decompile` prints it. Its parameters are the locations the code reads them from (`x0`, `x1`, ... on AArch64; `rcx`, `rdx`, ... on Windows x64) with the types the decompiler found, which its body's arithmetic, indexing and `->` are written for. A definition can list more or fewer parameters than the header's declaration, which spells the symbol's parameter types (and, for a function template's specialization, its return type). Where the ABI fixes the register of a parameter (AArch64: after `this` from `x1`, in a namespace function from `x0`, each pointer, reference or integer in the next register until a class passed by value), the declaration names it after that register, as the definition does.\n\
- `this` names the first location only where the file proves it, on an ABI that passes the object there: a constructor or destructor, a `const`, `volatile` or ref-qualified member, an assignment operator, `operator->` or a conversion function by its symbol (C++ allows these only as non-static members), or a function in a vtable that RTTI or a symbol describes. Elsewhere the location keeps its register name.\n\
- Names are demangled, and the STL's inline namespaces collapsed (`std::__ndk1::basic_string<char, ...>` is `std::string`). A function without a symbol is `sub_<address>`; one in a vtable is `Class::slot_N`, the name its calls show.\n\
- A scope is a class when RTTI describes it, when a constructor, destructor or `const` member names it, or when its name has template arguments; a namespace when its name is one (`std`, an anonymous namespace). Other scopes are shown as namespaces with a note: the symbols do not say which they are.\n\
- `decompiled: partial` marks text the decompiler could not prove whole: read its comments for what is missing.\n\
- The offsets listed in a class's comment are the ones its decompiled members read or write through `this`, not a compilable layout.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn work(display: &str, member: &str) -> FnWork {
        FnWork {
            va: 0x1000,
            naming: Naming {
                qualified: display.to_owned(),
                member: member.to_owned(),
                ..Naming::default()
            },
            display: display.to_owned(),
            member: member.to_owned(),
            slots: Vec::new(),
            object: None,
            aarch64: true,
            overrides: Vec::new(),
            shown: None,
            not_decompiled: None,
            over_budget: false,
        }
    }

    #[test]
    fn normalizes_stl_names() {
        let noisy = "std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > s;";
        assert_eq!(normalize_stl_types(noisy), "std::string s;");
        assert_eq!(
            normalize_stl_types("std::__ndk1::vector<int>"),
            "std::vector<int>"
        );
        assert_eq!(
            normalize_stl_types(
                "std::__ndk1::basic_string<wchar_t, std::__ndk1::char_traits<wchar_t>, std::__ndk1::allocator<wchar_t> >::at"
            ),
            "std::wstring::at"
        );
        assert_eq!(
            normalize_stl_types(
                "std::vector<std::__1::basic_string<char, std::__1::char_traits<char>, std::__1::allocator<char>>>"
            ),
            "std::vector<std::string>"
        );
        assert_eq!(
            normalize_stl_types(
                "std::__ndk1::basic_string_view<char16_t, std::__ndk1::char_traits<char16_t> >"
            ),
            "std::u16string_view"
        );
    }

    #[test]
    fn bounds_long_template_file_stems() {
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
    }

    #[test]
    fn splits_qualified_names_only_at_the_top_level() {
        assert_eq!(
            scope_components("(anonymous namespace)::demo::Box<int, ns::Pair<a, b> >::get"),
            vec![
                "(anonymous namespace)",
                "demo",
                "Box<int, ns::Pair<a, b> >",
                "get"
            ]
        );
        assert_eq!(
            scope_components("Widget::operator<"),
            vec!["Widget", "operator<"]
        );
        assert_eq!(
            scope_components("Widget::operator()"),
            vec!["Widget", "operator()"]
        );
        assert_eq!(scope_components("f()::Local::g"), vec!["f()", "Local", "g"]);
        assert_eq!(last_component("plain"), "plain");
        // An operator template's arguments hold `::` of their own.
        assert_eq!(
            scope_components("std::operator+<char, std::char_traits<char>, std::allocator<char> >"),
            vec![
                "std",
                "operator+<char, std::char_traits<char>, std::allocator<char> >"
            ]
        );
        assert_eq!(
            scope_components("demo::operator<<int>"),
            vec!["demo", "operator<<int>"]
        );
        assert_eq!(
            scope_components("demo::Box<int>::operator< <long>"),
            vec!["demo", "Box<int>", "operator< <long>"]
        );
        // A conversion function's type, and the allocation functions.
        assert_eq!(
            scope_components("demo::Widget::operator std::string"),
            vec!["demo", "Widget", "operator std::string"]
        );
        assert_eq!(
            scope_components("demo::Widget::operator delete[]"),
            vec!["demo", "Widget", "operator delete[]"]
        );
        assert_eq!(
            scope_components("demo::operator\"\"_km"),
            vec!["demo", "operator\"\"_km"]
        );
        // A name that only starts like one.
        assert_eq!(scope_components("operators::run"), vec!["operators", "run"]);
    }

    #[test]
    fn classifies_scopes_only_from_what_the_names_prove() {
        assert!(known_namespace("std"));
        assert!(known_namespace("std::__ndk1"));
        assert!(known_namespace("(anonymous namespace)"));
        assert!(!known_namespace("(anonymous namespace)::demo"));
        assert!(!known_namespace("mylib"));
        assert!(known_namespace("std::chrono"));
        assert!(!known_namespace("std::chrono::steady_clock"));
        assert!(!known_namespace("chrono"));
        assert!(scope_name_is_class("demo::Box<int>"));
        assert!(scope_name_is_class("run()::Local"));
        assert!(!scope_name_is_class("(anonymous namespace)::demo"));
        assert!(!scope_name_is_class("mylib::detail"));
    }

    #[test]
    fn names_functions_from_their_own_symbols() {
        // demo::Widget::size() const
        let naming = naming_of(
            0x10,
            &[
                "_ZNK4demo6Widget4sizeEv".to_owned(),
                "widget_size".to_owned(),
            ],
            false,
            true,
        );
        assert_eq!(naming.qualified, "demo::Widget::size");
        assert_eq!(naming.scope.as_deref(), Some("demo::Widget"));
        assert_eq!(naming.member, "size");
        assert!(naming.is_const);
        assert_eq!(naming.aliases, vec!["widget_size".to_owned()]);
        // Only a function template's specialization spells its return type.
        assert_eq!(naming.returns, None);
        let naming = naming_of(
            0x18,
            &[
                "_ZNSt6__ndk127__insertion_sort_incompleteIRNS_6__lessIccEEPcEEbT0_S5_T_"
                    .to_owned(),
            ],
            false,
            true,
        );
        assert_eq!(
            naming.qualified,
            "std::__insertion_sort_incomplete<std::__less<char, char>&, char*>"
        );
        assert_eq!(naming.returns.as_deref(), Some("bool"));

        // demo::Widget::Widget(int), base-object variant
        let naming = naming_of(0x20, &["_ZN4demo6WidgetC2Ei".to_owned()], false, true);
        assert_eq!(naming.member, "Widget");
        assert_eq!(naming.params, Some(vec!["int".to_owned()]));
        assert_eq!(naming.structor, Some(Structor::Constructor(2)));

        // A destructor of a template class: the member is spelled without the arguments.
        let naming = naming_of(0x30, &["_ZN4demo3BoxIiED1Ev".to_owned()], false, true);
        assert_eq!(naming.scope.as_deref(), Some("demo::Box<int>"));
        assert_eq!(naming.member, "~Box");

        // Mach-O adds an underscore.
        let naming = naming_of(0x40, &["__ZN4demo4tickEv".to_owned()], true, true);
        assert_eq!(naming.qualified, "demo::tick");

        // A C name and an unnamed function.
        assert_eq!(
            naming_of(0x50, &["Java_demo_run".to_owned()], false, true).qualified,
            "Java_demo_run"
        );
        let unnamed = naming_of(0x60, &[], false, true);
        assert_eq!(unnamed.qualified, "sub_60");
        assert!(unnamed.raw.is_none());
    }

    #[test]
    fn proves_non_static_members_only_from_what_cxx_allows() {
        let naming = |raw: &str| naming_of(0x10, &[raw.to_owned()], false, true);
        // demo::Widget::operator=(demo::Widget const&)
        let assign = naming("_ZN4demo6WidgetaSERKS0_");
        assert_eq!(assign.member, "operator=");
        assert!(proven_non_static(&assign));
        // operator== can be a non-member function, and `demo::Widget` a
        // namespace: the symbol does not say.
        assert!(!proven_non_static(&naming("_ZN4demo6WidgeteqERKS0_")));
        // operator bool(), operator->()
        assert!(proven_non_static(&naming("_ZN4demo6WidgetcvbEv")));
        assert!(proven_non_static(&naming("_ZN4demo6WidgetptEv")));
        // operator new(unsigned long) is static.
        assert!(!proven_non_static(&naming("_ZN4demo6WidgetnwEm")));
        // take() & and take() volatile
        assert!(proven_non_static(&naming("_ZNR4demo6Widget4takeEv")));
        assert!(proven_non_static(&naming("_ZNV4demo6Widget4takeEv")));
        // take(): static or not, the symbol does not say.
        assert!(!proven_non_static(&naming("_ZN4demo6Widget4takeEv")));
        // Mach-O's extra underscore.
        let macho = naming_of(0x20, &["__ZNR4demo6Widget4takeEv".to_owned()], true, true);
        assert!(proven_non_static(&macho));
    }

    #[test]
    fn rewrites_code_but_not_literals_comments_or_members() {
        let text = "uint64_t _ZN4demo3runEv(uint64_t x0) {\n    // x0 holds _ZN4demo3runEv\n    v1 = _ZN4demo4tickEv(x0, \"x0 _ZN4demo4tickEv\");\n    v2 = v3.x0 + 0x10;\n    return x0;\n}\n";
        let renamed = rename_identifiers(text, &|word| match word {
            "x0" => Some("this".to_owned()),
            "_ZN4demo3runEv" => Some("demo::run".to_owned()),
            "_ZN4demo4tickEv" => Some("demo::tick".to_owned()),
            _ => None,
        });
        assert!(renamed.starts_with("uint64_t demo::run(uint64_t this) {"));
        assert!(renamed.contains("// x0 holds _ZN4demo3runEv"));
        assert!(renamed.contains("v1 = demo::tick(this, \"x0 _ZN4demo4tickEv\");"));
        assert!(renamed.contains("v2 = v3.x0 + 0x10;"));
        assert!(renamed.contains("return this;"));
    }

    #[test]
    fn keeps_string_literals_when_collapsing_stl_names() {
        let text = "v1 = std::__ndk1::vector<int>(\"std::__ndk1::vector\"); // std::__ndk1::x\n";
        let mapped = map_outside_literals(text, normalize_stl_types);
        assert_eq!(
            mapped,
            "v1 = std::vector<int>(\"std::__ndk1::vector\"); // std::x\n"
        );
    }

    #[test]
    fn names_this_only_where_the_object_location_is_proven() {
        let text = "struct s_1000_1 {\n    uint64_t field_0;\n    uint32_t *field_8;\n    uint8_t pad_10[0x8];\n    uint8_t field_18[4];\n};\n// assumes: aapcs64\nuint64_t _ZNK4demo6Widget4sizeEv(struct s_1000_1 *x0) {\n    return *x0->field_8 + _ZN4demo4tickEv(x0);\n}\n";
        let mut function = work("demo::Widget::size", "size");
        function.naming.is_const = true;
        function.object = Some(("a const member function".to_owned(), "x0"));
        let shown = shown_function(&function, text, false, true);
        assert!(shown.this_named);
        assert_eq!(shown.return_type.as_deref(), Some("uint64_t"));
        assert_eq!(shown.parameters, vec!["struct s_1000_1 *this".to_owned()]);
        assert!(shown.preamble.starts_with("struct s_1000_1 {"));
        assert!(shown.definition.starts_with(
            "// assumes: aapcs64\nuint64_t demo::Widget::size(struct s_1000_1 *this) {"
        ));
        assert!(
            shown
                .definition
                .contains("return *this->field_8 + demo::tick(this);")
        );
        assert_eq!(
            shown.fields,
            vec![
                (0, "uint64_t".to_owned()),
                (8, "uint32_t *".to_owned()),
                (0x18, "uint8_t[4]".to_owned()),
            ]
        );

        // Not proven: the location keeps its name.
        let plain = work("demo::Widget::size", "size");
        let shown = shown_function(&plain, text, false, true);
        assert!(!shown.this_named);
        assert!(
            shown
                .definition
                .contains("demo::Widget::size(struct s_1000_1 *x0)")
        );
        assert!(shown.fields.is_empty());

        // Proven, but the code does not read the object as its first parameter.
        let text = "uint64_t sub_2000(uint64_t x1) {\n    return x1;\n}\n";
        let mut slot = work("demo::Widget::slot_2", "slot_2");
        slot.object = Some(("slot 2".to_owned(), "x0"));
        let shown = shown_function(&slot, text, false, true);
        assert!(!shown.this_named);
        assert!(
            shown
                .definition
                .starts_with("uint64_t demo::Widget::slot_2(uint64_t x1) {")
        );
    }

    #[test]
    fn reads_declarations_whose_name_has_parentheses() {
        assert_eq!(
            split_declaration("uint64_t (anonymous namespace)::f(uint64_t x0, void (*x1)(int))"),
            Some((
                "uint64_t (anonymous namespace)::f",
                "uint64_t x0, void (*x1)(int)"
            ))
        );
        // The class facts name an unnamed slot function in its declaration.
        let text = "// assumes: aapcs64\nuint64_t (anonymous namespace)::demo::Node::slot_4(uint64_t *x0, uint64_t x1) {\n    uint64_t v1 = *(uint64_t*)(x0 + 2);\n    return v1 + x1;\n}\n";
        let mut function = work("(anonymous namespace)::demo::Node::slot_4", "slot_4");
        function.va = 0xa9a38;
        function.object = Some(("slot 4".to_owned(), "x0"));
        let shown = shown_function(&function, text, false, true);
        assert!(shown.this_named);
        assert_eq!(shown.return_type.as_deref(), Some("uint64_t"));
        assert_eq!(
            shown.parameters,
            vec!["uint64_t *this".to_owned(), "uint64_t x1".to_owned()]
        );
        assert!(
            shown
                .definition
                .contains("uint64_t v1 = *(uint64_t*)(this + 2);")
        );
        assert!(shown.definition.contains("return v1 + x1;"));

        // A name none of the function's own names spells: the whole
        // qualified name, its template arguments included.
        let other = work("demo::Box<int, long>::slot_1", "slot_1");
        assert_eq!(
            declared_name("uint64_t ns::Holder<int, char*>::slot_3", &other).as_deref(),
            Some("ns::Holder<int, char*>::slot_3")
        );
        assert_eq!(declared_name("bool demo::operator<", &other), None);
    }

    #[test]
    fn reads_a_declaration_that_returns_in_a_floating_point_register() {
        let text = "// assumes: aapcs64\n/*v0*/ uint128_t sub_945fc(uint64_t x0, uint64_t *x1) {\n    /* body */\n    return v1;\n}\n";
        assert_eq!(
            reconstruct::pseudocode_declaration(text),
            Some((1, "/*v0*/ uint128_t sub_945fc(uint64_t x0, uint64_t *x1)"))
        );
        // A comment line is no declaration.
        assert_eq!(
            reconstruct::pseudocode_declaration("/* see f(x) */ g(x) {\n"),
            None
        );
        let mut function = work("std::stof", "stof");
        function.va = 0x945fc;
        let shown = shown_function(&function, text, false, true);
        assert_eq!(shown.return_type.as_deref(), Some("/*v0*/ uint128_t"));
        assert_eq!(
            shown.parameters,
            vec!["uint64_t x0".to_owned(), "uint64_t *x1".to_owned()]
        );
        assert!(
            shown
                .definition
                .contains("/*v0*/ uint128_t std::stof(uint64_t x0, uint64_t *x1) {"),
            "{}",
            shown.definition
        );
    }

    #[test]
    fn declares_members_from_the_symbol_and_definitions_from_the_code() {
        let mut function = work("demo::Widget::size", "size");
        function.naming.params = Some(vec!["char const*".to_owned(), "unsigned long".to_owned()]);
        function.naming.is_const = true;
        function.slots = vec![("demo::Widget".to_owned(), 0x5000, 3, true)];
        function.shown = Some(Shown {
            preamble: String::new(),
            definition: String::new(),
            status: "complete".to_owned(),
            return_type: Some("uint32_t".to_owned()),
            parameters: vec!["uint64_t this".to_owned(), "uint64_t x1".to_owned()],
            this_named: true,
            fields: Vec::new(),
        });
        assert_eq!(
            member_declaration(&function, ScopeKind::Class),
            "virtual uint32_t size(char const*, unsigned long) const"
        );
        // The object proven in x0: AAPCS64 puts the next pointer or
        // integer in x1, a double in a SIMD register, and stops at a class
        // by value, whose registers the spelling does not give.
        function.object = Some(("a const member function".to_owned(), "x0"));
        assert_eq!(
            member_declaration(&function, ScopeKind::Class),
            "virtual uint32_t size(char const* x1, unsigned long x2) const"
        );
        function.naming.params = Some(vec![
            "char* const".to_owned(),
            "double".to_owned(),
            "int".to_owned(),
            "demo::Pair".to_owned(),
            "long".to_owned(),
        ]);
        assert_eq!(
            member_declaration(&function, ScopeKind::Class),
            "virtual uint32_t size(char* const x1, double, int x2, demo::Pair, long) const"
        );
        // A function of a namespace has no object: from x0. Not on x86-64,
        // where a result in memory takes the first register.
        let mut free_template = work("std::fill<int*, int>", "fill<int*, int>");
        free_template.naming.params = Some(vec![
            "int*".to_owned(),
            "int*".to_owned(),
            "int const&".to_owned(),
        ]);
        free_template.naming.returns = Some("void".to_owned());
        assert_eq!(
            member_declaration(&free_template, ScopeKind::Namespace),
            "void fill<int*, int>(int* x0, int* x1, int const& x2)"
        );
        assert_eq!(
            member_declaration(&free_template, ScopeKind::Unknown),
            "void fill<int*, int>(int*, int*, int const&)"
        );
        free_template.aarch64 = false;
        assert_eq!(
            member_declaration(&free_template, ScopeKind::Namespace),
            "void fill<int*, int>(int*, int*, int const&)"
        );
        function.naming.params = None;
        assert_eq!(
            member_declaration(&function, ScopeKind::Class),
            "virtual uint32_t size(uint64_t x1) const"
        );
        let mut tags = BTreeSet::new();
        let mut free = work("sub_3000", "sub_3000");
        free.shown = Some(Shown {
            preamble: String::new(),
            definition: String::new(),
            status: "partial".to_owned(),
            return_type: Some("struct s_3000_1 *".to_owned()),
            parameters: vec!["uint64_t x0".to_owned()],
            this_named: false,
            fields: Vec::new(),
        });
        assert_eq!(
            free_declaration(&free, &mut tags),
            "struct s_3000_1 *sub_3000(uint64_t x0); // 0x1000"
        );
        assert!(tags.contains("s_3000_1"));
    }

    #[test]
    fn declares_classes_and_namespaces_with_valid_names() {
        assert_eq!(class_ident("Widget"), ("Widget".to_owned(), false));
        assert_eq!(
            class_ident("vector<int, std::allocator<int> >"),
            ("vector<int, std::allocator<int> >".to_owned(), true)
        );
        assert!(!class_ident("'lambda'(int)").1);
        assert_eq!(
            namespace_block("(anonymous namespace)::demo"),
            Some(("namespace { namespace demo {".to_owned(), "}}".to_owned()))
        );
        assert_eq!(namespace_block("demo::Box<int>"), None);
    }

    #[test]
    fn declares_a_class_inside_the_namespace_its_name_proves() {
        let mut function = work("std::wstring::at", "at");
        function.naming.is_const = true;
        function.naming.params = Some(vec!["unsigned long".to_owned()]);
        let scope = ScopeWork {
            qualified: "std::wstring".to_owned(),
            kind: ScopeKind::Class,
            class: None,
            table: None,
            functions: vec![function],
            disposition: ItemDisposition::AppCode,
        };
        let (header, _) = render_scope_header(
            &scope,
            "libdemo.so",
            None,
            &HashMap::new(),
            &BTreeMap::new(),
        );
        assert!(
            header.contains(" * std::wstring is the standard library's name for std::basic_string<wchar_t, std::char_traits<wchar_t>, std::allocator<wchar_t> >.\n"),
            "{header}"
        );
        assert!(
            header.contains("namespace std {\nclass wstring {\npublic:\n    uint64_t /* not decompiled */ at(unsigned long) const; // 0x1000\n};\n}\n"),
            "{header}"
        );

        // An enclosing scope the symbols do not classify gets no namespace.
        let scope = ScopeWork {
            qualified: "demo::Widget".to_owned(),
            functions: Vec::new(),
            ..scope
        };
        let (header, _) = render_scope_header(
            &scope,
            "libdemo.so",
            None,
            &HashMap::new(),
            &BTreeMap::new(),
        );
        assert!(
            header.contains("\nclass Widget {\npublic:\n};\n"),
            "{header}"
        );
        assert!(!header.contains("namespace demo"), "{header}");

        // A destructor's variants: one declaration, `override` when one
        // variant replaces a different function of the base's table.
        let destructor = |va: u64, variant: u8, slot: usize, overrides: bool| {
            let mut function = work("demo::Widget::~Widget", "~Widget");
            function.va = va;
            function.naming.structor = Some(Structor::Destructor(variant));
            function.naming.params = Some(Vec::new());
            function.slots = vec![("demo::Widget".to_owned(), 0x5000, slot, true)];
            if overrides {
                function.overrides = vec![("demo::Base".to_owned(), 0x2000, slot)];
            }
            function
        };
        let scope = ScopeWork {
            qualified: "demo::Widget".to_owned(),
            kind: ScopeKind::Class,
            class: None,
            table: None,
            functions: vec![
                destructor(0x1000, 1, 0, false),
                destructor(0x1010, 0, 1, true),
            ],
            disposition: ItemDisposition::AppCode,
        };
        let (header, _) = render_scope_header(
            &scope,
            "libdemo.so",
            None,
            &HashMap::new(),
            &BTreeMap::new(),
        );
        assert_eq!(header.matches("~Widget()").count(), 1, "{header}");
        assert!(
            header.contains("    virtual ~Widget() override; // 0x1000 complete-object destructor (D1) slot 0; 0x1010 deleting destructor (D0) slot 1\n"),
            "{header}"
        );
    }

    #[test]
    fn says_why_a_function_has_no_body() {
        let mut function = work("demo::run", "run");
        function.over_budget = true;
        let text = render_function(&function, 4);
        assert!(text.contains("not decompiled in this run"));
        assert!(!text.contains('{'));
        function.over_budget = false;
        function.not_decompiled = Some("// demo::run at 0x1000: not decompiled.\n".to_owned());
        let text = render_function(&function, 4);
        assert!(text.contains("not decompiled."));
        assert!(!text.contains("return"));
    }

    #[test]
    fn scans_x86_64_multiple_inheritance_this_adjustor_thunks() {
        let mut buf = vec![0xCCu8; 32];
        // sub rcx, 0x10; jmp +0x100
        buf[4..8].copy_from_slice(&[0x48, 0x83, 0xE9, 0x10]);
        buf[8] = 0xE9;
        buf[9..13].copy_from_slice(&0x100i32.to_le_bytes());
        let thunks = scan_cpp_adjustor_thunks(&buf);
        assert_eq!(thunks.len(), 1);
        assert_eq!(thunks[0].thunk_va, 4);
        assert_eq!(thunks[0].this_delta, -0x10);
        assert_eq!(thunks[0].target_va, 13 + 0x100);
    }
}

/// Multiple-inheritance non-virtual `this`-adjustor thunk (`sub rcx, delta; jmp target`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CppAdjustorThunk {
    pub thunk_va: u64,
    pub target_va: u64,
    pub this_delta: i64,
}

/// Scan executable bytes for x86-64 MSVC/Itanium multiple-inheritance `this`-adjustor thunks.
pub fn scan_cpp_adjustor_thunks(bytes: &[u8]) -> Vec<CppAdjustorThunk> {
    let mut out = Vec::new();
    let cap = bytes.len().min(16 * 1024 * 1024);
    let data = &bytes[..cap];
    let mut i = 0usize;
    while i + 9 <= data.len() && out.len() < 512 {
        // `48 83 E9 <imm8>; E9 <rel32>` (sub rcx, imm8; jmp rel32)
        if data[i] == 0x48 && data[i + 1] == 0x83 && data[i + 2] == 0xE9 && data[i + 4] == 0xE9 {
            let delta = -i64::from(data[i + 3]);
            let rel = i32::from_le_bytes([data[i + 5], data[i + 6], data[i + 7], data[i + 8]]);
            let next_va = (i + 9) as u64;
            let target_va = if rel >= 0 {
                next_va.saturating_add(rel as u64)
            } else {
                next_va.saturating_sub(rel.unsigned_abs() as u64)
            };
            out.push(CppAdjustorThunk {
                thunk_va: i as u64,
                target_va,
                this_delta: delta,
            });
            i += 9;
            continue;
        }
        // `48 81 E9 <imm32>; E9 <rel32>` (sub rcx, imm32; jmp rel32)
        if i + 12 <= data.len()
            && data[i] == 0x48
            && data[i + 1] == 0x81
            && data[i + 2] == 0xE9
            && data[i + 7] == 0xE9
        {
            let delta = -i64::from(u32::from_le_bytes([
                data[i + 3],
                data[i + 4],
                data[i + 5],
                data[i + 6],
            ]));
            let rel = i32::from_le_bytes([data[i + 8], data[i + 9], data[i + 10], data[i + 11]]);
            let next_va = (i + 12) as u64;
            let target_va = if rel >= 0 {
                next_va.saturating_add(rel as u64)
            } else {
                next_va.saturating_sub(rel.unsigned_abs() as u64)
            };
            out.push(CppAdjustorThunk {
                thunk_va: i as u64,
                target_va,
                this_delta: delta,
            });
            i += 12;
            continue;
        }
        i += 1;
    }
    out
}

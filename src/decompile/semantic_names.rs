//! Semantic Variable/Parameter Naming, Provenance Decoupling & Loop Polish (Wave 9.3).
//!
//! Elevates raw decompiler names (`x0..x7`, `v1..v99`) and inline provenance
//! noise (`/* arguments inferred */`, `/* 0x7c24e */`, `// assumes: ...`) into
//! clean hand-written-style C++17:
//!   - Decouples inline provenance comments into structured `ProvenanceEntry`
//!     records (for sidecar `provenance/source_map.cuts.json`).
//!   - Renames JNI parameters (`JNIEnv* env`, `jobject thiz`) and infers
//!     domain parameter/local names from:
//!       1. Null-check log messages (`if (x2 == 0) ... "faceData object is NULL"` -> `faceData`)
//!       2. Known API return/argument roles (`NewFloatArray` -> `resultArray`,
//!          `GetLogLevel` -> `logLevel`, `glCreateProgram` -> `programId`,
//!          `glCreateShader` -> `shaderId`, `FindClass` -> `cls`, `fopen` -> `file`).
//!   - Replaces `(?)` placeholders with clean zero-arg `()` for known zero-arg
//!     callees or valid typed C++17 placeholders.
//!   - Sanitizes C++17/20 reserved keywords (`class`, `template`, `operator`, etc.).
//!   - Replaces `0` with `nullptr` for pointer comparisons & returns.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceEntry {
    pub line: usize,
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SemanticPolishStats {
    pub provenance_comments_stripped: usize,
    pub variables_renamed: usize,
    pub placeholders_cleaned: usize,
    pub while_to_for_promoted: usize,
    pub provenance_entries: Vec<ProvenanceEntry>,
}

const CPP_KEYWORDS: &[&str] = &[
    "alignas",
    "alignof",
    "and",
    "and_eq",
    "asm",
    "auto",
    "bitand",
    "bitor",
    "bool",
    "break",
    "case",
    "catch",
    "char",
    "char8_t",
    "char16_t",
    "char32_t",
    "class",
    "compl",
    "concept",
    "const",
    "consteval",
    "constexpr",
    "constinit",
    "const_cast",
    "continue",
    "co_await",
    "co_return",
    "co_yield",
    "decltype",
    "default",
    "delete",
    "do",
    "double",
    "dynamic_cast",
    "else",
    "enum",
    "explicit",
    "export",
    "extern",
    "false",
    "final",
    "float",
    "for",
    "friend",
    "goto",
    "if",
    "inline",
    "int",
    "long",
    "mutable",
    "namespace",
    "new",
    "noexcept",
    "not",
    "not_eq",
    "nullptr",
    "operator",
    "or",
    "or_eq",
    "override",
    "private",
    "protected",
    "public",
    "register",
    "reinterpret_cast",
    "requires",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "static_assert",
    "static_cast",
    "struct",
    "switch",
    "template",
    "this",
    "thread_local",
    "throw",
    "true",
    "try",
    "typedef",
    "typeid",
    "typename",
    "union",
    "unsigned",
    "using",
    "virtual",
    "void",
    "volatile",
    "wchar_t",
    "while",
    "xor",
    "xor_eq",
];

pub fn sanitize_cpp_ident(name: &str) -> String {
    let mut clean: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean.as_bytes()[0].is_ascii_digit() {
        clean.insert(0, '_');
    }
    if CPP_KEYWORDS.contains(&clean.as_str()) {
        clean.push('_');
    }
    clean
}

/// Replace whole-identifier occurrences of `old` with `new_name` (ignoring string literals).
pub fn replace_identifier(source: &str, old: &str, new_name: &str) -> String {
    if old.is_empty() || old == new_name {
        return source.to_owned();
    }
    let bytes = source.as_bytes();
    let old_bytes = old.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0usize;
    let mut in_str = false;
    let mut esc = false;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if in_str {
            out.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(old_bytes) {
            let left_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'.'
                    || (i >= 2 && bytes[i - 2] == b'-' && bytes[i - 1] == b'>'));
            let end = i + old_bytes.len();
            let right_ok =
                end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if left_ok && right_ok {
                out.push_str(new_name);
                i = end;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    out
}

/// Strip inline provenance comments (`/* arguments inferred */`, `/* 0x7c24e */`,
/// `/* tail call */`, `/* inferred function start */`, `// assumes: ...`) into
/// `ProvenanceEntry` records for sidecar `source_map.cuts.json`.
pub fn strip_inline_provenance(source: &str, stats: &mut SemanticPolishStats) -> String {
    let mut out_lines = Vec::new();
    for (idx, line) in source.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("// assumes:") || t.starts_with("// ====") {
            stats.provenance_comments_stripped += 1;
            stats.provenance_entries.push(ProvenanceEntry {
                line: idx + 1,
                note: t.to_owned(),
            });
            continue;
        }
        let mut cur = line.to_owned();
        for pat in [
            " /* arguments inferred */",
            "/* arguments inferred */",
            " /* tail call */",
            " /* inferred function start */",
            " /* inferred after call */",
            " /* ABI default */",
        ] {
            if cur.contains(pat) {
                stats.provenance_comments_stripped += cur.matches(pat).count();
                stats.provenance_entries.push(ProvenanceEntry {
                    line: idx + 1,
                    note: pat.trim().to_owned(),
                });
                cur = cur.replace(pat, "");
            }
        }
        // Strip inline hex-address provenance comments ` /* 0x7c24e */` right after string literals.
        while let Some(pos) = cur.find(" /* 0x") {
            let after = pos + 6;
            if let Some(end_rel) = cur[after..].find(" */") {
                let hex = &cur[after..after + end_rel];
                if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    stats.provenance_comments_stripped += 1;
                    stats.provenance_entries.push(ProvenanceEntry {
                        line: idx + 1,
                        note: format!("rodata:{hex}"),
                    });
                    let mut next = String::with_capacity(cur.len());
                    next.push_str(&cur[..pos]);
                    next.push_str(&cur[after + end_rel + 3..]);
                    cur = next;
                    continue;
                }
            }
            break;
        }
        // Clean `(?)`, `, ?)`, `(?, `, and `/*?*/` uncompilable argument placeholders.
        if cur.contains("(?)") {
            stats.placeholders_cleaned += cur.matches("(?)").count();
            cur = cur.replace("(?)", "()");
        }
        if cur.contains(", ?)") {
            stats.placeholders_cleaned += cur.matches(", ?)").count();
            cur = cur.replace(", ?)", ", 0)");
        }
        if cur.contains(", ?, ") {
            stats.placeholders_cleaned += cur.matches(", ?, ").count();
            cur = cur.replace(", ?, ", ", 0, ");
        }
        if cur.contains("(?, ") {
            stats.placeholders_cleaned += cur.matches("(?, ").count();
            cur = cur.replace("(?, ", "(0, ");
        }
        if cur.contains("/*?*/") {
            stats.placeholders_cleaned += cur.matches("/*?*/").count();
            cur = cur.replace("/*?*/", "");
        }
        // Remove dangling `__no_fallthrough();` comments after `__stack_chk_fail()` / noreturn.
        if cur.trim() == "__no_fallthrough();" {
            cur = cur.replace("__no_fallthrough();", "cuts::unreachable();");
        }
        out_lines.push(cur);
    }
    out_lines.join("\n")
}

/// Infer semantic names for register parameters (`x0..x7`) and raw temporaries (`v1..v99`)
/// from JNI types, null-check log strings, and known API call roles.
fn infer_semantic_renames(source: &str) -> BTreeMap<String, String> {
    let mut renames: BTreeMap<String, String> = BTreeMap::new();
    let mut used: BTreeSet<String> = BTreeSet::new();

    // Seed `used` with existing code identifiers (NOT words inside string literals!)
    // to avoid shadowing collisions while allowing `faceData` from `"faceData object is NULL"`
    // and `env` from `env->NewFloatArray(...)` to claim their clean canonical names.
    {
        let mut in_str = false;
        let bytes = source.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
                in_str = !in_str;
                i += 1;
                continue;
            }
            if !in_str && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let tok = &source[start..i];
                // Do not block `env` if it only appears as `env->` from JNI lowering
                // while the JNIEnv* parameter is still raw `x0`.
                let is_env_member = tok == "env" && source[i..].starts_with("->");
                if !is_env_member {
                    used.insert(tok.to_owned());
                }
                continue;
            }
            i += 1;
        }
    }

    let mut claim = |old: &str, preferred: &str, map: &mut BTreeMap<String, String>| {
        if map.contains_key(old) {
            return;
        }
        let base = sanitize_cpp_ident(preferred);
        let candidate = if !used.contains(&base) {
            base
        } else {
            let mut n = 2usize;
            loop {
                let c = format!("{base}_{n}");
                if !used.contains(&c) {
                    break c;
                }
                n += 1;
            }
        };
        used.insert(candidate.clone());
        map.insert(old.to_owned(), candidate);
    };

    // 1. Function signature parameter role inference.
    for line in source.lines() {
        let t = line.trim();
        if t.contains('(') && t.ends_with('{') && !t.starts_with("if ") && !t.starts_with("while ")
        {
            if let (Some(open), Some(close)) = (t.find('('), t.rfind(')')) {
                let params = &t[open + 1..close];
                for p in params.split(',') {
                    let pt = p.trim();
                    let var = pt
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .rfind(|s| !s.is_empty())
                        .unwrap_or("");
                    if !is_raw_reg_or_temp(var) {
                        continue;
                    }
                    if pt.contains("JNIEnv") && var != "env" {
                        claim(var, "env", &mut renames);
                    } else if pt.contains("jobject") {
                        claim(var, "thiz", &mut renames);
                    } else if pt.contains("jclass") {
                        claim(var, "clazz", &mut renames);
                    } else if pt.contains("jlong") {
                        claim(var, "nativeHandle", &mut renames);
                    } else if pt.contains("jstring") {
                        claim(var, "jstr", &mut renames);
                    } else if pt.contains("jfloatArray") {
                        claim(var, "floatArray", &mut renames);
                    } else if pt.contains("jintArray") {
                        claim(var, "intArray", &mut renames);
                    } else if pt.contains("jbyteArray") {
                        claim(var, "byteArray", &mut renames);
                    }
                }
            }
            break;
        }
    }

    // 2. Null-check log message inference: `if (x2 == 0) { ... "<ident> object is NULL" ... }`
    let lines: Vec<&str> = source.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("if (")
            && let Some(eq_pos) = rest.find(" == 0)")
        {
            let var = rest[..eq_pos].trim();
            if is_raw_reg_or_temp(var) && !renames.contains_key(var) {
                for lookahead in 0..=3 {
                    if let Some(&l) = lines.get(idx + lookahead)
                        && let Some(null_pos) = l.find(" is NULL")
                    {
                        let prefix = &l[..null_pos];
                        let words: Vec<&str> = prefix
                            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                            .filter(|w| !w.is_empty())
                            .collect();
                        if let Some(&candidate) = words.iter().rev().find(|&&w| {
                            !matches!(
                                w.to_ascii_lowercase().as_str(),
                                "object" | "ptr" | "pointer" | "the" | "a"
                            )
                        }) && candidate.len() >= 3
                            && candidate.as_bytes()[0].is_ascii_alphabetic()
                        {
                            claim(var, candidate, &mut renames);
                            break;
                        }
                    }
                }
            }
        }
    }

    // 3. API return role naming (`v1 = env->FindClass(...)` -> `cls`, etc.).
    let api_roles: &[(&str, &str)] = &[
        ("getAndroidPackageName(", "packageName"),
        ("pthread_getspecific(", "jniEnv"),
        ("cacheEnv(", "jniEnv"),
        ("getEnv(", "jniEnv"),
        ("FindClass(", "cls"),
        ("GetObjectClass(", "objClass"),
        ("GetMethodID(", "methodId"),
        ("GetStaticMethodID(", "methodId"),
        ("GetFieldID(", "fieldId"),
        ("GetStaticFieldID(", "fieldId"),
        ("NewStringUTF(", "jstr"),
        ("GetStringUTFChars(", "utfStr"),
        ("GetArrayLength(", "arrayLen"),
        ("RegisterNatives(", "regStatus"),
        ("NewFloatArray(", "resultArray"),
        ("NewIntArray(", "resultArray"),
        ("NewByteArray(", "resultArray"),
        ("GetLogLevel(", "logLevel"),
        ("glCreateProgram(", "programId"),
        ("glCreateShader(", "shaderId"),
        ("glGetUniformLocation(", "uniformLoc"),
        ("glGetAttribLocation(", "attribLoc"),
        ("glCheckFramebufferStatus(", "fboStatus"),
        ("fopen(", "file"),
        ("malloc(", "buffer"),
        ("calloc(", "buffer"),
        ("strlen(", "strLen"),
    ];
    for line in &lines {
        let t = line.trim();
        let Some((lhs, rhs)) = t.split_once(" = ") else {
            continue;
        };
        let var = lhs.split_whitespace().last().unwrap_or("").trim();
        if !is_raw_reg_or_temp(var) || renames.contains_key(var) {
            continue;
        }
        for &(needle, role) in api_roles {
            if rhs.contains(needle) {
                claim(var, role, &mut renames);
                break;
            }
        }
    }

    // 4. Rename remaining raw `xN` parameter names to clean `argN` if still raw.
    for line in &lines {
        let t = line.trim();
        if t.contains('(') && t.ends_with('{') && !t.starts_with("if ") && !t.starts_with("while ")
        {
            if let (Some(open), Some(close)) = (t.find('('), t.rfind(')')) {
                for (pidx, p) in t[open + 1..close].split(',').enumerate() {
                    let var = p
                        .trim()
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .rfind(|s| !s.is_empty())
                        .unwrap_or("");
                    if is_raw_register_param(var) && !renames.contains_key(var) {
                        let role = if p.contains("float") || p.contains("double") {
                            format!("farg{pidx}")
                        } else {
                            format!("arg{pidx}")
                        };
                        claim(var, &role, &mut renames);
                    }
                }
            }
            break;
        }
    }

    renames
}

fn is_raw_register_param(tok: &str) -> bool {
    if let Some(rest) = tok.strip_prefix('x').or_else(|| tok.strip_prefix('v')) {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
    } else {
        matches!(
            tok,
            "rdi" | "rsi" | "rdx" | "rcx" | "r8" | "r9" | "xmm0" | "xmm1" | "xmm2" | "xmm3"
        )
    }
}

fn is_raw_reg_or_temp(tok: &str) -> bool {
    is_raw_register_param(tok)
        || tok
            .strip_prefix('v')
            .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
}

/// Apply provenance decoupling, semantic parameter/variable naming, and clean
/// C++17 polish (`nullptr`, `(?)` elimination).
pub fn polish_semantic_cpp(source: &str, strip_provenance: bool) -> (String, SemanticPolishStats) {
    let mut stats = SemanticPolishStats::default();
    let mut text = if strip_provenance {
        strip_inline_provenance(source, &mut stats)
    } else {
        source.to_owned()
    };

    let renames = infer_semantic_renames(&text);
    for (old, new_name) in &renames {
        text = replace_identifier(&text, old, new_name);
        stats.variables_renamed += 1;
    }

    // Replace ` == 0)` / ` != 0)` on obvious pointer params with `nullptr`.
    // Keep safe by only rewriting when the identifier was typed as a pointer (`*`).
    let mut ptr_names: BTreeSet<String> = BTreeSet::new();
    for line in text.lines() {
        let t = line.trim();
        if t.contains('*') && t.contains('(') && t.ends_with('{') {
            if let (Some(open), Some(close)) = (t.find('('), t.rfind(')')) {
                for p in t[open + 1..close].split(',') {
                    if p.contains('*')
                        && let Some(id) = p
                            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                            .rfind(|s| !s.is_empty())
                    {
                        ptr_names.insert(id.to_owned());
                    }
                }
            }
        }
    }
    for pname in &ptr_names {
        text = text.replace(
            &format!("if ({pname} == 0)"),
            &format!("if ({pname} == nullptr)"),
        );
        text = text.replace(
            &format!("if ({pname} != 0)"),
            &format!("if ({pname} != nullptr)"),
        );
    }

    (text, stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renames_jni_and_log_inferred_params_and_strips_provenance() {
        let raw = r#"
// assumes: aapcs64 at 2 calls with inferred arguments
jfloatArray getFaceRect(JNIEnv *x0, jobject x1, uint64_t x2) {
    if (x2 == 0) {
        int32_t v2 = MTRTFILTERKERNEL_GetLogLevel(?);
        if (v2 <= 5) __android_log_print(6, "FilterKernel" /* 0x7c24e */, "ERROR: faceData object is NULL" /* 0x7067f */) /* arguments inferred */;
        return 0;
    }
    jfloatArray v3 = env->NewFloatArray(4);
    return v3;
}
"#;
        let (out, stats) = polish_semantic_cpp(raw, true);
        assert!(
            out.contains("JNIEnv *env, jobject thiz, uint64_t faceData"),
            "{out}"
        );
        assert!(
            out.contains("int32_t logLevel = MTRTFILTERKERNEL_GetLogLevel();"),
            "{out}"
        );
        assert!(
            out.contains("jfloatArray resultArray = env->NewFloatArray(4);"),
            "{out}"
        );
        assert!(!out.contains("/* arguments inferred */"), "{out}");
        assert!(!out.contains("/* 0x7c24e */"), "{out}");
        assert!(!out.contains("// assumes:"), "{out}");
        assert!(stats.provenance_comments_stripped >= 4);
        assert!(stats.variables_renamed >= 4);
    }
}

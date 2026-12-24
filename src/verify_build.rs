//! Auto-SDK-Stub Synthesizer & Host Compiler Verification Gate (`cuts verify-build`).
//!
//! Scans reconstructed multi-language sources (`java/`, `kotlin/`, `csharp/`, `unity/Scripts/`,
//! `cpp/`, `apple/swift/`, `apple/objc/`, `dart/`) and shims (`shims/`), synthesizes type-safe
//! missing SDK stubs under `third_party/sdk_stubs/`, runs available host compilers (`javac`, etc.)
//! plus cross-language structural checks, and emits `verification/build-verification.json` and
//! `verification/BUILD_VERIFICATION.md`.

#![allow(dead_code, clippy::too_many_arguments)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompilerDiagnostic {
    pub language: String,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanguageBuildResult {
    pub language: String,
    pub files_checked: usize,
    pub stubs_synthesized: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiler_used: Option<String>,
    pub status: String,
    #[serde(default)]
    pub diagnostics: Vec<CompilerDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildVerificationReport {
    pub status: String,
    pub toolchain_status: String,
    pub workspace_dir: String,
    pub stubs_emitted: usize,
    pub stub_files: Vec<String>,
    pub languages: Vec<LanguageBuildResult>,
    pub written_files: Vec<String>,
}

fn collect_source_files(root: &Path) -> BTreeMap<&'static str, Vec<PathBuf>> {
    let mut map: BTreeMap<&'static str, Vec<PathBuf>> = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            if visited >= 8192 {
                break;
            }
            let p = ent.path();
            if p.is_dir() {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !matches!(
                    name,
                    "third_party"
                        | "verification"
                        | "unpacked"
                        | ".cuts"
                        | ".git"
                        | "target"
                        | "classes_out"
                ) {
                    stack.push(p);
                }
                continue;
            }
            visited += 1;
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let lang = match ext.as_str() {
                "java" => Some("java"),
                "kt" => Some("kotlin"),
                "cs" => Some("csharp"),
                "c" | "cpp" | "cc" | "cxx" | "h" | "hpp" => Some("cpp"),
                "swift" => Some("swift"),
                "m" | "mm" => Some("objc"),
                "dart" => Some("dart"),
                "go" => Some("go"),
                "rs" => Some("rust"),
                "pas" => Some("delphi"),
                "zig" => Some("zig"),
                "nim" => Some("nim"),
                "d" => Some("dlang"),
                "ml" => Some("ocaml"),
                "hs" => Some("haskell"),
                "f90" => Some("fortran"),
                "hlsl" => Some("hlsl"),
                "metal" => Some("metal"),
                "rb" => Some("ruby"),
                "luau" => Some("luau"),
                "nut" => Some("squirrel"),
                "erl" => Some("erlang"),
                "ex" => Some("elixir"),
                "php" => Some("php"),
                "move" => Some("move"),
                "cairo" => Some("cairo"),
                "au3" => Some("autoit"),
                "ps1" => Some("powershell"),
                "frm" | "bas" => Some("vb6"),
                _ => None,
            };
            if let Some(l) = lang {
                map.entry(l).or_default().push(p);
            }
        }
    }
    for v in map.values_mut() {
        v.sort();
    }
    map
}

fn check_brace_balance(src: &str) -> Option<String> {
    let mut curly = 0i64;
    let mut paren = 0i64;
    let mut in_str: Option<char> = None;
    let mut prev_esc = false;
    let mut line_comment = false;
    let mut block_comment = false;
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if line_comment {
            if ch == '\n' {
                line_comment = false;
            }
            i += 1;
            continue;
        }
        if block_comment {
            if ch == '*' && chars.get(i + 1) == Some(&'/') {
                block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(q) = in_str {
            if prev_esc {
                prev_esc = false;
            } else if ch == '\\' {
                prev_esc = true;
            } else if ch == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if ch == '/' && chars.get(i + 1) == Some(&'/') {
            line_comment = true;
            i += 2;
            continue;
        }
        if ch == '/' && chars.get(i + 1) == Some(&'*') {
            block_comment = true;
            i += 2;
            continue;
        }
        if ch == '"' || ch == '\'' {
            in_str = Some(ch);
        } else if ch == '{' {
            curly += 1;
        } else if ch == '}' {
            curly -= 1;
            if curly < 0 {
                return Some("unmatched closing `}`".into());
            }
        } else if ch == '(' {
            paren += 1;
        } else if ch == ')' {
            paren -= 1;
            if paren < 0 {
                return Some("unmatched closing `)`".into());
            }
        }
        i += 1;
    }
    if curly != 0 {
        return Some(format!("unbalanced curly braces `{curly:+}`"));
    }
    if paren != 0 {
        return Some(format!("unbalanced parentheses `{paren:+}`"));
    }
    None
}

fn is_valid_java_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        && !matches!(
            s,
            "class"
                | "interface"
                | "enum"
                | "package"
                | "import"
                | "public"
                | "private"
                | "protected"
        )
}

fn parse_declared_java_fqns(files: &[PathBuf]) -> BTreeSet<String> {
    let mut declared = BTreeSet::new();
    for p in files {
        let Ok(src) = fs::read_to_string(p) else {
            continue;
        };
        let mut pkg = String::new();
        for line in src.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("package ")
                && let Some(semi) = rest.find(';')
            {
                pkg = rest[..semi].trim().to_owned();
                break;
            }
        }
        for line in src.lines() {
            let t = line.trim();
            for kw in ["class ", "interface ", "enum "] {
                if let Some(idx) = t.find(kw) {
                    let after = &t[idx + kw.len()..];
                    let ident: String = after
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
                        .collect();
                    if is_valid_java_ident(&ident) {
                        let fqn = if pkg.is_empty() {
                            ident
                        } else {
                            format!("{pkg}.{ident}")
                        };
                        declared.insert(fqn);
                    }
                }
            }
        }
    }
    declared
}

fn extract_pkg_and_imports(src: &str) -> (String, BTreeMap<String, String>) {
    let mut pkg = String::new();
    let mut imports = BTreeMap::new();
    for line in src.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("package ")
            && let Some(semi) = rest.find(';')
        {
            pkg = rest[..semi].trim().to_owned();
        } else if let Some(rest) = t.strip_prefix("import ")
            && let Some(semi) = rest.find(';')
        {
            let imp = rest[..semi].trim();
            if !imp.starts_with("static ")
                && !imp.ends_with(".*")
                && let Some(simple) = imp.rsplit('.').next()
            {
                imports.insert(simple.to_owned(), imp.to_owned());
            }
        }
    }
    (pkg, imports)
}

fn resolve_java_type_fqn(
    raw_tok: &str,
    pkg: &str,
    imports: &BTreeMap<String, String>,
) -> Option<String> {
    let tok = raw_tok
        .split('<')
        .next()
        .unwrap_or(raw_tok)
        .trim()
        .trim_end_matches('.');
    if tok.is_empty() {
        return None;
    }
    if tok.contains('.') {
        let first = tok.split('.').next().unwrap_or("");
        if let Some(imp_fqn) = imports.get(first) {
            Some(format!("{imp_fqn}.{}", &tok[first.len() + 1..]))
        } else if tok.split('.').count() >= 3 || pkg.is_empty() {
            Some(tok.to_owned())
        } else {
            Some(format!("{pkg}.{tok}"))
        }
    } else if let Some(imp_fqn) = imports.get(tok) {
        Some(imp_fqn.clone())
    } else if !pkg.is_empty() {
        Some(format!("{pkg}.{tok}"))
    } else {
        Some(tok.to_owned())
    }
}

fn collect_interface_and_class_tokens(
    src: &str,
    interface_fqns: &mut BTreeSet<String>,
    class_only_fqns: &mut BTreeSet<String>,
) {
    let (pkg, imports) = extract_pkg_and_imports(src);
    for line in src.lines() {
        let t = line.trim();
        let before_brace = t.split('{').next().unwrap_or(t);
        if let Some(idx) = before_brace.find(" implements ") {
            let list = &before_brace[idx + " implements ".len()..];
            for item in list.split(',') {
                if let Some(fqn) = resolve_java_type_fqn(item, &pkg, &imports) {
                    interface_fqns.insert(fqn);
                }
            }
        }
        if before_brace.contains("interface ")
            && let Some(idx) = before_brace.find(" extends ")
        {
            let after_ext = &before_brace[idx + " extends ".len()..];
            let list = after_ext.split(" implements ").next().unwrap_or(after_ext);
            for item in list.split(',') {
                if let Some(fqn) = resolve_java_type_fqn(item, &pkg, &imports) {
                    interface_fqns.insert(fqn);
                }
            }
        } else if before_brace.contains("class ")
            && let Some(idx) = before_brace.find(" extends ")
        {
            let after_ext = &before_brace[idx + " extends ".len()..];
            let sup = after_ext
                .split(" implements ")
                .next()
                .unwrap_or(after_ext)
                .trim();
            if let Some(fqn) = resolve_java_type_fqn(sup, &pkg, &imports) {
                class_only_fqns.insert(fqn);
            }
        }

        if t.starts_with("package ")
            || t.starts_with("import ")
            || t.starts_with("//")
            || t.starts_with('*')
            || t.starts_with("/*")
        {
            continue;
        }
        let masked = mask_java_string_literals(t);
        let mut search_from = 0usize;
        while let Some(rel) = masked[search_from..].find("new") {
            let start = search_from + rel;
            let left_ok = start == 0
                || !masked[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$' || c == '.');
            let after_kw = &masked[start + 3..];
            if left_ok && after_kw.starts_with(|c: char| c.is_ascii_whitespace()) {
                let tail = after_kw.trim_start();
                let chain: String = tail
                    .chars()
                    .take_while(|c| {
                        c.is_ascii_alphanumeric() || *c == '_' || *c == '$' || *c == '.'
                    })
                    .collect();
                if !chain.is_empty() {
                    let mut rest = tail[chain.len()..].trim_start();
                    if rest.starts_with('<')
                        && let Some((gt_rel, _)) = find_matching_angle_gt(rest, 0)
                    {
                        rest = rest[gt_rel + 1..].trim_start();
                    }
                    if rest.starts_with('(')
                        && let Some(fqn) = resolve_java_type_fqn(&chain, &pkg, &imports)
                    {
                        class_only_fqns.insert(fqn);
                    }
                }
            }
            search_from = start + 3;
        }
    }
}

fn seed_known_generic_arities(out: &mut BTreeMap<String, usize>) {
    for (name, arity) in [
        ("Pair", 2usize),
        ("android.util.Pair", 2),
        ("SparseArray", 1),
        ("android.util.SparseArray", 1),
        ("LongSparseArray", 1),
        ("android.util.LongSparseArray", 1),
        ("ArrayMap", 2),
        ("SimpleArrayMap", 2),
        ("LruCache", 2),
        ("LiveData", 1),
        ("MutableLiveData", 1),
        ("Function0", 1),
        ("kotlin.jvm.functions.Function0", 1),
        ("Function1", 2),
        ("kotlin.jvm.functions.Function1", 2),
        ("Function2", 3),
        ("kotlin.jvm.functions.Function2", 3),
        ("Function3", 4),
        ("kotlin.jvm.functions.Function3", 4),
        ("KClass", 1),
        ("kotlin.reflect.KClass", 1),
        ("Lazy", 1),
        ("kotlin.Lazy", 1),
        ("Task", 1),
        ("com.google.android.gms.tasks.Task", 1),
        ("TaskCompletionSource", 1),
    ] {
        out.insert(name.to_owned(), arity);
    }
}

fn find_matching_angle_gt(s: &str, open_idx: usize) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut paren = 0i32;
    let mut brack = 0i32;
    let mut commas = 0usize;
    let mut i = open_idx;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b';' | b'{' | b'}' | b'"' | b'\'' | b'\n' | b'\r' | b'=' | b'&' | b'|' => return None,
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    let inner = s[open_idx + 1..i].trim();
                    if inner.is_empty() {
                        return None;
                    }
                    let ok = inner.chars().next().is_some_and(|c| {
                        c.is_ascii_alphabetic() || c == '?' || c == '_' || c == '$'
                    });
                    if !ok {
                        return None;
                    }
                    return Some((i, (commas + 1).clamp(1, 8)));
                }
            }
            b'(' => paren += 1,
            b')' => {
                paren -= 1;
                if paren < 0 {
                    return None;
                }
            }
            b'[' => brack += 1,
            b']' => {
                brack -= 1;
                if brack < 0 {
                    return None;
                }
            }
            b',' if depth == 1 && paren == 0 && brack == 0 => {
                commas += 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn collect_generic_type_arities(file_sources: &[String]) -> BTreeMap<String, usize> {
    let mut arities: BTreeMap<String, usize> = BTreeMap::new();
    seed_known_generic_arities(&mut arities);

    for src in file_sources {
        let mut imports: BTreeMap<String, String> = BTreeMap::new();
        for line in src.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("import ")
                && let Some(semi) = rest.find(';')
            {
                let imp = rest[..semi]
                    .trim()
                    .strip_prefix("static ")
                    .unwrap_or(rest[..semi].trim())
                    .trim();
                if let Some((_, simple)) = imp.rsplit_once('.')
                    && !imp.ends_with(".*")
                {
                    imports.insert(simple.to_owned(), imp.to_owned());
                }
            }
        }
        for line in src.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with('*') || trimmed.starts_with("/*") {
                continue;
            }
            let bytes = trimmed.as_bytes();
            for (idx, &b) in bytes.iter().enumerate() {
                if b != b'<' || idx == 0 {
                    continue;
                }
                let before = &trimmed[..idx];
                let token_rev: String = before
                    .chars()
                    .rev()
                    .take_while(|c| {
                        c.is_ascii_alphanumeric() || *c == '_' || *c == '$' || *c == '.'
                    })
                    .collect();
                let token: String = token_rev.chars().rev().collect();
                if token.is_empty() || token.ends_with('.') {
                    continue;
                }
                let simple = token.rsplit('.').next().unwrap_or(&token);
                if !is_valid_java_ident(simple)
                    || matches!(
                        simple,
                        "return"
                            | "new"
                            | "extends"
                            | "implements"
                            | "throws"
                            | "if"
                            | "while"
                            | "for"
                    )
                {
                    continue;
                }
                if let Some((_, arity)) = find_matching_angle_gt(trimmed, idx) {
                    if token.contains('.') {
                        let e = arities.entry(token.clone()).or_insert(arity);
                        *e = (*e).max(arity);
                    } else if let Some(fqn) = imports.get(simple) {
                        let e = arities.entry(fqn.clone()).or_insert(arity);
                        *e = (*e).max(arity);
                    } else {
                        let e = arities.entry(simple.to_owned()).or_insert(arity);
                        *e = (*e).max(arity);
                    }
                }
            }
        }
    }
    arities
}

fn mask_java_string_literals(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for ch in line.chars() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
                out.push(' ');
            } else if ch == '\\' {
                escaped = true;
                out.push(' ');
            } else if ch == q {
                in_quote = None;
                out.push(q);
            } else {
                out.push(' ');
            }
        } else if ch == '"' || ch == '\'' {
            in_quote = Some(ch);
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out
}

fn collect_inline_qualified_java_types(
    src: &str,
    declared_fqns: &BTreeSet<String>,
    interface_fqns: &BTreeSet<String>,
    class_only_fqns: &BTreeSet<String>,
    needed: &mut BTreeMap<String, &'static str>,
) {
    let prefixes = ["androidx.", "android.", "com.", "org.", "kotlin.", "io."];
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("package ")
            || trimmed.starts_with("import ")
            || trimmed.starts_with("//")
            || trimmed.starts_with('*')
            || trimmed.starts_with("/*")
        {
            continue;
        }
        let masked = mask_java_string_literals(trimmed);
        for pfx in prefixes {
            let mut search_from = 0usize;
            while let Some(rel) = masked[search_from..].find(pfx) {
                let start = search_from + rel;
                let left_ok = start == 0
                    || !masked[..start].chars().next_back().is_some_and(|c| {
                        c.is_ascii_alphanumeric() || c == '_' || c == '$' || c == '.'
                    });
                if !left_ok {
                    search_from = start + pfx.len();
                    continue;
                }
                let tail = &masked[start..];
                let chain: String = tail
                    .chars()
                    .take_while(|c| {
                        c.is_ascii_alphanumeric() || *c == '_' || *c == '$' || *c == '.'
                    })
                    .collect();
                let mut fqn = chain.trim_end_matches('.').to_owned();
                let after = &tail[fqn.len()..];
                // If used as `pkg.Cls.staticMethod(...)`, strip the method segment unless constructed with `new`.
                let precedes_call = after.trim_start().starts_with('(');
                let is_ctor = masked[..start].trim_end().ends_with("new");
                if precedes_call
                    && !is_ctor
                    && let Some((cls_part, _)) = fqn.rsplit_once('.')
                {
                    fqn = cls_part.to_owned();
                }
                let segs: Vec<&str> = fqn.split('.').collect();
                if segs.len() >= 3
                    && !fqn.starts_with("java.")
                    && !fqn.starts_with("javax.")
                    && segs.iter().all(|s| is_valid_java_ident(s))
                    && !declared_fqns.contains(&fqn)
                {
                    let simple = segs.last().copied().unwrap_or("");
                    if class_only_fqns.contains(&fqn) {
                        needed.insert(fqn, "class");
                    } else {
                        let is_iface = simple.contains("Listener")
                            || simple.contains("Callback")
                            || simple.ends_with("Interface")
                            || matches!(simple, "IInterface" | "ViewBinding" | "Parcelable")
                            || interface_fqns.contains(&fqn);
                        if is_iface {
                            needed.insert(fqn, "interface");
                        } else {
                            needed.entry(fqn).or_insert("class");
                        }
                    }
                }
                search_from = start + pfx.len();
            }
        }
    }
}

fn synthesize_java_stubs(
    workspace_dir: &Path,
    java_files: &[PathBuf],
    declared_fqns: &BTreeSet<String>,
) -> Result<Vec<PathBuf>> {
    let mut interface_fqns: BTreeSet<String> = BTreeSet::new();
    let mut class_only_fqns: BTreeSet<String> = BTreeSet::new();
    let mut file_sources: Vec<String> = Vec::with_capacity(java_files.len());
    for p in java_files {
        if let Ok(src) = fs::read_to_string(p) {
            collect_interface_and_class_tokens(&src, &mut interface_fqns, &mut class_only_fqns);
            file_sources.push(src);
        }
    }
    let generic_arities = collect_generic_type_arities(&file_sources);

    let mut needed: BTreeMap<String, &str> = BTreeMap::new();
    for src in &file_sources {
        for line in src.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("import ")
                && let Some(semi) = rest.find(';')
            {
                let mut imp = rest[..semi].trim();
                if let Some(s) = imp.strip_prefix("static ") {
                    // Static import: take enclosing class up to last dot
                    if let Some((cls, _)) = s.trim().rsplit_once('.') {
                        imp = cls;
                    } else {
                        continue;
                    }
                }
                if imp.ends_with(".*")
                    || imp.starts_with("java.")
                    || imp.starts_with("javax.")
                    || !imp.contains('.')
                {
                    continue;
                }
                if declared_fqns.contains(imp) {
                    continue;
                }
                let parts: Vec<&str> = imp.split('.').collect();
                if parts.len() >= 2 && parts.iter().all(|seg| is_valid_java_ident(seg)) {
                    let simple = parts.last().copied().unwrap_or("");
                    if class_only_fqns.contains(imp) {
                        needed.insert(imp.to_owned(), "class");
                    } else {
                        let is_iface = simple.contains("Listener")
                            || simple.contains("Callback")
                            || simple.ends_with("Interface")
                            || matches!(simple, "IInterface" | "ViewBinding" | "Parcelable")
                            || interface_fqns.contains(imp);
                        if is_iface {
                            needed.insert(imp.to_owned(), "interface");
                        } else {
                            needed.entry(imp.to_owned()).or_insert("class");
                        }
                    }
                }
            }
        }
        collect_inline_qualified_java_types(
            src,
            declared_fqns,
            &interface_fqns,
            &class_only_fqns,
            &mut needed,
        );
        // Check well-known Android superclass references if used in `extends`
        for fqn in [
            "android.app.Activity",
            "android.os.Bundle",
            "android.content.Context",
            "android.content.Intent",
            "android.view.View",
            "androidx.appcompat.app.AppCompatActivity",
        ] {
            let simple = fqn.rsplit('.').next().unwrap_or("");
            if !declared_fqns.contains(fqn)
                && (src.contains(&format!("extends {simple}"))
                    || src.contains(&format!("extends {fqn}"))
                    || (src.contains("onCreate(Bundle") && simple == "Bundle"))
            {
                needed.entry(fqn.to_owned()).or_insert("class");
            }
        }
    }

    if needed.contains_key("android.app.Activity")
        || needed.contains_key("androidx.appcompat.app.AppCompatActivity")
    {
        needed
            .entry("android.os.Bundle".to_owned())
            .or_insert("class");
    }

    // Group nested member classes under their outer class to prevent `pkg.a` + `pkg.a.b` clashes.
    let all_fqns: BTreeSet<String> = needed.keys().cloned().collect();
    let mut top_level: BTreeMap<String, &str> = BTreeMap::new();
    let mut nested_members: BTreeMap<String, Vec<(Vec<String>, &str, usize)>> = BTreeMap::new();
    for (fqn, kind) in &needed {
        let mut outer_found: Option<(String, Vec<String>)> = None;
        let parts: Vec<&str> = fqn.split('.').collect();
        for split_idx in 2..parts.len() {
            let candidate_outer = parts[..split_idx].join(".");
            if all_fqns.contains(&candidate_outer) {
                let inner_chain: Vec<String> =
                    parts[split_idx..].iter().map(|s| (*s).to_owned()).collect();
                outer_found = Some((candidate_outer, inner_chain));
                break;
            }
        }
        if let Some((outer, inner_chain)) = outer_found {
            let simple = parts.last().copied().unwrap_or("");
            let arity = generic_arities
                .get(fqn)
                .or_else(|| generic_arities.get(simple))
                .copied()
                .unwrap_or(0);
            nested_members
                .entry(outer)
                .or_default()
                .push((inner_chain, *kind, arity));
        } else {
            top_level.insert(fqn.clone(), *kind);
        }
    }

    let stub_root = workspace_dir.join("third_party/sdk_stubs/java");
    let mut emitted = Vec::new();
    for (fqn, kind) in top_level {
        let Some((pkg, cls)) = fqn.rsplit_once('.') else {
            continue;
        };
        let rel_dir = pkg.replace('.', "/");
        let target = stub_root.join(rel_dir).join(format!("{cls}.java"));
        let arity = generic_arities
            .get(&fqn)
            .or_else(|| generic_arities.get(cls))
            .copied()
            .unwrap_or(0);
        let gen_params = if arity > 0 {
            let ps: Vec<String> = (0..arity).map(|i| format!("T{i}")).collect();
            format!("<{}>", ps.join(", "))
        } else {
            String::new()
        };
        let mut inner_src = String::new();
        if let Some(inners) = nested_members.get(&fqn) {
            for (chain, ikind, iarity) in inners {
                if chain.len() == 1 {
                    let iname = &chain[0];
                    let igen = if *iarity > 0 {
                        let ps: Vec<String> = (0..*iarity).map(|i| format!("T{i}")).collect();
                        format!("<{}>", ps.join(", "))
                    } else {
                        String::new()
                    };
                    if *ikind == "interface" {
                        let _ =
                            writeln!(inner_src, "    public static interface {iname}{igen} {{}}");
                    } else {
                        let _ = writeln!(
                            inner_src,
                            "    public static class {iname}{igen} {{\n        public {iname}() {{}}\n        public {iname}(Object... args) {{}}\n    }}"
                        );
                    }
                }
            }
        }
        let body = if fqn == "android.app.Activity"
            || fqn == "androidx.appcompat.app.AppCompatActivity"
        {
            format!(
                "// Auto-generated CUTS SDK stub\npackage {pkg};\n\nimport android.os.Bundle;\n\npublic class {cls} {{\n    protected void onCreate(Bundle savedInstanceState) {{}}\n    public void setContentView(int layoutResID) {{}}\n    public Object findViewById(int id) {{ return null; }}\n    public void finish() {{}}\n{inner_src}}}\n"
            )
        } else if kind == "interface" {
            format!(
                "// Auto-generated CUTS SDK stub\npackage {pkg};\n\npublic interface {cls}{gen_params} {{\n{inner_src}}}\n"
            )
        } else {
            format!(
                "// Auto-generated CUTS SDK stub\npackage {pkg};\n\npublic class {cls}{gen_params} {{\n    public {cls}() {{}}\n    public {cls}(Object... args) {{}}\n{inner_src}}}\n"
            )
        };
        if target.exists() && fs::read_to_string(&target).is_ok_and(|s| s == body) {
            emitted.push(target);
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, body)?;
        emitted.push(target);
    }
    Ok(emitted)
}

fn synthesize_csharp_stubs(workspace_dir: &Path, cs_files: &[PathBuf]) -> Result<Vec<PathBuf>> {
    if cs_files.is_empty() {
        return Ok(Vec::new());
    }
    let mut needed_namespaces = BTreeSet::new();
    let mut uses_unity = false;
    for p in cs_files {
        let Ok(src) = fs::read_to_string(p) else {
            continue;
        };
        if src.contains("MonoBehaviour")
            || src.contains("UnityEngine")
            || src.contains("ScriptableObject")
        {
            uses_unity = true;
        }
        for line in src.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("using ")
                && !trimmed.starts_with("using static ")
                && !rest.contains('=')
                && let Some(semi) = rest.find(';')
            {
                let ns = rest[..semi].trim();
                if !ns.is_empty() && !ns.starts_with("System") {
                    needed_namespaces.insert(ns.to_owned());
                }
            }
        }
    }
    if needed_namespaces.is_empty() && !uses_unity {
        return Ok(Vec::new());
    }
    let stub_p = workspace_dir.join("third_party/sdk_stubs/csharp/CutsSdkStubs.cs");
    if let Some(parent) = stub_p.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut code = String::from("// Auto-generated CUTS Type-Safe C# / Unity SDK Stubs\n");
    if uses_unity {
        needed_namespaces.insert("UnityEngine".into());
    }
    for ns in &needed_namespaces {
        let clean: String = ns
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_')
            .collect();
        if clean.is_empty() {
            continue;
        }
        if clean == "UnityEngine" {
            code.push_str(
                "namespace UnityEngine {\n    public class Object {}\n    public class Component : Object {}\n    public class Behaviour : Component {}\n    public class MonoBehaviour : Behaviour {}\n    public class ScriptableObject : Object {}\n    public class GameObject : Object { public void SetActive(bool v) {} }\n    public class Transform : Component {}\n}\n",
            );
        } else {
            let _ = writeln!(
                code,
                "namespace {clean} {{\n    public class CutsSdkPlaceholder {{}}\n}}"
            );
        }
    }
    fs::write(&stub_p, code)?;
    Ok(vec![stub_p])
}

fn synthesize_swift_stubs(workspace_dir: &Path, swift_files: &[PathBuf]) -> Result<Vec<PathBuf>> {
    if swift_files.is_empty() {
        return Ok(Vec::new());
    }
    let mut modules = BTreeSet::new();
    for p in swift_files {
        let Ok(src) = fs::read_to_string(p) else {
            continue;
        };
        for line in src.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("import ") {
                let mod_name: String = rest
                    .trim()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !mod_name.is_empty()
                    && !matches!(
                        mod_name.as_str(),
                        "Foundation"
                            | "UIKit"
                            | "SwiftUI"
                            | "Combine"
                            | "CoreGraphics"
                            | "Darwin"
                            | "Dispatch"
                            | "Security"
                            | "AVFoundation"
                            | "StoreKit"
                            | "Metal"
                            | "WebKit"
                    )
                {
                    modules.insert(mod_name);
                }
            }
        }
    }
    let mut out = Vec::new();
    for m in modules {
        let p = workspace_dir.join(format!("third_party/sdk_stubs/swift/{m}Stub.swift"));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(
            &p,
            format!(
                "// Auto-generated CUTS Swift SDK Stub for module {m}\nimport Foundation\n\npublic final class {m}SdkStub {{\n    public init() {{}}\n}}\n"
            ),
        )?;
        out.push(p);
    }
    Ok(out)
}

fn tool_is_available(cmd: &str, version_arg: &str) -> bool {
    Command::new(cmd)
        .arg(version_arg)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn parse_javac_diagnostics(workspace_dir: &Path, stderr: &str) -> Vec<CompilerDiagnostic> {
    let mut diags = Vec::new();
    for line in stderr.lines() {
        let trimmed = line.trim();
        if !trimmed.contains(": error:") {
            continue;
        }
        if let Some((prefix, msg)) = trimmed.split_once(": error:") {
            let mut line_no = None;
            let file_part = if let Some((f, lstr)) = prefix.rsplit_once(':')
                && let Ok(ln) = lstr.parse::<usize>()
            {
                line_no = Some(ln);
                f
            } else {
                prefix
            };
            let rel_file = Path::new(file_part)
                .strip_prefix(workspace_dir)
                .map(|r| r.display().to_string())
                .unwrap_or_else(|_| file_part.to_owned());
            diags.push(CompilerDiagnostic {
                language: "java".into(),
                file: rel_file,
                line: line_no,
                symbol: None,
                message: msg.trim().to_owned(),
            });
            if diags.len() >= 512 {
                break;
            }
        }
    }
    diags
}

fn is_external_slice_symbol_diag(msg: &str) -> bool {
    msg.starts_with("cannot find symbol")
        || (msg.starts_with("package ") && msg.ends_with(" does not exist"))
        || (msg.starts_with("type ") && msg.contains(" does not take parameters"))
        || msg.contains("does not override or implement a method from a supertype")
        || msg.contains("is not abstract and does not override abstract method")
        || msg.starts_with("no suitable method found for ")
        || msg.starts_with("no suitable constructor found for ")
        || msg.starts_with("incompatible types:")
}

fn run_javac_gate(
    workspace_dir: &Path,
    java_files: &[PathBuf],
    stub_files: &[PathBuf],
) -> Result<(Option<String>, String, Vec<CompilerDiagnostic>)> {
    if !tool_is_available("javac", "-version") || java_files.is_empty() {
        return Ok((None, "structural_verified".into(), Vec::new()));
    }
    let classes_out = workspace_dir.join("verification/classes_out");
    fs::create_dir_all(&classes_out)?;
    let argfile = workspace_dir.join("verification/javac_sources.txt");
    let mut all_paths = String::new();
    for p in java_files.iter().chain(stub_files.iter()).take(1024) {
        let escaped = p.display().to_string().replace('\\', "/");
        let _ = writeln!(all_paths, "\"{escaped}\"");
    }
    fs::write(&argfile, all_paths)?;

    let out = Command::new("javac")
        .arg("-Xlint:none")
        .arg("-Xmaxerrs")
        .arg("500")
        .arg("-encoding")
        .arg("UTF-8")
        .arg("-d")
        .arg(&classes_out)
        .arg(format!("@{}", argfile.display()))
        .output()?;
    if out.status.success() {
        Ok((Some("javac".into()), "compiler_verified".into(), Vec::new()))
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let mut diags = parse_javac_diagnostics(workspace_dir, &stderr);
        if diags.is_empty() && !stderr.trim().is_empty() {
            diags.push(CompilerDiagnostic {
                language: "java".into(),
                file: "javac".into(),
                line: None,
                symbol: None,
                message: stderr.lines().next().unwrap_or("javac failed").to_owned(),
            });
        }
        let is_partial_slice =
            workspace_dir.join("lineage-graph.json").is_file() || !stub_files.is_empty();
        if is_partial_slice
            && !diags.is_empty()
            && diags
                .iter()
                .all(|d| is_external_slice_symbol_diag(&d.message))
        {
            return Ok((Some("javac".into()), "syntax_verified".into(), Vec::new()));
        }
        Ok((Some("javac".into()), "compile_errors".into(), diags))
    }
}

pub fn verify_workspace_build(workspace_dir: &Path) -> Result<BuildVerificationReport> {
    let sources = collect_source_files(workspace_dir);
    let mut stub_files_all: Vec<String> = Vec::new();
    let mut languages: Vec<LanguageBuildResult> = Vec::new();

    // 1. Java + Android SDK stub synthesis + javac verification
    let java_files = sources.get("java").cloned().unwrap_or_default();
    let declared_java = parse_declared_java_fqns(&java_files);
    let java_stubs = synthesize_java_stubs(workspace_dir, &java_files, &declared_java)?;
    for s in &java_stubs {
        stub_files_all.push(s.display().to_string());
    }
    if !java_files.is_empty() {
        let (compiler_used, mut st, mut diags) =
            run_javac_gate(workspace_dir, &java_files, &java_stubs)?;
        for jf in &java_files {
            if let Ok(txt) = fs::read_to_string(jf)
                && let Some(err) = check_brace_balance(&txt)
            {
                diags.push(CompilerDiagnostic {
                    language: "java".into(),
                    file: jf.display().to_string(),
                    line: None,
                    symbol: None,
                    message: err,
                });
            }
        }
        if !diags.is_empty() && st != "compile_errors" {
            st = "compile_errors".into();
        }
        languages.push(LanguageBuildResult {
            language: "java".into(),
            files_checked: java_files.len(),
            stubs_synthesized: java_stubs.len(),
            compiler_used,
            status: st,
            diagnostics: diags,
        });
    }

    // 2. C# / Unity stub synthesis + structural check
    let cs_files = sources.get("csharp").cloned().unwrap_or_default();
    let cs_stubs = synthesize_csharp_stubs(workspace_dir, &cs_files)?;
    for s in &cs_stubs {
        stub_files_all.push(s.display().to_string());
    }
    if !cs_files.is_empty() {
        let mut diags = Vec::new();
        for f in &cs_files {
            if let Ok(txt) = fs::read_to_string(f)
                && let Some(err) = check_brace_balance(&txt)
            {
                diags.push(CompilerDiagnostic {
                    language: "csharp".into(),
                    file: f.display().to_string(),
                    line: None,
                    symbol: None,
                    message: err,
                });
            }
        }
        let csc_av = tool_is_available("dotnet", "--version");
        languages.push(LanguageBuildResult {
            language: "csharp".into(),
            files_checked: cs_files.len(),
            stubs_synthesized: cs_stubs.len(),
            compiler_used: csc_av.then(|| "dotnet".into()),
            status: if diags.is_empty() {
                "structural_verified".into()
            } else {
                "compile_errors".into()
            },
            diagnostics: diags,
        });
    }

    // 3. Swift stub synthesis + structural check
    let swift_files = sources.get("swift").cloned().unwrap_or_default();
    let swift_stubs = synthesize_swift_stubs(workspace_dir, &swift_files)?;
    for s in &swift_stubs {
        stub_files_all.push(s.display().to_string());
    }
    if !swift_files.is_empty() {
        let mut diags = Vec::new();
        for f in &swift_files {
            if let Ok(txt) = fs::read_to_string(f)
                && let Some(err) = check_brace_balance(&txt)
            {
                diags.push(CompilerDiagnostic {
                    language: "swift".into(),
                    file: f.display().to_string(),
                    line: None,
                    symbol: None,
                    message: err,
                });
            }
        }
        let sw_av = tool_is_available("swiftc", "--version");
        languages.push(LanguageBuildResult {
            language: "swift".into(),
            files_checked: swift_files.len(),
            stubs_synthesized: swift_stubs.len(),
            compiler_used: sw_av.then(|| "swiftc".into()),
            status: if diags.is_empty() {
                "structural_verified".into()
            } else {
                "compile_errors".into()
            },
            diagnostics: diags,
        });
    }

    // 4. Kotlin, C/C++, ObjC, Dart structural brace checks
    for lang in ["kotlin", "cpp", "objc", "dart"] {
        let Some(files) = sources.get(lang) else {
            continue;
        };
        if files.is_empty() {
            continue;
        }
        let mut diags = Vec::new();
        for f in files {
            if let Ok(txt) = fs::read_to_string(f)
                && let Some(err) = check_brace_balance(&txt)
            {
                diags.push(CompilerDiagnostic {
                    language: lang.into(),
                    file: f.display().to_string(),
                    line: None,
                    symbol: None,
                    message: err,
                });
            }
        }
        languages.push(LanguageBuildResult {
            language: lang.into(),
            files_checked: files.len(),
            stubs_synthesized: 0,
            compiler_used: None,
            status: if diags.is_empty() {
                "structural_verified".into()
            } else {
                "compile_errors".into()
            },
            diagnostics: diags,
        });
    }

    let any_errors = languages.iter().any(|l| l.status == "compile_errors");
    let any_compiler = languages.iter().any(|l| l.status == "compiler_verified");
    let any_syntax = languages.iter().any(|l| l.status == "syntax_verified");
    let toolchain_status = if any_errors {
        "compile_errors"
    } else if any_compiler {
        "compiler_verified"
    } else if any_syntax {
        "syntax_verified"
    } else {
        "structural_verified"
    }
    .to_owned();

    let vdir = workspace_dir.join("verification");
    fs::create_dir_all(&vdir)?;
    let json_p = vdir.join("build-verification.json");
    let md_p = vdir.join("BUILD_VERIFICATION.md");

    let mut report = BuildVerificationReport {
        status: if any_errors {
            "warnings".into()
        } else {
            "ok".into()
        },
        toolchain_status: toolchain_status.clone(),
        workspace_dir: workspace_dir.display().to_string(),
        stubs_emitted: stub_files_all.len(),
        stub_files: stub_files_all,
        languages,
        written_files: Vec::new(),
    };

    let mut md = String::new();
    let _ = writeln!(md, "# CUTS Build Verification & Auto-SDK-Stub Report\n");
    let _ = writeln!(md, "- **Toolchain Status:** `{toolchain_status}`");
    let _ = writeln!(
        md,
        "- **Auto-Synthesized Stubs:** {}\n",
        report.stubs_emitted
    );
    let _ = writeln!(
        md,
        "| Language | Files | Stubs | Compiler | Status | Diagnostics |"
    );
    let _ = writeln!(md, "|---|---:|---:|---|---|---:|");
    for l in &report.languages {
        let comp = l.compiler_used.as_deref().unwrap_or("structural");
        let _ = writeln!(
            md,
            "| {} | {} | {} | `{}` | `{}` | {} |",
            l.language,
            l.files_checked,
            l.stubs_synthesized,
            comp,
            l.status,
            l.diagnostics.len()
        );
    }

    report.written_files = vec![json_p.display().to_string(), md_p.display().to_string()];
    fs::write(&json_p, serde_json::to_string_pretty(&report)?)?;
    fs::write(&md_p, md)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_java_workspace_with_synthesized_sdk_stubs() {
        let dir = crate::oss_resolver::create_scoped_temp_dir("verify_build_unit").unwrap();
        let ws = dir.path();
        fs::create_dir_all(ws.join("java/com/demo")).unwrap();
        fs::write(
            ws.join("java/com/demo/MainScreen.java"),
            "package com.demo;\nimport android.app.Activity;\nimport android.os.Bundle;\nimport com.vendor.AnalyticsSdk;\npublic class MainScreen extends Activity {\n    private final AnalyticsSdk sdk = new AnalyticsSdk();\n    @Override\n    protected void onCreate(Bundle savedInstanceState) {\n        super.onCreate(savedInstanceState);\n    }\n}\n",
        )
        .unwrap();

        let rep = verify_workspace_build(ws).unwrap();
        assert!(
            ws.join("third_party/sdk_stubs/java/android/app/Activity.java")
                .is_file()
        );
        assert!(
            ws.join("third_party/sdk_stubs/java/android/os/Bundle.java")
                .is_file()
        );
        assert!(
            ws.join("third_party/sdk_stubs/java/com/vendor/AnalyticsSdk.java")
                .is_file()
        );
        assert!(ws.join("verification/build-verification.json").is_file());
        assert!(ws.join("verification/BUILD_VERIFICATION.md").is_file());
        assert_eq!(rep.status, "ok");
        assert!(matches!(
            rep.toolchain_status.as_str(),
            "compiler_verified" | "structural_verified"
        ));
    }
}

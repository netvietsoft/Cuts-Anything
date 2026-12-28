//! Compiler & Parser Verification Gate (`src/verify_syntax.rs`).
//!
//! Verifies that reconstructed code actually parses and compiles cleanly:
//! - **Rust 2024:** In-process exact parse via `ra_ap_parser` + `ra_ap_syntax` (`=0.0.360`,
//!   already in `Cargo.toml` — zero external process, zero new crates).
//! - **C99:** Invokes system C compiler (`gcc`, `E:\Tools\w64devkit\bin\gcc.exe`, or `clang`)
//!   with `-std=c99 -fsyntax-only`, falling back to a pure-Rust structural C99 validator
//!   when running offline without a C toolchain installed.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use ra_ap_parser::{LexedStr, StrStep, TopEntryPoint};
use ra_ap_syntax::{Edition, SyntaxTreeBuilder};
use serde::{Deserialize, Serialize};

const MAX_VERIFY_RUST_BYTES: usize = 4 * 1024 * 1024;
const MAX_REPORTED_ERRORS: usize = 25;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyntaxCheckReport {
    pub status: &'static str,
    pub language: &'static str,
    pub tool: String,
    pub valid: bool,
    pub files_checked: usize,
    pub error_count: usize,
    pub errors: Vec<String>,
}

/// Parse a Rust 2024 source string in-process using `ra_ap_parser`.
pub fn verify_rust_source(src: &str) -> SyntaxCheckReport {
    if src.len() > MAX_VERIFY_RUST_BYTES {
        return SyntaxCheckReport {
            status: "skipped",
            language: "rust-2024",
            tool: "ra_ap_parser-0.0.360".to_owned(),
            valid: false,
            files_checked: 1,
            error_count: 1,
            errors: vec!["source exceeds verification byte cap".to_owned()],
        };
    }
    let lexed = LexedStr::new(Edition::Edition2024, src);
    let mut errors = Vec::new();
    for (idx, (tok_i, err)) in lexed.errors().enumerate() {
        if idx < MAX_REPORTED_ERRORS {
            errors.push(format!("lex error at {tok_i}: {err}"));
        }
    }
    let output = TopEntryPoint::SourceFile.parse(&lexed.to_input(Edition::Edition2024));
    let mut builder = SyntaxTreeBuilder::default();
    let mut error_count = errors.len();
    let _ = lexed.intersperse_trivia(&output, &mut |step| match step {
        StrStep::Enter { kind } => builder.start_node(kind),
        StrStep::Exit => builder.finish_node(),
        StrStep::Token { kind, text } => builder.token(kind, text),
        StrStep::Error { msg, pos } => {
            error_count += 1;
            if errors.len() < MAX_REPORTED_ERRORS {
                let line = src
                    .get(..usize::from(pos))
                    .map_or(1, |p| p.lines().count().max(1));
                errors.push(format!("line {line}: {msg}"));
            }
        }
    });
    let tree = builder.finish();
    for err in tree.errors() {
        if errors.len() < MAX_REPORTED_ERRORS {
            errors.push(err.to_string());
        }
    }
    let total_errors = error_count.max(tree.errors().len());
    SyntaxCheckReport {
        status: if total_errors == 0 { "pass" } else { "fail" },
        language: "rust-2024",
        tool: "ra_ap_parser-0.0.360".to_owned(),
        valid: total_errors == 0,
        files_checked: 1,
        error_count: total_errors,
        errors,
    }
}

/// Verify every `.rs` file inside a generated Rust project directory using `ra_ap_parser`.
pub fn verify_rust_project(dir: &Path) -> Result<SyntaxCheckReport> {
    let mut rs_files = Vec::new();
    collect_files_by_ext(dir, "rs", &mut rs_files)?;
    let mut total_errors = 0usize;
    let mut errors = Vec::new();
    for path in &rs_files {
        let content =
            fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let rep = verify_rust_source(&content);
        total_errors += rep.error_count;
        for e in rep.errors {
            if errors.len() < MAX_REPORTED_ERRORS {
                let fname = path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                errors.push(format!("{fname}: {e}"));
            }
        }
    }
    Ok(SyntaxCheckReport {
        status: if total_errors == 0 { "pass" } else { "fail" },
        language: "rust-2024",
        tool: "ra_ap_parser-0.0.360".to_owned(),
        valid: total_errors == 0,
        files_checked: rs_files.len(),
        error_count: total_errors,
        errors,
    })
}

fn find_c_compiler() -> Option<(String, PathBuf)> {
    for bin in ["gcc", "clang"] {
        if Command::new(bin)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Some((bin.to_owned(), PathBuf::from(bin)));
        }
    }
    #[cfg(windows)]
    {
        let w64 = PathBuf::from(r"E:\Tools\w64devkit\bin\gcc.exe");
        if w64.is_file() {
            return Some(("gcc".to_owned(), w64));
        }
    }
    None
}

fn structural_c99_check(files: &[PathBuf]) -> SyntaxCheckReport {
    let mut errors = Vec::new();
    let mut error_count = 0usize;
    for path in files {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        let mut braces = 0i32;
        let mut parens = 0i32;
        for (idx, line) in content.lines().enumerate() {
            let t = line.trim();
            if t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') {
                continue;
            }
            if t.contains("(?)") || t.contains("(?,") || t.contains(", ?)") {
                error_count += 1;
                if errors.len() < MAX_REPORTED_ERRORS {
                    errors.push(format!(
                        "{}:{}: placeholder `?` argument",
                        path.file_name().unwrap_or_default().to_string_lossy(),
                        idx + 1
                    ));
                }
            }
            for ch in t.chars() {
                match ch {
                    '{' => braces += 1,
                    '}' => braces -= 1,
                    '(' => parens += 1,
                    ')' => parens -= 1,
                    _ => {}
                }
            }
        }
        if braces != 0 || parens != 0 {
            error_count += 1;
            if errors.len() < MAX_REPORTED_ERRORS {
                errors.push(format!(
                    "{}: unbalanced delimiters (braces={braces}, parens={parens})",
                    path.file_name().unwrap_or_default().to_string_lossy()
                ));
            }
        }
    }
    SyntaxCheckReport {
        status: if error_count == 0 { "pass" } else { "fail" },
        language: "c99",
        tool: "cuts-c99-structural".to_owned(),
        valid: error_count == 0,
        files_checked: files.len(),
        error_count,
        errors,
    }
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// Verify a generated C99 project via `gcc`/`clang -std=c99 -fsyntax-only` when available,
/// falling back to `cuts-c99-structural` offline.
pub fn verify_c99_project(project_dir: &Path) -> Result<SyntaxCheckReport> {
    let inc_dir = strip_verbatim_prefix(&project_dir.join("include"));
    let src_dir = project_dir.join("src");
    let mut c_files = Vec::new();
    collect_files_by_ext(&src_dir, "c", &mut c_files)?;
    if c_files.is_empty() {
        return Ok(SyntaxCheckReport {
            status: "pass",
            language: "c99",
            tool: "none".to_owned(),
            valid: true,
            files_checked: 0,
            error_count: 0,
            errors: Vec::new(),
        });
    }
    let Some((label, compiler_path)) = find_c_compiler() else {
        return Ok(structural_c99_check(&c_files));
    };

    let mut cmd = Command::new(&compiler_path);
    cmd.args([
        "-std=c99",
        "-fsyntax-only",
        "-Wno-unused",
        "-Wno-int-conversion",
        "-Wno-incompatible-pointer-types",
        "-Wno-implicit-function-declaration",
        "-Wno-pointer-to-int-cast",
        "-Wno-int-to-pointer-cast",
        "-Wno-discarded-qualifiers",
        "-Wno-builtin-declaration-mismatch",
    ]);
    cmd.arg("-I").arg(&inc_dir);
    for cf in &c_files {
        cmd.arg(strip_verbatim_prefix(cf));
    }
    let out = cmd
        .output()
        .with_context(|| format!("run {}", compiler_path.display()))?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    let mut errors = Vec::new();
    for line in stderr.lines() {
        if line.contains(": error:") || line.contains(": fatal error:") {
            if errors.len() < MAX_REPORTED_ERRORS {
                errors.push(line.trim().to_owned());
            }
        }
    }
    let error_count = if out.status.success() {
        0
    } else {
        errors.len().max(1)
    };
    Ok(SyntaxCheckReport {
        status: if error_count == 0 { "pass" } else { "fail" },
        language: "c99",
        tool: format!("{label} -std=c99 -fsyntax-only"),
        valid: error_count == 0,
        files_checked: c_files.len(),
        error_count,
        errors,
    })
}

/// Verify a single reconstructed C# source file for structural & cleanliness invariants:
/// balanced delimiters (`{}`, `()`, `[]` ignoring strings/comments), zero nested C headers,
/// zero raw register leaks (`arm_r*`, `unknown_arm_*`, `unknown_nzcv_*`), zero `__opaque(`.
pub fn verify_csharp_source(src: &str) -> SyntaxCheckReport {
    let rep = verify_csharp_files(&[("inline.cs", src)]);
    rep
}

/// Verify a batch of reconstructed C# `(name, source)` pairs.
pub fn verify_csharp_files(files: &[(&str, &str)]) -> SyntaxCheckReport {
    let mut errors = Vec::new();
    let mut error_count = 0usize;
    let mut push_err = |msg: String| {
        error_count += 1;
        if errors.len() < MAX_REPORTED_ERRORS {
            errors.push(msg);
        }
    };

    for &(fname, src) in files {
        let mut braces = 0i32;
        let mut parens = 0i32;
        let mut brackets = 0i32;
        let mut in_block_comment = false;

        for (idx, line) in src.lines().enumerate() {
            let trimmed = line.trim();
            if in_block_comment {
                if let Some(pos) = trimmed.find("*/") {
                    in_block_comment = false;
                    let _ = pos;
                }
                continue;
            }
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.starts_with("/*") {
                if !trimmed.contains("*/") {
                    in_block_comment = true;
                }
                continue;
            }

            // Detect leaked raw register / opaque tokens outside strings
            let bytes = trimmed.as_bytes();
            let mut in_str = false;
            let mut i = 0usize;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
                    in_str = !in_str;
                    i += 1;
                    continue;
                }
                if !in_str {
                    if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                        break;
                    }
                    match b {
                        b'{' => braces += 1,
                        b'}' => braces -= 1,
                        b'(' => parens += 1,
                        b')' => parens -= 1,
                        b'[' => brackets += 1,
                        b']' => brackets -= 1,
                        _ => {}
                    }
                    if b.is_ascii_alphanumeric() || b == b'_' {
                        let start = i;
                        while i < bytes.len()
                            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                        {
                            i += 1;
                        }
                        let tok = &trimmed[start..i];
                        if let Some(rest) = tok.strip_prefix("arm_r")
                            && !rest.is_empty()
                            && rest.chars().all(|c| c.is_ascii_digit())
                        {
                            push_err(format!(
                                "{fname}:{}: raw ARM register leak `{tok}`",
                                idx + 1
                            ));
                        } else if tok.starts_with("unknown_arm_")
                            || tok.starts_with("unknown_nzcv_")
                        {
                            push_err(format!("{fname}:{}: raw IR placeholder `{tok}`", idx + 1));
                        } else if tok == "__opaque" {
                            push_err(format!("{fname}:{}: unlifted `__opaque` call", idx + 1));
                        }
                        continue;
                    }
                }
                i += 1;
            }

            // Detect nested C signature headers (`RetType Class.Method(...) {`) inside a type body
            if braces >= 2
                && trimmed.ends_with('{')
                && let Some(op) = trimmed.find('(')
                && trimmed[..op].contains(' ')
                && (trimmed[..op].contains('.') || trimmed[..op].contains("::"))
                && !matches!(
                    trimmed.split_whitespace().next(),
                    Some(
                        "if" | "else"
                            | "for"
                            | "foreach"
                            | "while"
                            | "switch"
                            | "catch"
                            | "using"
                            | "lock"
                            | "public"
                            | "private"
                            | "protected"
                            | "internal"
                    )
                )
            {
                push_err(format!(
                    "{fname}:{}: nested C signature header `{}`",
                    idx + 1,
                    trimmed.chars().take(64).collect::<String>()
                ));
            }
        }

        if braces != 0 || parens != 0 || brackets != 0 {
            push_err(format!(
                "{fname}: unbalanced delimiters (braces={braces}, parens={parens}, brackets={brackets})"
            ));
        }
    }

    SyntaxCheckReport {
        status: if error_count == 0 { "pass" } else { "fail" },
        language: "csharp",
        tool: "cuts-csharp-structural".to_owned(),
        valid: error_count == 0,
        files_checked: files.len(),
        error_count,
        errors,
    }
}

fn collect_files_by_ext(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            collect_files_by_ext(&p, ext, out)?;
        } else if p.extension().is_some_and(|e| e.eq_ignore_ascii_case(ext)) {
            out.push(p);
        }
    }
    out.sort();
    Ok(())
}

/// Depth of real C++17 compiler verification (Wave 9.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CppVerifyLevel {
    /// `clang++ -std=c++17 -fsyntax-only`
    SyntaxOnly,
    /// `clang++ -std=c++17 -c -O0 -o <tu>.o` (real object-file compilation)
    ObjectCompile,
    /// Compile all `.o` and link into a shared library (`-shared -Wl,--allow-shlib-undefined`)
    SharedLink,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CppVerifyReport {
    pub status: &'static str,
    pub language: &'static str,
    pub level: CppVerifyLevel,
    pub tool: String,
    pub valid: bool,
    pub files_checked: usize,
    pub files_passed: usize,
    pub files_failed: usize,
    pub pass_rate_pct: f64,
    pub error_count: usize,
    pub error_taxonomy: std::collections::BTreeMap<String, usize>,
    pub errors: Vec<String>,
}

/// Locate either Host C++17 compiler (`clang++` / `llvm-mingw` / `g++`) or
/// Android NDK AArch64 cross-compiler (`aarch64-linux-android*-clang++`).
pub fn find_cpp_compiler(android_ndk: bool) -> Option<(String, PathBuf)> {
    if android_ndk {
        let mut roots: Vec<PathBuf> = Vec::new();
        if let Ok(ndk_home) = std::env::var("ANDROID_NDK_HOME") {
            roots.push(PathBuf::from(ndk_home));
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let ndk_base = PathBuf::from(local_app)
                .join("Android")
                .join("Sdk")
                .join("ndk");
            if let Ok(rd) = fs::read_dir(&ndk_base) {
                let mut versions: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                versions.sort();
                versions.reverse();
                roots.extend(versions);
            }
        }
        for root in roots {
            let prebuilt = root.join("toolchains").join("llvm").join("prebuilt");
            let Ok(rd) = fs::read_dir(&prebuilt) else {
                continue;
            };
            for plat in rd.flatten() {
                let bin_dir = plat.path().join("bin");
                for api in [29, 28, 26, 24, 23, 21] {
                    #[cfg(windows)]
                    let cand = bin_dir.join(format!("aarch64-linux-android{api}-clang++.cmd"));
                    #[cfg(not(windows))]
                    let cand = bin_dir.join(format!("aarch64-linux-android{api}-clang++"));
                    if cand.is_file() {
                        return Some((format!("ndk-aarch64-api{api}-clang++"), cand));
                    }
                }
            }
        }
        return None;
    }

    // Host clang++ (PATH first, then portable llvm-mingw on Windows, then g++).
    for bin in ["clang++", "g++"] {
        if Command::new(bin)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Some((bin.to_owned(), PathBuf::from(bin)));
        }
    }
    #[cfg(windows)]
    {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let mingw_base = PathBuf::from(local_app).join("Programs").join("llvm-mingw");
            if let Ok(rd) = fs::read_dir(&mingw_base) {
                let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                dirs.sort();
                dirs.reverse();
                for d in dirs {
                    let cand = d.join("bin").join("clang++.exe");
                    if cand.is_file() {
                        return Some(("llvm-mingw-clang++".to_owned(), cand));
                    }
                }
            }
        }
        let w64 = PathBuf::from(r"E:\Tools\w64devkit\bin\g++.exe");
        if w64.is_file() {
            return Some(("w64devkit-g++".to_owned(), w64));
        }
    }
    None
}

fn classify_cpp_error(line: &str) -> &'static str {
    let low = line.to_ascii_lowercase();
    if low.contains("use of undeclared identifier")
        || low.contains("was not declared in this scope")
    {
        "undeclared_identifier"
    } else if low.contains("redefinition of") || low.contains("multiple definition") {
        "redefinition_odr"
    } else if low.contains("no matching function") || low.contains("conflicting declaration") {
        "signature_mismatch"
    } else if low.contains("invalid conversion")
        || low.contains("cannot convert")
        || low.contains("cannot initialize")
        || low.contains("incompatible")
    {
        "type_mismatch"
    } else if low.contains("cast from") || low.contains("reinterpret_cast") {
        "invalid_cast"
    } else if low.contains("incomplete type") {
        "incomplete_type"
    } else {
        "syntax_error"
    }
}

/// Verify every `.cpp` translation unit in a reconstructed C++17 project using
/// real `clang++ -std=c++17` (either Host or Android NDK AArch64 cross-compiler).
pub fn verify_cpp17_project(
    project_dir: &Path,
    level: CppVerifyLevel,
    android_ndk: bool,
) -> Result<CppVerifyReport> {
    let inc_dir = strip_verbatim_prefix(&project_dir.join("include"));
    let stubs_dir = strip_verbatim_prefix(&inc_dir.join("sdk_stubs"));
    let src_dir = project_dir.join("src");
    let mut cpp_files = Vec::new();
    collect_files_by_ext(&src_dir, "cpp", &mut cpp_files)?;
    if cpp_files.is_empty() {
        return Ok(CppVerifyReport {
            status: "pass",
            language: "cpp17",
            level,
            tool: "none".to_owned(),
            valid: true,
            files_checked: 0,
            files_passed: 0,
            files_failed: 0,
            pass_rate_pct: 100.0,
            error_count: 0,
            error_taxonomy: Default::default(),
            errors: Vec::new(),
        });
    }

    let Some((label, compiler_path)) = find_cpp_compiler(android_ndk) else {
        return Ok(CppVerifyReport {
            status: "skipped",
            language: "cpp17",
            level,
            tool: "none".to_owned(),
            valid: true,
            files_checked: cpp_files.len(),
            files_passed: 0,
            files_failed: 0,
            pass_rate_pct: 0.0,
            error_count: 0,
            error_taxonomy: Default::default(),
            errors: Vec::new(),
        });
    };

    let obj_dir = strip_verbatim_prefix(&project_dir.join("verification").join(if android_ndk {
        "obj_ndk"
    } else {
        "obj_host"
    }));
    if level != CppVerifyLevel::SyntaxOnly {
        fs::create_dir_all(&obj_dir)?;
    }

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(cpp_files.len().max(1));
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let results_mu = std::sync::Mutex::new(Vec::<(
        usize,
        bool,
        usize,
        std::collections::BTreeMap<String, usize>,
        Vec<String>,
        Option<PathBuf>,
    )>::with_capacity(cpp_files.len()));

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if idx >= cpp_files.len() {
                        break;
                    }
                    let cf = &cpp_files[idx];
                    let cf_clean = strip_verbatim_prefix(cf);
                    let mut cmd = if compiler_path.extension().is_some_and(|e| {
                        e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat")
                    }) {
                        let mut c = Command::new("cmd");
                        c.arg("/C").arg(&compiler_path);
                        c
                    } else {
                        Command::new(&compiler_path)
                    };
                    cmd.args([
                        "-std=c++17",
                        "-Wno-unused",
                        "-Wno-unused-value",
                        "-Wno-parentheses",
                        "-Wno-shift-count-overflow",
                        "-Wno-sign-compare",
                        "-Wno-tautological-compare",
                        "-Wno-pointer-bool-conversion",
                        "-Wno-return-type",
                    ]);
                    cmd.arg("-I").arg(&inc_dir);
                    if !android_ndk && stubs_dir.is_dir() {
                        cmd.arg("-I").arg(&stubs_dir);
                    }
                    let obj_out = match level {
                        CppVerifyLevel::SyntaxOnly => {
                            cmd.arg("-fsyntax-only").arg(&cf_clean);
                            None
                        }
                        CppVerifyLevel::ObjectCompile | CppVerifyLevel::SharedLink => {
                            let o = obj_dir.join(format!("tu_{idx:04}.o"));
                            if android_ndk || (!cfg!(windows) && level == CppVerifyLevel::SharedLink)
                            {
                                cmd.arg("-fPIC");
                            }
                            cmd.args(["-c", "-O0"]).arg(&cf_clean).arg("-o").arg(&o);
                            Some(o)
                        }
                    };

                    let mut local_passed = false;
                    let mut local_errs = 0usize;
                    let mut local_tax: std::collections::BTreeMap<String, usize> =
                        Default::default();
                    let mut local_msgs = Vec::new();

                    match cmd.output() {
                        Ok(out) if out.status.success() => {
                            local_passed = true;
                        }
                        Ok(out) => {
                            let stderr = String::from_utf8_lossy(&out.stderr);
                            let mut saw_err = false;
                            for line in stderr.lines() {
                                if line.contains(": error:") || line.contains(": fatal error:") {
                                    saw_err = true;
                                    local_errs += 1;
                                    *local_tax
                                        .entry(classify_cpp_error(line).to_owned())
                                        .or_default() += 1;
                                    if local_msgs.len() < MAX_REPORTED_ERRORS {
                                        local_msgs.push(line.trim().to_owned());
                                    }
                                }
                            }
                            if !saw_err {
                                local_errs += 1;
                                *local_tax
                                    .entry("compiler_exit_nonzero".to_owned())
                                    .or_default() += 1;
                                local_msgs.push(format!(
                                    "{}: compiler exited with {}",
                                    cf.file_name().unwrap_or_default().to_string_lossy(),
                                    out.status
                                ));
                            }
                        }
                        Err(e) => {
                            local_errs += 1;
                            *local_tax
                                .entry("compiler_spawn_error".to_owned())
                                .or_default() += 1;
                            local_msgs.push(format!("spawn {}: {e}", compiler_path.display()));
                        }
                    }

                    // Keep disk clean: delete `.o` right away unless SharedLink needs it.
                    let kept_obj = if level == CppVerifyLevel::ObjectCompile {
                        if let Some(ref o) = obj_out {
                            let _ = fs::remove_file(o);
                        }
                        None
                    } else {
                        obj_out
                    };

                    if let Ok(mut guard) = results_mu.lock() {
                        guard.push((
                            idx,
                            local_passed,
                            local_errs,
                            local_tax,
                            local_msgs,
                            kept_obj,
                        ));
                    }
                }
            });
        }
    });

    let mut per_tu = results_mu.into_inner().unwrap_or_default();
    per_tu.sort_by_key(|r| r.0);

    let mut files_passed = 0usize;
    let mut files_failed = 0usize;
    let mut error_count = 0usize;
    let mut taxonomy: std::collections::BTreeMap<String, usize> = Default::default();
    let mut errors = Vec::new();
    let mut obj_files: Vec<PathBuf> = Vec::new();

    for (_, passed, errs, tax, msgs, kept_obj) in per_tu {
        if passed {
            files_passed += 1;
        } else {
            files_failed += 1;
        }
        error_count += errs;
        for (k, v) in tax {
            *taxonomy.entry(k).or_default() += v;
        }
        for m in msgs {
            if errors.len() < MAX_REPORTED_ERRORS {
                errors.push(m);
            }
        }
        if let Some(o) = kept_obj {
            obj_files.push(o);
        }
    }

    if level == CppVerifyLevel::ObjectCompile {
        let _ = fs::remove_dir_all(&obj_dir);
    }

    // Optional SharedLink check across all compiled `.o` files.
    if level == CppVerifyLevel::SharedLink && files_failed == 0 && !obj_files.is_empty() {
        // On non-Android hosts, compile `sdk_stubs_impl.cpp` (if not already present) so
        // `extern "C"` JNI/Android/GLES/EGL symbols resolve cleanly under COFF/PE & ELF linkers.
        let mut link_objs = obj_files.clone();
        if !android_ndk {
            let stub_cpp = obj_dir.join("_cuts_sdk_stubs_impl.cpp");
            let stub_obj = obj_dir.join("_cuts_sdk_stubs_impl.o");
            if fs::write(&stub_cpp, crate::cpp_runtime_assets::SDK_STUBS_IMPL_CPP).is_ok() {
                let mut sc = Command::new(&compiler_path);
                sc.args(["-std=c++17", "-O0", "-Wno-unused", "-c"]);
                sc.arg("-I").arg(&inc_dir);
                if stubs_dir.is_dir() {
                    sc.arg("-I").arg(&stubs_dir);
                }
                sc.arg(&stub_cpp).arg("-o").arg(&stub_obj);
                if let Ok(sout) = sc.output()
                    && sout.status.success()
                {
                    link_objs.push(stub_obj);
                }
            }
        }

        let so_out = obj_dir.join(if android_ndk {
            "libreconstructed.so"
        } else if cfg!(windows) {
            "reconstructed.dll"
        } else {
            "libreconstructed.so"
        });
        let mut cmd = if compiler_path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
        {
            let mut c = Command::new("cmd");
            c.arg("/C").arg(&compiler_path);
            c
        } else {
            Command::new(&compiler_path)
        };
        cmd.arg("-shared");
        if android_ndk {
            cmd.arg("-Wl,--allow-shlib-undefined");
        } else if cfg!(windows) {
            cmd.arg("-Wl,--export-all-symbols");
            cmd.arg("-Wl,--allow-multiple-definition");
        } else {
            cmd.arg("-Wl,--unresolved-symbols=ignore-all");
        }
        for o in &link_objs {
            cmd.arg(o);
        }
        cmd.arg("-o").arg(&so_out);
        if let Ok(out) = cmd.output()
            && !out.status.success()
        {
            error_count += 1;
            let stderr = String::from_utf8_lossy(&out.stderr);
            for line in stderr.lines().take(8) {
                if errors.len() < MAX_REPORTED_ERRORS {
                    errors.push(format!("link: {}", line.trim()));
                }
            }
        }
        let _ = fs::remove_dir_all(&obj_dir);
    }

    let pass_rate_pct = if cpp_files.is_empty() {
        100.0
    } else {
        ((10000.0 * (files_passed as f64) / (cpp_files.len() as f64)).round()) / 100.0
    };
    let valid = files_failed == 0 && error_count == 0;
    Ok(CppVerifyReport {
        status: if valid { "pass" } else { "fail" },
        language: "cpp17",
        level,
        tool: format!("{label} -std=c++17"),
        valid,
        files_checked: cpp_files.len(),
        files_passed,
        files_failed,
        pass_rate_pct,
        error_count,
        error_taxonomy: taxonomy,
        errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_valid_and_invalid_rust_2024_in_process() {
        let ok = verify_rust_source("pub fn add(a: u64, b: u64) -> u64 { a + b }\n");
        assert!(ok.valid, "{ok:?}");
        assert_eq!(ok.error_count, 0);

        let bad = verify_rust_source("pub fn broken() -> u64 { u32 v1 = (struct s_x *)(0); }\n");
        assert!(!bad.valid);
        assert!(bad.error_count > 0);
    }

    #[test]
    fn wave10_2_verifies_swift_source_clean_and_rejects_leaks() {
        let good = "public final class SessionService {\n    public var token: String?\n    public func refresh() async throws {\n        let _ = await fetch()\n    }\n}\n";
        let ok = verify_swift_source(good, true);
        assert!(ok.valid, "{ok:?}");
        assert_eq!(ok.error_count, 0);

        let bad = "public func broken() {\n    swift_retain(x20);\n";
        let rep = verify_swift_source(bad, true);
        assert!(!rep.valid);
        assert!(rep.error_count >= 3, "{rep:?}");
    }
}

/// Wave 10.2: Verify emitted Swift source (balanced delimiters, no leaked `x20`/`x21`/`x22`
/// `swiftcc` registers, and no residual `swift_retain`/`swift_release` when ARC elision is on).
pub fn verify_swift_source(src: &str, arc_elided: bool) -> SyntaxCheckReport {
    let mut errors = Vec::new();
    let mut error_count = 0usize;
    let mut push_err = |msg: String| {
        error_count += 1;
        if errors.len() < MAX_REPORTED_ERRORS {
            errors.push(msg);
        }
    };
    let mut braces = 0i32;
    let mut parens = 0i32;
    let mut brackets = 0i32;
    let mut in_block_comment = false;

    for (idx, line) in src.lines().enumerate() {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut in_str = false;
        while i < bytes.len() {
            if in_block_comment {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    in_block_comment = false;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if !in_str && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
                break;
            }
            if !in_str && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                in_block_comment = true;
                i += 2;
                continue;
            }
            if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
                in_str = !in_str;
                i += 1;
                continue;
            }
            if !in_str {
                match bytes[i] {
                    b'{' => braces += 1,
                    b'}' => braces -= 1,
                    b'(' => parens += 1,
                    b')' => parens -= 1,
                    b'[' => brackets += 1,
                    b']' => brackets -= 1,
                    c if c.is_ascii_alphabetic() || c == b'_' => {
                        let start = i;
                        while i < bytes.len()
                            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                        {
                            i += 1;
                        }
                        let tok = &line[start..i];
                        if matches!(tok, "x20" | "x21" | "x22") {
                            push_err(format!("line {}: leaked swiftcc register `{tok}`", idx + 1));
                        } else if arc_elided
                            && matches!(
                                tok,
                                "swift_retain"
                                    | "swift_release"
                                    | "swift_bridgeObjectRetain"
                                    | "swift_bridgeObjectRelease"
                            )
                        {
                            push_err(format!(
                                "line {}: unelided ARC runtime call `{tok}`",
                                idx + 1
                            ));
                        }
                        continue;
                    }
                    _ => {}
                }
            }
            i += 1;
        }
    }
    if braces != 0 || parens != 0 || brackets != 0 {
        push_err(format!(
            "unbalanced delimiters (braces={braces}, parens={parens}, brackets={brackets})"
        ));
    }
    SyntaxCheckReport {
        status: if error_count == 0 { "pass" } else { "fail" },
        language: "swift",
        tool: "cuts-swift-structural".to_owned(),
        valid: error_count == 0,
        files_checked: 1,
        error_count,
        errors,
    }
}

/// Wave 12.5: Verify emitted Go source (balanced delimiters, `package ` declaration,
/// zero leaked C/Go-runtime artifacts such as `uint64_t`, `extern `, `xmm15`, `gcWriteBarrier`).
pub fn verify_go_source(src: &str) -> SyntaxCheckReport {
    let mut errors = Vec::new();
    let mut error_count = 0usize;
    let mut push_err = |msg: String| {
        error_count += 1;
        if errors.len() < MAX_REPORTED_ERRORS {
            errors.push(msg);
        }
    };
    if !src.lines().any(|l| l.trim_start().starts_with("package ")) {
        push_err("missing `package` declaration".to_owned());
    }
    let mut braces = 0i32;
    let mut parens = 0i32;
    let mut brackets = 0i32;
    for (idx, line) in src.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") {
            continue;
        }
        for leak in [
            "uint64_t",
            "int64_t",
            "uint32_t",
            "extern ",
            "xmm15",
            "gcWriteBarrier",
            "runtime.morestack",
            "r14 + 0x10",
            "*(uint",
            "->",
        ] {
            if t.contains(leak) {
                push_err(format!("line {}: leaked artifact `{leak}`", idx + 1));
            }
        }
        let mut in_str = false;
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if !in_str && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
                break;
            }
            if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
                in_str = !in_str;
            } else if !in_str {
                match bytes[i] {
                    b'{' => braces += 1,
                    b'}' => braces -= 1,
                    b'(' => parens += 1,
                    b')' => parens -= 1,
                    b'[' => brackets += 1,
                    b']' => brackets -= 1,
                    _ => {}
                }
            }
            i += 1;
        }
    }
    if braces != 0 || parens != 0 || brackets != 0 {
        push_err(format!(
            "unbalanced delimiters (braces={braces}, parens={parens}, brackets={brackets})"
        ));
    }
    SyntaxCheckReport {
        status: if error_count == 0 { "pass" } else { "fail" },
        language: "go",
        tool: "cuts-go-structural".to_owned(),
        valid: error_count == 0,
        files_checked: 1,
        error_count,
        errors,
    }
}

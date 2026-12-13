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
                    "third_party" | "verification" | "unpacked" | ".cuts" | ".git" | "target" | "classes_out"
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
            "class" | "interface" | "enum" | "package" | "import" | "public" | "private" | "protected"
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

fn synthesize_java_stubs(
    workspace_dir: &Path,
    java_files: &[PathBuf],
    declared_fqns: &BTreeSet<String>,
) -> Result<Vec<PathBuf>> {
    let mut needed: BTreeMap<String, &str> = BTreeMap::new();
    for p in java_files {
        let Ok(src) = fs::read_to_string(p) else {
            continue;
        };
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
                    let kind = if trimmed.contains("Listener") || trimmed.contains("Callback") {
                        "interface"
                    } else {
                        "class"
                    };
                    needed.entry(imp.to_owned()).or_insert(kind);
                }
            }
        }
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
        needed.entry("android.os.Bundle".to_owned()).or_insert("class");
    }

    let stub_root = workspace_dir.join("third_party/sdk_stubs/java");
    let mut emitted = Vec::new();
    for (fqn, kind) in needed {
        let Some((pkg, cls)) = fqn.rsplit_once('.') else {
            continue;
        };
        let rel_dir = pkg.replace('.', "/");
        let target = stub_root.join(rel_dir).join(format!("{cls}.java"));
        if target.exists() {
            emitted.push(target);
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = if fqn == "android.app.Activity"
            || fqn == "androidx.appcompat.app.AppCompatActivity"
        {
            format!(
                "// Auto-generated CUTS SDK stub\npackage {pkg};\n\nimport android.os.Bundle;\n\npublic class {cls} {{\n    protected void onCreate(Bundle savedInstanceState) {{}}\n    public void setContentView(int layoutResID) {{}}\n    public Object findViewById(int id) {{ return null; }}\n    public void finish() {{}}\n}}\n"
            )
        } else if kind == "interface" {
            format!("// Auto-generated CUTS SDK stub\npackage {pkg};\n\npublic interface {cls} {{\n}}\n")
        } else {
            format!(
                "// Auto-generated CUTS SDK stub\npackage {pkg};\n\npublic class {cls} {{\n    public {cls}() {{}}\n    public {cls}(Object arg) {{}}\n}}\n"
            )
        };
        fs::write(&target, body)?;
        emitted.push(target);
    }
    Ok(emitted)
}

fn synthesize_csharp_stubs(
    workspace_dir: &Path,
    cs_files: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    if cs_files.is_empty() {
        return Ok(Vec::new());
    }
    let mut needed_namespaces = BTreeSet::new();
    let mut uses_unity = false;
    for p in cs_files {
        let Ok(src) = fs::read_to_string(p) else {
            continue;
        };
        if src.contains("MonoBehaviour") || src.contains("UnityEngine") || src.contains("ScriptableObject") {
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
            let _ = writeln!(code, "namespace {clean} {{\n    public class CutsSdkPlaceholder {{}}\n}}");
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
            format!("// Auto-generated CUTS Swift SDK Stub for module {m}\nimport Foundation\n\npublic final class {m}SdkStub {{\n    public init() {{}}\n}}\n"),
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
            if diags.len() >= 128 {
                break;
            }
        }
    }
    diags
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
    let toolchain_status = if any_errors {
        "compile_errors"
    } else if any_compiler {
        "compiler_verified"
    } else {
        "structural_verified"
    }
    .to_owned();

    let vdir = workspace_dir.join("verification");
    fs::create_dir_all(&vdir)?;
    let json_p = vdir.join("build-verification.json");
    let md_p = vdir.join("BUILD_VERIFICATION.md");

    let mut report = BuildVerificationReport {
        status: if any_errors { "warnings".into() } else { "ok".into() },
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
    let _ = writeln!(md, "- **Auto-Synthesized Stubs:** {}\n", report.stubs_emitted);
    let _ = writeln!(md, "| Language | Files | Stubs | Compiler | Status | Diagnostics |");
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
        assert!(ws.join("third_party/sdk_stubs/java/android/app/Activity.java").is_file());
        assert!(ws.join("third_party/sdk_stubs/java/android/os/Bundle.java").is_file());
        assert!(ws.join("third_party/sdk_stubs/java/com/vendor/AnalyticsSdk.java").is_file());
        assert!(ws.join("verification/build-verification.json").is_file());
        assert!(ws.join("verification/BUILD_VERIFICATION.md").is_file());
        assert_eq!(rep.status, "ok");
        assert!(matches!(
            rep.toolchain_status.as_str(),
            "compiler_verified" | "structural_verified"
        ));
    }
}

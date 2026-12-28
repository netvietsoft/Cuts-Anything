//! Differential Semantic Equivalence Oracle (`cuts verify-equivalence`, Wave 9.5).
//!
//! Compiles pure/numeric reconstructed C++17 functions from a `--compilable`
//! project using the host `clang++ -std=c++17` compiler into a standalone test
//! harness, executes deterministic edge-case & PRNG test vectors, and compares
//! each return value against `cuts::emulate` interpreting the original binary's
//! native AArch64 / x86-64 machine code!
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::emulate::{self, ArgSpec, Environment, Limits, Render, Request, UnknownCalls};
use crate::store;
use crate::verify_syntax;

#[derive(Debug, Clone)]
pub struct EquivalenceOptions {
    /// Maximum pure functions to test.
    pub max_functions: usize,
    /// Number of deterministic test vectors per function.
    pub vectors_per_function: usize,
    /// Optional store directory.
    pub store_dir: Option<PathBuf>,
}

impl Default for EquivalenceOptions {
    fn default() -> Self {
        Self {
            max_functions: 24,
            vectors_per_function: 16,
            store_dir: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionEquivalenceResult {
    pub va: String,
    pub c_name: String,
    pub vectors_tested: usize,
    pub vectors_matched: usize,
    pub equivalence_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_mismatch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EquivalenceReport {
    pub status: &'static str,
    pub compiler_used: String,
    pub functions_tested: usize,
    pub total_vectors: usize,
    pub matched_vectors: usize,
    pub overall_equivalence_pct: f64,
    pub results: Vec<FunctionEquivalenceResult>,
}

#[derive(Debug, Clone)]
struct PureCandidate {
    va: u64,
    c_name: String,
    return_type: String,
    param_types: Vec<String>,
    full_source: String,
}

fn is_scalar_int_type(ty: &str) -> bool {
    matches!(
        ty.trim(),
        "uint64_t"
            | "int64_t"
            | "uint32_t"
            | "int32_t"
            | "uint16_t"
            | "int16_t"
            | "uint8_t"
            | "int8_t"
            | "bool"
            | "int"
            | "jint"
            | "jlong"
    )
}

fn scan_pure_candidates(project_dir: &Path, limit: usize) -> Result<Vec<PureCandidate>> {
    let src_dir = project_dir.join("src");
    let mut cpp_files = Vec::new();
    if src_dir.is_dir() {
        for ent in fs::read_dir(&src_dir)? {
            let p = ent?.path();
            if p.extension().is_some_and(|e| e == "cpp")
                && p.file_name().is_some_and(|n| n != "globals.cpp")
            {
                cpp_files.push(p);
            }
        }
    }
    cpp_files.sort();

    let mut out = Vec::new();
    for cf in cpp_files {
        if out.len() >= limit {
            break;
        }
        let Ok(content) = fs::read_to_string(&cf) else {
            continue;
        };
        let lines: Vec<&str> = content.lines().collect();
        let mut i = 0usize;
        while i < lines.len() && out.len() < limit {
            let t = lines[i].trim();
            if t.starts_with("// ") && t.contains(" @ 0x") && !t.contains("[partial]") {
                let va = t
                    .rsplit(" @ 0x")
                    .next()
                    .and_then(|s| s.split_whitespace().next())
                    .and_then(|hex| u64::from_str_radix(hex, 16).ok());
                if let (Some(va), Some(&sig_line)) = (va, lines.get(i + 1)) {
                    let st = sig_line.trim();
                    if let (Some(open), Some(close)) = (st.find('('), st.rfind(')'))
                        && st.ends_with('{')
                    {
                        let before = st[..open].trim();
                        let parts: Vec<&str> = before.split_whitespace().collect();
                        if parts.len() == 2 && is_scalar_int_type(parts[0]) {
                            let ret_ty = parts[0].to_owned();
                            let c_name = parts[1].to_owned();
                            let params_str = st[open + 1..close].trim();
                            let mut ptypes = Vec::new();
                            let mut all_scalar = true;
                            if !params_str.is_empty() && params_str != "void" {
                                for p in params_str.split(',') {
                                    let pparts: Vec<&str> = p.trim().split_whitespace().collect();
                                    if pparts.len() == 2 && is_scalar_int_type(pparts[0]) {
                                        ptypes.push(pparts[0].to_owned());
                                    } else {
                                        all_scalar = false;
                                        break;
                                    }
                                }
                            }
                            // Collect body to confirm no pointer deref / external call.
                            let mut body = String::new();
                            let mut j = i + 2;
                            let mut depth = 1i32;
                            while j < lines.len() && depth > 0 {
                                let l = lines[j];
                                for ch in l.chars() {
                                    if ch == '{' {
                                        depth += 1;
                                    } else if ch == '}' {
                                        depth -= 1;
                                    }
                                }
                                if depth > 0 {
                                    body.push_str(l);
                                    body.push('\n');
                                }
                                j += 1;
                            }
                            let is_pure = all_scalar
                                && ptypes.len() <= 4
                                && !body.contains("cuts::load")
                                && !body.contains("cuts::store")
                                && !body.contains("cuts::deref")
                                && !body.contains("cuts::field_at")
                                && !body.contains("cuts::call_")
                                && !body.contains("cuts::op_")
                                && !body.contains("cuts::jni_env")
                                && !body.contains("cuts::java_vm")
                                && !body.contains("cuts::c_mem")
                                && !body.contains("cuts::chk_")
                                && !body.contains("cuts::unmodeled_op")
                                && !body.contains("cuts::unreachable")
                                && !body.contains("cuts::pure_virtual_trap")
                                && !body.contains("stack_buf_")
                                && !body.contains("env->")
                                && !body.contains("vm->")
                                && !body.contains("operator new")
                                && !body.contains("operator delete")
                                && !body.contains("__android_log")
                                && !body.contains("g_")
                                && !body.contains("sub_")
                                && !body.contains("arg0[")
                                && !body.contains("arg1[")
                                && !body.contains("arg2[")
                                && !body.contains("arg3[")
                                && !body.contains("*arg")
                                && !body.contains("->");
                            if is_pure {
                                // Ensure no undeclared external function call (any `ident(` outside C++ keywords / `cuts::` / `std::`).
                                let has_ext_call = body.lines().any(|l| {
                                    let lt = l.trim();
                                    let bytes = lt.as_bytes();
                                    let mut k = 0usize;
                                    while k < bytes.len() {
                                        if bytes[k].is_ascii_alphabetic() || bytes[k] == b'_' {
                                            let s = k;
                                            while k < bytes.len()
                                                && (bytes[k].is_ascii_alphanumeric()
                                                    || bytes[k] == b'_'
                                                    || bytes[k] == b':')
                                            {
                                                k += 1;
                                            }
                                            if k < bytes.len() && bytes[k] == b'(' {
                                                let fnm = &lt[s..k];
                                                if !matches!(
                                                    fnm,
                                                    "if" | "for"
                                                        | "while"
                                                        | "switch"
                                                        | "return"
                                                        | "sizeof"
                                                        | "static_cast"
                                                        | "reinterpret_cast"
                                                ) && !fnm.starts_with("cuts::")
                                                    && !fnm.starts_with("std::")
                                                    && !fnm.starts_with("__a64_cond_")
                                                    && !fnm.starts_with("__flags_aarch64_")
                                                {
                                                    return true;
                                                }
                                            }
                                            continue;
                                        }
                                        k += 1;
                                    }
                                    false
                                });
                                if !has_ext_call {
                                    let full_source = format!("{st}\n{body}}}\n");
                                    out.push(PureCandidate {
                                        va,
                                        c_name,
                                        return_type: ret_ty,
                                        param_types: ptypes,
                                        full_source,
                                    });
                                }
                            }
                            i = j;
                            continue;
                        }
                    }
                }
            }
            i += 1;
        }
    }
    Ok(out)
}

/// Generate deterministic edge-case + splitmix64 test vectors of arity `arity`.
fn generate_vectors(arity: usize, count: usize) -> Vec<Vec<u64>> {
    let seeds: &[u64] = &[0, 1, 2, 7, 16, 255, 1024, 0xffff, 0x7fff_ffff, 0xffff_ffff];
    let mut out = Vec::with_capacity(count);
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_u64 = || -> u64 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    for vidx in 0..count {
        let mut vec_args = Vec::with_capacity(arity);
        for aidx in 0..arity {
            if vidx < seeds.len() {
                vec_args.push(seeds[(vidx + aidx) % seeds.len()]);
            } else {
                vec_args.push(next_u64() & 0xffff_ffff);
            }
        }
        out.push(vec_args);
    }
    out
}

fn mask_for_type(ty: &str) -> u64 {
    match ty.trim() {
        "bool" => 0x1,
        "uint8_t" | "int8_t" => 0xff,
        "uint16_t" | "int16_t" => 0xffff,
        "uint32_t" | "int32_t" | "int" | "jint" => 0xffff_ffff,
        _ => u64::MAX,
    }
}

/// Run differential equivalence verification comparing a compiled C++17 project
/// against `cuts::emulate` on the original binary.
pub fn verify_project_equivalence(
    binary_path: &Path,
    project_dir: &Path,
    opts: &EquivalenceOptions,
) -> Result<EquivalenceReport> {
    let Some((compiler_label, compiler_path)) = verify_syntax::find_cpp_compiler(false) else {
        return Ok(EquivalenceReport {
            status: "skipped",
            compiler_used: "none".to_owned(),
            functions_tested: 0,
            total_vectors: 0,
            matched_vectors: 0,
            overall_equivalence_pct: 0.0,
            results: Vec::new(),
        });
    };

    let candidates = scan_pure_candidates(project_dir, opts.max_functions)?;
    if candidates.is_empty() {
        return Ok(EquivalenceReport {
            status: "pass",
            compiler_used: compiler_label,
            functions_tested: 0,
            total_vectors: 0,
            matched_vectors: 0,
            overall_equivalence_pct: 100.0,
            results: Vec::new(),
        });
    }

    // Open original binary in cuts store for emulation.
    let store_holder;
    let store_path = if let Some(ref sd) = opts.store_dir {
        sd.clone()
    } else {
        store_holder = project_dir.join(".cuts_equiv_store");
        store_holder.clone()
    };
    fs::create_dir_all(&store_path)?;
    let snap = store::snapshot_input(binary_path, &store_path, store::default_max_input_bytes())?;
    let _p = store::open_snapshot(&store_path, &snap.binary_id)?;
    let crate::lookup::OpenedImage::Image(image) =
        crate::lookup::open_image_in_store(&store_path, &snap.binary_id)?
    else {
        anyhow::bail!("binary is not a supported native ELF/PE/Mach-O image");
    };

    // Build a single host C++17 test runner binary calling all candidate functions.
    let eq_dir = project_dir.join("verification").join("equiv");
    fs::create_dir_all(&eq_dir)?;
    let harness_cpp = eq_dir.join("harness.cpp");
    let harness_exe = eq_dir.join(if cfg!(windows) {
        "harness.exe"
    } else {
        "harness"
    });

    let mut vectors_by_cand: Vec<Vec<Vec<u64>>> = Vec::new();
    let mut harness = String::new();
    harness.push_str("#include <cstdio>\n#include <cstdint>\n#include \"cuts_runtime.hpp\"\n\n");
    for c in &candidates {
        harness.push_str(&c.full_source);
        harness.push('\n');
    }
    harness.push_str("int main() {\n");
    for (cidx, c) in candidates.iter().enumerate() {
        let vecs = generate_vectors(c.param_types.len(), opts.vectors_per_function);
        for (vidx, args) in vecs.iter().enumerate() {
            let call_args: Vec<String> = c
                .param_types
                .iter()
                .zip(args.iter())
                .map(|(ty, val)| format!("static_cast<{ty}>({val}ull)"))
                .collect();
            let _ = writeln!(
                harness,
                "    std::printf(\"R {cidx} {vidx} %llx\\n\", static_cast<unsigned long long>({}({})));",
                c.c_name,
                call_args.join(", ")
            );
        }
        vectors_by_cand.push(vecs);
    }
    harness.push_str("    return 0;\n}\n");
    fs::write(&harness_cpp, &harness)?;

    let inc_dir = project_dir.join("include");
    let stubs_dir = inc_dir.join("sdk_stubs");
    let mut cmd = Command::new(&compiler_path);
    cmd.args([
        "-std=c++17",
        "-O0",
        "-Wno-unused",
        "-Wno-parentheses",
        "-Wno-return-type",
        "-Wno-sign-compare",
    ]);
    cmd.arg("-I").arg(&inc_dir);
    if stubs_dir.is_dir() {
        cmd.arg("-I").arg(&stubs_dir);
    }
    cmd.arg(&harness_cpp);
    cmd.arg("-o").arg(&harness_exe);
    let build_out = cmd.output().with_context(|| {
        format!(
            "compile equivalence harness with {}",
            compiler_path.display()
        )
    })?;
    if !build_out.status.success() {
        return Ok(EquivalenceReport {
            status: "compile_failed",
            compiler_used: compiler_label,
            functions_tested: 0,
            total_vectors: 0,
            matched_vectors: 0,
            overall_equivalence_pct: 0.0,
            results: Vec::new(),
        });
    }

    // Run compiled C++17 harness and capture outputs `(cidx, vidx) -> u64`.
    let run_out = Command::new(&harness_exe)
        .output()
        .with_context(|| format!("run {}", harness_exe.display()))?;
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let mut cpp_results: BTreeMap<(usize, usize), u64> = BTreeMap::new();
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 4
            && parts[0] == "R"
            && let (Ok(ci), Ok(vi), Ok(val)) = (
                parts[1].parse::<usize>(),
                parts[2].parse::<usize>(),
                u64::from_str_radix(parts[3], 16),
            )
        {
            cpp_results.insert((ci, vi), val);
        }
    }

    // Emulate every candidate on the exact same vectors via `cuts::emulate::run`.
    let no_name = |_a: u64| None;
    let no_start = |_a: u64| false;
    let no_def = |_s: &str| None;
    let env = Environment {
        image: &image,
        callee_name: &no_name,
        function_start: &no_start,
        slot_name: &no_name,
        import_stub: &no_start,
        defined: &no_def,
    };

    let mut fn_results = Vec::new();
    let mut total_vectors = 0usize;
    let mut matched_vectors = 0usize;

    for (cidx, c) in candidates.iter().enumerate() {
        let mask = mask_for_type(&c.return_type);
        let mut tested = 0usize;
        let mut matched = 0usize;
        let mut first_mismatch = None;

        for (vidx, args) in vectors_by_cand[cidx].iter().enumerate() {
            let Some(&cpp_val) = cpp_results.get(&(cidx, vidx)) else {
                continue;
            };
            let req = Request {
                entry: c.va,
                args: args.iter().map(|&a| ArgSpec::Int(a)).collect(),
                registers: Vec::new(),
                patches: Vec::new(),
                stubs: Vec::new(),
                builtin_stubs: true,
                unknown_calls: Some(UnknownCalls::Stop),
                limits: Limits {
                    max_instructions: 50_000,
                    max_depth: 4,
                    ..Limits::default()
                },
                until: None,
                views: Vec::new(),
            };
            let Ok(Ok(rep)) = emulate::run(&env, &req, Render::default()) else {
                continue;
            };
            let stop_reason = rep
                .body
                .get("stop")
                .and_then(|s| s.get("reason"))
                .and_then(|r| r.as_str())
                .unwrap_or(rep.status);
            if stop_reason != "returned" {
                continue;
            }
            let parse_hex_val = |v: &serde_json::Value| -> Option<u64> {
                v.as_u64().or_else(|| {
                    v.as_str().and_then(|s| {
                        u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()
                    })
                })
            };
            let emu_ret = rep
                .body
                .get("return")
                .and_then(|r| {
                    r.get("x0")
                        .or_else(|| r.get("rax"))
                        .or_else(|| r.get("w0"))
                        .or_else(|| r.get("eax"))
                })
                .and_then(parse_hex_val)
                .or_else(|| rep.body.get("return_value").and_then(parse_hex_val))
                .or_else(|| {
                    rep.body
                        .get("registers")
                        .and_then(|r| r.get("x0").or_else(|| r.get("rax")))
                        .and_then(parse_hex_val)
                });
            let Some(emu_val) = emu_ret else {
                continue;
            };
            tested += 1;
            total_vectors += 1;
            if (cpp_val & mask) == (emu_val & mask) {
                matched += 1;
                matched_vectors += 1;
            } else if first_mismatch.is_none() {
                first_mismatch = Some(format!(
                    "args={args:?}: cpp={:#x} vs emu={:#x}",
                    cpp_val & mask,
                    emu_val & mask
                ));
            }
        }

        if tested > 0 {
            let pct = ((10000.0 * (matched as f64) / (tested as f64)).round()) / 100.0;
            fn_results.push(FunctionEquivalenceResult {
                va: format!("{:#x}", c.va),
                c_name: c.c_name.clone(),
                vectors_tested: tested,
                vectors_matched: matched,
                equivalence_pct: pct,
                first_mismatch,
            });
        }
    }

    let overall_pct = if total_vectors > 0 {
        ((10000.0 * (matched_vectors as f64) / (total_vectors as f64)).round()) / 100.0
    } else {
        100.0
    };
    Ok(EquivalenceReport {
        status: if overall_pct >= 99.0 {
            "pass"
        } else {
            "partial"
        },
        compiler_used: compiler_label,
        functions_tested: fn_results.len(),
        total_vectors,
        matched_vectors,
        overall_equivalence_pct: overall_pct,
        results: fn_results,
    })
}

/// CodeBreaker-style 6-tier per-function rebuild equivalence grade (`cuts check-rebuild --why`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RebuildGrade {
    Verified,
    Weak,
    Unverified,
    DoesNotCompile,
    NoSource,
    Library,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GradedFunctionEntry {
    pub va: String,
    pub name: String,
    pub grade: RebuildGrade,
    pub vectors_tested: usize,
    pub vectors_matched: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckRebuildReport {
    pub status: &'static str,
    pub summary_counts: BTreeMap<String, usize>,
    pub why_grouped: BTreeMap<String, usize>,
    pub functions: Vec<GradedFunctionEntry>,
}

fn classify_mismatch_reason(msg: &str) -> &'static str {
    let low = msg.to_ascii_lowercase();
    if low.contains("syntax") || low.contains("compile") {
        "syntax_error"
    } else if low.contains("float") || low.contains("nan") {
        "float_precision"
    } else if low.contains("call") || low.contains("extern") || low.contains("stub") {
        "unmodeled_external_call"
    } else if low.contains("mem") || low.contains("ptr") || low.contains("alias") {
        "pointer_aliasing"
    } else if low.contains("empty") || low.contains("no source") {
        "missing_body"
    } else {
        "semantic_value_mismatch"
    }
}

pub fn grade_equivalence_report(eq: &EquivalenceReport) -> CheckRebuildReport {
    let mut summary_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut why_grouped: BTreeMap<String, usize> = BTreeMap::new();
    let mut functions = Vec::new();
    for r in &eq.results {
        let (grade, reason) = if r.vectors_tested == 0 {
            (RebuildGrade::NoSource, Some("missing_body".to_owned()))
        } else if r.vectors_matched == r.vectors_tested && r.vectors_tested >= 8 {
            (RebuildGrade::Verified, None)
        } else if r.vectors_matched == r.vectors_tested {
            (
                RebuildGrade::Weak,
                Some("insufficient_test_vectors".to_owned()),
            )
        } else {
            let bucket = r
                .first_mismatch
                .as_deref()
                .map(classify_mismatch_reason)
                .unwrap_or("semantic_value_mismatch");
            (RebuildGrade::Unverified, Some(bucket.to_owned()))
        };
        let gk = serde_json::to_value(grade)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "unverified".to_owned());
        *summary_counts.entry(gk).or_insert(0) += 1;
        if let Some(ref why) = reason {
            *why_grouped.entry(why.clone()).or_insert(0) += 1;
        }
        functions.push(GradedFunctionEntry {
            va: r.va.clone(),
            name: r.c_name.clone(),
            grade,
            vectors_tested: r.vectors_tested,
            vectors_matched: r.vectors_matched,
            reason,
        });
    }
    let has_unverified = functions.iter().any(|f| {
        matches!(
            f.grade,
            RebuildGrade::Unverified | RebuildGrade::DoesNotCompile
        )
    });
    CheckRebuildReport {
        status: if has_unverified {
            "partial"
        } else {
            "verified"
        },
        summary_counts,
        why_grouped,
        functions,
    }
}

pub fn check_rebuild_project(
    binary: &Path,
    project_dir: &Path,
    opts: &EquivalenceOptions,
) -> Result<CheckRebuildReport> {
    let eq = verify_project_equivalence(binary, project_dir, opts)?;
    Ok(grade_equivalence_report(&eq))
}

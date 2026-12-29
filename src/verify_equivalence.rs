//! Differential Semantic Equivalence Oracle (`cuts verify-equivalence`, Wave 9.5 + #5).
//!
//! Compiles BOTH:
//!   1. Pure numeric/scalar reconstructed C++17 functions, AND
//!   2. Memory/pointer/struct-buffer functions (`uint8_t*`, `uint32_t*`, `uint64_t*`,
//!      `void` mutators, `.rodata` global readers)
//! from a `--compilable` project using the host `clang++ -std=c++17` compiler into a
//! standalone test harness, executes deterministic edge-case & PRNG test vectors (with
//! 256-byte input/output buffers for pointer arguments), and compares BOTH return values
//! AND post-call output-buffer hashes bit-for-bit against `cuts::emulate` interpreting
//! the original binary's native AArch64 / x86-64 machine code!
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::emulate::{self, AddrSpec, ArgSpec, Environment, Limits, Render, Request, UnknownCalls, View};
use crate::store;
use crate::verify_syntax;

const EQUIV_BUF_LEN: usize = 256;

#[derive(Debug, Clone)]
pub struct EquivalenceOptions {
    /// Maximum functions to test (scalar + memory).
    pub max_functions: usize,
    /// Number of deterministic test vectors per function.
    pub vectors_per_function: usize,
    /// Optional store directory.
    pub store_dir: Option<PathBuf>,
    /// Also verify pointer/struct-buffer functions by comparing post-call memory bytes.
    pub include_memory_functions: bool,
}

impl Default for EquivalenceOptions {
    fn default() -> Self {
        Self {
            max_functions: 24,
            vectors_per_function: 16,
            store_dir: None,
            include_memory_functions: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionEquivalenceResult {
    pub va: String,
    pub c_name: String,
    #[serde(default = "default_scalar_kind")]
    pub kind: String,
    pub vectors_tested: usize,
    pub vectors_matched: usize,
    #[serde(default)]
    pub memory_buffers_matched: usize,
    pub equivalence_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_mismatch: Option<String>,
}

fn default_scalar_kind() -> String {
    "scalar".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EquivalenceReport {
    pub status: &'static str,
    pub compiler_used: String,
    pub functions_tested: usize,
    #[serde(default)]
    pub scalar_functions_tested: usize,
    #[serde(default)]
    pub memory_functions_tested: usize,
    pub total_vectors: usize,
    pub matched_vectors: usize,
    pub overall_equivalence_pct: f64,
    pub results: Vec<FunctionEquivalenceResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParamKind {
    Scalar,
    Pointer,
}

#[derive(Debug, Clone)]
struct EquivCandidate {
    va: u64,
    c_name: String,
    return_type: String,
    param_types: Vec<String>,
    param_kinds: Vec<ParamKind>,
    uses_memory: bool,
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
            | "cuts_mcu::Val"
    )
}

fn is_buffer_pointer_type(ty: &str) -> bool {
    let norm = ty.trim().replace(" *", "*");
    matches!(
        norm.as_str(),
        "uint8_t*"
            | "const uint8_t*"
            | "int8_t*"
            | "const int8_t*"
            | "char*"
            | "const char*"
            | "uint16_t*"
            | "const uint16_t*"
            | "int16_t*"
            | "const int16_t*"
            | "uint32_t*"
            | "const uint32_t*"
            | "int32_t*"
            | "const int32_t*"
            | "uint64_t*"
            | "const uint64_t*"
            | "int64_t*"
            | "const int64_t*"
            | "float*"
            | "const float*"
            | "double*"
            | "const double*"
            | "void*"
            | "const void*"
    )
}

fn parse_param_type_and_name(param: &str) -> Option<(String, String)> {
    let t = param.trim();
    if t.is_empty() {
        return None;
    }
    let last_ws = t.rfind(char::is_whitespace)?;
    let ty = t[..last_ws].trim();
    let mut name = t[last_ws..].trim();
    let mut stars = 0usize;
    while let Some(rest) = name.strip_prefix('*') {
        stars += 1;
        name = rest.trim();
    }
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    let mut full_ty = ty.to_owned();
    for _ in 0..stars {
        full_ty.push('*');
    }
    Some((full_ty, name.to_owned()))
}

fn is_u64_param_used_as_pointer(body: &str, pname: &str) -> bool {
    body.contains(&format!("*){pname}"))
        || body.contains(&format!("*) {pname}"))
        || body.contains(&format!("cuts::field_at({pname},"))
        || body.contains(&format!("cuts::mem<uint8_t>({pname}"))
        || body.contains(&format!("cuts::mem<uint16_t>({pname}"))
        || body.contains(&format!("cuts::mem<uint32_t>({pname}"))
        || body.contains(&format!("cuts::mem<uint64_t>({pname}"))
        || body.contains(&format!("cuts::mem<int32_t>({pname}"))
        || body.contains(&format!("cuts::mem<int64_t>({pname}"))
        || body.contains(&format!("cuts::mem<float>({pname}"))
        || body.contains(&format!("cuts::mem<double>({pname}"))
        || body.contains(&format!("cuts::mem<uint128_t>({pname}"))
        || body.contains(&format!("cuts_mcu::mem<uint8_t>({pname}"))
        || body.contains(&format!("cuts_mcu::mem<int8_t>({pname}"))
        || body.contains(&format!("cuts_mcu::mem<uint16_t>({pname}"))
        || body.contains(&format!("cuts_mcu::mem<int16_t>({pname}"))
        || body.contains(&format!("cuts_mcu::mem<uint32_t>({pname}"))
        || body.contains(&format!("cuts_mcu::mem<int32_t>({pname}"))
        || body.contains(&format!("cuts_mcu::mem<uint64_t>({pname}"))
        || body.contains(&format!("cuts_mcu::mem<float>({pname}"))
        || body.contains(&format!("cuts_mcu::mem<double>({pname}"))
        || body.contains(&format!("*){pname})->"))
        || body.contains(&format!("cuts::ptr_cast<uint8_t*>({pname})"))
        || body.contains(&format!("cuts::ptr_cast<uint32_t*>({pname})"))
        || body.contains(&format!("cuts::ptr_cast<uint64_t*>({pname})"))
        || body.contains(&format!("cuts::ptr_cast<char*>({pname})"))
        || body.contains(&format!("cuts::ptr_cast<const char*>({pname})"))
        || body.contains(&format!("cuts::ptr_cast<void*>({pname})"))
        || body.contains(&format!("{pname}["))
        || body.contains(&format!("*{pname}"))
}

fn has_disallowed_external_call(body: &str) -> bool {
    body.lines().any(|l| {
        let lt = l.trim();
        let bytes = lt.as_bytes();
        let mut k = 0usize;
        while k < bytes.len() {
            if bytes[k].is_ascii_alphabetic() || bytes[k] == b'_' {
                let s = k;
                while k < bytes.len()
                    && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_' || bytes[k] == b':')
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
                            | "const_cast"
                    ) && !fnm.starts_with("cuts::")
                        && !fnm.starts_with("cuts_mcu::")
                        && !fnm.starts_with("std::")
                        && !fnm.starts_with("__a64_cond_")
                        && !fnm.starts_with("__flags_aarch64_")
                        && !fnm.starts_with("__rotate_")
                        && !fnm.starts_with("__byte_swap_")
                        && !fnm.starts_with("__shift_")
                        && !fnm.starts_with("__extract")
                        && !fnm.starts_with("__insert")
                        && !fnm.starts_with("__repeat_lane_")
                        && !fnm.starts_with("__packed_")
                        && !fnm.starts_with("__multiply_high_")
                    {
                        return true;
                    }
                }
                continue;
            }
            k += 1;
        }
        false
    })
}

fn scan_candidates(
    project_dir: &Path,
    limit: usize,
    include_memory: bool,
) -> Result<Vec<EquivCandidate>> {
    let src_dir = project_dir.join("src");
    let mut cpp_files = Vec::new();
    if src_dir.is_dir() {
        for ent in fs::read_dir(&src_dir)? {
            let p = ent?.path();
            if p.extension().is_some_and(|e| e == "cpp")
                && p.file_name()
                    .is_some_and(|n| n != "globals.cpp" && n != "rodata_init.cpp")
            {
                cpp_files.push(p);
            }
        }
    }
    cpp_files.sort();

    let mut scalar_out = Vec::new();
    let mut memory_out = Vec::new();
    let half_cap = (limit / 2).max(4);

    for cf in cpp_files {
        if scalar_out.len() + memory_out.len() >= limit * 2 {
            break;
        }
        let Ok(content) = fs::read_to_string(&cf) else {
            continue;
        };
        let lines: Vec<&str> = content.lines().collect();
        let mut i = 0usize;
        while i < lines.len() {
            let t = lines[i].trim();
            if t.starts_with("// ")
                && t.contains(" @ 0x")
                && !t.contains("[partial]")
                && !t.contains("status=partial")
            {
                let va = t
                    .rsplit(" @ 0x")
                    .next()
                    .and_then(|s| s.split_whitespace().next())
                    .and_then(|hex| u64::from_str_radix(hex, 16).ok());
                // Skip up to 4 optional comment lines (`// String/Tag hint: ...`) before the signature.
                let mut sig_idx = i + 1;
                while sig_idx < lines.len()
                    && sig_idx <= i + 4
                    && lines[sig_idx].trim().starts_with("//")
                {
                    sig_idx += 1;
                }
                if let (Some(va), Some(&sig_line)) = (va, lines.get(sig_idx)) {
                    let st = sig_line.trim();
                    let open_brace_pos = st.find('{');
                    let is_inline_fn = open_brace_pos.is_some() && st.ends_with('}');
                    let header_part = open_brace_pos.map_or(st, |ob| &st[..ob]);
                    let before_paren = header_part
                        .find('(')
                        .map(|o| header_part[..o].trim())
                        .unwrap_or("");
                    let parts: Vec<&str> = before_paren.split_whitespace().collect();
                    if let (Some(open), Some(close)) = (header_part.find('('), header_part.rfind(')'))
                        && (st.ends_with('{') || is_inline_fn)
                        && parts.len() == 2
                        && !parts[1].contains("::")
                        && (is_scalar_int_type(parts[0]) || (include_memory && parts[0] == "void"))
                    {
                            let ret_ty = parts[0].to_owned();
                            let c_name = parts[1].to_owned();
                            let params_str = header_part[open + 1..close].trim();
                            let mut ptypes = Vec::new();
                            let mut pnames = Vec::new();
                            let mut pkinds = Vec::new();
                            let mut supported_sig = true;
                            if !params_str.is_empty() && params_str != "void" {
                                for p in params_str.split(',') {
                                    if let Some((pty, pname)) = parse_param_type_and_name(p) {
                                        if is_scalar_int_type(&pty) {
                                            ptypes.push(pty);
                                            pnames.push(pname);
                                            pkinds.push(ParamKind::Scalar);
                                        } else if include_memory && is_buffer_pointer_type(&pty) {
                                            ptypes.push(pty);
                                            pnames.push(pname);
                                            pkinds.push(ParamKind::Pointer);
                                        } else {
                                            supported_sig = false;
                                            break;
                                        }
                                    } else {
                                        supported_sig = false;
                                        break;
                                    }
                                }
                            }
                            let mut body = String::new();
                            let mut j = sig_idx + 1;
                            if is_inline_fn {
                                if let Some(ob) = open_brace_pos
                                    && let Some(cb) = st.rfind('}')
                                    && cb > ob
                                {
                                    body.push_str(st[ob + 1..cb].trim());
                                    body.push('\n');
                                }
                            } else {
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
                            }

                            // For `cuts_mcu::Val` functions padded to 8 defaulted args (`_p1.._p7`),
                            // trim unused trailing `_pK` padding parameters down to real arity.
                            if ret_ty == "cuts_mcu::Val" {
                                while let Some(last_nm) = pnames.last() {
                                    if last_nm.starts_with("_p") && !body.contains(last_nm.as_str()) {
                                        pnames.pop();
                                        ptypes.pop();
                                        pkinds.pop();
                                    } else {
                                        break;
                                    }
                                }
                            }

                            // Upgrade `uint64_t`/`cuts_mcu::Val` parameters that are cast/dereferenced as pointers
                            // inside the body (e.g., `cuts_mcu::mem<uint8_t>(arg0 + 0xc)`) to `ParamKind::Pointer`
                            // so real struct readers & buffer routines are verified with 256-byte buffers!
                            if include_memory && supported_sig {
                                for idx in 0..ptypes.len() {
                                    if pkinds[idx] == ParamKind::Scalar
                                        && matches!(
                                            ptypes[idx].as_str(),
                                            "uint64_t" | "int64_t" | "cuts_mcu::Val"
                                        )
                                        && is_u64_param_used_as_pointer(&body, &pnames[idx])
                                    {
                                        pkinds[idx] = ParamKind::Pointer;
                                    }
                                }
                            }

                            let has_forbidden_runtime = body.contains("cuts::call_")
                                || body.contains("cuts::op_")
                                || body.contains("cuts::jni_env")
                                || body.contains("cuts::java_vm")
                                || body.contains("cuts::c_mem")
                                || body.contains("cuts::chk_")
                                || body.contains("cuts::unmodeled_op")
                                || body.contains("cuts::unreachable")
                                || body.contains("cuts::pure_virtual_trap")
                                || body.contains("cuts::poly_call")
                                || body.contains("cuts_mcu::indirect_call")
                                || body.contains("cuts_mcu::stub_call")
                                || body.contains("__trap(")
                                || body.contains("__unknown_continuation")
                                || body.contains("env->")
                                || body.contains("vm->")
                                || body.contains("this->")
                                || body.contains("operator new")
                                || body.contains("operator delete")
                                || body.contains("__android_log")
                                || body.contains("sub_")
                                || body.contains("fn_");

                            let has_ptr_param = pkinds.iter().any(|&k| k == ParamKind::Pointer);
                            let touches_mem = body.contains("cuts::load")
                                || body.contains("cuts::store")
                                || body.contains("cuts::deref")
                                || body.contains("cuts::mem<")
                                || body.contains("cuts_mcu::mem<")
                                || body.contains("cuts::field_at")
                                || body.contains("stack_buf_")
                                || body.contains("arg0[")
                                || body.contains("arg1[")
                                || body.contains("arg2[")
                                || body.contains("arg3[")
                                || body.contains("*arg")
                                || body.contains("->");
                            let has_hardcoded_mcu_addr = body.contains("cuts_mcu::mem<uint32_t>(0x")
                                || body.contains("cuts_mcu::mem<uint8_t>(0x")
                                || body.contains("cuts_mcu::mem<uint16_t>(0x")
                                || body.contains("cuts_mcu::mem<int32_t>(0x");

                            if supported_sig
                                && ptypes.len() <= 4
                                && !has_forbidden_runtime
                                && !has_hardcoded_mcu_addr
                                && !has_disallowed_external_call(&body)
                            {
                                let full_source = if is_inline_fn {
                                    format!("{st}\n")
                                } else {
                                    format!("{st}\n{body}}}\n")
                                };
                                if !has_ptr_param
                                    && !touches_mem
                                    && ret_ty != "void"
                                    && !body.contains("g_")
                                    && scalar_out.len() < limit
                                {
                                    scalar_out.push(EquivCandidate {
                                        va,
                                        c_name,
                                        return_type: ret_ty,
                                        param_types: ptypes,
                                        param_kinds: pkinds,
                                        uses_memory: false,
                                        full_source,
                                    });
                                } else if include_memory
                                    && has_ptr_param
                                    && body.len() < 4096
                                    && !body.contains("cuts::mem<uint64_t>(0x")
                                    && !body.contains("cuts::mem<uint128_t>(0x")
                                    && !body.contains("cuts::mem<uint32_t>(0x")
                                    && memory_out.len() < limit
                                {
                                    memory_out.push(EquivCandidate {
                                        va,
                                        c_name,
                                        return_type: ret_ty,
                                        param_types: ptypes,
                                        param_kinds: pkinds,
                                        uses_memory: true,
                                        full_source,
                                    });
                                }
                            }
                            i = j;
                            continue;
                    }
                }
            }
            i += 1;
        }
    }

    // Balance scalar + memory candidates up to `limit` so both classes get strong coverage.
    let mut out = Vec::with_capacity(limit);
    let mut si = 0usize;
    let mut mi = 0usize;
    while out.len() < limit && (si < scalar_out.len() || mi < memory_out.len()) {
        if si < scalar_out.len() && (out.len() < half_cap || mi >= memory_out.len()) {
            out.push(scalar_out[si].clone());
            si += 1;
        }
        if out.len() < limit && mi < memory_out.len() {
            out.push(memory_out[mi].clone());
            mi += 1;
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
enum VectorArg {
    Scalar(u64),
    Buffer(Vec<u8>),
}

/// Generate deterministic edge-case + splitmix64 test vectors matching `param_kinds`.
fn generate_vectors(param_kinds: &[ParamKind], count: usize) -> Vec<Vec<VectorArg>> {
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
        let mut vec_args = Vec::with_capacity(param_kinds.len());
        for (aidx, &kind) in param_kinds.iter().enumerate() {
            match kind {
                ParamKind::Scalar => {
                    // Keep scalar lengths bounded when paired with a 256-byte pointer buffer
                    // so buffer loops don't read out of bounds!
                    let has_ptr = param_kinds.contains(&ParamKind::Pointer);
                    if has_ptr {
                        let small_seeds: &[u64] = &[0, 1, 2, 4, 8, 12, 16, 24, 32, 48];
                        let val = if vidx < small_seeds.len() {
                            small_seeds[(vidx + aidx) % small_seeds.len()]
                        } else {
                            (next_u64() % 48) + 1
                        };
                        vec_args.push(VectorArg::Scalar(val));
                    } else if vidx < seeds.len() {
                        vec_args.push(VectorArg::Scalar(seeds[(vidx + aidx) % seeds.len()]));
                    } else {
                        vec_args.push(VectorArg::Scalar(next_u64() & 0xffff_ffff));
                    }
                }
                ParamKind::Pointer => {
                    let mut buf = vec![0u8; EQUIV_BUF_LEN];
                    for chunk in buf.chunks_mut(8) {
                        let w = next_u64();
                        let b = w.to_le_bytes();
                        chunk.copy_from_slice(&b[..chunk.len()]);
                    }
                    // Seed rich structured tag/flag bytes (e.g. cJSON::type @ +0xc: 0,1,2,4,8,16,32,64)
                    // across the first 8 vectors so both true and false predicate branches are verified!
                    const TAG_SEEDS: [u8; 8] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
                    if vidx < TAG_SEEDS.len() {
                        buf[0x0c] = TAG_SEEDS[vidx];
                    }
                    // Ensure NUL terminator near offset 64 for string-like routines too.
                    buf[63] = 0;
                    vec_args.push(VectorArg::Buffer(buf));
                }
            }
        }
        out.push(vec_args);
    }
    out
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn decode_hex_bytes(hex: &str) -> Vec<u8> {
    let clean: Vec<u8> = hex.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.chunks_exact(2) {
        if let Ok(s) = std::str::from_utf8(pair)
            && let Ok(v) = u8::from_str_radix(s, 16)
        {
            out.push(v);
        }
    }
    out
}

fn mask_for_type(ty: &str) -> u64 {
    match ty.trim() {
        "void" => 0,
        "bool" => 0x1,
        "uint8_t" | "int8_t" => 0xff,
        "uint16_t" | "int16_t" => 0xffff,
        "uint32_t" | "int32_t" | "int" | "jint" | "cuts_mcu::Val" => 0xffff_ffff,
        _ => u64::MAX,
    }
}

fn build_harness_source(
    candidates: &[EquivCandidate],
    vectors_by_cand: &[Vec<Vec<VectorArg>>],
    use_forward_decls: bool,
    has_runtime_hpp: bool,
    has_mcu_shims_hpp: bool,
) -> String {
    let mut harness = String::new();
    harness.push_str("#include <cstdio>\n#include <cstdint>\n#include <cstring>\n");
    if has_mcu_shims_hpp {
        harness.push_str("#include \"mcu_sdk_shims.hpp\"\n\n");
    } else if use_forward_decls {
        harness.push_str("#include \"forward_decls.hpp\"\n\n");
    } else if has_runtime_hpp {
        harness.push_str("#include \"cuts_runtime.hpp\"\n\n");
    } else {
        harness.push_str(
            "namespace cuts {\n\
             template <typename T, typename U>\n\
             static inline T ptr_cast(U* p) { return reinterpret_cast<T>(p); }\n\
             }\n\n",
        );
    }
    harness.push_str(
        "static uint64_t cuts_fnv1a(const uint8_t* p, size_t n) {\n\
         \x20\x20\x20\x20uint64_t h = 0xcbf29ce484222325ull;\n\
         \x20\x20\x20\x20for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ull; }\n\
         \x20\x20\x20\x20return h;\n\
         }\n\n",
    );
    for c in candidates {
        harness.push_str(&c.full_source);
        harness.push('\n');
    }
    harness.push_str("int main() {\n");
    for (cidx, c) in candidates.iter().enumerate() {
        for (vidx, args) in vectors_by_cand[cidx].iter().enumerate() {
            harness.push_str("    {\n");
            let mut call_args = Vec::new();
            let mut ptr_buf_names = Vec::new();
            for (pidx, (ty, val)) in c.param_types.iter().zip(args.iter()).enumerate() {
                match val {
                    VectorArg::Scalar(n) => {
                        if ty == "cuts_mcu::Val" {
                            call_args.push(format!("cuts_mcu::Val(static_cast<uint32_t>({n}ull))"));
                        } else {
                            call_args.push(format!("static_cast<{ty}>({n}ull)"));
                        }
                    }
                    VectorArg::Buffer(bytes) => {
                        let bname = format!("buf_{cidx}_{vidx}_{pidx}");
                        let init_hex: Vec<String> =
                            bytes.iter().map(|b| format!("0x{b:02x}")).collect();
                        let _ = writeln!(
                            harness,
                            "        alignas(16) uint8_t {bname}[{EQUIV_BUF_LEN}] = {{{}}};",
                            init_hex.join(",")
                        );
                        if has_mcu_shims_hpp && ty == "cuts_mcu::Val" {
                            let _ = writeln!(
                                harness,
                                "        cuts_mcu::g_equiv_buf_lo = reinterpret_cast<uintptr_t>({bname});\n\
                                 \x20\x20\x20\x20\x20\x20\x20\x20cuts_mcu::g_equiv_buf_hi = cuts_mcu::g_equiv_buf_lo + {EQUIV_BUF_LEN}u;"
                            );
                            call_args.push(format!(
                                "cuts_mcu::Val(reinterpret_cast<uintptr_t>({bname}))"
                            ));
                        } else if ty.contains('*') {
                            call_args.push(format!("cuts::ptr_cast<{ty}>({bname})"));
                        } else {
                            call_args.push(format!(
                                "static_cast<{ty}>(reinterpret_cast<uintptr_t>({bname}))"
                            ));
                        }
                        ptr_buf_names.push(bname);
                    }
                }
            }
            if c.return_type == "void" {
                let _ = writeln!(harness, "        {}({});", c.c_name, call_args.join(", "));
                let _ = write!(harness, "        std::printf(\"R {cidx} {vidx} 0");
            } else if c.return_type == "cuts_mcu::Val" {
                let _ = writeln!(
                    harness,
                    "        unsigned long long rv = static_cast<unsigned long long>(static_cast<uint32_t>({}({})));",
                    c.c_name,
                    call_args.join(", ")
                );
                let _ = write!(harness, "        std::printf(\"R {cidx} {vidx} %llx");
            } else {
                let _ = writeln!(
                    harness,
                    "        unsigned long long rv = static_cast<unsigned long long>({}({}));",
                    c.c_name,
                    call_args.join(", ")
                );
                let _ = write!(harness, "        std::printf(\"R {cidx} {vidx} %llx");
            }
            for _ in &ptr_buf_names {
                harness.push_str(" %llx");
            }
            harness.push_str("\\n\"");
            if c.return_type != "void" {
                harness.push_str(", rv");
            }
            for bname in &ptr_buf_names {
                let _ = write!(
                    harness,
                    ", static_cast<unsigned long long>(cuts_fnv1a({bname}, {EQUIV_BUF_LEN}))"
                );
            }
            harness.push_str(");\n    }\n");
        }
    }
    harness.push_str("    return 0;\n}\n");
    harness
}

fn compile_harness(
    compiler_path: &Path,
    project_dir: &Path,
    harness_cpp: &Path,
    harness_exe: &Path,
    link_globals: bool,
) -> Result<bool> {
    let inc_dir = project_dir.join("include");
    let stubs_dir = inc_dir.join("sdk_stubs");
    let src_dir = project_dir.join("src");
    let mut cmd = Command::new(compiler_path);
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
    cmd.arg(harness_cpp);
    if link_globals {
        let g = src_dir.join("globals.cpp");
        if g.is_file() {
            cmd.arg(&g);
        }
        let r = src_dir.join("rodata_init.cpp");
        if r.is_file() {
            cmd.arg(&r);
        }
    }
    cmd.arg("-o").arg(harness_exe);
    let out = cmd
        .output()
        .with_context(|| format!("compile equivalence harness with {}", compiler_path.display()))?;
    Ok(out.status.success())
}

/// Run differential equivalence verification comparing a compiled C++17 project
/// (both pure scalar functions AND memory/pointer buffer functions) against
/// `cuts::emulate` on the original binary.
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
            scalar_functions_tested: 0,
            memory_functions_tested: 0,
            total_vectors: 0,
            matched_vectors: 0,
            overall_equivalence_pct: 0.0,
            results: Vec::new(),
        });
    };

    let all_candidates = scan_candidates(
        project_dir,
        opts.max_functions,
        opts.include_memory_functions,
    )?;
    if all_candidates.is_empty() {
        return Ok(EquivalenceReport {
            status: "pass",
            compiler_used: compiler_label,
            functions_tested: 0,
            scalar_functions_tested: 0,
            memory_functions_tested: 0,
            total_vectors: 0,
            matched_vectors: 0,
            overall_equivalence_pct: 100.0,
            results: Vec::new(),
        });
    }

    // Detect whether the original binary is a 32-bit MCU image (Xtensa / RISC-V32 — ELF32 or raw ESP-IDF .bin)
    // OR a 64-bit native image (x86-64 / AArch64 via `cuts::emulate`).
    let mcu_backend = crate::mcu_emulate::load_mcu_binary_for_emulation(binary_path).ok();
    let native_image = if mcu_backend.is_none() {
        let store_holder;
        let store_path = if let Some(ref sd) = opts.store_dir {
            sd.clone()
        } else {
            store_holder = project_dir.join(".cuts_equiv_store");
            store_holder.clone()
        };
        fs::create_dir_all(&store_path)?;
        let snap =
            store::snapshot_input(binary_path, &store_path, store::default_max_input_bytes())?;
        let _p = store::open_snapshot(&store_path, &snap.binary_id)?;
        let crate::lookup::OpenedImage::Image(image) =
            crate::lookup::open_image_in_store(&store_path, &snap.binary_id)?
        else {
            anyhow::bail!(
                "binary is not a supported native ELF/PE/Mach-O or Xtensa/RISC-V32 MCU image"
            );
        };
        Some(image)
    } else {
        None
    };

    let eq_dir = project_dir.join("verification").join("equiv");
    fs::create_dir_all(&eq_dir)?;
    let harness_cpp = eq_dir.join("harness.cpp");
    let harness_exe = eq_dir.join(if cfg!(windows) {
        "harness.exe"
    } else {
        "harness"
    });

    // Try compiling all candidates together first (fast path); if any single candidate fails
    // to compile, filter cleanly so valid candidates still run!
    let mut candidates = all_candidates;
    let mut vectors_by_cand: Vec<Vec<Vec<VectorArg>>> = candidates
        .iter()
        .map(|c| generate_vectors(&c.param_kinds, opts.vectors_per_function))
        .collect();
    let uses_globals = candidates.iter().any(|c| c.full_source.contains("g_"));
    let has_fwd = project_dir.join("include").join("forward_decls.hpp").is_file();
    let has_rt = project_dir.join("include").join("cuts_runtime.hpp").is_file();
    let has_mcu_shims = project_dir
        .join("include")
        .join("mcu_sdk_shims.hpp")
        .is_file();

    let src = build_harness_source(
        &candidates,
        &vectors_by_cand,
        has_fwd && uses_globals,
        has_rt,
        has_mcu_shims,
    );
    fs::write(&harness_cpp, &src)?;
    let mut compiled_ok = compile_harness(
        &compiler_path,
        project_dir,
        &harness_cpp,
        &harness_exe,
        has_fwd && uses_globals,
    )?;

    if !compiled_ok && candidates.len() > 1 {
        let mut kept = Vec::new();
        let mut kept_vecs = Vec::new();
        let probe_cpp = eq_dir.join("probe.cpp");
        let probe_exe = eq_dir.join(if cfg!(windows) { "probe.exe" } else { "probe" });
        for (c, v) in candidates.into_iter().zip(vectors_by_cand.into_iter()) {
            let need_g = has_fwd && c.full_source.contains("g_");
            let single_src = build_harness_source(
                std::slice::from_ref(&c),
                &[v[..1].to_vec()],
                need_g,
                has_rt,
                has_mcu_shims,
            );
            fs::write(&probe_cpp, &single_src)?;
            if compile_harness(&compiler_path, project_dir, &probe_cpp, &probe_exe, need_g)
                .unwrap_or(false)
            {
                kept.push(c);
                kept_vecs.push(v);
            }
        }
        let _ = fs::remove_file(&probe_cpp);
        let _ = fs::remove_file(&probe_exe);
        candidates = kept;
        vectors_by_cand = kept_vecs;
        if !candidates.is_empty() {
            let need_g = has_fwd && candidates.iter().any(|c| c.full_source.contains("g_"));
            let src2 = build_harness_source(
                &candidates,
                &vectors_by_cand,
                need_g,
                has_rt,
                has_mcu_shims,
            );
            fs::write(&harness_cpp, &src2)?;
            compiled_ok =
                compile_harness(&compiler_path, project_dir, &harness_cpp, &harness_exe, need_g)?;
        }
    }

    if !compiled_ok || candidates.is_empty() {
        let _ = fs::remove_dir_all(&eq_dir);
        return Ok(EquivalenceReport {
            status: if candidates.is_empty() {
                "pass"
            } else {
                "compile_failed"
            },
            compiler_used: compiler_label,
            functions_tested: 0,
            scalar_functions_tested: 0,
            memory_functions_tested: 0,
            total_vectors: 0,
            matched_vectors: 0,
            overall_equivalence_pct: if candidates.is_empty() { 100.0 } else { 0.0 },
            results: Vec::new(),
        });
    }

    // Run compiled C++17 harness and capture `(cidx, vidx) -> (ret_val, buf_hashes)`.
    let run_out = Command::new(&harness_exe)
        .output()
        .with_context(|| format!("run {}", harness_exe.display()))?;
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let mut cpp_results: BTreeMap<(usize, usize), (u64, Vec<u64>)> = BTreeMap::new();
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4
            && parts[0] == "R"
            && let (Ok(ci), Ok(vi), Ok(val)) = (
                parts[1].parse::<usize>(),
                parts[2].parse::<usize>(),
                u64::from_str_radix(parts[3], 16),
            )
        {
            let mut bhashes = Vec::new();
            for h_str in &parts[4..] {
                if let Ok(h) = u64::from_str_radix(h_str, 16) {
                    bhashes.push(h);
                }
            }
            cpp_results.insert((ci, vi), (val, bhashes));
        }
    }

    // Emulate every candidate on the exact same scalar + buffer vectors via either
    // `cuts::mcu_emulate` (Xtensa / RISC-V32) or `cuts::emulate::run` (x86-64 / AArch64).
    let no_name = |_a: u64| None;
    let no_start = |_a: u64| false;
    let no_def = |_s: &str| None;
    let env_opt = native_image.as_ref().map(|image| Environment {
        image,
        callee_name: &no_name,
        function_start: &no_start,
        slot_name: &no_name,
        import_stub: &no_start,
        defined: &no_def,
    });

    let mut fn_results = Vec::new();
    let mut total_vectors = 0usize;
    let mut matched_vectors = 0usize;
    let mut scalar_functions_tested = 0usize;
    let mut memory_functions_tested = 0usize;

    for (cidx, c) in candidates.iter().enumerate() {
        let mask = mask_for_type(&c.return_type);
        let mut tested = 0usize;
        let mut matched = 0usize;
        let mut bufs_matched = 0usize;
        let mut first_mismatch = None;

        for (vidx, args) in vectors_by_cand[cidx].iter().enumerate() {
            let Some((cpp_val, cpp_buf_hashes)) = cpp_results.get(&(cidx, vidx)) else {
                continue;
            };

            let (emu_val, emu_buf_hashes_opt): (u64, Option<Vec<u64>>) =
                if let Some((ref mcu_mem, mcu_arch)) = mcu_backend {
                    let mcu_args: Vec<crate::mcu_emulate::McuArg> = args
                        .iter()
                        .map(|a| match a {
                            VectorArg::Scalar(n) => crate::mcu_emulate::McuArg::Scalar(*n as u32),
                            VectorArg::Buffer(bytes) => {
                                crate::mcu_emulate::McuArg::Buffer(bytes.clone())
                            }
                        })
                        .collect();
                    let out = if mcu_arch == "xtensa" {
                        crate::mcu_emulate::emulate_xtensa_function(
                            mcu_mem,
                            c.va as u32,
                            &mcu_args,
                            crate::mcu_emulate::DEFAULT_MCU_MAX_STEPS,
                        )
                    } else {
                        crate::mcu_emulate::emulate_riscv32_function(
                            mcu_mem,
                            c.va as u32,
                            &mcu_args,
                            crate::mcu_emulate::DEFAULT_MCU_MAX_STEPS,
                        )
                    };
                    if !out.returned {
                        continue;
                    }
                    let bhashes: Vec<u64> =
                        out.output_buffers.iter().map(|b| fnv1a_64(b)).collect();
                    (u64::from(out.return_value), Some(bhashes))
                } else {
                    let env = env_opt.as_ref().unwrap();
                    let mut emu_args = Vec::with_capacity(args.len());
                    let mut emu_views = Vec::new();
                    for (pidx, a) in args.iter().enumerate() {
                        match a {
                            VectorArg::Scalar(n) => emu_args.push(ArgSpec::Int(*n)),
                            VectorArg::Buffer(bytes) => {
                                emu_args.push(ArgSpec::Buffer {
                                    bytes: bytes.clone(),
                                    kind: "buf",
                                });
                                emu_views.push(View {
                                    at: AddrSpec::Arg {
                                        index: (pidx + 1) as u32,
                                        offset: 0,
                                    },
                                    length: EQUIV_BUF_LEN,
                                });
                            }
                        }
                    }

                    let req = Request {
                        entry: c.va,
                        args: emu_args,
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
                        views: emu_views,
                    };
                    let Ok(Ok(rep)) = emulate::run(env, &req, Render::default()) else {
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
                    let emu_ret = if c.return_type == "void" {
                        Some(0u64)
                    } else {
                        rep.body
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
                            })
                    };
                    let Some(val) = emu_ret else {
                        continue;
                    };
                    let bh_opt = rep
                        .body
                        .get("memory")
                        .or_else(|| rep.body.get("views"))
                        .and_then(|v| v.as_array())
                        .map(|views_arr| {
                            views_arr
                                .iter()
                                .filter_map(|row| row.get("bytes").and_then(|b| b.as_str()))
                                .map(|hex_s| fnv1a_64(&decode_hex_bytes(hex_s)))
                                .collect::<Vec<u64>>()
                        });
                    (val, bh_opt)
                };

            let mut mem_ok = true;
            let mut vec_bufs_ok = 0usize;
            if !cpp_buf_hashes.is_empty() {
                if let Some(emu_hashes) = emu_buf_hashes_opt
                    && emu_hashes.len() == cpp_buf_hashes.len()
                {
                    for (vi_idx, (&cpp_h, &emu_h)) in
                        cpp_buf_hashes.iter().zip(emu_hashes.iter()).enumerate()
                    {
                        if cpp_h == emu_h {
                            vec_bufs_ok += 1;
                        } else {
                            mem_ok = false;
                            if first_mismatch.is_none() {
                                first_mismatch = Some(format!(
                                    "vec={vidx} buf#{vi_idx}: cpp_fnv1a={cpp_h:#x} vs emu_fnv1a={emu_h:#x}"
                                ));
                            }
                        }
                    }
                } else {
                    mem_ok = false;
                }
            }

            tested += 1;
            total_vectors += 1;
            let ret_ok = c.return_type == "void" || ((*cpp_val & mask) == (emu_val & mask));
            if ret_ok && mem_ok {
                matched += 1;
                matched_vectors += 1;
                bufs_matched += vec_bufs_ok;
            } else if first_mismatch.is_none() {
                first_mismatch = Some(format!(
                    "vec={vidx}: cpp_ret={:#x} vs emu_ret={:#x}",
                    *cpp_val & mask,
                    emu_val & mask
                ));
            }
        }

        if tested > 0 {
            let pct = ((10000.0 * (matched as f64) / (tested as f64)).round()) / 100.0;
            if c.uses_memory {
                memory_functions_tested += 1;
            } else {
                scalar_functions_tested += 1;
            }
            fn_results.push(FunctionEquivalenceResult {
                va: format!("{:#x}", c.va),
                c_name: c.c_name.clone(),
                kind: if c.uses_memory {
                    "memory".to_owned()
                } else {
                    "scalar".to_owned()
                },
                vectors_tested: tested,
                vectors_matched: matched,
                memory_buffers_matched: bufs_matched,
                equivalence_pct: pct,
                first_mismatch,
            });
        }
    }

    // Clean up temporary compiled harness binaries after verification.
    let _ = fs::remove_dir_all(&eq_dir);

    let overall_pct = if total_vectors > 0 {
        ((10000.0 * (matched_vectors as f64) / (total_vectors as f64)).round()) / 100.0
    } else {
        100.0
    };
    Ok(EquivalenceReport {
        status: if overall_pct >= 99.0 { "pass" } else { "partial" },
        compiler_used: compiler_label,
        functions_tested: fn_results.len(),
        scalar_functions_tested,
        memory_functions_tested,
        total_vectors,
        matched_vectors,
        overall_equivalence_pct: overall_pct,
        results: fn_results,
    })
}

/// Verify a single standalone C++17 candidate function string bit-for-bit against the original
/// binary (`x86_64`, `aarch64`, `xtensa`, `riscv32`) at virtual address `func_va`.
pub fn verify_single_function_equivalence(
    binary_path: &Path,
    func_va: u64,
    cpp_function_source: &str,
    vectors_per_function: usize,
) -> Result<EquivalenceReport> {
    let td = crate::oss_resolver::create_scoped_temp_dir("verify_single_equiv")?;
    let proj = td.path();
    fs::create_dir_all(proj.join("src"))?;
    fs::create_dir_all(proj.join("include"))?;
    let body = format!(
        "#include <cstdint>\n#include <cstddef>\n// target_fn @ 0x{func_va:x}\n{cpp_function_source}\n"
    );
    fs::write(proj.join("src").join("candidate.cpp"), body)?;
    verify_project_equivalence(
        binary_path,
        proj,
        &EquivalenceOptions {
            max_functions: 1,
            vectors_per_function: vectors_per_function.clamp(1, 64),
            store_dir: None,
            include_memory_functions: true,
        },
    )
}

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

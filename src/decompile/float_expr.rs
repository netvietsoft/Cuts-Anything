//! Typed IEEE-754 Floating-Point & NEON Expression Lowering (Wave 9.2).
//!
//! Transforms bit-level AArch64 & x86-64 floating-point intrinsics emitted by
//! the provenance-preserving C-like printer:
//!   - `__aarch64_float_bits32_multiply(fpcr=fpcr, v0=a, v2=0x43a20000).v0`
//!     -> `a * 324.0f`
//!   - `__aarch64_float_bits32_fma(fpcr=fpcr, v0=a, v1=b, v2=c).v0`
//!     -> `std::fmaf(a, b, c)`
//!   - `__aarch64_float_bits32_compare(fpcr=fpcr, v0=a, v1=b).nzcv` +
//!     `__a64_cond_lt(flags)` -> `a < b`
//!   - `__aarch64_float_fixed_floating_bits32_..._from(fpcr=fpcr, x8=n).v8`
//!     -> `static_cast<float>(n)`
//!   - NEON 128-bit vector FP ops -> `cuts::f32x4` vector operators or
//!     `<arm_neon.h>` intrinsics (`NeonStyle`).
//!
//! Every decimal float literal emitted is verified bit-exact round-trip
//! (`f32::from_bits(bits)` / `f64::from_bits(bits)`), preserving `-0.0f` and
//! falling back to `cuts::bit_cast<float>(0x...u)` for NaN/Inf bit payloads.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NeonStyle {
    /// Portable vector operators (`cuts::f32x4`: `a * b + c`), compiles on both x86_64 and ARM64.
    #[default]
    VectorOps,
    /// Explicit ARM NEON intrinsics (`vaddq_f32`, `vmulq_f32`, `vmlaq_f32`).
    Intrinsics,
}

impl NeonStyle {
    pub fn parse(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("intrinsics") || raw.trim().eq_ignore_ascii_case("neon")
        {
            Self::Intrinsics
        } else {
            Self::VectorOps
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FloatLowerStats {
    pub intrinsics_before: usize,
    pub intrinsics_lowered: usize,
    pub hex_floats_formatted: usize,
    pub comparisons_folded: usize,
    pub neon_ops_lowered: usize,
}

/// Format an IEEE-754 `f32` bit pattern as a C++17 `float` literal that
/// round-trips bit-identically (`parsed.to_bits() == bits`).
pub fn format_exact_f32(bits: u32) -> String {
    if bits == 0x0000_0000 {
        return "0.0f".to_owned();
    }
    if bits == 0x8000_0000 {
        return "-0.0f".to_owned();
    }
    let f = f32::from_bits(bits);
    if !f.is_finite() {
        return format!("cuts::bit_cast<float>(0x{bits:08x}u)");
    }
    // Try shortest Rust representation first (Ryū), verify exact round-trip.
    let s = format!("{f}");
    let with_dot = if s.contains('.') || s.contains('e') || s.contains('E') {
        format!("{s}f")
    } else {
        format!("{s}.0f")
    };
    let parsed_ok = with_dot
        .trim_end_matches('f')
        .parse::<f32>()
        .is_ok_and(|p| p.to_bits() == bits);
    if parsed_ok {
        return with_dot;
    }
    // 9 significant digits guarantees IEEE-754 binary32 round-trip.
    let s9 = format!("{f:.9e}f");
    if s9
        .trim_end_matches('f')
        .parse::<f32>()
        .is_ok_and(|p| p.to_bits() == bits)
    {
        return s9;
    }
    format!("cuts::bit_cast<float>(0x{bits:08x}u)")
}

/// Format an IEEE-754 `f64` bit pattern as a C++17 `double` literal that
/// round-trips bit-identically (`parsed.to_bits() == bits`).
pub fn format_exact_f64(bits: u64) -> String {
    if bits == 0x0000_0000_0000_0000 {
        return "0.0".to_owned();
    }
    if bits == 0x8000_0000_0000_0000 {
        return "-0.0".to_owned();
    }
    let d = f64::from_bits(bits);
    if !d.is_finite() {
        return format!("cuts::bit_cast<double>(0x{bits:016x}ull)");
    }
    let s = format!("{d}");
    let with_dot = if s.contains('.') || s.contains('e') || s.contains('E') {
        s
    } else {
        format!("{s}.0")
    };
    if with_dot.parse::<f64>().is_ok_and(|p| p.to_bits() == bits) {
        return with_dot;
    }
    let s17 = format!("{d:.17e}");
    if s17.parse::<f64>().is_ok_and(|p| p.to_bits() == bits) {
        return s17;
    }
    format!("cuts::bit_cast<double>(0x{bits:016x}ull)")
}

fn parse_hex_u128(raw: &str) -> Option<u128> {
    let t = raw
        .trim()
        .trim_start_matches("(uint128_t)")
        .trim_start_matches("(uint64_t)")
        .trim_start_matches("(uint32_t)")
        .trim()
        .trim_end_matches(['u', 'U', 'l', 'L']);
    let hex = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))?;
    u128::from_str_radix(hex, 16).ok()
}

fn format_float_operand(expr: &str, bits: u16, stats: &mut FloatLowerStats) -> String {
    let t = expr.trim();
    if let Some(val) = parse_hex_u128(t) {
        stats.hex_floats_formatted += 1;
        return match bits {
            64 => format_exact_f64(val as u64),
            _ => format_exact_f32(val as u32),
        };
    }
    if t == "0" {
        return if bits == 64 {
            "0.0".to_owned()
        } else {
            "0.0f".to_owned()
        };
    }
    // Strip redundant `(uint128_t)` / `(uint32_t)` widening around float operands.
    let stripped = t
        .strip_prefix("(uint128_t)")
        .or_else(|| t.strip_prefix("(uint64_t)"))
        .or_else(|| t.strip_prefix("(uint32_t)"))
        .map(str::trim)
        .unwrap_or(t);
    stripped.to_owned()
}

/// Split top-level comma-separated arguments inside `(...)`, respecting nested
/// parentheses, brackets, and string literals.
fn split_top_level_args(inner: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escape = false;
    for ch in inner.chars() {
        if in_str {
            cur.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' | '}' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                args.push(cur.trim().to_owned());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        args.push(cur.trim().to_owned());
    }
    args
}

/// Parse named arguments (`fpcr=fpcr, v0=a, v1=0x3f800000`) into positional
/// operand expressions, skipping control-status registers (`fpcr`, `mxcsr`, `nzcv`).
fn extract_value_operands(args_str: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in split_top_level_args(args_str) {
        if let Some((k, v)) = raw.split_once('=') {
            let key = k.trim();
            if matches!(key, "fpcr" | "fpsr" | "fpscr" | "mxcsr" | "nzcv" | "flags") {
                continue;
            }
            out.push(v.trim().to_owned());
        } else if !matches!(raw.as_str(), "fpcr" | "fpscr" | "mxcsr" | "nzcv") {
            out.push(raw);
        }
    }
    out
}

/// Find the matching closing `)` for the `(` at byte offset `open_idx`.
fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escape = false;
    for (rel, ch) in s[open_idx..].char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open_idx + rel);
                }
            }
            _ => {}
        }
    }
    None
}

fn consume_field_suffix(s: &str, after_paren: usize) -> usize {
    let rest = &s[after_paren..];
    if !rest.starts_with('.') {
        return after_paren;
    }
    let mut end = after_paren + 1;
    for (idx, ch) in s[after_paren + 1..].char_indices() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            end = after_paren + 1 + idx + ch.len_utf8();
        } else {
            break;
        }
    }
    end
}

fn lower_single_intrinsic(
    name: &str,
    args_str: &str,
    neon: NeonStyle,
    stats: &mut FloatLowerStats,
) -> Option<String> {
    let ops = extract_value_operands(args_str);

    // 1. AArch64 fixed-point / integer <-> float conversions
    // e.g. `__aarch64_float_fixed_floating_bits32_fractional_bits0_integer_bits64_from`
    if let Some(rest) = name.strip_prefix("__aarch64_float_fixed_") {
        let val = ops.first()?.trim();
        let is_f64 = rest.contains("floating_bits64");
        let is_signed = !rest.contains("unsigned");
        let is_to_int = rest.contains("_to") || rest.contains("to_integer");
        let int_bits = if rest.contains("integer_bits64") {
            64
        } else {
            32
        };
        if is_to_int {
            let dst = match (is_signed, int_bits) {
                (true, 64) => "int64_t",
                (false, 64) => "uint64_t",
                (true, _) => "int32_t",
                (false, _) => "uint32_t",
            };
            let src = format_float_operand(val, if is_f64 { 64 } else { 32 }, stats);
            return Some(format!("static_cast<{dst}>({src})"));
        } else {
            let dst = if is_f64 { "double" } else { "float" };
            let src = val
                .strip_prefix("(uint128_t)")
                .map(str::trim)
                .unwrap_or(val);
            return Some(format!("static_cast<{dst}>({src})"));
        }
    }

    // 2. AArch64, x86/x86_64 SSE/AVX, & ARM32 VFP scalar float ops
    if let Some(sse_op) = name
        .strip_prefix("__x86_sse_")
        .or_else(|| name.strip_prefix("__x86_avx_"))
        .or_else(|| name.strip_prefix("__x86_"))
    {
        let mapped = match sse_op {
            "addss" => Some((32u16, "add")),
            "subss" => Some((32, "sub")),
            "mulss" => Some((32, "mul")),
            "divss" => Some((32, "div")),
            "sqrtss" => Some((32, "sqrt")),
            "minss" => Some((32, "min")),
            "maxss" => Some((32, "max")),
            "addsd" => Some((64, "add")),
            "subsd" => Some((64, "sub")),
            "mulsd" => Some((64, "mul")),
            "divsd" => Some((64, "div")),
            "sqrtsd" => Some((64, "sqrt")),
            "minsd" => Some((64, "min")),
            "maxsd" => Some((64, "max")),
            "cvtsi2ss" | "cvtsd2ss" => Some((32, "convert")),
            "cvtsi2sd" | "cvtss2sd" => Some((64, "convert")),
            _ => None,
        };
        if let Some((bits, op_kind)) = mapped {
            let suffix = if bits == 64 { "" } else { "f" };
            let dst_ty = if bits == 64 { "double" } else { "float" };
            let f = |idx: usize, st: &mut FloatLowerStats| -> Option<String> {
                ops.get(idx).map(|e| format_float_operand(e, bits, st))
            };
            match op_kind {
                "add" => return Some(format!("({} + {})", f(0, stats)?, f(1, stats)?)),
                "sub" => return Some(format!("({} - {})", f(0, stats)?, f(1, stats)?)),
                "mul" => return Some(format!("({} * {})", f(0, stats)?, f(1, stats)?)),
                "div" => return Some(format!("({} / {})", f(0, stats)?, f(1, stats)?)),
                "sqrt" => return Some(format!("std::sqrt{suffix}({})", f(0, stats)?)),
                "min" => return Some(format!("std::fmin{suffix}({}, {})", f(0, stats)?, f(1, stats)?)),
                "max" => return Some(format!("std::fmax{suffix}({}, {})", f(0, stats)?, f(1, stats)?)),
                "convert" => return Some(format!("static_cast<{dst_ty}>({})", f(0, stats)?)),
                _ => {}
            }
        }
        if matches!(sse_op, "addps" | "subps" | "mulps" | "divps")
            && ops.len() >= 2
        {
            stats.neon_ops_lowered += 1;
            let op_sym = match sse_op {
                "addps" => "+",
                "subps" => "-",
                "mulps" => "*",
                _ => "/",
            };
            return Some(format!(
                "(cuts::f32x4::from_raw({}) {op_sym} cuts::f32x4::from_raw({}))",
                ops[0], ops[1]
            ));
        }
    }

    if let Some(rest) = name
        .strip_prefix("__aarch64_float_bits")
        .or_else(|| name.strip_prefix("__x86_float_bits"))
        .or_else(|| name.strip_prefix("__arm_float_bits"))
        .or_else(|| name.strip_prefix("__arm_vfp_bits"))
    {
        let (bits, op_name) = if let Some(r) = rest.strip_prefix("32_") {
            (32u16, r)
        } else if let Some(r) = rest.strip_prefix("64_") {
            (64u16, r)
        } else if let Some(r) = rest.strip_prefix("16_") {
            (16u16, r)
        } else if rest == "32" {
            (32u16, "compare")
        } else if rest == "64" {
            (64u16, "compare")
        } else {
            return None;
        };
        let suffix = if bits == 64 { "" } else { "f" };
        let dst_ty = if bits == 64 { "double" } else { "float" };
        let f = |idx: usize, st: &mut FloatLowerStats| -> Option<String> {
            ops.get(idx).map(|e| format_float_operand(e, bits, st))
        };
        match op_name {
            "add" => {
                let a = f(0, stats)?;
                let b = f(1, stats)?;
                return Some(format!("({a} + {b})"));
            }
            "subtract" | "sub" => {
                let a = f(0, stats)?;
                let b = f(1, stats)?;
                return Some(format!("({a} - {b})"));
            }
            "multiply" | "mul" => {
                let a = f(0, stats)?;
                let b = f(1, stats)?;
                return Some(format!("({a} * {b})"));
            }
            "divide" | "div" => {
                let a = f(0, stats)?;
                let b = f(1, stats)?;
                return Some(format!("({a} / {b})"));
            }
            "fma" | "fused_multiply_add" => {
                let a = f(0, stats)?;
                let b = f(1, stats)?;
                let c = f(2, stats)?;
                return Some(format!("std::fma{suffix}({a}, {b}, {c})"));
            }
            "fms" | "fused_multiply_subtract" => {
                let a = f(0, stats)?;
                let b = f(1, stats)?;
                let c = f(2, stats)?;
                return Some(format!("std::fma{suffix}(-{a}, {b}, {c})"));
            }
            "fnma" | "negated_fused_multiply_add" => {
                let a = f(0, stats)?;
                let b = f(1, stats)?;
                let c = f(2, stats)?;
                return Some(format!("-std::fma{suffix}({a}, {b}, {c})"));
            }
            "fnms" | "negated_fused_multiply_subtract" => {
                let a = f(0, stats)?;
                let b = f(1, stats)?;
                let c = f(2, stats)?;
                return Some(format!("std::fma{suffix}({a}, {b}, -{c})"));
            }
            "abs" => {
                let a = f(0, stats)?;
                return Some(format!("std::fabs{suffix}({a})"));
            }
            "negate" | "neg" => {
                let a = f(0, stats)?;
                return Some(format!("(-{a})"));
            }
            "sqrt" | "square_root" => {
                let a = f(0, stats)?;
                return Some(format!("std::sqrt{suffix}({a})"));
            }
            "min" | "minimum" | "min_num" | "minimum_number" => {
                let a = f(0, stats)?;
                let b = f(1, stats)?;
                return Some(format!("std::fmin{suffix}({a}, {b})"));
            }
            "max" | "maximum" | "max_num" | "maximum_number" => {
                let a = f(0, stats)?;
                let b = f(1, stats)?;
                return Some(format!("std::fmax{suffix}({a}, {b})"));
            }
            "convert" => {
                let a = f(0, stats)?;
                return Some(format!("static_cast<{dst_ty}>({a})"));
            }
            "round_zero" | "trunc" => {
                let a = f(0, stats)?;
                return Some(format!("std::trunc{suffix}({a})"));
            }
            "round_minus" | "floor" => {
                let a = f(0, stats)?;
                return Some(format!("std::floor{suffix}({a})"));
            }
            "round_plus" | "ceil" => {
                let a = f(0, stats)?;
                return Some(format!("std::ceil{suffix}({a})"));
            }
            "round_nearest" | "round" => {
                let a = f(0, stats)?;
                return Some(format!("std::round{suffix}({a})"));
            }
            op if op.contains("from_signed") || op.contains("from_unsigned") => {
                let raw = ops.first()?.trim();
                let clean = raw
                    .strip_prefix("(uint128_t)")
                    .map(str::trim)
                    .unwrap_or(raw);
                return Some(format!("static_cast<{dst_ty}>({clean})"));
            }
            op if op.contains("to_signed") => {
                let a = f(0, stats)?;
                let ity = if op.contains("64") {
                    "int64_t"
                } else {
                    "int32_t"
                };
                return Some(format!("static_cast<{ity}>({a})"));
            }
            op if op.contains("to_unsigned") => {
                let a = f(0, stats)?;
                let ity = if op.contains("64") {
                    "uint64_t"
                } else {
                    "uint32_t"
                };
                return Some(format!("static_cast<{ity}>({a})"));
            }
            "compare" | "compare_signaling" => {
                let a = f(0, stats)?;
                let b = f(1, stats)?;
                return Some(format!("cuts::fcmp({a}, {b})"));
            }
            _ => {}
        }
    }

    // 3. AArch64 NEON vector float ops: `__aarch64_vector_float_...`
    if let Some(rest) = name.strip_prefix("__aarch64_vector_float_") {
        stats.neon_ops_lowered += 1;
        let is_f64 = rest.contains("64");
        let bits = if is_f64 { 64 } else { 32 };
        let a = ops
            .first()
            .map(|e| format_float_operand(e, bits, stats))
            .unwrap_or_else(|| "cuts::f32x4{}".to_owned());
        let b = ops
            .get(1)
            .map(|e| format_float_operand(e, bits, stats))
            .unwrap_or_else(|| "cuts::f32x4{}".to_owned());
        let c = ops.get(2).map(|e| format_float_operand(e, bits, stats));

        return match neon {
            NeonStyle::VectorOps => {
                if rest.contains("fma") || rest.contains("fmla") {
                    let c_expr = c.unwrap_or_else(|| "cuts::f32x4{}".to_owned());
                    Some(format!("cuts::fma({a}, {b}, {c_expr})"))
                } else if rest.contains("add") {
                    Some(format!("({a} + {b})"))
                } else if rest.contains("sub") {
                    Some(format!("({a} - {b})"))
                } else if rest.contains("mul") {
                    Some(format!("({a} * {b})"))
                } else if rest.contains("div") {
                    Some(format!("({a} / {b})"))
                } else if rest.contains("min") {
                    Some(format!("cuts::vmin({a}, {b})"))
                } else if rest.contains("max") {
                    Some(format!("cuts::vmax({a}, {b})"))
                } else if rest.contains("abs") {
                    Some(format!("cuts::vabs({a})"))
                } else if rest.contains("neg") {
                    Some(format!("(-{a})"))
                } else if rest.contains("sqrt") {
                    Some(format!("cuts::vsqrt({a})"))
                } else {
                    Some(format!("cuts::vec_op({a}, {b})"))
                }
            }
            NeonStyle::Intrinsics => {
                let sfx = if is_f64 { "f64" } else { "f32" };
                if rest.contains("fma") || rest.contains("fmla") {
                    let c_expr = c.unwrap_or_else(|| "vdupq_n_f32(0.0f)".to_owned());
                    Some(format!("vmlaq_{sfx}({c_expr}, {a}, {b})"))
                } else if rest.contains("add") {
                    Some(format!("vaddq_{sfx}({a}, {b})"))
                } else if rest.contains("sub") {
                    Some(format!("vsubq_{sfx}({a}, {b})"))
                } else if rest.contains("mul") {
                    Some(format!("vmulq_{sfx}({a}, {b})"))
                } else if rest.contains("div") {
                    Some(format!("vdivq_{sfx}({a}, {b})"))
                } else if rest.contains("min") {
                    Some(format!("vminq_{sfx}({a}, {b})"))
                } else if rest.contains("max") {
                    Some(format!("vmaxq_{sfx}({a}, {b})"))
                } else if rest.contains("abs") {
                    Some(format!("vabsq_{sfx}({a})"))
                } else if rest.contains("neg") {
                    Some(format!("vnegq_{sfx}({a})"))
                } else if rest.contains("sqrt") {
                    Some(format!("vsqrtq_{sfx}({a})"))
                } else {
                    Some(format!("cuts::vec_op({a}, {b})"))
                }
            }
        };
    }

    None
}

fn rewrite_intrinsics_in_line(line: &str, neon: NeonStyle, stats: &mut FloatLowerStats) -> String {
    let mut cur = line.to_owned();
    // Bounded bottom-up passes handle nested float intrinsics.
    for _ in 0..8 {
        let mut changed = false;
        let prefixes = [
            "__aarch64_float_",
            "__aarch64_vector_float_",
            "__x86_float_bits",
            "__x86_sse_",
            "__x86_avx_",
            "__x86_addss",
            "__x86_subss",
            "__x86_mulss",
            "__x86_divss",
            "__x86_sqrtss",
            "__x86_minss",
            "__x86_maxss",
            "__x86_addsd",
            "__x86_subsd",
            "__x86_mulsd",
            "__x86_divsd",
            "__x86_sqrtsd",
            "__x86_addps",
            "__x86_subps",
            "__x86_mulps",
            "__x86_divps",
            "__arm_float_bits",
            "__arm_vfp_bits",
        ];
        // Pick the right-most (innermost) intrinsic first so nested calls fold bottom-up.
        let mut best: Option<usize> = None;
        for pfx in prefixes {
            if let Some(pos) = cur.rfind(pfx)
                && best.is_none_or(|b| pos > b)
            {
                best = Some(pos);
            }
        }
        let Some(start) = best else {
            break;
        };
        let rest = &cur[start..];
        let Some(rel_open) = rest.find('(') else {
            break;
        };
        let name = &rest[..rel_open];
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            break;
        }
        let open_idx = start + rel_open;
        let Some(close_idx) = find_matching_paren(&cur, open_idx) else {
            break;
        };
        let end_idx = consume_field_suffix(&cur, close_idx + 1);
        let args_str = &cur[open_idx + 1..close_idx];
        stats.intrinsics_before += 1;
        if let Some(replacement) = lower_single_intrinsic(name, args_str, neon, stats) {
            stats.intrinsics_lowered += 1;
            let mut next = String::with_capacity(cur.len());
            next.push_str(&cur[..start]);
            next.push_str(&replacement);
            next.push_str(&cur[end_idx..]);
            cur = next;
            changed = true;
        }
        if !changed {
            break;
        }
    }
    cur
}

fn cond_to_operator(cond: &str, negated: bool) -> Option<&'static str> {
    let op = match (cond, negated) {
        ("eq", false) | ("ne", true) => "==",
        ("ne", false) | ("eq", true) => "!=",
        ("lt" | "mi" | "lo", false) | ("ge" | "pl" | "hs", true) => "<",
        ("le" | "ls", false) | ("gt" | "hi", true) => "<=",
        ("gt" | "hi", false) | ("le" | "ls", true) => ">",
        ("ge" | "pl" | "hs", false) | ("lt" | "mi" | "lo", true) => ">=",
        _ => return None,
    };
    Some(op)
}

/// Lower all AArch64/x86-64 scalar & vector float intrinsics, float-compare
/// flag pairs, and IEEE-754 hex constants inside a decompiled C/C++ function.
pub fn lower_float_expressions(source: &str, neon: NeonStyle) -> (String, FloatLowerStats) {
    let mut stats = FloatLowerStats::default();
    let mut lines: Vec<String> = source
        .lines()
        .map(|line| rewrite_intrinsics_in_line(line, neon, &mut stats))
        .collect();

    // Fold `flags_t fN = cuts::fcmp(a, b);` + `__a64_cond_<cc>(fN)` -> `(a < b)`.
    let mut cmp_map: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut cmp_def_lines: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let Some(eq_pos) = trimmed.find(" = cuts::fcmp(") else {
            continue;
        };
        let lhs = trimmed[..eq_pos].trim();
        let var = lhs.split_whitespace().last().unwrap_or("").trim();
        if var.is_empty() {
            continue;
        }
        let call_start = eq_pos + " = cuts::fcmp(".len();
        if let Some(end) = trimmed[call_start..].rfind(");") {
            let args = split_top_level_args(&trimmed[call_start..call_start + end]);
            if args.len() == 2 {
                cmp_map.insert(var.to_owned(), (args[0].clone(), args[1].clone()));
                cmp_def_lines.insert(var.to_owned(), idx);
            }
        }
    }

    if !cmp_map.is_empty() {
        let mut consumed: BTreeMap<String, bool> = BTreeMap::new();
        for line in &mut lines {
            for (var, (lhs, rhs)) in &cmp_map {
                for cc in [
                    "eq", "ne", "lt", "le", "gt", "ge", "mi", "pl", "hi", "hs", "lo", "ls",
                ] {
                    let neg_pat = format!("!__a64_cond_{cc}({var})");
                    if line.contains(&neg_pat)
                        && let Some(op) = cond_to_operator(cc, true)
                    {
                        *line = line.replace(&neg_pat, &format!("({lhs} {op} {rhs})"));
                        consumed.insert(var.clone(), true);
                        stats.comparisons_folded += 1;
                    }
                    let pos_pat = format!("__a64_cond_{cc}({var})");
                    if line.contains(&pos_pat)
                        && let Some(op) = cond_to_operator(cc, false)
                    {
                        *line = line.replace(&pos_pat, &format!("({lhs} {op} {rhs})"));
                        consumed.insert(var.clone(), true);
                        stats.comparisons_folded += 1;
                    }
                }
            }
        }
        // Drop dead `flags_t vN = cuts::fcmp(...);` definitions whose flag var is no longer referenced.
        let joined_after = lines.join("\n");
        let mut drop_indices = Vec::new();
        for (var, &def_idx) in &cmp_def_lines {
            if consumed.get(var).copied().unwrap_or(false) {
                let uses = joined_after
                    .lines()
                    .enumerate()
                    .filter(|&(i, l)| {
                        i != def_idx
                            && l.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                                .any(|tok| tok == var)
                    })
                    .count();
                if uses == 0 {
                    drop_indices.push(def_idx);
                }
            }
        }
        for idx in drop_indices.into_iter().rev() {
            lines.remove(idx);
        }
    }

    // Clean `/*float*/ (uint32_t)expr` and `/*double*/ (uint64_t)expr` bit-punned
    // expressions safely even when multiple casts appear on a single line (e.g. inside
    // variadic `__android_log_print(..., /*double*/ (uint64_t)v71, /*double*/ (uint64_t)v70)`).
    fn replace_bitpun_cast(line: &str, needle: &str, cast_fn: &str) -> String {
        let mut cur = line.to_owned();
        let mut search_from = 0usize;
        while let Some(rel) = cur[search_from..].find(needle) {
            let pos = search_from + rel;
            let after_idx = pos + needle.len();
            let rest = &cur[after_idx..];
            let ws = rest.len() - rest.trim_start().len();
            let expr_start = after_idx + ws;
            let bytes = cur.as_bytes();
            let mut expr_end = expr_start;
            if expr_start < bytes.len() && bytes[expr_start] == b'(' {
                if let Some(close) = find_matching_paren(&cur, expr_start) {
                    expr_end = close + 1;
                }
            } else {
                while expr_end < bytes.len()
                    && (bytes[expr_end].is_ascii_alphanumeric()
                        || bytes[expr_end] == b'_'
                        || bytes[expr_end] == b'.'
                        || bytes[expr_end] == b':')
                {
                    expr_end += 1;
                }
                if expr_end < bytes.len() && bytes[expr_end] == b'(' {
                    if let Some(close) = find_matching_paren(&cur, expr_end) {
                        expr_end = close + 1;
                    }
                }
                while expr_end < bytes.len() && bytes[expr_end] == b'[' {
                    let mut bdepth = 0i32;
                    while expr_end < bytes.len() {
                        if bytes[expr_end] == b'[' {
                            bdepth += 1;
                        } else if bytes[expr_end] == b']' {
                            bdepth -= 1;
                            expr_end += 1;
                            if bdepth == 0 {
                                break;
                            }
                            continue;
                        }
                        expr_end += 1;
                    }
                }
            }
            if expr_end > expr_start {
                let expr = cur[expr_start..expr_end].trim();
                let repl = format!("{cast_fn}({expr})");
                cur.replace_range(pos..expr_end, &repl);
                search_from = pos + repl.len();
            } else {
                cur.replace_range(pos..after_idx, "");
                search_from = pos;
            }
        }
        cur
    }

    let mut float_vars: BTreeMap<String, &'static str> = BTreeMap::new();
    for line in &mut lines {
        if line.contains("/*float*/") {
            *line = replace_bitpun_cast(line, "/*float*/ (uint32_t)", "static_cast<float>");
            *line = line.replace("/*float*/ ", "");
        }
        if line.contains("/*double*/") {
            *line = replace_bitpun_cast(line, "/*double*/ (uint64_t)", "static_cast<double>");
            *line = line.replace("/*double*/ ", "");
        }
        let rewritten: Option<(String, String, &'static str)> = {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("uint128_t ")
                && let Some((lhs, rhs)) = rest.split_once('=')
            {
                let var = lhs.trim();
                let rhs_t = rhs.trim();
                let indent = &line[..line.len() - trimmed.len()];
                if rhs_t.contains("static_cast<float>")
                    || rhs_t.contains("std::fmaf")
                    || rhs_t.contains("std::sqrtf")
                    || rhs_t.contains("std::fabsf")
                    || rhs_t.contains("std::fminf")
                    || rhs_t.contains("std::fmaxf")
                    || rhs_t.contains(".0f")
                {
                    Some((
                        format!("{indent}float {var} = {rhs_t}"),
                        var.to_owned(),
                        "float",
                    ))
                } else if rhs_t.contains("static_cast<double>")
                    || rhs_t.contains("std::fma(")
                    || rhs_t.contains("std::sqrt(")
                {
                    Some((
                        format!("{indent}double {var} = {rhs_t}"),
                        var.to_owned(),
                        "double",
                    ))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some((new_line, var_name, ty)) = rewritten {
            *line = new_line;
            float_vars.insert(var_name, ty);
        }
    }
    let _ = float_vars;

    // Strip any dangling `flags_t vN;` declarations when all `flags_t` defs were folded away.
    let joined_final = lines.join("\n");
    lines.retain(|line| {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("flags_t ")
            && let Some(var) = rest.strip_suffix(';')
        {
            let v = var.trim();
            if !v.contains(',') && !v.contains('=') {
                let count = joined_final
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .filter(|&tok| tok == v)
                    .count();
                if count <= 1 {
                    return false;
                }
            }
        }
        true
    });

    (lines.join("\n"), stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_f32_and_f64_roundtrip() {
        assert_eq!(format_exact_f32(0x43a2_0000), "324.0f");
        assert_eq!(format_exact_f32(0x3f80_0000), "1.0f");
        assert_eq!(format_exact_f32(0x8000_0000), "-0.0f");
        assert_eq!(format_exact_f64(0x3fe0_0000_0000_0000), "0.5");
        assert!(format_exact_f32(0x7fc0_0000).contains("cuts::bit_cast<float>"));
    }

    #[test]
    fn lowers_aarch64_scalar_float_and_compare() {
        let raw = r#"
void test_fn(float a, float b) {
    flags_t v1;
    uint128_t v2 = __aarch64_float_bits32_multiply(fpcr=fpcr, v0=a, v2=0x43a20000).v0;
    v1 = __aarch64_float_bits32_compare(fpcr=fpcr, v0=v2, v1=b).nzcv;
    if (__a64_cond_lt(v1)) {
        uint128_t v3 = __aarch64_float_fixed_floating_bits32_fractional_bits0_integer_bits64_from(fpcr=fpcr, x8=10).v8;
    }
}
"#;
        let (out, stats) = lower_float_expressions(raw, NeonStyle::VectorOps);
        assert!(out.contains("float v2 = (a * 324.0f);"), "{out}");
        assert!(out.contains("if ((v2 < b))"), "{out}");
        assert!(out.contains("float v3 = static_cast<float>(10);"), "{out}");
        assert!(!out.contains("__aarch64_float_"), "{out}");
        assert!(!out.contains("flags_t"), "{out}");
        assert_eq!(stats.intrinsics_lowered, 3);
        assert_eq!(stats.comparisons_folded, 1);
    }
}

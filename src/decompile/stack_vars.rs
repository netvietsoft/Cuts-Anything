//! Zero-`sp`-Offset Stack Variable Promotion & `.rodata` Constant Resolver (Wave 9.2).
//!
//! Eliminates raw `sp - 0x...` / `sp + 0x...` stack frame expressions by
//! partitioning accessed frame offsets into typed local C++ variables & arrays:
//!   - `*(uint128_t*)(sp - 0x50) = ...; SetFloatArrayRegion(..., 4, sp - 0x50);`
//!     -> `float stack_buf_50[4]; std::memcpy(stack_buf_50, ..., 16); SetFloatArrayRegion(..., 4, stack_buf_50);`
//!   - `*(uint64_t*)(sp - 0x20) = x;` -> `uint64_t local_20 = x;`
//!   - Strips dead prologue callee-saved register spills (`local_20 = x29; local_18 = x30;`).
//!   - Optionally resolves 128-bit `.rodata` constant addresses (`*(uint128_t*)0x8eb00`)
//!     into `static constexpr float kRodata_8eb00[4] = { ... };`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::float_expr::format_exact_f32;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StackVarStats {
    pub sp_exprs_before: usize,
    pub sp_exprs_after: usize,
    pub locals_promoted: usize,
    pub callee_spills_removed: usize,
    pub rodata_128_resolved: usize,
}

#[derive(Debug, Clone)]
struct StackSlot {
    /// Positive distance below `sp` for `sp - 0xOFF`, or negative for `sp + 0xOFF`.
    signed_offset: i64,
    elem_type: String,
    array_len: Option<usize>,
    var_name: String,
}

fn count_sp_offsets(text: &str) -> usize {
    text.matches("sp - 0x").count() + text.matches("sp + 0x").count()
}

fn is_dead_callee_spill(line: &str) -> bool {
    let t = line.trim();
    if let Some((lhs, rhs)) = t.split_once(" = ") {
        let lhs = lhs.trim();
        let rhs = rhs.trim().trim_end_matches(';').trim();
        let is_local = lhs.starts_with("local_") || lhs.starts_with("*(uint64_t*)(sp ");
        let is_saved_reg = matches!(
            rhs,
            "x19"
                | "x20"
                | "x21"
                | "x22"
                | "x23"
                | "x24"
                | "x25"
                | "x26"
                | "x27"
                | "x28"
                | "x29"
                | "x30"
                | "rbx"
                | "rbp"
                | "r12"
                | "r13"
                | "r14"
                | "r15"
        );
        return is_local && is_saved_reg;
    }
    false
}

/// Extract `(signed_offset, deref_type_opt)` occurrences of `sp - 0xHEX` and `sp + 0xHEX`.
fn scan_stack_offsets(source: &str) -> BTreeMap<i64, StackSlot> {
    let mut slots: BTreeMap<i64, StackSlot> = BTreeMap::new();
    let bytes = source.as_bytes();
    let mut i = 0usize;
    while i + 7 < bytes.len() {
        let is_minus = source[i..].starts_with("sp - 0x");
        let is_plus = !is_minus && source[i..].starts_with("sp + 0x");
        if (is_minus || is_plus)
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let hex_start = i + 7;
            let mut hex_end = hex_start;
            while hex_end < bytes.len() && bytes[hex_end].is_ascii_hexdigit() {
                hex_end += 1;
            }
            if hex_end > hex_start
                && let Ok(mag) = i64::from_str_radix(&source[hex_start..hex_end], 16)
            {
                let off = if is_minus { mag } else { -mag };
                // Look backwards briefly on the same line to infer dereference type.
                let line_start = source[..i].rfind('\n').map_or(0, |p| p + 1);
                let line_end = source[hex_end..]
                    .find('\n')
                    .map_or(source.len(), |p| hex_end + p);
                let line = &source[line_start..line_end];
                let before = &source[line_start..i];

                let (elem_type, arr_len) = if line.contains("SetFloatArrayRegion")
                    || line.contains("GetFloatArrayRegion")
                    || line.contains("glUniform")
                {
                    ("float".to_owned(), Some(4))
                } else if line.contains("SetIntArrayRegion") || line.contains("GetIntArrayRegion")
                {
                    ("int32_t".to_owned(), Some(4))
                } else if before.trim_end().ends_with("*(uint128_t*)(") {
                    ("float".to_owned(), Some(4))
                } else if before.trim_end().ends_with("*(uint32_t*)(") {
                    ("uint32_t".to_owned(), None)
                } else if before.trim_end().ends_with("*(int32_t*)(") {
                    ("int32_t".to_owned(), None)
                } else if before.trim_end().ends_with("*(uint16_t*)(") {
                    ("uint16_t".to_owned(), None)
                } else if before.trim_end().ends_with("*(uint8_t*)(") {
                    ("uint8_t".to_owned(), None)
                } else if before.trim_end().ends_with("*(float*)(") {
                    ("float".to_owned(), None)
                } else if before.trim_end().ends_with("*(double*)(") {
                    ("double".to_owned(), None)
                } else if before.trim_end().ends_with("*(uint64_t*)(") {
                    ("uint64_t".to_owned(), None)
                } else {
                    // Passed by address to a callee -> byte/u64 buffer.
                    ("uint64_t".to_owned(), Some(2))
                };

                let default_name = if off >= 0 {
                    if arr_len.is_some() {
                        format!("stack_buf_{off:x}")
                    } else {
                        format!("stack_var_{off:x}")
                    }
                } else {
                    format!("stack_arg_{:x}", off.unsigned_abs())
                };

                slots
                    .entry(off)
                    .and_modify(|existing| {
                        // Prefer typed float/int array over generic uint64_t.
                        if arr_len.is_some()
                            && (existing.array_len.is_none() || elem_type == "float")
                        {
                            existing.elem_type = elem_type.clone();
                            existing.array_len = arr_len;
                            if off >= 0 {
                                existing.var_name = format!("stack_buf_{off:x}");
                            }
                        }
                    })
                    .or_insert(StackSlot {
                        signed_offset: off,
                        elem_type,
                        array_len: arr_len,
                        var_name: default_name,
                    });
            }
            i = hex_end;
            continue;
        }
        i += 1;
    }
    slots
}

/// Promote all `sp - 0x...` / `sp + 0x...` stack frame expressions into typed
/// local variables / arrays and remove dead callee-saved register spills.
pub fn promote_stack_variables(source: &str) -> (String, StackVarStats) {
    let mut stats = StackVarStats {
        sp_exprs_before: count_sp_offsets(source),
        ..Default::default()
    };

    // Pass 1: Remove dead prologue callee-saved register spills (`local_20 = x29;`).
    let mut kept_lines = Vec::new();
    let mut removed_locals: BTreeSet<String> = BTreeSet::new();
    for line in source.lines() {
        if is_dead_callee_spill(line) {
            if let Some((lhs, _)) = line.trim().split_once(" = ") {
                removed_locals.insert(lhs.trim().to_owned());
            }
            stats.callee_spills_removed += 1;
            continue;
        }
        kept_lines.push(line.to_owned());
    }
    let mut working = kept_lines.join("\n");

    // Remove unused local declarations that only held removed callee spills.
    if !removed_locals.is_empty() {
        let mut cleaned_lines = Vec::new();
        for line in working.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("uint64_t ")
                && let Some(vars_part) = rest.strip_suffix(';')
                && !vars_part.contains('=')
            {
                let remaining: Vec<&str> = vars_part
                    .split(',')
                    .map(str::trim)
                    .filter(|v| {
                        !removed_locals.contains(*v)
                            || working
                                .lines()
                                .filter(|l| l.trim() != t)
                                .any(|l| {
                                    l.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                                        .any(|tok| tok == *v)
                                })
                    })
                    .collect();
                if remaining.is_empty() {
                    continue;
                }
                let indent = &line[..line.len() - t.len()];
                cleaned_lines.push(format!("{indent}uint64_t {};", remaining.join(", ")));
                continue;
            }
            cleaned_lines.push(line.to_owned());
        }
        working = cleaned_lines.join("\n");
    }

    // Pass 2: Replace `*(uint32_t*)sp` / `*(uint64_t*)sp` (incoming stack arg 0).
    let mut need_stack_arg0 = false;
    for ty in ["uint32_t", "int32_t", "uint64_t", "int64_t", "float"] {
        let pat = format!("*({ty}*)sp");
        if working.contains(&pat) {
            working = working.replace(&pat, &format!("static_cast<{ty}>(stack_0)"));
            need_stack_arg0 = true;
        }
    }
    let _ = need_stack_arg0;

    // Pass 3: Partition and promote every `sp - 0x...` / `sp + 0x...` offset.
    let slots = scan_stack_offsets(&working);
    if !slots.is_empty() {
        let mut decls = Vec::new();
        // Sort longest hex strings first so `sp - 0x100` is replaced before `sp - 0x10`.
        let mut ordered: Vec<&StackSlot> = slots.values().collect();
        ordered.sort_by(|a, b| {
            b.signed_offset
                .unsigned_abs()
                .cmp(&a.signed_offset.unsigned_abs())
        });

        for slot in &ordered {
            let expr = if slot.signed_offset >= 0 {
                format!("sp - 0x{:x}", slot.signed_offset)
            } else {
                format!("sp + 0x{:x}", slot.signed_offset.unsigned_abs())
            };
            let name = &slot.var_name;
            if let Some(len) = slot.array_len {
                decls.push(format!("    {} {name}[{len}] = {{}};", slot.elem_type));
                // Replace `*(uint128_t*)(sp - 0x50) = RHS;` with `std::memcpy(name, &(RHS), 16);`
                let lhs_128 = format!("*(uint128_t*)({expr}) = ");
                let mut new_lines = Vec::new();
                for line in working.lines() {
                    if let Some(pos) = line.find(&lhs_128) {
                        let indent = &line[..pos];
                        let rhs = line[pos + lhs_128.len()..].trim().trim_end_matches(';');
                        if !rhs.contains(" = ")
                            && let Some(src_ptr) = rhs
                                .strip_prefix("*(uint128_t*)(")
                                .and_then(|s| s.strip_suffix(')'))
                        {
                            new_lines.push(format!(
                                "{indent}std::memcpy({name}, reinterpret_cast<const void*>({src_ptr}), sizeof({name}));"
                            ));
                        } else {
                            new_lines.push(format!(
                                "{indent}cuts::store_128({name}, {rhs});"
                            ));
                        }
                    } else {
                        new_lines.push(line.to_owned());
                    }
                }
                working = new_lines.join("\n");

                // Replace scalar derefs into the stack array.
                for ty in [
                    "uint128_t",
                    "uint64_t",
                    "int64_t",
                    "uint32_t",
                    "int32_t",
                    "uint16_t",
                    "int16_t",
                    "uint8_t",
                    "float",
                    "double",
                ] {
                    let deref = format!("*({ty}*)({expr})");
                    if working.contains(&deref) {
                        working = working.replace(
                            &deref,
                            &format!("*reinterpret_cast<{ty}*>({name})"),
                        );
                    }
                }
                // Replace bare `sp - 0x50` without eating surrounding call/cast parens `(sp - 0x50)`!
                working = working.replace(&expr, name);
            } else {
                decls.push(format!("    {} {name} = 0;", slot.elem_type));
                for ty in [
                    "uint64_t", "int64_t", "uint32_t", "int32_t", "uint16_t", "int16_t", "uint8_t",
                    "float", "double",
                ] {
                    let deref = format!("*({ty}*)({expr})");
                    if working.contains(&deref) {
                        if ty == slot.elem_type {
                            working = working.replace(&deref, name);
                        } else {
                            working = working.replace(
                                &deref,
                                &format!("*reinterpret_cast<{ty}*>(&{name})"),
                            );
                        }
                    }
                }
                // Replace bare `sp - 0x50` without eating surrounding call/cast parens `(sp - 0x50)`!
                working = working.replace(&expr, &format!("(&{name})"));
            }
            stats.locals_promoted += 1;
        }

        // Insert promoted local declarations right after the function's opening `{`.
        if !decls.is_empty()
            && let Some(brace_pos) = find_function_open_brace(&working)
        {
            let insert_at = working[brace_pos..]
                .find('\n')
                .map_or(brace_pos + 1, |p| brace_pos + p + 1);
            let mut out = String::with_capacity(working.len() + decls.len() * 32);
            out.push_str(&working[..insert_at]);
            for d in &decls {
                out.push_str(d);
                out.push('\n');
            }
            out.push_str(&working[insert_at..]);
            working = out;
        }
    }

    stats.sp_exprs_after = count_sp_offsets(&working);
    (working, stats)
}

fn find_function_open_brace(source: &str) -> Option<usize> {
    let mut offset = 0usize;
    for line in source.lines() {
        let t = line.trim();
        if !t.starts_with("//")
            && !t.starts_with("struct ")
            && !t.starts_with("union ")
            && !t.starts_with("enum ")
            && t.contains('(')
            && t.ends_with('{')
        {
            return Some(offset + line.rfind('{')?);
        }
        offset += line.len() + 1;
    }
    None
}

/// Resolve `*(uint128_t*)0xADDR` `.rodata` constant loads using a caller-supplied
/// read-only byte reader, emitting `static constexpr float kRodata_<ADDR>[4]`
/// definitions and rewriting references cleanly.
pub fn resolve_rodata_128_constants<F>(
    source: &str,
    read_rodata_16: F,
) -> (String, Vec<String>, usize)
where
    F: Fn(u64) -> Option<[u8; 16]>,
{
    let mut out = source.to_owned();
    let mut defs = Vec::new();
    let mut seen = BTreeSet::new();
    let mut count = 0usize;

    let pat = "*(uint128_t*)0x";
    let mut search_from = 0usize;
    let mut replacements: Vec<(String, String)> = Vec::new();

    while let Some(rel) = out[search_from..].find(pat) {
        let start = search_from + rel;
        let hex_start = start + pat.len();
        let mut hex_end = hex_start;
        let bytes = out.as_bytes();
        while hex_end < bytes.len() && bytes[hex_end].is_ascii_hexdigit() {
            hex_end += 1;
        }
        if hex_end > hex_start
            && let Ok(addr) = u64::from_str_radix(&out[hex_start..hex_end], 16)
            && let Some(raw16) = read_rodata_16(addr)
        {
            let name = format!("kRodata_{addr:x}");
            if seen.insert(addr) {
                let f0 = u32::from_le_bytes([raw16[0], raw16[1], raw16[2], raw16[3]]);
                let f1 = u32::from_le_bytes([raw16[4], raw16[5], raw16[6], raw16[7]]);
                let f2 = u32::from_le_bytes([raw16[8], raw16[9], raw16[10], raw16[11]]);
                let f3 = u32::from_le_bytes([raw16[12], raw16[13], raw16[14], raw16[15]]);
                let s0 = format_exact_f32(f0);
                let s1 = format_exact_f32(f1);
                let s2 = format_exact_f32(f2);
                let s3 = format_exact_f32(f3);
                let kw = if s0.contains("bit_cast")
                    || s1.contains("bit_cast")
                    || s2.contains("bit_cast")
                    || s3.contains("bit_cast")
                {
                    "static const float"
                } else {
                    "static constexpr float"
                };
                defs.push(format!("{kw} {name}[4] = {{ {s0}, {s1}, {s2}, {s3} }};"));
            }
            replacements.push((out[start..hex_end].to_owned(), format!("cuts::load_f32x4({name})")));
            count += 1;
        }
        search_from = hex_end;
    }

    for (from, to) in replacements {
        out = out.replace(&from, &to);
    }
    (out, defs, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promotes_stack_buffer_and_removes_sp_offsets() {
        let raw = r#"
jfloatArray getFaceRect(JNIEnv *env, jobject thiz, uint64_t x2, uint32_t x3) {
    *(uint128_t*)(sp - 0x50) = *(uint128_t*)(x2 + x3 * 0x2b58 + 0x18);
    jfloatArray v3 = env->NewFloatArray(4);
    env->SetFloatArrayRegion(v3, 0, 4, sp - 0x50);
    return v3;
}
"#;
        let (out, stats) = promote_stack_variables(raw);
        assert_eq!(stats.sp_exprs_before, 2);
        assert_eq!(stats.sp_exprs_after, 0);
        assert!(out.contains("float stack_buf_50[4] = {};"), "{out}");
        assert!(out.contains("std::memcpy(stack_buf_50,"), "{out}");
        assert!(out.contains("env->SetFloatArrayRegion(v3, 0, 4, stack_buf_50);"), "{out}");
        assert!(!out.contains("sp - 0x50"), "{out}");
    }

    #[test]
    fn resolves_128bit_rodata_constants() {
        let raw = "auto c = *(uint128_t*)0x8eb00;";
        let mut bytes = [0u8; 16];
        bytes[0..4].copy_from_slice(&0.299f32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0.587f32.to_le_bytes());
        bytes[8..12].copy_from_slice(&0.114f32.to_le_bytes());
        bytes[12..16].copy_from_slice(&0.0f32.to_le_bytes());
        let (out, defs, n) = resolve_rodata_128_constants(raw, |a| (a == 0x8eb00).then_some(bytes));
        assert_eq!(n, 1);
        assert!(out.contains("cuts::load_f32x4(kRodata_8eb00)"), "{out}");
        assert!(defs[0].contains("0.299f"), "{:?}", defs);
    }
}

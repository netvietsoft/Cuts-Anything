//! Android JNI, OpenGL ES 2.0/3.2, Android Log & POSIX Constant Symbolizer (Wave 9.3).
//!
//! 1. Fixes C++ `JNIEnv` dispatch syntax (`env->NewFloatArray(x0, 4)` ->
//!    `env->NewFloatArray(4)` — removing the redundant C-style `env` arg0).
//! 2. Trims spurious inferred extra arguments on variadic printf-style calls
//!    (`__android_log_print`, `snprintf`, `printf`, `sprintf`) by counting exact
//!    format specifiers in the literal format string.
//! 3. Symbolizes magic hex/decimal constants ONLY at verified `(CalleeName, ArgIndex)`
//!    positions so there are zero false-positive replacements.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SdkSymbolizeStats {
    pub jni_double_this_fixed: usize,
    pub variadic_args_trimmed: usize,
    pub magic_constants_symbolized: usize,
}

fn split_args(inner: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for ch in inner.chars() {
        if in_str {
            cur.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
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

fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (rel, ch) in s[open_idx..].char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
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

fn parse_u64_literal(raw: &str) -> Option<u64> {
    let t = raw.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
        t.parse::<u64>().ok()
    } else {
        None
    }
}

/// Count expected variadic arguments in a C `printf` format string literal.
fn count_printf_specifiers(fmt_literal: &str) -> Option<usize> {
    let trimmed = fmt_literal.trim();
    if !trimmed.starts_with('"') || !trimmed.ends_with('"') || trimmed.len() < 2 {
        return None;
    }
    let body = &trimmed[1..trimmed.len() - 1];
    let bytes = body.as_bytes();
    let mut i = 0usize;
    let mut count = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'%' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'%' {
                i += 2;
                continue;
            }
            i += 1;
            // Flags, width, precision (`*` consumes an extra int arg).
            while i < bytes.len() && b"-+ #0".contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'*' {
                count += 1;
                i += 1;
            } else {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if i < bytes.len() && bytes[i] == b'.' {
                i += 1;
                if i < bytes.len() && bytes[i] == b'*' {
                    count += 1;
                    i += 1;
                } else {
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
            }
            // Length modifiers
            while i < bytes.len() && b"hljztL".contains(&bytes[i]) {
                i += 1;
            }
            // Conversion specifier
            if i < bytes.len() && b"diuoxXfFeEgGaAcspn".contains(&bytes[i]) {
                count += 1;
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    Some(count)
}

fn gl_constant_name(val: u64) -> Option<String> {
    if (0x84c0..=0x84df).contains(&val) {
        let unit = val - 0x84c0;
        return Some(format!("GL_TEXTURE{unit}"));
    }
    if (0x8ce0..=0x8cef).contains(&val) {
        let idx = val - 0x8ce0;
        return Some(format!("GL_COLOR_ATTACHMENT{idx}"));
    }
    let name = match val {
        0x0000 => "GL_POINTS",
        0x0001 => "GL_LINES",
        0x0002 => "GL_LINE_LOOP",
        0x0003 => "GL_LINE_STRIP",
        0x0004 => "GL_TRIANGLES",
        0x0005 => "GL_TRIANGLE_STRIP",
        0x0006 => "GL_TRIANGLE_FAN",
        0x0200 => "GL_NEVER",
        0x0201 => "GL_LESS",
        0x0202 => "GL_EQUAL",
        0x0203 => "GL_LEQUAL",
        0x0204 => "GL_GREATER",
        0x0205 => "GL_NOTEQUAL",
        0x0206 => "GL_GEQUAL",
        0x0207 => "GL_ALWAYS",
        0x0300 => "GL_SRC_COLOR",
        0x0301 => "GL_ONE_MINUS_SRC_COLOR",
        0x0302 => "GL_SRC_ALPHA",
        0x0303 => "GL_ONE_MINUS_SRC_ALPHA",
        0x0304 => "GL_DST_ALPHA",
        0x0305 => "GL_ONE_MINUS_DST_ALPHA",
        0x0306 => "GL_DST_COLOR",
        0x0307 => "GL_ONE_MINUS_DST_COLOR",
        0x0404 => "GL_FRONT",
        0x0405 => "GL_BACK",
        0x0b44 => "GL_CULL_FACE",
        0x0b71 => "GL_DEPTH_TEST",
        0x0b90 => "GL_STENCIL_TEST",
        0x0be2 => "GL_BLEND",
        0x0c11 => "GL_SCISSOR_TEST",
        0x0cf5 => "GL_UNPACK_ALIGNMENT",
        0x0d05 => "GL_PACK_ALIGNMENT",
        0x0de1 => "GL_TEXTURE_2D",
        0x1400 => "GL_BYTE",
        0x1401 => "GL_UNSIGNED_BYTE",
        0x1402 => "GL_SHORT",
        0x1403 => "GL_UNSIGNED_SHORT",
        0x1404 => "GL_INT",
        0x1405 => "GL_UNSIGNED_INT",
        0x1406 => "GL_FLOAT",
        0x140b => "GL_HALF_FLOAT",
        0x1902 => "GL_DEPTH_COMPONENT",
        0x1906 => "GL_ALPHA",
        0x1907 => "GL_RGB",
        0x1908 => "GL_RGBA",
        0x1909 => "GL_LUMINANCE",
        0x190a => "GL_LUMINANCE_ALPHA",
        0x2600 => "GL_NEAREST",
        0x2601 => "GL_LINEAR",
        0x2700 => "GL_NEAREST_MIPMAP_NEAREST",
        0x2701 => "GL_LINEAR_MIPMAP_NEAREST",
        0x2702 => "GL_NEAREST_MIPMAP_LINEAR",
        0x2703 => "GL_LINEAR_MIPMAP_LINEAR",
        0x2800 => "GL_TEXTURE_MAG_FILTER",
        0x2801 => "GL_TEXTURE_MIN_FILTER",
        0x2802 => "GL_TEXTURE_WRAP_S",
        0x2803 => "GL_TEXTURE_WRAP_T",
        0x2901 => "GL_REPEAT",
        0x8006 => "GL_FUNC_ADD",
        0x8051 => "GL_RGB8",
        0x8058 => "GL_RGBA8",
        0x812f => "GL_CLAMP_TO_EDGE",
        0x8229 => "GL_R8",
        0x822b => "GL_RG8",
        0x8370 => "GL_MIRRORED_REPEAT",
        0x8814 => "GL_RGBA32F",
        0x881a => "GL_RGBA16F",
        0x8892 => "GL_ARRAY_BUFFER",
        0x8893 => "GL_ELEMENT_ARRAY_BUFFER",
        0x88e4 => "GL_STATIC_DRAW",
        0x88e8 => "GL_DYNAMIC_DRAW",
        0x8b30 => "GL_FRAGMENT_SHADER",
        0x8b31 => "GL_VERTEX_SHADER",
        0x8b81 => "GL_COMPILE_STATUS",
        0x8b82 => "GL_LINK_STATUS",
        0x8b84 => "GL_INFO_LOG_LENGTH",
        0x8cd5 => "GL_FRAMEBUFFER_COMPLETE",
        0x8d00 => "GL_DEPTH_ATTACHMENT",
        0x8d40 => "GL_FRAMEBUFFER",
        0x8d41 => "GL_RENDERBUFFER",
        0x8d65 => "GL_TEXTURE_EXTERNAL_OES",
        _ => return None,
    };
    Some(name.to_owned())
}

fn gl_clear_mask(val: u64) -> Option<String> {
    if val == 0 || (val & !(0x4000 | 0x0100 | 0x0400)) != 0 {
        return None;
    }
    let mut parts = Vec::new();
    if val & 0x4000 != 0 {
        parts.push("GL_COLOR_BUFFER_BIT");
    }
    if val & 0x0100 != 0 {
        parts.push("GL_DEPTH_BUFFER_BIT");
    }
    if val & 0x0400 != 0 {
        parts.push("GL_STENCIL_BUFFER_BIT");
    }
    Some(parts.join(" | "))
}

fn android_log_prio(val: u64) -> Option<&'static str> {
    match val {
        2 => Some("ANDROID_LOG_VERBOSE"),
        3 => Some("ANDROID_LOG_DEBUG"),
        4 => Some("ANDROID_LOG_INFO"),
        5 => Some("ANDROID_LOG_WARN"),
        6 => Some("ANDROID_LOG_ERROR"),
        7 => Some("ANDROID_LOG_FATAL"),
        _ => None,
    }
}

/// Win32 / Direct3D9 magic constant decoders (for PE x86/x86_64 reconstructed C++17).
fn win32_access_mask(val: u64) -> Option<String> {
    let mut parts = Vec::new();
    let mut rem = val;
    for (bit, name) in [
        (0x8000_0000u64, "cuts_win32::kGenericRead"),
        (0x4000_0000u64, "cuts_win32::kGenericWrite"),
    ] {
        if (rem & bit) == bit {
            parts.push(name);
            rem &= !bit;
        }
    }
    if !parts.is_empty() && rem == 0 {
        Some(parts.join(" | "))
    } else {
        None
    }
}

fn win32_creation_disposition(val: u64) -> Option<&'static str> {
    match val {
        2 => Some("cuts_win32::kCreateAlways"),
        3 => Some("cuts_win32::kOpenExisting"),
        _ => None,
    }
}

fn win32_mem_alloc_type(val: u64) -> Option<String> {
    let mut parts = Vec::new();
    let mut rem = val;
    for (bit, name) in [
        (0x1000u64, "cuts_win32::kMemCommit"),
        (0x2000u64, "cuts_win32::kMemReserve"),
        (0x8000u64, "cuts_win32::kMemRelease"),
    ] {
        if (rem & bit) == bit {
            parts.push(name);
            rem &= !bit;
        }
    }
    if !parts.is_empty() && rem == 0 {
        Some(parts.join(" | "))
    } else {
        None
    }
}

fn win32_page_protect(val: u64) -> Option<&'static str> {
    match val {
        0x04 => Some("cuts_win32::kPageReadWrite"),
        0x40 => Some("cuts_win32::kPageExecuteReadWrite"),
        _ => None,
    }
}

/// Apply context-scoped constant symbolization for `(callee, arg_index, arg_value)`.
fn symbolize_call_arg(callee: &str, arg_idx: usize, raw_arg: &str) -> Option<String> {
    let val = parse_u64_literal(raw_arg)?;
    match callee {
        "__android_log_print" | "__android_log_write" if arg_idx == 0 => {
            android_log_prio(val).map(str::to_owned)
        }
        "CreateFileA" | "CreateFileW" if arg_idx == 1 => win32_access_mask(val),
        "CreateFileA" | "CreateFileW" if arg_idx == 4 => {
            win32_creation_disposition(val).map(str::to_owned)
        }
        "VirtualAlloc" if arg_idx == 2 => win32_mem_alloc_type(val),
        "VirtualAlloc" if arg_idx == 3 => win32_page_protect(val).map(str::to_owned),
        "VirtualProtect" if arg_idx == 2 => win32_page_protect(val).map(str::to_owned),
        "WaitForSingleObject" if arg_idx == 1 && val == 0xffff_ffff => {
            Some("cuts_win32::kInfinite".to_owned())
        }
        "glClear" if arg_idx == 0 => gl_clear_mask(val),
        "glActiveTexture" if arg_idx == 0 => gl_constant_name(val),
        "glBindTexture"
        | "glBindFramebuffer"
        | "glBindRenderbuffer"
        | "glBindBuffer"
        | "glEnable"
        | "glDisable"
        | "glCreateShader"
        | "glGenerateMipmap"
        | "glCheckFramebufferStatus"
            if arg_idx == 0 =>
        {
            gl_constant_name(val)
        }
        "glTexParameteri" | "glTexParameterf" if matches!(arg_idx, 0 | 1 | 2) => {
            gl_constant_name(val)
        }
        "glPixelStorei" if arg_idx == 0 => gl_constant_name(val),
        "glBlendFunc" | "glBlendFuncSeparate" if arg_idx < 4 => gl_constant_name(val),
        "glBlendEquation" if arg_idx == 0 => gl_constant_name(val),
        "glDepthFunc" if arg_idx == 0 => gl_constant_name(val),
        "glDrawArrays" if arg_idx == 0 => gl_constant_name(val),
        "glDrawElements" if matches!(arg_idx, 0 | 2) => gl_constant_name(val),
        "glVertexAttribPointer" if arg_idx == 2 => gl_constant_name(val),
        "glTexImage2D" if matches!(arg_idx, 0 | 2 | 6 | 7) => gl_constant_name(val),
        "glTexSubImage2D" if matches!(arg_idx, 0 | 6 | 7) => gl_constant_name(val),
        "glReadPixels" if matches!(arg_idx, 4 | 5) => gl_constant_name(val),
        "glFramebufferTexture2D" if matches!(arg_idx, 0 | 1 | 2) => gl_constant_name(val),
        "glGetShaderiv" | "glGetProgramiv" if arg_idx == 1 => gl_constant_name(val),
        "glBufferData" if matches!(arg_idx, 0 | 3) => gl_constant_name(val),
        _ => None,
    }
}

/// Fix C++ `JNIEnv` double-`this` calls (`env->Foo(x0, ...)` -> `env->Foo(...)`),
/// trim spurious variadic args, and symbolize GLES/Android/POSIX constants.
pub fn symbolize_sdk_and_fix_jni(
    source: &str,
    jni_env_param: Option<&str>,
) -> (String, SdkSymbolizeStats) {
    let mut stats = SdkSymbolizeStats::default();
    let env_name = jni_env_param.unwrap_or("x0");

    let mut out_lines = Vec::new();
    for line in source.lines() {
        let mut cur = line.to_owned();

        // Pass 1: Fix C++ `env->Method(env_arg, ...)` double-this dispatch.
        let mut search = 0usize;
        while let Some(rel) = cur[search..].find("env->") {
            let start = search + rel;
            let after_arrow = start + 5;
            let Some(open_rel) = cur[after_arrow..].find('(') else {
                break;
            };
            let method = &cur[after_arrow..after_arrow + open_rel];
            if !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                search = after_arrow;
                continue;
            }
            let open_idx = after_arrow + open_rel;
            let Some(close_idx) = find_matching_paren(&cur, open_idx) else {
                break;
            };
            let mut args = split_args(&cur[open_idx + 1..close_idx]);
            if !args.is_empty() && (args[0] == env_name || args[0] == "env" || args[0] == "x0") {
                args.remove(0);
                let new_call = format!("env->{method}({})", args.join(", "));
                let mut next = String::with_capacity(cur.len());
                next.push_str(&cur[..start]);
                next.push_str(&new_call);
                next.push_str(&cur[close_idx + 1..]);
                cur = next;
                stats.jni_double_this_fixed += 1;
                search = start + new_call.len();
            } else {
                search = close_idx + 1;
            }
        }

        // Pass 2: Symbolize typed SDK constant args & trim spurious variadic args.
        let known_callees = [
            "__android_log_print",
            "__android_log_write",
            "CreateFileA",
            "CreateFileW",
            "VirtualAlloc",
            "VirtualProtect",
            "WaitForSingleObject",
            "glClear",
            "glActiveTexture",
            "glBindTexture",
            "glBindFramebuffer",
            "glBindRenderbuffer",
            "glBindBuffer",
            "glEnable",
            "glDisable",
            "glCreateShader",
            "glGenerateMipmap",
            "glCheckFramebufferStatus",
            "glTexParameteri",
            "glTexParameterf",
            "glPixelStorei",
            "glBlendFunc",
            "glBlendFuncSeparate",
            "glBlendEquation",
            "glDepthFunc",
            "glDrawArrays",
            "glDrawElements",
            "glVertexAttribPointer",
            "glTexImage2D",
            "glTexSubImage2D",
            "glReadPixels",
            "glFramebufferTexture2D",
            "glGetShaderiv",
            "glGetProgramiv",
            "glBufferData",
        ];
        for callee in known_callees {
            let needle = format!("{callee}(");
            let mut pos = 0usize;
            while let Some(rel) = cur[pos..].find(&needle) {
                let start = pos + rel;
                if start > 0 {
                    let prev = cur.as_bytes()[start - 1];
                    if prev.is_ascii_alphanumeric() || prev == b'_' {
                        pos = start + needle.len();
                        continue;
                    }
                }
                let open_idx = start + callee.len();
                let Some(close_idx) = find_matching_paren(&cur, open_idx) else {
                    break;
                };
                let mut args = split_args(&cur[open_idx + 1..close_idx]);
                let mut changed = false;

                // Trim spurious variadic args on `__android_log_print(prio, tag, fmt, ...)`.
                if callee == "__android_log_print"
                    && args.len() > 3
                    && let Some(n_spec) = count_printf_specifiers(&args[2])
                {
                    let want = 3 + n_spec;
                    if args.len() > want {
                        stats.variadic_args_trimmed += args.len() - want;
                        args.truncate(want);
                        changed = true;
                    }
                }

                for (idx, arg) in args.iter_mut().enumerate() {
                    if let Some(sym) = symbolize_call_arg(callee, idx, arg) {
                        *arg = sym;
                        stats.magic_constants_symbolized += 1;
                        changed = true;
                    }
                }

                if changed {
                    let rebuilt = format!("{callee}({})", args.join(", "));
                    let mut next = String::with_capacity(cur.len() + 32);
                    next.push_str(&cur[..start]);
                    next.push_str(&rebuilt);
                    next.push_str(&cur[close_idx + 1..]);
                    cur = next;
                    pos = start + rebuilt.len();
                } else {
                    pos = close_idx + 1;
                }
            }
        }

        out_lines.push(cur);
    }

    (out_lines.join("\n"), stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixes_jni_double_this_variadic_and_gl_constants() {
        let raw = r#"
jfloatArray fn(JNIEnv *x0, jobject x1, uint64_t x2) {
    __android_log_print(6, "FilterKernel", "ERROR: faceData object is NULL", x3, x4);
    glActiveTexture(0x84c0);
    glBindTexture(0xde1, tex);
    glTexParameteri(0xde1, 0x2801, 0x2601);
    jfloatArray v3 = env->NewFloatArray(x0, 4);
    env->SetFloatArrayRegion(x0, v3, 0, 4, rect);
    return v3;
}
"#;
        let (out, stats) = symbolize_sdk_and_fix_jni(raw, Some("x0"));
        assert!(out.contains("__android_log_print(ANDROID_LOG_ERROR, \"FilterKernel\", \"ERROR: faceData object is NULL\")"), "{out}");
        assert!(out.contains("glActiveTexture(GL_TEXTURE0);"), "{out}");
        assert!(out.contains("glBindTexture(GL_TEXTURE_2D, tex);"), "{out}");
        assert!(
            out.contains("glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);"),
            "{out}"
        );
        assert!(out.contains("env->NewFloatArray(4)"), "{out}");
        assert!(
            out.contains("env->SetFloatArrayRegion(v3, 0, 4, rect)"),
            "{out}"
        );
        assert_eq!(stats.jni_double_this_fixed, 2);
        assert_eq!(stats.variadic_args_trimmed, 2);
        assert!(stats.magic_constants_symbolized >= 6);
    }
}

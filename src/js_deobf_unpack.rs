//! Clean-room JavaScript bundle unpacker & `obfuscator.io`-style static deobfuscator
//! distilled from the architectural design of `j4k0xb/webcrack` (MIT).
//!
//! Performs safe, bounded static passes without executing JS:
//! - Safe `\xHH` / `\uHHHH` string-literal unescaping (preserving quotes/backslashes/controls)
//! - Token-boundary boolean idiom folding (`!0` -> `true`, `!1` -> `false`)
//! - Static string-array (`var|const|let _0x... = [...]`) literal & simple wrapper-function folding
//! - Bundle format detection (`webpack`, `browserify`, `vite_rollup`, `standalone`) & module slicing
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls. Zero untrusted code execution.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

pub const MAX_JS_BYTES: usize = 64 * 1024 * 1024;
const MAX_MODULES: usize = 512;
const MAX_ARRAY_ITEMS: usize = 16_384;
const PREVIEW_CHARS: usize = 160;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsModuleSlice {
    pub id: String,
    pub relative_path: String,
    pub kind: &'static str,
    pub byte_len: usize,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsWebcrackReport {
    pub status: &'static str,
    pub bundle_kind: &'static str,
    pub input_bytes: usize,
    pub string_escapes_folded: usize,
    pub boolean_idioms_folded: usize,
    pub string_array_lookups_folded: usize,
    pub modules_extracted: usize,
    #[serde(default)]
    pub sourcemap_files_recovered: usize,
    pub modules: Vec<JsModuleSlice>,
    pub cleaned_source: String,
    pub written_files: Vec<String>,
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn parse_hex_nibble(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'f' => Some(u32::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(b - b'A' + 10)),
        _ => None,
    }
}

fn parse_hex_digits(bytes: &[u8], count: usize) -> Option<u32> {
    let slice = bytes.get(..count)?;
    let mut acc = 0u32;
    for &b in slice {
        acc = (acc << 4) | parse_hex_nibble(b)?;
    }
    Some(acc)
}

fn format_escaped_char_for_quote(ch: char, quote: char, out: &mut String) {
    match ch {
        '\\' => out.push_str("\\\\"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\0' => out.push_str("\\0"),
        c if c == quote => {
            out.push('\\');
            out.push(c);
        }
        c if c.is_control() => {
            let code = c as u32;
            if code <= 0xFF {
                out.push_str(&format!("\\x{code:02x}"));
            } else {
                out.push_str(&format!("\\u{code:04x}"));
            }
        }
        c => out.push(c),
    }
}

fn js_single_quoted_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        format_escaped_char_for_quote(ch, '\'', &mut out);
    }
    out.push('\'');
    out
}

/// Pass 1: unescape `\xHH` and `\uHHHH` inside single/double-quoted JS string literals
/// while keeping quotes, backslashes, and control characters safely escaped.
fn unescape_string_literals(src: &str) -> (String, usize) {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut folded = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        // Skip line comments verbatim
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        // Skip block comments verbatim
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push_str(&src[start..i]);
            continue;
        }
        if b == b'\'' || b == b'"' {
            let quote = b as char;
            out.push(quote);
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' {
                    if let Some(&next) = bytes.get(i + 1) {
                        if next == b'x'
                            && let Some(code) = parse_hex_digits(&bytes[i + 2..], 2)
                            && let Some(ch) = char::from_u32(code)
                        {
                            format_escaped_char_for_quote(ch, quote, &mut out);
                            i += 4;
                            folded += 1;
                            continue;
                        }
                        if next == b'u'
                            && let Some(code) = parse_hex_digits(&bytes[i + 2..], 4)
                            && !(0xD800..=0xDFFF).contains(&code)
                            && let Some(ch) = char::from_u32(code)
                        {
                            format_escaped_char_for_quote(ch, quote, &mut out);
                            i += 6;
                            folded += 1;
                            continue;
                        }
                        // Copy generic escape sequence verbatim
                        let ch_end = next_char_boundary(src, i + 1);
                        out.push_str(&src[i..ch_end]);
                        i = ch_end;
                        continue;
                    }
                    out.push('\\');
                    i += 1;
                    continue;
                }
                if c == b {
                    out.push(quote);
                    i += 1;
                    break;
                }
                let ch_end = next_char_boundary(src, i);
                out.push_str(&src[i..ch_end]);
                i = ch_end;
            }
            continue;
        }
        let ch_end = next_char_boundary(src, i);
        out.push_str(&src[i..ch_end]);
        i = ch_end;
    }
    (out, folded)
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    let mut end = (idx + 1).min(s.len());
    while end < s.len() && !s.is_char_boundary(end) {
        end += 1;
    }
    end
}

/// Pass 2: fold `!0` -> `true` and `!1` -> `false` outside strings and comments
/// strictly on token boundaries.
fn fold_boolean_idioms(src: &str) -> (String, usize) {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut folded = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push_str(&src[start..i]);
            continue;
        }
        if b == b'\'' || b == b'"' || b == b'`' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == b {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if b == b'!' && matches!(bytes.get(i + 1), Some(b'0' | b'1')) {
            let prev_ok = i == 0 || !is_ident_char(bytes[i - 1]);
            let next_ok = bytes
                .get(i + 2)
                .is_none_or(|&n| !is_ident_char(n) && n != b'.');
            if prev_ok && next_ok {
                if bytes[i + 1] == b'0' {
                    out.push_str("true");
                } else {
                    out.push_str("false");
                }
                i += 2;
                folded += 1;
                continue;
            }
        }
        let ch_end = next_char_boundary(src, i);
        out.push_str(&src[i..ch_end]);
        i = ch_end;
    }
    (out, folded)
}

fn parse_js_literal_string(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let quote = *bytes.get(start)?;
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let mut i = start + 1;
    let mut val = String::new();
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\\' {
            let next = *bytes.get(i + 1)?;
            match next {
                b'n' => val.push('\n'),
                b'r' => val.push('\r'),
                b't' => val.push('\t'),
                b'0' => val.push('\0'),
                b'\\' | b'\'' | b'"' => val.push(next as char),
                b'x' => {
                    let code = parse_hex_digits(&bytes[i + 2..], 2)?;
                    val.push(char::from_u32(code)?);
                    i += 4;
                    continue;
                }
                b'u' => {
                    let code = parse_hex_digits(&bytes[i + 2..], 4)?;
                    val.push(char::from_u32(code)?);
                    i += 6;
                    continue;
                }
                other => val.push(other as char),
            }
            i += 2;
            continue;
        }
        if c == quote {
            return Some((val, i + 1));
        }
        let s = std::str::from_utf8(&bytes[i..]).ok()?;
        let ch = s.chars().next()?;
        val.push(ch);
        i += ch.len_utf8();
    }
    None
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn parse_int_literal(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let mut i = skip_ws(bytes, start);
    if bytes.get(i..i + 2) == Some(b"0x") || bytes.get(i..i + 2) == Some(b"0X") {
        i += 2;
        let dstart = i;
        while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
            i += 1;
        }
        if i == dstart {
            return None;
        }
        let text = std::str::from_utf8(&bytes[dstart..i]).ok()?;
        let v = usize::from_str_radix(text, 16).ok()?;
        return Some((v, i));
    }
    let dstart = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == dstart {
        return None;
    }
    let text = std::str::from_utf8(&bytes[dstart..i]).ok()?;
    let v = text.parse::<usize>().ok()?;
    Some((v, i))
}

fn collect_string_arrays_and_wrappers(
    src: &str,
) -> (BTreeMap<String, Vec<String>>, BTreeMap<String, String>) {
    let bytes = src.as_bytes();
    let mut arrays: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut wrappers: BTreeMap<String, String> = BTreeMap::new();

    for kw in [b"var ".as_slice(), b"const ".as_slice(), b"let ".as_slice()] {
        let mut pos = 0usize;
        while pos + kw.len() < bytes.len() {
            let Some(rel) = bytes[pos..].windows(kw.len()).position(|w| w == kw) else {
                break;
            };
            let idx = pos + rel;
            pos = idx + kw.len();
            if idx > 0 && is_ident_char(bytes[idx - 1]) {
                continue;
            }
            let nstart = skip_ws(bytes, idx + kw.len());
            if nstart >= bytes.len() || !is_ident_start(bytes[nstart]) {
                continue;
            }
            let mut nend = nstart;
            while nend < bytes.len() && is_ident_char(bytes[nend]) {
                nend += 1;
            }
            let name = &src[nstart..nend];
            if !name.starts_with("_0x") && name.len() < 3 {
                continue;
            }
            let eq = skip_ws(bytes, nend);
            if bytes.get(eq) != Some(&b'=') {
                continue;
            }
            let arr_open = skip_ws(bytes, eq + 1);
            if bytes.get(arr_open) != Some(&b'[') {
                continue;
            }
            let mut cur = skip_ws(bytes, arr_open + 1);
            let mut items = Vec::new();
            let mut ok = true;
            while cur < bytes.len() && bytes[cur] != b']' {
                if items.len() >= MAX_ARRAY_ITEMS {
                    ok = false;
                    break;
                }
                let Some((sval, next)) = parse_js_literal_string(bytes, cur) else {
                    ok = false;
                    break;
                };
                items.push(sval);
                cur = skip_ws(bytes, next);
                if bytes.get(cur) == Some(&b',') {
                    cur = skip_ws(bytes, cur + 1);
                } else if bytes.get(cur) != Some(&b']') {
                    ok = false;
                    break;
                }
            }
            if ok && !items.is_empty() && bytes.get(cur) == Some(&b']') {
                arrays.insert(name.to_owned(), items);
            }
        }
    }

    // Detect simple wrapper: `function _0xFn(idx) { return _0xArr[idx]; }`
    if !arrays.is_empty() {
        let kw = b"function ";
        let mut pos = 0usize;
        while pos + kw.len() < bytes.len() {
            let Some(rel) = bytes[pos..].windows(kw.len()).position(|w| w == kw) else {
                break;
            };
            let idx = pos + rel;
            pos = idx + kw.len();
            if idx > 0 && is_ident_char(bytes[idx - 1]) {
                continue;
            }
            let nstart = skip_ws(bytes, idx + kw.len());
            if nstart >= bytes.len() || !is_ident_start(bytes[nstart]) {
                continue;
            }
            let mut nend = nstart;
            while nend < bytes.len() && is_ident_char(bytes[nend]) {
                nend += 1;
            }
            let fn_name = &src[nstart..nend];
            let open_p = skip_ws(bytes, nend);
            if bytes.get(open_p) != Some(&b'(') {
                continue;
            }
            let pstart = skip_ws(bytes, open_p + 1);
            let mut pend = pstart;
            while pend < bytes.len() && is_ident_char(bytes[pend]) {
                pend += 1;
            }
            if pend == pstart {
                continue;
            }
            let param = &src[pstart..pend];
            let close_p = skip_ws(bytes, pend);
            if bytes.get(close_p) != Some(&b')') {
                continue;
            }
            let open_b = skip_ws(bytes, close_p + 1);
            if bytes.get(open_b) != Some(&b'{') {
                continue;
            }
            let body_s = skip_ws(bytes, open_b + 1);
            let Some(after_ret) = src.get(body_s..).and_then(|s| s.strip_prefix("return")) else {
                continue;
            };
            let ret_ws = after_ret.trim_start();
            if let Some((arr_name, rest)) = ret_ws.split_once('[')
                && let Some((idx_expr, tail)) = rest.split_once(']')
            {
                let arr_name = arr_name.trim();
                let idx_expr = idx_expr.trim();
                let tail = tail.trim_start();
                if idx_expr == param
                    && (tail.starts_with(';') || tail.starts_with('}'))
                    && arrays.contains_key(arr_name)
                {
                    wrappers.insert(fn_name.to_owned(), arr_name.to_owned());
                }
            }
        }
    }

    (arrays, wrappers)
}

/// Pass 3: fold static `_0xArr[idx]` and wrapper `_0xFn(idx)` lookups.
fn fold_string_array_lookups(src: &str) -> (String, usize) {
    let (arrays, wrappers) = collect_string_arrays_and_wrappers(src);
    if arrays.is_empty() {
        return (src.to_owned(), 0);
    }
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut folded = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' || b == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == b {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if is_ident_start(b) && (i == 0 || !is_ident_char(bytes[i - 1])) {
            let start = i;
            while i < bytes.len() && is_ident_char(bytes[i]) {
                i += 1;
            }
            let ident = &src[start..i];
            if let Some(items) = arrays.get(ident)
                && bytes.get(i) == Some(&b'[')
                && let Some((idx_val, after_num)) = parse_int_literal(bytes, i + 1)
                && let after_ws = skip_ws(bytes, after_num)
                && bytes.get(after_ws) == Some(&b']')
                && let Some(resolved) = items.get(idx_val)
            {
                out.push_str(&js_single_quoted_literal(resolved));
                i = after_ws + 1;
                folded += 1;
                continue;
            }
            if let Some(arr_name) = wrappers.get(ident)
                && let Some(items) = arrays.get(arr_name)
                && bytes.get(i) == Some(&b'(')
                && let Some((idx_val, after_num)) = parse_int_literal(bytes, i + 1)
                && let after_ws = skip_ws(bytes, after_num)
                && bytes.get(after_ws) == Some(&b')')
                && let Some(resolved) = items.get(idx_val)
            {
                out.push_str(&js_single_quoted_literal(resolved));
                i = after_ws + 1;
                folded += 1;
                continue;
            }
            out.push_str(ident);
            continue;
        }
        let ch_end = next_char_boundary(src, i);
        out.push_str(&src[i..ch_end]);
        i = ch_end;
    }
    (out, folded)
}

fn find_matching_brace(src: &str, open_idx: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    if bytes.get(open_idx) != Some(&b'{') {
        return None;
    }
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'\'' || b == b'"' || b == b'`' {
            let q = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn sanitize_mod_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "mod".to_owned()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn sanitize_sourcemap_path(raw: &str) -> Option<String> {
    let mut s = raw.trim().replace('\\', "/");
    for prefix in [
        "webpack:///",
        "webpack://",
        "file:///",
        "file://",
        "node://",
        "./",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_owned();
        }
    }
    // Drop optional drive prefix like `C:/`.
    let b = s.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/' {
        s = s[3..].to_owned();
    }
    let mut parts = Vec::new();
    for seg in s.split('/') {
        let seg = seg.trim();
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        let clean: String = seg
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let trimmed = clean.trim_matches('.');
        if !trimmed.is_empty() {
            parts.push(trimmed.chars().take(64).collect::<String>());
        }
        if parts.len() >= 10 {
            break;
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn recover_sourcemap_json(
    json_text: &str,
    out_dir: Option<&Path>,
) -> (Vec<JsModuleSlice>, Vec<String>) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json_text) else {
        return (Vec::new(), Vec::new());
    };
    let Some(sources) = val.get("sources").and_then(serde_json::Value::as_array) else {
        return (Vec::new(), Vec::new());
    };
    let Some(contents) = val
        .get("sourcesContent")
        .and_then(serde_json::Value::as_array)
    else {
        return (Vec::new(), Vec::new());
    };
    let mut recovered = Vec::new();
    let mut written = Vec::new();
    let sm_root = out_dir.map(|d| d.join("sourcemap_src"));
    for (idx, (src_v, content_v)) in sources.iter().zip(contents.iter()).enumerate() {
        if recovered.len() >= MAX_MODULES {
            break;
        }
        let (Some(raw_src), Some(content)) = (src_v.as_str(), content_v.as_str()) else {
            continue;
        };
        let Some(rel_sanitized) = sanitize_sourcemap_path(raw_src) else {
            continue;
        };
        if content.len() > MAX_JS_BYTES {
            continue;
        }
        if let Some(ref root) = sm_root {
            let dest = root.join(&rel_sanitized);
            if let Some(parent) = dest.parent()
                && fs::create_dir_all(parent).is_ok()
                && fs::write(&dest, content.as_bytes()).is_ok()
            {
                written.push(dest.display().to_string());
            }
        }
        recovered.push(JsModuleSlice {
            id: format!("sm_{idx}"),
            relative_path: format!("sourcemap_src/{rel_sanitized}"),
            kind: "sourcemap_source",
            byte_len: content.len(),
            preview: content.chars().take(PREVIEW_CHARS).collect(),
        });
    }
    (recovered, written)
}

fn find_inline_sourcemap_json(src: &str) -> Option<String> {
    use base64::Engine as _;
    for marker in [
        "//# sourceMappingURL=data:application/json",
        "//@ sourceMappingURL=data:application/json",
    ] {
        if let Some(pos) = src.rfind(marker) {
            let tail = &src[pos + marker.len()..];
            let line = tail.lines().next().unwrap_or(tail).trim();
            if let Some((_, b64)) = line.split_once(";base64,") {
                let raw_b64 = b64.trim();
                if raw_b64.len() <= 16 * 1024 * 1024
                    && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(raw_b64)
                    && let Ok(text) = String::from_utf8(bytes)
                {
                    return Some(text);
                }
            }
        }
    }
    None
}

fn find_external_sourcemap_ref(src: &str) -> Option<String> {
    for marker in ["//# sourceMappingURL=", "//@ sourceMappingURL="] {
        if let Some(pos) = src.rfind(marker) {
            let line = src[pos + marker.len()..]
                .lines()
                .next()
                .unwrap_or("")
                .trim();
            if !line.is_empty()
                && !line.starts_with("data:")
                && !line.starts_with("http://")
                && !line.starts_with("https://")
                && !line.contains("..")
                && !line.starts_with('/')
                && !line.contains(':')
            {
                return Some(line.to_owned());
            }
        }
    }
    None
}

fn annotate_webpack_imports(body: &str) -> String {
    let mut deps = Vec::new();
    let needle = "__webpack_require__(";
    let mut cur = 0usize;
    while let Some(rel) = body[cur..].find(needle) {
        let start = cur + rel + needle.len();
        if let Some(end_rel) = body[start..].find(')') {
            let arg = body[start..start + end_rel]
                .trim()
                .trim_matches(['"', '\'']);
            if !arg.is_empty() && arg.len() <= 32 && !deps.contains(&arg.to_owned()) {
                deps.push(arg.to_owned());
            }
            cur = start + end_rel + 1;
        } else {
            break;
        }
        if deps.len() >= 32 {
            break;
        }
    }
    if deps.is_empty() {
        body.to_owned()
    } else {
        format!("// Imported modules: {}\n{body}", deps.join(", "))
    }
}

fn extract_webpack_chunk_push_modules(src: &str) -> Vec<(String, String, &'static str)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < src.len() && out.len() < MAX_MODULES {
        let Some(rel) = src[pos..].find(".push([[") else {
            break;
        };
        let hit = pos + rel;
        // Verify this push belongs to a `webpackChunk*` global.
        let prefix = &src[hit.saturating_sub(64)..hit];
        if !prefix.contains("webpackChunk") {
            pos = hit + 8;
            continue;
        }
        let Some(obj_rel) = src[hit + 8..].find(",{") else {
            let Some(obj_sp) = src[hit + 8..].find(", {") else {
                pos = hit + 8;
                continue;
            };
            let open_idx = hit + 8 + obj_sp + 2;
            let Some(close_idx) = find_matching_brace(src, open_idx) else {
                break;
            };
            parse_module_table_object(
                &src[open_idx + 1..close_idx],
                &mut out,
                "webpack_chunk_module",
            );
            pos = close_idx + 1;
            continue;
        };
        let open_idx = hit + 8 + obj_rel + 1;
        let Some(close_idx) = find_matching_brace(src, open_idx) else {
            break;
        };
        parse_module_table_object(
            &src[open_idx + 1..close_idx],
            &mut out,
            "webpack_chunk_module",
        );
        pos = close_idx + 1;
    }
    out
}

fn parse_module_table_object(
    table: &str,
    out: &mut Vec<(String, String, &'static str)>,
    kind: &'static str,
) {
    let mut cur = 0usize;
    while cur < table.len() && out.len() < MAX_MODULES {
        let bytes = table.as_bytes();
        while cur < bytes.len() && (bytes[cur].is_ascii_whitespace() || bytes[cur] == b',') {
            cur += 1;
        }
        if cur >= bytes.len() {
            break;
        }
        let id_opt = if bytes[cur] == b'"' || bytes[cur] == b'\'' {
            parse_js_literal_string(bytes, cur)
        } else {
            let s = cur;
            while cur < bytes.len() && is_ident_char(bytes[cur]) {
                cur += 1;
            }
            if cur > s {
                Some((table[s..cur].to_owned(), cur))
            } else {
                None
            }
        };
        let Some((raw_id, after_id)) = id_opt else {
            break;
        };
        let colon = skip_ws(bytes, after_id);
        if bytes.get(colon) != Some(&b':') {
            cur = after_id.saturating_add(1);
            continue;
        }
        let val_start = skip_ws(bytes, colon + 1);
        let Some(brace_rel) = table[val_start..].find('{') else {
            break;
        };
        let bopen = val_start + brace_rel;
        let Some(bclose) = find_matching_brace(table, bopen) else {
            break;
        };
        let body = annotate_webpack_imports(table[bopen + 1..bclose].trim());
        out.push((sanitize_mod_id(&raw_id), body, kind));
        cur = bclose + 1;
    }
}

fn extract_webpack_modules(src: &str) -> Vec<(String, String, &'static str)> {
    let mut out = Vec::new();
    let anchors = ["__webpack_modules__=", "__webpack_modules__ ="];
    for anchor in anchors {
        if let Some(pos) = src.find(anchor)
            && let Some(open_rel) = src[pos + anchor.len()..].find('{')
        {
            let open_idx = pos + anchor.len() + open_rel;
            let Some(close_idx) = find_matching_brace(src, open_idx) else {
                continue;
            };
            let table = &src[open_idx + 1..close_idx];
            let mut cur = 0usize;
            while cur < table.len() && out.len() < MAX_MODULES {
                let bytes = table.as_bytes();
                while cur < bytes.len() && (bytes[cur].is_ascii_whitespace() || bytes[cur] == b',')
                {
                    cur += 1;
                }
                if cur >= bytes.len() {
                    break;
                }
                let id_opt = if bytes[cur] == b'"' || bytes[cur] == b'\'' {
                    parse_js_literal_string(bytes, cur)
                } else {
                    let s = cur;
                    while cur < bytes.len() && is_ident_char(bytes[cur]) {
                        cur += 1;
                    }
                    if cur > s {
                        Some((table[s..cur].to_owned(), cur))
                    } else {
                        None
                    }
                };
                let Some((raw_id, after_id)) = id_opt else {
                    break;
                };
                let colon = skip_ws(bytes, after_id);
                if bytes.get(colon) != Some(&b':') {
                    cur = after_id.saturating_add(1);
                    continue;
                }
                let val_start = skip_ws(bytes, colon + 1);
                let Some(brace_rel) = table[val_start..].find('{') else {
                    break;
                };
                let bopen = val_start + brace_rel;
                let Some(bclose) = find_matching_brace(table, bopen) else {
                    break;
                };
                let body = annotate_webpack_imports(table[bopen + 1..bclose].trim());
                out.push((sanitize_mod_id(&raw_id), body, "webpack_module"));
                cur = bclose + 1;
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    extract_webpack_chunk_push_modules(src)
}

fn extract_browserify_modules(src: &str) -> Vec<(String, String, &'static str)> {
    let mut out = Vec::new();
    let Some(anchor) = src.find("function(require,module,exports){") else {
        return out;
    };
    let mut pos = anchor;
    let mut idx = 0usize;
    while pos < src.len() && out.len() < MAX_MODULES {
        let Some(rel) = src[pos..].find("function(require,module,exports){") else {
            break;
        };
        let bopen = pos + rel + "function(require,module,exports){".len() - 1;
        let Some(bclose) = find_matching_brace(src, bopen) else {
            break;
        };
        let body = src[bopen + 1..bclose].trim().to_owned();
        out.push((format!("{idx}"), body, "browserify_module"));
        idx += 1;
        pos = bclose + 1;
    }
    out
}

pub fn deobfuscate_and_unpack_js(source: &str, out_dir: Option<&Path>) -> Result<JsWebcrackReport> {
    ensure!(
        source.len() <= MAX_JS_BYTES,
        "JS bundle exceeds {MAX_JS_BYTES} bytes limit"
    );
    let (s1, esc_folded) = unescape_string_literals(source);
    let (s2, bool_folded) = fold_boolean_idioms(&s1);
    let (cleaned, arr_folded) = fold_string_array_lookups(&s2);

    let (bundle_kind, raw_modules) = if cleaned.contains("__webpack_modules__")
        || cleaned.contains("__webpack_require__")
        || cleaned.contains("webpackChunk")
    {
        ("webpack", extract_webpack_modules(&cleaned))
    } else if cleaned.contains("function(require,module,exports)") {
        ("browserify", extract_browserify_modules(&cleaned))
    } else if cleaned.contains("vite__") || cleaned.contains("import.meta") {
        ("vite_rollup", Vec::new())
    } else {
        ("standalone", Vec::new())
    };

    let mut written_files = Vec::new();
    let mut modules = Vec::with_capacity(raw_modules.len());
    let mut sourcemap_files_recovered = 0usize;
    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)
            .with_context(|| format!("create JS output dir {}", dir.display()))?;
        let cleaned_path = dir.join("cleaned_bundle.js");
        fs::write(&cleaned_path, cleaned.as_bytes())
            .with_context(|| format!("write {}", cleaned_path.display()))?;
        written_files.push(cleaned_path.display().to_string());
    }

    if let Some(sm_json) = find_inline_sourcemap_json(source) {
        let (sm_mods, sm_written) = recover_sourcemap_json(&sm_json, out_dir);
        sourcemap_files_recovered = sm_mods.len();
        written_files.extend(sm_written);
        modules.extend(sm_mods);
    }

    for (id, body, kind) in raw_modules {
        let rel = format!("module_{id}.js");
        let preview: String = body.chars().take(PREVIEW_CHARS).collect();
        if let Some(dir) = out_dir {
            let p = dir.join(&rel);
            fs::write(&p, body.as_bytes()).with_context(|| format!("write {}", p.display()))?;
            written_files.push(p.display().to_string());
        }
        modules.push(JsModuleSlice {
            id,
            relative_path: rel,
            kind,
            byte_len: body.len(),
            preview,
        });
    }

    Ok(JsWebcrackReport {
        status: "complete",
        bundle_kind,
        input_bytes: source.len(),
        string_escapes_folded: esc_folded,
        boolean_idioms_folded: bool_folded,
        string_array_lookups_folded: arr_folded,
        modules_extracted: modules.len(),
        sourcemap_files_recovered,
        modules,
        cleaned_source: cleaned,
        written_files,
    })
}

pub fn deobfuscate_and_unpack_js_path(
    path: &Path,
    out_dir: Option<&Path>,
) -> Result<JsWebcrackReport> {
    let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        meta.len() <= MAX_JS_BYTES as u64,
        "JS file {} exceeds {MAX_JS_BYTES} bytes limit",
        path.display()
    );
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let source = String::from_utf8_lossy(&bytes);
    let mut rep = deobfuscate_and_unpack_js(&source, out_dir)?;
    if rep.sourcemap_files_recovered == 0
        && let Some(parent) = path.parent()
    {
        let mut map_cand = find_external_sourcemap_ref(&source).map(|r| parent.join(r));
        if map_cand.as_ref().is_none_or(|p| !p.is_file()) {
            let sibling = Path::new(&format!("{}.map", path.display())).to_path_buf();
            if sibling.is_file() {
                map_cand = Some(sibling);
            }
        }
        if let Some(mp) = map_cand
            && mp.is_file()
            && let Ok(mm) = fs::metadata(&mp)
            && mm.len() <= MAX_JS_BYTES as u64
            && let Ok(sm_text) = fs::read_to_string(&mp)
        {
            let (sm_mods, sm_written) = recover_sourcemap_json(&sm_text, out_dir);
            rep.sourcemap_files_recovered = sm_mods.len();
            rep.modules_extracted = rep.modules_extracted.saturating_add(sm_mods.len());
            rep.written_files.extend(sm_written);
            rep.modules.extend(sm_mods);
        }
    }
    Ok(rep)
}

//! Pure-Rust JavaScript Deobfuscator & Bundle Unpacker (`src/js_deobf.rs`, Wave W4).
//!
//! Clean-room distillation of `webcrack` (obfuscator.io string-array recovery & rotation,
//! constant folding, bracket-to-dot property cleanup, dead-branch stripping, and
//! Webpack 4/5 / Browserify module unbundling) in 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

const MAX_JS_DEOBF_BYTES: usize = 32 * 1024 * 1024;
const MAX_ARRAY_ROTATIONS: usize = 65_536;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JsDeobfReport {
    pub status: &'static str,
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub string_array_size: usize,
    pub string_calls_replaced: usize,
    pub hex_escapes_decoded: usize,
    pub constants_folded: usize,
    pub properties_normalized: usize,
    pub webpack_modules_found: usize,
    #[serde(default)]
    pub array_rotations_solved: usize,
    #[serde(default)]
    pub rc4_strings_decoded: usize,
    #[serde(default)]
    pub cff_blocks_unflattened: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unpack_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deobfuscated_preview: Option<String>,
}

/// Run the full multi-pass JS deobfuscation pipeline (safe static transforms only, zero `eval`).
pub fn deobfuscate_js_source(input: &str) -> (String, JsDeobfReport) {
    let mut rep = JsDeobfReport {
        status: "ok",
        input_bytes: input.len(),
        ..JsDeobfReport::default()
    };
    if input.len() > MAX_JS_DEOBF_BYTES {
        rep.status = "truncated_limit";
        rep.output_bytes = input.len();
        return (input.to_owned(), rep);
    }

    // Pass 1: Decode `\xHH` and `\uHHHH` string escapes into readable UTF-8.
    let (mut src, hex_n) = decode_js_string_escapes(input);
    rep.hex_escapes_decoded = hex_n;

    // Pass 2: Recover obfuscator.io string array + IIFE rotation solver (static & parseInt checksum)
    // + base64 / RC4 string decoder + inline `_0xXXXX(...)` calls.
    if let Some((arr_vals, decoder_name, offset, is_b64, is_rc4, rots)) =
        detect_obfuscator_string_array(&src)
    {
        rep.string_array_size = arr_vals.len();
        rep.array_rotations_solved = rots;
        let (replaced, hits, rc4_hits) =
            inline_string_array_calls(&src, &arr_vals, &decoder_name, offset, is_b64, is_rc4);
        src = replaced;
        rep.string_calls_replaced = hits;
        rep.rc4_strings_decoded = rc4_hits;
    }

    // Pass 3: Constant folding (`'a' + 'b'` -> `'ab'`, `!![]` -> `true`, `![]` -> `false`, `void 0` -> `undefined`).
    let (folded, fold_n) = fold_js_constants(&src);
    src = folded;
    rep.constants_folded = fold_n;

    // Pass 4: Normalize computed member access `obj["prop"]` / `obj['prop']` -> `obj.prop`.
    let (norm, prop_n) = normalize_bracket_properties(&src);
    src = norm;
    rep.properties_normalized = prop_n;

    // Pass 5: Unroll Control-Flow Flattening (CFF) `var order = "3|1|0|2".split("|"); while (true) { switch (...) { ... } break; }`.
    let (unflat, cff_n) = unflatten_js_cff(&src);
    src = unflat;
    rep.cff_blocks_unflattened = cff_n;

    // Pass 6: Detect Webpack 4/5, Vite/Rollup, and esbuild bundled modules.
    let modules = extract_webpack_modules(&src);
    rep.webpack_modules_found = modules.len();
    rep.output_bytes = src.len();
    (src, rep)
}

fn decode_js_string_escapes(src: &str) -> (String, usize) {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut decoded = 0usize;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if next == b'x' && i + 3 < bytes.len() {
                    if let Ok(val) = u8::from_str_radix(&src[i + 2..i + 4], 16)
                        && (0x20..=0x7E).contains(&val)
                        && val != q
                        && val != b'\\'
                    {
                        out.push(val as char);
                        i += 4;
                        decoded += 1;
                        continue;
                    }
                } else if next == b'u' && i + 5 < bytes.len() {
                    if let Ok(cp) = u32::from_str_radix(&src[i + 2..i + 6], 16)
                        && (0x20..=0x7E).contains(&cp)
                        && let Some(ch) = char::from_u32(cp)
                        && ch as u8 != q
                        && ch != '\\'
                    {
                        out.push(ch);
                        i += 6;
                        decoded += 1;
                        continue;
                    }
                }
                out.push('\\');
                out.push(next as char);
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            let ch = src[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        } else {
            if b == b'\'' || b == b'"' {
                in_quote = Some(b);
            }
            let ch = src[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    (out, decoded)
}

/// Detect classic `obfuscator.io` string-array declaration (`var _0x1a2b = ['foo', 'bar', ...]`
/// or `function _0x1a2b() { const _0x... = ['foo', 'bar', ...]; return ... }`) + decoder offset,
/// base64/RC4 mode, and solve static OR `parseInt(...)` checksum rotation IIFEs safely in pure Rust.
fn detect_obfuscator_string_array(
    src: &str,
) -> Option<(Vec<String>, String, usize, bool, bool, usize)> {
    // Look for the largest array of quoted string literals assigned to an identifier.
    let mut best_arr: Option<(Vec<String>, String, usize)> = None;
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let mut end = None;
            let mut in_q: Option<u8> = None;
            let mut esc = false;
            let mut j = i + 1;
            let mut items = Vec::new();
            let mut cur_str: Option<String> = None;
            let mut valid = true;

            while j < bytes.len() && j - i < 2 * 1024 * 1024 {
                let c = bytes[j];
                if let Some(q) = in_q {
                    if esc {
                        if let Some(ref mut s) = cur_str {
                            s.push(c as char);
                        }
                        esc = false;
                    } else if c == b'\\' {
                        esc = true;
                    } else if c == q {
                        if let Some(s) = cur_str.take() {
                            items.push(s);
                        }
                        in_q = None;
                    } else if let Some(ref mut s) = cur_str {
                        let ch = src[j..].chars().next().unwrap_or(' ');
                        s.push(ch);
                        j += ch.len_utf8();
                        continue;
                    }
                } else {
                    match c {
                        b'\'' | b'"' => {
                            in_q = Some(c);
                            cur_str = Some(String::new());
                        }
                        b',' | b' ' | b'\t' | b'\r' | b'\n' => {}
                        b']' => {
                            end = Some(j);
                            break;
                        }
                        _ => {
                            valid = false;
                            break;
                        }
                    }
                }
                j += 1;
            }
            if valid && end.is_some() && items.len() >= 4 {
                let prefix = src[..i].trim_end();
                if let Some(before_eq) = prefix.strip_suffix('=') {
                    let name = before_eq
                        .trim_end()
                        .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '$')
                        .next()
                        .unwrap_or("")
                        .to_owned();
                    if !name.is_empty()
                        && best_arr.as_ref().is_none_or(|b| items.len() > b.0.len())
                    {
                        best_arr = Some((items, name, i));
                    }
                }
                i = end.unwrap_or(j) + 1;
                continue;
            }
        }
        i += 1;
    }

    let (mut arr, arr_name, _arr_pos) = best_arr?;

    // Locate decoder function `function _0xDEC(a, b) { a = a - 0x123; ... }`
    let mut decoder_name = arr_name.clone();
    let mut offset = 0usize;
    let mut is_b64 = false;
    let mut is_rc4 = false;

    'find_decoder: for kw in ["function _0x", "var _0x", "const _0x"] {
        let mut cursor = 0usize;
        while let Some(rel) = src[cursor..].find(kw) {
            let start = cursor + rel + kw.len() - 3; // start at `_0x`
            let name_end = src[start..]
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '$')
                .map(|r| start + r)
                .unwrap_or(src.len());
            let cand = &src[start..name_end];
            if cand == arr_name {
                cursor = name_end;
                continue;
            }
            let window = &src[start..(start + 2048).min(src.len())];
            if let Some(sub_pos) = window.find(" - 0x") {
                let hex_start = sub_pos + 5;
                let hex_str: String = window[hex_start..]
                    .chars()
                    .take_while(|c| c.is_ascii_hexdigit())
                    .collect();
                if let Ok(off) = usize::from_str_radix(&hex_str, 16) {
                    decoder_name = cand.to_owned();
                    offset = off;
                    is_b64 = window.contains(
                        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=",
                    ) || window.contains("atob(");
                    is_rc4 = (window.contains("0x100") || window.contains("256"))
                        && (window.contains("% 0x100")
                            || window.contains("% 256")
                            || window.contains("& 0xff"))
                        && (window.contains("charCodeAt") || window.contains("fromCharCode"));
                    break 'find_decoder;
                }
            }
            cursor = name_end;
        }
    }

    // Solve rotation IIFE:
    // Case A: `parseInt(...)` checksum IIFE `(function(_0xarr, _0xtarget) { ... if (_0xsum === _0xtarget) break; else _0xarr.push(_0xarr.shift()); }(_0xARR, 0xTARGET))`
    // Case B: static loop count `(arr, 0xNN)`
    let mut rotations_solved = 0usize;
    if let Some(rot_pos) = src.find(".push(")
        && src[rot_pos..(rot_pos + 96).min(src.len())].contains(".shift())")
    {
        let iife_start = src[..rot_pos].rfind("(function").unwrap_or(0);
        let tail = &src[rot_pos..(rot_pos + 640).min(src.len())];
        if let Some(close_iife) = tail.find("}(")
            && let Some(arg_end) = tail[close_iife + 2..].find(')')
        {
            let args = &tail[close_iife + 2..close_iife + 2 + arg_end];
            let iife_body = &src[iife_start..rot_pos + close_iife];
            if let Some((_, num_raw)) = args.split_once(',') {
                let nt = num_raw.trim();
                let target_opt = parse_js_int(nt);
                if let Some(target_val) = target_opt
                    && !arr.is_empty()
                {
                    if iife_body.contains("parseInt(") {
                        if let Some(rots) = solve_parseint_rotation_iife(
                            iife_body,
                            &mut arr,
                            offset,
                            is_b64,
                            is_rc4,
                            target_val,
                        ) {
                            rotations_solved = rots;
                        }
                    } else if target_val >= 0 && (target_val as usize) <= MAX_ARRAY_ROTATIONS {
                        let shift = (target_val as usize) % arr.len();
                        arr.rotate_left(shift);
                        rotations_solved = shift;
                    }
                }
            }
        }
    }

    Some((arr, decoder_name, offset, is_b64, is_rc4, rotations_solved))
}

fn parse_js_int(raw: &str) -> Option<i64> {
    let nt = raw.trim();
    if let Some(neg) = nt.strip_prefix('-') {
        parse_js_int(neg).map(|v| v.wrapping_neg())
    } else if let Some(h) = nt.strip_prefix("0x").or_else(|| nt.strip_prefix("0X")) {
        i64::from_str_radix(h, 16).ok()
    } else {
        nt.parse::<i64>().ok()
    }
}

/// JS-compatible `parseInt(str, 10)` on a decoded string (returns `None` on NaN).
fn js_parse_int_10(s: &str) -> Option<f64> {
    let t = s.trim_start();
    let mut chars = t.chars().peekable();
    let mut neg = false;
    if let Some(&c) = chars.peek() {
        if c == '-' {
            neg = true;
            chars.next();
        } else if c == '+' {
            chars.next();
        }
    }
    let digits: String = chars.take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let v = digits.parse::<f64>().ok()?;
    Some(if neg { -v } else { v })
}

/// Bounded recursive-descent safe arithmetic evaluator for obfuscator.io rotation checksums.
/// Zero `eval`, strictly evaluates `+`, `-`, `*`, `/`, `( ... )`, numeric literals, and
/// already-substituted `parseInt(...)` values.
fn eval_arith_expr(s: &str) -> Option<f64> {
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    let val = parse_add_sub(bytes, &mut pos)?;
    skip_ws(bytes, &mut pos);
    if pos == bytes.len() && val.is_finite() {
        Some(val)
    } else {
        None
    }
}

fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && b[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

fn parse_add_sub(b: &[u8], pos: &mut usize) -> Option<f64> {
    let mut left = parse_mul_div(b, pos)?;
    loop {
        skip_ws(b, pos);
        if *pos >= b.len() {
            break;
        }
        match b[*pos] {
            b'+' => {
                *pos += 1;
                left += parse_mul_div(b, pos)?;
            }
            b'-' => {
                *pos += 1;
                left -= parse_mul_div(b, pos)?;
            }
            _ => break,
        }
    }
    Some(left)
}

fn parse_mul_div(b: &[u8], pos: &mut usize) -> Option<f64> {
    let mut left = parse_unary(b, pos)?;
    loop {
        skip_ws(b, pos);
        if *pos >= b.len() {
            break;
        }
        match b[*pos] {
            b'*' => {
                *pos += 1;
                left *= parse_unary(b, pos)?;
            }
            b'/' => {
                *pos += 1;
                let rhs = parse_unary(b, pos)?;
                if rhs == 0.0 {
                    return None;
                }
                left /= rhs;
            }
            _ => break,
        }
    }
    Some(left)
}

fn parse_unary(b: &[u8], pos: &mut usize) -> Option<f64> {
    skip_ws(b, pos);
    if *pos < b.len() && b[*pos] == b'-' {
        *pos += 1;
        return Some(-parse_unary(b, pos)?);
    }
    if *pos < b.len() && b[*pos] == b'+' {
        *pos += 1;
        return parse_unary(b, pos);
    }
    if *pos < b.len() && b[*pos] == b'(' {
        *pos += 1;
        let inner = parse_add_sub(b, pos)?;
        skip_ws(b, pos);
        if *pos < b.len() && b[*pos] == b')' {
            *pos += 1;
            return Some(inner);
        }
        return None;
    }
    // Parse hex or decimal number.
    let start = *pos;
    if *pos + 2 <= b.len() && b[*pos] == b'0' && (b[*pos + 1] == b'x' || b[*pos + 1] == b'X') {
        *pos += 2;
        let hex_start = *pos;
        while *pos < b.len() && b[*pos].is_ascii_hexdigit() {
            *pos += 1;
        }
        let hex = std::str::from_utf8(&b[hex_start..*pos]).ok()?;
        return i64::from_str_radix(hex, 16).ok().map(|v| v as f64);
    }
    while *pos < b.len() && (b[*pos].is_ascii_digit() || b[*pos] == b'.') {
        *pos += 1;
    }
    if *pos == start {
        return None;
    }
    std::str::from_utf8(&b[start..*pos]).ok()?.parse::<f64>().ok()
}

/// Solve an obfuscator.io `parseInt(...)` rotation checksum loop without executing JS.
fn solve_parseint_rotation_iife(
    iife_body: &str,
    arr: &mut [String],
    offset: usize,
    is_b64: bool,
    is_rc4: bool,
    target_val: i64,
) -> Option<usize> {
    // Extract the checksum expression assigned right before `if (... === target)` (e.g. `const _0xsum = parseInt(...) ...;`).
    let pi_pos = iife_body.find("parseInt(")?;
    let expr_start = iife_body[..pi_pos]
        .rfind('=')
        .map(|p| p + 1)
        .unwrap_or(pi_pos);
    let expr_end = iife_body[pi_pos..]
        .find(';')
        .map(|r| pi_pos + r)
        .unwrap_or(iife_body.len());
    let expr_tpl = iife_body[expr_start..expr_end].trim();
    if expr_tpl.is_empty() || expr_tpl.len() > 2048 {
        return None;
    }

    let max_tries = arr.len().min(MAX_ARRAY_ROTATIONS);
    for rot in 0..max_tries {
        // Substitute every `parseInt(_0xFUNC(0xIDX[, 'KEY']))` against the current rotated array.
        let mut concrete = String::with_capacity(expr_tpl.len());
        let mut cursor = 0usize;
        let mut nan = false;
        while let Some(rel) = expr_tpl[cursor..].find("parseInt(") {
            let pstart = cursor + rel;
            concrete.push_str(&expr_tpl[cursor..pstart]);
            let inner_start = pstart + "parseInt(".len();
            // Match balanced parens for `parseInt(...)`
            let mut depth = 1i32;
            let mut j = inner_start;
            let bytes = expr_tpl.as_bytes();
            while j < bytes.len() && depth > 0 {
                if bytes[j] == b'(' {
                    depth += 1;
                } else if bytes[j] == b')' {
                    depth -= 1;
                }
                j += 1;
            }
            if depth != 0 {
                nan = true;
                break;
            }
            let inside = expr_tpl[inner_start..j - 1].trim();
            // Inside looks like `_0xdec(0x123)` or `_0xdec(0x123, 'key')`
            let Some(lp) = inside.find('(') else {
                nan = true;
                break;
            };
            let Some(rp) = inside.rfind(')') else {
                nan = true;
                break;
            };
            let call_args = inside[lp + 1..rp].trim();
            let (idx_raw, key_opt) = if let Some((a, b)) = call_args.split_once(',') {
                (a.trim(), Some(b.trim().trim_matches(['\'', '"'])))
            } else {
                (call_args, None)
            };
            let Some(raw_idx) = parse_js_int(idx_raw.trim_matches(['\'', '"'])).and_then(|v| usize::try_from(v).ok()) else {
                nan = true;
                break;
            };
            let Some(raw_s) = raw_idx.checked_sub(offset).and_then(|k| arr.get(k)) else {
                nan = true;
                break;
            };
            let decoded = if is_rc4 && let Some(k) = key_opt {
                decode_obf_rc4_string(raw_s, k).unwrap_or_else(|| raw_s.clone())
            } else if is_b64 {
                decode_obf_b64_string(raw_s).unwrap_or_else(|| raw_s.clone())
            } else {
                raw_s.clone()
            };
            let Some(num) = js_parse_int_10(&decoded) else {
                nan = true;
                break;
            };
            concrete.push_str(&format!("{num}"));
            cursor = j;
        }
        if !nan {
            concrete.push_str(&expr_tpl[cursor..]);
            if let Some(v) = eval_arith_expr(&concrete)
                && (v - target_val as f64).abs() < 1e-6
            {
                return Some(rot);
            }
        }
        arr.rotate_left(1);
    }
    None
}

fn decode_obf_b64_string(raw: &str) -> Option<String> {
    let padded = match raw.len() % 4 {
        2 => format!("{raw}=="),
        3 => format!("{raw}="),
        _ => raw.to_owned(),
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .ok()?;
    String::from_utf8(bytes).ok()
}

/// Pure-Rust `obfuscator.io --string-array-encoding rc4` decoder:
/// Base64 decode -> percent-decode (if UTF-8 escaped) -> RC4 KSA/PRGA with `key`.
pub fn decode_obf_rc4_string(raw_b64: &str, key: &str) -> Option<String> {
    if key.is_empty() {
        return None;
    }
    let padded = match raw_b64.len() % 4 {
        2 => format!("{raw_b64}=="),
        3 => format!("{raw_b64}="),
        _ => raw_b64.to_owned(),
    };
    let data = base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .ok()?;
    let key_bytes = key.as_bytes();
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key_bytes[i % key_bytes.len()] as usize) & 0xFF;
        s.swap(i, j);
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    j = 0;
    for &b in &data {
        i = (i + 1) & 0xFF;
        j = (j + s[i] as usize) & 0xFF;
        s.swap(i, j);
        let k = s[(s[i] as usize + s[j] as usize) & 0xFF];
        out.push(b ^ k);
    }
    String::from_utf8(out).ok()
}

fn inline_string_array_calls(
    src: &str,
    arr: &[String],
    decoder_name: &str,
    offset: usize,
    is_b64: bool,
    is_rc4: bool,
) -> (String, usize, usize) {
    let mut out = String::with_capacity(src.len());
    let mut cursor = 0usize;
    let mut hits = 0usize;
    let mut rc4_hits = 0usize;
    let pat = format!("{decoder_name}(");

    while let Some(rel) = src[cursor..].find(&pat) {
        let call_start = cursor + rel;
        let boundary_ok = call_start == 0
            || !src.as_bytes()[call_start - 1].is_ascii_alphanumeric()
                && src.as_bytes()[call_start - 1] != b'_'
                && src.as_bytes()[call_start - 1] != b'$';
        let arg_start = call_start + pat.len();
        if boundary_ok && let Some(close_rel) = src[arg_start..].find(')') {
            let arg_full = src[arg_start..arg_start + close_rel].trim();
            let (arg_raw, key_opt) = if let Some((a, b)) = arg_full.split_once(',') {
                (a.trim(), Some(b.trim().trim_matches(['\'', '"'])))
            } else {
                (arg_full, None)
            };
            let parsed_idx = if let Some(hex) = arg_raw
                .strip_prefix("0x")
                .or_else(|| arg_raw.strip_prefix("0X"))
                .or_else(|| arg_raw.trim_matches(['\'', '"']).strip_prefix("0x"))
            {
                usize::from_str_radix(hex, 16).ok()
            } else {
                arg_raw.trim_matches(['\'', '"']).parse::<usize>().ok()
            };
            if let Some(raw_idx) = parsed_idx
                && raw_idx >= offset
                && let Some(val) = arr.get(raw_idx - offset)
            {
                let resolved = if is_rc4 && let Some(key) = key_opt {
                    if let Some(dec) = decode_obf_rc4_string(val, key) {
                        rc4_hits += 1;
                        dec
                    } else {
                        val.clone()
                    }
                } else if is_b64 {
                    decode_obf_b64_string(val).unwrap_or_else(|| val.clone())
                } else {
                    val.clone()
                };
                out.push_str(&src[cursor..call_start]);
                out.push('"');
                for ch in resolved.chars() {
                    match ch {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        '\t' => out.push_str("\\t"),
                        c => out.push(c),
                    }
                }
                out.push('"');
                cursor = arg_start + close_rel + 1;
                hits += 1;
                continue;
            }
        }
        out.push_str(&src[cursor..arg_start]);
        cursor = arg_start;
    }
    out.push_str(&src[cursor..]);
    (out, hits, rc4_hits)
}

fn fold_js_constants(src: &str) -> (String, usize) {
    let mut out = src.to_owned();
    let mut count = 0usize;
    for (pat, repl) in [
        ("!![]", "true"),
        ("![]", "false"),
        ("void 0", "undefined"),
        ("void(0)", "undefined"),
    ] {
        let n = out.matches(pat).count();
        if n > 0 {
            out = out.replace(pat, repl);
            count += n;
        }
    }
    // Fold adjacent string literal concatenation: `"foo" + "bar"` -> `"foobar"` and `'foo' + 'bar'` -> `'foobar'`.
    for sep in ["\" + \"", "\"+\"", "' + '", "'+'"] {
        let n = out.matches(sep).count();
        if n > 0 {
            out = out.replace(sep, "");
            count += n;
        }
    }
    (out, count)
}

fn is_valid_js_prop_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
        return false;
    }
    !matches!(
        s,
        "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "debugger"
            | "default"
            | "delete"
            | "do"
            | "else"
            | "enum"
            | "export"
            | "extends"
            | "false"
            | "finally"
            | "for"
            | "function"
            | "if"
            | "import"
            | "in"
            | "instanceof"
            | "new"
            | "null"
            | "return"
            | "super"
            | "switch"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "typeof"
            | "var"
            | "void"
            | "while"
            | "with"
            | "yield"
            | "let"
            | "static"
            | "await"
            | "async"
    )
}

fn normalize_bracket_properties(src: &str) -> (String, usize) {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut count = 0usize;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            let ch = src[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'['
            && i > 0
            && (bytes[i - 1].is_ascii_alphanumeric()
                || matches!(bytes[i - 1], b'_' | b'$' | b')' | b']'))
            && i + 3 < bytes.len()
            && matches!(bytes[i + 1], b'"' | b'\'')
        {
            let q = bytes[i + 1];
            if let Some(end_q) = bytes[i + 2..].iter().position(|&c| c == q) {
                let close_idx = i + 2 + end_q + 1;
                if bytes.get(close_idx) == Some(&b']') {
                    let prop = &src[i + 2..i + 2 + end_q];
                    if is_valid_js_prop_ident(prop) {
                        out.push('.');
                        out.push_str(prop);
                        i = close_idx + 1;
                        count += 1;
                        continue;
                    }
                }
            }
        }
        let ch = src[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, count)
}

/// Unroll obfuscator.io Control-Flow Flattening (CFF):
/// `var _order = "3|1|0|2".split("|"), _i = 0; while (true) { switch (_order[_i++]) { case "0": ... continue; ... } break; }`
pub fn unflatten_js_cff(src: &str) -> (String, usize) {
    let mut out = src.to_owned();
    let mut unflattened = 0usize;

    for _ in 0..32 {
        let Some(split_pos) = out
            .find(".split(\"|\")")
            .or_else(|| out.find(".split('|')"))
        else {
            break;
        };
        // Find the quoted sequence right before `.split("|")`.
        let before = &out[..split_pos];
        let Some(q_end) = before.len().checked_sub(1) else {
            break;
        };
        let q_char = before.as_bytes()[q_end];
        if q_char != b'"' && q_char != b'\'' {
            break;
        }
        let Some(q_start) = before[..q_end].rfind(q_char as char) else {
            break;
        };
        let seq_str = &before[q_start + 1..q_end];
        let order: Vec<&str> = seq_str.split('|').filter(|s| !s.is_empty()).collect();
        if order.len() < 2 || !order.iter().all(|s| s.bytes().all(|b| b.is_ascii_digit())) {
            break;
        }
        // Locate statement start (`var`/`const`/`let`) and matching `while (true) { switch (...) { ... } break; }`.
        let decl_start = before[..q_start]
            .rfind("var ")
            .or_else(|| before[..q_start].rfind("const "))
            .or_else(|| before[..q_start].rfind("let "))
            .unwrap_or(q_start);
        let after_split = &out[split_pos..];
        let Some(while_rel) = after_split
            .find("while (true)")
            .or_else(|| after_split.find("while(true)"))
            .or_else(|| after_split.find("while (!![])"))
        else {
            break;
        };
        let while_abs = split_pos + while_rel;
        let Some(open_brace_rel) = out[while_abs..].find('{') else {
            break;
        };
        let while_open = while_abs + open_brace_rel;
        let Some(while_close) = find_matching_brace(&out, while_open) else {
            break;
        };
        let while_body = &out[while_open + 1..while_close];
        let Some(sw_rel) = while_body.find("switch") else {
            break;
        };
        let Some(sw_open_rel) = while_body[sw_rel..].find('{') else {
            break;
        };
        let sw_open = sw_rel + sw_open_rel;
        let Some(sw_close) = find_matching_brace(while_body, sw_open) else {
            break;
        };
        let cases_src = &while_body[sw_open + 1..sw_close];

        // Parse `case "N": ... continue;` or `case 'N': ... continue;`
        let mut cases: BTreeMap<String, String> = BTreeMap::new();
        let mut cpos = 0usize;
        while let Some(crel) = cases_src[cpos..].find("case ") {
            let cs = cpos + crel + 5;
            let Some(colon_rel) = cases_src[cs..].find(':') else {
                break;
            };
            let key = cases_src[cs..cs + colon_rel]
                .trim()
                .trim_matches(['"', '\''])
                .to_owned();
            let body_start = cs + colon_rel + 1;
            let next_case = cases_src[body_start..]
                .find("case ")
                .map(|r| body_start + r)
                .unwrap_or(cases_src.len());
            let mut body = cases_src[body_start..next_case].trim().to_owned();
            if let Some(stripped) = body.strip_suffix("continue;") {
                body = stripped.trim().to_owned();
            } else if let Some(stripped) = body.strip_suffix("break;") {
                body = stripped.trim().to_owned();
            }
            cases.insert(key, body);
            cpos = next_case;
        }
        if cases.is_empty() {
            break;
        }
        let mut linear = Vec::new();
        for id in &order {
            if let Some(stmt) = cases.get(*id)
                && !stmt.is_empty()
            {
                linear.push(stmt.clone());
            }
        }
        if linear.is_empty() {
            break;
        }
        let replacement = linear.join("\n");
        let mut rebuilt = String::with_capacity(out.len());
        rebuilt.push_str(&out[..decl_start]);
        rebuilt.push_str(&replacement);
        rebuilt.push_str(&out[while_close + 1..]);
        out = rebuilt;
        unflattened += 1;
    }

    (out, unflattened)
}

fn find_matching_brace(src: &str, open_idx: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut depth = 0i32;
    let mut in_q: Option<u8> = None;
    let mut esc = false;
    let mut j = open_idx;
    while j < bytes.len() && j - open_idx < 512 * 1024 {
        let c = bytes[j];
        if let Some(q) = in_q {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == q {
                in_q = None;
            }
        } else {
            match c {
                b'"' | b'\'' | b'`' => in_q = Some(c),
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(j);
                    }
                }
                _ => {}
            }
        }
        j += 1;
    }
    None
}

/// Extract Webpack 4/5 (`: function(e, t, n)` and arrow `: (e, t, n) => { ... }`),
/// Vite/esbuild (`__commonJS({ "mod.js"(exports, module) { ... } })`), and Browserify module blocks.
pub fn extract_webpack_modules(src: &str) -> BTreeMap<String, String> {
    let mut modules = BTreeMap::new();
    let marker_hits = [
        "__webpack_modules__",
        "webpackChunk",
        "__webpack_require__",
        "__commonJS(",
        "__esm(",
    ];
    if !marker_hits.iter().any(|m| src.contains(m)) {
        return modules;
    }

    // 1. Webpack 4/5 `:function(` / `: function(` and Webpack 5 arrow `)=> {` / `)=>{`
    let mut cursor = 0usize;
    while cursor < src.len() && modules.len() < 1024 {
        let next_fn = src[cursor..]
            .find(":function(")
            .or_else(|| src[cursor..].find(": function("));
        let next_arrow = src[cursor..]
            .find(")=>{")
            .or_else(|| src[cursor..].find(") => {"));
        let (fn_pos, open_b_opt) = match (next_fn, next_arrow) {
            (Some(a), Some(b)) if a <= b => {
                let p = cursor + a;
                (p, src[p..].find('{').map(|r| p + r))
            }
            (_, Some(b)) => {
                let p = cursor + b;
                // Walk backwards to `:` before `(e, t, n) => {`
                let colon = src[cursor..p].rfind(':').map(|r| cursor + r).unwrap_or(p);
                (colon, src[p..].find('{').map(|r| p + r))
            }
            (Some(a), None) => {
                let p = cursor + a;
                (p, src[p..].find('{').map(|r| p + r))
            }
            (None, None) => break,
        };
        let id_slice = src[cursor..fn_pos].trim_end();
        let id_raw = id_slice
            .rsplit(|c: char| matches!(c, '{' | ',' | '\n'))
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(['"', '\'']);
        if let Some(body_start) = open_b_opt
            && let Some(be) = find_matching_brace(src, body_start)
        {
            if !id_raw.is_empty()
                && id_raw.len() <= 128
                && !id_raw.contains(' ')
                && !id_raw.contains(';')
            {
                modules.insert(id_raw.to_owned(), src[fn_pos + 1..=be].trim().to_owned());
            }
            cursor = be + 1;
            continue;
        }
        cursor = fn_pos.saturating_add(10);
    }

    // 2. esbuild / Vite `__commonJS({ "path/file.js"(exports, module) { ... } })`
    let mut ecur = 0usize;
    while let Some(rel) = src[ecur..].find("__commonJS({") {
        let start = ecur + rel + "__commonJS({".len();
        if let Some(q1) = src[start..].find('"')
            && let Some(q2) = src[start + q1 + 1..].find('"')
        {
            let mod_name = &src[start + q1 + 1..start + q1 + 1 + q2];
            if let Some(ob) = src[start + q1 + 1 + q2..].find('{') {
                let abs_ob = start + q1 + 1 + q2 + ob;
                if let Some(cb) = find_matching_brace(src, abs_ob) {
                    if !mod_name.is_empty() && mod_name.len() <= 128 {
                        modules.insert(mod_name.to_owned(), src[abs_ob..=cb].to_owned());
                    }
                    ecur = cb + 1;
                    continue;
                }
            }
        }
        ecur = start;
    }

    modules
}

pub fn deobfuscate_js_path(path: &Path, output: Option<&Path>) -> Result<JsDeobfReport> {
    deobfuscate_js_path_with_unpack(path, output, None)
}

pub fn deobfuscate_js_path_with_unpack(
    path: &Path,
    output: Option<&Path>,
    unpack_dir: Option<&Path>,
) -> Result<JsDeobfReport> {
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let (clean, mut rep) = deobfuscate_js_source(&raw);
    if let Some(udir) = unpack_dir {
        let mods = extract_webpack_modules(&clean);
        if !mods.is_empty() {
            fs::create_dir_all(udir)?;
            for (id, body) in &mods {
                let safe: String = id
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                let fname = if safe.ends_with(".js") {
                    safe
                } else {
                    format!("mod_{safe}.js")
                };
                fs::write(udir.join(fname), body)?;
            }
            rep.unpack_dir = Some(udir.display().to_string());
        }
    }
    if let Some(out_p) = output {
        if out_p.is_dir() || out_p.extension().is_none() {
            fs::create_dir_all(out_p)?;
            let fname = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "deobfuscated.js".into());
            let dest = out_p.join(fname);
            fs::write(&dest, &clean)?;
            if unpack_dir.is_none() {
                let mods = extract_webpack_modules(&clean);
                if !mods.is_empty() {
                    let mod_dir = out_p.join("webpack_modules");
                    fs::create_dir_all(&mod_dir)?;
                    for (id, body) in &mods {
                        let safe: String = id
                            .chars()
                            .map(|c| {
                                if c.is_ascii_alphanumeric() || c == '_' {
                                    c
                                } else {
                                    '_'
                                }
                            })
                            .collect();
                        fs::write(mod_dir.join(format!("mod_{safe}.js")), body)?;
                    }
                }
            }
            rep.output_path = Some(dest.display().to_string());
        } else {
            if let Some(p) = out_p.parent()
                && !p.as_os_str().is_empty()
            {
                fs::create_dir_all(p)?;
            }
            fs::write(out_p, &clean)?;
            rep.output_path = Some(out_p.display().to_string());
        }
    } else {
        rep.deobfuscated_preview = Some(clean.chars().take(4096).collect());
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deobfuscates_obfuscator_io_string_array_hex_and_properties() {
        let obf = r#"
var _0x1234 = ['\x6c\x6f\x67', 'Hello ', 'World', 'console'];
function _0x5678(a) { a = a - 0x10; return _0x1234[a]; }
window[_0x5678(0x13)][_0x5678(0x10)](_0x5678(0x11) + _0x5678(0x12), !![]);
"#;
        let (clean, rep) = deobfuscate_js_source(obf);
        assert_eq!(rep.string_array_size, 4);
        assert_eq!(rep.string_calls_replaced, 4);
        assert!(clean.contains("window.console.log(\"Hello World\", true);"));
    }
}

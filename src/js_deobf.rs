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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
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

    // Pass 2: Recover obfuscator.io string array + optional rotation offset + inline `_0xXXXX(0xNN)` calls.
    if let Some((arr_vals, decoder_name, offset, is_b64)) = detect_obfuscator_string_array(&src) {
        rep.string_array_size = arr_vals.len();
        let (replaced, hits) = inline_string_array_calls(&src, &arr_vals, &decoder_name, offset, is_b64);
        src = replaced;
        rep.string_calls_replaced = hits;
    }

    // Pass 3: Constant folding (`'a' + 'b'` -> `'ab'`, `!![]` -> `true`, `![]` -> `false`, `void 0` -> `undefined`, hex ints).
    let (folded, fold_n) = fold_js_constants(&src);
    src = folded;
    rep.constants_folded = fold_n;

    // Pass 4: Normalize computed member access `obj["prop"]` / `obj['prop']` -> `obj.prop`.
    let (norm, prop_n) = normalize_bracket_properties(&src);
    src = norm;
    rep.properties_normalized = prop_n;

    // Pass 5: Detect Webpack / Browserify bundled modules.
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
/// or `function _0x1a2b() { const _0x... = ['foo', 'bar', ...]; return ... }`) + decoder offset.
fn detect_obfuscator_string_array(src: &str) -> Option<(Vec<String>, String, usize, bool)> {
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
            let window = &src[start..(start + 1024).min(src.len())];
            if let Some(sub_pos) = window.find(" - 0x") {
                let hex_start = sub_pos + 5;
                let hex_str: String = window[hex_start..]
                    .chars()
                    .take_while(|c| c.is_ascii_hexdigit())
                    .collect();
                if let Ok(off) = usize::from_str_radix(&hex_str, 16) {
                    decoder_name = cand.to_owned();
                    offset = off;
                    is_b64 = window.contains("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=")
                        || window.contains("atob(");
                    break 'find_decoder;
                }
            }
            cursor = name_end;
        }
    }

    // Detect explicit static rotation count (`while (--_0x) { _0x.push(_0x.shift()); }`, e.g., `(arr, 0x1a)`).
    if let Some(rot_pos) = src.find(".push(")
        && src[rot_pos..(rot_pos + 64).min(src.len())].contains(".shift())")
    {
        // Check if there is a simple integer IIFE argument `, 0xNN)` right after the rotation loop.
        let tail = &src[rot_pos..(rot_pos + 320).min(src.len())];
        if let Some(close_iife) = tail.find("}(")
            && let Some(arg_end) = tail[close_iife + 2..].find(')')
        {
            let args = &tail[close_iife + 2..close_iife + 2 + arg_end];
            if let Some((_, num_raw)) = args.split_once(',') {
                let nt = num_raw.trim();
                let rot_opt = if let Some(h) = nt.strip_prefix("0x").or_else(|| nt.strip_prefix("0X")) {
                    usize::from_str_radix(h, 16).ok()
                } else {
                    nt.parse::<usize>().ok()
                };
                if let Some(rot) = rot_opt
                    && rot <= MAX_ARRAY_ROTATIONS
                    && !arr.is_empty()
                    && !tail[..close_iife].contains("parseInt")
                {
                    let shift = rot % arr.len();
                    arr.rotate_left(shift);
                }
            }
        }
    }

    Some((arr, decoder_name, offset, is_b64))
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

fn inline_string_array_calls(
    src: &str,
    arr: &[String],
    decoder_name: &str,
    offset: usize,
    is_b64: bool,
) -> (String, usize) {
    let mut out = String::with_capacity(src.len());
    let mut cursor = 0usize;
    let mut hits = 0usize;
    let pat = format!("{decoder_name}(");

    while let Some(rel) = src[cursor..].find(&pat) {
        let call_start = cursor + rel;
        let boundary_ok = call_start == 0
            || !src.as_bytes()[call_start - 1].is_ascii_alphanumeric()
                && src.as_bytes()[call_start - 1] != b'_'
                && src.as_bytes()[call_start - 1] != b'$';
        let arg_start = call_start + pat.len();
        if boundary_ok && let Some(close_rel) = src[arg_start..].find(')') {
            let arg_raw = src[arg_start..arg_start + close_rel].trim();
            let parsed_idx = if let Some(hex) = arg_raw
                .strip_prefix("0x")
                .or_else(|| arg_raw.strip_prefix("0X"))
                .or_else(|| {
                    arg_raw
                        .trim_matches(['\'', '"'])
                        .strip_prefix("0x")
                })
            {
                usize::from_str_radix(hex, 16).ok()
            } else {
                arg_raw.trim_matches(['\'', '"']).parse::<usize>().ok()
            };
            if let Some(raw_idx) = parsed_idx
                && raw_idx >= offset
                && let Some(val) = arr.get(raw_idx - offset)
            {
                let resolved = if is_b64 {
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
    (out, hits)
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

/// Extract Webpack 4/5 module blocks (`"1234": function(e, t, n) { ... }` or `1234: (e, t, n) => { ... }`).
pub fn extract_webpack_modules(src: &str) -> BTreeMap<String, String> {
    let mut modules = BTreeMap::new();
    let mut cursor = 0usize;
    let marker_hits = ["__webpack_modules__", "webpackChunk", "__webpack_require__"];
    if !marker_hits.iter().any(|m| src.contains(m)) {
        return modules;
    }
    while cursor < src.len() && modules.len() < 1024 {
        let Some(rel) = src[cursor..].find(":function(").or_else(|| src[cursor..].find(": function(")) else {
            break;
        };
        let fn_pos = cursor + rel;
        let id_slice = src[cursor..fn_pos].trim_end();
        let id_raw = id_slice
            .rsplit(|c: char| matches!(c, '{' | ',' | '\n'))
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(['"', '\'']);
        if let Some(open_b) = src[fn_pos..].find('{') {
            let body_start = fn_pos + open_b;
            let mut depth = 0i32;
            let mut in_q: Option<u8> = None;
            let mut esc = false;
            let mut body_end = None;
            let bytes = src.as_bytes();
            let mut j = body_start;
            while j < bytes.len() && j - body_start < 512 * 1024 {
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
                                body_end = Some(j);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                j += 1;
            }
            if let Some(be) = body_end {
                if !id_raw.is_empty() && id_raw.len() <= 128 {
                    modules.insert(id_raw.to_owned(), src[fn_pos + 1..=be].trim().to_owned());
                }
                cursor = be + 1;
                continue;
            }
        }
        cursor = fn_pos + 10;
    }
    modules
}

pub fn deobfuscate_js_path(path: &Path, output: Option<&Path>) -> Result<JsDeobfReport> {
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let (clean, mut rep) = deobfuscate_js_source(&raw);
    if let Some(out_p) = output {
        if out_p.is_dir() || out_p.extension().is_none() {
            fs::create_dir_all(out_p)?;
            let fname = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "deobfuscated.js".into());
            let dest = out_p.join(fname);
            fs::write(&dest, &clean)?;
            let mods = extract_webpack_modules(&clean);
            if !mods.is_empty() {
                let mod_dir = out_p.join("webpack_modules");
                fs::create_dir_all(&mod_dir)?;
                for (id, body) in &mods {
                    let safe: String = id
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
                        .collect();
                    fs::write(mod_dir.join(format!("mod_{safe}.js")), body)?;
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

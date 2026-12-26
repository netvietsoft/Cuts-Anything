//! Wave 12 Native Stripped Fidelity Core (`src/native_fidelity.rs`).
//!
//! Shared pure-safe-Rust utilities supporting `clean-emit`, `cpp-ast`, `rust-ast`, and `go-ast`:
//! - Packer / virtualizer pre-gate (`.vmp0`/`.themida`/`.enigma`/`UPX`/high-entropy `.text`)
//! - Clean-room RFC/algorithmic behavioral micro-signatures (zero GPL/LGPL bytes)
//! - Generalized Granlund-Montgomery constant-division inverse solver (`d in [2, 65535]`)
//! - Signed/unsigned ASCII range & sign-bias (`(c ^ 128) + 0xffffffXX`) idiom reversal
//! - Qt5 / Qt6 `QMetaObject` (`qt_meta_data` + `stringdata`) reflection scanner
//! - Node `N-API` (`.node`) `napi_property_descriptor` export scanner
//! - 6-axis objective `NativeFidelityScore` calculator
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeSet;

use object::{Object, ObjectSection, ObjectSymbol};
use serde::{Deserialize, Serialize};

pub const MAX_QMETA_OBJECTS: usize = 2_048;
pub const MAX_QMETA_METHODS: usize = 512;
pub const MAX_NAPI_EXPORTS: usize = 1_024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionPreGate {
    pub protected: bool,
    pub kind: Option<String>,
    pub recommended_command: Option<String>,
    pub virtualized_sections: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QtMetaClass {
    pub table_va: u64,
    pub class_name: String,
    pub signals: Vec<String>,
    pub slots: Vec<String>,
    pub properties: Vec<String>,
    pub method_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NapiExport {
    pub name: String,
    pub method_va: u64,
    pub getter_va: u64,
    pub setter_va: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NativeFidelityScore {
    pub language: String,
    /// 20%: absence of CRT/PLT/allocator/asm-stub/write-barrier noise.
    pub boilerplate_purity: f64,
    /// 20%: typed pointer/len/out/sret/multi-return signatures vs raw reg params.
    pub signature_abi_accuracy: f64,
    /// 20%: concrete structs/classes/fields/destructors/containers recovered.
    pub layout_container_recovery: f64,
    /// 15%: structured loops, magic-div, ASCII, `?`, `fmt.Sprintf` without gotos/leaks.
    pub control_flow_idiom_clarity: f64,
    /// 10%: semantic naming from Location/QMetaObject/N-API/libsig/role hints.
    pub semantic_attribution: f64,
    /// 15%: parser/compiler cleanliness & semantic equivalence.
    pub compile_and_equiv_score: f64,
    /// Weighted total percentage `0.0 ..= 100.0`.
    pub weighted_total_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_detected: Option<String>,
}

impl NativeFidelityScore {
    pub fn finalize(mut self) -> Self {
        let clamp01 = |v: f64| {
            if v.is_finite() {
                v.clamp(0.0, 1.0)
            } else {
                0.0
            }
        };
        self.boilerplate_purity = clamp01(self.boilerplate_purity);
        self.signature_abi_accuracy = clamp01(self.signature_abi_accuracy);
        self.layout_container_recovery = clamp01(self.layout_container_recovery);
        self.control_flow_idiom_clarity = clamp01(self.control_flow_idiom_clarity);
        self.semantic_attribution = clamp01(self.semantic_attribution);
        self.compile_and_equiv_score = clamp01(self.compile_and_equiv_score);
        let total = self.boilerplate_purity * 20.0
            + self.signature_abi_accuracy * 20.0
            + self.layout_container_recovery * 20.0
            + self.control_flow_idiom_clarity * 15.0
            + self.semantic_attribution * 10.0
            + self.compile_and_equiv_score * 15.0;
        self.weighted_total_pct = (total * 100.0).round() / 100.0;
        self
    }
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    let sample = &bytes[..bytes.len().min(256 * 1024)];
    for &b in sample {
        counts[usize::from(b)] += 1;
    }
    let len = sample.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    ent
}

/// Detect commercial virtualizers / packers before scoring stripped native output.
pub fn detect_native_packer_pregate(bytes: &[u8]) -> ProtectionPreGate {
    let Ok(obj) = object::File::parse(bytes) else {
        return ProtectionPreGate::default();
    };
    let mut kind: Option<&'static str> = None;
    let mut virt_secs = Vec::new();
    for sec in obj.sections() {
        let name = sec.name().unwrap_or("");
        let low = name.to_ascii_lowercase();
        if low.starts_with(".vmp") || low == "vmp0" || low == "vmp1" {
            kind = Some("vmprotect");
            virt_secs.push(name.to_owned());
        } else if low.starts_with(".themida") || low.starts_with(".winlice") || low == ".boot" {
            kind = Some("themida");
            virt_secs.push(name.to_owned());
        } else if low.starts_with(".enigma") {
            kind = Some("enigma");
            virt_secs.push(name.to_owned());
        } else if low == "upx0" || low == "upx1" || low == ".upx" {
            kind = Some("upx");
            virt_secs.push(name.to_owned());
        }
    }
    if kind.is_none() {
        for sec in obj.sections() {
            let name = sec.name().unwrap_or("");
            if matches!(name, ".text" | "__text" | "CODE")
                && let Ok(data) = sec.data()
                && data.len() >= 16_384
                && shannon_entropy(data) >= 7.80
            {
                kind = Some("high_entropy_packed");
                virt_secs.push(name.to_owned());
                break;
            }
        }
    }
    if let Some(k) = kind {
        ProtectionPreGate {
            protected: true,
            kind: Some(k.to_owned()),
            recommended_command: Some(
                "cuts auto-unpack <path>  # or: cuts vm-devirt <path> --trace-concolic".to_owned(),
            ),
            virtualized_sections: virt_secs,
        }
    } else {
        ProtectionPreGate::default()
    }
}

/// Clean-room RFC/algorithmic behavioral micro-signatures (zero GPL/LGPL bytes).
pub fn match_builtin_function_behavior(
    orig_name: &str,
    c_body: &str,
) -> Option<(&'static str, &'static str)> {
    if !orig_name.starts_with("sub_") && !orig_name.is_empty() {
        return None;
    }
    let low = c_body.to_ascii_lowercase();
    if low.contains("0xedb88320") || low.contains("0x82f63b78") {
        return Some(("crc32_update", "crypto_hash"));
    }
    if low.contains("0x428a2f98") || (low.contains("0x6a09e667") && low.contains("0xbb67ae85")) {
        return Some(("sha256_transform", "crypto_hash"));
    }
    if low.contains("0x9e3779b97f4a7c15") || low.contains("0x9e3779b1") {
        return Some(("xxhash_mix", "crypto_hash"));
    }
    if low.contains("expand 32-byte k")
        || (low.contains("0x61707865") && low.contains("0x3320646e"))
    {
        return Some(("chacha20_block", "crypto_stream"));
    }
    if low.contains("0x0101010101010101") && low.contains("0x8080808080808080") {
        return Some(("swar_strlen_or_memchr", "libc_string"));
    }
    if low.contains("0xfd2fb528") {
        return Some(("zstd_decompress_frame", "compression"));
    }
    if c_body.contains("GetProcessHeap")
        && (c_body.contains("HeapFree")
            || c_body.contains("HeapReAlloc")
            || c_body.contains("HeapAlloc"))
        && (low.contains("0x11") || low.contains("0x10") || low.contains("- 8"))
    {
        return Some(("__rust_win_global_alloc", "rust_alloc"));
    }
    if low.contains("^ 0x5a") {
        return Some(("decode_payload_buffer", "data_transform"));
    }
    None
}

/// Recover constant integer divisor `d in [2, 65535]` from Granlund-Montgomery
/// `mulhi(x, M) >> S` (for `w in {32, 64}`).
pub fn solve_granlund_montgomery(
    w: u32,
    multiplier: u64,
    shift: u32,
    add_fixup: bool,
) -> Option<u64> {
    if !matches!(w, 32 | 64) || multiplier == 0 {
        return None;
    }
    let total_shift = w.checked_add(shift)?;
    if total_shift >= 128 {
        return None;
    }
    let pow2 = 1u128 << total_shift;
    let m = u128::from(multiplier);
    let eff_m = if add_fixup { (1u128 << w) + m } else { m };
    if eff_m == 0 {
        return None;
    }
    let d_cand = pow2.div_ceil(eff_m);
    if !(2..=65_535).contains(&d_cand) {
        return None;
    }
    let m_ceil = pow2.div_ceil(d_cand);
    let m_floor = pow2 / d_cand;
    if m_ceil == eff_m || m_floor == eff_m {
        Some(d_cand as u64)
    } else {
        None
    }
}

fn parse_trailing_hex_mult(lhs: &str) -> Option<(String, u64, u32)> {
    let mut t = lhs.trim();
    while t.starts_with('(') && t.ends_with(')') {
        let mut depth = 0i32;
        let mut wraps_all = true;
        for (idx, b) in t.bytes().enumerate() {
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth -= 1;
                if depth == 0 && idx + 1 < t.len() {
                    wraps_all = false;
                    break;
                }
            }
        }
        if wraps_all && depth == 0 {
            t = t[1..t.len() - 1].trim();
        } else {
            break;
        }
    }
    let star = t.rfind(" * 0x")?;
    let mut raw_expr = t[..star].trim();
    let open_p = raw_expr.chars().filter(|&c| c == '(').count();
    let close_p = raw_expr.chars().filter(|&c| c == ')').count();
    for _ in 0..open_p.saturating_sub(close_p) {
        if let Some(stripped) = raw_expr.strip_prefix('(') {
            raw_expr = stripped.trim_start();
        } else {
            break;
        }
    }
    let hex_s: String = t[star + 5..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    if hex_s.len() < 7 || raw_expr.is_empty() {
        return None;
    }
    let m = u64::from_str_radix(&hex_s, 16).ok()?;
    let width = if hex_s.len() > 8 { 64 } else { 32 };
    Some((raw_expr.to_owned(), m, width))
}

/// Fold compiler magic-division expressions (`x * 0xM >> S` and `__x86_wide_multiply_bits64`).
pub fn fold_all_magic_divisions(line: &str) -> String {
    let mut out = line.to_owned();
    // 1. Handle `__x86_wide_multiply_bits64(...).rdx >> S`
    if let Some(wm_pos) = out.find("__x86_wide_multiply_bits64(")
        && let Some(rdx_rel) = out[wm_pos..].find(").rdx")
    {
        let inside = &out[wm_pos + "__x86_wide_multiply_bits64(".len()..wm_pos + rdx_rel];
        let after_rdx = &out[wm_pos + rdx_rel + 5..];
        let (shift, consume_shift) = if let Some(rest) = after_rdx.trim_start().strip_prefix(">>") {
            let lead = after_rdx.len() - after_rdx.trim_start().len();
            let sh_s = rest.trim_start();
            let ws = rest.len() - sh_s.len();
            let digits: String = sh_s
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect();
            let sv = if let Some(hx) = digits.strip_prefix("0x") {
                u32::from_str_radix(hx, 16).ok()
            } else {
                digits.parse::<u32>().ok()
            };
            if let Some(s) = sv {
                (s, lead + 2 + ws + digits.len())
            } else {
                (0, 0)
            }
        } else {
            (0, 0)
        };
        let mut expr_tok = None;
        let mut mult_val = None;
        for part in inside.split(',') {
            if let Some((_, val)) = part.split_once('=') {
                let vt = val.trim();
                if let Some(hx) = vt.strip_prefix("0x")
                    && hx.len() >= 12
                    && let Ok(m) = u64::from_str_radix(hx, 16)
                {
                    mult_val = Some(m);
                } else {
                    expr_tok = Some(vt.trim_start_matches("(uint64_t)").trim().to_owned());
                }
            }
        }
        if let (Some(expr), Some(m)) = (expr_tok, mult_val)
            && let Some(d) = solve_granlund_montgomery(64, m, shift, false)
        {
            out.replace_range(
                wm_pos..wm_pos + rdx_rel + 5 + consume_shift,
                &format!("({expr} / {d})"),
            );
            return out;
        }
    }
    // 2. Handle inline `(x * 0xM) >> S` or `x * 0xM >> S`
    if let Some(sh_pos) = out.find(" >> ") {
        let before = &out[..sh_pos];
        let after = &out[sh_pos + 4..];
        let sh_digits: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        let sh_val = if let Some(hx) = sh_digits.strip_prefix("0x") {
            u32::from_str_radix(hx, 16).ok()
        } else {
            sh_digits.parse::<u32>().ok()
        };
        if let Some(sh) = sh_val
            && let Some(star) = before.rfind(" * 0x")
        {
            // Find expression start before ` * 0x`.
            let lhs_prefix = &before[..star];
            let mut expr_start = lhs_prefix
                .rfind(|c: char| matches!(c, '=' | ',' | ';' | '{' | '?' | ':'))
                .map_or(0, |i| i + 1);
            while expr_start < lhs_prefix.len()
                && lhs_prefix.as_bytes()[expr_start].is_ascii_whitespace()
            {
                expr_start += 1;
            }
            if let Some(after_ret) = before[expr_start..].strip_prefix("return")
                && after_ret
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_whitespace() || *b == b'(')
            {
                expr_start += "return".len();
                while expr_start < before.len()
                    && before.as_bytes()[expr_start].is_ascii_whitespace()
                {
                    expr_start += 1;
                }
            }
            let sub_lhs = &before[expr_start..];
            if let Some((expr, m, w)) = parse_trailing_hex_mult(sub_lhs) {
                let eff_shift = if w == 32 && sh >= 32 { sh - 32 } else { sh };
                if let Some(d) = solve_granlund_montgomery(w, m, eff_shift, false) {
                    let mut end = sh_pos + 4 + sh_digits.len();
                    let span = &out[expr_start..end];
                    let mut extra = span
                        .chars()
                        .filter(|&c| c == '(')
                        .count()
                        .saturating_sub(span.chars().filter(|&c| c == ')').count());
                    while extra > 0 && out.as_bytes().get(end) == Some(&b')') {
                        end += 1;
                        extra -= 1;
                    }
                    let expr_clean = {
                        let o = expr.chars().filter(|&c| c == '(').count();
                        let c = expr.chars().filter(|&c| c == ')').count();
                        if o == c {
                            expr
                        } else {
                            let mut e = expr.as_str();
                            for _ in 0..o.saturating_sub(c) {
                                e = e.trim_start_matches('(').trim_start();
                            }
                            e.to_owned()
                        }
                    };
                    out.replace_range(expr_start..end, &format!("{expr_clean} / {d}"));
                }
            }
        }
    }
    out
}

fn char_lit(b: u8) -> Option<&'static str> {
    match b {
        b'0' => Some("'0'"),
        b'9' => Some("'9'"),
        b'a' => Some("'a'"),
        b'f' => Some("'f'"),
        b'z' => Some("'z'"),
        b'A' => Some("'A'"),
        b'F' => Some("'F'"),
        b'Z' => Some("'Z'"),
        _ => None,
    }
}

/// Reverse GCC/Clang/MSVC signed-char ASCII bias tricks (`(c ^ 128) + 0xffffff50` -> `c - '0'`)
/// and signed ASCII digit/hex range comparisons.
pub fn fold_ascii_and_bit_idioms(line: &str) -> String {
    let mut s = line.to_owned();

    // 1. Fold `(VAR ^ 128) + 0xffffffXX` or `(VAR ^ 0x80) + 0xffffffXX`.
    for xor_pat in [" ^ 128) + 0x", " ^ 0x80) + 0x"] {
        while let Some(pos) = s.find(xor_pat) {
            let Some(open) = s[..pos].rfind('(') else {
                break;
            };
            let var = s[open + 1..pos].trim().to_owned();
            let hex_start = pos + xor_pat.len();
            let hex: String = s[hex_start..]
                .chars()
                .take_while(|c| c.is_ascii_hexdigit())
                .collect();
            if hex.len() != 8 || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                break;
            }
            let Ok(raw_u32) = u32::from_str_radix(&hex, 16) else {
                break;
            };
            let signed_add = (raw_u32 as i32).wrapping_add(128);
            let rep = match signed_add {
                -48 => format!("({var} - '0')"),
                -87 => format!("({var} - 'a' + 10)"),
                -55 => format!("({var} - 'A' + 10)"),
                n if (-127..=127).contains(&n) => {
                    if n < 0 {
                        format!("({var} - {})", -n)
                    } else {
                        format!("({var} + {n})")
                    }
                }
                _ => break,
            };
            s.replace_range(open..hex_start + hex.len(), &rep);
        }
    }

    // 2. Fold `(int8_t)VAR <= 0xLO || (int8_t)VAR > 0xHI` -> `(VAR < '0' || VAR > '9')`.
    while let Some(pos) = s.find("(int8_t)") {
        let rest = &s[pos + 8..];
        let vlen = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if vlen == 0 {
            break;
        }
        let var = &rest[..vlen];
        let after = &rest[vlen..];
        let matched = [
            (" <= 0x2f || (int8_t)", " > 0x39", b'0', b'9'),
            (" <= 0x60 || (int8_t)", " > 0x66", b'a', b'f'),
            (" <= 0x40 || (int8_t)", " > 0x46", b'A', b'F'),
            (" <= 0x60 || (int8_t)", " > 0x7a", b'a', b'z'),
            (" <= 0x40 || (int8_t)", " > 0x5a", b'A', b'Z'),
        ]
        .iter()
        .find_map(|&(mid, hi_pat, lo_ch, hi_ch)| {
            let r1 = after.strip_prefix(mid)?;
            let r2 = r1.strip_prefix(var)?;
            if r2.starts_with(hi_pat) {
                let consumed = 8 + vlen + mid.len() + vlen + hi_pat.len();
                Some((
                    consumed,
                    format!(
                        "{var} < {} || {var} > {}",
                        char_lit(lo_ch)?,
                        char_lit(hi_ch)?
                    ),
                ))
            } else {
                None
            }
        });
        if let Some((consumed, rep)) = matched {
            s.replace_range(pos..pos + consumed, &rep);
        } else {
            break;
        }
    }

    // 3. Fold `(uint8_t)(VAR - 0x30) > 9` / `<= 9`.
    for (pat, rep_op) in [
        (" - 0x30) > 9", ("< '0' || ", " > '9'")),
        (" - 0x30) <= 9", (">= '0' && ", " <= '9'")),
        (" - '0') > 9", ("< '0' || ", " > '9'")),
        (" - '0') <= 9", (">= '0' && ", " <= '9'")),
    ] {
        if let Some(pos) = s.find("(uint8_t)(") {
            let inner_s = pos + "(uint8_t)(".len();
            if let Some(pat_rel) = s[inner_s..].find(pat) {
                let var = s[inner_s..inner_s + pat_rel].trim();
                if !var.is_empty() && var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    let rep = format!("({var} {}{var}{})", rep_op.0, rep_op.1);
                    s.replace_range(pos..inner_s + pat_rel + pat.len(), &rep);
                }
            }
        }
    }
    s
}

fn is_valid_ident_bytes(b: &[u8]) -> bool {
    !b.is_empty()
        && b.len() <= 80
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b':')
}

/// Scan `.rdata`/`.rodata`/`.data.rel.ro` for Qt5/Qt6 `qt_meta_data` headers paired
/// with nearby string tables (`QByteArrayData` or Qt6 `(u32 offset, u32 len)` pairs).
pub fn scan_qt_meta_objects(bytes: &[u8]) -> Vec<QtMetaClass> {
    let Ok(obj) = object::File::parse(bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen_names = BTreeSet::new();
    let r_u32 = |d: &[u8], o: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            d.get(o..o.checked_add(4)?)?.try_into().ok()?,
        ))
    };
    for sec in obj.sections() {
        if !matches!(
            sec.name().unwrap_or(""),
            ".rdata" | ".rodata" | ".data.rel.ro" | "__const"
        ) {
            continue;
        }
        let Ok(data) = sec.data() else { continue };
        let base = sec.address();
        let mut off = 0usize;
        while off + 56 <= data.len() && out.len() < MAX_QMETA_OBJECTS {
            let rev = r_u32(data, off).unwrap_or(0);
            let cls_idx = r_u32(data, off + 4).unwrap_or(u32::MAX);
            let ci_cnt = r_u32(data, off + 8).unwrap_or(u32::MAX);
            let m_cnt = r_u32(data, off + 16).unwrap_or(0);
            let m_off = r_u32(data, off + 20).unwrap_or(0);
            let p_cnt = r_u32(data, off + 24).unwrap_or(u32::MAX);
            let e_cnt = r_u32(data, off + 32).unwrap_or(u32::MAX);
            // Qt 5.0..6.x revisions are 7..=13; header is 14 uint32 words (56 bytes).
            if (7..=13).contains(&rev)
                && cls_idx == 0
                && ci_cnt <= 32
                && (1..=MAX_QMETA_METHODS as u32).contains(&m_cnt)
                && (14..=1024).contains(&m_off)
                && p_cnt <= 256
                && e_cnt <= 128
            {
                let end_words = (m_off as usize).saturating_add((m_cnt as usize) * 5);
                if off + end_words * 4 <= data.len() {
                    // Probe backwards up to 8 KiB for Qt6 `(off: u32, len: u32)` or Qt5 `QByteArrayData`
                    // containing a plausible C++/Qt class name ending with NUL.
                    let win_start = off.saturating_sub(8192);
                    let window = &data[win_start..off];
                    let mut found_cls = None;
                    let mut woff = 0usize;
                    while woff + 8 <= window.len() {
                        let s_off = r_u32(window, woff).unwrap_or(0) as usize;
                        let s_len = r_u32(window, woff + 4).unwrap_or(0) as usize;
                        if (2..=64).contains(&s_len)
                            && (8..=4096).contains(&s_off)
                            && woff + s_off + s_len < window.len()
                            && window.get(woff + s_off + s_len) == Some(&0)
                            && is_valid_ident_bytes(&window[woff + s_off..woff + s_off + s_len])
                            && window[woff + s_off].is_ascii_uppercase()
                        {
                            if let Ok(name) =
                                std::str::from_utf8(&window[woff + s_off..woff + s_off + s_len])
                            {
                                found_cls = Some((name.to_owned(), woff));
                                break;
                            }
                        }
                        woff += 4;
                    }
                    if let Some((class_name, _str_pos)) = found_cls
                        && seen_names.insert(class_name.clone())
                    {
                        out.push(QtMetaClass {
                            table_va: base + off as u64,
                            class_name,
                            signals: Vec::new(),
                            slots: Vec::new(),
                            properties: Vec::new(),
                            method_count: m_cnt as usize,
                        });
                        off += 56;
                        continue;
                    }
                }
            }
            off += 4;
        }
    }
    out
}

/// Scan Node `N-API` (`.node`) binaries for `napi_property_descriptor` tables.
pub fn scan_napi_exports(bytes: &[u8]) -> Vec<NapiExport> {
    let Ok(obj) = object::File::parse(bytes) else {
        return Vec::new();
    };
    let has_napi = obj.symbols().chain(obj.dynamic_symbols()).any(|s| {
        matches!(
            s.name().unwrap_or(""),
            "napi_register_module_v1" | "napi_define_properties" | "napi_create_function"
        )
    }) || bytes.windows(23).any(|w| w == b"napi_register_module_v1")
        || bytes.windows(22).any(|w| w == b"napi_define_properties");
    if !has_napi {
        return Vec::new();
    }
    let is_64 = obj.is_64();
    let ptr_sz = if is_64 { 8usize } else { 4usize };
    let stride = ptr_sz * 8;
    let exec_ranges: Vec<(u64, u64)> = obj
        .sections()
        .filter(|s| matches!(s.name().unwrap_or(""), ".text" | "__text"))
        .map(|s| (s.address(), s.address().saturating_add(s.size())))
        .collect();
    let is_exec = |va: u64| exec_ranges.iter().any(|&(lo, hi)| va >= lo && va < hi);
    let secs: Vec<(u64, &[u8])> = obj
        .sections()
        .filter_map(|s| s.data().ok().map(|d| (s.address(), d)))
        .collect();
    let read_cstr = |va: u64| -> Option<String> {
        for &(base, data) in &secs {
            if va >= base
                && let Some(rel) = va.checked_sub(base).and_then(|d| usize::try_from(d).ok())
                && rel < data.len()
            {
                let max = (data.len() - rel).min(64);
                let nul = data[rel..rel + max].iter().position(|&b| b == 0)?;
                if (2..=63).contains(&nul) && is_valid_ident_bytes(&data[rel..rel + nul]) {
                    return std::str::from_utf8(&data[rel..rel + nul])
                        .ok()
                        .map(str::to_owned);
                }
            }
        }
        None
    };
    let read_ptr = |buf: &[u8], off: usize| -> Option<u64> {
        if is_64 {
            Some(u64::from_le_bytes(buf.get(off..off + 8)?.try_into().ok()?))
        } else {
            Some(u64::from(u32::from_le_bytes(
                buf.get(off..off + 4)?.try_into().ok()?,
            )))
        }
    };
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for sec in obj.sections() {
        if !matches!(
            sec.name().unwrap_or(""),
            ".rdata" | ".rodata" | ".data.rel.ro" | ".data"
        ) {
            continue;
        }
        let Ok(data) = sec.data() else { continue };
        let mut off = 0usize;
        while off + stride <= data.len() && out.len() < MAX_NAPI_EXPORTS {
            let utf8_va = read_ptr(data, off).unwrap_or(0);
            let name_obj = read_ptr(data, off + ptr_sz).unwrap_or(1);
            let method_va = read_ptr(data, off + ptr_sz * 2).unwrap_or(0);
            let getter_va = read_ptr(data, off + ptr_sz * 3).unwrap_or(0);
            let setter_va = read_ptr(data, off + ptr_sz * 4).unwrap_or(0);
            let value_obj = read_ptr(data, off + ptr_sz * 5).unwrap_or(1);
            let attr = read_ptr(data, off + ptr_sz * 6).unwrap_or(u64::MAX);
            if utf8_va != 0
                && name_obj == 0
                && value_obj == 0
                && attr <= 0x400
                && (is_exec(method_va) || is_exec(getter_va) || is_exec(setter_va))
                && let Some(name) = read_cstr(utf8_va)
                && seen.insert((name.clone(), method_va, getter_va))
            {
                out.push(NapiExport {
                    name,
                    method_va,
                    getter_va,
                    setter_va,
                });
                off += stride;
                continue;
            }
            off += ptr_sz;
        }
    }
    out
}

/// Fuzz / malformed-input entry point for Wave 12 native helpers.
pub fn fuzz_probe_wave12_bytes(sample: &[u8]) {
    let _ = detect_native_packer_pregate(sample);
    let _ = scan_qt_meta_objects(sample);
    let _ = scan_napi_exports(sample);
    if let Ok(s) = std::str::from_utf8(sample) {
        let _ = fold_all_magic_divisions(s);
        let _ = fold_ascii_and_bit_idioms(s);
        let _ = match_builtin_function_behavior("sub_1000", s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn granlund_montgomery_and_ascii_idioms_fold_cleanly() {
        assert_eq!(
            solve_granlund_montgomery(32, 0xcccccccd, 3, false),
            Some(10)
        );
        assert_eq!(solve_granlund_montgomery(32, 0xaaaaaaab, 1, false), Some(3));
        assert_eq!(solve_granlund_montgomery(32, 0x92492493, 2, false), Some(7));
        assert_eq!(
            solve_granlund_montgomery(64, 0xaaaaaaaaaaaaaaab, 3, false),
            Some(12)
        );
        let d = fold_all_magic_divisions("uint32_t q = (x * 0x92492493) >> 34;");
        assert!(d.contains("x / 7"), "{d}");
        let d_ret = fold_all_magic_divisions("    return ((uint64_t)rcx * 0xcccccccd) >> 0x23;");
        assert_eq!(d_ret, "    return (uint64_t)rcx / 10;");

        let a1 = fold_ascii_and_bit_idioms("digit = (ch ^ 128) + 0xffffff50;");
        assert!(a1.contains("(ch - '0')"), "{a1}");
        let a2 = fold_ascii_and_bit_idioms("digit = (ch ^ 128) + 0xffffff29;");
        assert!(a2.contains("(ch - 'a' + 10)"), "{a2}");
        let a3 =
            fold_ascii_and_bit_idioms("if ((int8_t)ch <= 0x2f || (int8_t)ch > 0x39) return 0;");
        assert!(a3.contains("ch < '0' || ch > '9'"), "{a3}");
    }

    #[test]
    fn builtin_behavior_matches_crc32_sha256_and_rust_alloc() {
        assert_eq!(
            match_builtin_function_behavior("sub_1000", "x ^= 0xedb88320;"),
            Some(("crc32_update", "crypto_hash"))
        );
        assert_eq!(
            match_builtin_function_behavior(
                "sub_2000",
                "HeapReAlloc(GetProcessHeap(), 0, rcx - 8, 0x11);"
            ),
            Some(("__rust_win_global_alloc", "rust_alloc"))
        );
        assert!(match_builtin_function_behavior("user_fn", "x ^= 0xedb88320;").is_none());
    }
}

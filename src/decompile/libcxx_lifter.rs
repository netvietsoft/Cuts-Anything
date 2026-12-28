//! Android NDK `libc++` (`std::__ndk1`) Container & RAII Lifter (Wave 9.3).
//!
//! Lifts compiler-inlined 64-bit little-endian `libc++` patterns into clean,
//! idiomatic C++17:
//!   - `std::string` SSO (`(tag & 1) ? long_ptr : short_buf`, RAII destructor
//!     `if ((tag & 1) != 0) _ZdlPv(ptr)` removal, `.c_str()`, `.size()`, `.empty()`).
//!   - Inline packed ASCII comparisons (`*(uint32_t*)p == 0x65646f6d` ->
//!     `std::memcmp(p, "mode", 4) == 0`).
//!   - `std::vector<T>` 3-pointer `{begin, end, end_cap}` operations
//!     (`(end - begin) >> shift` -> `.size()`, length-error overflow check,
//!     `operator new` / `operator delete` cleanup).
//!   - `std::shared_ptr<T>` (`std::__shared_weak_count` atomic refcount
//!     decrement + `__release_weak` RAII collapse).
//!   - `std::__tree` (`std::map` / `std::set`) iterator stepping (`__tree_next_iter`).
//!   - Normalizes verbose `std::__ndk1::basic_string<char, ...>` -> `std::string`,
//!     `std::__ndk1::vector<T, std::__ndk1::allocator<T>>` -> `std::vector<T>`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LibcxxLiftStats {
    pub sso_dtors_removed: usize,
    pub inline_ascii_lifted: usize,
    pub shared_ptr_lifted: usize,
    pub vector_idioms_lifted: usize,
    pub stl_types_normalized: usize,
}

/// Normalize verbose `std::__ndk1::...` and `std::__1::...` STL type spellings
/// into clean standard C++17 spellings (`std::string`, `std::vector<T>`, etc.).
pub fn normalize_stl_type_names(source: &str, stats: &mut LibcxxLiftStats) -> String {
    let mut out = source.to_owned();
    for ns in ["std::__ndk1::", "std::__1::", "std::__cxx11::"] {
        if out.contains(ns) {
            stats.stl_types_normalized += out.matches(ns).count();
            out = out.replace(ns, "std::");
        }
    }
    // Collapse `std::basic_string<char, std::char_traits<char>, std::allocator<char> >` -> `std::string`
    for pat in [
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char>>",
        "std::basic_string<char,std::char_traits<char>,std::allocator<char>>",
    ] {
        if out.contains(pat) {
            stats.stl_types_normalized += out.matches(pat).count();
            out = out.replace(pat, "std::string");
        }
    }
    for pat in [
        "std::basic_string_view<char, std::char_traits<char> >",
        "std::basic_string_view<char, std::char_traits<char>>",
    ] {
        if out.contains(pat) {
            stats.stl_types_normalized += out.matches(pat).count();
            out = out.replace(pat, "std::string_view");
        }
    }
    // Collapse single-level `, std::allocator<T> >` inside `std::vector<T, std::allocator<T> >`.
    out = collapse_vector_allocator(&out, stats);
    // Replace mangled C++ runtime allocator/deallocator symbols with clean operators/helpers.
    for (mangled, clean) in [
        ("_Znwm(", "operator new("),
        ("_Znam(", "operator new[]("),
        ("_ZdlPv(", "operator delete("),
        ("_ZdaPv(", "operator delete[]("),
        ("__cxa_pure_virtual()", "cuts::pure_virtual_trap()"),
    ] {
        if out.contains(mangled) {
            stats.vector_idioms_lifted += out.matches(mangled).count();
            out = out.replace(mangled, clean);
        }
    }
    out
}

fn collapse_vector_allocator(src: &str, stats: &mut LibcxxLiftStats) -> String {
    let mut out = src.to_owned();
    for _ in 0..4 {
        let mut changed = false;
        let marker = ", std::allocator<";
        let Some(pos) = out.find(marker) else {
            break;
        };
        let after = pos + marker.len();
        let mut depth = 1i32;
        let mut end = after;
        for (rel, ch) in out[after..].char_indices() {
            match ch {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        end = after + rel + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        if depth == 0 && end > after {
            // Also trim optional space before the closing `>` of `std::vector<...>`.
            let tail = &out[end..];
            let trim_space = usize::from(tail.starts_with(' '));
            let mut next = String::with_capacity(out.len());
            next.push_str(&out[..pos]);
            next.push_str(&out[end + trim_space..]);
            out = next;
            stats.stl_types_normalized += 1;
            changed = true;
        }
        if !changed {
            break;
        }
    }
    out
}

/// Decode a 4-byte or 8-byte little-endian hex integer if ALL bytes are
/// printable ASCII (`0x20..=0x7E`, at least 3 alphabetic chars) -> string literal.
fn decode_packed_ascii(hex: &str) -> Option<(String, usize)> {
    let clean = hex.trim_start_matches("0x").trim_start_matches("0X");
    if clean.len() != 8 && clean.len() != 16 {
        return None;
    }
    let val = u64::from_str_radix(clean, 16).ok()?;
    let nbytes = clean.len() / 2;
    let mut s = String::with_capacity(nbytes);
    let mut alpha = 0usize;
    for i in 0..nbytes {
        let b = ((val >> (i * 8)) & 0xff) as u8;
        if !(0x20..=0x7e).contains(&b) || b == b'"' || b == b'\\' {
            return None;
        }
        if b.is_ascii_alphabetic() {
            alpha += 1;
        }
        s.push(b as char);
    }
    if alpha >= 3 { Some((s, nbytes)) } else { None }
}

/// Lift `*(uint32_t*)ptr == 0x65646f6d` -> `std::memcmp(ptr, "mode", 4) == 0`.
fn lift_inline_ascii_compares(line: &str, stats: &mut LibcxxLiftStats) -> String {
    let mut cur = line.to_owned();
    for (deref_pfx, expected_len) in [("*(uint32_t*)", 4usize), ("*(uint64_t*)", 8usize)] {
        for (cmp_op, cmp_res) in [(" == 0x", "== 0"), (" != 0x", "!= 0")] {
            let mut search = 0usize;
            while let Some(rel) = cur[search..].find(deref_pfx) {
                let start = search + rel;
                let ptr_start = start + deref_pfx.len();
                let Some(op_rel) = cur[ptr_start..].find(cmp_op) else {
                    break;
                };
                if op_rel > 48 {
                    search = ptr_start;
                    continue;
                }
                let ptr_expr = cur[ptr_start..ptr_start + op_rel].trim();
                let hex_start = ptr_start + op_rel + cmp_op.len();
                let mut hex_end = hex_start;
                let bytes = cur.as_bytes();
                while hex_end < bytes.len() && bytes[hex_end].is_ascii_hexdigit() {
                    hex_end += 1;
                }
                let hex_str = &cur[hex_start..hex_end];
                if let Some((ascii, nbytes)) = decode_packed_ascii(hex_str)
                    && nbytes == expected_len
                {
                    let replacement =
                        format!("std::memcmp({ptr_expr}, \"{ascii}\", {nbytes}) {cmp_res}");
                    let mut next = String::with_capacity(cur.len() + 16);
                    next.push_str(&cur[..start]);
                    next.push_str(&replacement);
                    next.push_str(&cur[hex_end..]);
                    cur = next;
                    stats.inline_ascii_lifted += 1;
                    search = start + replacement.len();
                } else {
                    search = hex_end;
                }
            }
        }
    }
    cur
}

/// Apply all Wave 9.3 `libc++` container, RAII, and STL normalizations to a
/// cleaned C++17 function source.
pub fn lift_libcxx_idioms(source: &str) -> (String, LibcxxLiftStats) {
    let mut stats = LibcxxLiftStats::default();
    let normalized = normalize_stl_type_names(source, &mut stats);

    let raw_lines: Vec<String> = normalized
        .lines()
        .map(|l| lift_inline_ascii_compares(l, &mut stats))
        .collect();

    let mut out_lines: Vec<String> = Vec::with_capacity(raw_lines.len());
    let mut i = 0usize;
    while i < raw_lines.len() {
        let t = raw_lines[i].trim();

        // Pattern 1: Single-line libc++ std::string SSO destructor:
        // `if ((x & 1) != 0) operator delete(ptr);`
        if t.starts_with("if (")
            && t.contains("& 1)")
            && t.contains("operator delete(")
            && t.ends_with(';')
        {
            stats.sso_dtors_removed += 1;
            i += 1;
            continue;
        }

        // Pattern 2: Multi-line libc++ std::string SSO destructor:
        // if ((tag & 1) != 0) {
        //     operator delete(ptr);
        // }
        if t.starts_with("if (")
            && t.contains("& 1)")
            && t.ends_with('{')
            && i + 2 < raw_lines.len()
            && raw_lines[i + 1].trim().starts_with("operator delete(")
            && raw_lines[i + 2].trim() == "}"
        {
            stats.sso_dtors_removed += 1;
            i += 3;
            continue;
        }

        // Pattern 3: libc++ `std::__shared_weak_count::__release_shared()` inline atomic block:
        // Simplify `__release_weak` / `__on_zero_shared` lines cleanly.
        if t.contains("__shared_weak_count::__release_weak(")
            || t.contains("__shared_weak_count::__release_shared(")
        {
            let indent = &raw_lines[i][..raw_lines[i].len() - t.len()];
            if let Some(open) = t.find('(')
                && let Some(close) = t.rfind(')')
            {
                let arg = t[open + 1..close].trim();
                out_lines.push(format!("{indent}cuts::release_shared({arg});"));
                stats.shared_ptr_lifted += 1;
                i += 1;
                continue;
            }
        }

        // Pattern 4: libc++ `std::__tree_next_iter` / `__tree_min` / `__tree_balance_after_insert`
        if t.contains("__tree_next_iter") {
            let rewritten = raw_lines[i].replace("std::__tree_next_iter", "cuts::tree_next");
            out_lines.push(rewritten);
            stats.vector_idioms_lifted += 1;
            i += 1;
            continue;
        }

        // Pattern 5: Lift common mangled NDK libc++ `std::string` & `std::vector` method calls
        // (`_ZNSt6__ndk112basic_string...` -> readable comments / clean STL wrapper idioms).
        if t.contains("_ZNSt6__ndk112basic_string") || t.contains("_ZNSt6__ndk16vector") {
            let mut rewritten = raw_lines[i].clone();
            let mut lifted_here = false;
            for (needle, comment) in [
                ("IcNS_11char_traitsIcEENS_9allocatorIcEEE6assign", "/* std::string::assign */ "),
                ("IcNS_11char_traitsIcEENS_9allocatorIcEEE6append", "/* std::string::append */ "),
                ("IcNS_11char_traitsIcEENS_9allocatorIcEEE9push_back", "/* std::string::push_back */ "),
                ("IcNS_11char_traitsIcEENS_9allocatorIcEEE6resize", "/* std::string::resize */ "),
                ("IcNS_11char_traitsIcEENS_9allocatorIcEEE7reserve", "/* std::string::reserve */ "),
                ("IcNS_11char_traitsIcEENS_9allocatorIcEEEaSERKS5_", "/* std::string::operator= */ "),
                ("IcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev", "/* std::string::~string */ "),
                ("IcNS_11char_traitsIcEENS_9allocatorIcEEED2Ev", "/* std::string::~string */ "),
                ("9push_back", "/* std::vector::push_back */ "),
                ("7reserve", "/* std::vector::reserve */ "),
                ("6resize", "/* std::vector::resize */ "),
            ] {
                if rewritten.contains(needle) && !rewritten.contains(comment) {
                    let indent = &rewritten[..rewritten.len() - rewritten.trim_start().len()];
                    let body = rewritten.trim_start();
                    rewritten = format!("{indent}{comment}{body}");
                    lifted_here = true;
                    break;
                }
            }
            if lifted_here {
                stats.vector_idioms_lifted += 1;
                out_lines.push(rewritten);
                i += 1;
                continue;
            }
        }

        // Pattern 6: Annotate recognizable `std::vector` `(end - begin) >> shift` `.size()` calculations
        if (t.contains(" - ") && (t.contains(") >> 2") || t.contains(") >> 3") || t.contains(") >> 4")))
            && !t.contains("/* stl_size */")
            && (t.contains("field_8") || t.contains("field_0") || t.contains(" + 8)"))
        {
            out_lines.push(format!("{} /* vector::size() */", raw_lines[i]));
            stats.vector_idioms_lifted += 1;
            i += 1;
            continue;
        }

        out_lines.push(raw_lines[i].clone());
        i += 1;
    }

    (out_lines.join("\n"), stats)
}

/// Lift GCC `libstdc++` (`std::__cxx11`) 32-bit/64-bit RAII idioms and embedded
/// ESP-IDF / FreeRTOS / STM32 HAL idioms into clean hand-written C++17.
pub fn lift_gcc_libstdcxx_and_hal_idioms(source: &str) -> (String, LibcxxLiftStats) {
    let (base, mut stats) = lift_libcxx_idioms(source);
    let mut out_lines: Vec<String> = Vec::new();
    for line in base.lines() {
        let mut s = line.to_owned();
        // Normalize GCC libstdc++ mangled/internal names
        for (old, new) in [
            ("std::_Rb_tree", "std::map"),
            ("std::_Sp_counted_base", "std::shared_ptr_ctl"),
            ("std_string_M_create(", "std_string_reserve("),
            ("std_string_M_replace(", "std_string_assign("),
            ("std_string_M_append(", "std_string_append("),
            ("std_string_M_construct(", "std_string_construct("),
            ("std_vector_M_realloc_insert(", "std_vector_push_back("),
        ] {
            if s.contains(old) {
                s = s.replace(old, new);
                stats.stl_types_normalized += 1;
            }
        }
        // Lift `esp_log_write(level, ...)` into `ESP_LOGE`/`ESP_LOGW`/`ESP_LOGI`/`ESP_LOGD`
        let lead_len = s.len() - s.trim_start().len();
        let indent = s[..lead_len].to_owned();
        if let Some(rest) = s[lead_len..].strip_prefix("esp_log_write(") {
            let macro_name = if rest.starts_with("1,") {
                Some(("ESP_LOGE(", rest[2..].trim_start().to_owned()))
            } else if rest.starts_with("2,") {
                Some(("ESP_LOGW(", rest[2..].trim_start().to_owned()))
            } else if rest.starts_with("3,") {
                Some(("ESP_LOGI(", rest[2..].trim_start().to_owned()))
            } else if rest.starts_with("4,") {
                Some(("ESP_LOGD(", rest[2..].trim_start().to_owned()))
            } else {
                None
            };
            if let Some((m, tail)) = macro_name {
                s = format!("{indent}{m}{tail}");
                stats.vector_idioms_lifted += 1;
            }
        }
        // Lift `std_string_dtor(x);` RAII cleanup annotations
        let trimmed_after = s[lead_len.min(s.len())..].trim();
        if trimmed_after.starts_with("std_string_dtor(") && trimmed_after.ends_with(");") {
            let inner = trimmed_after["std_string_dtor(".len()..trimmed_after.len() - 2].to_owned();
            s = format!("{indent}/* ~std::string({inner}) RAII */");
            stats.sso_dtors_removed += 1;
        }
        // Annotate FreeRTOS `portMAX_DELAY` (`0xffffffff`) & `ESP_OK` (`0`) idioms
        if s.contains("0xffffffff")
            && (s.contains("xSemaphoreTake")
                || s.contains("xQueueReceive")
                || s.contains("xEventGroupWaitBits"))
        {
            s = s.replace("0xffffffff", "portMAX_DELAY");
            stats.vector_idioms_lifted += 1;
        }
        out_lines.push(s);
    }
    let mut joined = out_lines.join("\n");
    if source.ends_with('\n') {
        joined.push('\n');
    }
    (joined, stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_ndk_stl_and_lifts_ascii_and_sso_dtor() {
        let raw = r#"
void foo(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >& s, std::__ndk1::vector<float, std::__ndk1::allocator<float> >& v) {
    if (*(uint32_t*)p == 0x65646f6d) {
        void* buf = _Znwm(16);
    }
    if ((tag & 1) != 0) _ZdlPv(ptr);
}
"#;
        let (out, stats) = lift_libcxx_idioms(raw);
        assert!(out.contains("std::string& s"), "{out}");
        assert!(out.contains("std::vector<float>& v"), "{out}");
        assert!(out.contains("std::memcmp(p, \"mode\", 4) == 0"), "{out}");
        assert!(out.contains("operator new(16)"), "{out}");
        assert!(!out.contains("operator delete(ptr)"), "{out}");
        assert_eq!(stats.sso_dtors_removed, 1);
        assert_eq!(stats.inline_ascii_lifted, 1);
    }
}

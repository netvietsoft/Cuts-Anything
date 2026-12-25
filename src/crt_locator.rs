//! Behavioral CRT Startup Filter & `user_main` Locator (`src/crt_locator.rs`).
//!
//! Identifies compiler-generated runtime startup boilerplate (MinGW, MSVC, glibc/musl,
//! Rust `std::rt::lang_start`) even when symbols are completely stripped, and extracts
//! the real application entry point (`user_main_va`).
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::decompile::lang_emit;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrtClassification {
    pub role: &'static str,
    pub confidence: &'static str,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CrtScanSummary {
    pub user_main_va: Option<u64>,
    pub crt_functions_hidden: usize,
    pub roles: BTreeMap<u64, String>,
}

fn count_meaningful_statements(body: &str) -> usize {
    body.lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with("//")
                && !l.starts_with("extern ")
                && !matches!(*l, "{" | "}")
                && !(l.ends_with('{') && l.contains('('))
        })
        .count()
}

/// Classify a function as compiler CRT startup boilerplate using either its symbol name
/// or its stripped CFG/API/constant fingerprint.
pub fn classify_crt_function(name: &str, c_body: &str) -> Option<CrtClassification> {
    if name.ends_with("@plt")
        || matches!(
            name,
            "_init"
                | "_fini"
                | "register_tm_clones"
                | "deregister_tm_clones"
                | "__do_global_dtors_aux"
                | "frame_dummy"
        )
    {
        return Some(CrtClassification {
            role: "elf_crt_or_plt",
            confidence: "symbol",
        });
    }
    if lang_emit::is_crt_or_import_name(name) {
        return Some(CrtClassification {
            role: "crt_symbol",
            confidence: "symbol",
        });
    }
    let low = c_body.to_ascii_lowercase();

    let stmt_count = count_meaningful_statements(c_body);

    // ELF lazy-binding PLT resolver trampolines (`local_10 = g_...; return import_...(); /* tail call */`).
    if stmt_count <= 4
        && c_body.contains("import_")
        && (c_body.contains("/* tail call */") || c_body.contains("g_"))
    {
        return Some(CrtClassification {
            role: "elf_plt_trampoline",
            confidence: "behavioral",
        });
    }

    // Rust Windows `std::sys::pal::windows::alloc::System` allocator shims.
    if c_body.contains("GetProcessHeap")
        && (c_body.contains("HeapFree")
            || c_body.contains("HeapReAlloc")
            || c_body.contains("HeapAlloc"))
        && (low.contains("0x11") || low.contains("0x10") || c_body.contains("rcx - 8"))
    {
        return Some(CrtClassification {
            role: "rust_std_alloc_shim",
            confidence: "behavioral",
        });
    }

    // MinGW/MSVC `_onexit` / `atexit` or WinMain/main startup flag shim.
    if stmt_count <= 3 && (c_body.contains("_onexit(") || c_body.contains("atexit(")) {
        return Some(CrtClassification {
            role: "crt_onexit_wrapper",
            confidence: "behavioral",
        });
    }

    // MinGW `_pei386_runtime_relocator` pseudo-relocation helper.
    if name.contains("pei386_runtime_relocator")
        || c_body.contains("bit pseudo relocation at %p out of range")
    {
        return Some(CrtClassification {
            role: "mingw_pseudo_relocator",
            confidence: "behavioral",
        });
    }

    // MinGW `pre_c_init`: PE header probe (0x5a4d + 0x4550) + optional magic / __set_app_type.
    if (low.contains("0x5a4d") || c_body.contains("IMAGE_DOS_SIGNATURE"))
        && (low.contains("0x4550") || c_body.contains("IMAGE_NT_SIGNATURE"))
        && (c_body.contains("__set_app_type") || low.contains("0x20b") || low.contains("0x10b"))
    {
        return Some(CrtClassification {
            role: "mingw_pre_c_init",
            confidence: "behavioral",
        });
    }

    // MinGW `__tmainCRTStartup` / `mainCRTStartup` / `WinMainCRTStartup`.
    if c_body.contains("__getmainargs")
        || c_body.contains("__wgetmainargs")
        || (c_body.contains("_initterm")
            && (c_body.contains("__initenv")
                || c_body.contains("_cexit")
                || c_body.contains("_amsg_exit")
                || c_body.contains("__p__fmode")
                || c_body.contains("__p__commode")))
    {
        return Some(CrtClassification {
            role: "mingw_tmain_crt_startup",
            confidence: "behavioral",
        });
    }

    // MSVC `__scrt_common_main_seh` / `mainCRTStartup`.
    if c_body.contains("__security_init_cookie")
        || (c_body.contains("_initterm_e")
            && (c_body.contains("_seh_filter_exe")
                || c_body.contains("_cexit")
                || c_body.contains("_get_initial_narrow_environment")))
    {
        return Some(CrtClassification {
            role: "msvc_scrt_common_main",
            confidence: "behavioral",
        });
    }

    // glibc / musl `_start`.
    if c_body.contains("__libc_start_main") {
        return Some(CrtClassification {
            role: "glibc_start_main",
            confidence: "behavioral",
        });
    }

    // Rust `std::rt::lang_start` / `lang_start_internal`.
    if c_body.contains("lang_start_internal") || c_body.contains("std::rt::lang_start") {
        return Some(CrtClassification {
            role: "rust_lang_start",
            confidence: "behavioral",
        });
    }

    // Trivial MinGW/MSVC empty or runtime-pointer stub functions.
    if stmt_count == 0 && name.starts_with("sub_") {
        return Some(CrtClassification {
            role: "crt_trivial_stub",
            confidence: "behavioral",
        });
    }
    if stmt_count <= 3
        && (c_body.contains("__p__fmode")
            || c_body.contains("__p__commode")
            || c_body.contains("__acrt_iob_func")
            || c_body.contains("_crt_atexit")
            || c_body.contains("__security_check_cookie")
            || c_body.contains("_initialize_onexit_table"))
    {
        return Some(CrtClassification {
            role: "crt_trivial_stub",
            confidence: "behavioral",
        });
    }

    None
}

fn parse_sub_va(token: &str) -> Option<u64> {
    let trimmed = token
        .trim()
        .trim_start_matches('&')
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim();
    if let Some(hex) = trimmed.strip_prefix("sub_") {
        let digits: String = hex.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        if !digits.is_empty() {
            return u64::from_str_radix(&digits, 16).ok();
        }
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        let digits: String = hex.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        if !digits.is_empty() {
            return u64::from_str_radix(&digits, 16).ok();
        }
    }
    None
}

fn extract_first_call_arg_va(body: &str, callee: &str) -> Option<u64> {
    let needle = format!("{callee}(");
    let pos = body.find(&needle)?;
    let rest = &body[pos + needle.len()..];
    let first_arg = rest.split([',', ')']).next()?;
    parse_sub_va(first_arg)
}

/// Extract the probable `user_main` virtual address from a recognized CRT startup body.
pub fn extract_user_main_from_crt(name: &str, c_body: &str) -> Option<u64> {
    let cls = classify_crt_function(name, c_body)?;
    match cls.role {
        "glibc_start_main" => extract_first_call_arg_va(c_body, "__libc_start_main"),
        "rust_lang_start" => extract_first_call_arg_va(c_body, "lang_start_internal")
            .or_else(|| extract_first_call_arg_va(c_body, "std::rt::lang_start")),
        "mingw_tmain_crt_startup" | "msvc_scrt_common_main" => {
            // Find the last `sub_<hex>(a, b, c)` call after runtime initialization.
            let mut candidate = None;
            let mut after_init = false;
            for line in c_body.lines() {
                let t = line.trim();
                if t.contains("_initterm")
                    || t.contains("__initenv")
                    || t.contains("_register_thread_local_exe_atexit_callback")
                    || t.contains("__getmainargs")
                {
                    after_init = true;
                }
                if !after_init {
                    continue;
                }
                let mut pos = 0usize;
                while let Some(rel) = t[pos..].find("sub_") {
                    let abs = pos + rel;
                    if let Some(open_rel) = t[abs..].find('(')
                        && let Some(close_rel) = t[abs + open_rel..].find(')')
                    {
                        let fn_tok = &t[abs..abs + open_rel];
                        let args = &t[abs + open_rel + 1..abs + open_rel + close_rel];
                        let arg_count = if args.trim().is_empty() {
                            0
                        } else {
                            args.split(',').count()
                        };
                        if let Some(va) = parse_sub_va(fn_tok)
                            && arg_count <= 3
                        {
                            candidate = Some(va);
                        }
                    }
                    pos = abs + 4;
                }
            }
            candidate
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_stripped_mingw_msvc_glibc_and_rust_crt_and_locates_user_main() {
        let pre_c = r#"
int sub_140001010() {
    if (*(uint16_t*)(g_1400c3fc0) != 0x5a4d) return 0;
    if (*(uint32_t*)(g_1400c3fc0 + 0x3c) == 0x4550) {
        __set_app_type(1);
    }
    return 0;
}"#;
        let cls = classify_crt_function("sub_140001010", pre_c).unwrap();
        assert_eq!(cls.role, "mingw_pre_c_init");

        let tmain = r#"
int sub_140001180() {
    __getmainargs(&g_argc, &g_argv, &g_envp, 0, &g_newmode);
    _initterm(g_start, g_end);
    int rc = sub_140001500(g_argc, g_argv, g_envp);
    _cexit();
    return rc;
}"#;
        let cls2 = classify_crt_function("sub_140001180", tmain).unwrap();
        assert_eq!(cls2.role, "mingw_tmain_crt_startup");
        assert_eq!(
            extract_user_main_from_crt("sub_140001180", tmain),
            Some(0x140001500)
        );

        let glibc = "void _start() { __libc_start_main(sub_401200, argc, argv, 0, 0, 0, sp); }";
        assert_eq!(
            extract_user_main_from_crt("sub_401000", glibc),
            Some(0x401200)
        );

        let rust_start =
            "int64_t sub_140002000() { return lang_start_internal(sub_140003400, argc, argv); }";
        assert_eq!(
            extract_user_main_from_crt("sub_140002000", rust_start),
            Some(0x140003400)
        );

        assert!(
            classify_crt_function(
                "sub_140001500",
                "int sub_140001500(int x) { return x + 42; }"
            )
            .is_none()
        );
    }
}

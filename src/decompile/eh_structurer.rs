//! Structured Exception Handler Inline Folding (`src/decompile/eh_structurer.rs`).
//!
//! Converts detached MSVC FH3/FH4 (`__CxxFrameHandler3`/`__CxxFrameHandler4`/`__C_specific_handler`)
//! continuation routines emitted by `pe_catch.rs` and Itanium ABI LSDA (`__cxa_begin_catch`,
//! `__cxa_end_catch`, `_Unwind_Resume`) landing pads into inline `try { ... } catch (...) { ... }`
//! or `__try { ... } __except (...) { ... }` blocks, optionally eliding pure RAII destructor
//! unwind cleanups.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EhFoldReport {
    pub text: String,
    pub try_blocks_folded: usize,
    pub catch_clauses_folded: usize,
    pub raii_cleanups_elided: usize,
}

/// Fold detached exception continuations and Itanium catch/unwind blocks inline.
pub fn fold_exception_handlers(source: &str, show_unwind: bool) -> EhFoldReport {
    let mut out_lines: Vec<String> = Vec::new();
    let mut try_blocks_folded = 0usize;
    let mut catch_clauses_folded = 0usize;
    let mut raii_cleanups_elided = 0usize;

    let lines: Vec<&str> = source.lines().collect();
    let mut i = 0usize;

    while i < lines.len() {
        let t = lines[i].trim();

        // Pattern A: MSVC FH3/FH4 or SEH continuation marker comment from `pe_catch.rs`.
        if t.contains("__CxxFrameHandler")
            || t.contains("__C_specific_handler")
            || t.contains("exception continuation")
        {
            let is_seh = t.contains("__C_specific_handler");
            let kw_try = if is_seh { "__try" } else { "try" };
            let kw_catch = if is_seh {
                "__except (EXCEPTION_EXECUTE_HANDLER)"
            } else {
                "catch (const std::exception& ex)"
            };
            let mut handler_body = Vec::new();
            let mut j = i + 1;
            let mut in_block = false;
            let mut depth = 0i32;
            while j < lines.len() {
                let lt = lines[j].trim();
                if !in_block {
                    if lt.ends_with('{') {
                        in_block = true;
                        depth = 1;
                    } else if !lt.starts_with("//") && !lt.is_empty() {
                        handler_body.push(lt.to_owned());
                        j += 1;
                        break;
                    }
                    j += 1;
                    continue;
                }
                for ch in lt.chars() {
                    if ch == '{' {
                        depth += 1;
                    } else if ch == '}' {
                        depth -= 1;
                    }
                }
                if depth <= 0 && lt == "}" {
                    j += 1;
                    break;
                }
                handler_body.push(lt.to_owned());
                j += 1;
            }
            if !handler_body.is_empty() {
                out_lines.push(format!("    {kw_try} {{"));
                out_lines
                    .push("        /* guarded region recovered from .pdata/.xdata */".to_owned());
                out_lines.push(format!("    }} {kw_catch} {{"));
                for hb in handler_body {
                    out_lines.push(format!("        {hb}"));
                }
                out_lines.push("    }".to_owned());
                try_blocks_folded += 1;
                catch_clauses_folded += 1;
                i = j;
                continue;
            }
        }

        // Pattern A2: MSVC SEH trivial constant-return C-scope filter marker.
        if t.contains("c_scope_filter")
            && let Some(except_expr) = if t.contains("returns 1") || t.contains("= 1") {
                Some("EXCEPTION_EXECUTE_HANDLER")
            } else if t.contains("returns 0") || t.contains("= 0") {
                Some("EXCEPTION_CONTINUE_SEARCH")
            } else if t.contains("returns -1") || t.contains("= -1") {
                Some("EXCEPTION_CONTINUE_EXECUTION")
            } else {
                None
            }
        {
            out_lines.push(format!("    __except ({except_expr}) /* {t} */"));
            catch_clauses_folded += 1;
            i += 1;
            continue;
        }

        // Pattern B: Itanium LSDA `__cxa_begin_catch` ... `__cxa_end_catch`.
        // Wrap the immediately preceding non-empty call statements in `try { ... }` if none open.
        if t.contains("__cxa_begin_catch(") {
            let has_open_try = out_lines.iter().rev().take(12).any(|l| l.trim().starts_with("try {"));
            if !has_open_try {
                // Collect up to 6 preceding statements in the current block as the guarded `try` body.
                let mut guarded = Vec::new();
                while let Some(prev) = out_lines.last() {
                    let pt = prev.trim();
                    if pt.ends_with('{') || pt == "}" || pt.starts_with("//") || guarded.len() >= 6 {
                        break;
                    }
                    guarded.push(out_lines.pop().unwrap());
                }
                guarded.reverse();
                out_lines.push("    try {".to_owned());
                for g in guarded {
                    out_lines.push(format!("    {g}"));
                }
                out_lines.push("    } catch (const std::exception& ex) {".to_owned());
                try_blocks_folded += 1;
            } else {
                out_lines.push("    } catch (const std::exception& ex) {".to_owned());
            }
            let mut j = i + 1;
            while j < lines.len() {
                let lt = lines[j].trim();
                if lt.contains("__cxa_end_catch(") {
                    j += 1;
                    break;
                }
                out_lines.push(format!("        {lt}"));
                j += 1;
            }
            out_lines.push("    }".to_owned());
            catch_clauses_folded += 1;
            i = j;
            continue;
        }

        // Pattern C: Pure RAII destructor unwind cleanup (`~ClassName()` followed by `_Unwind_Resume`).
        if !show_unwind
            && (t.contains("_Unwind_Resume(")
                || (t.contains("::~")
                    && lines
                        .get(i + 1)
                        .is_some_and(|n| n.contains("_Unwind_Resume"))))
        {
            if t.contains("::~") {
                let dtor = t.trim_end_matches(';');
                out_lines.push(format!("    // RAII cleanup: {dtor}"));
            }
            raii_cleanups_elided += 1;
            i += 1;
            continue;
        }

        out_lines.push(lines[i].to_owned());
        i += 1;
    }

    EhFoldReport {
        text: out_lines.join("\n"),
        try_blocks_folded,
        catch_clauses_folded,
        raii_cleanups_elided,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_msvc_fh4_continuations_and_itanium_catch_and_elides_raii_unwind() {
        let msvc = r#"
void demo() {
    // exception continuation (__CxxFrameHandler4)
    {
        log_error();
        return;
    }
}
"#;
        let rep = fold_exception_handlers(msvc, false);
        assert_eq!(rep.try_blocks_folded, 1);
        assert_eq!(rep.catch_clauses_folded, 1);
        assert!(rep.text.contains("try {"), "{}", rep.text);
        assert!(
            rep.text.contains("catch (const std::exception& ex)"),
            "{}",
            rep.text
        );

        let itanium = r#"
    __cxa_begin_catch(ex_ptr);
    handle_err();
    __cxa_end_catch();
    Foo::~Foo(&obj);
    _Unwind_Resume(ex_ptr);
"#;
        let rep2 = fold_exception_handlers(itanium, false);
        assert_eq!(rep2.catch_clauses_folded, 1);
        assert_eq!(rep2.raii_cleanups_elided, 2);
        assert!(rep2.text.contains("// RAII cleanup:"), "{}", rep2.text);
        assert!(!rep2.text.contains("_Unwind_Resume("), "{}", rep2.text);

        let seh = r#"
    // c_scope_filter returns 1
    // c_scope_filter returns 0
    // c_scope_filter returns -1
"#;
        let rep3 = fold_exception_handlers(seh, false);
        assert_eq!(rep3.catch_clauses_folded, 3);
        assert!(rep3.text.contains("EXCEPTION_EXECUTE_HANDLER"));
        assert!(rep3.text.contains("EXCEPTION_CONTINUE_SEARCH"));
        assert!(rep3.text.contains("EXCEPTION_CONTINUE_EXECUTION"));
    }
}

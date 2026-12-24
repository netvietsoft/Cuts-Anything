//! Backward Program / Crash Root-Cause Slicing (`src/crash_slice.rs`).
//!
//! Combines faulting IP (or Windows Minidump `MDMP` exception stream) with lifted Clean-C
//! pseudocode to walk backward data- and control-dependencies from the crashing dereference
//! back to unchecked input parameters.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::decompile::clean_code::{CleanEmitStyle, clean_c_function};
use crate::onecall::{self, Budget, DecompileOptions, IndexCache, Session, Subject};
use crate::store;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlicedLine {
    pub line_no: usize,
    pub text: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashSliceReport {
    pub status: &'static str,
    pub crash_ip_va: u64,
    pub enclosing_function: Option<String>,
    pub exception_code: Option<u32>,
    pub tainted_registers: Vec<String>,
    pub backward_slice_lines: Vec<SlicedLine>,
    pub root_cause_hint: String,
}

fn is_c_ident_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "if" | "else"
            | "for"
            | "while"
            | "return"
            | "int"
            | "uint8_t"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
            | "int32_t"
            | "int64_t"
            | "bool"
            | "void"
            | "NULL"
            | "true"
            | "false"
            | "struct"
    )
}

fn extract_idents(s: &str) -> BTreeSet<String> {
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|tok| {
            !tok.is_empty()
                && !tok.chars().next().unwrap().is_ascii_digit()
                && !is_c_ident_keyword(tok)
        })
        .map(str::to_owned)
        .collect()
}

/// Compute a backward data-dependence slice inside a Clean-C function body starting
/// at the faulting line (matching `fault_hint`, or the last dereference/division line).
pub fn slice_c_function_at_hint(
    crash_ip_va: u64,
    fn_name: &str,
    clean_c: &str,
    fault_hint: Option<&str>,
) -> CrashSliceReport {
    let lines: Vec<&str> = clean_c.lines().collect();
    let fault_idx = fault_hint
        .and_then(|h| lines.iter().position(|l| l.contains(h)))
        .or_else(|| {
            lines.iter().rposition(|l| {
                let t = l.trim();
                !t.starts_with("//")
                    && !t.starts_with('*')
                    && (t.contains("->")
                        || t.contains('[')
                        || t.contains(" / ")
                        || t.contains("(*"))
            })
        })
        .unwrap_or_else(|| lines.len().saturating_sub(1));

    let mut tracked: BTreeSet<String> = lines
        .get(fault_idx)
        .map(|l| extract_idents(l))
        .unwrap_or_default();
    let mut slice_rev = Vec::new();
    if let Some(fl) = lines.get(fault_idx) {
        slice_rev.push(SlicedLine {
            line_no: fault_idx + 1,
            text: fl.trim().to_owned(),
            reason: "faulting operation".to_owned(),
        });
    }

    for i in (0..fault_idx).rev() {
        let t = lines[i].trim();
        if t.is_empty()
            || t.starts_with("//")
            || t.starts_with("/*")
            || t.starts_with('*')
            || matches!(t, "{" | "}")
        {
            continue;
        }
        if let Some((lhs, rhs)) = t.strip_suffix(';').and_then(|s| s.split_once(" = ")) {
            let lhs_var = lhs
                .split_whitespace()
                .last()
                .unwrap_or("")
                .trim_start_matches('*');
            if tracked.contains(lhs_var) {
                slice_rev.push(SlicedLine {
                    line_no: i + 1,
                    text: t.to_owned(),
                    reason: format!("defines tracked `{lhs_var}`"),
                });
                tracked.remove(lhs_var);
                tracked.extend(extract_idents(rhs));
            }
        } else if t.starts_with("if (") {
            let cond_ids = extract_idents(t);
            if cond_ids.iter().any(|id| tracked.contains(id)) {
                slice_rev.push(SlicedLine {
                    line_no: i + 1,
                    text: t.to_owned(),
                    reason: "control guard on tracked variable".to_owned(),
                });
            }
        } else if t.ends_with('{') && t.contains('(') {
            slice_rev.push(SlicedLine {
                line_no: i + 1,
                text: t.to_owned(),
                reason: "enclosing function input source".to_owned(),
            });
            break;
        }
    }

    slice_rev.reverse();
    let tainted_regs: Vec<String> = tracked.into_iter().collect();
    let root_cause_hint = if tainted_regs.is_empty() {
        "Inspect faulting dereference operands for NULL/bounds validation".to_owned()
    } else {
        format!(
            "Fault depends backward on unchecked input(s): {}",
            tainted_regs.join(", ")
        )
    };

    CrashSliceReport {
        status: "complete",
        crash_ip_va,
        enclosing_function: Some(fn_name.to_owned()),
        exception_code: None,
        tainted_registers: tainted_regs,
        backward_slice_lines: slice_rev,
        root_cause_hint,
    }
}

fn read_minidump_exception_ip(dmp_bytes: &[u8]) -> (Option<u32>, Option<u64>) {
    // MDMP header: "MDMP" + Version(4) + NumberOfStreams(4) + StreamDirectoryRva(4)
    if dmp_bytes.len() < 32 || &dmp_bytes[0..4] != b"MDMP" {
        return (None, None);
    }
    let n_streams =
        u32::from_le_bytes([dmp_bytes[8], dmp_bytes[9], dmp_bytes[10], dmp_bytes[11]]) as usize;
    let dir_rva =
        u32::from_le_bytes([dmp_bytes[12], dmp_bytes[13], dmp_bytes[14], dmp_bytes[15]]) as usize;
    for i in 0..n_streams.min(64) {
        let off = dir_rva.saturating_add(i * 12);
        if off + 12 > dmp_bytes.len() {
            break;
        }
        let stype = u32::from_le_bytes(dmp_bytes[off..off + 4].try_into().unwrap());
        let data_sz = u32::from_le_bytes(dmp_bytes[off + 4..off + 8].try_into().unwrap()) as usize;
        let data_rva =
            u32::from_le_bytes(dmp_bytes[off + 8..off + 12].try_into().unwrap()) as usize;
        // ExceptionStream == 6; ExceptionRecord starts at +8: ExceptionCode(+8), ExceptionAddress(+24)
        if stype == 6 && data_sz >= 32 && data_rva.saturating_add(32) <= dmp_bytes.len() {
            let ex_code =
                u32::from_le_bytes(dmp_bytes[data_rva + 8..data_rva + 12].try_into().unwrap());
            let ex_addr =
                u64::from_le_bytes(dmp_bytes[data_rva + 24..data_rva + 32].try_into().unwrap());
            return (Some(ex_code), Some(ex_addr));
        }
    }
    (None, None)
}

pub fn slice_crash_path(
    binary_path: &Path,
    crash_ip: Option<u64>,
    minidump_path: Option<&Path>,
    store_dir: Option<&Path>,
) -> Result<CrashSliceReport> {
    let (ex_code, mdmp_ip) = if let Some(mp) = minidump_path {
        let bytes = fs::read(mp)?;
        read_minidump_exception_ip(&bytes)
    } else {
        (None, None)
    };
    let target_ip = crash_ip.or(mdmp_ip).unwrap_or(0);

    let tmp_dir = std::env::temp_dir().join("cuts_crash_slice_store");
    let st = store_dir.unwrap_or(&tmp_dir);
    fs::create_dir_all(st)?;
    let snap = store::snapshot_input(binary_path, st, store::default_max_input_bytes())?;
    let bid = snap.binary_id.clone();
    let open = || {
        let p = store::open_snapshot(st, &bid)?;
        let opened = crate::lookup::open_image_in_store(st, &bid)?;
        Ok((p, opened))
    };
    let cache = IndexCache::default();
    let mut session = Session::new(st, &bid, &open);
    session.cache = Some(&cache);
    session.budget = Budget::unbounded();

    if let Ok(idx) = session.functions(0, 1)?
        && idx.len() > 0
    {
        let mut chosen = idx.function(0);
        for ord in 0..idx.len() {
            let f = idx.function(ord);
            if f.address == target_ip {
                chosen = f;
                break;
            }
            if f.address <= target_ip && (chosen.address > target_ip || f.address > chosen.address)
            {
                chosen = f;
            }
        }
        let fn_name = idx
            .function_name(&chosen)
            .map(|n| n.name.to_owned())
            .unwrap_or_else(|| format!("sub_{:x}", chosen.address));
        let c_text = onecall::decompile(
            &session,
            &Subject::Address(chosen.address),
            DecompileOptions {
                offset: 0,
                max_bytes: onecall::MAX_DECOMPILE_BYTES,
                with_evidence: false,
                compact_evidence: false,
                assume_entry: false,
                tables_first: false,
            },
        )
        .ok()
        .and_then(|v| v["pseudocode"].as_str().map(str::to_owned))
        .unwrap_or_default();
        let clean = clean_c_function(
            chosen.address,
            &fn_name,
            &c_text,
            &std::collections::BTreeMap::new(),
            CleanEmitStyle::HandWritten,
        );
        let mut rep = slice_c_function_at_hint(
            if target_ip == 0 {
                chosen.address
            } else {
                target_ip
            },
            &clean.clean_name,
            &clean.clean_source,
            None,
        );
        rep.exception_code = ex_code;
        return Ok(rep);
    }

    Ok(CrashSliceReport {
        status: "partial",
        crash_ip_va: target_ip,
        enclosing_function: None,
        exception_code: ex_code,
        tainted_registers: Vec::new(),
        backward_slice_lines: Vec::new(),
        root_cause_hint: "No enclosing function discovered at target IP".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slices_backward_from_faulting_dereference_to_input_parameter() {
        let code = r#"uint64_t parse_pkt(uint64_t raw_ptr, uint32_t idx) {
    uint64_t base = raw_ptr;
    uint32_t offset = idx * 4;
    if (offset > 64) {
        return 0;
    }
    return base[offset];
}"#;
        let rep = slice_c_function_at_hint(0x140001234, "parse_pkt", code, Some("base[offset]"));
        assert_eq!(rep.status, "complete");
        assert!(rep.backward_slice_lines.len() >= 3, "{rep:?}");
        assert!(
            rep.tainted_registers
                .iter()
                .any(|r| r == "raw_ptr" || r == "idx"),
            "{rep:?}"
        );
    }
}

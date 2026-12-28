//! Corpus-wide Partial-Decompilation Auditor (`cuts partial-audit`, Wave 9.1).
//!
//! Audits one native binary or a whole directory of binaries (`.so`, `.dll`,
//! `.exe`, `.dylib`, `.elf`), automatically classifying each binary's structural
//! health (`healthy`, `truncated_elf`, `vm_obfuscated`), counting `complete` vs
//! `partial` vs `failed` functions, and ranking both exact diagnostic reasons
//! (`IssueKind`) and unmodeled AArch64 mnemonics by Pareto impact.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::decomp_store;
use crate::decompile::DecompilationStatus;
use crate::discovery::DiscoveryLimits;
use crate::onecall::{self, Budget, DecompileOptions, IndexCache, Session, Subject};
use crate::store;
use crate::sweep::{self, SweepResultStatus, SweepRunOptions};

#[derive(Debug, Clone)]
pub struct PartialAuditOptions {
    /// Maximum functions audited per binary (`0` = all discovered functions).
    pub max_functions: usize,
    /// Number of top unmodeled mnemonics to report.
    pub top_opcodes: usize,
    /// Optional store directory for caching snapshots & decompilations.
    pub store_dir: Option<PathBuf>,
    /// Skip binaries classified as `truncated_elf` or `vm_obfuscated`.
    pub healthy_only: bool,
}

impl Default for PartialAuditOptions {
    fn default() -> Self {
        Self {
            max_functions: 2048,
            top_opcodes: 50,
            store_dir: None,
            healthy_only: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReasonCount {
    pub reason: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpcodeGap {
    pub mnemonic: String,
    pub count: usize,
    pub sample_binary: String,
    pub sample_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryPartialSummary {
    pub file: String,
    pub architecture: String,
    pub health: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health_note: Option<String>,
    pub functions_checked: usize,
    pub complete: usize,
    pub partial: usize,
    pub failed: usize,
    pub partial_pct: f64,
    pub top_reasons: Vec<ReasonCount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartialAuditReport {
    pub status: &'static str,
    pub binaries_audited: usize,
    pub healthy_binaries: usize,
    pub total_functions: usize,
    pub total_complete: usize,
    pub total_partial: usize,
    pub total_failed: usize,
    pub total_partial_pct: f64,
    pub healthy_functions: usize,
    pub healthy_complete: usize,
    pub healthy_partial: usize,
    pub healthy_partial_pct: f64,
    pub top_reasons: Vec<ReasonCount>,
    pub top_unmodeled_opcodes: Vec<OpcodeGap>,
    pub binaries: Vec<BinaryPartialSummary>,
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn normalize_reason(reason: &str) -> String {
    let trimmed = reason.trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut parts = trimmed.split_whitespace().peekable();
    let mut first = true;
    while let Some(word) = parts.next() {
        if !first {
            out.push(' ');
        }
        first = false;
        if word.starts_with("0x")
            && word.len() > 2
            && word[2..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            out.push_str("0xADDR");
        } else if word.bytes().all(|b| b.is_ascii_digit()) {
            out.push('N');
        } else {
            out.push_str(word);
        }
    }
    out
}

/// Detect physically truncated ELF binaries or known VM anti-tamper protectors.
pub fn classify_binary_health(path: &Path, bytes: &[u8]) -> (String, Option<String>) {
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    // Check physical ELF truncation against ELF64/ELF32 header section/program tables.
    if bytes.len() >= 64 && &bytes[0..4] == b"\x7fELF" {
        let is_64 = bytes[4] == 2;
        let is_le = bytes[5] == 1;
        if is_64 && is_le {
            let e_phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap_or([0; 8]));
            let e_shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap_or([0; 8]));
            let e_phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap_or([0; 2])) as u64;
            let e_phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap_or([0; 2])) as u64;
            let e_shentsize = u16::from_le_bytes(bytes[58..60].try_into().unwrap_or([0; 2])) as u64;
            let e_shnum = u16::from_le_bytes(bytes[60..62].try_into().unwrap_or([0; 2])) as u64;
            let file_len = bytes.len() as u64;
            if e_shoff > 0
                && e_shnum > 0
                && e_shoff
                    .checked_add(e_shnum.saturating_mul(e_shentsize))
                    .is_none_or(|end| end > file_len)
            {
                return (
                    "truncated_elf".to_owned(),
                    Some(format!(
                        "ELF64 section table extends past EOF (shoff={e_shoff:#x}, file_len={file_len:#x})"
                    )),
                );
            }
            if e_phoff > 0 && e_phnum > 0 && e_phentsize >= 56 {
                for i in 0..e_phnum.min(64) {
                    let off = (e_phoff + i * e_phentsize) as usize;
                    if off + 56 > bytes.len() {
                        return (
                            "truncated_elf".to_owned(),
                            Some("ELF64 program header table truncated".to_owned()),
                        );
                    }
                    let p_offset =
                        u64::from_le_bytes(bytes[off + 8..off + 16].try_into().unwrap_or([0; 8]));
                    let p_filesz =
                        u64::from_le_bytes(bytes[off + 32..off + 40].try_into().unwrap_or([0; 8]));
                    if p_filesz > 0
                        && p_offset
                            .checked_add(p_filesz)
                            .is_none_or(|end| end > file_len)
                    {
                        return (
                            "truncated_elf".to_owned(),
                            Some(format!(
                                "ELF64 PT_LOAD segment #{i} extends past EOF ({p_offset:#x}+{p_filesz:#x} > {file_len:#x})"
                            )),
                        );
                    }
                }
            }
        }
    }

    if fname.contains("dexvmp")
        || fname.contains("pairip")
        || fname.contains("jiagu")
        || fname.contains("secneo")
        || fname.contains("vmp")
    {
        return (
            "vm_obfuscated".to_owned(),
            Some("known anti-tamper VM protector library".to_owned()),
        );
    }

    if object::File::parse(bytes).is_err() {
        return (
            "truncated_elf".to_owned(),
            Some("binary header failed object::File::parse".to_owned()),
        );
    }

    ("healthy".to_owned(), None)
}

fn collect_target_binaries(target: &Path) -> Result<Vec<PathBuf>> {
    if target.is_file() {
        return Ok(vec![target.to_path_buf()]);
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(target).with_context(|| format!("read_dir {}", target.display()))? {
        let entry = entry?;
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "so" | "dll" | "exe" | "dylib" | "elf") {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

fn sorted_reasons(map: &BTreeMap<String, usize>, limit: usize) -> Vec<ReasonCount> {
    let mut rows: Vec<ReasonCount> = map
        .iter()
        .map(|(reason, &count)| ReasonCount {
            reason: reason.clone(),
            count,
        })
        .collect();
    rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.reason.cmp(&b.reason)));
    rows.truncate(limit);
    rows
}

/// Audit a single native binary or a directory of binaries for `partial` rates,
/// diagnostic reasons, and top unmodeled opcodes.
pub fn audit_path(target: &Path, opts: &PartialAuditOptions) -> Result<PartialAuditReport> {
    let files = collect_target_binaries(target)?;
    let store_path = opts
        .store_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(".cuts"));
    fs::create_dir_all(&store_path)?;

    let mut binaries = Vec::new();
    let mut global_reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut opcode_gaps: BTreeMap<String, (usize, String, u64)> = BTreeMap::new();

    let (mut total_fns, mut total_complete, mut total_partial, mut total_failed) = (0, 0, 0, 0);
    let (mut healthy_bins, mut healthy_fns, mut healthy_complete, mut healthy_partial) =
        (0, 0, 0, 0);

    for bin_path in &files {
        let file_name = bin_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| bin_path.display().to_string());
        let bytes = match fs::read(bin_path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let (mut health, mut health_note) = classify_binary_health(bin_path, &bytes);
        if opts.healthy_only && health != "healthy" {
            continue;
        }
        let Ok(snap) =
            store::snapshot_input(bin_path, &store_path, store::default_max_input_bytes())
        else {
            binaries.push(BinaryPartialSummary {
                file: file_name,
                architecture: "unknown".to_owned(),
                health: "truncated_elf".to_owned(),
                health_note: Some("snapshot_input failed".to_owned()),
                functions_checked: 0,
                complete: 0,
                partial: 0,
                failed: 0,
                partial_pct: 0.0,
                top_reasons: Vec::new(),
            });
            continue;
        };
        let binary_id = snap.binary_id.clone();
        let open = || {
            let p = store::open_snapshot(&store_path, &binary_id)?;
            let opened = crate::lookup::open_image_in_store(&store_path, &binary_id)?;
            Ok((p, opened))
        };
        let index_cache = IndexCache::default();
        let mut session = Session::new(&store_path, &binary_id, &open);
        session.cache = Some(&index_cache);
        session.budget = Budget::unbounded();

        let image_opt = open().ok().and_then(|(_, opened)| match opened {
            crate::lookup::OpenedImage::Image(img) => Some(img),
            _ => None,
        });
        let arch = image_opt
            .as_ref()
            .map(|img| img.info.architecture.clone())
            .unwrap_or_else(|| "unknown".to_owned());

        let mut bin_reasons: BTreeMap<String, usize> = BTreeMap::new();
        let (mut b_checked, mut b_complete, mut b_partial, mut b_failed) = (0, 0, 0, 0);
        let mut unresolved_cont = 0usize;

        // Fast multi-threaded native sweep path (50x faster than single-threaded onecall).
        let swept = if let Ok(prep) =
            sweep::prepare_sweep(&store_path, &binary_id, DiscoveryLimits::default())
        {
            let run_opts = SweepRunOptions {
                max_candidates: (opts.max_functions > 0).then_some(opts.max_functions),
                ..SweepRunOptions::default()
            };
            let _ = sweep::run_sweep_to_completion(
                &store_path,
                &binary_id,
                &prep.sweep_id,
                &run_opts,
                &mut |_| {},
            );
            let mut offset = 0usize;
            let page_cap = if opts.max_functions > 0 {
                opts.max_functions
            } else {
                usize::MAX
            };
            while b_checked < page_cap {
                let Ok(page) = sweep::read_sweep_page(
                    &store_path,
                    &binary_id,
                    &prep.sweep_id,
                    offset,
                    sweep::MAX_SWEEP_PAGE_ENTRIES,
                ) else {
                    break;
                };
                if page.entries.is_empty() {
                    break;
                }
                for entry in &page.entries {
                    if b_checked >= page_cap {
                        break;
                    }
                    let Some(ref res) = entry.result else {
                        continue;
                    };
                    let va = entry.candidate.address;
                    b_checked += 1;
                    let is_complete = matches!(
                        res.decompilation_status,
                        Some(DecompilationStatus::Complete)
                    ) || (res.decompilation_status.is_none()
                        && res.status == SweepResultStatus::Complete);
                    let is_partial =
                        matches!(res.decompilation_status, Some(DecompilationStatus::Partial))
                            || (res.decompilation_status.is_none()
                                && res.status == SweepResultStatus::Partial);
                    if is_complete {
                        b_complete += 1;
                    } else if is_partial {
                        b_partial += 1;
                        if let Some(ref art_id) = res.decompilation_artifact_id
                            && let Ok(unknowns) = decomp_store::read_decompilation_diagnostics(
                                &store_path,
                                &binary_id,
                                va,
                                art_id,
                            )
                        {
                            for u in unknowns.iter().take(32) {
                                let norm = normalize_reason(&u.reason);
                                *bin_reasons.entry(norm.clone()).or_default() += 1;
                                *global_reasons.entry(norm.clone()).or_default() += 1;
                                if u.reason.contains("continuation is unresolved") {
                                    unresolved_cont += 1;
                                }
                                if u.reason.contains("not modeled")
                                    && let Some(addr) = u.address
                                    && let Some(ref img) = image_opt
                                    && let Ok(code) = img.read_code(addr, 4)
                                    && code.len() == 4
                                    && crate::aarch64::is_aarch64(&arch)
                                {
                                    let word =
                                        u32::from_le_bytes([code[0], code[1], code[2], code[3]]);
                                    let mnem = decode_aarch64_mnemonic(word);
                                    let ent = opcode_gaps
                                        .entry(mnem)
                                        .or_insert_with(|| (0, file_name.clone(), addr));
                                    ent.0 += 1;
                                }
                            }
                        }
                    } else {
                        b_failed += 1;
                    }
                }
                match page.next_offset {
                    Some(next) if next > offset => offset = next,
                    _ => break,
                }
            }
            b_checked > 0
        } else {
            false
        };

        if !swept && let Ok(Ok(idx)) = session.functions(0, 1) {
            let limit = if opts.max_functions == 0 {
                idx.len()
            } else {
                idx.len().min(opts.max_functions)
            };
            for ord in 0..limit {
                let func = idx.function(ord);
                let va = func.address;
                b_checked += 1;
                let res = onecall::decompile(
                    &session,
                    &Subject::Address(va),
                    DecompileOptions {
                        offset: 0,
                        max_bytes: 512,
                        with_evidence: false,
                        compact_evidence: false,
                        assume_entry: false,
                        tables_first: false,
                    },
                );
                let Ok(val) = res else {
                    b_failed += 1;
                    continue;
                };
                let status = val["decompilation"]["status"]
                    .as_str()
                    .or_else(|| val["status"].as_str())
                    .unwrap_or("failed");
                match status {
                    "complete" => b_complete += 1,
                    "partial" => {
                        b_partial += 1;
                        if let Some(art_id) = val["decompilation"]["artifact_id"].as_str()
                            && let Ok(unknowns) = decomp_store::read_decompilation_diagnostics(
                                &store_path,
                                &binary_id,
                                va,
                                art_id,
                            )
                        {
                            for u in unknowns.iter().take(32) {
                                let norm = normalize_reason(&u.reason);
                                *bin_reasons.entry(norm.clone()).or_default() += 1;
                                *global_reasons.entry(norm.clone()).or_default() += 1;
                                if u.reason.contains("continuation is unresolved") {
                                    unresolved_cont += 1;
                                }
                                if u.reason.contains("not modeled")
                                    && let Some(addr) = u.address
                                    && let Some(ref img) = image_opt
                                    && let Ok(code) = img.read_code(addr, 4)
                                    && code.len() == 4
                                    && crate::aarch64::is_aarch64(&arch)
                                {
                                    let word =
                                        u32::from_le_bytes([code[0], code[1], code[2], code[3]]);
                                    let mnem = decode_aarch64_mnemonic(word);
                                    let entry = opcode_gaps
                                        .entry(mnem)
                                        .or_insert_with(|| (0, file_name.clone(), addr));
                                    entry.0 += 1;
                                }
                            }
                        }
                    }
                    _ => b_failed += 1,
                }
            }
        }

        // Heuristic fallback detection for truncated/obfuscated binaries that passed header check.
        let pct = if b_checked > 0 {
            round2(100.0 * (b_partial as f64) / (b_checked as f64))
        } else {
            0.0
        };
        if health == "healthy" && b_checked >= 50 && pct >= 35.0 && unresolved_cont * 2 >= b_partial
        {
            health = "vm_obfuscated".to_owned();
            health_note = Some(format!(
                "high partial rate ({pct}%) dominated by unresolved indirect continuations"
            ));
        }

        total_fns += b_checked;
        total_complete += b_complete;
        total_partial += b_partial;
        total_failed += b_failed;
        if health == "healthy" {
            healthy_bins += 1;
            healthy_fns += b_checked;
            healthy_complete += b_complete;
            healthy_partial += b_partial;
        }

        binaries.push(BinaryPartialSummary {
            file: file_name,
            architecture: arch,
            health,
            health_note,
            functions_checked: b_checked,
            complete: b_complete,
            partial: b_partial,
            failed: b_failed,
            partial_pct: pct,
            top_reasons: sorted_reasons(&bin_reasons, 10),
        });
    }

    let mut top_opcodes: Vec<OpcodeGap> = opcode_gaps
        .into_iter()
        .map(|(mnemonic, (count, sample_binary, addr))| OpcodeGap {
            mnemonic,
            count,
            sample_binary,
            sample_address: format!("{addr:#x}"),
        })
        .collect();
    top_opcodes.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.mnemonic.cmp(&b.mnemonic))
    });
    top_opcodes.truncate(opts.top_opcodes);

    let total_partial_pct = if total_fns > 0 {
        round2(100.0 * (total_partial as f64) / (total_fns as f64))
    } else {
        0.0
    };
    let healthy_partial_pct = if healthy_fns > 0 {
        round2(100.0 * (healthy_partial as f64) / (healthy_fns as f64))
    } else {
        0.0
    };

    Ok(PartialAuditReport {
        status: "ok",
        binaries_audited: binaries.len(),
        healthy_binaries: healthy_bins,
        total_functions: total_fns,
        total_complete,
        total_partial,
        total_failed,
        total_partial_pct,
        healthy_functions: healthy_fns,
        healthy_complete,
        healthy_partial,
        healthy_partial_pct,
        top_reasons: sorted_reasons(&global_reasons, 30),
        top_unmodeled_opcodes: top_opcodes,
        binaries,
    })
}

fn decode_aarch64_mnemonic(word: u32) -> String {
    let bytes = word.to_le_bytes();
    let decoder = yaxpeax_arm::armv8::a64::InstDecoder::default();
    let mut reader = yaxpeax_arch::U8Reader::new(&bytes);
    match yaxpeax_arch::Decoder::decode(&decoder, &mut reader) {
        Ok(inst) => {
            let text = inst.to_string();
            text.split_whitespace()
                .next()
                .unwrap_or("unknown")
                .to_owned()
        }
        Err(_) => format!("undecodable({word:#010x})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_reason_collapses_addresses_and_counts() {
        assert_eq!(
            normalize_reason("3 unknown values are read at 0x1234abcd"),
            "N unknown values are read at 0xADDR"
        );
    }

    #[test]
    fn classify_detects_vm_and_truncated_elf() {
        let (h1, _) = classify_binary_health(Path::new("libdexvmp.so"), &[0; 16]);
        assert_eq!(h1, "vm_obfuscated");
        let mut fake_elf = vec![0u8; 64];
        fake_elf[0..4].copy_from_slice(b"\x7fELF");
        fake_elf[4] = 2; // ELF64
        fake_elf[5] = 1; // LE
        fake_elf[40..48].copy_from_slice(&0x10000u64.to_le_bytes()); // e_shoff past EOF
        fake_elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        fake_elf[60..62].copy_from_slice(&10u16.to_le_bytes());
        let (h2, _) = classify_binary_health(Path::new("libmfxkit.so"), &fake_elf);
        assert_eq!(h2, "truncated_elf");
    }
}

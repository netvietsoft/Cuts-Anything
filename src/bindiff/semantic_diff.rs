//! Semantic 1-Day Security Patch & Game-Update Offset Diffing (`src/bindiff/semantic_diff.rs`).
//!
//! Builds on `crate::bindiff` to classify security-relevant AST/pseudocode fixes between
//! two builds (`AddedBoundsCheck`, `AddedIntegerOverflowGuard`, `ReplacedUnsafeCopy`,
//! `AddedNullOrLifetimeCheck`, `HardenedIoctlOrAcl`, `AddedProbeForReadWrite`) and emit
//! `offsets_migration.json` mapping old → new RVAs across game patches.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::onecall::{self, Budget, DecompileOptions, IndexCache, Session, Subject};
use crate::store;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PatchFocus {
    Security,
    GameOffsets,
}

impl PatchFocus {
    pub fn parse(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("game-offsets")
            || raw.trim().eq_ignore_ascii_case("game")
        {
            Self::GameOffsets
        } else {
            Self::Security
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityPatchClass {
    AddedBoundsCheck,
    AddedIntegerOverflowGuard,
    ReplacedUnsafeCopy,
    AddedNullOrLifetimeCheck,
    HardenedIoctlOrAcl,
    AddedProbeForReadWrite,
    GeneralLogicChange,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionSemanticDiff {
    pub name: String,
    pub old_va: u64,
    pub new_va: u64,
    pub classes: Vec<SecurityPatchClass>,
    pub risk_score: u32,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OffsetMigrationEntry {
    pub symbol: String,
    pub old_rva: u64,
    pub new_rva: u64,
    pub delta: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchAuditReport {
    pub status: &'static str,
    pub focus: PatchFocus,
    pub pairs_compared: usize,
    pub security_fixes_found: usize,
    pub diffs: Vec<FunctionSemanticDiff>,
    pub offsets_migration: Vec<OffsetMigrationEntry>,
}

/// Classify security fix patterns between an old and new C/pseudocode function body.
pub fn classify_c_function_diff(
    name: &str,
    old_va: u64,
    new_va: u64,
    old_c: &str,
    new_c: &str,
) -> FunctionSemanticDiff {
    let mut classes = Vec::new();
    let mut evidence = Vec::new();
    let mut risk_score = 0u32;

    let count = |s: &str, p: &str| s.matches(p).count();
    let added = |p: &str| count(new_c, p) > count(old_c, p);

    // 1. Bounds check added.
    if (added("if (") || added("if("))
        && (added(" < ") || added(" <= ") || added(" >= ") || added(" > "))
        && (new_c.contains("len")
            || new_c.contains("size")
            || new_c.contains("count")
            || new_c.contains("max"))
    {
        classes.push(SecurityPatchClass::AddedBoundsCheck);
        evidence.push("New length/bounds comparison added in patched function".to_owned());
        risk_score += 35;
    }
    // 2. Integer overflow guard added.
    if added("checked_add")
        || added("checked_mul")
        || added("SizeTMult")
        || added("ULongAdd")
        || added("SIZE_MAX")
        || (new_c.contains(" < ")
            && new_c.contains(" + ")
            && !old_c.contains("SIZE_MAX")
            && added("overflow"))
    {
        classes.push(SecurityPatchClass::AddedIntegerOverflowGuard);
        evidence.push("Integer overflow check introduced".to_owned());
        risk_score += 40;
    }
    // 3. Unsafe copy replaced.
    let old_unsafe = count(old_c, "strcpy(")
        + count(old_c, "strcat(")
        + count(old_c, "sprintf(")
        + count(old_c, "memcpy(");
    let new_safe = count(new_c, "strncpy(")
        + count(new_c, "strlcpy(")
        + count(new_c, "snprintf(")
        + count(new_c, "memcpy_s(");
    if old_unsafe > 0
        && new_safe
            > count(old_c, "strncpy(")
                + count(old_c, "strlcpy(")
                + count(old_c, "snprintf(")
                + count(old_c, "memcpy_s(")
    {
        classes.push(SecurityPatchClass::ReplacedUnsafeCopy);
        evidence.push("Unsafe copy routine replaced with length-bounded variant".to_owned());
        risk_score += 45;
    }
    // 4. Null / lifetime check added.
    if added("== NULL") || added("!= NULL") || added("== 0)") && new_c.contains("free(") {
        classes.push(SecurityPatchClass::AddedNullOrLifetimeCheck);
        evidence.push("NULL pointer or post-free guard added".to_owned());
        risk_score += 30;
    }
    // 5. Kernel ProbeForRead / ProbeForWrite added.
    if added("ProbeForRead") || added("ProbeForWrite") {
        classes.push(SecurityPatchClass::AddedProbeForReadWrite);
        evidence.push("Kernel ProbeForRead/ProbeForWrite validation added".to_owned());
        risk_score += 50;
    }
    // 6. ACL / IOCTL hardening.
    if added("IoCreateDeviceSecure") || added("OBJ_FORCE_ACCESS_CHECK") || added("FILE_READ_ACCESS")
    {
        classes.push(SecurityPatchClass::HardenedIoctlOrAcl);
        evidence.push("Device ACL or IOCTL access restriction hardened".to_owned());
        risk_score += 40;
    }

    if classes.is_empty() && old_c.trim() != new_c.trim() {
        classes.push(SecurityPatchClass::GeneralLogicChange);
        risk_score = 10;
    }

    FunctionSemanticDiff {
        name: name.to_owned(),
        old_va,
        new_va,
        classes,
        risk_score,
        evidence,
    }
}

fn expand_compact_c_lines(src: &str) -> String {
    let mut out = String::with_capacity(src.len() + 32);
    let mut in_str = false;
    let mut escaped = false;
    for ch in src.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if in_str {
            out.push(ch);
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                out.push(ch);
            }
            '{' => out.push_str("{\n"),
            ';' => out.push_str(";\n"),
            '}' => out.push_str("\n}\n"),
            _ => out.push(ch),
        }
    }
    out
}

fn load_c_functions_map(path: &Path) -> Result<BTreeMap<String, (u64, String)>> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let expanded = expand_compact_c_lines(&text);
    let mut map = BTreeMap::new();
    let mut cur_name: Option<String> = None;
    let mut buf = Vec::new();
    let mut depth = 0i32;
    let mut idx = 0u64;
    for line in expanded.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if cur_name.is_none() {
            if t.ends_with('{') && t.contains('(') {
                let open = t.find('(').unwrap();
                let name = t[..open]
                    .split_whitespace()
                    .last()
                    .unwrap_or("fn")
                    .trim_start_matches('*')
                    .to_owned();
                cur_name = Some(name);
                depth = 1;
                buf.push(line.to_owned());
            }
            continue;
        }
        buf.push(line.to_owned());
        for ch in t.chars() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
            }
        }
        if depth <= 0 {
            if let Some(n) = cur_name.take() {
                map.insert(n, (0x1000 + idx * 0x100, buf.join("\n")));
                idx += 1;
            }
            buf.clear();
        }
    }
    Ok(map)
}

fn load_binary_functions_map(
    path: &Path,
    store_dir: &Path,
    max_pairs: usize,
) -> Result<BTreeMap<String, (u64, String)>> {
    fs::create_dir_all(store_dir)?;
    let snap = store::snapshot_input(path, store_dir, store::default_max_input_bytes())?;
    let bid = snap.binary_id.clone();
    let open = || {
        let p = store::open_snapshot(store_dir, &bid)?;
        let opened = crate::lookup::open_image_in_store(store_dir, &bid)?;
        Ok((p, opened))
    };
    let cache = IndexCache::default();
    let mut session = Session::new(store_dir, &bid, &open);
    session.cache = Some(&cache);
    session.budget = Budget::unbounded();
    let mut map = BTreeMap::new();
    if let Ok(idx) = session.functions(0, 1)? {
        for ord in 0..idx.len().min(max_pairs) {
            let f = idx.function(ord);
            let name = idx
                .function_name(&f)
                .map(|n| n.name.to_owned())
                .unwrap_or_else(|| format!("ord_{ord}"));
            let body = onecall::decompile(
                &session,
                &Subject::Address(f.address),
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
            map.insert(name, (f.address, body));
        }
    }
    Ok(map)
}

/// Compare two binaries (or two `.c` files) semantically for 1-Day security patches
/// or game-update RVA/offset migration.
pub fn audit_patch_paths(
    old_path: &Path,
    new_path: &Path,
    focus: PatchFocus,
    max_pairs: usize,
    store_dir: Option<&Path>,
) -> Result<PatchAuditReport> {
    let limit = if max_pairs == 0 {
        64
    } else {
        max_pairs.min(512)
    };
    let is_c = old_path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("c"))
        && new_path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("c"));

    let (old_map, new_map) = if is_c {
        (
            load_c_functions_map(old_path)?,
            load_c_functions_map(new_path)?,
        )
    } else {
        let tmp_dir = std::env::temp_dir().join("cuts_patch_audit_store");
        let st = store_dir.unwrap_or(&tmp_dir);
        (
            load_binary_functions_map(old_path, st, limit)?,
            load_binary_functions_map(new_path, st, limit)?,
        )
    };

    let mut diffs = Vec::new();
    let mut offsets_migration = Vec::new();
    let mut pairs_compared = 0usize;
    let mut security_fixes_found = 0usize;

    for (name, (old_va, old_body)) in &old_map {
        if pairs_compared >= limit {
            break;
        }
        let Some((new_va, new_body)) = new_map.get(name) else {
            continue;
        };
        pairs_compared += 1;
        offsets_migration.push(OffsetMigrationEntry {
            symbol: name.clone(),
            old_rva: *old_va,
            new_rva: *new_va,
            delta: (*new_va as i128 - *old_va as i128) as i64,
        });
        let d = classify_c_function_diff(name, *old_va, *new_va, old_body, new_body);
        if d.classes
            .iter()
            .any(|c| !matches!(c, SecurityPatchClass::GeneralLogicChange))
        {
            security_fixes_found += 1;
        }
        if !d.classes.is_empty() {
            diffs.push(d);
        }
    }
    diffs.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| a.name.cmp(&b.name))
    });

    Ok(PatchAuditReport {
        status: "complete",
        focus,
        pairs_compared,
        security_fixes_found,
        diffs,
        offsets_migration,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_security_patch_classes_and_offset_migration() {
        let old_c = "void copy_pkt(void *dst, void *src, uint32_t len) { strcpy(dst, src); }";
        let new_c = "void copy_pkt(void *dst, void *src, uint32_t len) { ProbeForRead(src, len, 1); if (dst == NULL || len > 64) return; checked_add(len, 8); strncpy(dst, src, len); }";
        let d = classify_c_function_diff("copy_pkt", 0x1000, 0x1240, old_c, new_c);
        assert!(d.classes.contains(&SecurityPatchClass::AddedBoundsCheck));
        assert!(
            d.classes
                .contains(&SecurityPatchClass::AddedIntegerOverflowGuard)
        );
        assert!(d.classes.contains(&SecurityPatchClass::ReplacedUnsafeCopy));
        assert!(
            d.classes
                .contains(&SecurityPatchClass::AddedNullOrLifetimeCheck)
        );
        assert!(
            d.classes
                .contains(&SecurityPatchClass::AddedProbeForReadWrite)
        );
        assert!(d.risk_score >= 150);
    }
}

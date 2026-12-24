//! MITRE ATT&CK Capability Mapper (`cuts capa-map`).
//!
//! Correlates static PE/ELF imports, resolved dynamic API hashes, decoded strings,
//! and entropy signals against declarative capability rules (built-in rules matching
//! `assets/capa_rules/core_attck.toml`, plus optional caller-supplied TOML rule files).
//!
//! Every finding carries concrete evidence items (`api:<name>`, `hash:<name>`,
//! `string:<snippet>`) so analysts can trace every mapped technique back to bytes.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use object::Object;
use serde::{Deserialize, Serialize};

use crate::api_hash;
use crate::malware_triage;
use crate::quarantine_zip::load_input_bytes_maybe_zip;
use crate::string_decode;

pub const MAX_CAPA_BYTES: usize = 256 * 1024 * 1024;
const BUILTIN_RULES_TOML: &str = include_str!("../assets/capa_rules/core_attck.toml");

#[derive(Debug, Clone)]
pub struct CapaRuleDef {
    pub id: String,
    pub name: String,
    pub tactic: String,
    pub min_hits: usize,
    pub apis: Vec<String>,
    pub strings: Vec<String>,
}

fn parse_toml_string_array(val: &str) -> Vec<String> {
    let trimmed = val.trim().trim_start_matches('[').trim_end_matches(']');
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut esc = false;
    for ch in trimmed.chars() {
        if in_quote {
            if esc {
                cur.push(ch);
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_quote = false;
                out.push(std::mem::take(&mut cur));
            } else {
                cur.push(ch);
            }
        } else if ch == '"' {
            in_quote = true;
        }
    }
    out
}

fn parse_capa_toml(text: &str) -> Result<Vec<CapaRuleDef>> {
    let mut rules = Vec::new();
    let mut current: Option<CapaRuleDef> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[rule]]" {
            if let Some(r) = current.take()
                && !r.id.is_empty()
            {
                rules.push(r);
            }
            current = Some(CapaRuleDef {
                id: String::new(),
                name: String::new(),
                tactic: String::new(),
                min_hits: 1,
                apis: Vec::new(),
                strings: Vec::new(),
            });
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if let Some(ref mut r) = current {
            match key {
                "id" => r.id = val.trim_matches('"').to_owned(),
                "name" => r.name = val.trim_matches('"').to_owned(),
                "tactic" => r.tactic = val.trim_matches('"').to_owned(),
                "min_hits" => r.min_hits = val.parse::<usize>().unwrap_or(1).max(1),
                "apis" => r.apis = parse_toml_string_array(val),
                "strings" => r.strings = parse_toml_string_array(val),
                _ => {}
            }
        }
    }
    if let Some(r) = current
        && !r.id.is_empty()
    {
        rules.push(r);
    }
    Ok(rules)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapaMatch {
    pub technique_id: String,
    pub name: String,
    pub tactic: String,
    pub confidence: &'static str,
    pub hit_count: usize,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapaMapReport {
    pub status: &'static str,
    pub sample_name: String,
    pub rules_evaluated: usize,
    pub imports_seen: usize,
    pub api_hashes_resolved: usize,
    pub strings_scanned: usize,
    pub matches: Vec<CapaMatch>,
    pub tactics_summary: BTreeMap<String, usize>,
    pub message: Option<String>,
}

/// Load built-in TOML rules plus any optional external rules file.
pub fn load_rules(extra_rules_path: Option<&Path>) -> Result<Vec<CapaRuleDef>> {
    let mut rules =
        parse_capa_toml(BUILTIN_RULES_TOML).context("parse built-in core_attck.toml")?;
    if let Some(p) = extra_rules_path {
        let text = fs::read_to_string(p)
            .with_context(|| format!("read extra capa rules {}", p.display()))?;
        let extra =
            parse_capa_toml(&text).with_context(|| format!("parse capa rules {}", p.display()))?;
        rules.extend(extra);
    }
    Ok(rules)
}

/// Collect plain ASCII and UTF-16LE printable strings from raw bytes (bounded).
fn extract_printable_strings(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < 16_384 {
        if bytes[i].is_ascii_graphic() || bytes[i] == b' ' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_graphic() || bytes[i] == b' ')
                && i - start < 256
            {
                i += 1;
            }
            if i - start >= 4
                && let Ok(s) = std::str::from_utf8(&bytes[start..i])
            {
                let owned = s.to_owned();
                if seen.insert(owned.clone()) {
                    out.push(owned);
                }
            }
        } else {
            i += 1;
        }
    }
    let mut j = 0usize;
    while j + 8 <= bytes.len() && out.len() < 24_576 {
        if bytes[j + 1] == 0 && (bytes[j].is_ascii_graphic() || bytes[j] == b' ') {
            let start = j;
            while j + 1 < bytes.len()
                && bytes[j + 1] == 0
                && (bytes[j].is_ascii_graphic() || bytes[j] == b' ')
                && (j - start) < 512
            {
                j += 2;
            }
            if j - start >= 8 {
                let s: String = bytes[start..j]
                    .chunks_exact(2)
                    .map(|c| c[0] as char)
                    .collect();
                if seen.insert(s.clone()) {
                    out.push(s);
                }
            }
        } else {
            j += 2;
        }
    }
    out
}

/// Evaluate rules over explicit evidence sets (shared by unit tests, CLI, and Studio).
pub fn evaluate_capa_rules(
    sample_name: &str,
    rules: &[CapaRuleDef],
    imports: &[String],
    hash_apis: &[String],
    strings: &[String],
) -> CapaMapReport {
    let imp_lower: BTreeMap<String, String> = imports
        .iter()
        .map(|s| (s.to_ascii_lowercase(), s.clone()))
        .collect();
    let hash_lower: BTreeMap<String, String> = hash_apis
        .iter()
        .map(|s| (s.to_ascii_lowercase(), s.clone()))
        .collect();
    let str_lower: Vec<(String, &str)> = strings
        .iter()
        .map(|s| (s.to_ascii_lowercase(), s.as_str()))
        .collect();

    let mut matches = Vec::new();
    let mut tactics_summary: BTreeMap<String, usize> = BTreeMap::new();

    for rule in rules {
        let mut evidence = Vec::new();
        let mut seen_ev = BTreeSet::new();
        for api in &rule.apis {
            let key = api.to_ascii_lowercase();
            if let Some(orig) = imp_lower.get(&key) {
                let ev = format!("api:{orig}");
                if seen_ev.insert(ev.clone()) {
                    evidence.push(ev);
                }
            }
            if let Some(orig) = hash_lower.get(&key) {
                let ev = format!("hash:{orig}");
                if seen_ev.insert(ev.clone()) {
                    evidence.push(ev);
                }
            }
        }
        for needle in &rule.strings {
            let key = needle.to_ascii_lowercase();
            if let Some((_, orig)) = str_lower.iter().find(|(low, _)| low.contains(&key)) {
                let snippet: String = orig.chars().take(64).collect();
                let ev = format!("string:{snippet}");
                if seen_ev.insert(ev.clone()) {
                    evidence.push(ev);
                }
            }
        }
        let min_req = rule.min_hits.max(1);
        if evidence.len() >= min_req {
            let confidence = if evidence.len() >= min_req + 2 {
                "high"
            } else if evidence.len() >= min_req + 1 {
                "medium"
            } else {
                "low"
            };
            *tactics_summary.entry(rule.tactic.clone()).or_insert(0) += 1;
            matches.push(CapaMatch {
                technique_id: rule.id.clone(),
                name: rule.name.clone(),
                tactic: rule.tactic.clone(),
                confidence,
                hit_count: evidence.len(),
                evidence,
            });
        }
    }

    CapaMapReport {
        status: "complete",
        sample_name: sample_name.to_owned(),
        rules_evaluated: rules.len(),
        imports_seen: imports.len(),
        api_hashes_resolved: hash_apis.len(),
        strings_scanned: strings.len(),
        matches,
        tactics_summary,
        message: None,
    }
}

pub fn map_bytes(
    sample_name: &str,
    bytes: &[u8],
    extra_rules_path: Option<&Path>,
) -> Result<CapaMapReport> {
    ensure!(
        bytes.len() <= MAX_CAPA_BYTES,
        "sample exceeds capa-map limit"
    );
    let rules = load_rules(extra_rules_path)?;

    let mut imports = Vec::new();
    let mut imp_seen = BTreeSet::new();
    if let Ok(obj) = object::File::parse(bytes)
        && let Ok(list) = obj.imports()
    {
        for imp in list.flatten() {
            if let object::NameOrOrdinal::Name(raw) = imp.name() {
                let s = String::from_utf8_lossy(raw).into_owned();
                if !s.is_empty() && imp_seen.insert(s.clone()) {
                    imports.push(s);
                }
            }
        }
    }

    let hash_report =
        api_hash::resolve_api_hashes_bytes(bytes, sample_name, &[], api_hash::HashAlgo::all()).ok();
    let hash_apis: Vec<String> = hash_report
        .as_ref()
        .map(|r| {
            r.matches
                .iter()
                .map(|m| m.function.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        })
        .unwrap_or_default();

    let mut strings = extract_printable_strings(bytes);
    if let Ok(dec) = string_decode::decode_strings_bytes(bytes, sample_name) {
        for s in dec.decoded {
            if strings.len() < 32_768 {
                strings.push(s.value);
            }
        }
    }
    // Also surface any IOCs discovered by malware-triage as string evidence.
    if let Ok(triage) = malware_triage::triage_bytes(bytes, sample_name, None) {
        strings.extend(triage.iocs.urls.into_iter().take(64));
        strings.extend(triage.iocs.registry_persistence.into_iter().take(64));
    }

    Ok(evaluate_capa_rules(
        sample_name,
        &rules,
        &imports,
        &hash_apis,
        &strings,
    ))
}

pub fn map_path(
    path: &Path,
    zip_password: Option<&str>,
    extra_rules_path: Option<&Path>,
) -> Result<CapaMapReport> {
    let (name, bytes) = load_input_bytes_maybe_zip(path, zip_password, None)?;
    map_bytes(&name, &bytes, extra_rules_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capa_map_detects_injection_ransomware_and_persistence_with_evidence() {
        let rules = load_rules(None).unwrap();
        assert!(rules.len() >= 11);
        let imports = vec![
            "VirtualAllocEx".to_owned(),
            "WriteProcessMemory".to_owned(),
            "CreateRemoteThread".to_owned(),
            "CryptEncrypt".to_owned(),
            "CryptGenKey".to_owned(),
            "RegSetValueExW".to_owned(),
            "IsDebuggerPresent".to_owned(),
        ];
        let hash_apis = vec!["SetWindowsHookExW".to_owned()];
        let strings = vec![
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run".to_owned(),
            "HOW_TO_RECOVER.txt".to_owned(),
            "http://192.0.2.10/beacon".to_owned(),
        ];
        let rep = evaluate_capa_rules("sim.exe", &rules, &imports, &hash_apis, &strings);
        let ids: BTreeSet<&str> = rep
            .matches
            .iter()
            .map(|m| m.technique_id.as_str())
            .collect();
        for expected in ["T1055", "T1056.001", "T1486", "T1547", "T1497", "T1071"] {
            assert!(ids.contains(expected), "missing {expected} in {ids:?}");
        }
        let inj = rep
            .matches
            .iter()
            .find(|m| m.technique_id == "T1055")
            .unwrap();
        assert_eq!(inj.confidence, "medium");
        assert!(inj.evidence.iter().any(|e| e == "api:VirtualAllocEx"));
    }

    #[test]
    fn capa_map_bytes_scans_synthetic_buffer() {
        let data = b"VirtualAllocEx WriteProcessMemory CurrentVersion\\Run VBOX http://192.0.2.5/a";
        let rep = map_bytes("synthetic.bin", data, None).unwrap();
        let ids: BTreeSet<&str> = rep
            .matches
            .iter()
            .map(|m| m.technique_id.as_str())
            .collect();
        assert!(ids.contains("T1547"));
        assert!(ids.contains("T1497"));
        assert!(ids.contains("T1071"));
    }
}

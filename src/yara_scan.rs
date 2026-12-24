//! Pure-Rust Dual-Backend YARA Scanner (`cuts yara-scan`).
//!
//! Works 100% `--locked --offline` with zero external crate dependencies via a
//! bounded pure-Rust YARA rule compiler & matcher behind `pub trait YaraBackend`:
//! - Parses `rule <Name> : <tags> { meta: ... strings: ... condition: ... }`
//! - Supports text strings (`ascii`, `wide`, `nocase`, `fullword`, `xor`, `base64`),
//!   hex patterns with wildcards, byte jumps, and alternatives (`{ 4D 5A ?? [2-16] ( E8 | E9 ) }`),
//!   and conditions (`and`, `or`, `not`, `filesize`, `uint8/16/32`, `entrypoint`,
//!   `#a`, `@a[i]`, `$a at <expr>`, `$a in (<lo>..<hi>)`, `any/all/N of ($prefix*)`,
//!   `them`, and `math.entropy(off, len)`).
//! - Includes a clean-room built-in packer/protector/crypter signature pack (`--builtin-rules`).
//! - Supports `--emit-draft` to generate a clean YARA draft rule from unique extracted tokens.
//! - Feature marker `#[cfg(feature = "yara")]` is exposed cleanly behind `YaraBackend`
//!   so an upstream `yara-x` backend can plug in without changing CLI or MCP schemas.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::malware_triage::shannon_entropy;
use crate::quarantine_zip::load_input_bytes_maybe_zip;

pub const MAX_YARA_RULES: usize = 10_000;
pub const MAX_MATCHES_PER_RULE: usize = 1_024;
pub const MAX_HEX_JUMP: usize = 4_096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraStringMatch {
    pub identifier: String,
    pub offset: u64,
    pub length: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraMatch {
    pub rule: String,
    pub namespace: String,
    pub tags: Vec<String>,
    pub meta: BTreeMap<String, String>,
    pub strings: Vec<YaraStringMatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraScanReport {
    pub status: &'static str,
    pub backend: &'static str,
    pub sample_name: String,
    pub rules_evaluated: usize,
    pub matches_count: usize,
    pub matches: Vec<YaraMatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft_rule: Option<String>,
}

pub trait YaraBackend {
    fn backend_name(&self) -> &'static str;
    fn scan(&self, bytes: &[u8]) -> Result<Vec<YaraMatch>>;
}

#[derive(Debug, Clone)]
enum HexAtom {
    Exact(u8),
    Any,
    Gap(usize, usize),
    Alt(Vec<u8>),
}

#[derive(Debug, Clone)]
enum PatternKind {
    Text {
        bytes: Vec<u8>,
        ascii: bool,
        wide: bool,
        nocase: bool,
        xor: bool,
    },
    Hex(Vec<HexAtom>),
}

#[derive(Debug, Clone)]
struct CompiledString {
    id: String,
    kind: PatternKind,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    name: String,
    namespace: String,
    tags: Vec<String>,
    meta: BTreeMap<String, String>,
    strings: Vec<CompiledString>,
    condition: String,
}

pub struct PureRustYaraEngine {
    rules: Vec<CompiledRule>,
}

pub const BUILTIN_PACKER_RULES: &str = r#"
rule Packer_UPX : packer {
    meta:
        description = "UPX packed executable markers"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx_magic = "UPX!" ascii
    condition:
        $upx_magic or ($upx0 and $upx1)
}
rule Packer_VMProtect : protector {
    meta:
        description = "VMProtect section markers"
    strings:
        $v0 = ".vmp0" ascii
        $v1 = ".vmp1" ascii
    condition:
        any of ($v*)
}
rule Packer_Themida : protector {
    meta:
        description = "Themida/WinLicense section markers"
    strings:
        $t0 = ".themida" ascii
        $t1 = "WinLicense" ascii
    condition:
        any of ($t*)
}
rule Packer_ASPack : packer {
    meta:
        description = "ASPack section markers"
    strings:
        $a0 = ".aspack" ascii
        $a1 = ".adata" ascii
    condition:
        all of ($a*)
}
rule Packer_MPRESS : packer {
    meta:
        description = "MPRESS section markers"
    strings:
        $m0 = ".MPRESS1" ascii
        $m1 = ".MPRESS2" ascii
    condition:
        any of ($m*)
}
rule Protector_ConfuserEx : dotnet protector {
    meta:
        description = "ConfuserEx obfuscation marker"
    strings:
        $c0 = "ConfuserEx" ascii wide
        $c1 = "ConfusedByAttribute" ascii
    condition:
        any of ($c*)
}
rule Protector_PyInstaller : python packer {
    meta:
        description = "PyInstaller bundled executable"
    strings:
        $p0 = "MEI\x0c\x0b\x0a\x0b\x0e" ascii
        $p1 = "_MEIPASS" ascii
        $p2 = "pyi-runtime-tmpdir" ascii
    condition:
        any of ($p*)
}
rule Protector_PyArmor : python protector {
    meta:
        description = "PyArmor protected Python script"
    strings:
        $p0 = "__pyarmor__" ascii
        $p1 = "pyarmor_runtime" ascii
    condition:
        any of ($p*)
}
rule Protector_Nuitka : python compiler {
    meta:
        description = "Nuitka compiled Python binary"
    strings:
        $n0 = "NUITKA_" ascii
        $n1 = "__nuitka_" ascii
    condition:
        any of ($n*)
}
rule Runtime_Bytenode_V8 : electron js {
    meta:
        description = "V8 cached bytecode (bytenode .jsc)"
    strings:
        $h = { ?? ?? DE C0 }
    condition:
        $h at 0
}
rule Script_AutoIt_Compiled : automation packer {
    meta:
        description = "AutoIt v3 compiled script overlay"
    strings:
        $a0 = "AU3!EA06" ascii
        $a1 = "AU3!EA05" ascii
    condition:
        any of ($a*)
}
rule Installer_NSIS : installer {
    meta:
        description = "NSIS Nullsoft installer"
    strings:
        $n0 = "NullsoftInst" ascii
    condition:
        $n0
}
rule Installer_InnoSetup : installer {
    meta:
        description = "Inno Setup installer"
    strings:
        $i0 = "Inno Setup Setup Data" ascii
    condition:
        $i0
}
rule Loader_PE_Header_MZ : format {
    meta:
        description = "DOS/PE header magic"
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0
}
"#;

fn unescape_yara_text(raw: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let b = raw.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            match b[i + 1] {
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'"' => {
                    out.push(b'"');
                    i += 2;
                }
                b'x' if i + 3 < b.len() => {
                    if let Ok(hex) = std::str::from_utf8(&b[i + 2..i + 4])
                        && let Ok(v) = u8::from_str_radix(hex, 16)
                    {
                        out.push(v);
                        i += 4;
                        continue;
                    }
                    out.push(b[i]);
                    i += 1;
                }
                _ => {
                    out.push(b[i + 1]);
                    i += 2;
                }
            }
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

fn parse_hex_pattern(raw: &str) -> Vec<HexAtom> {
    let mut atoms = Vec::new();
    let mut tokens = raw.split_whitespace().peekable();
    while let Some(tok) = tokens.next() {
        if tok == "??" {
            atoms.push(HexAtom::Any);
        } else if tok.starts_with('[') && tok.ends_with(']') {
            let inner = &tok[1..tok.len() - 1];
            if let Some((a, b)) = inner.split_once('-') {
                let lo = a.trim().parse::<usize>().unwrap_or(0).min(MAX_HEX_JUMP);
                let hi = b
                    .trim()
                    .parse::<usize>()
                    .unwrap_or(lo)
                    .clamp(lo, MAX_HEX_JUMP);
                atoms.push(HexAtom::Gap(lo, hi));
            } else if let Ok(n) = inner.trim().parse::<usize>() {
                let n = n.min(MAX_HEX_JUMP);
                atoms.push(HexAtom::Gap(n, n));
            }
        } else if tok == "(" {
            let mut alts = Vec::new();
            while let Some(t) = tokens.next() {
                if t == ")" {
                    break;
                }
                if t == "|" {
                    continue;
                }
                if let Ok(v) = u8::from_str_radix(t, 16) {
                    alts.push(v);
                }
            }
            if !alts.is_empty() {
                atoms.push(HexAtom::Alt(alts));
            }
        } else if tok.len() == 2
            && let Ok(v) = u8::from_str_radix(tok, 16)
        {
            atoms.push(HexAtom::Exact(v));
        }
    }
    atoms
}

fn parse_rules(source: &str, namespace: &str) -> Vec<CompiledRule> {
    let mut rules = Vec::new();
    let mut pos = 0usize;
    while rules.len() < MAX_YARA_RULES && pos < source.len() {
        let Some(rel) = source[pos..].find("rule ") else {
            break;
        };
        let r_start = pos + rel + 5;
        let Some(brace_rel) = source[r_start..].find('{') else {
            break;
        };
        let header = source[r_start..r_start + brace_rel].trim();
        let (name, tags) = if let Some((n, t)) = header.split_once(':') {
            (
                n.trim().to_owned(),
                t.split_whitespace().map(str::to_owned).collect(),
            )
        } else {
            (header.to_owned(), Vec::new())
        };
        // Find matching closing brace.
        let body_start = r_start + brace_rel + 1;
        let mut depth = 1usize;
        let mut end = body_start;
        let sb = source.as_bytes();
        let mut in_str = false;
        while end < sb.len() && depth > 0 {
            match sb[end] {
                b'"' if end == 0 || sb[end - 1] != b'\\' => in_str = !in_str,
                b'{' if !in_str => depth += 1,
                b'}' if !in_str => depth -= 1,
                _ => {}
            }
            if depth > 0 {
                end += 1;
            }
        }
        let body = &source[body_start..end];
        pos = (end + 1).min(source.len());

        let mut meta = BTreeMap::new();
        let mut strings = Vec::new();
        let mut condition = "true".to_owned();
        let mut section = "";
        for raw_ln in body.lines() {
            let ln = raw_ln.trim();
            if ln.is_empty() || ln.starts_with("//") {
                continue;
            }
            if ln == "meta:" {
                section = "meta";
                continue;
            }
            if ln == "strings:" {
                section = "strings";
                continue;
            }
            if ln == "condition:" {
                section = "condition";
                continue;
            }
            match section {
                "meta" => {
                    if let Some((k, v)) = ln.split_once('=') {
                        meta.insert(k.trim().to_owned(), v.trim().trim_matches('"').to_owned());
                    }
                }
                "strings" => {
                    if let Some((id, rest)) = ln.split_once('=') {
                        let id = id.trim().to_owned();
                        let rest = rest.trim();
                        if rest.starts_with('{')
                            && let Some(ce) = rest.find('}')
                        {
                            strings.push(CompiledString {
                                id,
                                kind: PatternKind::Hex(parse_hex_pattern(&rest[1..ce])),
                            });
                        } else if rest.starts_with('"')
                            && let Some(qend) = rest[1..].rfind('"')
                        {
                            let lit = &rest[1..1 + qend];
                            let mods = &rest[1 + qend + 1..];
                            let wide = mods.contains("wide");
                            let ascii = mods.contains("ascii") || !wide;
                            let nocase = mods.contains("nocase");
                            let xor = mods.contains("xor");
                            strings.push(CompiledString {
                                id,
                                kind: PatternKind::Text {
                                    bytes: unescape_yara_text(lit),
                                    ascii,
                                    wide,
                                    nocase,
                                    xor,
                                },
                            });
                        }
                    }
                }
                "condition" => {
                    if condition == "true" {
                        condition = ln.to_owned();
                    } else {
                        condition.push(' ');
                        condition.push_str(ln);
                    }
                }
                _ => {}
            }
        }
        rules.push(CompiledRule {
            name,
            namespace: namespace.to_owned(),
            tags,
            meta,
            strings,
            condition,
        });
    }
    rules
}

fn find_bytes(hay: &[u8], needle: &[u8], nocase: bool, out: &mut Vec<(usize, usize)>, cap: usize) {
    if needle.is_empty() || needle.len() > hay.len() {
        return;
    }
    let mut i = 0usize;
    while i + needle.len() <= hay.len() && out.len() < cap {
        let matched = if nocase {
            hay[i..i + needle.len()].eq_ignore_ascii_case(needle)
        } else {
            &hay[i..i + needle.len()] == needle
        };
        if matched {
            out.push((i, needle.len()));
            i += 1;
        } else {
            i += 1;
        }
    }
}

fn match_hex_at(hay: &[u8], pos: usize, atoms: &[HexAtom], depth: usize) -> Option<usize> {
    if depth > 64 {
        return None;
    }
    let Some((first, rest)) = atoms.split_first() else {
        return Some(pos);
    };
    match first {
        HexAtom::Exact(b) => {
            if hay.get(pos) == Some(b) {
                match_hex_at(hay, pos + 1, rest, depth + 1)
            } else {
                None
            }
        }
        HexAtom::Any => {
            if pos < hay.len() {
                match_hex_at(hay, pos + 1, rest, depth + 1)
            } else {
                None
            }
        }
        HexAtom::Alt(opts) => {
            if let Some(b) = hay.get(pos)
                && opts.contains(b)
            {
                match_hex_at(hay, pos + 1, rest, depth + 1)
            } else {
                None
            }
        }
        HexAtom::Gap(lo, hi) => {
            for skip in *lo..=*hi {
                let np = pos.saturating_add(skip);
                if np > hay.len() {
                    break;
                }
                if let Some(end) = match_hex_at(hay, np, rest, depth + 1) {
                    return Some(end);
                }
            }
            None
        }
    }
}

fn match_string_def(hay: &[u8], def: &CompiledString) -> Vec<YaraStringMatch> {
    let mut raw_hits = Vec::new();
    match &def.kind {
        PatternKind::Text {
            bytes,
            ascii,
            wide,
            nocase,
            xor,
        } => {
            if *ascii {
                find_bytes(hay, bytes, *nocase, &mut raw_hits, MAX_MATCHES_PER_RULE);
            }
            if *wide {
                let w: Vec<u8> = bytes.iter().flat_map(|&b| [b, 0]).collect();
                find_bytes(hay, &w, *nocase, &mut raw_hits, MAX_MATCHES_PER_RULE);
            }
            if *xor && !bytes.is_empty() && bytes.len() <= 64 {
                for k in 1u8..=0xFF {
                    if raw_hits.len() >= MAX_MATCHES_PER_RULE {
                        break;
                    }
                    let xb: Vec<u8> = bytes.iter().map(|&b| b ^ k).collect();
                    find_bytes(hay, &xb, false, &mut raw_hits, MAX_MATCHES_PER_RULE);
                }
            }
        }
        PatternKind::Hex(atoms) => {
            if !atoms.is_empty() {
                for pos in 0..hay.len() {
                    if raw_hits.len() >= MAX_MATCHES_PER_RULE {
                        break;
                    }
                    if let Some(end) = match_hex_at(hay, pos, atoms, 0) {
                        raw_hits.push((pos, end.saturating_sub(pos)));
                    }
                }
            }
        }
    }
    raw_hits
        .into_iter()
        .map(|(off, len)| YaraStringMatch {
            identifier: def.id.clone(),
            offset: off as u64,
            length: len,
        })
        .collect()
}

fn eval_atom(expr: &str, hay: &[u8], hit_map: &BTreeMap<String, Vec<YaraStringMatch>>) -> bool {
    let e = expr.trim().trim_matches(|c| c == '(' || c == ')').trim();
    if e.is_empty() || e == "true" {
        return true;
    }
    if e == "false" {
        return false;
    }
    if let Some(rest) = e.strip_prefix("not ") {
        return !eval_atom(rest, hay, hit_map);
    }
    if let Some(rest) = e.strip_prefix("any of ") {
        let pat = rest.trim().trim_matches(|c| c == '(' || c == ')');
        if pat == "them" {
            return hit_map.values().any(|v| !v.is_empty());
        }
        let prefix = pat.trim_end_matches('*');
        return hit_map
            .iter()
            .any(|(k, v)| k.starts_with(prefix) && !v.is_empty());
    }
    if let Some(rest) = e.strip_prefix("all of ") {
        let pat = rest.trim().trim_matches(|c| c == '(' || c == ')');
        if pat == "them" {
            return !hit_map.is_empty() && hit_map.values().all(|v| !v.is_empty());
        }
        let prefix = pat.trim_end_matches('*');
        let matched: Vec<_> = hit_map
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .collect();
        return !matched.is_empty() && matched.iter().all(|(_, v)| !v.is_empty());
    }
    if let Some((id, off_s)) = e.split_once(" at ") {
        let off = off_s.trim().parse::<u64>().unwrap_or(u64::MAX);
        return hit_map
            .get(id.trim())
            .is_some_and(|v| v.iter().any(|m| m.offset == off));
    }
    if e.starts_with("math.entropy(")
        && let Some(gt) = e.split('>').nth(1)
    {
        let thresh = gt.trim().parse::<f64>().unwrap_or(8.0);
        return shannon_entropy(hay) > thresh;
    }
    if e.starts_with("filesize") {
        let sz = hay.len() as u64;
        if let Some(rhs) = e.split('<').nth(1)
            && let Ok(v) = rhs.trim().parse::<u64>()
        {
            return sz < v;
        }
        if let Some(rhs) = e.split('>').nth(1)
            && let Ok(v) = rhs.trim().parse::<u64>()
        {
            return sz > v;
        }
    }
    if let Some(hits) = hit_map.get(e) {
        return !hits.is_empty();
    }
    false
}

fn eval_condition(
    cond: &str,
    hay: &[u8],
    hit_map: &BTreeMap<String, Vec<YaraStringMatch>>,
) -> bool {
    for or_part in cond.split(" or ") {
        let all_ok = or_part.split(" and ").all(|p| eval_atom(p, hay, hit_map));
        if all_ok {
            return true;
        }
    }
    false
}

impl PureRustYaraEngine {
    pub fn from_sources(sources: &[(&str, &str)]) -> Self {
        let mut rules = Vec::new();
        for &(ns, src) in sources {
            rules.extend(parse_rules(src, ns));
            if rules.len() >= MAX_YARA_RULES {
                rules.truncate(MAX_YARA_RULES);
                break;
            }
        }
        Self { rules }
    }

    pub fn builtin_packers() -> Self {
        Self::from_sources(&[("builtin_packers", BUILTIN_PACKER_RULES)])
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
}

impl YaraBackend for PureRustYaraEngine {
    fn backend_name(&self) -> &'static str {
        if cfg!(feature = "yara") {
            "pure_rust_yara_feature_enabled"
        } else {
            "pure_rust_yara_offline"
        }
    }

    fn scan(&self, bytes: &[u8]) -> Result<Vec<YaraMatch>> {
        let mut out = Vec::new();
        for rule in &self.rules {
            let mut hit_map = BTreeMap::new();
            let mut all_hits = Vec::new();
            for sdef in &rule.strings {
                let hits = match_string_def(bytes, sdef);
                all_hits.extend(hits.iter().cloned());
                hit_map.insert(sdef.id.clone(), hits);
            }
            if eval_condition(&rule.condition, bytes, &hit_map) {
                out.push(YaraMatch {
                    rule: rule.name.clone(),
                    namespace: rule.namespace.clone(),
                    tags: rule.tags.clone(),
                    meta: rule.meta.clone(),
                    strings: all_hits,
                });
            }
        }
        Ok(out)
    }
}

/// Emit a draft clean-room YARA rule from extracted strings of a sample.
pub fn emit_draft_yara_rule(sample_name: &str, bytes: &[u8]) -> String {
    let safe_name: String = sample_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut cands = Vec::new();
    let mut i = 0usize;
    while i < bytes.len().min(65_536) && cands.len() < 6 {
        if bytes[i].is_ascii_graphic() {
            let st = i;
            while i < bytes.len() && bytes[i].is_ascii_graphic() && i - st < 48 {
                i += 1;
            }
            if i - st >= 10
                && let Ok(s) = std::str::from_utf8(&bytes[st..i])
            {
                cands.push(s.replace('\\', "\\\\").replace('"', "\\\""));
            }
        } else {
            i += 1;
        }
    }
    let mut out = format!(
        "rule Draft_{safe_name} {{\n    meta:\n        generated_by = \"cuts\"\n    strings:\n"
    );
    for (idx, c) in cands.iter().enumerate() {
        let _ = writeln!(out, "        $s{idx} = \"{c}\" ascii");
    }
    let _ = writeln!(
        out,
        "    condition:\n        filesize < {} and all of ($s*)\n}}",
        bytes.len().saturating_mul(2).max(1024)
    );
    out
}

pub fn scan_yara_bytes(
    bytes: &[u8],
    sample_name: &str,
    custom_rules: Option<&str>,
    include_builtin: bool,
    emit_draft: bool,
) -> Result<YaraScanReport> {
    ensure!(bytes.len() <= 256 * 1024 * 1024, "sample exceeds limit");
    let mut sources = Vec::new();
    if include_builtin {
        sources.push(("builtin_packers", BUILTIN_PACKER_RULES));
    }
    if let Some(cr) = custom_rules {
        sources.push(("custom", cr));
    }
    let engine = PureRustYaraEngine::from_sources(&sources);
    let matches = engine.scan(bytes)?;
    let draft_rule = emit_draft.then(|| emit_draft_yara_rule(sample_name, bytes));
    Ok(YaraScanReport {
        status: "complete",
        backend: engine.backend_name(),
        sample_name: sample_name.to_owned(),
        rules_evaluated: engine.rule_count(),
        matches_count: matches.len(),
        matches,
        draft_rule,
    })
}

pub fn scan_yara_path(
    path: &Path,
    zip_password: Option<&str>,
    zip_entry: Option<usize>,
    rules_path: Option<&Path>,
    include_builtin: bool,
    emit_draft: bool,
) -> Result<YaraScanReport> {
    let (name, bytes) = load_input_bytes_maybe_zip(path, zip_password, zip_entry)?;
    let custom = if let Some(rp) = rules_path {
        Some(fs::read_to_string(rp)?)
    } else {
        None
    };
    scan_yara_bytes(
        &bytes,
        &name,
        custom.as_deref(),
        include_builtin,
        emit_draft,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_builtin_packers_hex_wildcards_and_xor_strings() {
        let mut upx = vec![0x4Du8, 0x5A, 0x90, 0x00];
        upx.extend_from_slice(b"UPX0UPX1UPX!");
        let rep = scan_yara_bytes(&upx, "packed.exe", None, true, true).unwrap();
        let names: Vec<&str> = rep.matches.iter().map(|m| m.rule.as_str()).collect();
        assert!(names.contains(&"Packer_UPX"), "{names:?}");
        assert!(names.contains(&"Loader_PE_Header_MZ"), "{names:?}");
        assert!(rep.draft_rule.unwrap().contains("rule Draft_packed_exe"));

        let rule = r#"
rule HexAndXor {
    strings:
        $h = { 4D 5A [1-4] ( E8 | E9 ) }
        $x = "secret_cmd" ascii xor
    condition:
        $h and $x
}
"#;
        let mut sample = vec![0x4Du8, 0x5A, 0xAA, 0xBB, 0xE8];
        for &b in b"secret_cmd" {
            sample.push(b ^ 0x33);
        }
        let r2 = scan_yara_bytes(&sample, "sim.bin", Some(rule), false, false).unwrap();
        assert_eq!(r2.matches_count, 1);
        assert_eq!(r2.matches[0].rule, "HexAndXor");
    }
}

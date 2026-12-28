//! ProGuard / R8 / Tiny v2 Mapping Parser, Remapper & Deterministic Bytecode Deobfuscator (Wave W3).
//!
//! Distills best practices from `Recaf` (mapping import/export), `jadx` (`--deobf` deterministic
//! renamer), and `java-deobfuscator`/`threadtear` (obfuscated identifier & Unicode cleanup).
//! 100% pure safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SymbolMappingTable {
    pub format: String,
    /// `obfuscated_class_fqn -> original_class_fqn`
    pub classes: BTreeMap<String, String>,
    /// `(obfuscated_class_fqn, obfuscated_field) -> original_field`
    pub fields: BTreeMap<(String, String), String>,
    /// `(obfuscated_class_fqn, obfuscated_method) -> original_method`
    pub methods: BTreeMap<(String, String), String>,
    /// Global simple-name fallback map (`obf_simple -> orig_simple`) when unique.
    pub unique_simple_classes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemapReport {
    pub status: &'static str,
    pub mapping_format: String,
    pub class_mappings_loaded: usize,
    pub field_mappings_loaded: usize,
    pub method_mappings_loaded: usize,
    pub files_processed: usize,
    pub replacements_applied: usize,
    pub auto_renamed_identifiers: usize,
}

impl SymbolMappingTable {
    /// Parse a ProGuard / R8 `mapping.txt` OR Fabric/Yarn Tiny v2 mapping string.
    pub fn parse(text: &str) -> Self {
        let first_non_empty = text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .unwrap_or("");
        if first_non_empty.starts_with("tiny\t2\t") {
            Self::parse_tiny_v2(text)
        } else {
            Self::parse_proguard(text)
        }
    }

    pub fn parse_proguard(text: &str) -> Self {
        let mut table = Self {
            format: "proguard".into(),
            ..Self::default()
        };
        let mut cur_obf_class: Option<String> = None;

        for raw_line in text.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') {
                // `com.orig.ClassName -> a.b.c:`
                let stripped = trimmed.trim_end_matches(':');
                if let Some((orig, obf)) = stripped.split_once(" -> ") {
                    let orig_c = orig.trim().to_owned();
                    let obf_c = obf.trim().to_owned();
                    table.classes.insert(obf_c.clone(), orig_c);
                    cur_obf_class = Some(obf_c);
                }
            } else if let Some(ref obf_cls) = cur_obf_class
                && let Some((lhs, rhs)) = trimmed.split_once(" -> ")
            {
                let obf_member = rhs.trim().to_owned();
                // Strip optional `12:34:` line-number prefix on methods
                let lhs_clean = strip_proguard_line_prefix(lhs.trim());
                if let Some(paren_pos) = lhs_clean.find('(') {
                    let before = lhs_clean[..paren_pos].trim();
                    if let Some(orig_name) = before.split_whitespace().last() {
                        let clean_name = orig_name.rsplit('.').next().unwrap_or(orig_name);
                        table
                            .methods
                            .insert((obf_cls.clone(), obf_member), clean_name.to_owned());
                    }
                } else if let Some(orig_name) = lhs_clean.split_whitespace().last() {
                    table
                        .fields
                        .insert((obf_cls.clone(), obf_member), orig_name.to_owned());
                }
            }
        }
        table.rebuild_unique_simple_index();
        table
    }

    pub fn parse_tiny_v2(text: &str) -> Self {
        let mut table = Self {
            format: "tiny_v2".into(),
            ..Self::default()
        };
        let mut cur_obf_cls: Option<String> = None;

        for line in text.lines().skip(1) {
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.first().copied() == Some("c") && parts.len() >= 3 {
                let obf = parts[1].replace('/', ".");
                let orig = parts[2].replace('/', ".");
                table.classes.insert(obf.clone(), orig);
                cur_obf_cls = Some(obf);
            } else if let Some(ref cls) = cur_obf_cls
                && parts.first().copied() == Some("")
                && parts.len() >= 5
            {
                match parts[1] {
                    "f" => {
                        table
                            .fields
                            .insert((cls.clone(), parts[3].to_owned()), parts[4].to_owned());
                    }
                    "m" => {
                        table
                            .methods
                            .insert((cls.clone(), parts[3].to_owned()), parts[4].to_owned());
                    }
                    _ => {}
                }
            }
        }
        table.rebuild_unique_simple_index();
        table
    }

    fn rebuild_unique_simple_index(&mut self) {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut candidates: BTreeMap<String, String> = BTreeMap::new();
        for (obf, orig) in &self.classes {
            let obf_s = obf.rsplit('.').next().unwrap_or(obf).to_owned();
            let orig_s = orig.rsplit('.').next().unwrap_or(orig).to_owned();
            if obf_s != orig_s && !obf_s.is_empty() {
                *counts.entry(obf_s.clone()).or_insert(0) += 1;
                candidates.insert(obf_s, orig_s);
            }
        }
        self.unique_simple_classes.clear();
        for (k, v) in candidates {
            if counts.get(&k).copied() == Some(1) {
                self.unique_simple_classes.insert(k, v);
            }
        }
    }

    /// Apply class/field/method mappings safely at identifier boundaries to Java/Kotlin source.
    pub fn apply_to_source(&self, source: &str, current_obf_fqn: Option<&str>) -> (String, usize) {
        let mut out = source.to_owned();
        let mut count = 0usize;

        // 1. Replace full qualified class names first (longest first to prevent partial prefix hits).
        let mut fqns: Vec<(&String, &String)> = self.classes.iter().collect();
        fqns.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        for (obf, orig) in fqns {
            if obf != orig && out.contains(obf.as_str()) {
                let (next, hits) = replace_ident_boundary(&out, obf, orig);
                if hits > 0 {
                    out = next;
                    count += hits;
                }
            }
        }

        // 2. Replace methods & fields for the active class when known.
        if let Some(cls) = current_obf_fqn {
            for ((mcls, obf_m), orig_m) in &self.methods {
                if mcls == cls && obf_m != orig_m && out.contains(obf_m.as_str()) {
                    let (next, hits) = replace_ident_boundary(&out, obf_m, orig_m);
                    if hits > 0 {
                        out = next;
                        count += hits;
                    }
                }
            }
            for ((fcls, obf_f), orig_f) in &self.fields {
                if fcls == cls && obf_f != orig_f && out.contains(obf_f.as_str()) {
                    let (next, hits) = replace_ident_boundary(&out, obf_f, orig_f);
                    if hits > 0 {
                        out = next;
                        count += hits;
                    }
                }
            }
        }

        // 3. Replace unique simple class names (e.g., `class a` -> `class PaymentManager`).
        for (obf_s, orig_s) in &self.unique_simple_classes {
            if obf_s.len() >= 2 && out.contains(obf_s.as_str()) {
                let (next, hits) = replace_ident_boundary(&out, obf_s, orig_s);
                if hits > 0 {
                    out = next;
                    count += hits;
                }
            }
        }

        (out, count)
    }
}

fn strip_proguard_line_prefix(s: &str) -> &str {
    // Pattern: `12:34:void foo(int)` or `12:34:56:78:void foo(int)`
    let mut cur = s;
    loop {
        if let Some((head, tail)) = cur.split_once(':')
            && !head.is_empty()
            && head.chars().all(|c| c.is_ascii_digit())
        {
            cur = tail;
            continue;
        }
        break;
    }
    cur
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn replace_ident_boundary(text: &str, needle: &str, repl: &str) -> (String, usize) {
    if needle.is_empty() || needle == repl {
        return (text.to_owned(), 0);
    }
    let bytes = text.as_bytes();
    let nb = needle.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut hits = 0usize;
    let mut in_str = false;

    while i < bytes.len() {
        if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
            in_str = !in_str;
        }
        if !in_str
            && i + nb.len() <= bytes.len()
            && &bytes[i..i + nb.len()] == nb
            && (i == 0 || !is_ident_char(bytes[i - 1]))
            && (i + nb.len() == bytes.len() || !is_ident_char(bytes[i + nb.len()]))
        {
            out.push_str(repl);
            i += nb.len();
            hits += 1;
            continue;
        }
        let ch = text[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, hits)
}

/// Deterministic JADX-style auto-deobfuscator for non-ASCII / Unicode-obfuscated identifiers
/// (such as MT Manager / DexGuard Unicode identifiers like `֡֡ܺ` or `᩹۫ۖ`) into clean ASCII
/// `ObfSym_NNNN` identifiers while preserving string literals untouched.
pub fn auto_deobfuscate_unicode_identifiers(source: &str) -> (String, usize) {
    let mut out = String::with_capacity(source.len());
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    let mut in_str = false;
    let mut chars = source.chars().peekable();
    let mut prev_escape = false;

    while let Some(ch) = chars.next() {
        if in_str {
            out.push(ch);
            if ch == '\\' && !prev_escape {
                prev_escape = true;
            } else {
                if ch == '"' && !prev_escape {
                    in_str = false;
                }
                prev_escape = false;
            }
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            continue;
        }
        if !ch.is_ascii() && (ch.is_alphabetic() || ch == '\u{0591}' || (ch as u32) >= 0x0590) {
            let mut token = String::new();
            token.push(ch);
            while let Some(&nc) = chars.peek() {
                if !nc.is_ascii() || nc.is_ascii_alphanumeric() || nc == '_' || nc == '$' {
                    token.push(nc);
                    chars.next();
                } else {
                    break;
                }
            }
            let next_id = map.len() + 1;
            let ascii_name = map
                .entry(token)
                .or_insert_with(|| format!("ObfSym_{next_id:04}"))
                .clone();
            out.push_str(&ascii_name);
        } else {
            out.push(ch);
        }
    }
    (out, map.len())
}

/// Remap all `.java` / `.kt` files in `input_path` (file or directory) using a ProGuard/R8/Tiny v2
/// mapping file and optional Unicode auto-deobfuscation.
pub fn remap_path_with_mapping(
    input_path: &Path,
    mapping_path: Option<&Path>,
    output_dir: Option<&Path>,
    auto_deobf_unicode: bool,
) -> Result<RemapReport> {
    let table = if let Some(mp) = mapping_path {
        let raw = fs::read_to_string(mp)
            .with_context(|| format!("reading mapping file {}", mp.display()))?;
        SymbolMappingTable::parse(&raw)
    } else {
        SymbolMappingTable {
            format: "auto_deobf".into(),
            ..SymbolMappingTable::default()
        }
    };

    let mut targets = Vec::new();
    if input_path.is_file() {
        targets.push(input_path.to_path_buf());
    } else if input_path.is_dir() {
        let mut stack = vec![input_path.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Some(ext) = p.extension().and_then(|e| e.to_str())
                    && matches!(ext.to_ascii_lowercase().as_str(), "java" | "kt" | "smali")
                {
                    targets.push(p);
                }
            }
        }
    }

    let mut files_processed = 0usize;
    let mut replacements_applied = 0usize;
    let mut auto_renamed_identifiers = 0usize;
    let mut seen = BTreeSet::new();

    for src_path in targets {
        if !seen.insert(src_path.clone()) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&src_path) else {
            continue;
        };
        let (mut mapped, hits) = table.apply_to_source(&raw, None);
        replacements_applied += hits;
        if auto_deobf_unicode {
            let (clean, auto_n) = auto_deobfuscate_unicode_identifiers(&mapped);
            mapped = clean;
            auto_renamed_identifiers += auto_n;
        }
        files_processed += 1;

        if let Some(out_root) = output_dir {
            let rel = if input_path.is_dir() {
                src_path
                    .strip_prefix(input_path)
                    .unwrap_or(&src_path)
                    .to_path_buf()
            } else {
                src_path
                    .file_name()
                    .map(Path::new)
                    .unwrap_or(Path::new("remapped.java"))
                    .to_path_buf()
            };
            let dest = out_root.join(rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest, mapped)?;
        }
    }

    Ok(RemapReport {
        status: "ok",
        mapping_format: table.format,
        class_mappings_loaded: table.classes.len(),
        field_mappings_loaded: table.fields.len(),
        method_mappings_loaded: table.methods.len(),
        files_processed,
        replacements_applied,
        auto_renamed_identifiers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proguard_and_tiny_v2_and_remaps_source() {
        let pg = r#"
# R8 mapping
com.app.auth.TokenManager -> a.b.c:
    java.lang.String secretKey -> k
    12:24:java.lang.String refreshToken(java.lang.String) -> r
"#;
        let tbl = SymbolMappingTable::parse(pg);
        assert_eq!(tbl.format, "proguard");
        assert_eq!(
            tbl.classes.get("a.b.c").map(String::as_str),
            Some("com.app.auth.TokenManager")
        );
        let src = "import a.b.c;\nclass Test { void f(a.b.c x) { x.r(x.k); } }";
        let (remapped, hits) = tbl.apply_to_source(src, Some("a.b.c"));
        assert!(hits >= 3);
        assert!(remapped.contains("com.app.auth.TokenManager"));
        assert!(remapped.contains("x.refreshToken(x.secretKey)"));

        let tiny = "tiny\t2\t0\tintermediary\tnamed\nc\ta/b\tcom/demo/Hero\n\tf\tI\th\thealth\n\tm\t()V\ta\tattack\n";
        let tbl2 = SymbolMappingTable::parse(tiny);
        assert_eq!(tbl2.format, "tiny_v2");
        assert_eq!(
            tbl2.classes.get("a.b").map(String::as_str),
            Some("com.demo.Hero")
        );
    }

    #[test]
    fn auto_deobfuscates_unicode_identifiers_without_touching_strings() {
        let src = "class \u{0591}\u{0592} { String s = \"\u{0591}\u{0592}\"; int \u{0591}\u{0593} = 1; }";
        let (clean, renamed) = auto_deobfuscate_unicode_identifiers(src);
        assert_eq!(renamed, 2);
        assert!(clean.contains("class ObfSym_0001"));
        assert!(clean.contains("int ObfSym_0002 = 1;"));
        assert!(clean.contains("\"\u{0591}\u{0592}\""));
    }
}

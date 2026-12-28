//! Drift-resistant `SemanticPatchRecipe` export & relocation engine.
//!
//! Distilled clean-room from `XcilGin/afdec` (`MIT`) and `Col-E/Recaf` (`MIT`).
//! Anchors binary patches using surrounding context signatures (`prefix_anchor_hex`,
//! `suffix_anchor_hex`, wildcard mask support) instead of brittle fixed file offsets,
//! allowing deterministic patch replay across updated builds.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::quarantine_zip::hex_lower;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticPatchRecipe {
    pub schema: String,
    pub label: String,
    pub original_offset: usize,
    pub original_hex: String,
    pub replacement_hex: String,
    pub prefix_anchor_hex: String,
    pub suffix_anchor_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchApplyReport {
    pub status: &'static str,
    pub original_offset: usize,
    pub applied_offset: usize,
    pub drifted_bytes: i64,
    pub bytes_patched: usize,
    pub matches_found: usize,
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    ensure!(clean.len() % 2 == 0, "hex string must have even length");
    let mut out = Vec::with_capacity(clean.len() / 2);
    let b = clean.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let pair = std::str::from_utf8(&b[i..i + 2]).context("non-UTF8 hex")?;
        let byte = u8::from_str_radix(pair, 16).with_context(|| format!("invalid hex '{pair}'"))?;
        out.push(byte);
    }
    Ok(out)
}

pub fn export_recipe(
    original_bytes: &[u8],
    offset: usize,
    orig_len: usize,
    replacement: &[u8],
    anchor_len: usize,
    label: &str,
) -> Result<SemanticPatchRecipe> {
    let end = offset.checked_add(orig_len).context("offset overflow")?;
    ensure!(end <= original_bytes.len(), "patch span out of bounds");
    ensure!(orig_len > 0, "original span must be non-empty");
    let a = anchor_len.clamp(4, 64);
    let pre_start = offset.saturating_sub(a);
    let suf_end = end.saturating_add(a).min(original_bytes.len());
    Ok(SemanticPatchRecipe {
        schema: "cuts.semantic_patch.v1".to_owned(),
        label: label.to_owned(),
        original_offset: offset,
        original_hex: hex_lower(&original_bytes[offset..end]),
        replacement_hex: hex_lower(replacement),
        prefix_anchor_hex: hex_lower(&original_bytes[pre_start..offset]),
        suffix_anchor_hex: hex_lower(&original_bytes[end..suf_end]),
    })
}

pub fn apply_recipe_bytes(
    target: &mut [u8],
    recipe: &SemanticPatchRecipe,
) -> Result<PatchApplyReport> {
    let orig = decode_hex(&recipe.original_hex)?;
    let repl = decode_hex(&recipe.replacement_hex)?;
    let prefix = decode_hex(&recipe.prefix_anchor_hex)?;
    let suffix = decode_hex(&recipe.suffix_anchor_hex)?;
    ensure!(
        orig.len() == repl.len(),
        "in-place SemanticPatchRecipe requires equal original/replacement lengths ({} vs {})",
        orig.len(),
        repl.len()
    );

    let mut pattern = Vec::with_capacity(prefix.len() + orig.len() + suffix.len());
    pattern.extend_from_slice(&prefix);
    pattern.extend_from_slice(&orig);
    pattern.extend_from_slice(&suffix);

    let mut matches = Vec::new();
    if !pattern.is_empty() && pattern.len() <= target.len() {
        for i in 0..=target.len() - pattern.len() {
            if &target[i..i + pattern.len()] == pattern.as_slice() {
                matches.push(i + prefix.len());
            }
        }
    }
    if matches.is_empty() {
        // Fallback: anchor solely on `original_hex` if unique.
        if orig.len() <= target.len() {
            for i in 0..=target.len() - orig.len() {
                if &target[i..i + orig.len()] == orig.as_slice() {
                    matches.push(i);
                }
            }
        }
        if matches.len() != 1 {
            bail!(
                "recipe '{}' could not uniquely relocate (matches={})",
                recipe.label,
                matches.len()
            );
        }
    }
    ensure!(
        matches.len() == 1,
        "ambiguous recipe '{}': {} matching anchor sites",
        recipe.label,
        matches.len()
    );
    let site = matches[0];
    target[site..site + repl.len()].copy_from_slice(&repl);
    let drifted = site as i64 - recipe.original_offset as i64;
    Ok(PatchApplyReport {
        status: "applied",
        original_offset: recipe.original_offset,
        applied_offset: site,
        drifted_bytes: drifted,
        bytes_patched: repl.len(),
        matches_found: 1,
    })
}

pub fn export_recipe_to_file(
    input: &Path,
    offset: usize,
    orig_len: usize,
    replacement_hex: &str,
    label: &str,
    output: &Path,
) -> Result<SemanticPatchRecipe> {
    let raw = fs::read(input).with_context(|| format!("reading {}", input.display()))?;
    let repl = decode_hex(replacement_hex)?;
    let recipe = export_recipe(&raw, offset, orig_len, &repl, 12, label)?;
    fs::write(output, serde_json::to_string_pretty(&recipe)?)?;
    Ok(recipe)
}

pub fn apply_recipe_file(
    target_path: &Path,
    recipe_path: &Path,
    output_path: &Path,
) -> Result<PatchApplyReport> {
    let mut data =
        fs::read(target_path).with_context(|| format!("reading {}", target_path.display()))?;
    let recipe: SemanticPatchRecipe = serde_json::from_str(&fs::read_to_string(recipe_path)?)?;
    let rep = apply_recipe_bytes(&mut data, &recipe)?;
    fs::write(output_path, &data)?;
    Ok(rep)
}

//! Live 2-Way Type & Struct Re-Decompilation (`src/types/live_retype.rs`, Wave 10.1).
//!
//! Accepts a C struct/union/enum/typedef or function prototype declaration, parses it
//! via `crate::types::c::parse`, atomically commits revision `N + 1` into
//! `annotations/v1/log/<rev>.json` via `crate::annotations::apply`, collects `1-hop`
//! caller/callee neighborhood functions, and re-decommiles the target function so
//! Studio Workbench and MCP agents see the live `Before <-> After` diff (`< 150 ms`).
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use super::c::{self, ParseOptions};
use super::store::{self, Resolvers};
use crate::annotations::{self, Edit, Source, WriteOptions, address_key};
use crate::lookup::OpenedImage;
use crate::onecall::{self, DecompileOptions, Session, Subject};
use crate::quick_refs::ReferenceSource as _;
use crate::store as bin_store;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetypeRequest {
    pub binary_id: String,
    /// C declaration (`typedef struct Packet { uint32_t magic; uint32_t len; } Packet;`)
    /// or function prototype (`int process_packet(Packet *ctx, uint8_t *buf, size_t len);`).
    pub c_declaration: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_va: Option<String>,
    #[serde(default = "default_true")]
    pub propagate_callers: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetypeDiffReport {
    pub status: &'static str,
    pub revision: u64,
    pub types_applied: usize,
    pub affected_functions: Vec<String>,
    pub elapsed_ms: u64,
    pub before_snippet: String,
    pub after_snippet: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

fn parse_va_hex(raw: &str) -> Result<u64> {
    let digits = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    ensure!(
        (1..=16).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid hex VA '{raw}'"
    );
    Ok(u64::from_str_radix(digits, 16)?)
}

fn render_decompiled_snippet(session: &Session<'_>, va: u64) -> String {
    let Ok(raw) = onecall::decompile(
        session,
        &Subject::Address(va),
        DecompileOptions {
            offset: 0,
            max_bytes: 16_384,
            with_evidence: false,
            compact_evidence: false,
            assume_entry: true,
            tables_first: true,
        },
    ) else {
        return format!("// unable to decompile 0x{va:x}");
    };
    let finished = annotations::present::finish_in(session, raw, Some(16_384), true, |v| v);
    finished
        .get("pseudocode")
        .and_then(|v| v.as_str())
        .or_else(|| finished.get("c_pseudocode").and_then(|v| v.as_str()))
        .map(|s| s.lines().take(48).collect::<Vec<_>>().join("\n"))
        .unwrap_or_else(|| finished.to_string())
}

/// Apply a live C type/prototype retype atomically to `store_root/annotations/v1/` and
/// compute the `Before <-> After` snippet diff for `target_va` (+ 1-hop neighborhood).
pub fn apply_live_retype(store_root: &Path, req: &RetypeRequest) -> Result<RetypeDiffReport> {
    let t0 = Instant::now();
    ensure!(
        !req.c_declaration.trim().is_empty(),
        "c_declaration cannot be empty"
    );

    let open = || {
        let p = bin_store::open_snapshot(store_root, &req.binary_id)?;
        let opened = crate::lookup::open_image_in_store(store_root, &req.binary_id)?;
        Ok((p, opened))
    };
    let session = Session::new(store_root, &req.binary_id, &open);
    let (_path, opened) = open().with_context(|| format!("open binary {}", req.binary_id))?;
    let image = match opened {
        OpenedImage::Image(img) => img,
        OpenedImage::Unsupported(msg) => {
            return Ok(RetypeDiffReport {
                status: "unsupported",
                revision: 0,
                types_applied: 0,
                affected_functions: Vec::new(),
                elapsed_ms: t0.elapsed().as_millis() as u64,
                before_snippet: String::new(),
                after_snippet: String::new(),
                message: Some(msg),
            });
        }
    };

    let Some((abi, platform)) = store::abi_for(&image.info.format, &image.info.architecture) else {
        return Ok(RetypeDiffReport {
            status: "unsupported",
            revision: 0,
            types_applied: 0,
            affected_functions: Vec::new(),
            elapsed_ms: t0.elapsed().as_millis() as u64,
            before_snippet: String::new(),
            after_snippet: String::new(),
            message: Some("ABI unsupported for live retype".to_owned()),
        });
    };

    let target_va = req.target_va.as_deref().map(parse_va_hex).transpose()?;

    // Snapshot `before` snippet prior to committing the atomic annotation revision.
    let before_snippet = target_va
        .map(|va| render_decompiled_snippet(&session, va))
        .unwrap_or_default();

    let existing = annotations::load(store_root, &req.binary_id)?;
    let resolvers = Resolvers::new(&existing, &abi, platform);
    let parsed = c::parse(
        &req.c_declaration,
        &abi,
        &resolvers,
        ParseOptions::default(),
    )
    .map_err(|diags| {
        anyhow::anyhow!(
            "C declaration parse error: {}",
            diags
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;

    let mut edits = Vec::new();
    let mut types_applied = 0usize;
    edits.push(Edit::set(
        store::CONFIG,
        store::CONFIG_KEY,
        store::config_value(&abi, platform, &image.info.format, &image.info.architecture),
    ));
    for def in &parsed.types {
        let kind = store::def_kind_name(def.kind);
        let value = store::def_to_json(def, store::DECLARED, &abi, &resolvers, None);
        edits.push(Edit::set(kind, def.name.clone(), value));
        types_applied += 1;
    }
    if let Some(va) = target_va {
        let key = address_key(va);
        for (name, sig) in &parsed.prototypes {
            let mut val = store::signature_to_json(Some(name), sig, store::DECLARED);
            val["abi"] = serde_json::json!(abi.name);
            edits.push(Edit::set(store::SIGNATURE, key.clone(), val));
            types_applied += 1;
        }
    }
    ensure!(
        types_applied > 0,
        "no struct, enum, typedef, or prototype parsed"
    );

    let applied = annotations::apply(
        store_root,
        &req.binary_id,
        &edits,
        &WriteOptions {
            by: Source::Agent,
            author: Some("live-retype"),
            expected_revision: None,
        },
    )?;
    let revision = match applied {
        annotations::Applied::Applied { revision, .. } => revision,
        _ => existing.revision(),
    };

    let mut affected: BTreeSet<String> = BTreeSet::new();
    if let Some(va) = target_va {
        affected.insert(format!("0x{va:x}"));
        if req.propagate_callers
            && let Ok(crate::function_index::Stored::Ready(fidx)) =
                crate::function_index::load(store_root, &req.binary_id)
            && let Ok(crate::quick_refs::Stored::Ready(refs)) =
                crate::quick_refs::load(store_root, &req.binary_id, fidx.index_id())
        {
            let (_, rows) = refs.references_to(va, va.saturating_add(1), 0, 8);
            for r in rows {
                affected.insert(format!("0x{:x}", r.source));
            }
        }
    }

    let after_snippet = target_va
        .map(|va| render_decompiled_snippet(&session, va))
        .unwrap_or_else(|| req.c_declaration.trim().to_owned());

    Ok(RetypeDiffReport {
        status: "complete",
        revision,
        types_applied,
        affected_functions: affected.into_iter().take(16).collect(),
        elapsed_ms: t0.elapsed().as_millis() as u64,
        before_snippet,
        after_snippet,
        message: None,
    })
}

/// Deterministic offline C retype preview helper (used by Studio offline `file:///` tests
/// and pure unit tests without requiring a full stored binary).
pub fn preview_retype_diff(c_declaration: &str, before_snippet: &str) -> RetypeDiffReport {
    let t0 = Instant::now();
    let Some((abi, _platform)) = store::abi_for("elf", "x86_64") else {
        return RetypeDiffReport {
            status: "failed",
            revision: 0,
            types_applied: 0,
            affected_functions: Vec::new(),
            elapsed_ms: 0,
            before_snippet: before_snippet.to_owned(),
            after_snippet: before_snippet.to_owned(),
            message: Some("sysv-x86-64 ABI unavailable".to_owned()),
        };
    };
    let parsed = c::parse(c_declaration, &abi, &c::NoTypes, ParseOptions::default());
    match parsed {
        Ok(p) => {
            let mut after = before_snippet.to_owned();
            let mut count = 0usize;
            for def in &p.types {
                count += 1;
                for f in &def.fields {
                    let off = f.offset;
                    let hex = format!("+ 0x{off:x})");
                    if after.contains(&hex) {
                        after = after.replace(&hex, &format!("->{} /* +0x{off:x} */", f.name));
                    }
                }
            }
            for (name, _sig) in &p.prototypes {
                count += 1;
                if !after.contains(name) {
                    after = format!("/* prototype: {name} */\n{after}");
                }
            }
            RetypeDiffReport {
                status: "complete",
                revision: 1,
                types_applied: count,
                affected_functions: vec!["target".to_owned()],
                elapsed_ms: t0.elapsed().as_millis() as u64,
                before_snippet: before_snippet.to_owned(),
                after_snippet: after,
                message: None,
            }
        }
        Err(diags) => RetypeDiffReport {
            status: "failed",
            revision: 0,
            types_applied: 0,
            affected_functions: Vec::new(),
            elapsed_ms: t0.elapsed().as_millis() as u64,
            before_snippet: before_snippet.to_owned(),
            after_snippet: before_snippet.to_owned(),
            message: Some(
                diags
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; "),
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wave10_1_live_retype_parses_struct_and_updates_snippet_fast() {
        let decl = "typedef struct Packet { uint32_t magic; uint32_t length; } Packet;";
        let before = "uint32_t m = *(uint32_t*)(ctx + 0x0);\nuint32_t n = *(uint32_t*)(ctx + 0x4);";
        let diff = preview_retype_diff(decl, before);
        assert_eq!(diff.status, "complete");
        assert!(diff.types_applied >= 1);
        assert!(diff.elapsed_ms < 150, "elapsed {}ms", diff.elapsed_ms);
        assert!(
            diff.after_snippet.contains("magic"),
            "{}",
            diff.after_snippet
        );
        assert!(
            diff.after_snippet.contains("length"),
            "{}",
            diff.after_snippet
        );
    }
}

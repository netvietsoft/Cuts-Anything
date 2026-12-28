//! Clean-room `.wxapkg` mini-app bundle unpacker (`cuts wxapkg-unpack`).
//!
//! Parses standard unencrypted `0xBE .. 0xED` mini-app packages, sanitizes all extracted
//! paths, summarizes `app-config.json` / `game.json`, and routes `.js` entries through
//! `crate::js_deobf_unpack`.
//!
//! Encrypted `V1MMWX` archives are reported honestly as `"encrypted"` with zero decryption
//! or bypass logic.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls. Zero untrusted execution.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::js_deobf_unpack;

const MAX_WXAPKG_BYTES: usize = 128 * 1024 * 1024;
const MAX_WXAPKG_FILES: usize = 4_096;
const MAX_DEOBF_JS_FILES: usize = 16;
const MAX_DEOBF_JS_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WxapkgEntrySummary {
    pub path: String,
    pub offset: usize,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WxapkgReport {
    pub status: &'static str,
    pub encrypted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub file_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_page: Option<String>,
    pub pages: Vec<String>,
    pub subpackages_count: usize,
    pub js_deobfuscated_count: usize,
    pub entries: Vec<WxapkgEntrySummary>,
    pub written_files: Vec<String>,
}

fn r_u32_be(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn sanitize_wx_path(raw: &str) -> Option<String> {
    let norm = raw.trim().replace('\\', "/");
    let mut parts = Vec::new();
    for seg in norm.split('/') {
        let s = seg.trim();
        if s.is_empty() || s == "." || s == ".." {
            continue;
        }
        let clean: String = s
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if !clean.is_empty() && clean != "." && clean != ".." {
            parts.push(clean.chars().take(64).collect::<String>());
        }
        if parts.len() >= 12 {
            break;
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Inspect or unpack a `.wxapkg` mini-app bundle from raw bytes.
pub fn unpack_wxapkg_bytes(bytes: &[u8], out_dir: Option<&Path>) -> Result<WxapkgReport> {
    ensure!(
        bytes.len() <= MAX_WXAPKG_BYTES,
        "wxapkg exceeds {MAX_WXAPKG_BYTES} byte limit"
    );
    if bytes.starts_with(b"V1MMWX") {
        return Ok(WxapkgReport {
            status: "encrypted",
            encrypted: true,
            note: Some(
                "V1MMWX encrypted wxapkg detected; reported honestly without decryption or bypass."
                    .to_owned(),
            ),
            file_count: 0,
            entry_page: None,
            pages: Vec::new(),
            subpackages_count: 0,
            js_deobfuscated_count: 0,
            entries: Vec::new(),
            written_files: Vec::new(),
        });
    }
    ensure!(
        bytes.len() >= 18 && bytes[0] == 0xBE && bytes[13] == 0xED,
        "input is not a valid plain 0xBE..0xED .wxapkg package"
    );
    let _index_len = r_u32_be(bytes, 5).unwrap_or(0) as usize;
    let _body_len = r_u32_be(bytes, 9).unwrap_or(0) as usize;
    let file_count = r_u32_be(bytes, 14).unwrap_or(0) as usize;
    ensure!(
        file_count <= MAX_WXAPKG_FILES,
        "wxapkg file_count {file_count} exceeds cap {MAX_WXAPKG_FILES}"
    );

    let mut pos = 18usize;
    let mut entries = Vec::with_capacity(file_count.min(256));
    let mut entry_page = None;
    let mut pages = Vec::new();
    let mut subpackages_count = 0usize;
    let mut js_deobfuscated_count = 0usize;
    let mut written_files = Vec::new();

    for _ in 0..file_count {
        let name_len = r_u32_be(bytes, pos).context("wxapkg name_len")? as usize;
        ensure!(name_len <= 512, "wxapkg entry name exceeds 512 bytes");
        pos = pos.checked_add(4).context("wxapkg offset overflow")?;
        let name_slice = bytes
            .get(
                pos..pos
                    .checked_add(name_len)
                    .context("wxapkg name end overflow")?,
            )
            .context("wxapkg name out of bounds")?;
        pos += name_len;
        let offset = r_u32_be(bytes, pos).context("wxapkg entry offset")? as usize;
        let size = r_u32_be(bytes, pos + 4).context("wxapkg entry size")? as usize;
        pos += 8;

        let end = offset
            .checked_add(size)
            .context("wxapkg payload overflow")?;
        let payload = bytes
            .get(offset..end)
            .context("wxapkg payload out of bounds")?;
        let raw_name = String::from_utf8_lossy(name_slice);
        let Some(clean_rel) = sanitize_wx_path(&raw_name) else {
            continue;
        };

        if clean_rel.ends_with("app-config.json") || clean_rel.ends_with("game.json") {
            if let Ok(v) = serde_json::from_slice::<Value>(payload) {
                if entry_page.is_none() {
                    entry_page = v
                        .get("entryPagePath")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                }
                if let Some(arr) = v.get("pages").and_then(Value::as_array) {
                    for p in arr.iter().take(64) {
                        if let Some(s) = p.as_str() {
                            pages.push(s.to_owned());
                        }
                    }
                }
                if let Some(sp) = v.get("subPackages").and_then(Value::as_array) {
                    subpackages_count = sp.len();
                }
            }
        }

        if let Some(dir) = out_dir {
            let dest = dir.join("files").join(&clean_rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest, payload)?;
            if written_files.len() < 128 {
                written_files.push(dest.display().to_string());
            }
            if clean_rel.ends_with(".js")
                && js_deobfuscated_count < MAX_DEOBF_JS_FILES
                && payload.len() <= MAX_DEOBF_JS_BYTES
                && let Ok(src) = std::str::from_utf8(payload)
            {
                let sub = dir
                    .join("deobfuscated_js")
                    .join(format!("{js_deobfuscated_count:02}"));
                if let Ok(rep) = js_deobf_unpack::deobfuscate_and_unpack_js(src, Some(&sub)) {
                    js_deobfuscated_count += 1;
                    if written_files.len() < 128 {
                        written_files.extend(rep.written_files.into_iter().take(8));
                    }
                }
            }
        }

        entries.push(WxapkgEntrySummary {
            path: clean_rel,
            offset,
            size,
        });
    }

    Ok(WxapkgReport {
        status: "complete",
        encrypted: false,
        note: None,
        file_count: entries.len(),
        entry_page,
        pages,
        subpackages_count,
        js_deobfuscated_count,
        entries,
        written_files,
    })
}

/// Inspect or unpack a `.wxapkg` mini-app bundle from disk.
pub fn unpack_wxapkg_path(path: &Path, out_dir: Option<&Path>) -> Result<WxapkgReport> {
    let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        meta.len() <= MAX_WXAPKG_BYTES as u64,
        "wxapkg {} exceeds {MAX_WXAPKG_BYTES} bytes",
        path.display()
    );
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    unpack_wxapkg_bytes(&bytes, out_dir)
}

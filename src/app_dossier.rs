//! One-shot Mobile App Dossier & Redesign Token Pack (`cuts app-dossier`).
//!
//! Combines manifest analysis (binary AXML & AAB Protobuf), split-ABI awareness,
//! engine stack detection, monetization/analytics/media SDK inventory, secret
//! scanning (redacted by default; always redacted in MCP), clean protocol/SQL/API
//! recovery via `protocol_schema`, Lottie animation discovery, and offline
//! zero-CDN `redesign/` pack emission.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero external crates. Zero network calls.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::android_resources::{self, EntryContents, PoolRole, ResourceRecord};
use crate::kotlin_ast::{self, KotlinDecompileOptions};
use crate::oss_resolver::OssPolicy;
use crate::protocol_schema;
use crate::split_apk::{self, VirtualSplitContainer};

const MAX_ZIP_ENTRIES: usize = 32_768;
const MAX_DEX_SCAN: usize = 12;
const MAX_DEX_BYTES: usize = 32 * 1024 * 1024;
const MAX_JSON_SCAN: usize = 256;
const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_ARSC_BYTES: usize = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct AppDossierOptions {
    pub export_redesign: Option<PathBuf>,
    pub show_secrets: bool,
    pub output_dir: Option<PathBuf>,
    pub max_kotlin_classes: usize,
}

impl Default for AppDossierOptions {
    fn default() -> Self {
        Self {
            export_redesign: None,
            show_secrets: false,
            output_dir: None,
            max_kotlin_classes: 64,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExportedComponent {
    pub kind: String,
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ManifestDossier {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_sdk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_sdk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debuggable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uses_cleartext_traffic: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_security_config: Option<String>,
    #[serde(default)]
    pub uses_permissions: Vec<String>,
    #[serde(default)]
    pub exported_components: Vec<ExportedComponent>,
    #[serde(default)]
    pub deep_link_schemes: Vec<String>,
    #[serde(default)]
    pub required_split_types: Vec<String>,
    #[serde(default)]
    pub is_split_base_missing_abi: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngineStackSummary {
    pub primary_engine: String,
    #[serde(default)]
    pub frameworks: Vec<String>,
    #[serde(default)]
    pub native_abis: Vec<String>,
    pub native_lib_count: usize,
    pub dex_count: usize,
    pub has_webview_assets: bool,
    pub has_uniffi: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdkCategoryEntry {
    pub category: String,
    pub sdk_name: String,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default)]
    pub extracted_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFinding {
    pub kind: String,
    pub severity: String,
    pub source_path: String,
    pub sha256: String,
    pub preview: String,
    pub redacted: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DataProtocolSummary {
    pub sql_tables_count: usize,
    #[serde(default)]
    pub sql_statements: Vec<String>,
    pub proto_files_count: usize,
    pub proto_messages_count: usize,
    #[serde(default)]
    pub primary_app_api: Vec<String>,
    #[serde(default)]
    pub sdk_telemetry_servers: Vec<String>,
    #[serde(default)]
    pub signing_headers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LottieAssetEntry {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_point: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_point: Option<f64>,
    pub layer_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RedesignTokens {
    #[serde(default)]
    pub colors: BTreeMap<String, String>,
    #[serde(default)]
    pub dimens: BTreeMap<String, String>,
    #[serde(default)]
    pub themes: Vec<String>,
    #[serde(default)]
    pub strings_summary: BTreeMap<String, String>,
    #[serde(default)]
    pub nav_routes: Vec<String>,
    pub compose_screens_count: usize,
    pub lottie_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppDossierReport {
    pub status: String,
    pub input_path: String,
    pub manifest: ManifestDossier,
    pub engine_stack: EngineStackSummary,
    #[serde(default)]
    pub protectors: Vec<String>,
    #[serde(default)]
    pub sdk_monetization_inventory: Vec<SdkCategoryEntry>,
    #[serde(default)]
    pub secrets_and_security: Vec<SecretFinding>,
    pub data_and_protocol: DataProtocolSummary,
    #[serde(default)]
    pub lottie_animations: Vec<LottieAssetEntry>,
    pub redesign_tokens: RedesignTokens,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub written_files: Vec<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn redact_secret(raw: &str, show_secrets: bool) -> (String, bool) {
    if show_secrets {
        return (raw.to_owned(), false);
    }
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 10 {
        return ("***REDACTED***".to_owned(), true);
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[chars.len() - 3..].iter().collect();
    (format!("{head}...{tail}"), true)
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn decode_xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    let pat_dq = format!("{attr}=\"");
    if let Some(pos) = tag.find(&pat_dq) {
        let rest = &tag[pos + pat_dq.len()..];
        let end = rest.find('"')?;
        return Some(&rest[..end]);
    }
    let pat_sq = format!("{attr}='");
    if let Some(pos) = tag.find(&pat_sq) {
        let rest = &tag[pos + pat_sq.len()..];
        let end = rest.find('\'')?;
        return Some(&rest[..end]);
    }
    None
}

pub(crate) fn parse_manifest_xml_extras(xml: &str, m: &mut ManifestDossier) {
    let mut cursor = 0usize;
    let mut split_types = BTreeSet::new();
    let mut schemes = BTreeSet::new();
    while let Some(rel_lt) = xml[cursor..].find('<') {
        let start = cursor + rel_lt;
        let Some(rel_gt) = xml[start..].find('>') else {
            break;
        };
        let end = start + rel_gt + 1;
        let tag = &xml[start..end];
        cursor = end;
        if tag.starts_with("</") || tag.starts_with("<?") || tag.starts_with("<!--") {
            continue;
        }
        let tag_name = tag[1..]
            .split(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
            .next()
            .unwrap_or("");
        let local = tag_name.rsplit(':').next().unwrap_or(tag_name);
        match local {
            "manifest" => {
                if let Some(req) = decode_xml_attr(tag, "android:requiredSplitTypes")
                    .or_else(|| decode_xml_attr(tag, "requiredSplitTypes"))
                {
                    for part in req.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            split_types.insert(p.to_owned());
                        }
                    }
                }
                if m.package_name.is_none() {
                    m.package_name = decode_xml_attr(tag, "package").map(str::to_owned);
                }
                if m.version_code.is_none() {
                    m.version_code = decode_xml_attr(tag, "android:versionCode")
                        .or_else(|| decode_xml_attr(tag, "versionCode"))
                        .map(str::to_owned);
                }
                if m.version_name.is_none() {
                    m.version_name = decode_xml_attr(tag, "android:versionName")
                        .or_else(|| decode_xml_attr(tag, "versionName"))
                        .map(str::to_owned);
                }
            }
            "application" => {
                if let Some(ct) = decode_xml_attr(tag, "android:usesCleartextTraffic")
                    .or_else(|| decode_xml_attr(tag, "usesCleartextTraffic"))
                {
                    m.uses_cleartext_traffic = Some(ct.eq_ignore_ascii_case("true"));
                }
                if let Some(nsc) = decode_xml_attr(tag, "android:networkSecurityConfig")
                    .or_else(|| decode_xml_attr(tag, "networkSecurityConfig"))
                {
                    m.network_security_config = Some(nsc.to_owned());
                }
                if let Some(dbg) = decode_xml_attr(tag, "android:debuggable")
                    .or_else(|| decode_xml_attr(tag, "debuggable"))
                    && m.debuggable.is_none()
                {
                    m.debuggable = Some(dbg.eq_ignore_ascii_case("true"));
                }
            }
            "uses-sdk" => {
                if m.min_sdk.is_none() {
                    m.min_sdk = decode_xml_attr(tag, "android:minSdkVersion").map(str::to_owned);
                }
                if m.target_sdk.is_none() {
                    m.target_sdk =
                        decode_xml_attr(tag, "android:targetSdkVersion").map(str::to_owned);
                }
            }
            "activity" | "activity-alias" | "service" | "receiver" | "provider" => {
                let exp = decode_xml_attr(tag, "android:exported")
                    .or_else(|| decode_xml_attr(tag, "exported"));
                if exp.is_some_and(|v| v.eq_ignore_ascii_case("true"))
                    && let Some(nm) = decode_xml_attr(tag, "android:name")
                        .or_else(|| decode_xml_attr(tag, "name"))
                {
                    m.exported_components.push(ExportedComponent {
                        kind: local.to_owned(),
                        name: nm.to_owned(),
                    });
                }
            }
            "data" => {
                if let Some(sc) = decode_xml_attr(tag, "android:scheme")
                    .or_else(|| decode_xml_attr(tag, "scheme"))
                    && !sc.is_empty()
                {
                    schemes.insert(sc.to_owned());
                }
            }
            "meta-data" => {
                if decode_xml_attr(tag, "android:name")
                    == Some("com.android.vending.splits.required")
                    && decode_xml_attr(tag, "android:value")
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
                {
                    split_types.insert("vending.splits.required".to_owned());
                }
            }
            _ => {}
        }
    }
    m.required_split_types = split_types.into_iter().collect();
    m.deep_link_schemes = schemes.into_iter().collect();
}

fn format_android_dimen(data: u32) -> String {
    let mantissa = ((data as i32) >> 8) as f64;
    let radix = (data >> 4) & 0x3;
    let scale = match radix {
        0 => 1.0,
        1 => 1.0 / 128.0,
        2 => 1.0 / 32768.0,
        _ => 1.0 / 8_388_608.0,
    };
    let unit = match data & 0xf {
        0 => "px",
        1 => "dp",
        2 => "sp",
        3 => "pt",
        4 => "in",
        5 => "mm",
        _ => "",
    };
    let val = mantissa * scale;
    if (val - val.round()).abs() < 0.001 {
        format!("{:.0}{unit}", val.round())
    } else {
        format!("{val:.2}{unit}")
    }
}

fn extract_tokens_from_arsc(bytes: &[u8], tokens: &mut RedesignTokens) {
    let Ok(parsed) = android_resources::parse(bytes) else {
        return;
    };
    let mut global_pool_offset = None;
    let mut strings: BTreeMap<(usize, u32), String> = BTreeMap::new();
    let mut type_names: BTreeMap<(u8, u8), String> = BTreeMap::new();

    for row in &parsed.rows {
        match &row.record {
            ResourceRecord::StringPool {
                role: PoolRole::GlobalValues,
                package_offset: None,
                ..
            } => {
                if global_pool_offset.is_none() {
                    global_pool_offset = Some(row.offset);
                }
            }
            ResourceRecord::String {
                pool_offset,
                index,
                text: Some(txt),
                ..
            } => {
                strings.insert((*pool_offset, *index), txt.to_string());
            }
            _ => {}
        }
    }
    for row in &parsed.rows {
        if let ResourceRecord::TypeConfiguration {
            package_id,
            effective_type_id,
            type_name_index,
            type_pool_offset: Some(po),
            ..
        } = &row.record
            && let Some(tn) = strings.get(&(*po, *type_name_index))
        {
            type_names.insert((*package_id, *effective_type_id), tn.clone());
        }
    }

    let mut themes = BTreeSet::new();
    for row in &parsed.rows {
        let ResourceRecord::Entry { entry } = &row.record else {
            continue;
        };
        let Some(po) = entry.key_pool_offset else {
            continue;
        };
        let Some(key) = strings.get(&(po, entry.key_index)) else {
            continue;
        };
        let tname = type_names
            .get(&(entry.package_id, entry.effective_type_id))
            .map(String::as_str)
            .unwrap_or("");
        match &entry.contents {
            EntryContents::Bag { .. } if tname == "style" => {
                if themes.len() < 256
                    && (key.contains("Theme") || key.contains("App") || key.contains("Style"))
                {
                    themes.insert(key.clone());
                }
            }
            EntryContents::Simple { value } | EntryContents::Compact { value } => match tname {
                "color"
                    if (0x1c..=0x1f).contains(&value.value_type) && tokens.colors.len() < 512 =>
                {
                    tokens
                        .colors
                        .entry(key.clone())
                        .or_insert_with(|| format!("#{:08x}", value.value_data));
                }
                "dimen" if value.value_type == 0x05 && tokens.dimens.len() < 256 => {
                    tokens
                        .dimens
                        .entry(key.clone())
                        .or_insert_with(|| format_android_dimen(value.value_data));
                }
                "string" if value.value_type == 0x03 && tokens.strings_summary.len() < 256 => {
                    let pool_key = value.string_pool_offset.or(global_pool_offset);
                    if let Some(p_off) = pool_key
                        && let Some(text_val) = strings.get(&(p_off, value.value_data))
                        && text_val.len() <= 200
                    {
                        tokens
                            .strings_summary
                            .entry(key.clone())
                            .or_insert_with(|| text_val.clone());
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    tokens.themes = themes.into_iter().collect();
}

fn parse_lottie_json(path: &str, bytes: &[u8]) -> Option<LottieAssetEntry> {
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let obj = val.as_object()?;
    if !obj.contains_key("v")
        || !obj.contains_key("fr")
        || !obj.contains_key("ip")
        || !obj.contains_key("op")
        || !obj.contains_key("layers")
    {
        return None;
    }
    let layer_count = obj
        .get("layers")
        .and_then(|v| v.as_array())
        .map_or(0, Vec::len);
    Some(LottieAssetEntry {
        path: path.to_owned(),
        version: obj.get("v").and_then(|v| v.as_str()).map(str::to_owned),
        frame_rate: obj.get("fr").and_then(|v| v.as_f64()),
        in_point: obj.get("ip").and_then(|v| v.as_f64()),
        out_point: obj.get("op").and_then(|v| v.as_f64()),
        layer_count,
    })
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn scan_admob_ids(bytes: &[u8], out: &mut BTreeSet<String>) {
    const PREFIX: &[u8] = b"ca-app-pub-";
    let mut cur = 0usize;
    while cur + PREFIX.len() + 27 <= bytes.len() {
        let Some(rel) = bytes[cur..].windows(PREFIX.len()).position(|w| w == PREFIX) else {
            break;
        };
        let s = cur + rel;
        cur = s + PREFIX.len();
        let tail = &bytes[cur..];
        if tail.len() < 27 {
            break;
        }
        let pub_ok = tail[..16].iter().all(|b| b.is_ascii_digit());
        let sep_ok = matches!(tail[16], b'~' | b'/');
        let unit_ok = tail[17..27].iter().all(|b| b.is_ascii_digit());
        if pub_ok && sep_ok && unit_ok && out.len() < 64 {
            let full = String::from_utf8_lossy(&bytes[s..s + PREFIX.len() + 27]).into_owned();
            out.insert(full);
        }
    }
}

fn scan_secrets_in_bytes(
    source_path: &str,
    bytes: &[u8],
    show_secrets: bool,
    seen_hashes: &mut BTreeSet<String>,
    out: &mut Vec<SecretFinding>,
) {
    let push_finding = |kind: &str,
                        severity: &str,
                        raw: &str,
                        seen: &mut BTreeSet<String>,
                        list: &mut Vec<SecretFinding>| {
        if list.len() >= 128 {
            return;
        }
        let hash = sha256_hex(raw.as_bytes());
        if !seen.insert(format!("{kind}:{hash}")) {
            return;
        }
        let (preview, redacted) = redact_secret(raw, show_secrets);
        list.push(SecretFinding {
            kind: kind.to_owned(),
            severity: severity.to_owned(),
            source_path: source_path.to_owned(),
            sha256: hash,
            preview,
            redacted,
        });
    };

    // Prefixed API keys
    let patterns: &[(&[u8], &str, &str, usize, usize)] = &[
        (b"AIza", "firebase_or_gcp_api_key", "high", 39, 39),
        (b"AKIA", "aws_access_key_id", "critical", 20, 20),
        (
            b"pk_live_",
            "stripe_publishable_live_key",
            "medium",
            24,
            128,
        ),
        (b"sk_live_", "stripe_secret_live_key", "critical", 24, 128),
        (b"gsk_", "groq_api_key", "high", 24, 128),
        (b"goog_", "revenuecat_google_key", "medium", 21, 96),
        (b"appl_", "revenuecat_apple_key", "medium", 21, 96),
        (b"sk-", "llm_or_api_secret_key", "high", 23, 96),
    ];
    for &(prefix, kind, sev, min_len, max_len) in patterns {
        let mut cur = 0usize;
        while cur + min_len <= bytes.len() {
            let Some(rel) = bytes[cur..].windows(prefix.len()).position(|w| w == prefix) else {
                break;
            };
            let s = cur + rel;
            cur = s + prefix.len();
            if s > 0 && is_token_char(bytes[s - 1]) {
                continue;
            }
            let mut e = s + prefix.len();
            while e < bytes.len() && e - s < max_len && is_token_char(bytes[e]) {
                e += 1;
            }
            let len = e - s;
            if len >= min_len && (max_len > min_len || len == min_len) {
                let raw = String::from_utf8_lossy(&bytes[s..e]);
                // Filter common false-positives like `sk-proj` short words or `sk-xxxx`.
                if kind == "llm_or_api_secret_key"
                    && !raw.chars().skip(3).any(|c| c.is_ascii_digit())
                {
                    continue;
                }
                if kind == "aws_access_key_id"
                    && !raw[4..]
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                {
                    continue;
                }
                push_finding(kind, sev, &raw, seen_hashes, out);
            }
        }
    }

    // Firebase RTDB URLs
    const FB_SUFFIX: &[u8] = b".firebaseio.com";
    let mut cur = 0usize;
    while let Some(rel) = bytes[cur..]
        .windows(FB_SUFFIX.len())
        .position(|w| w == FB_SUFFIX)
    {
        let end = cur + rel + FB_SUFFIX.len();
        let mut s = cur + rel;
        while s > 0
            && (bytes[s - 1].is_ascii_alphanumeric() || bytes[s - 1] == b'-')
            && end - s < 80
        {
            s -= 1;
        }
        cur = end;
        if s < cur - FB_SUFFIX.len() {
            let host = String::from_utf8_lossy(&bytes[s..end]);
            if !host.starts_with('-') {
                push_finding("firebase_rtdb_url", "medium", &host, seen_hashes, out);
            }
        }
    }

    // PEM private keys
    const PEM: &[u8] = b"PRIVATE KEY-----";
    if let Some(pos) = bytes.windows(PEM.len()).position(|w| w == PEM) {
        let start = pos.saturating_sub(16);
        let snippet = String::from_utf8_lossy(&bytes[start..(pos + PEM.len()).min(bytes.len())]);
        push_finding("pem_private_key", "critical", &snippet, seen_hashes, out);
    }
}

fn contains_bytes_ci(hay: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || hay.len() < needle_lower.len() {
        return false;
    }
    hay.windows(needle_lower.len()).any(|w| {
        w.iter()
            .zip(needle_lower)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

fn read_zip_entry_bounded<R: Read + std::io::Seek>(
    zip: &mut ZipArchive<R>,
    index: usize,
    max_bytes: usize,
) -> Result<(String, Vec<u8>)> {
    let entry = zip.by_index(index)?;
    let name = entry.name()?.into_owned();
    let sz = entry.size();
    ensure!(sz <= max_bytes as u64, "{name} exceeds {max_bytes} B cap");
    let mut out = Vec::with_capacity((sz as usize).min(2 * 1024 * 1024));
    entry
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)?;
    ensure!(out.len() <= max_bytes, "{name} read exceeded cap");
    Ok((name, out))
}

/// Build an `AppDossierReport` for an `.apk`, `.xapk`, `.apks`, or `.aab` package.
pub fn build_app_dossier(path: &Path, opts: &AppDossierOptions) -> Result<AppDossierReport> {
    ensure!(
        path.is_file(),
        "input path is not a file: {}",
        path.display()
    );
    let mut warnings = Vec::new();
    let mut manifest = ManifestDossier::default();
    let mut tokens = RedesignTokens::default();
    let mut lotties = Vec::new();
    let mut secrets = Vec::new();
    let mut seen_secrets = BTreeSet::new();
    let mut admob_ids = BTreeSet::new();

    let mut entry_paths_lower: Vec<String> = Vec::new();
    let mut abis = BTreeSet::new();
    let mut dex_blobs: Vec<(String, Vec<u8>)> = Vec::new();
    let mut manifest_xml_text = String::new();
    let mut arsc_bytes: Option<Vec<u8>> = None;
    let mut has_webview_assets = false;
    let mut has_uniffi = false;
    let mut native_lib_count = 0usize;
    let mut dex_count = 0usize;

    // Collect entries from split container or standalone APK.
    if split_apk::is_split_container_path(path) {
        let vc = VirtualSplitContainer::open(path).context("open split container")?;
        manifest.package_name = vc.package_name.clone();
        manifest.version_name = vc.version_name.clone();
        for e in &vc.entries {
            let low = e.virtual_path.to_ascii_lowercase();
            entry_paths_lower.push(low.clone());
            if low.starts_with("lib/") && low.ends_with(".so") {
                native_lib_count += 1;
                if let Some(abi) = e.virtual_path.split('/').nth(1) {
                    abis.insert(abi.to_owned());
                }
            } else if low.ends_with(".dex") {
                dex_count += 1;
                if dex_blobs.len() < MAX_DEX_SCAN
                    && e.size <= MAX_DEX_BYTES as u64
                    && let Ok(buf) = vc.read_specific(&e.inner_apk, &e.virtual_path)
                {
                    dex_blobs.push((e.virtual_path.clone(), buf));
                }
            } else if low.ends_with(".html") || low.contains("games-hub/") || low.contains("www/") {
                has_webview_assets = true;
            } else if (low.starts_with("res/raw/") || low.starts_with("assets/"))
                && low.ends_with(".json")
                && lotties.len() < MAX_JSON_SCAN
                && e.size <= MAX_JSON_BYTES as u64
                && let Ok(buf) = vc.read_specific(&e.inner_apk, &e.virtual_path)
                && let Some(l) = parse_lottie_json(&e.virtual_path, &buf)
            {
                lotties.push(l);
            }
        }
        if let Ok(mbytes) = vc.read_entry("AndroidManifest.xml") {
            decode_manifest_bytes(
                &mbytes,
                &mut manifest,
                &mut manifest_xml_text,
                &mut warnings,
            );
        } else if let Ok(mbytes) = vc.read_specific("<aab>", "base/manifest/AndroidManifest.xml") {
            decode_manifest_bytes(
                &mbytes,
                &mut manifest,
                &mut manifest_xml_text,
                &mut warnings,
            );
        }
        if let Ok(ab) = vc.read_entry("resources.arsc") {
            if ab.len() <= MAX_ARSC_BYTES {
                arsc_bytes = Some(ab);
            }
        }
    } else {
        let mut zip = ZipArchive::new(File::open(path).context("open package")?)?;
        let count = zip.len().min(MAX_ZIP_ENTRIES);
        for i in 0..count {
            let (name, sz) = {
                let Ok(e) = zip.by_index_raw(i) else {
                    continue;
                };
                if e.is_dir() {
                    continue;
                }
                let Ok(n) = e.name() else { continue };
                (n.into_owned(), e.size())
            };
            let low = name.to_ascii_lowercase();
            entry_paths_lower.push(low.clone());
            if low.starts_with("lib/") && low.ends_with(".so") {
                native_lib_count += 1;
                if let Some(abi) = name.split('/').nth(1) {
                    abis.insert(abi.to_owned());
                }
                if sz <= MAX_DEX_BYTES as u64
                    && let Ok((_, buf)) = read_zip_entry_bounded(&mut zip, i, MAX_DEX_BYTES)
                    && buf.windows(7).any(|w| w == b"uniffi_")
                {
                    has_uniffi = true;
                }
            } else if low.ends_with(".dex") {
                dex_count += 1;
                if dex_blobs.len() < MAX_DEX_SCAN
                    && sz <= MAX_DEX_BYTES as u64
                    && let Ok((nm, buf)) = read_zip_entry_bounded(&mut zip, i, MAX_DEX_BYTES)
                {
                    dex_blobs.push((nm, buf));
                }
            } else if name == "AndroidManifest.xml" && sz <= MAX_MANIFEST_BYTES as u64 {
                if let Ok((_, buf)) = read_zip_entry_bounded(&mut zip, i, MAX_MANIFEST_BYTES) {
                    decode_manifest_bytes(
                        &buf,
                        &mut manifest,
                        &mut manifest_xml_text,
                        &mut warnings,
                    );
                }
            } else if name == "resources.arsc" && sz <= MAX_ARSC_BYTES as u64 {
                if let Ok((_, buf)) = read_zip_entry_bounded(&mut zip, i, MAX_ARSC_BYTES) {
                    arsc_bytes = Some(buf);
                }
            } else if low.ends_with(".html") || low.contains("games-hub/") || low.contains("www/") {
                has_webview_assets = true;
                if sz <= 2 * 1024 * 1024
                    && let Ok((nm, buf)) = read_zip_entry_bounded(&mut zip, i, 2 * 1024 * 1024)
                {
                    scan_secrets_in_bytes(
                        &nm,
                        &buf,
                        opts.show_secrets,
                        &mut seen_secrets,
                        &mut secrets,
                    );
                    scan_admob_ids(&buf, &mut admob_ids);
                }
            } else if (low.starts_with("res/raw/") || low.starts_with("assets/"))
                && low.ends_with(".json")
                && lotties.len() < MAX_JSON_SCAN
                && sz <= MAX_JSON_BYTES as u64
                && let Ok((nm, buf)) = read_zip_entry_bounded(&mut zip, i, MAX_JSON_BYTES)
            {
                if let Some(l) = parse_lottie_json(&nm, &buf) {
                    lotties.push(l);
                }
                scan_secrets_in_bytes(
                    &nm,
                    &buf,
                    opts.show_secrets,
                    &mut seen_secrets,
                    &mut secrets,
                );
            }
        }
    }

    // Parse resources.arsc tokens and scan manifest + strings for AdMob/secrets.
    if let Some(ref ab) = arsc_bytes {
        extract_tokens_from_arsc(ab, &mut tokens);
        scan_admob_ids(ab, &mut admob_ids);
        scan_secrets_in_bytes(
            "resources.arsc",
            ab,
            opts.show_secrets,
            &mut seen_secrets,
            &mut secrets,
        );
    }
    if !manifest_xml_text.is_empty() {
        scan_admob_ids(manifest_xml_text.as_bytes(), &mut admob_ids);
        scan_secrets_in_bytes(
            "AndroidManifest.xml",
            manifest_xml_text.as_bytes(),
            opts.show_secrets,
            &mut seen_secrets,
            &mut secrets,
        );
    }

    let requires_abi_split = manifest
        .required_split_types
        .iter()
        .any(|s| s.to_ascii_lowercase().contains("abi"));
    manifest.is_split_base_missing_abi = requires_abi_split && native_lib_count == 0;

    // Detect engine stack & SDKs.
    let mut frameworks = BTreeSet::new();
    let has_unity = entry_paths_lower.iter().any(|p| {
        p.contains("global-metadata.dat") || p.contains("libil2cpp.so") || p.contains("libunity.so")
    });
    let has_flutter = entry_paths_lower
        .iter()
        .any(|p| p.contains("libflutter.so") || p.contains("flutter_assets/"));
    let has_rn = entry_paths_lower
        .iter()
        .any(|p| p.contains("libhermes.so") || p.contains("index.android.bundle"));
    let has_cocos = entry_paths_lower
        .iter()
        .any(|p| p.contains("libcocos") || p.ends_with(".jsc"));
    let has_godot = entry_paths_lower
        .iter()
        .any(|p| p.contains("libgodot") || p.ends_with(".pck"));
    let has_micropython = entry_paths_lower.iter().any(|p| {
        p.contains("libbdpythonvm")
            || p.contains("libbdmicropythonvm")
            || p.contains("libmicropython")
            || p.contains("libpython3")
    });
    let mut has_compose = false;

    for (dname, buf) in &dex_blobs {
        if contains_bytes_ci(buf, b"androidx/compose/runtime") {
            has_compose = true;
        }
        if contains_bytes_ci(buf, b"uniffi") {
            has_uniffi = true;
        }
        if contains_bytes_ci(buf, b"android/webkit/webview") {
            has_webview_assets = true;
        }
        scan_admob_ids(buf, &mut admob_ids);
        scan_secrets_in_bytes(
            dname,
            buf,
            opts.show_secrets,
            &mut seen_secrets,
            &mut secrets,
        );
    }

    if has_unity {
        frameworks.insert("Unity/IL2CPP".to_owned());
    }
    if has_flutter {
        frameworks.insert("Flutter/Dart".to_owned());
    }
    if has_rn {
        frameworks.insert("React Native/Hermes".to_owned());
    }
    if has_cocos {
        frameworks.insert("Cocos2d-x/Creator".to_owned());
    }
    if has_godot {
        frameworks.insert("Godot".to_owned());
    }
    if has_micropython {
        frameworks.insert("MicroPython/Embedded Python VM".to_owned());
    }
    if has_compose {
        frameworks.insert("Jetpack Compose".to_owned());
    }
    if has_webview_assets {
        frameworks.insert("WebView/HTML5".to_owned());
    }
    if has_uniffi {
        frameworks.insert("Rust/UniFFI".to_owned());
    }
    if native_lib_count > 0 {
        frameworks.insert("Native C/C++ (NDK)".to_owned());
    }
    let primary_engine = if has_unity {
        "Unity/IL2CPP"
    } else if has_flutter {
        "Flutter/Dart"
    } else if has_rn {
        "React Native"
    } else if has_cocos {
        "Cocos Creator"
    } else if has_godot {
        "Godot"
    } else if has_compose {
        "Kotlin + Jetpack Compose"
    } else if has_webview_assets && dex_count <= 2 {
        "WebView / Hybrid HTML5"
    } else if dex_count > 0 {
        "Android Dalvik (Java/Kotlin)"
    } else {
        "Unknown"
    }
    .to_owned();

    let sdk_inventory = build_sdk_inventory(&entry_paths_lower, &dex_blobs, &admob_ids);

    // Protectors from split_apk::audit_mobile_package
    let protectors = match split_apk::audit_mobile_package(path) {
        Ok(aud) => aud.protectors,
        Err(err) => {
            warnings.push(format!("protection audit skipped: {err}"));
            Vec::new()
        }
    };

    // Protocol & SQL schema summary
    let data_and_protocol =
        match protocol_schema::extract_protocol_and_schemas(path, &[], &[], &[], None) {
            Ok(rep) => {
                let primary_app_api: Vec<String> = rep
                    .endpoints
                    .iter()
                    .filter(|e| e.tier != "third_party_sdk_telemetry")
                    .map(|e| format!("{} {}", e.method, e.path))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .take(128)
                    .collect();
                let signing_headers: Vec<String> = rep
                    .signing_chains
                    .iter()
                    .map(|c| c.header_or_param.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                DataProtocolSummary {
                    sql_tables_count: rep.sql_tables_recovered,
                    sql_statements: rep.sql_statements.into_iter().take(64).collect(),
                    proto_files_count: rep.proto_files_emitted,
                    proto_messages_count: rep.proto_messages_recovered,
                    primary_app_api,
                    sdk_telemetry_servers: rep.sdk_telemetry_servers,
                    signing_headers,
                }
            }
            Err(err) => {
                warnings.push(format!("protocol extraction skipped: {err}"));
                DataProtocolSummary::default()
            }
        };

    // Optional Compose tree extraction when exporting redesign pack
    let mut compose_screens = Vec::new();
    let mut nav_routes = BTreeSet::new();
    if opts.export_redesign.is_some() && has_compose && opts.max_kotlin_classes > 0 {
        let kopts = KotlinDecompileOptions {
            max_classes: Some(opts.max_kotlin_classes),
            class_filter: None,
            oss_policy: OssPolicy::Auto,
            only_kotlin: false,
            semantic_names: true,
            app_only: true,
            compose_clean: true,
        };
        if let Ok(krep) = kotlin_ast::decompile_kotlin_path(path, &kopts) {
            for s in &krep.compose_screens {
                for r in &s.routes {
                    nav_routes.insert(r.clone());
                }
            }
            compose_screens = krep.compose_screens;
        }
    }
    tokens.nav_routes = nav_routes.into_iter().collect();
    tokens.compose_screens_count = compose_screens.len();
    tokens.lottie_count = lotties.len();

    let mut report = AppDossierReport {
        status: "complete".to_owned(),
        input_path: path.display().to_string(),
        manifest,
        engine_stack: EngineStackSummary {
            primary_engine,
            frameworks: frameworks.into_iter().collect(),
            native_abis: abis.into_iter().collect(),
            native_lib_count,
            dex_count,
            has_webview_assets,
            has_uniffi,
        },
        protectors,
        sdk_monetization_inventory: sdk_inventory,
        secrets_and_security: secrets,
        data_and_protocol,
        lottie_animations: lotties,
        redesign_tokens: tokens,
        warnings,
        written_files: Vec::new(),
    };

    let mut written = Vec::new();
    if let Some(ref out_dir) = opts.output_dir {
        fs::create_dir_all(out_dir)?;
        let dj = out_dir.join("dossier.json");
        let dm = out_dir.join("APP_DOSSIER.md");
        fs::write(&dj, serde_json::to_string_pretty(&report)?)?;
        fs::write(&dm, render_dossier_markdown(&report))?;
        written.push(dj.display().to_string());
        written.push(dm.display().to_string());
    }

    if let Some(ref rdir) = opts.export_redesign {
        let tok_dir = rdir.join("tokens");
        let scr_dir = rdir.join("screens");
        let ani_dir = rdir.join("animations");
        fs::create_dir_all(&tok_dir)?;
        fs::create_dir_all(&scr_dir)?;
        fs::create_dir_all(&ani_dir)?;

        let p_colors = tok_dir.join("colors.json");
        let p_themes = tok_dir.join("themes.json");
        let p_dimens = tok_dir.join("dimens.json");
        let p_strings = tok_dir.join("strings_summary.json");
        let p_nav = scr_dir.join("nav-graph.json");
        let p_compose = scr_dir.join("compose-tree.json");
        let p_lottie = ani_dir.join("lottie-index.json");
        let p_gallery = rdir.join("redesign-gallery.html");

        fs::write(
            &p_colors,
            serde_json::to_string_pretty(&report.redesign_tokens.colors)?,
        )?;
        fs::write(
            &p_themes,
            serde_json::to_string_pretty(&report.redesign_tokens.themes)?,
        )?;
        fs::write(
            &p_dimens,
            serde_json::to_string_pretty(&report.redesign_tokens.dimens)?,
        )?;
        fs::write(
            &p_strings,
            serde_json::to_string_pretty(&report.redesign_tokens.strings_summary)?,
        )?;
        let nav_json = serde_json::json!({
            "exported_components": report.manifest.exported_components,
            "deep_link_schemes": report.manifest.deep_link_schemes,
            "nav_routes": report.redesign_tokens.nav_routes,
        });
        fs::write(&p_nav, serde_json::to_string_pretty(&nav_json)?)?;
        fs::write(&p_compose, serde_json::to_string_pretty(&compose_screens)?)?;
        fs::write(
            &p_lottie,
            serde_json::to_string_pretty(&report.lottie_animations)?,
        )?;
        fs::write(&p_gallery, render_redesign_gallery_html(&report))?;

        for p in [
            p_colors, p_themes, p_dimens, p_strings, p_nav, p_compose, p_lottie, p_gallery,
        ] {
            written.push(p.display().to_string());
        }
    }

    report.written_files = written;
    Ok(report)
}

fn decode_manifest_bytes(
    bytes: &[u8],
    manifest: &mut ManifestDossier,
    manifest_xml_text: &mut String,
    warnings: &mut Vec<String>,
) {
    if crate::android_axml::has_magic(bytes) {
        match crate::android_axml::decode(bytes, true) {
            Ok(rep) => {
                if let Some(m) = rep.manifest {
                    manifest.package_name = m.package.or_else(|| manifest.package_name.take());
                    manifest.version_code = m.version_code.or_else(|| manifest.version_code.take());
                    manifest.version_name = m.version_name.or_else(|| manifest.version_name.take());
                    manifest.min_sdk = m.min_sdk;
                    manifest.target_sdk = m.target_sdk;
                    manifest.application_name = m.application_name;
                    manifest.debuggable = m.debuggable;
                    manifest.uses_permissions = m.uses_permissions;
                }
                if let Some(xml) = rep.xml {
                    parse_manifest_xml_extras(&xml, manifest);
                    *manifest_xml_text = xml;
                }
            }
            Err(err) => warnings.push(format!("AXML manifest decode failed: {err}")),
        }
    } else if crate::aab_proto::looks_like_pb_xml(bytes) {
        match crate::aab_proto::decode_pb_xml(bytes) {
            Ok(pb) => {
                manifest.package_name = pb.package_name.or_else(|| manifest.package_name.take());
                manifest.version_code = pb.version_code.or_else(|| manifest.version_code.take());
                manifest.version_name = pb.version_name.or_else(|| manifest.version_name.take());
                manifest.uses_permissions = pb.permissions;
                parse_manifest_xml_extras(&pb.xml_text, manifest);
                *manifest_xml_text = pb.xml_text;
            }
            Err(err) => warnings.push(format!("AAB proto manifest decode failed: {err}")),
        }
    } else if bytes.starts_with(b"<?xml") || bytes.starts_with(b"<manifest") {
        let xml = String::from_utf8_lossy(bytes).into_owned();
        parse_manifest_xml_extras(&xml, manifest);
        *manifest_xml_text = xml;
    }
}

fn build_sdk_inventory(
    entry_paths_lower: &[String],
    dex_blobs: &[(String, Vec<u8>)],
    admob_ids: &BTreeSet<String>,
) -> Vec<SdkCategoryEntry> {
    let rules: &[(&str, &str, &[&str])] = &[
        // Ads
        (
            "ads",
            "Google AdMob / GMA",
            &["com/google/android/gms/ads", "ca-app-pub-"],
        ),
        ("ads", "AppLovin MAX", &["com/applovin/"]),
        ("ads", "IronSource / LevelPlay", &["com/ironsource/"]),
        ("ads", "Unity Ads", &["com/unity3d/ads"]),
        (
            "ads",
            "Pangle / ByteDance Ads",
            &["com/bytedance/sdk/openadsdk"],
        ),
        ("ads", "Mintegral", &["com/mbridge/msdk"]),
        // Billing
        (
            "billing",
            "Google Play Billing",
            &["com/android/billingclient"],
        ),
        ("billing", "RevenueCat", &["com/revenuecat/"]),
        ("billing", "Adapty", &["com/adapty/"]),
        ("billing", "Qonversion", &["com/qonversion/"]),
        ("billing", "Stripe", &["com/stripe/android"]),
        // Analytics / Push
        ("analytics_push", "Firebase", &["com/google/firebase/"]),
        ("analytics_push", "AppsFlyer", &["com/appsflyer/"]),
        ("analytics_push", "Adjust", &["com/adjust/sdk"]),
        ("analytics_push", "OneSignal", &["com/onesignal/"]),
        ("analytics_push", "Amplitude", &["com/amplitude/"]),
        ("analytics_push", "Mixpanel", &["com/mixpanel/"]),
        // Media / RTC
        (
            "media_rtc",
            "ExoPlayer / Media3",
            &["androidx/media3", "com/google/android/exoplayer2"],
        ),
        ("media_rtc", "LibVLC", &["org/videolan/libvlc", "libvlc.so"]),
        (
            "media_rtc",
            "IJKPlayer",
            &["tv/danmaku/ijk", "libijkplayer.so"],
        ),
        ("media_rtc", "Agora RTC", &["io/agora/", "libagora"]),
        ("media_rtc", "Zego RTC", &["im/zego/", "libzegoliveroom"]),
        (
            "media_rtc",
            "WebRTC",
            &["org/webrtc/", "libjingle_peerconnection"],
        ),
    ];

    let mut out = Vec::new();
    for &(cat, name, markers) in rules {
        let mut evidence = BTreeSet::new();
        for m in markers {
            let ml = m.as_bytes();
            if entry_paths_lower.iter().any(|p| p.contains(m)) {
                evidence.insert(format!("asset_or_lib:{m}"));
            }
            for (dname, buf) in dex_blobs {
                if contains_bytes_ci(buf, ml) {
                    evidence.insert(format!("{dname}:{m}"));
                    break;
                }
            }
        }
        let extracted_ids = if name == "Google AdMob / GMA" {
            admob_ids.iter().cloned().collect()
        } else {
            Vec::new()
        };
        if !evidence.is_empty() || !extracted_ids.is_empty() {
            out.push(SdkCategoryEntry {
                category: cat.to_owned(),
                sdk_name: name.to_owned(),
                evidence: evidence.into_iter().take(6).collect(),
                extracted_ids,
            });
        }
    }
    out
}

fn render_dossier_markdown(r: &AppDossierReport) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "# CUTS App Dossier\n");
    let _ = writeln!(
        md,
        "- **Package:** `{}`",
        r.manifest.package_name.as_deref().unwrap_or("unknown")
    );
    let _ = writeln!(
        md,
        "- **Version:** `{}` (code `{}`)",
        r.manifest.version_name.as_deref().unwrap_or("-"),
        r.manifest.version_code.as_deref().unwrap_or("-")
    );
    let _ = writeln!(
        md,
        "- **Primary Engine:** `{}` (ABIs: {:?}, `.so`: {}, DEX: {})",
        r.engine_stack.primary_engine,
        r.engine_stack.native_abis,
        r.engine_stack.native_lib_count,
        r.engine_stack.dex_count
    );
    if r.manifest.is_split_base_missing_abi {
        let _ = writeln!(
            md,
            "- **Split Notice:** `[CUTS-SPLIT-ABI-MISSING]` Base APK requires ABI split (`{:?}`).",
            r.manifest.required_split_types
        );
    }
    let _ = writeln!(md, "\n## SDK & Monetization Inventory\n");
    if r.sdk_monetization_inventory.is_empty() {
        let _ = writeln!(md, "_None detected._");
    } else {
        let _ = writeln!(md, "| Category | SDK | Extracted IDs |");
        let _ = writeln!(md, "|---|---|---|");
        for s in &r.sdk_monetization_inventory {
            let _ = writeln!(
                md,
                "| `{}` | {} | {} |",
                s.category,
                s.sdk_name,
                if s.extracted_ids.is_empty() {
                    "-".to_owned()
                } else {
                    s.extracted_ids.join(", ")
                }
            );
        }
    }
    let _ = writeln!(
        md,
        "\n## Secrets & Security Findings ({})\n",
        r.secrets_and_security.len()
    );
    for f in &r.secrets_and_security {
        let _ = writeln!(
            md,
            "- `[{}]` **{}** in `{}`: `{}` (sha256: `{}`)",
            f.severity,
            f.kind,
            f.source_path,
            f.preview,
            &f.sha256[..12]
        );
    }
    let _ = writeln!(
        md,
        "\n## Data & Protocol Summary\n\n- SQL statements: {}\n- Proto files/messages: {} / {}\n- Clean `primary_app_api` routes: {}\n- Signing headers: {:?}",
        r.data_and_protocol.sql_tables_count,
        r.data_and_protocol.proto_files_count,
        r.data_and_protocol.proto_messages_count,
        r.data_and_protocol.primary_app_api.len(),
        r.data_and_protocol.signing_headers
    );
    let _ = writeln!(
        md,
        "\n## Redesign Tokens & Animations\n\n- Colors: {}\n- Dimens: {}\n- Themes: {}\n- Strings sampled: {}\n- Lottie JSONs: {}\n- Compose screens: {}",
        r.redesign_tokens.colors.len(),
        r.redesign_tokens.dimens.len(),
        r.redesign_tokens.themes.len(),
        r.redesign_tokens.strings_summary.len(),
        r.lottie_animations.len(),
        r.redesign_tokens.compose_screens_count
    );
    md
}

fn render_redesign_gallery_html(r: &AppDossierReport) -> String {
    let mut h = String::new();
    let pkg = html_escape(r.manifest.package_name.as_deref().unwrap_or("Unknown App"));
    let eng = html_escape(&r.engine_stack.primary_engine);
    let _ = write!(
        h,
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Redesign Gallery - {pkg}</title>\
        <style>body{{font-family:system-ui,sans-serif;background:#111827;color:#f3f4f6;margin:0;padding:24px}}\
        h1,h2{{margin:0 0 12px}}.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:10px}}\
        .swatch{{background:#1f2937;border-radius:8px;padding:8px;border:1px solid #374151}}\
        .box{{height:44px;border-radius:6px;margin-bottom:6px;border:1px solid rgba(255,255,255,.15)}}\
        .meta{{font-size:12px;color:#cbd5e1;word-break:break-all}}.card{{background:#1f2937;border-radius:10px;padding:16px;margin:16px 0;border:1px solid #374151}}\
        code{{background:#0f172a;padding:2px 6px;border-radius:4px}}</style></head><body>"
    );
    let _ = write!(
        h,
        "<h1>{pkg}</h1><p>Engine: <code>{eng}</code> | Colors: {} | Dimens: {} | Lottie: {} | API routes: {}</p>",
        r.redesign_tokens.colors.len(),
        r.redesign_tokens.dimens.len(),
        r.lottie_animations.len(),
        r.data_and_protocol.primary_app_api.len()
    );
    h.push_str("<div class=\"card\"><h2>Color Tokens</h2><div class=\"grid\">");
    for (k, v) in r.redesign_tokens.colors.iter().take(64) {
        let css = if v.len() == 9 && v.starts_with('#') {
            // Convert Android #AARRGGBB -> #RRGGBBAA
            format!("#{}{}", &v[3..9], &v[1..3])
        } else {
            v.clone()
        };
        let _ = write!(
            h,
            "<div class=\"swatch\"><div class=\"box\" style=\"background:{}\"></div><div class=\"meta\"><strong>{}</strong><br>{}</div></div>",
            html_escape(&css),
            html_escape(k),
            html_escape(v)
        );
    }
    h.push_str("</div></div><div class=\"card\"><h2>Dimensions</h2><ul>");
    for (k, v) in r.redesign_tokens.dimens.iter().take(48) {
        let _ = write!(
            h,
            "<li><code>{}</code>: {}</li>",
            html_escape(k),
            html_escape(v)
        );
    }
    h.push_str(
        "</ul></div><div class=\"card\"><h2>Navigation Routes &amp; Exported Components</h2><ul>",
    );
    for rt in &r.redesign_tokens.nav_routes {
        let _ = write!(h, "<li>route: <code>{}</code></li>", html_escape(rt));
    }
    for ec in r.manifest.exported_components.iter().take(32) {
        let _ = write!(
            h,
            "<li>{} (exported): <code>{}</code></li>",
            html_escape(&ec.kind),
            html_escape(&ec.name)
        );
    }
    h.push_str("</ul></div></body></html>");
    h
}

/// Universal Reverse-Engineering Assistant (REA) dossier options (Wave W8).
#[derive(Debug, Clone)]
pub struct ReaDossierOptions {
    pub output_dir: Option<PathBuf>,
    pub game_mode: bool,
    pub max_items: usize,
}

impl Default for ReaDossierOptions {
    fn default() -> Self {
        Self {
            output_dir: None,
            game_mode: false,
            max_items: 64,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReaDossierReport {
    pub status: String,
    pub input_path: String,
    pub artifact_kind: String,
    pub target_category: String,
    pub summary_bullets: Vec<String>,
    pub recommended_commands: Vec<String>,
    pub ai_context_pack_bytes: usize,
    pub re_dossier_md: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub game_md: Option<String>,
    pub written_files: Vec<String>,
}

/// Generate a universal `RE_DOSSIER.md`, optional `GAME.md`, and compact `ai_context_pack.json`
/// for any binary, mobile app, web game, or archive (Wave W8, REA-Prompts / Awesome-REA inspired).
pub fn generate_rea_dossier(path: &Path, opts: &ReaDossierOptions) -> Result<ReaDossierReport> {
    ensure!(path.exists(), "path does not exist: {}", path.display());
    let mut bullets = Vec::new();
    let mut rec_cmds = Vec::new();
    let mut extra_json = serde_json::Map::new();
    let mut game_md: Option<String> = None;

    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let (artifact_kind, target_category) = if path.is_dir() {
        let det = crate::web_game_kit::detect_web_game_engine(path).ok();
        if let Some(d) = det {
            let eng = d.engine.clone();
            bullets.push(format!("Detected web/game directory engine: `{eng}` (`{}`)", d.category));
            bullets.push(format!(
                "Files: {} ({} bytes) | WASM: {} B | JS: {} B | Images: {} B | Audio: {} B",
                d.total_files, d.total_bytes, d.wasm_bytes, d.js_bytes, d.image_bytes, d.audio_bytes
            ));
            rec_cmds.push(format!("cuts game-kit \"{}\" --out <DIR>", path.display()));
            let mut gmd = String::new();
            let _ = writeln!(gmd, "# GAME.md — Reverse Engineering Game Architecture\n");
            let _ = writeln!(gmd, "- **Input:** `{}`", path.display());
            let _ = writeln!(gmd, "- **Engine:** `{eng}` (`{}`)", d.category);
            let _ = writeln!(gmd, "- **Recommended Pipeline:** `{}`", d.recommended_pipeline);
            let _ = writeln!(gmd, "- **Total Files / Bytes:** {} / {}", d.total_files, d.total_bytes);
            let _ = writeln!(gmd, "- **WASM / JS / Images / Audio Bytes:** {} / {} / {} / {}", d.wasm_bytes, d.js_bytes, d.image_bytes, d.audio_bytes);
            let _ = writeln!(gmd, "\n## Primary Containers\n");
            for c in d.primary_containers.iter().take(opts.max_items) {
                let _ = writeln!(gmd, "- `{c}`");
            }
            game_md = Some(gmd);
            extra_json.insert(
                "game_detection".to_owned(),
                serde_json::to_value(&d).unwrap_or(serde_json::Value::Null),
            );
            (eng, "game_directory".to_owned())
        } else {
            bullets.push(format!("Directory workspace at `{}`", path.display()));
            ("directory".to_owned(), "workspace".to_owned())
        }
    } else if matches!(ext.as_str(), "apk" | "xapk" | "apks" | "aab") {
        let dossier = build_app_dossier(
            path,
            &AppDossierOptions {
                export_redesign: None,
                show_secrets: false,
                output_dir: None,
                max_kotlin_classes: 0,
            },
        )?;
        bullets.push(format!(
            "Package: `{}` | Primary Engine: `{}` | DEX: {} | Native `.so`: {}",
            dossier
                .manifest
                .package_name
                .as_deref()
                .unwrap_or("unknown"),
            dossier.engine_stack.primary_engine,
            dossier.engine_stack.dex_count,
            dossier.engine_stack.native_lib_count
        ));
        bullets.push(format!(
            "SDKs: {} | Security/Secret findings (redacted): {} | API routes: {}",
            dossier.sdk_monetization_inventory.len(),
            dossier.secrets_and_security.len(),
            dossier.data_and_protocol.primary_app_api.len()
        ));
        rec_cmds.push(format!(
            "cuts android-res \"{}\" --output <DIR>",
            path.display()
        ));
        rec_cmds.push(format!(
            "cuts dex-java \"{}\" --output-dir <DIR>",
            path.display()
        ));
        rec_cmds.push(format!("cuts android-taint \"{}\"", path.display()));
        if dossier
            .engine_stack
            .primary_engine
            .to_ascii_lowercase()
            .contains("unity")
            || opts.game_mode
        {
            rec_cmds.push(format!(
                "cuts csharp-ast \"{}\" --output-dir <DIR>",
                path.display()
            ));
            let mut gmd = String::new();
            let _ = writeln!(gmd, "# GAME.md — Mobile Game Analysis\n");
            let _ = writeln!(
                gmd,
                "- **Package:** `{}`",
                dossier
                    .manifest
                    .package_name
                    .as_deref()
                    .unwrap_or("unknown")
            );
            let _ = writeln!(gmd, "- **Engine:** `{}`", dossier.engine_stack.primary_engine);
            let _ = writeln!(gmd, "- **ABIs:** `{:?}`", dossier.engine_stack.native_abis);
            let _ = writeln!(gmd, "- **SDKs:** {}", dossier.sdk_monetization_inventory.len());
            game_md = Some(gmd);
        }
        extra_json.insert(
            "mobile_summary".to_owned(),
            serde_json::json!({
                "package_name": dossier.manifest.package_name,
                "primary_engine": dossier.engine_stack.primary_engine,
                "native_abis": dossier.engine_stack.native_abis,
                "dex_count": dossier.engine_stack.dex_count,
                "protectors": dossier.protectors,
                "sdk_count": dossier.sdk_monetization_inventory.len(),
            }),
        );
        (ext.clone(), "mobile_app".to_owned())
    } else if ext == "pak" {
        let bytes = fs::read(path)?;
        if let Ok(pak) = crate::chromium_pak::unpack_chromium_pak_bytes(&bytes, None, 0) {
            bullets.push(format!(
                "Chromium DataPack v{} | {} resources | encoding={}",
                pak.version, pak.resource_count, pak.encoding
            ));
            rec_cmds.push(format!(
                "cuts pak-unpack \"{}\" --output <DIR>",
                path.display()
            ));
            extra_json.insert(
                "chromium_pak".to_owned(),
                serde_json::json!({
                    "version": pak.version,
                    "resource_count": pak.resource_count,
                    "encoding": pak.encoding,
                }),
            );
            ("chromium_pak".to_owned(), "electron_chromium_pack".to_owned())
        } else {
            ("pak".to_owned(), "binary_archive".to_owned())
        }
    } else {
        let kind_str = crate::artifact::kind(path)
            .map(|k| format!("{k:?}"))
            .unwrap_or_else(|_| "unknown".to_owned());
        let file_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        bullets.push(format!(
            "Artifact kind: `{kind_str}` | Size: {file_len} bytes"
        ));
        if let Ok(insp) = crate::artifact::inspect_page(path, 0, 16)
            && let Some(img) = insp.image
        {
            bullets.push(format!(
                "Architecture: `{}` | Entry: `{:?}` | Sections/Segments: {}",
                img.architecture,
                img.entry.map(|e| format!("0x{e:x}")),
                img.segments.len()
            ));
            extra_json.insert(
                "native_image".to_owned(),
                serde_json::json!({
                    "architecture": img.architecture,
                    "entry": img.entry.map(|e| format!("0x{e:x}")),
                    "segment_count": img.segments.len(),
                }),
            );
        }
        if let Ok(taint) = crate::taint_audit::audit_path(path, None) {
            bullets.push(format!(
                "Static taint surface: {} sources, {} sinks, {} co-occurrence findings",
                taint.sources_found.len(),
                taint.sinks_found.len(),
                taint.findings.len()
            ));
        }
        match ext.as_str() {
            "swf" => {
                rec_cmds.push(format!(
                    "cuts swf-unpack \"{}\" --output <DIR>",
                    path.display()
                ));
                if opts.game_mode {
                    game_md = Some(format!(
                        "# GAME.md — Flash SWF Game\n\n- **Input:** `{}`\n- **Recommended:** `cuts swf-unpack \"{}\" --output <DIR>`\n",
                        path.display(),
                        path.display()
                    ));
                }
            }
            "wasm" | "bin" => {
                rec_cmds.push(format!(
                    "cuts wasm-ast \"{}\" --output-dir <DIR>",
                    path.display()
                ));
            }
            "pyc" => {
                rec_cmds.push(format!(
                    "cuts pyc-dump \"{}\" --output-dir <DIR>",
                    path.display()
                ));
            }
            "js" | "mjs" | "cjs" => {
                rec_cmds.push(format!(
                    "cuts js-deobf \"{}\" --output <FILE>",
                    path.display()
                ));
            }
            _ => {
                rec_cmds.push(format!(
                    "cuts cpp-ast \"{}\" --compilable --output-dir <DIR>",
                    path.display()
                ));
                rec_cmds.push(format!("cuts symexec \"{}\"", path.display()));
                rec_cmds.push(format!(
                    "cuts hook-gen \"{}\" --target frida",
                    path.display()
                ));
            }
        }
        let cat = if matches!(ext.as_str(), "swf" | "wasm") || opts.game_mode {
            "game_binary".to_owned()
        } else {
            "native_or_bytecode".to_owned()
        };
        (kind_str, cat)
    };

    let mut md = String::new();
    let _ = writeln!(md, "# RE_DOSSIER.md — Cuts Anything v2.0 Reverse-Engineering Brief\n");
    let _ = writeln!(md, "- **Target:** `{}`", path.display());
    let _ = writeln!(md, "- **Detected Kind:** `{artifact_kind}` (`{target_category}`)");
    let _ = writeln!(md, "\n## Key Observations\n");
    for b in &bullets {
        let _ = writeln!(md, "- {b}");
    }
    let _ = writeln!(md, "\n## Recommended Next Cuts Commands\n");
    for cmd in &rec_cmds {
        let _ = writeln!(md, "- `{cmd}`");
    }

    let ai_pack = serde_json::json!({
        "schema": "cuts-ai-context-pack/v2",
        "input_path": path.display().to_string(),
        "artifact_kind": artifact_kind,
        "target_category": target_category,
        "summary_bullets": bullets,
        "recommended_commands": rec_cmds,
        "details": extra_json,
    });
    let mut ai_pack_str = serde_json::to_string_pretty(&ai_pack)?;
    if ai_pack_str.len() > 32 * 1024 {
        ai_pack_str.truncate(32 * 1024);
    }

    let mut written_files = Vec::new();
    if let Some(dir) = &opts.output_dir {
        fs::create_dir_all(dir)?;
        let p_md = dir.join("RE_DOSSIER.md");
        fs::write(&p_md, &md)?;
        written_files.push(p_md.display().to_string());
        let p_json = dir.join("ai_context_pack.json");
        fs::write(&p_json, &ai_pack_str)?;
        written_files.push(p_json.display().to_string());
        if let Some(ref g) = game_md {
            let p_game = dir.join("GAME.md");
            fs::write(&p_game, g)?;
            written_files.push(p_game.display().to_string());
        }
    }

    Ok(ReaDossierReport {
        status: "complete".to_owned(),
        input_path: path.display().to_string(),
        artifact_kind,
        target_category,
        summary_bullets: bullets,
        recommended_commands: rec_cmds,
        ai_context_pack_bytes: ai_pack_str.len(),
        re_dossier_md: md,
        game_md,
        written_files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    #[test]
    fn builds_redacted_dossier_and_offline_redesign_pack_from_synthetic_apk() {
        let dir = crate::oss_resolver::create_scoped_temp_dir("app_dossier_test").unwrap();
        let apk = dir.path().join("split_base.apk");
        let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest package="com.demo.reader" android:versionCode="12" android:versionName="1.2.0" android:requiredSplitTypes="base__abi">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35" />
  <application android:usesCleartextTraffic="true">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter><data android:scheme="demoreader" /></intent-filter>
    </activity>
  </application>
</manifest>"#;
        let lottie_json = br#"{"v":"5.7.4","fr":30,"ip":0,"op":60,"layers":[{},{}]}"#;
        let fake_key = b"AIzaSyDemoKeyValueForUnitTestOnly123456";
        let admob = b"ca-app-pub-3940256099942544/6300978111";
        let mut dex_like = Vec::new();
        dex_like.extend_from_slice(b"androidx/compose/runtime com/revenuecat/ ");
        dex_like.extend_from_slice(fake_key);
        dex_like.push(b' ');
        dex_like.extend_from_slice(admob);

        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            let opt =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            zw.start_file("AndroidManifest.xml", opt).unwrap();
            zw.write_all(manifest_xml.as_bytes()).unwrap();
            zw.start_file("classes.dex", opt).unwrap();
            zw.write_all(&dex_like).unwrap();
            zw.start_file("res/raw/loading.json", opt).unwrap();
            zw.write_all(lottie_json).unwrap();
            zw.finish().unwrap();
        }
        fs::write(&apk, buf.into_inner()).unwrap();

        let out_dir = dir.path().join("dossier");
        let redesign_dir = dir.path().join("redesign");
        let rep = build_app_dossier(
            &apk,
            &AppDossierOptions {
                export_redesign: Some(redesign_dir.clone()),
                show_secrets: false,
                output_dir: Some(out_dir.clone()),
                max_kotlin_classes: 0,
            },
        )
        .unwrap();

        assert_eq!(
            rep.manifest.package_name.as_deref(),
            Some("com.demo.reader")
        );
        assert!(rep.manifest.is_split_base_missing_abi);
        assert_eq!(rep.manifest.uses_cleartext_traffic, Some(true));
        assert_eq!(rep.manifest.deep_link_schemes, vec!["demoreader"]);
        assert_eq!(rep.engine_stack.primary_engine, "Kotlin + Jetpack Compose");
        assert_eq!(rep.lottie_animations.len(), 1);
        assert_eq!(rep.lottie_animations[0].layer_count, 2);
        assert!(rep.secrets_and_security.iter().all(|s| s.redacted));
        assert!(
            rep.secrets_and_security
                .iter()
                .any(|s| s.kind == "firebase_or_gcp_api_key" && !s.preview.contains("UnitTestOnly"))
        );
        assert!(out_dir.join("dossier.json").is_file());
        assert!(out_dir.join("APP_DOSSIER.md").is_file());
        let html = fs::read_to_string(redesign_dir.join("redesign-gallery.html")).unwrap();
        assert!(!html.contains("http://") && !html.contains("https://"));
        assert!(redesign_dir.join("animations/lottie-index.json").is_file());
    }
}

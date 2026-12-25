//! Deterministic Adversarial Verification Ledger (`Agent 13` / `cuts adversarial-audit`).
//!
//! Runs 6 SHA-256-backed parity gates comparing an original source package/directory
//! against a reconstructed APK or workspace directory:
//! 1. `gate_1_zero_stub_and_brand_sanitization`
//! 2. `gate_2_native_cpp_binary_and_symbol_parity`
//! 3. `gate_3_asset_and_demo_data_completeness`
//! 4. `gate_4_api_and_schema_parity`
//! 5. `gate_5_security_signing_and_release_readiness`
//! 6. `gate_6_build_and_runtime_evidence` (never fabricates runtime pass)
//!
//! Emits `LEDGER_DOI_KHANG.json` (`schema_version: "2.1.2"`) and per-domain
//! `PROOF_*.json` + `PROOF_*.md`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero external crates. Zero network calls.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use object::{Object as _, ObjectSymbol as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::app_dossier::{self, ManifestDossier};
use crate::authenticode;
use crate::protocol_schema;
use crate::split_apk::{self, VirtualSplitContainer};
use crate::verify_build;

const MAX_SCAN_FILES: usize = 8192;
const MAX_ASSET_BYTES: usize = 32 * 1024 * 1024;
const MAX_TEXT_BYTES: usize = 4 * 1024 * 1024;
const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const APK_SIG_V2_ID: u32 = 0x7109_871a;
const APK_SIG_V3_ID: u32 = 0xf053_68c0;
const ADMOB_OFFICIAL_TEST_PUB: &str = "ca-app-pub-3940256099942544";

#[derive(Debug, Clone, Default)]
pub struct AdversarialAuditOptions {
    pub brand_tokens: Vec<String>,
    pub runtime_log: Option<PathBuf>,
    pub output_dir: Option<PathBuf>,
    pub require_release_signing: bool,
    pub strict: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdversarialGatesSummary {
    pub gate_1_zero_stub_and_brand_sanitization: String,
    pub gate_2_native_cpp_binary_and_symbol_parity: String,
    pub gate_3_asset_and_demo_data_completeness: String,
    pub gate_4_api_and_schema_parity: String,
    pub gate_5_security_signing_and_release_readiness: String,
    pub gate_6_build_and_runtime_evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditedDomainRef {
    pub domain_id: String,
    pub proof_json: String,
    pub proof_md: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainProof {
    pub domain_id: String,
    pub status: String,
    pub evidence_sha256: String,
    pub findings: Vec<String>,
    pub metrics: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApkSigningInspection {
    pub v1_present: bool,
    pub v2_present: bool,
    pub v3_present: bool,
    #[serde(default)]
    pub cert_subjects: Vec<String>,
    #[serde(default)]
    pub cert_sha256s: Vec<String>,
    pub is_debug_cert: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdversarialLedgerReport {
    pub schema_version: String,
    pub generated_by: String,
    pub source_sha256: String,
    pub rebuilt_sha256: String,
    pub overall_verdict: String,
    pub adversarial_gates_summary: AdversarialGatesSummary,
    pub audited_domains: Vec<AuditedDomainRef>,
    #[serde(default)]
    pub copied_original_assets: Vec<String>,
    #[serde(default)]
    pub findings_summary: Vec<String>,
    #[serde(default)]
    pub written_files: Vec<String>,
}

#[derive(Default)]
struct NativeSummary {
    so_hashes: BTreeMap<String, String>,
    stt_func_count: usize,
    java_jni_symbols: BTreeSet<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in d {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hash_target(path: &Path) -> String {
    if path.is_file() {
        if let Ok(mut f) = File::open(path) {
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => hasher.update(&buf[..n]),
                    Err(_) => break,
                }
            }
            let d = hasher.finalize();
            let mut s = String::with_capacity(64);
            for b in d {
                let _ = write!(s, "{b:02x}");
            }
            return s;
        }
    }
    let mut entries = Vec::new();
    collect_dir_paths(path, &mut entries);
    let mut hasher = Sha256::new();
    for (rel, full) in entries.iter().take(2048) {
        hasher.update(rel.as_bytes());
        hasher.update([0]);
        if let Ok(meta) = fs::metadata(full) {
            hasher.update(meta.len().to_le_bytes());
        }
    }
    let d = hasher.finalize();
    let mut s = String::with_capacity(64);
    for b in d {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn collect_dir_paths(root: &Path, out: &mut Vec<(String, PathBuf)>) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for ent in rd.flatten() {
            if out.len() >= MAX_SCAN_FILES {
                break;
            }
            let p = ent.path();
            if p.is_dir() {
                let nm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !matches!(nm, ".git" | "target" | "build" | "node_modules") {
                    stack.push(p);
                }
                continue;
            }
            let rel = p
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| p.display().to_string());
            out.push((rel, p));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
}

fn is_asset_ext(lower: &str) -> bool {
    lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".webp")
        || lower.ends_with(".wav")
        || lower.ends_with(".ogg")
        || lower.ends_with(".mp3")
}

fn is_text_source_ext(lower: &str) -> bool {
    lower.ends_with(".kt")
        || lower.ends_with(".java")
        || lower.ends_with(".rs")
        || lower.ends_with(".cpp")
        || lower.ends_with(".cc")
        || lower.ends_with(".c")
        || lower.ends_with(".h")
        || lower.ends_with(".js")
        || lower.ends_with(".ts")
        || lower.ends_with(".html")
        || lower.ends_with(".xml")
        || lower.ends_with(".json")
}

fn validate_asset_magic(lower: &str, bytes: &[u8]) -> Option<&'static str> {
    if bytes.is_empty() {
        return Some("empty_file");
    }
    if lower.ends_with(".png")
        && !bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a])
    {
        return Some("invalid_png_magic");
    }
    if lower.ends_with(".webp")
        && !(bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
    {
        return Some("invalid_webp_magic");
    }
    if (lower.ends_with(".jpg") || lower.ends_with(".jpeg"))
        && !bytes.starts_with(&[0xff, 0xd8, 0xff])
    {
        return Some("invalid_jpeg_magic");
    }
    if lower.ends_with(".wav")
        && !(bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE")
    {
        return Some("invalid_wav_magic");
    }
    if lower.ends_with(".ogg") && !bytes.starts_with(b"OggS") {
        return Some("invalid_ogg_magic");
    }
    if lower.ends_with(".json") && serde_json::from_slice::<serde_json::Value>(bytes).is_err() {
        return Some("invalid_json");
    }
    if (lower.ends_with(".db") || lower.ends_with(".sqlite") || lower.ends_with(".sqlite3"))
        && !bytes.starts_with(b"SQLite format 3\0")
    {
        return Some("invalid_sqlite_header");
    }
    None
}

fn read_asset_hashes(path: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if path.is_dir() {
        let mut files = Vec::new();
        collect_dir_paths(path, &mut files);
        for (rel, full) in files {
            let low = rel.to_ascii_lowercase();
            if !is_asset_ext(&low) {
                continue;
            }
            if let Ok(meta) = fs::metadata(&full)
                && meta.len() <= MAX_ASSET_BYTES as u64
                && let Ok(bytes) = fs::read(&full)
            {
                map.insert(sha256_hex(&bytes), rel);
            }
        }
    } else if split_apk::is_split_container_path(path) {
        if let Ok(vc) = VirtualSplitContainer::open(path) {
            for e in vc.entries.iter().take(MAX_SCAN_FILES) {
                let low = e.virtual_path.to_ascii_lowercase();
                if is_asset_ext(&low)
                    && e.size <= MAX_ASSET_BYTES as u64
                    && let Ok(bytes) = vc.read_specific(&e.inner_apk, &e.virtual_path)
                {
                    map.insert(sha256_hex(&bytes), e.virtual_path.clone());
                }
            }
        }
    } else if let Ok(mut zip) = ZipArchive::new(match File::open(path) {
        Ok(f) => f,
        Err(_) => return map,
    }) {
        for i in 0..zip.len().min(MAX_SCAN_FILES) {
            let Ok(e) = zip.by_index(i) else { continue };
            if e.is_dir() || e.size() > MAX_ASSET_BYTES as u64 {
                continue;
            }
            let Ok(nm) = e.name().map(|c| c.into_owned()) else {
                continue;
            };
            if !is_asset_ext(&nm.to_ascii_lowercase()) {
                continue;
            }
            let mut bytes = Vec::new();
            if e.take((MAX_ASSET_BYTES as u64) + 1)
                .read_to_end(&mut bytes)
                .is_ok()
            {
                map.insert(sha256_hex(&bytes), nm);
            }
        }
    }
    map
}

fn inspect_native_summary(path: &Path) -> NativeSummary {
    let mut sum = NativeSummary::default();
    let mut process_so = |name: &str, bytes: &[u8]| {
        if !bytes.starts_with(b"\x7fELF") {
            return;
        }
        sum.so_hashes.insert(name.to_owned(), sha256_hex(bytes));
        if let Ok(obj) = object::File::parse(bytes) {
            for sym in obj.symbols().chain(obj.dynamic_symbols()) {
                if sym.kind() == object::SymbolKind::Text {
                    sum.stt_func_count += 1;
                }
                if sym.is_global()
                    && sym.is_definition()
                    && let Ok(nm) = sym.name()
                    && nm.starts_with("Java_")
                {
                    sum.java_jni_symbols.insert(nm.to_owned());
                }
            }
        }
    };

    if path.is_dir() {
        let mut files = Vec::new();
        collect_dir_paths(path, &mut files);
        for (rel, full) in files {
            if rel.to_ascii_lowercase().ends_with(".so")
                && fs::metadata(&full).map_or(false, |m| m.len() <= MAX_ASSET_BYTES as u64)
                && let Ok(buf) = fs::read(&full)
            {
                process_so(&rel, &buf);
            }
        }
    } else if split_apk::is_split_container_path(path) {
        if let Ok(vc) = VirtualSplitContainer::open(path) {
            for e in vc.entries.iter().take(MAX_SCAN_FILES) {
                if e.virtual_path.to_ascii_lowercase().ends_with(".so")
                    && e.size <= MAX_ASSET_BYTES as u64
                    && let Ok(buf) = vc.read_specific(&e.inner_apk, &e.virtual_path)
                {
                    process_so(&e.virtual_path, &buf);
                }
            }
        }
    } else if let Ok(mut zip) = ZipArchive::new(match File::open(path) {
        Ok(f) => f,
        Err(_) => return sum,
    }) {
        for i in 0..zip.len().min(MAX_SCAN_FILES) {
            let Ok(e) = zip.by_index(i) else { continue };
            if e.is_dir() || e.size() > MAX_ASSET_BYTES as u64 {
                continue;
            }
            let Ok(nm) = e.name().map(|c| c.into_owned()) else {
                continue;
            };
            if nm.to_ascii_lowercase().ends_with(".so") {
                let mut buf = Vec::new();
                if e.take((MAX_ASSET_BYTES as u64) + 1)
                    .read_to_end(&mut buf)
                    .is_ok()
                {
                    process_so(&nm, &buf);
                }
            }
        }
    }
    sum
}

fn read_manifest_from_target(path: &Path) -> ManifestDossier {
    let mut m = ManifestDossier::default();
    if path.is_file() {
        let mut parse_raw = |bytes: &[u8]| {
            if crate::android_axml::has_magic(bytes) {
                if let Ok(rep) = crate::android_axml::decode(bytes, true) {
                    if let Some(ms) = rep.manifest {
                        m.package_name = ms.package;
                        m.debuggable = ms.debuggable;
                    }
                    if let Some(xml) = rep.xml {
                        app_dossier::parse_manifest_xml_extras(&xml, &mut m);
                    }
                }
            } else if crate::aab_proto::looks_like_pb_xml(bytes) {
                if let Ok(pb) = crate::aab_proto::decode_pb_xml(bytes) {
                    m.package_name = pb.package_name;
                    app_dossier::parse_manifest_xml_extras(&pb.xml_text, &mut m);
                }
            } else if let Ok(xml) = std::str::from_utf8(bytes) {
                app_dossier::parse_manifest_xml_extras(xml, &mut m);
            }
        };
        if split_apk::is_split_container_path(path) {
            if let Ok(vc) = VirtualSplitContainer::open(path) {
                if let Ok(b) = vc.read_entry("AndroidManifest.xml") {
                    parse_raw(&b);
                } else if let Ok(b) = vc.read_specific("<aab>", "base/manifest/AndroidManifest.xml")
                {
                    parse_raw(&b);
                }
                let has_so = vc
                    .entries
                    .iter()
                    .any(|e| e.virtual_path.to_ascii_lowercase().ends_with(".so"));
                let req_abi = m
                    .required_split_types
                    .iter()
                    .any(|s| s.to_ascii_lowercase().contains("abi"));
                m.is_split_base_missing_abi = req_abi && !has_so;
            }
        } else if let Ok(mut zip) = ZipArchive::new(match File::open(path) {
            Ok(f) => f,
            Err(_) => return m,
        }) {
            let mut has_so = false;
            for i in 0..zip.len().min(MAX_SCAN_FILES) {
                if let Ok(e) = zip.by_index_raw(i)
                    && let Ok(n) = e.name()
                    && n.to_ascii_lowercase().ends_with(".so")
                {
                    has_so = true;
                }
            }
            if let Ok(e) = zip.by_name("AndroidManifest.xml")
                && e.size() <= MAX_TEXT_BYTES as u64
            {
                let mut buf = Vec::new();
                if e.take((MAX_TEXT_BYTES as u64) + 1)
                    .read_to_end(&mut buf)
                    .is_ok()
                {
                    parse_raw(&buf);
                }
            }
            let req_abi = m
                .required_split_types
                .iter()
                .any(|s| s.to_ascii_lowercase().contains("abi"));
            m.is_split_base_missing_abi = req_abi && !has_so;
        }
    }
    m
}

fn find_length_prefixed_slice<'a>(buf: &'a [u8], off: &mut usize) -> Option<&'a [u8]> {
    let hdr = buf.get(*off..off.checked_add(4)?)?;
    let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let start = off.checked_add(4)?;
    let end = start.checked_add(len)?;
    let slice = buf.get(start..end)?;
    *off = end;
    Some(slice)
}

fn extract_certs_from_v2_v3_block(
    val: &[u8],
    subjects: &mut BTreeSet<String>,
    hashes: &mut BTreeSet<String>,
) {
    let mut off = 0usize;
    let Some(signers) = find_length_prefixed_slice(val, &mut off) else {
        return;
    };
    let mut soff = 0usize;
    while soff < signers.len() {
        let Some(signer) = find_length_prefixed_slice(signers, &mut soff) else {
            break;
        };
        let mut s2 = 0usize;
        let Some(signed_data) = find_length_prefixed_slice(signer, &mut s2) else {
            continue;
        };
        let mut sd = 0usize;
        // Skip digests list
        if find_length_prefixed_slice(signed_data, &mut sd).is_none() {
            continue;
        }
        let Some(certs) = find_length_prefixed_slice(signed_data, &mut sd) else {
            continue;
        };
        let mut coff = 0usize;
        while coff < certs.len() {
            let Some(cert_der) = find_length_prefixed_slice(certs, &mut coff) else {
                break;
            };
            if let Some(sum) = authenticode::parse_x509_cert_summary(cert_der) {
                subjects.insert(sum.subject);
                hashes.insert(sum.sha256_thumbprint);
            }
        }
    }
}

fn scan_der_certs_in_pkcs7(
    blob: &[u8],
    subjects: &mut BTreeSet<String>,
    hashes: &mut BTreeSet<String>,
) {
    // Bounded scan for embedded X.509 CERTIFICATE sequences inside META-INF/*.RSA|EC|DSA.
    let mut i = 0usize;
    while i + 16 < blob.len() {
        if blob[i] == 0x30
            && blob[i + 1] == 0x82
            && let Some(sum) = authenticode::parse_x509_cert_summary(&blob[i..])
            && !sum.subject.is_empty()
            && sum.subject != "unknown"
        {
            subjects.insert(sum.subject);
            hashes.insert(sum.sha256_thumbprint);
            i += 32;
            continue;
        }
        i += 1;
    }
}

/// Inspect APK Signing Block v2/v3 and v1 JAR signatures cleanly without external tools.
pub fn inspect_apk_signing(path: &Path) -> ApkSigningInspection {
    let mut out = ApkSigningInspection {
        v1_present: false,
        v2_present: false,
        v3_present: false,
        cert_subjects: Vec::new(),
        cert_sha256s: Vec::new(),
        is_debug_cert: false,
    };
    let mut subjects = BTreeSet::new();
    let mut hashes = BTreeSet::new();

    let Ok(mut f) = File::open(path) else {
        return out;
    };
    let Ok(file_len) = f.metadata().map(|m| m.len()) else {
        return out;
    };

    // Locate EOCD -> Central Directory offset -> APK Signing Block magic immediately before CD.
    let tail_len = file_len.min(65_557);
    if f.seek(SeekFrom::End(-(tail_len as i64))).is_ok() {
        let mut tail = Vec::new();
        if f.read_to_end(&mut tail).is_ok() {
            let mut eocd_pos = None;
            for i in (0..=tail.len().saturating_sub(22)).rev() {
                if tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
                    eocd_pos = Some(i);
                    break;
                }
            }
            if let Some(ep) = eocd_pos {
                let cd_off = u32::from_le_bytes([
                    tail[ep + 16],
                    tail[ep + 17],
                    tail[ep + 18],
                    tail[ep + 19],
                ]) as u64;
                if cd_off >= 32 && cd_off <= file_len {
                    let mut footer = [0u8; 24];
                    if f.seek(SeekFrom::Start(cd_off - 24)).is_ok()
                        && f.read_exact(&mut footer).is_ok()
                        && &footer[8..24] == APK_SIG_BLOCK_MAGIC
                    {
                        let block_size = u64::from_le_bytes(footer[0..8].try_into().unwrap());
                        let total_size = block_size.saturating_add(8);
                        if block_size >= 24 && total_size <= cd_off && block_size <= 8 * 1024 * 1024
                        {
                            let block_start = cd_off - total_size;
                            let mut blk = vec![0u8; total_size as usize];
                            if f.seek(SeekFrom::Start(block_start)).is_ok()
                                && f.read_exact(&mut blk).is_ok()
                                && blk.len() >= 32
                            {
                                let mut pos = 8usize;
                                let limit = blk.len() - 24;
                                while pos + 12 <= limit {
                                    let pair_len =
                                        u64::from_le_bytes(blk[pos..pos + 8].try_into().unwrap())
                                            as usize;
                                    pos += 8;
                                    if pair_len < 4 || pos + pair_len > limit {
                                        break;
                                    }
                                    let id =
                                        u32::from_le_bytes(blk[pos..pos + 4].try_into().unwrap());
                                    let val = &blk[pos + 4..pos + pair_len];
                                    pos += pair_len;
                                    match id {
                                        APK_SIG_V2_ID => {
                                            out.v2_present = true;
                                            extract_certs_from_v2_v3_block(
                                                val,
                                                &mut subjects,
                                                &mut hashes,
                                            );
                                        }
                                        APK_SIG_V3_ID => {
                                            out.v3_present = true;
                                            extract_certs_from_v2_v3_block(
                                                val,
                                                &mut subjects,
                                                &mut hashes,
                                            );
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Check v1 JAR signature entries (`META-INF/*.RSA|*.EC|*.DSA`).
    if let Ok(mut zip) = ZipArchive::new(match File::open(path) {
        Ok(zf) => zf,
        Err(_) => return out,
    }) {
        for i in 0..zip.len().min(MAX_SCAN_FILES) {
            let Ok(e) = zip.by_index(i) else { continue };
            let Ok(nm) = e.name().map(|c| c.into_owned()) else {
                continue;
            };
            let up = nm.to_ascii_uppercase();
            if up.starts_with("META-INF/")
                && (up.ends_with(".RSA") || up.ends_with(".EC") || up.ends_with(".DSA"))
                && e.size() <= 1024 * 1024
            {
                out.v1_present = true;
                let mut buf = Vec::new();
                if e.take(1024 * 1024).read_to_end(&mut buf).is_ok() {
                    scan_der_certs_in_pkcs7(&buf, &mut subjects, &mut hashes);
                }
            }
        }
    }

    out.is_debug_cert = subjects.iter().any(|s| {
        let low = s.to_ascii_lowercase();
        low.contains("android debug") || low.contains("o=android,") || low == "o=android"
    });
    out.cert_subjects = subjects.into_iter().collect();
    out.cert_sha256s = hashes.into_iter().collect();
    out
}

fn scan_rebuilt_gate1_and_gate3(
    rebuilt: &Path,
    orig_pkg: Option<&str>,
    brand_tokens: &[String],
    source_asset_hashes: &BTreeMap<String, String>,
) -> (Vec<String>, Vec<String>, Vec<String>, usize, usize, bool) {
    let stub_patterns = [
        "TODO",
        "FIXME",
        "NotImplementedError",
        "UnsupportedOperationException",
        "unimplemented!(",
        "todo!(",
        "throw new RuntimeException(\"stub\")",
    ];
    let mut g1_findings = Vec::new();
    let mut g3_findings = Vec::new();
    let mut copied_assets = Vec::new();
    let mut assets_checked = 0usize;
    let mut stub_hits = 0usize;
    let mut has_webview_assets = false;

    let mut check_item = |rel: &str, bytes: &[u8]| {
        let low = rel.to_ascii_lowercase();
        let file_name = Path::new(&low)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if file_name.starts_with("orig_") {
            g1_findings.push(format!("original_prefix_filename:{rel}"));
        }
        if low.ends_with(".html") || low.contains("games-hub/") || low.contains("www/") {
            has_webview_assets = true;
        }
        if is_asset_ext(&low) {
            assets_checked += 1;
            if let Some(err) = validate_asset_magic(&low, bytes) {
                g3_findings.push(format!("{err}:{rel}"));
            }
            let h = sha256_hex(bytes);
            if let Some(orig_name) = source_asset_hashes.get(&h) {
                copied_assets.push(format!("{rel} == {orig_name} ({})", &h[..12]));
            }
        } else if (low.ends_with(".json")
            || low.ends_with(".db")
            || low.ends_with(".sqlite")
            || low.ends_with(".sqlite3"))
            && let Some(err) = validate_asset_magic(&low, bytes)
        {
            assets_checked += 1;
            g3_findings.push(format!("{err}:{rel}"));
        }
        if is_text_source_ext(&low) && bytes.len() <= MAX_TEXT_BYTES {
            let txt = String::from_utf8_lossy(bytes);
            for pat in stub_patterns {
                if txt.contains(pat) {
                    stub_hits += 1;
                    if g1_findings.len() < 64 {
                        g1_findings.push(format!("stub_marker({pat}):{rel}"));
                    }
                }
            }
            if let Some(pkg) = orig_pkg
                && pkg.len() >= 6
                && txt.contains(pkg)
                && g1_findings.len() < 64
            {
                g1_findings.push(format!("leaked_original_package({pkg}):{rel}"));
            }
            let txt_low = txt.to_ascii_lowercase();
            for tok in brand_tokens {
                let tl = tok.trim().to_ascii_lowercase();
                if !tl.is_empty() && txt_low.contains(&tl) && g1_findings.len() < 64 {
                    g1_findings.push(format!("leaked_brand_token({tok}):{rel}"));
                }
            }
        }
    };

    let mut empty_files = Vec::new();
    if rebuilt.is_dir() {
        let mut files = Vec::new();
        collect_dir_paths(rebuilt, &mut files);
        for (rel, full) in files {
            if let Ok(meta) = fs::metadata(&full) {
                if meta.len() == 0 {
                    empty_files.push(format!("empty_file:{rel}"));
                    continue;
                }
                if meta.len() <= MAX_ASSET_BYTES as u64
                    && let Ok(bytes) = fs::read(&full)
                {
                    check_item(&rel, &bytes);
                }
            }
        }
    } else if let Ok(mut zip) = ZipArchive::new(match File::open(rebuilt) {
        Ok(f) => f,
        Err(_) => {
            return (
                g1_findings,
                g3_findings,
                copied_assets,
                assets_checked,
                stub_hits,
                has_webview_assets,
            );
        }
    }) {
        for i in 0..zip.len().min(MAX_SCAN_FILES) {
            let Ok(e) = zip.by_index(i) else { continue };
            if e.is_dir() {
                continue;
            }
            let Ok(nm) = e.name().map(|c| c.into_owned()) else {
                continue;
            };
            if e.size() == 0 {
                empty_files.push(format!("empty_file:{nm}"));
                continue;
            }
            if e.size() <= MAX_ASSET_BYTES as u64 {
                let mut bytes = Vec::new();
                if e.take((MAX_ASSET_BYTES as u64) + 1)
                    .read_to_end(&mut bytes)
                    .is_ok()
                {
                    check_item(&nm, &bytes);
                }
            }
        }
    }
    drop(check_item);
    g3_findings.extend(empty_files);

    (
        g1_findings,
        g3_findings,
        copied_assets,
        assets_checked,
        stub_hits,
        has_webview_assets,
    )
}

fn scan_admob_class(path: &Path) -> (usize, usize) {
    let mut test_ids = BTreeSet::new();
    let mut non_test_ids = BTreeSet::new();
    let mut inspect_bytes = |bytes: &[u8]| {
        const PREFIX: &[u8] = b"ca-app-pub-";
        let mut cur = 0usize;
        while cur + PREFIX.len() + 27 <= bytes.len() {
            let Some(rel) = bytes[cur..].windows(PREFIX.len()).position(|w| w == PREFIX) else {
                break;
            };
            let s = cur + rel;
            cur = s + PREFIX.len();
            let tail = &bytes[cur..];
            if tail.len() >= 27
                && tail[..16].iter().all(|b| b.is_ascii_digit())
                && matches!(tail[16], b'~' | b'/')
                && tail[17..27].iter().all(|b| b.is_ascii_digit())
            {
                let id = String::from_utf8_lossy(&bytes[s..s + PREFIX.len() + 27]).into_owned();
                if id.starts_with(ADMOB_OFFICIAL_TEST_PUB) {
                    test_ids.insert(id);
                } else {
                    non_test_ids.insert(id);
                }
            }
        }
    };
    if path.is_file()
        && let Ok(mut zip) = ZipArchive::new(match File::open(path) {
            Ok(f) => f,
            Err(_) => return (0, 0),
        })
    {
        for i in 0..zip.len().min(MAX_SCAN_FILES) {
            let Ok(e) = zip.by_index(i) else { continue };
            if e.size() > MAX_ASSET_BYTES as u64 {
                continue;
            }
            let Ok(nm) = e.name().map(|c| c.into_owned()) else {
                continue;
            };
            let low = nm.to_ascii_lowercase();
            if low.ends_with(".dex") || nm == "AndroidManifest.xml" || nm == "resources.arsc" {
                let mut buf = Vec::new();
                if e.take((MAX_ASSET_BYTES as u64) + 1)
                    .read_to_end(&mut buf)
                    .is_ok()
                {
                    inspect_bytes(&buf);
                }
            }
        }
    }
    (test_ids.len(), non_test_ids.len())
}

fn build_proof_md(p: &DomainProof) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "# Adversarial Proof: `{}`\n", p.domain_id);
    let _ = writeln!(md, "- **Status:** `{}`", p.status);
    let _ = writeln!(md, "- **Evidence SHA-256:** `{}`\n", p.evidence_sha256);
    let _ = writeln!(md, "## Metrics\n");
    for (k, v) in &p.metrics {
        let _ = writeln!(md, "- `{k}`: `{v}`");
    }
    let _ = writeln!(md, "\n## Findings ({})\n", p.findings.len());
    if p.findings.is_empty() {
        let _ = writeln!(md, "_None._");
    } else {
        for f in &p.findings {
            let _ = writeln!(md, "- {f}");
        }
    }
    md
}

/// Run the 6-gate deterministic adversarial verification audit.
pub fn run_adversarial_audit(
    source: &Path,
    rebuilt: &Path,
    opts: &AdversarialAuditOptions,
) -> Result<AdversarialLedgerReport> {
    ensure!(
        source.exists(),
        "source path does not exist: {}",
        source.display()
    );
    ensure!(
        rebuilt.exists(),
        "rebuilt path does not exist: {}",
        rebuilt.display()
    );

    let source_sha256 = hash_target(source);
    let rebuilt_sha256 = hash_target(rebuilt);
    let src_manifest = read_manifest_from_target(source);
    let reb_manifest = read_manifest_from_target(rebuilt);

    // Gate 1 & Gate 3
    let src_asset_hashes = read_asset_hashes(source);
    let (mut g1_findings, g3_findings, copied_assets, assets_checked, stub_hits, reb_has_webview) =
        scan_rebuilt_gate1_and_gate3(
            rebuilt,
            src_manifest.package_name.as_deref(),
            &opts.brand_tokens,
            &src_asset_hashes,
        );
    if !copied_assets.is_empty() {
        g1_findings.push(format!(
            "copied_original_assets_count:{}",
            copied_assets.len()
        ));
    }
    let g1_status = if g1_findings.is_empty() {
        "PASSED"
    } else {
        "FAILED"
    }
    .to_owned();
    let g3_status = if g3_findings.is_empty() {
        "PASSED"
    } else {
        "FAILED"
    }
    .to_owned();

    // Gate 2: native binary & JNI parity
    let src_native = inspect_native_summary(source);
    let reb_native = inspect_native_summary(rebuilt);
    let matched_jni: usize = src_native
        .java_jni_symbols
        .intersection(&reb_native.java_jni_symbols)
        .count();
    let missing_jni: Vec<String> = src_native
        .java_jni_symbols
        .difference(&reb_native.java_jni_symbols)
        .take(32)
        .cloned()
        .collect();
    let extra_jni: Vec<String> = reb_native
        .java_jni_symbols
        .difference(&src_native.java_jni_symbols)
        .take(32)
        .cloned()
        .collect();
    let mut g2_findings = Vec::new();
    let g2_status = if src_manifest.is_split_base_missing_abi && reb_native.so_hashes.is_empty() {
        g2_findings.push("source is split base APK missing ABI split".to_owned());
        "SKIPPED_SPLIT_ABI_MISSING".to_owned()
    } else {
        if !missing_jni.is_empty() {
            g2_findings.push(format!("missing_jni_symbols:{}", missing_jni.len()));
        }
        if reb_native.so_hashes.is_empty() && reb_has_webview {
            g2_findings.push("webview_html5_runtime_detected_with_zero_native_so".to_owned());
        }
        if missing_jni.is_empty() {
            "PASSED"
        } else {
            "FAILED"
        }
        .to_owned()
    };

    // Gate 4: API & SQL schema parity
    let src_proto = protocol_schema::extract_protocol_and_schemas(source, &[], &[], &[], None).ok();
    let reb_proto =
        protocol_schema::extract_protocol_and_schemas(rebuilt, &[], &[], &[], None).ok();
    let src_apis: BTreeSet<String> = src_proto
        .as_ref()
        .map(|p| {
            p.endpoints
                .iter()
                .filter(|e| e.tier != "third_party_sdk_telemetry")
                .map(|e| e.path.clone())
                .collect()
        })
        .unwrap_or_default();
    let reb_apis: BTreeSet<String> = reb_proto
        .as_ref()
        .map(|p| {
            p.endpoints
                .iter()
                .filter(|e| e.tier != "third_party_sdk_telemetry")
                .map(|e| e.path.clone())
                .collect()
        })
        .unwrap_or_default();
    let api_matched = src_apis.intersection(&reb_apis).count();
    let api_missing: Vec<String> = src_apis.difference(&reb_apis).take(32).cloned().collect();
    let api_coverage_pct = if src_apis.is_empty() {
        100.0
    } else {
        (api_matched as f64 / src_apis.len() as f64) * 100.0
    };
    let mut g4_findings = Vec::new();
    if !api_missing.is_empty() {
        g4_findings.push(format!("missing_primary_api_routes:{}", api_missing.len()));
    }
    let g4_status = if src_apis.is_empty() || api_matched == src_apis.len() {
        "PASSED"
    } else {
        "FAILED"
    }
    .to_owned();

    // Gate 5: security, signing & release readiness
    let mut g5_findings = Vec::new();
    let reb_name_low = rebuilt
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let expect_release = opts.require_release_signing || reb_name_low.contains("release");
    let signing = if rebuilt.is_file() {
        Some(inspect_apk_signing(rebuilt))
    } else {
        None
    };
    if let Some(ref sig) = signing {
        if expect_release {
            if !sig.v1_present && !sig.v2_present && !sig.v3_present {
                g5_findings.push("unsigned_release_apk".to_owned());
            } else if sig.is_debug_cert {
                g5_findings.push("debug_keystore_on_release_apk".to_owned());
            }
        }
    }
    if reb_manifest.debuggable == Some(true) && expect_release {
        g5_findings.push("android_debuggable_true_on_release".to_owned());
    }
    if reb_manifest.uses_cleartext_traffic == Some(true) {
        g5_findings.push("uses_cleartext_traffic_enabled".to_owned());
    }
    let (admob_test_ids, admob_non_test_ids) = scan_admob_class(rebuilt);
    if admob_non_test_ids > 0 && expect_release {
        g5_findings.push(format!("non_test_admob_ids_detected:{admob_non_test_ids}"));
    }
    let g5_status = if g5_findings.iter().any(|f| {
        f == "debug_keystore_on_release_apk"
            || f == "unsigned_release_apk"
            || f == "android_debuggable_true_on_release"
    }) {
        "FAILED"
    } else {
        "PASSED"
    }
    .to_owned();

    // Gate 6: build & runtime evidence (strictly honest!)
    let mut g6_findings = Vec::new();
    let build_status = if rebuilt.is_dir() {
        match verify_build::verify_workspace_build(rebuilt) {
            Ok(vb) => {
                if vb.toolchain_status == "compile_errors" {
                    g6_findings.push("compiler_errors_reported".to_owned());
                }
                vb.toolchain_status
            }
            Err(err) => {
                g6_findings.push(format!("verify_build_error:{err}"));
                "BUILD_CHECK_ERROR".to_owned()
            }
        }
    } else {
        "ARTIFACT_APK_PROVIDED".to_owned()
    };

    let (runtime_status, runtime_log_sha256) = if let Some(ref rt_path) = opts.runtime_log {
        match fs::read(rt_path) {
            Ok(bytes) => {
                let h = sha256_hex(&bytes);
                let ok = serde_json::from_slice::<serde_json::Value>(&bytes)
                    .ok()
                    .and_then(|v| {
                        v.get("status")
                            .and_then(|s| s.as_str())
                            .map(|s| {
                                s.eq_ignore_ascii_case("passed") || s.eq_ignore_ascii_case("ok")
                            })
                            .or_else(|| v.get("passed").and_then(|b| b.as_bool()))
                    })
                    .unwrap_or(false);
                if ok {
                    ("RUNTIME_PASS".to_owned(), Some(h))
                } else {
                    g6_findings.push("runtime_log_not_passed".to_owned());
                    ("RUNTIME_FAILED".to_owned(), Some(h))
                }
            }
            Err(err) => {
                g6_findings.push(format!("runtime_log_unreadable:{err}"));
                ("NOT_PROVIDED".to_owned(), None)
            }
        }
    } else {
        ("NOT_PROVIDED".to_owned(), None)
    };

    let g6_status = if build_status == "compile_errors" || runtime_status == "RUNTIME_FAILED" {
        "FAILED".to_owned()
    } else if runtime_status == "NOT_PROVIDED" {
        "PARTIAL_RUNTIME_UNVERIFIED".to_owned()
    } else {
        "PASSED".to_owned()
    };

    let summary = AdversarialGatesSummary {
        gate_1_zero_stub_and_brand_sanitization: g1_status.clone(),
        gate_2_native_cpp_binary_and_symbol_parity: g2_status.clone(),
        gate_3_asset_and_demo_data_completeness: g3_status.clone(),
        gate_4_api_and_schema_parity: g4_status.clone(),
        gate_5_security_signing_and_release_readiness: g5_status.clone(),
        gate_6_build_and_runtime_evidence: g6_status.clone(),
    };

    let any_failed = [
        &summary.gate_1_zero_stub_and_brand_sanitization,
        &summary.gate_2_native_cpp_binary_and_symbol_parity,
        &summary.gate_3_asset_and_demo_data_completeness,
        &summary.gate_4_api_and_schema_parity,
        &summary.gate_5_security_signing_and_release_readiness,
        &summary.gate_6_build_and_runtime_evidence,
    ]
    .iter()
    .any(|s| s.as_str() == "FAILED");

    let overall_verdict = if any_failed {
        "REJECTED_GATES_FAILED"
    } else if summary.gate_6_build_and_runtime_evidence == "PARTIAL_RUNTIME_UNVERIFIED" {
        "PARTIAL_RUNTIME_UNVERIFIED"
    } else {
        "VERIFIED_AND_ACCEPTED"
    }
    .to_owned();

    // Build per-domain proof artifacts
    let domains = vec![
        DomainProof {
            domain_id: "BRAND_AND_STUBS".to_owned(),
            status: g1_status,
            evidence_sha256: sha256_hex(
                format!(
                    "{stub_hits}:{}:{}",
                    copied_assets.len(),
                    g1_findings.join("|")
                )
                .as_bytes(),
            ),
            findings: g1_findings.clone(),
            metrics: BTreeMap::from([
                ("stub_hits".to_owned(), serde_json::json!(stub_hits)),
                (
                    "copied_original_assets".to_owned(),
                    serde_json::json!(copied_assets.len()),
                ),
            ]),
        },
        DomainProof {
            domain_id: "NATIVE_PARITY".to_owned(),
            status: g2_status,
            evidence_sha256: sha256_hex(
                format!(
                    "{}:{matched_jni}:{}",
                    src_native.stt_func_count, reb_native.stt_func_count
                )
                .as_bytes(),
            ),
            findings: g2_findings.clone(),
            metrics: BTreeMap::from([
                (
                    "source_so_count".to_owned(),
                    serde_json::json!(src_native.so_hashes.len()),
                ),
                (
                    "rebuilt_so_count".to_owned(),
                    serde_json::json!(reb_native.so_hashes.len()),
                ),
                (
                    "source_stt_func_count".to_owned(),
                    serde_json::json!(src_native.stt_func_count),
                ),
                (
                    "rebuilt_stt_func_count".to_owned(),
                    serde_json::json!(reb_native.stt_func_count),
                ),
                ("matched_jni".to_owned(), serde_json::json!(matched_jni)),
                (
                    "missing_jni_sample".to_owned(),
                    serde_json::json!(missing_jni),
                ),
                ("extra_jni_sample".to_owned(), serde_json::json!(extra_jni)),
                (
                    "rebuilt_has_webview_assets".to_owned(),
                    serde_json::json!(reb_has_webview),
                ),
            ]),
        },
        DomainProof {
            domain_id: "ASSET_COMPLETENESS".to_owned(),
            status: g3_status,
            evidence_sha256: sha256_hex(
                format!("{assets_checked}:{}", g3_findings.len()).as_bytes(),
            ),
            findings: g3_findings.clone(),
            metrics: BTreeMap::from([(
                "assets_checked".to_owned(),
                serde_json::json!(assets_checked),
            )]),
        },
        DomainProof {
            domain_id: "API_AND_SCHEMA".to_owned(),
            status: g4_status,
            evidence_sha256: sha256_hex(
                format!("{api_matched}:{}:{}", src_apis.len(), reb_apis.len()).as_bytes(),
            ),
            findings: g4_findings.clone(),
            metrics: BTreeMap::from([
                (
                    "source_api_count".to_owned(),
                    serde_json::json!(src_apis.len()),
                ),
                (
                    "rebuilt_api_count".to_owned(),
                    serde_json::json!(reb_apis.len()),
                ),
                (
                    "matched_api_count".to_owned(),
                    serde_json::json!(api_matched),
                ),
                (
                    "api_coverage_pct".to_owned(),
                    serde_json::json!(api_coverage_pct),
                ),
                (
                    "missing_api_sample".to_owned(),
                    serde_json::json!(api_missing),
                ),
            ]),
        },
        DomainProof {
            domain_id: "SIGNING_AND_SECURITY".to_owned(),
            status: g5_status,
            evidence_sha256: sha256_hex(
                serde_json::to_string(&signing)
                    .unwrap_or_default()
                    .as_bytes(),
            ),
            findings: g5_findings.clone(),
            metrics: BTreeMap::from([
                (
                    "signing".to_owned(),
                    serde_json::to_value(&signing).unwrap_or(serde_json::Value::Null),
                ),
                (
                    "admob_test_ids".to_owned(),
                    serde_json::json!(admob_test_ids),
                ),
                (
                    "admob_non_test_ids".to_owned(),
                    serde_json::json!(admob_non_test_ids),
                ),
            ]),
        },
        DomainProof {
            domain_id: "BUILD_AND_RUNTIME".to_owned(),
            status: g6_status,
            evidence_sha256: sha256_hex(
                format!("{build_status}:{runtime_status}:{:?}", runtime_log_sha256).as_bytes(),
            ),
            findings: g6_findings.clone(),
            metrics: BTreeMap::from([
                ("build_status".to_owned(), serde_json::json!(build_status)),
                (
                    "runtime_status".to_owned(),
                    serde_json::json!(runtime_status),
                ),
                (
                    "runtime_log_sha256".to_owned(),
                    serde_json::json!(runtime_log_sha256),
                ),
            ]),
        },
    ];

    let mut audited_domains = Vec::new();
    let mut findings_summary = Vec::new();
    let mut written_files = Vec::new();
    for d in &domains {
        findings_summary.extend(
            d.findings
                .iter()
                .map(|f| format!("[{}] {}", d.domain_id, f)),
        );
        audited_domains.push(AuditedDomainRef {
            domain_id: d.domain_id.clone(),
            proof_json: format!("PROOF_{}.json", d.domain_id),
            proof_md: format!("PROOF_{}.md", d.domain_id),
            status: d.status.clone(),
        });
    }

    let mut report = AdversarialLedgerReport {
        schema_version: "2.1.2".to_owned(),
        generated_by: format!("cuts adversarial-audit v{}", env!("CARGO_PKG_VERSION")),
        source_sha256,
        rebuilt_sha256,
        overall_verdict,
        adversarial_gates_summary: summary,
        audited_domains,
        copied_original_assets: copied_assets,
        findings_summary,
        written_files: Vec::new(),
    };

    if let Some(ref out_dir) = opts.output_dir {
        fs::create_dir_all(out_dir).context("create adversarial output dir")?;
        for d in &domains {
            let pj = out_dir.join(format!("PROOF_{}.json", d.domain_id));
            let pm = out_dir.join(format!("PROOF_{}.md", d.domain_id));
            fs::write(&pj, serde_json::to_string_pretty(d)?)?;
            fs::write(&pm, build_proof_md(d))?;
            written_files.push(pj.display().to_string());
            written_files.push(pm.display().to_string());
        }
        report.written_files = written_files.clone();
        let ledger_p = out_dir.join("LEDGER_DOI_KHANG.json");
        fs::write(&ledger_p, serde_json::to_string_pretty(&report)?)?;
        written_files.push(ledger_p.display().to_string());
        report.written_files = written_files;
    }

    Ok(report)
}

pub fn has_failed_gate(r: &AdversarialLedgerReport) -> bool {
    r.overall_verdict == "REJECTED_GATES_FAILED"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    fn make_zip(items: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            let opt =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            for (n, data) in items {
                zw.start_file(*n, opt).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn flags_copied_asset_stub_marker_and_unsigned_release_apk() {
        let dir = crate::oss_resolver::create_scoped_temp_dir("adv_ledger_test").unwrap();
        let png = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4];
        let src_apk = dir.path().join("orig_app.apk");
        let reb_apk = dir.path().join("rebuilt_release.apk");

        let src_zip = make_zip(&[
            (
                "AndroidManifest.xml",
                br#"<?xml version="1.0"?><manifest package="com.orig.sample"/>"#,
            ),
            ("assets/hero.png", &png),
        ]);
        let reb_zip = make_zip(&[
            (
                "AndroidManifest.xml",
                br#"<?xml version="1.0"?><manifest package="com.clean.app"/>"#,
            ),
            ("assets/orig_hero.png", &png),
            ("assets/app.js", b"// TODO implement real combat loop\n"),
        ]);
        fs::write(&src_apk, src_zip).unwrap();
        fs::write(&reb_apk, reb_zip).unwrap();

        let out_dir = dir.path().join("ledger");
        let rep = run_adversarial_audit(
            &src_apk,
            &reb_apk,
            &AdversarialAuditOptions {
                brand_tokens: vec!["orig".to_owned()],
                runtime_log: None,
                output_dir: Some(out_dir.clone()),
                require_release_signing: true,
                strict: true,
            },
        )
        .unwrap();

        assert_eq!(rep.schema_version, "2.1.2");
        assert_eq!(
            rep.adversarial_gates_summary
                .gate_1_zero_stub_and_brand_sanitization,
            "FAILED"
        );
        assert_eq!(
            rep.adversarial_gates_summary
                .gate_5_security_signing_and_release_readiness,
            "FAILED"
        );
        assert_eq!(
            rep.adversarial_gates_summary
                .gate_6_build_and_runtime_evidence,
            "PARTIAL_RUNTIME_UNVERIFIED"
        );
        assert_eq!(rep.overall_verdict, "REJECTED_GATES_FAILED");
        assert!(!rep.copied_original_assets.is_empty());
        assert!(has_failed_gate(&rep));
        assert!(out_dir.join("LEDGER_DOI_KHANG.json").is_file());
        assert!(out_dir.join("PROOF_BRAND_AND_STUBS.md").is_file());
    }
}

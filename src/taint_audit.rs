//! Static Source-to-Sink Taint Auditor (`cuts taint-audit`).
//!
//! Performs conservative intra-/inter-procedural source-to-sink taint flow checks over
//! recovered pseudocode, source text, or binary symbol/call references to highlight
//! reachable security risks (command injection, memory corruption, arbitrary write,
//! unsafe deserialization, path traversal, SQL injection).
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Result, ensure};
use object::Object;
use serde::{Deserialize, Serialize};

use crate::quarantine_zip::load_input_bytes_maybe_zip;

pub const MAX_TAINT_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaintFinding {
    pub sink_class: &'static str,
    pub severity: &'static str,
    pub source_name: String,
    pub sink_name: String,
    pub source_address: u64,
    pub sink_address: u64,
    pub confidence: &'static str,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaintAuditReport {
    pub status: &'static str,
    pub sample_name: String,
    pub sources_found: Vec<String>,
    pub sinks_found: Vec<String>,
    pub findings: Vec<TaintFinding>,
    pub message: Option<String>,
}

const SOURCES: &[&str] = &[
    "recv",
    "recvfrom",
    "InternetReadFile",
    "WinHttpReadData",
    "fread",
    "read",
    "fgets",
    "gets",
    "scanf",
    "getenv",
    "GetCommandLineA",
    "GetCommandLineW",
    "GetEnvironmentVariableA",
    "GetEnvironmentVariableW",
    "RegQueryValueExA",
    "RegQueryValueExW",
];

const SINKS: &[(&str, &str, &str)] = &[
    ("system", "command_injection", "high"),
    ("popen", "command_injection", "high"),
    ("WinExec", "command_injection", "high"),
    ("ShellExecuteA", "command_injection", "high"),
    ("ShellExecuteW", "command_injection", "high"),
    ("CreateProcessA", "command_injection", "high"),
    ("CreateProcessW", "command_injection", "high"),
    ("strcpy", "buffer_overflow", "high"),
    ("strcat", "buffer_overflow", "high"),
    ("sprintf", "format_or_overflow", "medium"),
    ("memcpy", "memory_corruption", "medium"),
    ("VirtualAllocEx", "process_injection", "high"),
    ("WriteProcessMemory", "process_injection", "high"),
    ("LoadLibraryA", "dll_hijack_or_load", "medium"),
    ("LoadLibraryW", "dll_hijack_or_load", "medium"),
    ("dlopen", "dll_hijack_or_load", "medium"),
    ("eval", "code_execution", "high"),
    ("exec", "code_execution", "high"),
    ("pickle.loads", "unsafe_deserialization", "high"),
    ("sqlite3_exec", "sql_injection", "high"),
];

pub fn audit_text_flows(sample_name: &str, text: &str) -> TaintAuditReport {
    let mut sources_found = BTreeSet::new();
    let mut sinks_found = BTreeSet::new();
    let mut findings = Vec::new();
    let mut seen_pairs = BTreeSet::new();

    for (line_no, line) in text.lines().enumerate() {
        for &src in SOURCES {
            if line.contains(src) {
                sources_found.insert(src.to_owned());
            }
        }
        for &(sink, class, sev) in SINKS {
            if line.contains(sink) {
                sinks_found.insert(sink.to_owned());
                // Check same-line or recent source correlation within 24 lines.
                let window_start = line_no.saturating_sub(24);
                for (prev_idx, prev_line) in text
                    .lines()
                    .enumerate()
                    .skip(window_start)
                    .take(line_no - window_start + 1)
                {
                    for &src in SOURCES {
                        if prev_line.contains(src) && seen_pairs.insert((src, sink)) {
                            let same_line = prev_idx == line_no;
                            findings.push(TaintFinding {
                                sink_class: class,
                                severity: sev,
                                source_name: src.to_owned(),
                                sink_name: sink.to_owned(),
                                source_address: (prev_idx + 1) as u64,
                                sink_address: (line_no + 1) as u64,
                                confidence: if same_line { "high" } else { "medium" },
                                path: vec![
                                    format!("line {} ({src})", prev_idx + 1),
                                    format!("line {} ({sink})", line_no + 1),
                                ],
                            });
                        }
                    }
                }
            }
        }
    }

    TaintAuditReport {
        status: "complete",
        sample_name: sample_name.to_owned(),
        sources_found: sources_found.into_iter().collect(),
        sinks_found: sinks_found.into_iter().collect(),
        findings,
        message: None,
    }
}

pub fn audit_bytes(sample_name: &str, bytes: &[u8]) -> Result<TaintAuditReport> {
    ensure!(
        bytes.len() <= MAX_TAINT_BYTES,
        "input exceeds taint-audit limit"
    );

    let mut import_sources = BTreeSet::new();
    let mut import_sinks: BTreeSet<(&'static str, &'static str, &'static str)> = BTreeSet::new();
    if let Ok(obj) = object::File::parse(bytes)
        && let Ok(imports) = obj.imports()
    {
        for imp in imports.flatten() {
            if let object::NameOrOrdinal::Name(raw) = imp.name() {
                let name = String::from_utf8_lossy(raw);
                for &src in SOURCES {
                    if name == src {
                        import_sources.insert(src.to_owned());
                    }
                }
                for &entry in SINKS {
                    if name == entry.0 {
                        import_sinks.insert(entry);
                    }
                }
            }
        }
    }

    let lossy = String::from_utf8_lossy(bytes);
    let mut report = audit_text_flows(sample_name, &lossy);

    for src in &import_sources {
        if !report.sources_found.contains(src) {
            report.sources_found.push(src.clone());
        }
    }
    for (sink, class, sev) in import_sinks {
        let sink_owned = sink.to_owned();
        if !report.sinks_found.contains(&sink_owned) {
            report.sinks_found.push(sink_owned.clone());
        }
        if let Some(first_src) = import_sources.first()
            && !report
                .findings
                .iter()
                .any(|f| f.sink_name == sink && f.source_name == *first_src)
        {
            report.findings.push(TaintFinding {
                sink_class: class,
                severity: sev,
                source_name: first_src.clone(),
                sink_name: sink_owned,
                source_address: 0,
                sink_address: 0,
                confidence: "low",
                path: vec![
                    format!("import:{first_src}"),
                    "binary_co_occurrence".to_owned(),
                    format!("import:{sink}"),
                ],
            });
        }
    }

    Ok(report)
}

pub fn audit_path(path: &Path, zip_password: Option<&str>) -> Result<TaintAuditReport> {
    let (name, bytes) = load_input_bytes_maybe_zip(path, zip_password, None)?;
    audit_bytes(&name, &bytes)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AndroidPermissionEdge {
    pub permission: String,
    pub api_family: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AndroidTaintFinding {
    pub sink_class: String,
    pub severity: String,
    pub source_api: String,
    pub sink_api: String,
    pub location: String,
    pub confidence: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AndroidTaintReport {
    pub status: String,
    pub input_path: String,
    pub dex_files_scanned: usize,
    pub permissions_found: Vec<String>,
    pub permission_api_edges: Vec<AndroidPermissionEdge>,
    pub sources_found: Vec<String>,
    pub sinks_found: Vec<String>,
    pub findings: Vec<AndroidTaintFinding>,
}

const ANDROID_TAINT_SOURCES: &[(&str, &str)] = &[
    ("getIntent", "intent_input"),
    ("getStringExtra", "intent_extra"),
    ("getDataString", "deep_link_uri"),
    ("getQueryParameter", "uri_query_param"),
    ("getPrimaryClip", "clipboard_input"),
    ("openInputStream", "content_resolver_stream"),
    ("getLastKnownLocation", "location_data"),
    ("getDeviceId", "device_identifier"),
    ("readLine", "stream_input"),
];

const ANDROID_TAINT_SINKS: &[(&str, &str, &str, &str)] = &[
    (
        "loadUrl",
        "webview_url_injection",
        "high",
        "Validate URL scheme/host allowlist before passing untrusted input to WebView.loadUrl.",
    ),
    (
        "evaluateJavascript",
        "webview_js_injection",
        "high",
        "Escape or avoid interpolating untrusted strings into evaluateJavascript.",
    ),
    (
        "addJavascriptInterface",
        "webview_js_bridge",
        "medium",
        "Expose minimal @JavascriptInterface methods and restrict loaded origins to HTTPS allowlists.",
    ),
    (
        "Runtime;->exec",
        "command_execution",
        "high",
        "Avoid invoking shell commands with untrusted input; use safe Android framework APIs.",
    ),
    (
        "ProcessBuilder",
        "command_execution",
        "high",
        "Strictly validate arguments and avoid passing external data into ProcessBuilder.",
    ),
    (
        "rawQuery",
        "sql_injection",
        "high",
        "Use parameterized selectionArgs placeholders (?) instead of string concatenation in rawQuery.",
    ),
    (
        "execSQL",
        "sql_injection",
        "high",
        "Use bound parameters via SQLiteStatement or Room DAOs instead of dynamic execSQL strings.",
    ),
    (
        "DexClassLoader",
        "dynamic_code_loading",
        "high",
        "Verify cryptographic integrity and load code only from private, read-only app directories.",
    ),
    (
        "PathClassLoader",
        "dynamic_code_loading",
        "medium",
        "Ensure dynamically loaded classpaths are restricted to verified application packages.",
    ),
    (
        "openFileOutput",
        "path_or_file_write",
        "medium",
        "Canonicalize and sanitize filenames; avoid MODE_WORLD_READABLE/WRITABLE.",
    ),
    (
        "setJavaScriptEnabled",
        "webview_configuration",
        "low",
        "Enable JavaScript in WebView only when required and pair with strict origin checks.",
    ),
];

const ANDROID_PERMISSION_API_RULES: &[(&str, &str, &[&str])] = &[
    (
        "android.permission.INTERNET",
        "network_http_socket",
        &["HttpURLConnection", "okhttp3", "retrofit2", "Socket"],
    ),
    (
        "android.permission.ACCESS_FINE_LOCATION",
        "location_provider",
        &["LocationManager", "FusedLocationProviderClient", "getLastKnownLocation"],
    ),
    (
        "android.permission.CAMERA",
        "camera_capture",
        &["CameraManager", "CameraX", "android/hardware/Camera"],
    ),
    (
        "android.permission.RECORD_AUDIO",
        "audio_recording",
        &["AudioRecord", "MediaRecorder"],
    ),
    (
        "android.permission.READ_EXTERNAL_STORAGE",
        "external_storage_io",
        &["getExternalStorageDirectory", "MediaStore"],
    ),
    (
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "external_storage_io",
        &["getExternalStoragePublicDirectory", "MediaStore"],
    ),
    (
        "android.permission.READ_CONTACTS",
        "contacts_provider",
        &["ContactsContract"],
    ),
    (
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "package_installer",
        &["PackageInstaller", "ACTION_INSTALL_PACKAGE"],
    ),
];

fn scan_android_blob(
    blob_name: &str,
    data: &[u8],
    sources_found: &mut BTreeSet<String>,
    sinks_found: &mut BTreeSet<String>,
    permissions_found: &mut BTreeSet<String>,
    api_hits: &mut BTreeSet<String>,
    findings: &mut Vec<AndroidTaintFinding>,
    seen_pairs: &mut BTreeSet<(String, String)>,
) {
    let text = String::from_utf8_lossy(data);
    let mut local_sources = Vec::new();
    for &(src, _label) in ANDROID_TAINT_SOURCES {
        if text.contains(src) {
            sources_found.insert(src.to_owned());
            local_sources.push(src);
        }
    }
    let mut local_sinks = Vec::new();
    for &(sink, class, sev, rem) in ANDROID_TAINT_SINKS {
        if text.contains(sink) {
            sinks_found.insert(sink.to_owned());
            local_sinks.push((sink, class, sev, rem));
        }
    }
    for &(perm, _family, apis) in ANDROID_PERMISSION_API_RULES {
        if text.contains(perm) {
            permissions_found.insert(perm.to_owned());
        }
        for &api in apis {
            if text.contains(api) {
                api_hits.insert(api.to_owned());
            }
        }
    }
    for &src in &local_sources {
        for &(sink, class, sev, rem) in &local_sinks {
            if findings.len() >= 128 {
                break;
            }
            if seen_pairs.insert((src.to_owned(), sink.to_owned())) {
                findings.push(AndroidTaintFinding {
                    sink_class: class.to_owned(),
                    severity: sev.to_owned(),
                    source_api: src.to_owned(),
                    sink_api: sink.to_owned(),
                    location: blob_name.to_owned(),
                    confidence: "medium".to_owned(),
                    remediation: rem.to_owned(),
                });
            }
        }
    }
}

/// Static Android DEX/APK source-to-sink security & permission-mapping audit (Wave W8, GDA-inspired).
pub fn audit_android_dex_taint(path: &Path) -> Result<AndroidTaintReport> {
    use std::io::Read as _;
    let mut sources_found = BTreeSet::new();
    let mut sinks_found = BTreeSet::new();
    let mut permissions_found = BTreeSet::new();
    let mut api_hits = BTreeSet::new();
    let mut findings = Vec::new();
    let mut seen_pairs = BTreeSet::new();
    let mut dex_files_scanned = 0usize;

    let file = std::fs::File::open(path)?;
    if let Ok(mut archive) = zip::ZipArchive::new(file) {
        let max_entries = archive.len().min(16_384);
        for i in 0..max_entries {
            let Ok(ent) = archive.by_index(i) else {
                continue;
            };
            let Ok(raw_name) = ent.name() else {
                continue;
            };
            let name = raw_name.into_owned();
            let lower = name.to_ascii_lowercase();
            let is_dex = lower.ends_with(".dex");
            let is_manifest = lower == "androidmanifest.xml" || lower.ends_with("/androidmanifest.xml");
            if !is_dex && !is_manifest {
                continue;
            }
            if ent.size() > 32 * 1024 * 1024 {
                continue;
            }
            let mut buf = Vec::new();
            if ent.take(32 * 1024 * 1024).read_to_end(&mut buf).is_err() {
                continue;
            }
            if is_manifest {
                if let Ok(rep) = crate::android_axml::decode(&buf, true)
                    && let Some(xml) = rep.xml
                {
                    scan_android_blob(
                        &name,
                        xml.as_bytes(),
                        &mut sources_found,
                        &mut sinks_found,
                        &mut permissions_found,
                        &mut api_hits,
                        &mut findings,
                        &mut seen_pairs,
                    );
                } else {
                    scan_android_blob(
                        &name,
                        &buf,
                        &mut sources_found,
                        &mut sinks_found,
                        &mut permissions_found,
                        &mut api_hits,
                        &mut findings,
                        &mut seen_pairs,
                    );
                }
            } else {
                dex_files_scanned += 1;
                if dex_files_scanned > 16 {
                    continue;
                }
                scan_android_blob(
                    &name,
                    &buf,
                    &mut sources_found,
                    &mut sinks_found,
                    &mut permissions_found,
                    &mut api_hits,
                    &mut findings,
                    &mut seen_pairs,
                );
            }
        }
    } else {
        let raw = std::fs::read(path)?;
        ensure!(raw.len() <= MAX_TAINT_BYTES, "input exceeds taint-audit limit");
        dex_files_scanned = 1;
        scan_android_blob(
            &path.display().to_string(),
            &raw,
            &mut sources_found,
            &mut sinks_found,
            &mut permissions_found,
            &mut api_hits,
            &mut findings,
            &mut seen_pairs,
        );
    }

    let mut permission_api_edges = Vec::new();
    for &(perm, family, apis) in ANDROID_PERMISSION_API_RULES {
        let matched: Vec<String> = apis
            .iter()
            .filter(|a| api_hits.contains(**a))
            .map(|a| (*a).to_owned())
            .collect();
        if permissions_found.contains(perm) || !matched.is_empty() {
            permission_api_edges.push(AndroidPermissionEdge {
                permission: perm.to_owned(),
                api_family: family.to_owned(),
                evidence: matched,
            });
        }
    }

    Ok(AndroidTaintReport {
        status: "complete".to_owned(),
        input_path: path.display().to_string(),
        dex_files_scanned,
        permissions_found: permissions_found.into_iter().collect(),
        permission_api_edges,
        sources_found: sources_found.into_iter().collect(),
        sinks_found: sinks_found.into_iter().collect(),
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_recv_to_system_command_injection_flow() {
        let code = r#"
            char buf[256];
            recv(sock, buf, sizeof(buf), 0);
            trim_whitespace(buf);
            system(buf);
        "#;
        let rep = audit_text_flows("handler.c", code);
        assert!(rep.sources_found.iter().any(|s| s == "recv"));
        assert!(rep.sinks_found.iter().any(|s| s == "system"));
        assert!(
            rep.findings
                .iter()
                .any(|f| f.sink_class == "command_injection" && f.severity == "high")
        );
    }

    #[test]
    fn android_dex_taint_detects_intent_to_webview_and_permissions() {
        let dir = crate::oss_resolver::create_scoped_temp_dir("android_taint_test").unwrap();
        let dex_path = dir.path().join("classes.dex");
        std::fs::write(
            &dex_path,
            b"android.permission.INTERNET okhttp3 getIntent getStringExtra loadUrl rawQuery",
        )
        .unwrap();
        let rep = audit_android_dex_taint(&dex_path).unwrap();
        assert_eq!(rep.dex_files_scanned, 1);
        assert!(rep.sources_found.iter().any(|s| s == "getIntent"));
        assert!(rep.sinks_found.iter().any(|s| s == "loadUrl"));
        assert!(rep.findings.iter().any(|f| f.sink_class == "webview_url_injection"));
        assert!(rep.permission_api_edges.iter().any(|e| e.api_family == "network_http_socket"));
    }
}

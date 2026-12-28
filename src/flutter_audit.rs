//! Read-only Flutter / Dart AOT architecture & MASVS TLS inventory auditor.
//!
//! Clean-room design informed by official BSD-3-Clause Flutter/Dart SDK layouts
//! and `worawit/blutter` (MIT). Strictly defensive & read-only: NEVER generates
//! TLS-pinning bypasses, root-detection bypasses, or runtime patching code.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use object::{Object, ObjectSymbol};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

pub const MAX_FLUTTER_BYTES: usize = 256 * 1024 * 1024;
const DART_SNAPSHOT_MAGIC_LE: [u8; 4] = [0xf5, 0xf5, 0xdc, 0xdc];
const DART_SNAPSHOT_MAGIC_BE: [u8; 4] = [0xdc, 0xdc, 0xf5, 0xf5];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlutterBoringSslMarker {
    pub source_file: String,
    pub file_offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlutterAuditReport {
    pub status: &'static str,
    pub container_kind: String,
    pub engine_commit: Option<String>,
    pub dart_version: Option<String>,
    pub snapshot_magic_found: bool,
    pub architecture: Option<String>,
    pub aot_abi_registers: Option<String>,
    pub dart_symbols: Vec<String>,
    pub boringssl_markers: Vec<FlutterBoringSslMarker>,
    pub dart_packages: Vec<String>,
    pub method_channels: Vec<String>,
    pub endpoints: Vec<String>,
}

fn is_lower_hex40(s: &[u8]) -> bool {
    s.len() == 40
        && s.iter()
            .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn extract_ascii_runs(bytes: &[u8], predicate: impl Fn(&str) -> bool, limit: usize) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < limit {
        if (0x20..=0x7e).contains(&bytes[i]) {
            let start = i;
            while i < bytes.len() && (0x20..=0x7e).contains(&bytes[i]) && (i - start) < 256 {
                i += 1;
            }
            if i - start >= 6
                && let Ok(s) = std::str::from_utf8(&bytes[start..i])
                && predicate(s)
                && seen.insert(s.to_owned())
            {
                out.push(s.to_owned());
            }
        } else {
            i += 1;
        }
    }
    out
}

fn find_engine_commit(bytes: &[u8]) -> Option<String> {
    let mut i = 0usize;
    while i + 40 <= bytes.len() {
        if is_lower_hex40(&bytes[i..i + 40]) {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let next_ok = i + 40 == bytes.len() || !bytes[i + 40].is_ascii_alphanumeric();
            if prev_ok && next_ok {
                let s = std::str::from_utf8(&bytes[i..i + 40]).ok()?;
                // Reject degenerate uniform hashes
                let unique: BTreeSet<u8> = s.bytes().collect();
                if unique.len() >= 8 {
                    return Some(s.to_owned());
                }
            }
        }
        i += 1;
    }
    None
}

fn find_dart_version(bytes: &[u8]) -> Option<String> {
    for needle in [
        b"(stable)".as_slice(),
        b"(beta)".as_slice(),
        b"(dev)".as_slice(),
    ] {
        if let Some(pos) = bytes.windows(needle.len()).position(|w| w == needle) {
            let start = pos.saturating_sub(24);
            let win = &bytes[start..pos + needle.len()];
            let text = String::from_utf8_lossy(win);
            for tok in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
                if (tok.starts_with("2.") || tok.starts_with("3.")) && tok.split('.').count() >= 3 {
                    let channel = std::str::from_utf8(needle).unwrap_or("(stable)");
                    return Some(format!("{tok} {channel}"));
                }
            }
        }
    }
    None
}

fn accumulate_binary_audit(name: &str, bytes: &[u8], report: &mut FlutterAuditReport) {
    if bytes
        .windows(4)
        .any(|w| w == DART_SNAPSHOT_MAGIC_LE || w == DART_SNAPSHOT_MAGIC_BE)
    {
        report.snapshot_magic_found = true;
    }
    if report.engine_commit.is_none()
        && (name.contains("flutter") || bytes.windows(7).any(|w| w == b"Flutter"))
    {
        report.engine_commit = find_engine_commit(bytes);
    }
    if report.dart_version.is_none() {
        report.dart_version = find_dart_version(bytes);
    }
    if let Ok(obj) = object::File::parse(bytes) {
        if report.architecture.is_none() {
            let arch = format!("{:?}", obj.architecture()).to_lowercase();
            report.aot_abi_registers = if arch.contains("aarch64") {
                Some("PP=x27 (ObjectPool), THR=x26 (Thread), SP=x15 (Dart SP)".to_owned())
            } else if arch.contains("arm") {
                Some("PP=r5 (ObjectPool), THR=r10 (Thread)".to_owned())
            } else if arch.contains("x86_64") {
                Some("PP=r15 (ObjectPool), THR=r14 (Thread)".to_owned())
            } else {
                None
            };
            report.architecture = Some(arch);
        }
        let mut syms: BTreeSet<String> = report.dart_symbols.iter().cloned().collect();
        for sym in obj.symbols().chain(obj.dynamic_symbols()) {
            if let Ok(nm) = sym.name()
                && (nm.contains("DartVmSnapshot")
                    || nm.contains("DartIsolateSnapshot")
                    || nm.contains("FlutterEngine"))
            {
                syms.insert(nm.to_owned());
            }
        }
        report.dart_symbols = syms.into_iter().take(64).collect();
    }

    for marker in [
        "x509.cc",
        "ssl_x509.cc",
        "handshake.cc",
        "tls13_client.cc",
        "third_party/boringssl",
    ] {
        if let Some(pos) = bytes
            .windows(marker.len())
            .position(|w| w == marker.as_bytes())
            && !report
                .boringssl_markers
                .iter()
                .any(|m| m.source_file == marker)
        {
            report.boringssl_markers.push(FlutterBoringSslMarker {
                source_file: marker.to_owned(),
                file_offset: pos as u64,
            });
        }
    }

    let pkgs = extract_ascii_runs(
        bytes,
        |s| s.starts_with("package:") && s.contains('/') && s.ends_with(".dart"),
        64,
    );
    let mut pkg_set: BTreeSet<String> = report.dart_packages.iter().cloned().collect();
    for p in pkgs {
        pkg_set.insert(p);
    }
    report.dart_packages = pkg_set.into_iter().take(64).collect();

    let chans = extract_ascii_runs(
        bytes,
        |s| s.starts_with("flutter/") || s.starts_with("plugins.flutter.io/"),
        64,
    );
    let mut chan_set: BTreeSet<String> = report.method_channels.iter().cloned().collect();
    for c in chans {
        chan_set.insert(c);
    }
    report.method_channels = chan_set.into_iter().take(64).collect();

    let urls = extract_ascii_runs(
        bytes,
        |s| {
            (s.starts_with("https://") || s.starts_with("wss://") || s.starts_with("http://"))
                && !s.contains(' ')
        },
        48,
    );
    let mut url_set: BTreeSet<String> = report.endpoints.iter().cloned().collect();
    for u in urls {
        url_set.insert(u);
    }
    report.endpoints = url_set.into_iter().take(48).collect();
}

pub fn audit_flutter_bytes(name: &str, bytes: &[u8]) -> Result<FlutterAuditReport> {
    ensure!(
        bytes.len() <= MAX_FLUTTER_BYTES,
        "Flutter binary {name} exceeds {MAX_FLUTTER_BYTES} bytes"
    );
    let mut report = FlutterAuditReport {
        status: "no_flutter_detected",
        container_kind: "binary".to_owned(),
        engine_commit: None,
        dart_version: None,
        snapshot_magic_found: false,
        architecture: None,
        aot_abi_registers: None,
        dart_symbols: Vec::new(),
        boringssl_markers: Vec::new(),
        dart_packages: Vec::new(),
        method_channels: Vec::new(),
        endpoints: Vec::new(),
    };
    accumulate_binary_audit(name, bytes, &mut report);
    if report.snapshot_magic_found
        || !report.dart_symbols.is_empty()
        || !report.dart_packages.is_empty()
        || !report.boringssl_markers.is_empty()
        || report.dart_version.is_some()
    {
        report.status = "complete";
    }
    Ok(report)
}

pub fn audit_flutter_path(path: &Path) -> Result<FlutterAuditReport> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(ext.as_str(), "apk" | "xapk" | "apks" | "zip") {
        let mut report = FlutterAuditReport {
            status: "no_flutter_detected",
            container_kind: ext.clone(),
            engine_commit: None,
            dart_version: None,
            snapshot_magic_found: false,
            architecture: None,
            aot_abi_registers: None,
            dart_symbols: Vec::new(),
            boringssl_markers: Vec::new(),
            dart_packages: Vec::new(),
            method_channels: Vec::new(),
            endpoints: Vec::new(),
        };
        if crate::split_apk::is_split_container_path(path) {
            let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
            for suffix in ["libflutter.so", "libapp.so"] {
                for entry in vc.find_by_suffix(suffix).into_iter().take(2) {
                    if let Ok(buf) = vc.read_entry(&entry.virtual_path)
                        && buf.len() <= MAX_FLUTTER_BYTES
                    {
                        accumulate_binary_audit(&entry.virtual_path, &buf, &mut report);
                    }
                }
            }
        } else {
            let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
            let mut archive = ZipArchive::new(file)?;
            for i in 0..archive.len() {
                let nm = archive
                    .by_index_raw(i)
                    .ok()
                    .and_then(|e| e.name().ok().map(|s| s.into_owned()))
                    .unwrap_or_default();
                if nm.ends_with("libflutter.so") || nm.ends_with("libapp.so") {
                    if let Ok((buf, _)) =
                        crate::split_apk::read_zip_entry_lenient(&mut archive, i, MAX_FLUTTER_BYTES)
                    {
                        accumulate_binary_audit(&nm, &buf, &mut report);
                    }
                }
            }
        }
        if report.snapshot_magic_found
            || !report.dart_symbols.is_empty()
            || !report.dart_packages.is_empty()
            || !report.boringssl_markers.is_empty()
            || report.dart_version.is_some()
        {
            report.status = "complete";
        }
        return Ok(report);
    }
    let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        meta.len() <= MAX_FLUTTER_BYTES as u64,
        "binary {} exceeds {MAX_FLUTTER_BYTES} bytes",
        path.display()
    );
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    audit_flutter_bytes(
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("binary"),
        &bytes,
    )
}

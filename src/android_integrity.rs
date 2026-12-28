//! Read-only inventory of Android package integrity indicators.
//!
//! A match is evidence of a possible check, not proof that a particular
//! run-time rejection came from that check.

use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use zip::ZipArchive;

const MAX_NESTED_APK: u64 = 768 * 1024 * 1024;
const MAX_SCAN_ENTRY: u64 = 128 * 1024 * 1024;
const MAX_MANIFEST: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct IntegrityEvidence {
    pub source: String,
    pub indicator: String,
    pub byte_offset: usize,
    pub confidence: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct AndroidIntegrityReport {
    pub status: &'static str,
    pub input: String,
    pub package: Option<String>,
    pub min_sdk: Option<String>,
    pub signing_files: Vec<String>,
    pub evidence: Vec<IntegrityEvidence>,
    pub skipped_large_entries: Vec<String>,
    pub note: &'static str,
}

const INDICATORS: &[(&str, &[u8])] = &[
    ("PackageManager.getPackageInfo", b"getPackageInfo"),
    ("PackageManager.checkSignatures", b"checkSignatures"),
    ("SigningInfo", b"SigningInfo"),
    ("GET_SIGNATURES", b"GET_SIGNATURES"),
    ("GET_SIGNING_CERTIFICATES", b"GET_SIGNING_CERTIFICATES"),
    ("Play Integrity", b"IntegrityManager"),
    ("Play Integrity", b"requestIntegrityToken"),
    ("Google Play LVL", b"LicenseChecker"),
    ("installer source", b"getInstallSourceInfo"),
    ("installer source", b"getInstallerPackageName"),
    ("installer source", b"invalid installer"),
    ("unofficial source message", b"unofficial source"),
    ("ban message", b"You are banned"),
];

fn scan_bytes(path: &str, bytes: &[u8], report: &mut AndroidIntegrityReport) {
    for &(indicator, needle) in INDICATORS {
        // One sample per indicator and entry prevents report explosions from SDK code.
        if let Some(offset) = bytes
            .windows(needle.len())
            .position(|window| window == needle)
        {
            report.evidence.push(IntegrityEvidence {
                source: path.to_owned(),
                indicator: indicator.to_owned(),
                byte_offset: offset,
                confidence: "indicator_only",
            });
        }
    }
}

fn scan_apk<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    prefix: &str,
    report: &mut AndroidIntegrityReport,
) -> Result<()> {
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        if entry.is_dir() {
            continue;
        }
        let entry_name = entry.name()?.into_owned();
        let name = format!("{prefix}::{entry_name}");
        let lower = entry_name.to_ascii_lowercase();
        if lower.starts_with("meta-inf/")
            && (lower.ends_with(".rsa") || lower.ends_with(".dsa") || lower.ends_with(".ec"))
        {
            report.signing_files.push(name.clone());
        }
        if entry_name == "AndroidManifest.xml" {
            if entry.size() > MAX_MANIFEST {
                report.skipped_large_entries.push(name);
                continue;
            }
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            if let Ok(decoded) = crate::android_axml::decode(&bytes, false)
                && let Some(manifest) = decoded.manifest
            {
                if report.package.is_none() {
                    report.package = manifest.package;
                }
                if report.min_sdk.is_none() {
                    report.min_sdk = manifest.min_sdk;
                }
            }
            continue;
        }
        if !(lower.ends_with(".dex") || lower.ends_with(".so")) {
            continue;
        }
        if entry.size() > MAX_SCAN_ENTRY {
            report.skipped_large_entries.push(name);
            continue;
        }
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        scan_bytes(&name, &bytes, report);
    }
    Ok(())
}

/// Inspect APK or XAPK without changing package data. The report deliberately
/// does not claim that string references are executed checks.
pub fn inspect_android_integrity(input: &Path) -> Result<AndroidIntegrityReport> {
    let mut report = AndroidIntegrityReport {
        status: "ok",
        input: input.display().to_string(),
        package: None,
        min_sdk: None,
        signing_files: Vec::new(),
        evidence: Vec::new(),
        skipped_large_entries: Vec::new(),
        note: "Indicators alone do not prove a runtime integrity check or its cause.",
    };
    let extension = input
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let file = File::open(input).with_context(|| format!("open {}", input.display()))?;
    let mut outer = ZipArchive::new(file).context("read Android package ZIP")?;
    match extension.as_str() {
        "apk" => scan_apk(&mut outer, &input.display().to_string(), &mut report)?,
        "xapk" | "apks" => {
            for index in 0..outer.len() {
                let mut entry = outer.by_index(index)?;
                let name = entry.name()?.into_owned();
                if !name.to_ascii_lowercase().ends_with(".apk") {
                    continue;
                }
                if entry.size() > MAX_NESTED_APK {
                    report.skipped_large_entries.push(name);
                    continue;
                }
                let mut bytes = Vec::new();
                entry.read_to_end(&mut bytes)?;
                let mut apk = ZipArchive::new(Cursor::new(bytes))
                    .with_context(|| format!("read nested APK {name}"))?;
                scan_apk(&mut apk, &name, &mut report)?;
            }
        }
        _ => bail!("integrity-check accepts .apk, .xapk or .apks"),
    }
    report.signing_files.sort();
    report.evidence.sort_by(|a, b| {
        (&a.source, &a.indicator, a.byte_offset).cmp(&(&b.source, &b.indicator, b.byte_offset))
    });
    report.skipped_large_entries.sort();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn evidence_is_only_an_indicator() {
        let mut report = AndroidIntegrityReport {
            status: "ok",
            input: String::new(),
            package: None,
            min_sdk: None,
            signing_files: Vec::new(),
            evidence: Vec::new(),
            skipped_large_entries: Vec::new(),
            note: "",
        };
        scan_bytes("classes.dex", b"abc getPackageInfo xyz", &mut report);
        assert_eq!(report.evidence.len(), 1);
        assert_eq!(report.evidence[0].byte_offset, 4);
        assert_eq!(report.evidence[0].confidence, "indicator_only");
    }

    #[test]
    fn scans_nested_apk_and_v1_signing_file() {
        let mut apk_buf = Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut apk_buf);
            zip.start_file("classes.dex", SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"checkSignatures").unwrap();
            zip.start_file("META-INF/CERT.RSA", SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"cert").unwrap();
            zip.finish().unwrap();
        }
        let mut nested = ZipArchive::new(Cursor::new(apk_buf.into_inner())).unwrap();
        let mut report = AndroidIntegrityReport {
            status: "ok",
            input: String::new(),
            package: None,
            min_sdk: None,
            signing_files: Vec::new(),
            evidence: Vec::new(),
            skipped_large_entries: Vec::new(),
            note: "",
        };
        scan_apk(&mut nested, "base.apk", &mut report).unwrap();
        assert_eq!(report.signing_files, vec!["base.apk::META-INF/CERT.RSA"]);
        assert_eq!(
            report.evidence[0].indicator,
            "PackageManager.checkSignatures"
        );
    }
}

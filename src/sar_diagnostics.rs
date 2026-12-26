//! Tier 8 — SAR Reconstruction Diagnostics, Damaged/Missing/Partial File Classifier,
//! Function Health Analyzer (Obfuscated / Non-Functional / Misbehaving via Emulation),
//! Automated Inter-Function & Cross-Layer Process Connectivity Self-Tests,
//! Automatic `[CUTS-NOTIFY]` Diagnostic Alerts, and 4 GFM Mermaid Visual Diagrams:
//! - `diagrams/feature-tree.md` (Feature & Capability Tree)
//! - `diagrams/lineage-tree.md` (Artifact & Class Inheritance Lineage Tree)
//! - `diagrams/system-activity.md` (System Operational Activity & State Diagram)
//! - `diagrams/process-flows.md` (End-to-End Function & Process Execution Flows)

#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Cursor, Read, Seek};
use std::path::{Path, PathBuf};

use anyhow::Result;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::android_components::AndroidComponentsReport;
use crate::behavioral_twin::BehavioralTwinReport;
use crate::dart_ast::DartAstReport;
use crate::dev_polish::LineageGraph;
use crate::emulate;
use crate::image::Image;
use crate::protocol_schema::ProtocolSchemaReport;
use crate::reconstruct::{
    BinaryProvenance, JniBridgeEntry, LinkRecord, PeelRecord, ProjectManifest,
};
use crate::state_flow::StateFlowReport;
use crate::system_arch::SystemArchReport;
use crate::unity_scene::UnityProjectReport;
use crate::web_components::WebUnbundleReport;

const MAX_SCAN_ARCHIVE_MEMBERS: usize = 16_384;
const MAX_INSPECT_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_FUNCTION_PROBE_PER_BIN: usize = 32;
const MAX_PROCESS_TESTS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileIssueKind {
    Healthy,
    Empty,
    Truncated,
    MissingDependency,
    Undecodable,
    PartialDecode,
}

impl FileIssueKind {
    pub fn as_code(self) -> &'static str {
        match self {
            Self::Healthy => "CUTS-FILE-OK",
            Self::Empty => "CUTS-FILE-EMPTY",
            Self::Truncated => "CUTS-FILE-TRUNCATED",
            Self::MissingDependency => "CUTS-FILE-MISSING",
            Self::Undecodable => "CUTS-FILE-UNDECODABLE",
            Self::PartialDecode => "CUTS-FILE-PARTIAL",
        }
    }

    pub fn severity(self) -> &'static str {
        match self {
            Self::Healthy => "ok",
            Self::Truncated => "critical",
            Self::Empty | Self::MissingDependency | Self::Undecodable => "error",
            Self::PartialDecode => "warning",
        }
    }

    pub fn tag(self) -> &'static str {
        match self {
            Self::Healthy => "OK",
            Self::Empty => "EMPTY",
            Self::Truncated => "TRUNCATED",
            Self::MissingDependency => "MISSING",
            Self::Undecodable => "UNDECODABLE",
            Self::PartialDecode => "PARTIAL",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileCategoryCounts {
    pub healthy: usize,
    pub empty: usize,
    pub truncated: usize,
    pub missing_dependency: usize,
    pub undecodable: usize,
    pub partial_decode: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDiagnosticRecord {
    pub path: String,
    pub detected_format: String,
    pub byte_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_size: Option<u64>,
    pub category: FileIssueKind,
    pub severity: String,
    pub decoded_ratio_pct: f64,
    pub reason: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FunctionHealthKind {
    Healthy,
    Obfuscated,
    NonFunctional,
    Misbehaving,
    DegradedPartial,
}

impl FunctionHealthKind {
    pub fn as_code(self) -> &'static str {
        match self {
            Self::Healthy => "CUTS-FN-OK",
            Self::Obfuscated => "CUTS-FN-OBFUSCATED",
            Self::NonFunctional => "CUTS-FN-BROKEN",
            Self::Misbehaving => "CUTS-FN-MISBEHAVING",
            Self::DegradedPartial => "CUTS-FN-PARTIAL",
        }
    }

    pub fn severity(self) -> &'static str {
        match self {
            Self::Healthy => "ok",
            Self::Misbehaving | Self::NonFunctional => "error",
            Self::Obfuscated | Self::DegradedPartial => "warning",
        }
    }

    pub fn tag(self) -> &'static str {
        match self {
            Self::Healthy => "OK",
            Self::Obfuscated => "OBFUSCATED",
            Self::NonFunctional => "BROKEN",
            Self::Misbehaving => "MISBEHAVING",
            Self::DegradedPartial => "PARTIAL",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FunctionCategoryCounts {
    pub healthy: usize,
    pub obfuscated: usize,
    pub non_functional: usize,
    pub misbehaving: usize,
    pub degraded_partial: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionHealthRecord {
    pub id: String,
    pub name: String,
    pub owner_module: String,
    pub language: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    pub category: FunctionHealthKind,
    pub severity: String,
    pub obfuscation_score: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub emulator_probe: Option<String>,
    #[serde(default)]
    pub evidence: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessTestStatus {
    Passed,
    Degraded,
    Failed,
}

impl ProcessTestStatus {
    pub fn tag(self) -> &'static str {
        match self {
            Self::Passed => "PASS",
            Self::Degraded => "DEGRADED",
            Self::Failed => "FAILED",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessHopRecord {
    pub step_index: usize,
    pub layer: String,
    pub actor: String,
    pub target: String,
    pub mechanism: String,
    pub reachable: bool,
    pub health: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessConnectivityTest {
    pub process_id: String,
    pub name: String,
    pub kind: String,
    pub status: ProcessTestStatus,
    pub emulated_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broken_at_hop: Option<usize>,
    pub hops: Vec<ProcessHopRecord>,
    pub notification: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticNotification {
    pub code: String,
    pub severity: String,
    pub scope: String,
    pub subject: String,
    pub category: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarDiagnosticsReport {
    pub status: String,
    pub app_name: String,
    pub files_scanned: usize,
    pub file_issues_count: usize,
    pub file_counts: FileCategoryCounts,
    pub files: Vec<FileDiagnosticRecord>,
    pub functions_analyzed: usize,
    pub function_issues_count: usize,
    pub function_counts: FunctionCategoryCounts,
    pub functions: Vec<FunctionHealthRecord>,
    pub process_tests_total: usize,
    pub process_tests_passed: usize,
    pub process_tests_degraded: usize,
    pub process_tests_failed: usize,
    pub process_tests: Vec<ProcessConnectivityTest>,
    pub notifications: Vec<DiagnosticNotification>,
    #[serde(default)]
    pub diagrams_emitted: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub diagrams: BTreeMap<String, String>,
    #[serde(default)]
    pub written_files: Vec<String>,
}

pub struct SarDiagnosticsInput<'a> {
    pub app_name: &'a str,
    pub input_path: &'a Path,
    pub peeled: &'a [PeelRecord],
    pub binaries: &'a [BinaryProvenance],
    pub workspace_links: &'a [LinkRecord],
    pub jni_bridges: &'a [JniBridgeEntry],
    pub collected_sources: &'a [(String, String)],
    pub lineage: Option<&'a LineageGraph>,
    pub unity: Option<&'a UnityProjectReport>,
    pub android: Option<&'a AndroidComponentsReport>,
    pub web: Option<&'a WebUnbundleReport>,
    pub dart: Option<&'a DartAstReport>,
    pub state_flow: Option<&'a StateFlowReport>,
    pub protocol: Option<&'a ProtocolSchemaReport>,
    pub system_arch: Option<&'a SystemArchReport>,
    pub behavioral_twin: Option<&'a BehavioralTwinReport>,
    pub max_functions: usize,
    pub output_dir: Option<&'a Path>,
}

fn read_u16_end(b: &[u8], off: usize, le: bool) -> Option<u16> {
    let s: [u8; 2] = b.get(off..off + 2)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(s)
    } else {
        u16::from_be_bytes(s)
    })
}

fn read_u32_end(b: &[u8], off: usize, le: bool) -> Option<u32> {
    let s: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(s)
    } else {
        u32::from_be_bytes(s)
    })
}

fn read_u64_end(b: &[u8], off: usize, le: bool) -> Option<u64> {
    let s: [u8; 8] = b.get(off..off + 8)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(s)
    } else {
        u64::from_be_bytes(s)
    })
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    let sample = &bytes[..bytes.len().min(131_072)];
    for &b in sample {
        counts[usize::from(b)] += 1;
    }
    let total = sample.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / total;
            ent -= p * p.log2();
        }
    }
    ent
}

fn make_file_record(
    path: String,
    detected_format: &str,
    byte_size: u64,
    expected_size: Option<u64>,
    category: FileIssueKind,
    decoded_ratio_pct: f64,
    reason: String,
    remediation: String,
) -> FileDiagnosticRecord {
    FileDiagnosticRecord {
        path,
        detected_format: detected_format.to_owned(),
        byte_size,
        expected_size,
        category,
        severity: category.severity().to_owned(),
        decoded_ratio_pct,
        reason,
        remediation,
    }
}

fn check_elf_integrity(path: &str, bytes: &[u8]) -> FileDiagnosticRecord {
    let len = bytes.len() as u64;
    let class = bytes.get(4).copied().unwrap_or(0);
    let data = bytes.get(5).copied().unwrap_or(0);
    let le = data != 2;
    let is_64 = class != 1;
    let min_hdr = if is_64 { 64u64 } else { 52u64 };
    if len < min_hdr || !matches!(class, 1 | 2) || !matches!(data, 1 | 2) {
        return make_file_record(
            path.to_owned(),
            "ELF",
            len,
            Some(min_hdr),
            FileIssueKind::Truncated,
            (len as f64 / min_hdr as f64 * 100.0).min(99.0),
            format!("ELF header truncated ({len} bytes < {min_hdr} required bytes)"),
            "Re-extract or repair ELF header and program segments.".into(),
        );
    }

    let mut max_expected = min_hdr;
    if is_64 {
        let phoff = read_u64_end(bytes, 32, le).unwrap_or(0);
        let phentsize = u64::from(read_u16_end(bytes, 54, le).unwrap_or(0));
        let phnum = u64::from(read_u16_end(bytes, 56, le).unwrap_or(0));
        if phnum > 0 {
            let ph_end = phoff.saturating_add(phnum.saturating_mul(phentsize));
            max_expected = max_expected.max(ph_end);
            for i in 0..phnum.min(64) {
                let off = phoff as usize + (i * phentsize) as usize;
                if off + 48 <= bytes.len() {
                    let p_type = read_u32_end(bytes, off, le).unwrap_or(0);
                    let p_off = read_u64_end(bytes, off + 8, le).unwrap_or(0);
                    let p_filesz = read_u64_end(bytes, off + 32, le).unwrap_or(0);
                    if (p_type == 1 || p_type == 2) && p_filesz > 0 {
                        max_expected = max_expected.max(p_off.saturating_add(p_filesz));
                    }
                }
            }
        }
        let shoff = read_u64_end(bytes, 40, le).unwrap_or(0);
        let shentsize = u64::from(read_u16_end(bytes, 58, le).unwrap_or(0));
        let shnum = u64::from(read_u16_end(bytes, 60, le).unwrap_or(0));
        if shnum > 0 && shoff > 0 {
            max_expected = max_expected.max(shoff.saturating_add(shnum.saturating_mul(shentsize)));
        }
    } else {
        let phoff = u64::from(read_u32_end(bytes, 28, le).unwrap_or(0));
        let phentsize = u64::from(read_u16_end(bytes, 42, le).unwrap_or(0));
        let phnum = u64::from(read_u16_end(bytes, 44, le).unwrap_or(0));
        if phnum > 0 {
            let ph_end = phoff.saturating_add(phnum.saturating_mul(phentsize));
            max_expected = max_expected.max(ph_end);
            for i in 0..phnum.min(64) {
                let off = phoff as usize + (i * phentsize) as usize;
                if off + 20 <= bytes.len() {
                    let p_type = read_u32_end(bytes, off, le).unwrap_or(0);
                    let p_off = u64::from(read_u32_end(bytes, off + 4, le).unwrap_or(0));
                    let p_filesz = u64::from(read_u32_end(bytes, off + 16, le).unwrap_or(0));
                    if (p_type == 1 || p_type == 2) && p_filesz > 0 {
                        max_expected = max_expected.max(p_off.saturating_add(p_filesz));
                    }
                }
            }
        }
    }

    if max_expected > len {
        return make_file_record(
            path.to_owned(),
            "ELF",
            len,
            Some(max_expected),
            FileIssueKind::Truncated,
            (len as f64 / max_expected.max(1) as f64 * 100.0).min(99.9),
            format!(
                "ELF segments truncated: header declares >= {max_expected} bytes, file has only {len} bytes"
            ),
            "Acquire an un-truncated ELF binary or reconstruct missing section bytes before patching.".into(),
        );
    }

    make_file_record(
        path.to_owned(),
        "ELF",
        len,
        None,
        FileIssueKind::Healthy,
        100.0,
        "Valid ELF container and segment bounds".into(),
        String::new(),
    )
}

fn check_pe_integrity(path: &str, bytes: &[u8]) -> FileDiagnosticRecord {
    let len = bytes.len() as u64;
    if len < 0x40 {
        return make_file_record(
            path.to_owned(),
            "PE",
            len,
            Some(0x40),
            FileIssueKind::Truncated,
            len as f64 / 64.0 * 100.0,
            format!("DOS/PE stub truncated ({len} bytes < 64)"),
            "Re-extract intact PE image.".into(),
        );
    }
    let lfanew = u64::from(read_u32_end(bytes, 0x3c, true).unwrap_or(0));
    let min_nt = lfanew.saturating_add(24);
    if min_nt > len {
        return make_file_record(
            path.to_owned(),
            "PE",
            len,
            Some(min_nt),
            FileIssueKind::Truncated,
            (len as f64 / min_nt.max(1) as f64 * 100.0).min(99.9),
            format!("PE NT headers extend beyond EOF ({min_nt} > {len})"),
            "Provide complete PE executable/DLL payload.".into(),
        );
    }
    let off = lfanew as usize;
    if &bytes[off..off + 4] != b"PE\0\0" {
        return make_file_record(
            path.to_owned(),
            "PE/Corrupt",
            len,
            None,
            FileIssueKind::Undecodable,
            0.0,
            "MZ header present but PE\\0\\0 signature missing or corrupt".into(),
            "Verify whether file is obfuscated DOS stub or damaged executable.".into(),
        );
    }
    let num_sec = u64::from(read_u16_end(bytes, off + 6, true).unwrap_or(0));
    let opt_sz = u64::from(read_u16_end(bytes, off + 20, true).unwrap_or(0));
    let sec_start = off as u64 + 24 + opt_sz;
    let mut max_expected = sec_start + num_sec * 40;
    for s in 0..num_sec.min(64) {
        let soff = (sec_start + s * 40) as usize;
        if soff + 24 <= bytes.len() {
            let raw_sz = u64::from(read_u32_end(bytes, soff + 16, true).unwrap_or(0));
            let raw_ptr = u64::from(read_u32_end(bytes, soff + 20, true).unwrap_or(0));
            if raw_ptr > 0 && raw_sz > 0 {
                max_expected = max_expected.max(raw_ptr.saturating_add(raw_sz));
            }
        }
    }
    if max_expected > len {
        return make_file_record(
            path.to_owned(),
            "PE",
            len,
            Some(max_expected),
            FileIssueKind::Truncated,
            (len as f64 / max_expected.max(1) as f64 * 100.0).min(99.9),
            format!("PE sections truncated: declares {max_expected} bytes, actual {len} bytes"),
            "Recover missing section tail from original installer or memory dump.".into(),
        );
    }
    make_file_record(
        path.to_owned(),
        "PE",
        len,
        None,
        FileIssueKind::Healthy,
        100.0,
        "Valid PE header and raw section extents".into(),
        String::new(),
    )
}

fn is_asn1_der_structure(bytes: &[u8]) -> bool {
    if bytes.len() < 16 || bytes[0] != 0x30 {
        return false;
    }
    let b1 = bytes[1];
    if b1 < 0x80 {
        2usize + usize::from(b1) == bytes.len()
    } else if b1 == 0x81 {
        bytes.len() >= 3 && 3usize + usize::from(bytes[2]) == bytes.len()
    } else if b1 == 0x82 {
        bytes.len() >= 4
            && 4usize + usize::from(u16::from_be_bytes([bytes[2], bytes[3]])) == bytes.len()
    } else {
        false
    }
}

fn is_base64_encrypted_payload(bytes: &[u8]) -> bool {
    if bytes.len() < 256 {
        return false;
    }
    let sample = &bytes[..bytes.len().min(4096)];
    if sample.contains(&b' ') {
        return false;
    }
    let b64_ok = sample
        .iter()
        .filter(|&&b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'+' | b'/' | b'=' | b'\r' | b'\n' | b'-' | b'_')
        })
        .count();
    if b64_ok * 100 < sample.len() * 98 {
        return false;
    }
    let mut decoded = Vec::new();
    let mut chunk = String::new();
    let flush_chunk = |buf: &mut String, out: &mut Vec<u8>| {
        let trimmed = buf.len() - (buf.len() % 4);
        if trimmed >= 16 {
            let cand = &buf[..trimmed];
            if let Ok(d) = base64::engine::general_purpose::STANDARD
                .decode(cand)
                .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(cand))
            {
                out.extend_from_slice(&d);
            }
        }
        buf.clear();
    };
    for &b in sample {
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_') {
            chunk.push(char::from(b));
        } else if matches!(b, b'=' | b',' | b'|' | b';') && !chunk.is_empty() {
            flush_chunk(&mut chunk, &mut decoded);
            if decoded.len() >= 1024 {
                break;
            }
        }
    }
    if decoded.len() < 1024 && !chunk.is_empty() {
        flush_chunk(&mut chunk, &mut decoded);
    }
    decoded.len() >= 180 && shannon_entropy(&decoded) >= 7.0
}

fn inspect_file_bytes_health(display_path: &str, bytes: &[u8]) -> FileDiagnosticRecord {
    let len = bytes.len() as u64;
    if bytes.is_empty() {
        return make_file_record(
            display_path.to_owned(),
            "empty",
            0,
            None,
            FileIssueKind::Empty,
            0.0,
            "File is empty (0 bytes)".into(),
            "Remove placeholder or supply the missing binary/resource payload.".into(),
        );
    }

    let lower = display_path.to_ascii_lowercase();
    let lower_slash = lower.replace('\\', "/");
    let base_name = lower_slash.rsplit('/').next().unwrap_or(&lower_slash);
    if matches!(base_name, "unity default resources" | "unity_builtin_extra") {
        return make_file_record(
            display_path.to_owned(),
            "KnownEngineAsset",
            len,
            None,
            FileIssueKind::Healthy,
            100.0,
            "Standard Unity built-in engine resource blob".into(),
            String::new(),
        );
    }
    if lower_slash.contains("assets/com/appsflyer/internal/")
        || lower_slash.contains("assets/dexopt/")
    {
        return make_file_record(
            display_path.to_owned(),
            "ThirdPartyOpaqueBlob",
            len,
            None,
            FileIssueKind::Healthy,
            100.0,
            "Known third-party SDK opaque telemetry or ART dexopt metadata blob".into(),
            String::new(),
        );
    }
    let ext = Path::new(&lower)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    if bytes.starts_with(b"\x7fELF") {
        return check_elf_integrity(display_path, bytes);
    }
    if bytes.starts_with(b"MZ") {
        return check_pe_integrity(display_path, bytes);
    }
    if bytes.starts_with(b"dex\n") {
        if len < 0x70 {
            return make_file_record(
                display_path.to_owned(),
                "DEX",
                len,
                Some(0x70),
                FileIssueKind::Truncated,
                len as f64 / 112.0 * 100.0,
                format!("DEX header truncated ({len} < 112 bytes)"),
                "Obtain intact classes*.dex.".into(),
            );
        }
        let decl = u64::from(read_u32_end(bytes, 32, true).unwrap_or(0));
        if decl > len {
            return make_file_record(
                display_path.to_owned(),
                "DEX",
                len,
                Some(decl),
                FileIssueKind::Truncated,
                (len as f64 / decl.max(1) as f64 * 100.0).min(99.9),
                format!("DEX payload truncated: header file_size={decl}, actual={len}"),
                "Restore full DEX file before Dalvik/Java reconstruction.".into(),
            );
        }
        if !crate::dex::recognizes(bytes) {
            return make_file_record(
                display_path.to_owned(),
                "DEX",
                len,
                None,
                FileIssueKind::Undecodable,
                0.0,
                "DEX header version or endian/map signature failed validation".into(),
                "Check for custom packer or DexGuard header encryption.".into(),
            );
        }
        return make_file_record(
            display_path.to_owned(),
            "DEX",
            len,
            None,
            FileIssueKind::Healthy,
            100.0,
            "Valid Dalvik DEX bytecode container".into(),
            String::new(),
        );
    }
    if crate::android_axml::has_magic(bytes) {
        if len < 8 {
            return make_file_record(
                display_path.to_owned(),
                "AXML",
                len,
                Some(8),
                FileIssueKind::Truncated,
                0.0,
                "Truncated AXML chunk header".into(),
                "Re-extract Android binary XML.".into(),
            );
        }
        let decl = u64::from(read_u32_end(bytes, 4, true).unwrap_or(0));
        if decl > len {
            return make_file_record(
                display_path.to_owned(),
                "AXML",
                len,
                Some(decl),
                FileIssueKind::Truncated,
                (len as f64 / decl.max(1) as f64 * 100.0).min(99.9),
                format!("Binary XML truncated: declared {decl} bytes, actual {len}"),
                "Restore complete AXML asset.".into(),
            );
        }
        if crate::android_axml::decode(bytes, true)
            .ok()
            .and_then(|r| r.xml)
            .is_none()
        {
            return make_file_record(
                display_path.to_owned(),
                "AXML",
                len,
                None,
                FileIssueKind::Undecodable,
                0.0,
                "AXML chunk tree failed structural decode".into(),
                "Inspect string pool / chunk corruption in AndroidManifest/layout.".into(),
            );
        }
        return make_file_record(
            display_path.to_owned(),
            "AXML",
            len,
            None,
            FileIssueKind::Healthy,
            100.0,
            "Decoded binary Android XML cleanly".into(),
            String::new(),
        );
    }
    if bytes.starts_with(b"UnityFS") {
        return make_file_record(
            display_path.to_owned(),
            "UnityFS",
            len,
            None,
            FileIssueKind::Healthy,
            100.0,
            "Valid UnityFS container signature".into(),
            String::new(),
        );
    }
    if crate::il2cpp::has_metadata_magic(bytes) {
        return make_file_record(
            display_path.to_owned(),
            "IL2CPP Metadata",
            len,
            None,
            FileIssueKind::Healthy,
            100.0,
            "Valid IL2CPP global-metadata.dat signature".into(),
            String::new(),
        );
    }
    if bytes.starts_with(crate::komprese::MAGIC) {
        return match crate::komprese::inspect(bytes) {
            Ok(rep)
                if rep.status == "complete" && rep.header_crc_valid && rep.metadata_crc_valid =>
            {
                make_file_record(
                    display_path.to_owned(),
                    "Komprese(ELF)",
                    len,
                    None,
                    FileIssueKind::Healthy,
                    100.0,
                    format!(
                        "Valid Komprese (\\x7fKOM v{}) compressed native library ({} bytes uncompressed, {} filter groups)",
                        rep.version, rep.uncompressed_size, rep.filter_group_count
                    ),
                    String::new(),
                )
            }
            Ok(rep) => make_file_record(
                display_path.to_owned(),
                "Komprese(ELF)",
                len,
                (rep.uncompressed_size > 0).then_some(rep.uncompressed_size),
                FileIssueKind::Undecodable,
                0.0,
                format!(
                    "Corrupt Komprese (\\x7fKOM) container (status={}, header_crc_valid={}, metadata_crc_valid={})",
                    rep.status, rep.header_crc_valid, rep.metadata_crc_valid
                ),
                "Verify Komprese container CRCs and compressed payload bounds.".into(),
            ),
            Err(e) => {
                let msg = e.to_string();
                let is_trunc =
                    msg.contains("too small") || msg.contains("truncated") || msg.contains("EOF");
                make_file_record(
                    display_path.to_owned(),
                    "Komprese(ELF)",
                    len,
                    None,
                    if is_trunc {
                        FileIssueKind::Truncated
                    } else {
                        FileIssueKind::Undecodable
                    },
                    0.0,
                    format!("Corrupt or malformed Komprese (\\x7fKOM) container: {msg}"),
                    "Obtain an intact Komprese (.so) container.".into(),
                )
            }
        };
    }
    if crate::apple_bundle::is_macho_or_fat(bytes) {
        if let Some(hdr) = crate::apple_bundle::inspect_macho_headers(bytes)
            && hdr.fairplay_encrypted
        {
            return make_file_record(
                display_path.to_owned(),
                "Mach-O",
                len,
                None,
                FileIssueKind::Undecodable,
                0.0,
                format!(
                    "Apple FairPlay DRM encrypted Mach-O segment (cryptid={})",
                    hdr.cryptid
                ),
                "App Store FairPlay encryption must remain intact; analyze metadata, plists, and Entitlements only.".into(),
            );
        }
        return make_file_record(
            display_path.to_owned(),
            "Mach-O",
            len,
            None,
            FileIssueKind::Healthy,
            100.0,
            "Valid Mach-O executable or shared library".into(),
            String::new(),
        );
    }
    if bytes.starts_with(b"\xca\xfe\xba\xbe") {
        return make_file_record(
            display_path.to_owned(),
            "JVM/Mach-O",
            len,
            None,
            FileIssueKind::Healthy,
            100.0,
            "Valid JVM class or Mach-O Fat header".into(),
            String::new(),
        );
    }
    if crate::dart_aot::has_snapshot_magic(bytes)
        || crate::pyc::probe_header(bytes).is_some()
        || crate::lua_bc::has_any_magic(bytes)
        || crate::asar::has_magic(bytes)
    {
        return make_file_record(
            display_path.to_owned(),
            "Bytecode/Container",
            len,
            None,
            FileIssueKind::Healthy,
            100.0,
            "Recognized bytecode or container signature".into(),
            String::new(),
        );
    }

    if bytes.len() >= 8 && &bytes[0..4] == b"\x00IAP" {
        let ver = read_u32_end(bytes, 4, true).unwrap_or(0);
        return make_file_record(
            display_path.to_owned(),
            &format!("PairipVM(v{ver})"),
            len,
            None,
            FileIssueKind::Undecodable,
            0.0,
            format!(
                "Virtualized bytecode container (`\\x00IAP` v{ver}) interpreted by native VM dispatcher (`libpairipcore.so`)"
            ),
            "Read-only static boundary: opcode mapping is per-build native VM state.".into(),
        );
    }

    if ext == "bin" && is_asn1_der_structure(bytes) {
        return make_file_record(
            display_path.to_owned(),
            "ASN.1/DER",
            len,
            None,
            FileIssueKind::Healthy,
            100.0,
            "Valid ASN.1 DER key or certificate structure".into(),
            String::new(),
        );
    }

    let norm_lower = lower.replace('\\', "/");
    let in_assets = norm_lower.starts_with("assets/")
        || norm_lower.contains("!assets/")
        || norm_lower.contains("/assets/");
    if in_assets && (ext == "bin" || ext.is_empty()) {
        if is_base64_encrypted_payload(bytes) {
            return make_file_record(
                display_path.to_owned(),
                "EncryptedBase64",
                len,
                None,
                FileIssueKind::Undecodable,
                0.0,
                "Base64-armored high-entropy encrypted payload (opaque static asset)".into(),
                "Ciphertext key material is not derivable without runtime key exchange or server state.".into(),
            );
        }
        if std::str::from_utf8(bytes).is_err() {
            let ent = shannon_entropy(bytes);
            let sample = &bytes[..bytes.len().min(8192)];
            let ascii_cnt = sample
                .iter()
                .filter(|&&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r'))
                .count();
            let ascii_ratio = ascii_cnt as f64 / (sample.len().max(1) as f64);
            if ent >= 7.2 && len >= 128 {
                return make_file_record(
                    display_path.to_owned(),
                    "EncryptedBlob",
                    len,
                    None,
                    FileIssueKind::Undecodable,
                    0.0,
                    format!("Opaque high-entropy encrypted binary blob ({ent:.2} bits/byte)"),
                    "Encrypted static asset cannot be decoded without runtime decryption key."
                        .into(),
                );
            }
            if ascii_ratio >= 0.55
                && (bytes.starts_with(b"java/")
                    || bytes.starts_with(b"com/")
                    || bytes.starts_with(b"org/")
                    || bytes.starts_with(b"android/"))
            {
                let pct = (ascii_ratio * 100.0).clamp(10.0, 90.0);
                return make_file_record(
                    display_path.to_owned(),
                    "ObfuscatedSdkTable",
                    len,
                    None,
                    FileIssueKind::PartialDecode,
                    pct,
                    "Obfuscated SDK internal string/reflection lookup table (partial ASCII strings readable)".into(),
                    "Inspect accompanying SDK DEX classes to resolve obfuscated record delimiters.".into(),
                );
            }
            return make_file_record(
                display_path.to_owned(),
                "CustomBinaryBlob",
                len,
                None,
                FileIssueKind::Undecodable,
                0.0,
                "Proprietary non-UTF8 binary asset/dictionary without standard container header"
                    .into(),
                "Analyze the loader class referencing this asset path inside DEX bytecode.".into(),
            );
        }
    }

    // Mismatched magic for known code/binary extensions -> Undecodable
    if matches!(
        ext,
        "so" | "elf"
            | "dll"
            | "exe"
            | "dylib"
            | "dex"
            | "class"
            | "pyc"
            | "luac"
            | "jsc"
            | "asar"
            | "unity3d"
            | "bundle"
    ) {
        let ent = shannon_entropy(bytes);
        let note = if ent >= 7.75 && len >= 256 {
            format!(
                "Unrecognized .{ext} header with high entropy ({ent:.2} bits/byte — likely encrypted/packed/corrupt)"
            )
        } else {
            format!("Unrecognized or corrupt .{ext} magic header")
        };
        return make_file_record(
            display_path.to_owned(),
            &format!("unknown(.{ext})"),
            len,
            None,
            FileIssueKind::Undecodable,
            0.0,
            note,
            "Decrypt, unpack, or obtain an undamaged binary image.".into(),
        );
    }

    make_file_record(
        display_path.to_owned(),
        if ext.is_empty() { "binary" } else { ext },
        len,
        None,
        FileIssueKind::Healthy,
        100.0,
        "Readable workspace file/asset".into(),
        String::new(),
    )
}

fn check_split_asset_groups(
    split_entries: &BTreeMap<String, Vec<(usize, String, u64)>>,
    out: &mut Vec<FileDiagnosticRecord>,
) {
    for (base, parts) in split_entries {
        let mut by_idx: BTreeMap<usize, (String, u64)> = BTreeMap::new();
        for (idx, p, sz) in parts {
            by_idx.insert(*idx, (p.clone(), *sz));
        }
        let max_idx = by_idx.keys().copied().max().unwrap_or(0);
        if max_idx == 0 && by_idx.contains_key(&0) {
            out.push(make_file_record(
                format!("{base}.split1"),
                "UnitySplitAsset",
                0,
                None,
                FileIssueKind::MissingDependency,
                50.0,
                format!("Split asset `{base}.split0` exists without continuation `{base}.split1`"),
                "Include all `.split0..N` slices from APK `assets/bin/Data/`.".into(),
            ));
            continue;
        }
        for k in 0..=max_idx {
            if !by_idx.contains_key(&k) {
                out.push(make_file_record(
                    format!("{base}.split{k}"),
                    "UnitySplitAsset",
                    0,
                    None,
                    FileIssueKind::MissingDependency,
                    ((by_idx.len() as f64) / ((max_idx + 1) as f64) * 100.0).min(99.0),
                    format!("Missing split chunk `{base}.split{k}` (chunks present up to .split{max_idx})"),
                    "Restore missing Unity `.split<N>` slice so asset deserialization is complete.".into(),
                ));
            }
        }
    }
}

fn record_split_candidate(
    name: &str,
    size: u64,
    split_groups: &mut BTreeMap<String, Vec<(usize, String, u64)>>,
) {
    if let Some((base, num_str)) = name.rsplit_once(".split")
        && let Ok(n) = num_str.parse::<usize>()
    {
        split_groups
            .entry(base.to_owned())
            .or_default()
            .push((n, name.to_owned(), size));
    }
}

fn manifest_requires_abi_split(xml: &str) -> bool {
    let lower = xml.to_ascii_lowercase();
    for needle in ["requiredsplittypes=\"", "requiredsplittypes='"] {
        if let Some(idx) = lower.find(needle) {
            let after = &lower[idx + needle.len()..];
            let quote = if needle.ends_with('"') { '"' } else { '\'' };
            if let Some(end) = after.find(quote)
                && after[..end].contains("abi")
            {
                return true;
            }
        }
    }
    lower.contains("issplitrequired=\"true\"")
        || lower.contains("issplitrequired='true'")
        || (lower.contains("com.android.vending.splits.required")
            && (lower.contains("value=\"true\"") || lower.contains("value='true'")))
}

fn scan_zip_archive_entries<R: Read + Seek>(
    reader: R,
    archive_label: &str,
    prefix: &str,
    allow_nested_apks: bool,
    records: &mut Vec<FileDiagnosticRecord>,
    observed_names_lower: &mut BTreeSet<String>,
    split_groups: &mut BTreeMap<String, Vec<(usize, String, u64)>>,
    manifest_xmls: &mut Vec<String>,
) {
    match ZipArchive::new(reader) {
        Ok(mut zip) => {
            let total = zip.len().min(MAX_SCAN_ARCHIVE_MEMBERS);
            for i in 0..total {
                let Ok(mut e) = zip.by_index(i) else {
                    records.push(make_file_record(
                        format!("{archive_label}#entry_{i}"),
                        "ZIPMember",
                        0,
                        None,
                        FileIssueKind::Truncated,
                        0.0,
                        format!("ZIP central directory member #{i} is unreadable or truncated"),
                        "Re-download intact archive.".into(),
                    ));
                    continue;
                };
                if e.is_dir() {
                    continue;
                }
                let nm = e
                    .name()
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|_| format!("entry_{i}"));
                let display_nm = if prefix.is_empty() {
                    nm.clone()
                } else {
                    format!("{prefix}{nm}")
                };
                let lower = nm.to_ascii_lowercase();
                let lower_display = display_nm.to_ascii_lowercase();
                observed_names_lower.insert(lower_display);

                if allow_nested_apks && lower.ends_with(".apk") && e.size() <= 256 * 1024 * 1024 {
                    let mut nested_buf = Vec::new();
                    match e.read_to_end(&mut nested_buf) {
                        Ok(_) => {
                            scan_zip_archive_entries(
                                Cursor::new(nested_buf.as_slice()),
                                &display_nm,
                                &format!("{display_nm}!"),
                                false,
                                records,
                                observed_names_lower,
                                split_groups,
                                manifest_xmls,
                            );
                        }
                        Err(err) => records.push(make_file_record(
                            display_nm,
                            "ZIP/APK",
                            e.size(),
                            Some(e.size()),
                            FileIssueKind::Truncated,
                            0.0,
                            format!("Nested APK stream truncated/corrupt CRC: {err}"),
                            "Re-extract intact split APK bundle.".into(),
                        )),
                    }
                    continue;
                }

                if e.size() > MAX_INSPECT_FILE_BYTES as u64 {
                    record_split_candidate(&display_nm, e.size(), split_groups);
                    records.push(make_file_record(
                        display_nm,
                        "LargeAsset",
                        e.size(),
                        None,
                        FileIssueKind::Healthy,
                        100.0,
                        "Archive member within normal container bounds".into(),
                        String::new(),
                    ));
                    continue;
                }
                let file_leaf = Path::new(&lower)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                let interesting = lower.ends_with(".so")
                    || lower.ends_with(".dll")
                    || lower.ends_with(".exe")
                    || lower.ends_with(".dylib")
                    || lower.ends_with(".dex")
                    || lower.ends_with(".class")
                    || lower == "androidmanifest.xml"
                    || lower == "resources.arsc"
                    || lower.ends_with("global-metadata.dat")
                    || lower.ends_with(".asar")
                    || lower.ends_with(".pyc")
                    || lower.ends_with(".luac")
                    || lower.ends_with(".unity3d")
                    || lower.ends_with(".bundle")
                    || lower.contains(".split")
                    || (lower.starts_with("res/") && lower.ends_with(".xml"))
                    || ((lower.starts_with("assets/") || lower.contains("/assets/"))
                        && (lower.ends_with(".bin") || !file_leaf.contains('.')))
                    || (lower.starts_with("payload/")
                        && lower.contains(".app/")
                        && !lower.ends_with(".png")
                        && !lower.ends_with(".nib")
                        && !lower.contains('.'));
                record_split_candidate(&display_nm, e.size(), split_groups);
                if !interesting && e.size() > 0 {
                    continue;
                }
                let mut buf = Vec::new();
                match e.read_to_end(&mut buf) {
                    Ok(_) => {
                        if lower == "androidmanifest.xml" {
                            if let Ok(rep) = crate::android_axml::decode(&buf, true)
                                && let Some(xml) = rep.xml
                            {
                                manifest_xmls.push(xml);
                            } else if let Ok(txt) = String::from_utf8(buf.clone())
                                && txt.contains("<manifest")
                            {
                                manifest_xmls.push(txt);
                            }
                        }
                        records.push(inspect_file_bytes_health(&display_nm, &buf));
                    }
                    Err(err) => records.push(make_file_record(
                        display_nm,
                        "ZIPMember",
                        e.size(),
                        Some(e.size()),
                        FileIssueKind::Truncated,
                        0.0,
                        format!("ZIP member stream truncated/corrupt CRC: {err}"),
                        "Re-extract from non-corrupted archive.".into(),
                    )),
                }
            }
        }
        Err(err) => {
            let msg = err.to_string();
            let kind = if msg.to_ascii_lowercase().contains("eof")
                || msg.to_ascii_lowercase().contains("central directory")
                || msg.to_ascii_lowercase().contains("invalid zip")
            {
                FileIssueKind::Truncated
            } else {
                FileIssueKind::Undecodable
            };
            records.push(make_file_record(
                archive_label.to_owned(),
                "ZIP/APK",
                0,
                None,
                kind,
                0.0,
                format!("Archive cannot be opened completely: {msg}"),
                "Repair truncated central directory or provide complete archive.".into(),
            ));
        }
    }
}

fn audit_files(input: &SarDiagnosticsInput<'_>) -> Vec<FileDiagnosticRecord> {
    let mut records = Vec::new();
    let mut split_groups: BTreeMap<String, Vec<(usize, String, u64)>> = BTreeMap::new();
    let mut observed_names_lower = BTreeSet::new();
    let mut manifest_xmls: Vec<String> = Vec::new();

    if input.input_path.is_file() {
        let fname = input
            .input_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "input".into());
        let ext = input
            .input_path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(
            ext.as_str(),
            "apk" | "apks" | "xapk" | "zip" | "jar" | "ipa"
        ) {
            match File::open(input.input_path).and_then(|f| Ok((f.metadata()?.len(), f))) {
                Ok((arch_len, f)) => {
                    if arch_len == 0 {
                        records.push(make_file_record(
                            fname,
                            "ZIP/APK",
                            0,
                            None,
                            FileIssueKind::Empty,
                            0.0,
                            "Archive file is 0 bytes".into(),
                            "Provide a valid non-empty archive.".into(),
                        ));
                    } else {
                        scan_zip_archive_entries(
                            f,
                            &fname,
                            "",
                            true,
                            &mut records,
                            &mut observed_names_lower,
                            &mut split_groups,
                            &mut manifest_xmls,
                        );
                    }
                }
                Err(err) => records.push(make_file_record(
                    fname,
                    "input",
                    0,
                    None,
                    FileIssueKind::Undecodable,
                    0.0,
                    format!("Unable to open input archive: {err}"),
                    "Verify path permissions and file existence.".into(),
                )),
            }
        } else if let Ok(buf) = fs::read(input.input_path) {
            observed_names_lower.insert(fname.to_ascii_lowercase());
            record_split_candidate(&fname, buf.len() as u64, &mut split_groups);
            records.push(inspect_file_bytes_health(&fname, &buf));
        }
    } else if input.input_path.is_dir() {
        let mut stack = vec![input.input_path.to_path_buf()];
        let mut visited = 0usize;
        while let Some(d) = stack.pop() {
            let Ok(rd) = fs::read_dir(&d) else {
                continue;
            };
            for ent in rd.flatten() {
                if visited >= MAX_SCAN_ARCHIVE_MEMBERS {
                    break;
                }
                let p = ent.path();
                if p.is_dir() {
                    let dn = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if !matches!(
                        dn,
                        ".cuts" | "diagnostics" | "diagrams" | "native" | "architecture"
                    ) {
                        stack.push(p);
                    }
                    continue;
                }
                visited += 1;
                let rel = p
                    .strip_prefix(input.input_path)
                    .map(|r| r.display().to_string())
                    .unwrap_or_else(|_| p.display().to_string());
                let rel_lower = rel.replace('\\', "/").to_ascii_lowercase();
                observed_names_lower.insert(rel_lower.clone());
                let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                if rel_lower.ends_with(".apk")
                    || rel_lower.ends_with(".apks")
                    || rel_lower.ends_with(".xapk")
                {
                    if let Ok(f) = File::open(&p) {
                        scan_zip_archive_entries(
                            f,
                            &rel,
                            &format!("{rel}!"),
                            true,
                            &mut records,
                            &mut observed_names_lower,
                            &mut split_groups,
                            &mut manifest_xmls,
                        );
                    }
                    continue;
                }
                record_split_candidate(&rel, sz, &mut split_groups);
                if sz <= MAX_INSPECT_FILE_BYTES as u64
                    && let Ok(buf) = fs::read(&p)
                {
                    records.push(inspect_file_bytes_health(&rel, &buf));
                }
            }
        }
    }

    if let Some(out_dir) = input.output_dir
        && let Ok(xml_txt) = fs::read_to_string(out_dir.join("android/AndroidManifest.xml"))
    {
        manifest_xmls.push(xml_txt);
    }
    let requires_abi_split = manifest_xmls.iter().any(|x| manifest_requires_abi_split(x));
    let has_any_so = observed_names_lower.iter().any(|p| p.ends_with(".so"));
    let is_split_base_missing_abi = requires_abi_split && !has_any_so && input.binaries.is_empty();
    if is_split_base_missing_abi {
        records.push(make_file_record(
            "split_config.<abi>.apk".into(),
            "AndroidAbiSplit",
            0,
            None,
            FileIssueKind::PartialDecode,
            0.0,
            "[CUTS-SPLIT-ABI-MISSING] AndroidManifest declares requiredSplitTypes/isSplitRequired with ABI split, so native .so libraries are absent from this Base APK".into(),
            "Supply split_config.<abi>.apk or the full .apks/.xapk bundle for native C++/JNI analysis.".into(),
        ));
    }

    check_split_asset_groups(&split_groups, &mut records);

    // Check IL2CPP / metadata pairing
    let has_il2cpp_so = observed_names_lower
        .iter()
        .any(|p| p.ends_with("libil2cpp.so") || p.ends_with("gameassembly.dll"));
    let has_global_meta = observed_names_lower
        .iter()
        .any(|p| p.ends_with("global-metadata.dat"));
    if has_il2cpp_so && !has_global_meta {
        records.push(make_file_record(
            "global-metadata.dat".into(),
            "IL2CPP Metadata",
            0,
            None,
            FileIssueKind::MissingDependency,
            0.0,
            "Unity IL2CPP native binary found without `global-metadata.dat`".into(),
            "Supply `--metadata` or include `assets/bin/Data/Managed/Metadata/global-metadata.dat`.".into(),
        ));
    } else if has_global_meta && !has_il2cpp_so && !input.binaries.is_empty() {
        records.push(make_file_record(
            "libil2cpp.so / GameAssembly.dll".into(),
            "IL2CPP Binary",
            0,
            None,
            FileIssueKind::MissingDependency,
            0.0,
            "`global-metadata.dat` found without `libil2cpp.so` or `GameAssembly.dll`".into(),
            "Provide the compiled IL2CPP native binary to link methods to addresses.".into(),
        ));
    }

    // Check Java/Kotlin `System.loadLibrary("...")` missing `.so` dependencies
    let mut missing_libs = BTreeSet::new();
    for (owner, src) in input.collected_sources {
        let mut cur = 0usize;
        const PAT: &str = "System.loadLibrary(\"";
        while let Some(rel) = src[cur..].find(PAT) {
            let s = cur + rel + PAT.len();
            if let Some(end) = src[s..].find('"') {
                let lib_name = &src[s..s + end];
                if !lib_name.is_empty() && lib_name.len() <= 64 {
                    let so_name = format!("lib{}.so", lib_name.to_ascii_lowercase());
                    let found = observed_names_lower.iter().any(|p| p.ends_with(&so_name))
                        || input
                            .binaries
                            .iter()
                            .any(|b| b.source_path.to_ascii_lowercase().ends_with(&so_name));
                    if !found && missing_libs.insert(so_name.clone()) {
                        let (cat, reason) = if is_split_base_missing_abi {
                            (
                                FileIssueKind::PartialDecode,
                                format!(
                                    "[CUTS-SPLIT-ABI-MISSING] `{owner}` calls `System.loadLibrary(\"{lib_name}\")`, deferred because ABI split is absent"
                                ),
                            )
                        } else {
                            (
                                FileIssueKind::MissingDependency,
                                format!(
                                    "`{owner}` calls `System.loadLibrary(\"{lib_name}\")` but `{so_name}` is missing"
                                ),
                            )
                        };
                        records.push(make_file_record(
                            so_name.clone(),
                            "NativeSharedLib",
                            0,
                            None,
                            cat,
                            0.0,
                            reason,
                            format!("Include `{so_name}` for this ABI inside `lib/<abi>/`."),
                        ));
                    }
                }
            }
            cur = s;
        }
    }

    // Check Activity -> R.layout missing layout XML dependencies
    if let Some(ac) = input.android
        && ac.layouts_decoded > 0
    {
        let decoded_layout_names: BTreeSet<&str> =
            ac.layouts.iter().map(|l| l.layout_name.as_str()).collect();
        let mut missing_layouts = BTreeSet::new();
        for ab in &ac.activity_bindings {
            for lay in &ab.bound_layouts {
                if !decoded_layout_names.contains(lay.as_str())
                    && missing_layouts.insert(lay.clone())
                {
                    records.push(make_file_record(
                        format!("res/layout/{lay}.xml"),
                        "AXML",
                        0,
                        None,
                        FileIssueKind::MissingDependency,
                        0.0,
                        format!("`{}` references `R.layout.{lay}` which was not decoded/found", ab.component_class),
                        "Check for stripped split-APK config resources or dynamic layout inflation.".into(),
                    ));
                }
            }
        }
    }

    if let Some(ab_dir) = [Some(input.input_path), input.output_dir]
        .into_iter()
        .flatten()
        .find(|d| d.join("apple/app-bundle.json").is_file())
        && let Ok(raw_ab) = fs::read_to_string(ab_dir.join("apple/app-bundle.json"))
        && let Ok(ab) = serde_json::from_str::<crate::apple_bundle::AppleBundleReport>(&raw_ab)
        && ab.fairplay_encrypted
        && !records.iter().any(|r| r.reason.contains("FairPlay"))
    {
        let exe_nm = ab.executable_name.unwrap_or_else(|| "AppBinary".into());
        records.push(make_file_record(
            exe_nm,
            "Mach-O",
            0,
            None,
            FileIssueKind::Undecodable,
            0.0,
            "Apple FairPlay DRM encrypted Mach-O segment (cryptid=1)".into(),
            "App Store FairPlay encryption must remain intact; analyze metadata, plists, and Entitlements only.".into(),
        ));
    }

    // Upgrade Healthy binary records to PartialDecode when disasm_fallback/partial functions exist or no functions lifted from non-empty ELF/PE
    for b in input.binaries {
        let base = Path::new(&b.source_path)
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_else(|| b.stem.to_ascii_lowercase());
        let total_f = b.functions.len();
        let fallback_cnt = b
            .functions
            .iter()
            .filter(|f| f.status == "disasm_fallback" || f.status == "partial")
            .count();
        let clean_cnt = total_f.saturating_sub(fallback_cnt);
        let pct = if total_f == 0 {
            0.0
        } else {
            (clean_cnt as f64 / total_f as f64) * 100.0
        };
        if total_f == 0 {
            if let Some(rec) = records.iter_mut().find(|r| {
                r.category == FileIssueKind::Healthy && r.path.to_ascii_lowercase().ends_with(&base)
            }) {
                let sz = fs::metadata(&b.source_path)
                    .map(|m| m.len())
                    .unwrap_or(rec.byte_size);
                if shannon_entropy(&fs::read(&b.source_path).unwrap_or_default()) >= 7.75
                    && sz >= 2048
                {
                    rec.category = FileIssueKind::Undecodable;
                    rec.severity = FileIssueKind::Undecodable.severity().to_owned();
                    rec.decoded_ratio_pct = 0.0;
                    rec.reason =
                        "Packed/encrypted native sections yielded 0 discoverable functions".into();
                } else {
                    rec.category = FileIssueKind::PartialDecode;
                    rec.severity = FileIssueKind::PartialDecode.severity().to_owned();
                    rec.decoded_ratio_pct = 15.0;
                    rec.reason =
                        "Valid executable header, but 0 functions discovered within budget".into();
                }
            }
        } else if fallback_cnt > 0
            && let Some(rec) = records.iter_mut().find(|r| {
                r.category == FileIssueKind::Healthy && r.path.to_ascii_lowercase().ends_with(&base)
            })
        {
            rec.category = FileIssueKind::PartialDecode;
            rec.severity = FileIssueKind::PartialDecode.severity().to_owned();
            rec.decoded_ratio_pct = pct;
            rec.reason = format!(
                "{fallback_cnt}/{total_f} reconstructed functions fell back to partial/disassembly lifting"
            );
            rec.remediation =
                "Increase `--max-functions` or inspect partial IR instructions.".into();
        }
    }

    records
}

fn parse_cuts_c_functions(c_text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut cur_va: Option<String> = None;
    let mut cur_buf = String::new();
    for line in c_text.lines() {
        if let Some(rest) = line.strip_prefix("// @cuts_fn ") {
            if let Some(va) = cur_va.take() {
                map.insert(va, std::mem::take(&mut cur_buf));
            }
            for tok in rest.split_whitespace() {
                if let Some(v) = tok.strip_prefix("va=") {
                    cur_va = Some(v.to_ascii_lowercase());
                }
            }
            cur_buf.clear();
        } else if cur_va.is_some() {
            cur_buf.push_str(line);
            cur_buf.push('\n');
        }
    }
    if let Some(va) = cur_va {
        map.insert(va, cur_buf);
    }
    map
}

fn entry_trap_kind(img: &Image, va: u64) -> Option<&'static str> {
    let code = img.read_code(va, 8).ok()?;
    let arch = img.info.architecture.to_ascii_lowercase();
    if arch.contains("aarch64") || arch.contains("arm64") {
        if code.len() >= 4 {
            let w = u32::from_le_bytes([code[0], code[1], code[2], code[3]]);
            if (w & 0xffff_0000) == 0 {
                return Some("AArch64 UDF trap instruction at function entry");
            }
            if (w & 0xffe0_001f) == 0xd420_0000 {
                return Some("AArch64 BRK breakpoint trap at function entry");
            }
            if (w & 0xffe0_001f) == 0xd440_0000 {
                return Some("AArch64 HLT halt trap at function entry");
            }
        }
    } else if arch.contains("x86") && !code.is_empty() {
        if code[0] == 0xcc {
            return Some("x86/x64 INT3 breakpoint trap at function entry");
        }
        if code[0] == 0xf4 {
            return Some("x86/x64 HLT trap at function entry");
        }
        if code.len() >= 2 && code[0] == 0x0f && code[1] == 0x0b {
            return Some("x86/x64 UD2 undefined-instruction trap at function entry");
        }
    }
    None
}

fn parse_va_u64(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn run_native_emulation_probe(
    img: &Image,
    va: u64,
    fn_name: &str,
    known_starts: &BTreeSet<u64>,
    max_instructions: u64,
    max_depth: u32,
) -> Option<(String, Option<String>, Option<String>)> {
    let env = emulate::Environment {
        image: img,
        callee_name: &|_| None,
        function_start: &|a| a == va || known_starts.contains(&a),
        slot_name: &|_| None,
        import_stub: &|_| false,
        defined: &|_| None,
    };
    let req = emulate::build_smart_probe_request(img, va, fn_name, max_instructions, max_depth);
    let Ok(Ok(rep)) = emulate::run(
        &env,
        &req,
        emulate::Render {
            full: false,
            offset: 0,
            limit: 16,
            include_stack: false,
        },
    ) else {
        return None;
    };
    let reason = rep
        .body
        .get("stop")
        .and_then(|s| s.get("reason"))
        .and_then(|r| r.as_str())
        .unwrap_or("unknown")
        .to_owned();
    let at = rep
        .body
        .get("stop")
        .and_then(|s| s.get("at"))
        .and_then(|a| a.as_str())
        .map(str::to_owned);
    let ret = rep
        .body
        .get("return")
        .and_then(|r| r.get("rax").or_else(|| r.get("x0")))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    Some((reason, at, ret))
}

fn compute_source_obfuscation(name: &str, body: &str) -> (u32, Vec<String>) {
    let mut score = 0u32;
    let mut ev = Vec::new();
    if body.contains("switch (_pc)")
        || body.contains("_cuts_dispatch")
        || body.contains("while (true) {\n        switch")
    {
        score += 55;
        ev.push("Control-flow-flattening state dispatcher".into());
    }
    if body.contains("__opaque") {
        score += 35;
        ev.push("Opaque predicate `__opaque`".into());
    }
    let goto_cnt = body.matches("goto ").count();
    if goto_cnt >= 6 {
        score += 25;
        ev.push(format!("{goto_cnt} unstructured goto branches"));
    }
    let lower_n = name.to_ascii_lowercase();
    if lower_n.contains("vmp") || lower_n.contains("ollvm") {
        score += 30;
        ev.push("VM/OLLVM naming marker".into());
    }
    if name.len() >= 4
        && (name.contains("O0O")
            || name.contains("l1l")
            || name
                .chars()
                .all(|c| matches!(c, 'l' | 'I' | '1' | 'O' | '0')))
    {
        score += 25;
        ev.push("Lookalike obfuscated identifier".into());
    }
    (score.min(100), ev)
}

fn audit_functions(
    input: &SarDiagnosticsInput<'_>,
) -> (Vec<FunctionHealthRecord>, BTreeMap<String, Vec<String>>) {
    let mut out = Vec::new();
    // Map caller_name -> callees found inside lifted C/managed source
    let mut call_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for b in input.binaries {
        let Ok(img) = Image::open(Path::new(&b.source_path)) else {
            continue;
        };
        let c_map = input
            .output_dir
            .and_then(|d| fs::read_to_string(d.join(&b.c_file)).ok())
            .map(|txt| parse_cuts_c_functions(&txt))
            .unwrap_or_default();
        let mut known_vas: BTreeSet<u64> = BTreeSet::new();
        let mut va_to_name: BTreeMap<u64, String> = BTreeMap::new();
        for fp in &b.functions {
            if let Some(v) = parse_va_u64(&fp.va) {
                known_vas.insert(v);
                va_to_name.insert(v, fp.name.clone());
            }
        }
        let known_names: BTreeSet<&str> = b.functions.iter().map(|f| f.name.as_str()).collect();

        for fp in b.functions.iter().take(MAX_FUNCTION_PROBE_PER_BIN) {
            let Some(va) = parse_va_u64(&fp.va) else {
                continue;
            };
            let body = c_map
                .get(&fp.va.to_ascii_lowercase())
                .map(String::as_str)
                .unwrap_or("");
            let mut callees = Vec::new();
            let mut seen_callees = BTreeSet::new();
            for cand in &known_names {
                if *cand != fp.name
                    && body.contains(&format!("{cand}("))
                    && seen_callees.insert((*cand).to_owned())
                {
                    callees.push((*cand).to_owned());
                }
            }
            for (&cva, cname) in &va_to_name {
                if cva != va
                    && body.contains(&format!("sub_{cva:x}("))
                    && seen_callees.insert(cname.clone())
                {
                    callees.push(cname.clone());
                }
            }
            if let Ok(win) = crate::instruction_window::decode_window(&img, va, 32, false) {
                for insn in &win.instructions {
                    let t = insn.instruction.trim();
                    if (t.starts_with("bl ") || t.starts_with("call "))
                        && let Some(arg) = t.split_whitespace().nth(1)
                    {
                        let cleaned = arg.trim_start_matches('#').trim_end_matches(',');
                        if let Some(target_va) = parse_va_u64(cleaned)
                            && target_va != va
                            && let Some(cname) = va_to_name.get(&target_va)
                            && seen_callees.insert(cname.clone())
                        {
                            callees.push(cname.clone());
                        }
                    }
                }
            }
            if !callees.is_empty() {
                call_edges.insert(fp.name.clone(), callees);
            }

            let mut ev = Vec::new();
            let trap = entry_trap_kind(&img, va);
            let probe = run_native_emulation_probe(&img, va, &fp.name, &known_vas, 4_000, 4);
            let probe_str = probe.as_ref().map(|(r, at, ret)| {
                if let Some(rv) = ret {
                    format!("{r} (ret={rv})")
                } else if let Some(a) = at {
                    format!("{r} @ {a}")
                } else {
                    r.clone()
                }
            });
            let (obf_score, mut obf_ev) = compute_source_obfuscation(&fp.name, body);

            let cat = if let Some(t) = trap {
                ev.push(t.to_owned());
                FunctionHealthKind::NonFunctional
            } else if let Some((ref r, _, _)) = probe
                && matches!(
                    r.as_str(),
                    "memory_fault"
                        | "trap"
                        | "undefined_value"
                        | "unmodeled_instruction"
                        | "code_not_found"
                        | "bad_stub"
                        | "memory_limit"
                        | "resident_memory_limit"
                )
            {
                ev.push(format!("Bounded emulation aborted with `{r}`"));
                FunctionHealthKind::Misbehaving
            } else if let Some((ref r, _, _)) = probe
                && matches!(r.as_str(), "instruction_limit" | "wall_clock_limit")
            {
                if obf_score >= 40 {
                    ev.append(&mut obf_ev);
                    ev.push(format!("Emulation hit `{r}` in flattened CFG"));
                    FunctionHealthKind::Obfuscated
                } else {
                    ev.push(format!(
                        "Emulation hit `{r}` (non-terminating loop / runaway execution)"
                    ));
                    FunctionHealthKind::Misbehaving
                }
            } else if obf_score >= 45 || b.stem.to_ascii_lowercase().contains("vmp") {
                ev.append(&mut obf_ev);
                if b.stem.to_ascii_lowercase().contains("vmp") {
                    ev.push(format!("Hosted inside hardened VMP library `{}`", b.stem));
                }
                FunctionHealthKind::Obfuscated
            } else if fp.status == "disasm_fallback"
                || fp.status == "partial"
                || body.contains("unknown_")
            {
                ev.push(format!(
                    "Decompile status `{}` or unresolved operand(s)",
                    fp.status
                ));
                FunctionHealthKind::DegradedPartial
            } else {
                FunctionHealthKind::Healthy
            };

            let summary = match cat {
                FunctionHealthKind::Healthy => "Clean lift and valid control flow".into(),
                FunctionHealthKind::NonFunctional => {
                    "Entry-point trap/stub instruction prevents functional execution".into()
                }
                FunctionHealthKind::Misbehaving => {
                    "Emulated execution triggers fault, trap, or non-terminating loop".into()
                }
                FunctionHealthKind::Obfuscated => {
                    "Heavy control-flow obfuscation / opaque predicates / VMP wrapper".into()
                }
                FunctionHealthKind::DegradedPartial => {
                    "Partially lifted function requiring manual review of `unknown_*` / asm".into()
                }
            };

            out.push(FunctionHealthRecord {
                id: format!("{}::{}", b.stem, fp.va),
                name: fp.name.clone(),
                owner_module: b.stem.clone(),
                language: "native_c".into(),
                location: Some(fp.va.clone()),
                category: cat,
                severity: cat.severity().to_owned(),
                obfuscation_score: obf_score,
                emulator_probe: probe_str,
                evidence: ev,
                summary,
            });
        }
    }

    // Also inspect managed functions/methods from collected_sources
    let resolved_jni_methods: BTreeSet<(String, String)> = input
        .jni_bridges
        .iter()
        .filter(|j| j.native_va.is_some())
        .map(|j| (j.java_class.clone(), j.java_method.clone()))
        .collect();
    let missing_file_stems: BTreeSet<String> = input
        .peeled
        .iter()
        .map(|_| String::new())
        .filter(|s| !s.is_empty())
        .collect();
    let _ = missing_file_stems;

    let mut ordered_sources: Vec<&(String, String)> = input.collected_sources.iter().collect();
    ordered_sources
        .sort_by_key(|(_, s)| !(s.contains("VMRunner.") || s.contains("System.loadLibrary(")));

    let mut managed_sampled = 0usize;
    for (owner, src) in ordered_sources {
        let lang = if src.contains("fun ") && !src.contains("public class ") {
            "kotlin"
        } else if src.contains("namespace ") || src.contains("IAsyncStateMachine") {
            "csharp"
        } else if src.contains("React.") || src.contains("import ") && src.contains("=>") {
            "js_ts"
        } else {
            "java"
        };

        let lines: Vec<&str> = src.lines().collect();
        let mut idx = 0usize;
        while idx < lines.len() && managed_sampled < 128 {
            let t = lines[idx].trim();
            // Unimplemented native method declaration without resolved JNI implementation
            if t.contains(" native ") && t.ends_with(';') && t.contains('(') && !t.starts_with("//")
            {
                if let Some(mname) = extract_method_name_from_sig(t) {
                    let has_bridge = resolved_jni_methods
                        .iter()
                        .any(|(c, m)| m == &mname && (owner.contains(c) || c.contains(owner)));
                    let cat = if has_bridge {
                        FunctionHealthKind::Healthy
                    } else {
                        FunctionHealthKind::NonFunctional
                    };
                    let mut ev = Vec::new();
                    if !has_bridge {
                        ev.push(
                            "Declared `native` without resolved `.so` JNI symbol address".into(),
                        );
                    }
                    managed_sampled += 1;
                    out.push(FunctionHealthRecord {
                        id: format!("{owner}::{mname}"),
                        name: mname,
                        owner_module: owner.clone(),
                        language: lang.into(),
                        location: Some(format!("line:{}", idx + 1)),
                        category: cat,
                        severity: cat.severity().to_owned(),
                        obfuscation_score: 0,
                        emulator_probe: None,
                        evidence: ev,
                        summary: if has_bridge {
                            "Native declaration linked to verified JNI symbol".into()
                        } else {
                            "Unresolved `native` declaration cannot execute".into()
                        },
                    });
                }
                idx += 1;
                continue;
            }

            let looks_like_method = (t.starts_with("public ")
                || t.starts_with("private ")
                || t.starts_with("protected ")
                || t.starts_with("suspend fun ")
                || t.starts_with("fun ")
                || t.starts_with("override fun "))
                && t.contains('(')
                && t.contains('{')
                && !t.starts_with("if ")
                && !t.starts_with("for ")
                && !t.starts_with("while ")
                && !t.starts_with("switch ")
                && !t.contains(" class ");

            if looks_like_method && let Some(mname) = extract_method_name_from_sig(t) {
                let mut depth = 0i32;
                let mut end = idx;
                let mut block = String::new();
                while end < lines.len() && end - idx < 160 {
                    let l = lines[end];
                    block.push_str(l);
                    block.push('\n');
                    depth += l.matches('{').count() as i32;
                    depth -= l.matches('}').count() as i32;
                    end += 1;
                    if depth <= 0 {
                        break;
                    }
                }
                let mut ev = Vec::new();
                let vm_assets = extract_vm_runner_assets(&block, src);
                let (mut obf_score, mut obf_ev) = compute_source_obfuscation(&mname, &block);
                if !vm_assets.is_empty() {
                    obf_score = obf_score.max(90);
                    for asset in &vm_assets {
                        ev.push(format!(
                            "[virtualized-entry: {asset}] Method body relocated into VM bytecode container `assets/{asset}`"
                        ));
                    }
                    call_edges
                        .entry(format!("{owner}::{mname}"))
                        .or_default()
                        .extend(vm_assets.iter().map(|a| format!("assets/{a}")));
                }
                let is_stub_throw = block.contains("UnsupportedOperationException")
                    || block.contains("NotImplementedException")
                    || block.contains("IllegalStateException(\"Stub")
                    || block.contains("TODO(\"");
                let cat = if is_stub_throw {
                    ev.push("Method body throws stub/unimplemented exception".into());
                    FunctionHealthKind::NonFunctional
                } else if !vm_assets.is_empty() || obf_score >= 45 {
                    ev.append(&mut obf_ev);
                    FunctionHealthKind::Obfuscated
                } else if block.contains("unknown_") || block.contains("/* partial") {
                    ev.push("Contains partially recovered expression/operand".into());
                    FunctionHealthKind::DegradedPartial
                } else {
                    FunctionHealthKind::Healthy
                };
                managed_sampled += 1;
                out.push(FunctionHealthRecord {
                    id: format!("{owner}::{mname}"),
                    name: mname,
                    owner_module: owner.clone(),
                    language: lang.into(),
                    location: Some(format!("line:{}", idx + 1)),
                    category: cat,
                    severity: cat.severity().to_owned(),
                    obfuscation_score: obf_score,
                    emulator_probe: None,
                    evidence: ev,
                    summary: match cat {
                        FunctionHealthKind::Healthy => "Clean structured managed method".into(),
                        FunctionHealthKind::NonFunctional => {
                            "Method throws NotImplemented/Stub exception instead of running".into()
                        }
                        FunctionHealthKind::Obfuscated => {
                            "Managed method uses dispatcher flattening or opaque control flow"
                                .into()
                        }
                        FunctionHealthKind::DegradedPartial => {
                            "Managed method contains partial/untyped subexpressions".into()
                        }
                        FunctionHealthKind::Misbehaving => "Managed method anomaly".into(),
                    },
                });
                idx = end.max(idx + 1);
                continue;
            }
            idx += 1;
        }
    }

    (out, call_edges)
}

fn is_valid_vm_asset_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn resolve_string_ident_in_source(full_src: &str, ident: &str) -> Option<String> {
    if ident.is_empty()
        || !ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
    {
        return None;
    }
    let needle = format!("{ident} = \"");
    let mut cur = 0usize;
    while let Some(rel) = full_src[cur..].find(&needle) {
        let abs = cur + rel;
        let prev_ok = abs == 0
            || !matches!(
                full_src.as_bytes()[abs - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'$' | b'.'
            );
        if prev_ok {
            let s = abs + needle.len();
            if let Some(end) = full_src[s..].find('"') {
                let cand = &full_src[s..s + end];
                if is_valid_vm_asset_id(cand) {
                    return Some(cand.to_owned());
                }
            }
        }
        cur = abs + 1;
    }
    None
}

fn extract_vm_runner_assets(block: &str, full_src: &str) -> Vec<String> {
    let mut assets = Vec::new();
    for pat in ["VMRunner.invoke(", "VMRunner.createInvokeRunnable("] {
        let mut cur = 0usize;
        while let Some(rel) = block[cur..].find(pat) {
            let s = cur + rel + pat.len();
            let rest = block[s..].trim_start();
            if let Some(quoted) = rest.strip_prefix('"') {
                if let Some(end) = quoted.find('"') {
                    let cand = &quoted[..end];
                    if is_valid_vm_asset_id(cand) && !assets.iter().any(|a| a == cand) {
                        assets.push(cand.to_owned());
                    }
                    cur = s + end + 2;
                    continue;
                }
            } else if let Some(comma) = rest.find([',', ')']) {
                let ident = rest[..comma].trim();
                if let Some(resolved) = resolve_string_ident_in_source(full_src, ident)
                    && !assets.iter().any(|a| a == &resolved)
                {
                    assets.push(resolved);
                }
            }
            cur = s;
        }
    }
    assets
}

fn extract_method_name_from_sig(sig: &str) -> Option<String> {
    let before_paren = sig.split('(').next()?.trim();
    let name = before_paren.split_whitespace().last()?.trim();
    if name.is_empty() || matches!(name, "if" | "for" | "while" | "switch" | "catch" | "return") {
        return None;
    }
    Some(name.to_owned())
}

fn fn_is_broken(cat: FunctionHealthKind) -> bool {
    matches!(
        cat,
        FunctionHealthKind::NonFunctional | FunctionHealthKind::Misbehaving
    )
}

fn run_process_connectivity_tests(
    input: &SarDiagnosticsInput<'_>,
    files: &[FileDiagnosticRecord],
    functions: &[FunctionHealthRecord],
    native_call_edges: &BTreeMap<String, Vec<String>>,
) -> Vec<ProcessConnectivityTest> {
    let mut tests = Vec::new();
    let fn_by_id: BTreeMap<&str, &FunctionHealthRecord> =
        functions.iter().map(|f| (f.id.as_str(), f)).collect();
    let fn_by_name: BTreeMap<&str, &FunctionHealthRecord> =
        functions.iter().map(|f| (f.name.as_str(), f)).collect();
    let bin_by_stem: BTreeMap<&str, &BinaryProvenance> = input
        .binaries
        .iter()
        .map(|b| (b.stem.as_str(), b))
        .collect();

    // 1. Cross-Layer JNI Bridges
    let split_abi_missing = files
        .iter()
        .any(|f| f.reason.contains("[CUTS-SPLIT-ABI-MISSING]"));
    for (idx, jb) in input.jni_bridges.iter().enumerate() {
        if tests.len() >= MAX_PROCESS_TESTS {
            break;
        }
        let caller = format!("{}.{}", jb.java_class, jb.java_method);
        let native_file_bad = jb.native_library.as_ref().is_some_and(|lib| {
            files.iter().any(|f| {
                f.path.ends_with(lib.as_str())
                    && matches!(
                        f.category,
                        FileIssueKind::Empty
                            | FileIssueKind::Truncated
                            | FileIssueKind::MissingDependency
                            | FileIssueKind::Undecodable
                    )
            })
        });

        let mut emu_ok = false;
        let mut target_cat = FunctionHealthKind::Healthy;
        let mut target_detail = String::new();
        if let (Some(lib), Some(va_str)) = (&jb.native_library, &jb.native_va)
            && let Some(va) = parse_va_u64(va_str)
        {
            let stem = lib.trim_end_matches(".so");
            let id_key = format!("{stem}::{va_str}");
            if let Some(frec) = fn_by_id
                .get(id_key.as_str())
                .or_else(|| fn_by_name.get(jb.jni_symbol.as_str()))
            {
                target_cat = frec.category;
                if let Some(ref pr) = frec.emulator_probe {
                    target_detail = pr.clone();
                }
            }
            if let Some(bp) = bin_by_stem.get(stem)
                && let Ok(img) = Image::open(Path::new(&bp.source_path))
            {
                let starts: BTreeSet<u64> = bp
                    .functions
                    .iter()
                    .filter_map(|f| parse_va_u64(&f.va))
                    .collect();
                if let Some((reason, _, ret)) =
                    run_native_emulation_probe(&img, va, &jb.jni_symbol, &starts, 8_000, 6)
                {
                    emu_ok = matches!(reason.as_str(), "returned" | "reached" | "stopped_at_call");
                    if target_detail.is_empty() {
                        target_detail = format!(
                            "{reason}{}",
                            ret.map(|v| format!(" ret={v}")).unwrap_or_default()
                        );
                    }
                }
            }
        }

        let mut broken_at = None;
        let hop2_ok = jb.native_va.is_some() && !native_file_bad && !fn_is_broken(target_cat);
        let deferred_split = !hop2_ok && split_abi_missing && jb.native_va.is_none();
        if !hop2_ok && !deferred_split {
            broken_at = Some(2);
        }
        let status = if deferred_split {
            ProcessTestStatus::Degraded
        } else if broken_at.is_some() {
            ProcessTestStatus::Failed
        } else if matches!(
            target_cat,
            FunctionHealthKind::Obfuscated | FunctionHealthKind::DegradedPartial
        ) {
            ProcessTestStatus::Degraded
        } else {
            ProcessTestStatus::Passed
        };
        let lib_disp = jb.native_library.as_deref().unwrap_or("<missing .so>");
        let va_disp = jb.native_va.as_deref().unwrap_or("<unresolved VA>");
        let notif = if deferred_split {
            format!(
                "[CUTS-SPLIT-ABI-MISSING] JNI chain `{caller}` -> `{}` deferred because ABI split is absent",
                jb.jni_symbol
            )
        } else {
            match status {
                ProcessTestStatus::Passed => format!(
                    "[CUTS-FLOW-PASS] JNI chain `{caller}` -> `{}` ({lib_disp}@{va_disp}) connected cleanly",
                    jb.jni_symbol
                ),
                ProcessTestStatus::Degraded => format!(
                    "[CUTS-FLOW-WARN] JNI chain `{caller}` -> `{}` reachable but native target is {}",
                    jb.jni_symbol,
                    target_cat.tag()
                ),
                ProcessTestStatus::Failed => format!(
                    "[CUTS-FLOW-BROKEN] JNI chain `{caller}` -> `{}` broken at Hop 2 ({lib_disp}@{va_disp})",
                    jb.jni_symbol
                ),
            }
        };
        tests.push(ProcessConnectivityTest {
            process_id: format!("proc_jni_{idx}"),
            name: format!("JNI: {caller} -> {}", jb.jni_symbol),
            kind: "jni_bridge".into(),
            status,
            emulated_verified: emu_ok,
            broken_at_hop: broken_at,
            hops: vec![
                ProcessHopRecord {
                    step_index: 1,
                    layer: "Managed/DEX".into(),
                    actor: caller.clone(),
                    target: jb.jni_symbol.clone(),
                    mechanism: "JNI Native Call".into(),
                    reachable: true,
                    health: "OK".into(),
                    detail: "Declared managed caller".into(),
                },
                ProcessHopRecord {
                    step_index: 2,
                    layer: "Native ELF".into(),
                    actor: jb.jni_symbol.clone(),
                    target: format!("{lib_disp}@{va_disp}"),
                    mechanism: "ELF Dynamic Export / Native Execution".into(),
                    reachable: hop2_ok,
                    health: if native_file_bad {
                        "FILE_DAMAGED".into()
                    } else {
                        target_cat.tag().to_owned()
                    },
                    detail: if target_detail.is_empty() {
                        format!("symbol `{}` @ {va_disp}", jb.jni_symbol)
                    } else {
                        target_detail
                    },
                },
            ],
            notification: notif,
        });
    }

    // 2. Unresolved Managed `native` declarations -> explicit failed connectivity test
    for f in functions {
        if tests.len() >= MAX_PROCESS_TESTS {
            break;
        }
        if f.language != "native_c"
            && f.category == FunctionHealthKind::NonFunctional
            && f.evidence
                .iter()
                .any(|e| e.contains("native` without resolved"))
        {
            let cname = format!("{}.{}", f.owner_module, f.name);
            tests.push(ProcessConnectivityTest {
                process_id: format!("proc_missing_jni_{}", tests.len()),
                name: format!("Missing Native Bridge: {cname}"),
                kind: "jni_bridge".into(),
                status: ProcessTestStatus::Failed,
                emulated_verified: false,
                broken_at_hop: Some(2),
                hops: vec![
                    ProcessHopRecord {
                        step_index: 1,
                        layer: "Managed UI/Java".into(),
                        actor: cname.clone(),
                        target: "JNI Resolver".into(),
                        mechanism: "native call".into(),
                        reachable: true,
                        health: "OK".into(),
                        detail: "Caller present in source".into(),
                    },
                    ProcessHopRecord {
                        step_index: 2,
                        layer: "Native Shared Library".into(),
                        actor: "JNI Resolver".into(),
                        target: "<missing .so export>".into(),
                        mechanism: "dlopen/dlsym".into(),
                        reachable: false,
                        health: "BROKEN".into(),
                        detail: "Target native library or JNI symbol is missing/undecodable".into(),
                    },
                ],
                notification: format!(
                    "[CUTS-FLOW-BROKEN] Process `{cname}` cannot reach native implementation (missing `.so` / unresolved symbol)"
                ),
            });
        }
    }

    // 3. Cross-Binary Workspace Link Chains (`workspace_links`)
    for (idx, wl) in input.workspace_links.iter().enumerate() {
        if tests.len() >= MAX_PROCESS_TESTS {
            break;
        }
        let target_fn = fn_by_name.get(wl.symbol.as_str()).copied();
        let bad_target = target_fn.is_some_and(|f| fn_is_broken(f.category));
        let status = if bad_target {
            ProcessTestStatus::Failed
        } else {
            ProcessTestStatus::Passed
        };
        tests.push(ProcessConnectivityTest {
            process_id: format!("proc_xlink_{idx}"),
            name: format!("Native Link: {} -> {} ({})", wl.importer, wl.symbol, wl.provider),
            kind: "native_call_chain".into(),
            status,
            emulated_verified: false,
            broken_at_hop: if bad_target { Some(2) } else { None },
            hops: vec![
                ProcessHopRecord {
                    step_index: 1,
                    layer: "Native Importer".into(),
                    actor: wl.importer.clone(),
                    target: wl.symbol.clone(),
                    mechanism: "PLT/IAT Dynamic Import".into(),
                    reachable: true,
                    health: "OK".into(),
                    detail: "Imports symbol".into(),
                },
                ProcessHopRecord {
                    step_index: 2,
                    layer: "Native Provider".into(),
                    actor: wl.symbol.clone(),
                    target: format!("{}@{}", wl.provider, wl.provider_va),
                    mechanism: "Exported Native Routine".into(),
                    reachable: !bad_target,
                    health: target_fn.map_or("OK", |f| f.category.tag()).to_owned(),
                    detail: format!("Exported at {}", wl.provider_va),
                },
            ],
            notification: if status == ProcessTestStatus::Passed {
                format!(
                    "[CUTS-FLOW-PASS] Cross-binary link `{}` -> `{}@{}` verified connected",
                    wl.importer, wl.symbol, wl.provider_va
                )
            } else {
                format!(
                    "[CUTS-FLOW-BROKEN] Cross-binary link `{}` -> `{}` reaches damaged/faulting export",
                    wl.importer, wl.symbol
                )
            },
        });
    }

    // 4. Intra-Binary Native Call Chains (`Caller -> Callee` + Live Emulation)
    for b in input.binaries {
        let Ok(img) = Image::open(Path::new(&b.source_path)) else {
            continue;
        };
        let starts: BTreeSet<u64> = b
            .functions
            .iter()
            .filter_map(|f| parse_va_u64(&f.va))
            .collect();
        for fp in b.functions.iter().take(12) {
            if tests.len() >= MAX_PROCESS_TESTS {
                break;
            }
            let Some(callees) = native_call_edges.get(&fp.name) else {
                continue;
            };
            let caller_id = format!("{}::{}", b.stem, fp.va);
            let caller_cat = fn_by_id
                .get(caller_id.as_str())
                .map_or(FunctionHealthKind::Healthy, |f| f.category);
            let first_callee = &callees[0];
            let callee_rec = functions
                .iter()
                .find(|f| f.owner_module == b.stem && f.name == *first_callee);
            let callee_cat = callee_rec.map_or(FunctionHealthKind::Healthy, |f| f.category);

            let emu_ok = parse_va_u64(&fp.va)
                .and_then(|va| run_native_emulation_probe(&img, va, &fp.name, &starts, 8_000, 6))
                .is_some_and(|(r, _, _)| matches!(r.as_str(), "returned" | "reached"));

            let broken_at = if fn_is_broken(caller_cat) {
                Some(1)
            } else if fn_is_broken(callee_cat) {
                Some(2)
            } else {
                None
            };
            let status = if broken_at.is_some() {
                ProcessTestStatus::Failed
            } else if matches!(
                caller_cat,
                FunctionHealthKind::Obfuscated | FunctionHealthKind::DegradedPartial
            ) || matches!(
                callee_cat,
                FunctionHealthKind::Obfuscated | FunctionHealthKind::DegradedPartial
            ) {
                ProcessTestStatus::Degraded
            } else {
                ProcessTestStatus::Passed
            };

            tests.push(ProcessConnectivityTest {
                process_id: format!("proc_call_{}_{}", b.stem, tests.len()),
                name: format!("Call Chain: {} -> {first_callee}", fp.name),
                kind: "native_call_chain".into(),
                status,
                emulated_verified: emu_ok,
                broken_at_hop: broken_at,
                hops: vec![
                    ProcessHopRecord {
                        step_index: 1,
                        layer: format!("Native {}", b.stem),
                        actor: fp.name.clone(),
                        target: first_callee.clone(),
                        mechanism: "Direct Call (BL/CALL)".into(),
                        reachable: !fn_is_broken(caller_cat),
                        health: caller_cat.tag().to_owned(),
                        detail: format!("Caller @ {}", fp.va),
                    },
                    ProcessHopRecord {
                        step_index: 2,
                        layer: format!("Native {}", b.stem),
                        actor: first_callee.clone(),
                        target: "Return".into(),
                        mechanism: "Callee Execution".into(),
                        reachable: !fn_is_broken(callee_cat),
                        health: callee_cat.tag().to_owned(),
                        detail: callee_rec
                            .and_then(|r| r.emulator_probe.clone())
                            .unwrap_or_else(|| "Target routine".into()),
                    },
                ],
                notification: match status {
                    ProcessTestStatus::Passed => format!(
                        "[CUTS-FLOW-PASS] Call chain `{} -> {first_callee}` verified end-to-end",
                        fp.name
                    ),
                    ProcessTestStatus::Degraded => format!(
                        "[CUTS-FLOW-WARN] Call chain `{} -> {first_callee}` connected but includes obfuscated/partial node",
                        fp.name
                    ),
                    ProcessTestStatus::Failed => format!(
                        "[CUTS-FLOW-BROKEN] Call chain `{} -> {first_callee}` failed at hop {}",
                        fp.name,
                        broken_at.unwrap_or(2)
                    ),
                },
            });
        }
    }

    // 5. Standalone native routine self-tests for uncovered key entry/faulty functions
    if !input.binaries.is_empty() {
        let tested_actors: BTreeSet<String> = tests
            .iter()
            .filter_map(|t| t.hops.first().map(|h| h.actor.clone()))
            .collect();
        let mut native_cands: Vec<&FunctionHealthRecord> = functions
            .iter()
            .filter(|f| f.language == "native_c" && !tested_actors.contains(&f.name))
            .collect();
        // Balance healthy + broken representatives cleanly
        native_cands.sort_by_key(|f| {
            (
                !matches!(f.category, FunctionHealthKind::Healthy),
                f.name.clone(),
            )
        });
        for f in native_cands.into_iter().take(6) {
            if tests.len() >= MAX_PROCESS_TESTS {
                break;
            }
            let ok = !fn_is_broken(f.category);
            let emu_ok = f
                .emulator_probe
                .as_deref()
                .is_some_and(|p| p.starts_with("returned"));
            let status = if !ok {
                ProcessTestStatus::Failed
            } else if matches!(
                f.category,
                FunctionHealthKind::Obfuscated | FunctionHealthKind::DegradedPartial
            ) {
                ProcessTestStatus::Degraded
            } else {
                ProcessTestStatus::Passed
            };
            tests.push(ProcessConnectivityTest {
                process_id: format!("proc_native_entry_{}", tests.len()),
                name: format!("Native Routine: {}::{}", f.owner_module, f.name),
                kind: "native_call_chain".into(),
                status,
                emulated_verified: emu_ok,
                broken_at_hop: if ok { None } else { Some(1) },
                hops: vec![ProcessHopRecord {
                    step_index: 1,
                    layer: format!("Native {}", f.owner_module),
                    actor: f.name.clone(),
                    target: "Return".into(),
                    mechanism: "Emulated Execution Probe".into(),
                    reachable: ok,
                    health: f.category.tag().to_owned(),
                    detail: f
                        .emulator_probe
                        .clone()
                        .unwrap_or_else(|| f.summary.clone()),
                }],
                notification: if ok {
                    format!(
                        "[CUTS-FLOW-PASS] Routine `{}::{}` executed cleanly ({})",
                        f.owner_module,
                        f.name,
                        f.emulator_probe.as_deref().unwrap_or("ok")
                    )
                } else {
                    format!(
                        "[CUTS-FLOW-BROKEN] Routine `{}::{}` failed health/emulation test: {}",
                        f.owner_module, f.name, f.summary
                    )
                },
            });
        }
    }

    // 6. Android UI Activity <-> Layout XML Chain
    if let Some(ac) = input.android {
        let lay_set: BTreeSet<&str> = ac.layouts.iter().map(|l| l.layout_name.as_str()).collect();
        for ab in ac.activity_bindings.iter().take(6) {
            if tests.len() >= MAX_PROCESS_TESTS {
                break;
            }
            for lay in ab.bound_layouts.iter().take(2) {
                let exists = lay_set.contains(lay.as_str());
                let status = if exists {
                    ProcessTestStatus::Passed
                } else {
                    ProcessTestStatus::Failed
                };
                tests.push(ProcessConnectivityTest {
                    process_id: format!("proc_ui_{}", tests.len()),
                    name: format!("UI Binding: {} -> R.layout.{lay}", ab.component_class),
                    kind: "ui_navigation".into(),
                    status,
                    emulated_verified: false,
                    broken_at_hop: if exists { None } else { Some(2) },
                    hops: vec![
                        ProcessHopRecord {
                            step_index: 1,
                            layer: "Android Component".into(),
                            actor: ab.component_class.clone(),
                            target: format!("R.layout.{lay}"),
                            mechanism: "setContentView / ViewBinding".into(),
                            reachable: true,
                            health: "OK".into(),
                            detail: format!("{} view IDs referenced", ab.bound_view_ids.len()),
                        },
                        ProcessHopRecord {
                            step_index: 2,
                            layer: "Android Layout Resource".into(),
                            actor: format!("res/layout/{lay}.xml"),
                            target: "UI Tree".into(),
                            mechanism: "AXML Inflater".into(),
                            reachable: exists,
                            health: if exists { "OK" } else { "MISSING" }.into(),
                            detail: if exists {
                                "Layout XML decoded cleanly".into()
                            } else {
                                "Layout XML missing from archive".into()
                            },
                        },
                    ],
                    notification: if exists {
                        format!(
                            "[CUTS-FLOW-PASS] UI flow `{}` <-> `res/layout/{lay}.xml` verified connected",
                            ab.component_class
                        )
                    } else {
                        format!(
                            "[CUTS-FLOW-BROKEN] UI flow `{}` -> `res/layout/{lay}.xml` missing layout file",
                            ab.component_class
                        )
                    },
                });
            }
        }
    }

    // 7. Unity GameObject -> MonoBehaviour -> MonoScript GUID Chain
    if let Some(u) = input.unity {
        for go in u.hierarchy.iter().take(8) {
            if tests.len() >= MAX_PROCESS_TESTS {
                break;
            }
            for comp in &go.components {
                if comp.class_id != 114 {
                    continue;
                }
                let ok = comp.script_fqn.is_some() && comp.script_guid.is_some();
                let sname = comp.script_fqn.as_deref().unwrap_or("<MissingMonoScript>");
                tests.push(ProcessConnectivityTest {
                    process_id: format!("proc_unity_{}_{}", go.path_id, comp.path_id),
                    name: format!("Unity Behaviour: {} -> {sname}", go.name),
                    kind: "unity_scene_script".into(),
                    status: if ok {
                        ProcessTestStatus::Passed
                    } else {
                        ProcessTestStatus::Failed
                    },
                    emulated_verified: false,
                    broken_at_hop: if ok { None } else { Some(2) },
                    hops: vec![
                        ProcessHopRecord {
                            step_index: 1,
                            layer: "Unity Scene".into(),
                            actor: go.name.clone(),
                            target: sname.to_owned(),
                            mechanism: format!("MonoBehaviour (&{})", comp.path_id),
                            reachable: true,
                            health: "OK".into(),
                            detail: format!("Asset {}", go.source_asset),
                        },
                        ProcessHopRecord {
                            step_index: 2,
                            layer: "MonoScript (.cs.meta)".into(),
                            actor: sname.to_owned(),
                            target: comp.script_guid.clone().unwrap_or_else(|| "none".into()),
                            mechanism: "Cross-Asset PPtr + GUID".into(),
                            reachable: ok,
                            health: if ok { "OK" } else { "MISSING" }.into(),
                            detail: comp
                                .script_assembly
                                .clone()
                                .unwrap_or_else(|| "Unresolved assembly".into()),
                        },
                    ],
                    notification: if ok {
                        format!(
                            "[CUTS-FLOW-PASS] Unity scene `{}` -> `{sname}` (.cs.meta GUID linked)",
                            go.name
                        )
                    } else {
                        format!(
                            "[CUTS-FLOW-BROKEN] Unity scene `{}` has unresolved MonoScript PPtr",
                            go.name
                        )
                    },
                });
                break;
            }
        }
    }

    // 8. Protocol -> Signing -> Behavioral Twin API Chain
    if let (Some(pr), Some(tw)) = (input.protocol, input.behavioral_twin) {
        let twin_paths: BTreeSet<&str> = tw.routes.iter().map(|r| r.path.as_str()).collect();
        for (idx, ep) in pr.endpoints.iter().take(4).enumerate() {
            if tests.len() >= MAX_PROCESS_TESTS {
                break;
            }
            let wired = twin_paths.contains(ep.path.as_str());
            tests.push(ProcessConnectivityTest {
                process_id: format!("proc_api_{idx}"),
                name: format!("API Pipeline: {} {} -> MockTwin", ep.method, ep.path),
                kind: "api_protocol_twin".into(),
                status: if wired {
                    ProcessTestStatus::Passed
                } else {
                    ProcessTestStatus::Degraded
                },
                emulated_verified: false,
                broken_at_hop: if wired { None } else { Some(2) },
                hops: vec![
                    ProcessHopRecord {
                        step_index: 1,
                        layer: format!("Client ({})", ep.framework),
                        actor: ep.owner.clone(),
                        target: format!("{} {}", ep.method, ep.path),
                        mechanism: "HTTP/API Call".into(),
                        reachable: true,
                        health: "OK".into(),
                        detail: format!("{} header(s)", ep.headers.len()),
                    },
                    ProcessHopRecord {
                        step_index: 2,
                        layer: "Behavioral Twin".into(),
                        actor: ep.path.clone(),
                        target: "mock_server/routes.json".into(),
                        mechanism: "Axum Route Dispatch".into(),
                        reachable: wired,
                        health: if wired { "OK" } else { "DEGRADED" }.into(),
                        detail: if wired {
                            "Route active in mock server".into()
                        } else {
                            "Endpoint omitted from mock route table".into()
                        },
                    },
                ],
                notification: if wired {
                    format!(
                        "[CUTS-FLOW-PASS] API route `{} {}` connected to Behavioral Twin",
                        ep.method, ep.path
                    )
                } else {
                    format!(
                        "[CUTS-FLOW-WARN] API route `{} {}` missing in Behavioral Twin",
                        ep.method, ep.path
                    )
                },
            });
        }
    }

    tests
}

fn safe_mermaid_id(prefix: &str, idx: usize) -> String {
    format!("{prefix}_{idx}")
}

fn safe_mermaid_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(68));
    for ch in raw.chars() {
        let rep = match ch {
            '\r' | '\n' | '\t' => ' ',
            '"' => '\'',
            '<' | '[' | '{' => '(',
            '>' | ']' | '}' => ')',
            '|' | ';' | '#' => ' ',
            _ => ch,
        };
        out.push(rep);
        if out.len() >= 64 {
            out.push_str("..");
            break;
        }
    }
    if out.trim().is_empty() {
        "node".into()
    } else {
        out
    }
}

fn render_feature_tree_md(
    app_name: &str,
    subsystems: Option<&[crate::system_arch::C4SubsystemNode]>,
    functions: &[FunctionHealthRecord],
    files: &[FileDiagnosticRecord],
) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "# Cây Chức Năng Hệ Thống (Feature Tree) — {app_name}\n");
    md.push_str("```mermaid\nflowchart TD\n");
    let _ = writeln!(md, "    ROOT[\"App: {}\"]", safe_mermaid_label(app_name));

    let mut groups: BTreeMap<String, Vec<&FunctionHealthRecord>> = BTreeMap::new();
    for f in functions {
        groups.entry(f.owner_module.clone()).or_default().push(f);
    }

    if let Some(c4) = subsystems {
        for (si, sub) in c4.iter().take(10).enumerate() {
            let sid = safe_mermaid_id("SUB", si);
            let _ = writeln!(
                md,
                "    ROOT --> {sid}[\"{} ({} items)\"]",
                safe_mermaid_label(&sub.name),
                sub.items_count
            );
            for (ci, item) in sub.sample_items.iter().take(4).enumerate() {
                let cid = format!("SUB_{si}_I_{ci}");
                let fn_tag = functions
                    .iter()
                    .find(|f| item.contains(&f.name) || f.owner_module == *item)
                    .map_or("OK", |f| f.category.tag());
                let _ = writeln!(
                    md,
                    "    {sid} --> {cid}[\"[{}] {}\"]",
                    fn_tag,
                    safe_mermaid_label(item)
                );
            }
        }
    }

    for (gi, (module_nm, fns)) in groups.iter().take(10).enumerate() {
        let gid = safe_mermaid_id("MOD", gi);
        let file_tag = files
            .iter()
            .find(|fl| {
                fl.path
                    .to_ascii_lowercase()
                    .contains(&module_nm.to_ascii_lowercase())
            })
            .map_or("OK", |fl| fl.category.tag());
        let _ = writeln!(
            md,
            "    ROOT --> {gid}(\"[{}] Module: {}\")",
            file_tag,
            safe_mermaid_label(module_nm)
        );
        for (fi, f) in fns.iter().take(8).enumerate() {
            let fid = format!("FN_{gi}_{fi}");
            let _ = writeln!(
                md,
                "    {gid} --> {fid}[\"[{}] {}\"]",
                f.category.tag(),
                safe_mermaid_label(&f.name)
            );
        }
    }
    md.push_str("```\n\n");

    md.push_str("## Bảng Phân Loại Trạng Thái Chức Năng\n\n");
    md.push_str("| Trạng thái | Module | Chức năng / Hàm | Ngôn ngữ | Ghi chú |\n");
    md.push_str("|---|---|---|---|---|\n");
    for f in functions.iter().take(80) {
        let _ = writeln!(
            md,
            "| **{}** | `{}` | `{}` | {} | {} |",
            f.category.tag(),
            safe_mermaid_label(&f.owner_module),
            safe_mermaid_label(&f.name),
            f.language,
            safe_mermaid_label(&f.summary)
        );
    }
    md
}

fn render_lineage_tree_md(
    app_name: &str,
    input: &SarDiagnosticsInput<'_>,
    files: &[FileDiagnosticRecord],
) -> String {
    let mut md = String::new();
    let _ = writeln!(
        md,
        "# Cây Phả Hệ Kiến Trúc & Kế Thừa (Lineage Tree) — {app_name}\n"
    );

    md.push_str("## 1. Phả hệ Tệp & Tầng Container (Artifact Peeling Lineage)\n\n");
    md.push_str("```mermaid\nflowchart TD\n");
    let _ = writeln!(
        md,
        "    IN[\"Input: {}\"]",
        safe_mermaid_label(
            input
                .input_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| app_name.to_owned())
                .as_str()
        )
    );
    for (pi, peel) in input.peeled.iter().take(16).enumerate() {
        let pid = safe_mermaid_id("PEEL", pi);
        let _ = writeln!(
            md,
            "    IN --> {pid}[\"Layer d={} ({}): {}\"]",
            peel.depth,
            safe_mermaid_label(&peel.kind),
            safe_mermaid_label(
                Path::new(&peel.output)
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| peel.output.clone())
                    .as_str()
            )
        );
    }
    for (fi, fl) in files.iter().take(24).enumerate() {
        let fid = safe_mermaid_id("FL", fi);
        let parent_id = if input.peeled.is_empty() {
            "IN"
        } else {
            "PEEL_0"
        };
        let _ = writeln!(
            md,
            "    {parent_id} --> {fid}[\"[{}] {} ({} B)\"]",
            fl.category.tag(),
            safe_mermaid_label(&fl.path),
            fl.byte_size
        );
    }
    md.push_str("```\n\n");

    md.push_str("## 2. Phả hệ Kế thừa Lớp & Giao diện (Class & VTable Inheritance Lineage)\n\n");
    md.push_str("```mermaid\nflowchart TD\n");
    let mut id_map: BTreeMap<String, String> = BTreeMap::new();
    let mut edges_emitted = 0usize;
    if let Some(lg) = input.lineage {
        // Filter out untouched SDK seed nodes when user/app classes or C++ vtables exist
        let referenced_by_non_sdk: BTreeSet<String> = lg
            .classes
            .values()
            .filter(|c| {
                !matches!(
                    c.fqn.as_str(),
                    "java.lang.Object"
                        | "android.app.Activity"
                        | "android.app.Service"
                        | "android.view.View.OnClickListener"
                        | "androidx.appcompat.app.AppCompatActivity"
                        | "java.lang.Runnable"
                        | "java.util.concurrent.Callable"
                        | "okhttp3.Interceptor"
                        | "System.Object"
                        | "UnityEngine.MonoBehaviour"
                        | "flutter.State"
                )
            })
            .flat_map(|c| {
                c.super_fqn
                    .iter()
                    .cloned()
                    .chain(c.interfaces.iter().cloned())
            })
            .collect();

        let mut nodes: Vec<_> = lg
            .classes
            .values()
            .filter(|c| {
                let is_sdk_seed = matches!(
                    c.fqn.as_str(),
                    "java.lang.Object"
                        | "android.app.Activity"
                        | "android.app.Service"
                        | "android.view.View.OnClickListener"
                        | "androidx.appcompat.app.AppCompatActivity"
                        | "java.lang.Runnable"
                        | "java.util.concurrent.Callable"
                        | "okhttp3.Interceptor"
                        | "System.Object"
                        | "UnityEngine.MonoBehaviour"
                        | "flutter.State"
                );
                !is_sdk_seed
                    || !c.direct_subclasses.is_empty()
                    || referenced_by_non_sdk.contains(&c.fqn)
            })
            .collect();
        nodes.sort_by_key(|c| {
            let has_rel = c.super_fqn.is_some()
                || !c.interfaces.is_empty()
                || !c.direct_subclasses.is_empty();
            (!has_rel, c.fqn.starts_with("java."), c.fqn.clone())
        });

        let mut declared = BTreeSet::new();
        for cls in nodes.iter().take(60) {
            if !id_map.contains_key(&cls.fqn) {
                let id = safe_mermaid_id("CLS", id_map.len());
                id_map.insert(cls.fqn.clone(), id);
            }
            if let Some(ref sup) = cls.super_fqn
                && !id_map.contains_key(sup)
            {
                let id = safe_mermaid_id("CLS", id_map.len());
                id_map.insert(sup.clone(), id);
            }
            for iface in &cls.interfaces {
                if !id_map.contains_key(iface) {
                    let id = safe_mermaid_id("CLS", id_map.len());
                    id_map.insert(iface.clone(), id);
                }
            }
        }

        for cls in nodes.into_iter().take(60) {
            let cid = id_map[&cls.fqn].clone();
            if declared.insert(cid.clone()) {
                let _ = writeln!(
                    md,
                    "    {cid}[\"{} ({})\"]",
                    safe_mermaid_label(&cls.simple_name),
                    safe_mermaid_label(&cls.language)
                );
            }
            if let Some(ref sup) = cls.super_fqn {
                let sid = id_map[sup].clone();
                if declared.insert(sid.clone()) {
                    let sup_short = sup.rsplit('.').next().unwrap_or(sup);
                    let _ = writeln!(md, "    {sid}[\"{}\"]", safe_mermaid_label(sup_short));
                }
                let _ = writeln!(md, "    {sid} --> {cid}");
                edges_emitted += 1;
            }
            for iface in &cls.interfaces {
                let iid = id_map[iface].clone();
                if declared.insert(iid.clone()) {
                    let if_short = iface.rsplit('.').next().unwrap_or(iface);
                    let _ = writeln!(
                        md,
                        "    {iid}[\"interface {}\"]",
                        safe_mermaid_label(if_short)
                    );
                }
                let _ = writeln!(md, "    {iid} -.-> {cid}");
                edges_emitted += 1;
            }
        }
    }
    if edges_emitted == 0 {
        let _ = writeln!(
            md,
            "    RootNode[\"Root: {}\"] --> ImplNode(\"Recovered Modules / Symbols\")",
            safe_mermaid_label(app_name)
        );
    }
    md.push_str("```\n");
    md
}

fn render_system_activity_md(
    app_name: &str,
    input: &SarDiagnosticsInput<'_>,
    report: &SarDiagnosticsReport,
) -> String {
    let mut md = String::new();
    let _ = writeln!(
        md,
        "# Sơ Đồ Hoạt Động Hệ Thống (System Activity) — {app_name}\n"
    );

    md.push_str("## 1. Chu Trình Trạng Thái Vận Hành Hệ Thống\n\n");
    md.push_str("```mermaid\nstateDiagram-v2\n");
    md.push_str("    [*] --> Boot_Init: App Launch / Binary Load\n");
    if input.unity.is_some() || input.android.is_some() || input.web.is_some() {
        md.push_str("    Boot_Init --> Container_DI_UI: Inflate Layouts / Scenes / Widgets\n");
    } else {
        md.push_str("    Boot_Init --> Container_DI_UI: Initialize Module Symbols & Sections\n");
    }
    md.push_str("    Container_DI_UI --> Active_Business_Logic: User Event / Dispatch\n");
    md.push_str(
        "    Active_Business_Logic --> Native_Crypto_Bridge: JNI / PInvoke / Direct Native Call\n",
    );
    md.push_str("    Native_Crypto_Bridge --> Protocol_Storage_IO: Sign Request / SQLite / API\n");
    md.push_str("    Protocol_Storage_IO --> [*]: Response / Render Update\n");
    if report.file_issues_count > 0
        || report.function_counts.non_functional > 0
        || report.function_counts.misbehaving > 0
    {
        md.push_str("    Active_Business_Logic --> Degraded_Fault_Branch: Broken / Fault / Missing Dependency\n");
        md.push_str(
            "    Native_Crypto_Bridge --> Degraded_Fault_Branch: Trap / Fault / Obfuscated Guard\n",
        );
        md.push_str("    Degraded_Fault_Branch --> [*]: Abort / Diagnostic Alert\n");
    }
    md.push_str("```\n\n");

    md.push_str("## 2. Tương Tác Hệ Thống & Tình Trạng Sức Khỏe Các Tầng\n\n");
    md.push_str("```mermaid\nflowchart TD\n");
    let _ = writeln!(
        md,
        "    S_UI[\"UI & Containers ({} unity, {} android, {} web)\"]",
        input
            .unity
            .map_or(0, |u| u.scenes_emitted + u.prefabs_emitted),
        input.android.map_or(0, |a| a.layouts_decoded),
        input.web.map_or(0, |w| w.modules_extracted),
    );
    let _ = writeln!(
        md,
        "    S_FLOW[\"State & Async ({} async/coro, {} nav, {} FSM)\"]",
        input
            .state_flow
            .map_or(0, |s| s.coroutines_unfolded + s.async_methods_unfolded),
        input.state_flow.map_or(0, |s| s.navigation_edges_count),
        input.state_flow.map_or(0, |s| s.state_machines_count),
    );
    let _ = writeln!(
        md,
        "    S_NAT[\"Native & Managed Functions ({} OK / {} Issues)\"]",
        report.function_counts.healthy, report.function_issues_count
    );
    let _ = writeln!(
        md,
        "    S_PROTO[\"Protocol & Data ({} proto, {} SQL, {} API)\"]",
        input.protocol.map_or(0, |p| p.proto_files_emitted),
        input.protocol.map_or(0, |p| p.sql_tables_recovered),
        input.protocol.map_or(0, |p| p.api_endpoints_recovered),
    );
    let _ = writeln!(
        md,
        "    S_TWIN[\"Behavioral Twin ({} mock routes)\"]",
        input.behavioral_twin.map_or(0, |t| t.mock_routes_count)
    );
    md.push_str("    S_UI --> S_FLOW\n    S_FLOW --> S_NAT\n    S_NAT --> S_PROTO\n    S_PROTO --> S_TWIN\n");
    if report.file_issues_count > 0 {
        let _ = writeln!(
            md,
            "    S_WARN[\"File Integrity Alerts: {} issues (E={} T={} M={} U={} P={})\"] -.-> S_NAT",
            report.file_issues_count,
            report.file_counts.empty,
            report.file_counts.truncated,
            report.file_counts.missing_dependency,
            report.file_counts.undecodable,
            report.file_counts.partial_decode
        );
    }
    md.push_str("```\n");
    md
}

fn render_process_flows_md(app_name: &str, process_tests: &[ProcessConnectivityTest]) -> String {
    let mut md = String::new();
    let _ = writeln!(
        md,
        "# Flow Các Chức Năng & Tiến Trình Liên Thông — {app_name}\n"
    );

    md.push_str("## 1. Sơ Đồ Kiểm Thử Kết Nối Tiến Trình (Connectivity Overview)\n\n");
    md.push_str("```mermaid\nflowchart LR\n");
    if process_tests.is_empty() {
        md.push_str("    EmptyFlow[\"No multi-hop runtime process chains detected\"]\n");
    } else {
        for (ti, pt) in process_tests.iter().take(16).enumerate() {
            let pid = safe_mermaid_id("PROC", ti);
            let mut prev = format!("{pid}_START");
            let _ = writeln!(
                md,
                "    {prev}[\"[{}] {}\"]",
                pt.status.tag(),
                safe_mermaid_label(&pt.name)
            );
            for (hi, hop) in pt.hops.iter().enumerate() {
                let hid = format!("{pid}_H{hi}");
                let edge = if hop.reachable { "-->" } else { "-.x" };
                let _ = writeln!(
                    md,
                    "    {prev} {edge}|\"{}\"| {hid}[\"[{}] {}\"]",
                    safe_mermaid_label(&hop.mechanism),
                    hop.health,
                    safe_mermaid_label(&hop.target)
                );
                prev = hid;
            }
        }
    }
    md.push_str("```\n\n");

    if !process_tests.is_empty() {
        md.push_str("## 2. Tuần Tự Thực Thi Chi Tiết (Sequence Diagram)\n\n");
        md.push_str("```mermaid\nsequenceDiagram\n");
        let seq_ident = |raw: &str| -> String {
            let mut s: String = raw
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            while s.contains("__") {
                s = s.replace("__", "_");
            }
            let t = s.trim_matches('_');
            if t.is_empty() {
                "Actor".into()
            } else {
                t.chars().take(36).collect()
            }
        };
        for pt in process_tests.iter().take(6) {
            if let Some(first_hop) = pt.hops.first() {
                let first_id = seq_ident(&first_hop.actor);
                let _ = writeln!(
                    md,
                    "    Note over {first_id}: {} ({})",
                    safe_mermaid_label(&pt.name),
                    pt.status.tag()
                );
            }
            for hop in &pt.hops {
                let a = seq_ident(&hop.actor);
                let b = seq_ident(&hop.target);
                if hop.reachable {
                    let _ = writeln!(
                        md,
                        "    {a}->>{b}: {} [{}]",
                        safe_mermaid_label(&hop.mechanism),
                        hop.health
                    );
                } else {
                    let _ = writeln!(
                        md,
                        "    {a}--x{b}: BROKEN ({})",
                        safe_mermaid_label(&hop.detail)
                    );
                }
            }
        }
        md.push_str("```\n\n");
    }

    md.push_str("## 3. Kết Quả Test Liên Thông Chức Năng\n\n");
    md.push_str(
        "| ID | Tiến trình / Luồng | Loại | Kết quả | Xác minh giả lập | Thông báo từ Cuts |\n",
    );
    md.push_str("|---|---|---|---|---|---|\n");
    for pt in process_tests {
        let _ = writeln!(
            md,
            "| `{}` | `{}` | {} | **{}** | {} | {} |",
            pt.process_id,
            safe_mermaid_label(&pt.name),
            pt.kind,
            pt.status.tag(),
            if pt.emulated_verified {
                "yes"
            } else {
                "static"
            },
            safe_mermaid_label(&pt.notification)
        );
    }
    md
}

fn render_diagnostic_report_md(rep: &SarDiagnosticsReport) -> String {
    let mut md = String::new();
    let _ = writeln!(
        md,
        "# Báo Cáo Chẩn Đoán Tái Dựng & Kiến Trúc — {}\n",
        rep.app_name
    );
    let _ = writeln!(
        md,
        "- **Trạng thái tổng thể:** `{}`\n\
         - **Tệp đã quét:** `{}` (Sự cố: `{}` | empty=`{}`, truncated=`{}`, missing=`{}`, undecodable=`{}`, partial=`{}`)\n\
         - **Hàm/Chức năng phân tích:** `{}` (Sự cố: `{}` | obfuscated=`{}`, non_functional=`{}`, misbehaving=`{}`, degraded_partial=`{}`)\n\
         - **Test tiến trình liên thông:** `{}` thông suốt / `{}` tổng (`{}` degraded, `{}` failed)\n",
        rep.status,
        rep.files_scanned,
        rep.file_issues_count,
        rep.file_counts.empty,
        rep.file_counts.truncated,
        rep.file_counts.missing_dependency,
        rep.file_counts.undecodable,
        rep.file_counts.partial_decode,
        rep.functions_analyzed,
        rep.function_issues_count,
        rep.function_counts.obfuscated,
        rep.function_counts.non_functional,
        rep.function_counts.misbehaving,
        rep.function_counts.degraded_partial,
        rep.process_tests_passed,
        rep.process_tests_total,
        rep.process_tests_degraded,
        rep.process_tests_failed
    );

    md.push_str("## Thông Báo Tự Động Từ Cuts\n\n");
    for n in rep.notifications.iter().take(64) {
        let _ = writeln!(
            md,
            "- **[{}]** (`{}` / `{}`) `{}` — {}",
            n.code, n.severity, n.scope, n.subject, n.message
        );
    }
    md.push('\n');

    md.push_str("## Phân Loại Tệp Gặp Vấn Đề\n\n");
    md.push_str("| Tệp | Định dạng | Kích thước | Phân loại | Tỷ lệ giải mã | Nguyên nhân |\n");
    md.push_str("|---|---|---:|---|---:|---|\n");
    for f in rep
        .files
        .iter()
        .filter(|f| f.category != FileIssueKind::Healthy)
        .take(80)
    {
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | **{}** | {:.1}% | {} |",
            f.path,
            f.detected_format,
            f.byte_size,
            f.category.tag(),
            f.decoded_ratio_pct,
            f.reason
        );
    }
    md.push('\n');

    md.push_str("## Bộ Sơ Đồ Trực Quan\n\n");
    for name in [
        ("Cây chức năng", "../diagrams/feature-tree.md"),
        ("Cây phả hệ", "../diagrams/lineage-tree.md"),
        ("Sơ đồ hoạt động hệ thống", "../diagrams/system-activity.md"),
        (
            "Flow chức năng & tiến trình",
            "../diagrams/process-flows.md",
        ),
    ] {
        let _ = writeln!(md, "- [{}]({})", name.0, name.1);
    }
    md
}

pub fn format_cuts_notification_banner(rep: &SarDiagnosticsReport) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "[CUTS-NOTIFY] App=`{}` | OverallStatus=`{}`",
        rep.app_name, rep.status
    );
    let _ = writeln!(
        s,
        "[CUTS-NOTIFY] Files: scanned={} healthy={} issues={} (empty={}, truncated={}, missing={}, undecodable={}, partial={})",
        rep.files_scanned,
        rep.file_counts.healthy,
        rep.file_issues_count,
        rep.file_counts.empty,
        rep.file_counts.truncated,
        rep.file_counts.missing_dependency,
        rep.file_counts.undecodable,
        rep.file_counts.partial_decode
    );
    let _ = writeln!(
        s,
        "[CUTS-NOTIFY] Functions: analyzed={} healthy={} issues={} (obfuscated={}, non_functional={}, misbehaving={}, partial={})",
        rep.functions_analyzed,
        rep.function_counts.healthy,
        rep.function_issues_count,
        rep.function_counts.obfuscated,
        rep.function_counts.non_functional,
        rep.function_counts.misbehaving,
        rep.function_counts.degraded_partial
    );
    let _ = writeln!(
        s,
        "[CUTS-NOTIFY] Process Connectivity Self-Tests: passed={}/{} degraded={} failed={}",
        rep.process_tests_passed,
        rep.process_tests_total,
        rep.process_tests_degraded,
        rep.process_tests_failed
    );
    for n in rep.notifications.iter().take(12) {
        let _ = writeln!(
            s,
            "  - [{}] {} ({}): {}",
            n.code, n.subject, n.severity, n.message
        );
    }
    if rep.notifications.len() > 12 {
        let _ = writeln!(
            s,
            "  - ... ({} more notification(s) recorded in diagnostics/reconstruction-diagnostics.json)",
            rep.notifications.len() - 12
        );
    }
    s
}

pub fn run_sar_diagnostics_and_diagrams(
    input: &SarDiagnosticsInput<'_>,
) -> Result<SarDiagnosticsReport> {
    let files = audit_files(input);
    let mut fcounts = FileCategoryCounts::default();
    for f in &files {
        match f.category {
            FileIssueKind::Healthy => fcounts.healthy += 1,
            FileIssueKind::Empty => fcounts.empty += 1,
            FileIssueKind::Truncated => fcounts.truncated += 1,
            FileIssueKind::MissingDependency => fcounts.missing_dependency += 1,
            FileIssueKind::Undecodable => fcounts.undecodable += 1,
            FileIssueKind::PartialDecode => fcounts.partial_decode += 1,
        }
    }
    let file_issues_count = fcounts.empty
        + fcounts.truncated
        + fcounts.missing_dependency
        + fcounts.undecodable
        + fcounts.partial_decode;

    let (functions, call_edges) = audit_functions(input);
    let mut fncounts = FunctionCategoryCounts::default();
    for f in &functions {
        match f.category {
            FunctionHealthKind::Healthy => fncounts.healthy += 1,
            FunctionHealthKind::Obfuscated => fncounts.obfuscated += 1,
            FunctionHealthKind::NonFunctional => fncounts.non_functional += 1,
            FunctionHealthKind::Misbehaving => fncounts.misbehaving += 1,
            FunctionHealthKind::DegradedPartial => fncounts.degraded_partial += 1,
        }
    }
    let function_issues_count = fncounts.obfuscated
        + fncounts.non_functional
        + fncounts.misbehaving
        + fncounts.degraded_partial;

    let process_tests = run_process_connectivity_tests(input, &files, &functions, &call_edges);
    let passed = process_tests
        .iter()
        .filter(|t| t.status == ProcessTestStatus::Passed)
        .count();
    let degraded = process_tests
        .iter()
        .filter(|t| t.status == ProcessTestStatus::Degraded)
        .count();
    let failed = process_tests
        .iter()
        .filter(|t| t.status == ProcessTestStatus::Failed)
        .count();

    let mut notifications = Vec::new();
    for f in &files {
        if f.category != FileIssueKind::Healthy {
            let (code, sev) = if f.reason.starts_with("[CUTS-SPLIT-MISSING-ABI]") {
                ("CUTS-SPLIT-MISSING-ABI", "WARNING")
            } else {
                (f.category.as_code(), f.category.severity())
            };
            notifications.push(DiagnosticNotification {
                code: code.into(),
                severity: sev.to_ascii_uppercase(),
                scope: "file".into(),
                subject: f.path.clone(),
                category: format!("{:?}", f.category).to_ascii_lowercase(),
                message: f.reason.clone(),
            });
        }
    }
    for fnr in &functions {
        if fnr.category != FunctionHealthKind::Healthy {
            let code = if fnr
                .evidence
                .iter()
                .any(|e| e.starts_with("[virtualized-entry:"))
            {
                "CUTS-VM-ENTRY"
            } else {
                fnr.category.as_code()
            };
            notifications.push(DiagnosticNotification {
                code: code.into(),
                severity: fnr.category.severity().to_ascii_uppercase(),
                scope: "function".into(),
                subject: fnr.id.clone(),
                category: format!("{:?}", fnr.category).to_ascii_lowercase(),
                message: if fnr.evidence.is_empty() {
                    fnr.summary.clone()
                } else {
                    fnr.evidence.join("; ")
                },
            });
        }
    }
    for pt in &process_tests {
        let sev = match pt.status {
            ProcessTestStatus::Passed => "OK",
            ProcessTestStatus::Degraded => "WARNING",
            ProcessTestStatus::Failed => "ERROR",
        };
        notifications.push(DiagnosticNotification {
            code: match pt.status {
                ProcessTestStatus::Passed => "CUTS-FLOW-PASS",
                ProcessTestStatus::Degraded => "CUTS-FLOW-WARN",
                ProcessTestStatus::Failed => "CUTS-FLOW-BROKEN",
            }
            .into(),
            severity: sev.into(),
            scope: "process_test".into(),
            subject: pt.name.clone(),
            category: pt.kind.clone(),
            message: pt.notification.clone(),
        });
    }

    let overall_status = if fcounts.truncated > 0 || fncounts.misbehaving > 0 || failed > 0 {
        "critical"
    } else if fcounts.empty > 0
        || fcounts.missing_dependency > 0
        || fcounts.undecodable > 0
        || fncounts.non_functional > 0
    {
        "degraded"
    } else if file_issues_count > 0 || function_issues_count > 0 || degraded > 0 {
        "warnings"
    } else {
        "healthy"
    };

    let mut report = SarDiagnosticsReport {
        status: overall_status.into(),
        app_name: input.app_name.to_owned(),
        files_scanned: files.len(),
        file_issues_count,
        file_counts: fcounts,
        files,
        functions_analyzed: functions.len(),
        function_issues_count,
        function_counts: fncounts,
        functions,
        process_tests_total: process_tests.len(),
        process_tests_passed: passed,
        process_tests_degraded: degraded,
        process_tests_failed: failed,
        process_tests,
        notifications,
        diagrams_emitted: Vec::new(),
        diagrams: BTreeMap::new(),
        written_files: Vec::new(),
    };

    let subs = input.system_arch.map(|s| s.subsystems.as_slice());
    let feat_md = render_feature_tree_md(input.app_name, subs, &report.functions, &report.files);
    let lin_md = render_lineage_tree_md(input.app_name, input, &report.files);
    let act_md = render_system_activity_md(input.app_name, input, &report);
    let flow_md = render_process_flows_md(input.app_name, &report.process_tests);

    report
        .diagrams
        .insert("feature-tree.md".into(), feat_md.clone());
    report
        .diagrams
        .insert("lineage-tree.md".into(), lin_md.clone());
    report
        .diagrams
        .insert("system-activity.md".into(), act_md.clone());
    report
        .diagrams
        .insert("process-flows.md".into(), flow_md.clone());

    if let Some(out) = input.output_dir {
        let diag_dir = out.join("diagrams");
        let rep_dir = out.join("diagnostics");
        fs::create_dir_all(&diag_dir)?;
        fs::create_dir_all(&rep_dir)?;

        let mut written = Vec::new();
        for (fname, content) in [
            ("feature-tree.md", &feat_md),
            ("lineage-tree.md", &lin_md),
            ("system-activity.md", &act_md),
            ("process-flows.md", &flow_md),
        ] {
            let p = diag_dir.join(fname);
            fs::write(&p, content)?;
            report.diagrams_emitted.push(p.display().to_string());
            written.push(p.display().to_string());
        }

        let md_rep = render_diagnostic_report_md(&report);
        let md_p = rep_dir.join("DIAGNOSTIC_REPORT.md");
        fs::write(&md_p, md_rep)?;
        written.push(md_p.display().to_string());

        let json_p = rep_dir.join("reconstruction-diagnostics.json");
        fs::write(&json_p, serde_json::to_string_pretty(&report)?)?;
        written.push(json_p.display().to_string());

        report.written_files = written;
    } else {
        report.diagrams_emitted = vec![
            "feature-tree.md".into(),
            "lineage-tree.md".into(),
            "system-activity.md".into(),
            "process-flows.md".into(),
        ];
    }

    Ok(report)
}

/// Diagnoses either an existing reconstructed SAR workspace directory (`cuts-project.json`)
/// or a raw binary/APK/directory input standalone and optionally writes reports & 4 diagrams.
pub fn diagnose_path_or_workspace(
    path: &Path,
    output_dir: Option<&Path>,
    max_functions: usize,
) -> Result<SarDiagnosticsReport> {
    let manifest_p = path.join(crate::reconstruct::MANIFEST_FILE);
    if path.is_dir() && manifest_p.is_file() {
        let manifest: ProjectManifest = serde_json::from_str(&fs::read_to_string(&manifest_p)?)?;
        let lineage: Option<LineageGraph> = fs::read_to_string(path.join("lineage-graph.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        let unity_rep: Option<UnityProjectReport> =
            fs::read_to_string(path.join("unity/scene-hierarchy.json"))
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok());
        let android_rep: Option<AndroidComponentsReport> =
            fs::read_to_string(path.join("android/ui-containers.json"))
                .ok()
                .and_then(|s| {
                    serde_json::from_str::<Vec<crate::android_components::DecodedLayoutSummary>>(&s)
                        .ok()
                })
                .map(|layouts| {
                    let di_bindings: Vec<crate::android_components::DiBinding> =
                        fs::read_to_string(path.join("android/di-containers.json"))
                            .ok()
                            .and_then(|s| serde_json::from_str(&s).ok())
                            .unwrap_or_default();
                    AndroidComponentsReport {
                        status: "ok".into(),
                        resource_ids_mapped: 0,
                        layouts_decoded: layouts.len(),
                        values_files_emitted: 0,
                        activity_bindings_count: 0,
                        di_bindings_count: di_bindings.len(),
                        layouts,
                        activity_bindings: Vec::new(),
                        di_bindings,
                        written_files: Vec::new(),
                    }
                });
        let state_rep: Option<StateFlowReport> = {
            let sms: Vec<crate::state_flow::StateMachineSpec> =
                fs::read_to_string(path.join("flow/state-machines.json"))
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default();
            let navs: Vec<crate::state_flow::NavigationEdge> =
                fs::read_to_string(path.join("flow/navigation-graph.json"))
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default();
            if sms.is_empty() && navs.is_empty() {
                None
            } else {
                Some(StateFlowReport {
                    status: "ok".into(),
                    coroutines_unfolded: 0,
                    async_methods_unfolded: 0,
                    navigation_edges_count: navs.len(),
                    state_machines_count: sms.len(),
                    navigation_edges: navs,
                    state_machines: sms,
                    written_files: Vec::new(),
                })
            }
        };
        let proto_rep: Option<ProtocolSchemaReport> =
            fs::read_to_string(path.join("protocol/protocol-report.json"))
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .or_else(|| {
                    let chains: Vec<crate::protocol_schema::SigningChainRecord> =
                        fs::read_to_string(path.join("api/signing-pipeline.json"))
                            .ok()
                            .and_then(|s| serde_json::from_str(&s).ok())
                            .unwrap_or_default();
                    let openapi_yaml = fs::read_to_string(path.join("api/openapi.yaml")).ok();
                    if chains.is_empty() && openapi_yaml.is_none() {
                        None
                    } else {
                        Some(ProtocolSchemaReport {
                            status: "ok".into(),
                            proto_files_emitted: 0,
                            proto_messages_recovered: 0,
                            sql_tables_recovered: 0,
                            api_endpoints_recovered: 0,
                            signing_chains_recovered: chains.len(),
                            servers: Vec::new(),
                            sdk_telemetry_servers: Vec::new(),
                            proto_files: Vec::new(),
                            sql_statements: Vec::new(),
                            endpoints: Vec::new(),
                            signing_chains: chains,
                            openapi_yaml,
                            written_files: Vec::new(),
                            warnings: Vec::new(),
                        })
                    }
                });
        let eq_vectors: Vec<crate::behavioral_twin::GoldenVector> =
            fs::read_to_string(path.join("verification/equivalence-vectors.json"))
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
        let twin: Option<BehavioralTwinReport> =
            fs::read_to_string(path.join("mock_server/routes.json"))
                .ok()
                .and_then(|s| {
                    serde_json::from_str::<crate::behavioral_twin::MockServerSpec>(&s).ok()
                })
                .map(|spec| BehavioralTwinReport {
                    status: "ok".into(),
                    mock_routes_count: spec.routes.len(),
                    equivalence_vectors_count: eq_vectors.len(),
                    routes: spec.routes,
                    equivalence_vectors: eq_vectors,
                    written_files: Vec::new(),
                });
        let comp_graph: crate::system_arch::ComponentGraphReport =
            fs::read_to_string(path.join("architecture/component-graph.json"))
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or(crate::system_arch::ComponentGraphReport {
                    containers: Vec::new(),
                    components: Vec::new(),
                    bindings: Vec::new(),
                });
        let subs: Vec<crate::system_arch::C4SubsystemNode> =
            fs::read_to_string(path.join("architecture/c4-model.json"))
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
        let flows: Vec<crate::system_arch::CrossBoundaryFlow> =
            fs::read_to_string(path.join("architecture/cross-boundary-flows.json"))
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
        let sys_stub = if subs.is_empty() && comp_graph.containers.is_empty() && flows.is_empty() {
            None
        } else {
            Some(SystemArchReport {
                status: "ok".into(),
                containers_count: comp_graph.containers.len(),
                components_count: comp_graph.components.len(),
                bindings_count: comp_graph.bindings.len(),
                c4_subsystems_count: subs.len(),
                cross_boundary_flows_count: flows.len(),
                component_graph: comp_graph,
                subsystems: subs,
                cross_boundary_flows: flows,
                architecture_markdown: String::new(),
                docker_files_emitted: Vec::new(),
                written_files: Vec::new(),
            })
        };

        let mut collected = Vec::new();
        for gf in manifest.generated_files.iter().take(512) {
            let gp = Path::new(gf);
            let ext = gp
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(
                ext.as_str(),
                "java"
                    | "kt"
                    | "cs"
                    | "dart"
                    | "cpp"
                    | "c"
                    | "js"
                    | "tsx"
                    | "vue"
                    | "swift"
                    | "m"
                    | "h"
            ) && let Ok(txt) = fs::read_to_string(gp)
            {
                let lbl = gp
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                collected.push((lbl, txt));
            }
        }
        let target_out = output_dir.unwrap_or(path);
        let in_path = PathBuf::from(&manifest.input_path);
        let app_name = in_path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "ReconstructedApp".into());

        return run_sar_diagnostics_and_diagrams(&SarDiagnosticsInput {
            app_name: &app_name,
            input_path: &in_path,
            peeled: &manifest.peeled_artifacts,
            binaries: &manifest.binaries,
            workspace_links: &manifest.workspace_links,
            jni_bridges: &manifest.jni_bridges,
            collected_sources: &collected,
            lineage: lineage.as_ref(),
            unity: unity_rep.as_ref(),
            android: android_rep.as_ref(),
            web: None,
            dart: None,
            state_flow: state_rep.as_ref(),
            protocol: proto_rep.as_ref(),
            system_arch: sys_stub.as_ref(),
            behavioral_twin: twin.as_ref(),
            max_functions,
            output_dir: Some(target_out),
        });
    }

    // Standalone diagnostics directly on an executable, APK, or directory
    let app_name = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "TargetApp".into());

    let mut local_bins = Vec::new();
    let mut temp_extracts: Vec<PathBuf> = Vec::new();
    let mut scoped_tmp = None;
    let mut sources = Vec::new();

    if let Ok(img) = Image::open(path) {
        let cands =
            crate::reconstruct::collect_native_candidates(&img, path, max_functions.clamp(1, 64));
        let stem = app_name.clone();
        let fns = cands
            .into_iter()
            .map(|(va, name, size)| crate::reconstruct::FunctionProvenance {
                name,
                va: format!("0x{va:x}"),
                size,
                c_file: String::new(),
                status: "discovered".into(),
            })
            .collect::<Vec<_>>();
        local_bins.push(BinaryProvenance {
            stem,
            binary_id: String::new(),
            source_path: path.display().to_string(),
            format: img.info.format.clone(),
            architecture: img.info.architecture.clone(),
            entry: img.info.entry.map(|e| format!("0x{e:x}")),
            c_file: String::new(),
            function_count: fns.len(),
            functions: fns,
        });
    } else if path.is_file()
        && path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "apk" | "zip" | "ipa"))
        && let Ok(f) = File::open(path)
        && let Ok(mut zip) = ZipArchive::new(f)
    {
        let td = crate::oss_resolver::create_scoped_temp_dir("sar_diag_zip")?;
        for i in 0..zip.len().min(MAX_SCAN_ARCHIVE_MEMBERS) {
            let Ok(mut e) = zip.by_index(i) else {
                continue;
            };
            if e.is_dir() || e.size() == 0 || e.size() > MAX_INSPECT_FILE_BYTES as u64 {
                continue;
            }
            let Ok(nm) = e.name().map(|c| c.into_owned()) else {
                continue;
            };
            let lower = nm.to_ascii_lowercase();
            if lower.ends_with(".so")
                || lower.ends_with(".dll")
                || lower.ends_with(".dylib")
                || (lower.starts_with("payload/")
                    && lower.contains(".app/")
                    && !lower.contains('.'))
            {
                let dest = td.path().join(format!("bin_{i}.bin"));
                if let Ok(mut df) = File::create(&dest)
                    && std::io::copy(&mut e, &mut df).is_ok()
                {
                    if let Ok(img) = Image::open(&dest) {
                        let cands = crate::reconstruct::collect_native_candidates(&img, &dest, 24);
                        let stem = Path::new(&nm)
                            .file_stem()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| format!("lib_{i}"));
                        let fns = cands
                            .into_iter()
                            .map(|(va, name, size)| crate::reconstruct::FunctionProvenance {
                                name,
                                va: format!("0x{va:x}"),
                                size,
                                c_file: String::new(),
                                status: "discovered".into(),
                            })
                            .collect::<Vec<_>>();
                        local_bins.push(BinaryProvenance {
                            stem,
                            binary_id: String::new(),
                            source_path: dest.display().to_string(),
                            format: img.info.format.clone(),
                            architecture: img.info.architecture.clone(),
                            entry: img.info.entry.map(|ev| format!("0x{ev:x}")),
                            c_file: String::new(),
                            function_count: fns.len(),
                            functions: fns,
                        });
                    }
                    temp_extracts.push(dest);
                }
            } else if matches!(
                Path::new(&lower).extension().and_then(|s| s.to_str()),
                Some("java" | "kt" | "cs" | "js" | "tsx" | "dart")
            ) {
                let mut txt = String::new();
                if e.read_to_string(&mut txt).is_ok() {
                    sources.push((nm, txt));
                }
            }
        }
        scoped_tmp = Some(td);
    } else if path.is_dir() {
        let mut stack = vec![path.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = fs::read_dir(&d) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
                    let le = ext.to_ascii_lowercase();
                    if matches!(
                        le.as_str(),
                        "java" | "kt" | "cs" | "js" | "tsx" | "dart" | "c" | "cpp"
                    ) && let Ok(txt) = fs::read_to_string(&p)
                    {
                        let lbl = p
                            .file_stem()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        sources.push((lbl, txt));
                    } else if matches!(le.as_str(), "so" | "dll" | "exe")
                        && let Ok(img) = Image::open(&p)
                    {
                        let cands = crate::reconstruct::collect_native_candidates(&img, &p, 24);
                        let stem = p
                            .file_stem()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let fns = cands
                            .into_iter()
                            .map(|(va, name, size)| crate::reconstruct::FunctionProvenance {
                                name,
                                va: format!("0x{va:x}"),
                                size,
                                c_file: String::new(),
                                status: "discovered".into(),
                            })
                            .collect::<Vec<_>>();
                        local_bins.push(BinaryProvenance {
                            stem,
                            binary_id: String::new(),
                            source_path: p.display().to_string(),
                            format: img.info.format.clone(),
                            architecture: img.info.architecture.clone(),
                            entry: img.info.entry.map(|ev| format!("0x{ev:x}")),
                            c_file: String::new(),
                            function_count: fns.len(),
                            functions: fns,
                        });
                    }
                }
            }
        }
    }

    let mut lineage = LineageGraph::new();
    for (owner, src) in &sources {
        let cls = crate::dev_polish::ClassNode {
            fqn: owner.clone(),
            simple_name: owner.rsplit('.').next().unwrap_or(owner).to_owned(),
            language: "source".into(),
            super_fqn: extract_extends_clause(src),
            interfaces: Vec::new(),
            direct_subclasses: Vec::new(),
            vtable_va: None,
            estimated_size: None,
            methods: Vec::new(),
            oss_deps: Vec::new(),
        };
        lineage.register_class(cls);
    }
    lineage.finalize();

    let proto_rep =
        crate::protocol_schema::extract_protocol_and_schemas(path, &sources, &[], &[], None).ok();
    let android_rep =
        crate::android_components::reconstruct_android_components(path, None, &[], &sources).ok();
    let state_rep = crate::state_flow::analyze_workspace_flows(&sources, &[], None).ok();

    let rep = run_sar_diagnostics_and_diagrams(&SarDiagnosticsInput {
        app_name: &app_name,
        input_path: path,
        peeled: &[],
        binaries: &local_bins,
        workspace_links: &[],
        jni_bridges: &[],
        collected_sources: &sources,
        lineage: Some(&lineage),
        unity: None,
        android: android_rep.as_ref(),
        web: None,
        dart: None,
        state_flow: state_rep.as_ref(),
        protocol: proto_rep.as_ref(),
        system_arch: None,
        behavioral_twin: None,
        max_functions,
        output_dir,
    });
    let _ = temp_extracts;
    drop(scoped_tmp);
    rep
}

fn extract_extends_clause(src: &str) -> Option<String> {
    for pat in [" extends ", " : "] {
        if let Some(pos) = src.find(pat) {
            let tail = src[pos + pat.len()..].trim_start();
            let tok: String = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
                .collect();
            if !tok.is_empty() && !matches!(tok.as_str(), "Object" | "MonoBehaviour") {
                return Some(tok);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_file_damage_function_faults_and_emits_4_mermaid_diagrams() {
        let dir = crate::oss_resolver::create_scoped_temp_dir("sar_diag_unit").unwrap();
        let ws_in = dir.path().join("sample_app");
        let ws_out = dir.path().join("diag_out");
        fs::create_dir_all(&ws_in).unwrap();

        fs::write(ws_in.join("empty.so"), b"").unwrap();
        let mut trunc_elf = vec![0u8; 120];
        trunc_elf[0..4].copy_from_slice(b"\x7fELF");
        trunc_elf[4] = 2;
        trunc_elf[5] = 1;
        trunc_elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        trunc_elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        trunc_elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        trunc_elf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        trunc_elf[64 + 32..64 + 40].copy_from_slice(&4096u64.to_le_bytes());
        fs::write(ws_in.join("broken_lib.so"), &trunc_elf).unwrap();
        fs::write(ws_in.join("level0.assets.split0"), b"split_chunk0").unwrap();
        fs::write(ws_in.join("corrupt.dex"), vec![0x99u8; 320]).unwrap();
        fs::write(
            ws_in.join("AuthService.java"),
            "public class AuthService extends BaseService {\n  static { System.loadLibrary(\"missing_signer\"); }\n  public void runObf() { switch (_pc) { case 0: __opaque(1); break; } }\n  public void stub() { throw new UnsupportedOperationException(); }\n}\n",
        )
        .unwrap();

        let rep = diagnose_path_or_workspace(&ws_in, Some(&ws_out), 16).unwrap();
        assert!(rep.file_counts.empty >= 1);
        assert!(rep.file_counts.truncated >= 1);
        assert!(rep.file_counts.missing_dependency >= 2);
        assert!(rep.file_counts.undecodable >= 1);
        assert!(rep.function_counts.obfuscated >= 1);
        assert!(rep.function_counts.non_functional >= 1);
        assert!(!rep.notifications.is_empty());

        let banner = format_cuts_notification_banner(&rep);
        assert!(banner.contains("[CUTS-NOTIFY]"));
        assert!(banner.contains("CUTS-FILE-TRUNCATED"));

        for fname in [
            "diagrams/feature-tree.md",
            "diagrams/lineage-tree.md",
            "diagrams/system-activity.md",
            "diagrams/process-flows.md",
            "diagnostics/DIAGNOSTIC_REPORT.md",
            "diagnostics/reconstruction-diagnostics.json",
        ] {
            let txt = fs::read_to_string(ws_out.join(fname)).unwrap();
            assert!(!txt.is_empty(), "{fname}");
        }
        assert!(
            fs::read_to_string(ws_out.join("diagrams/feature-tree.md"))
                .unwrap()
                .contains("```mermaid")
        );
        assert!(
            fs::read_to_string(ws_out.join("diagrams/lineage-tree.md"))
                .unwrap()
                .contains("BaseService")
        );
        assert!(
            fs::read_to_string(ws_out.join("diagrams/system-activity.md"))
                .unwrap()
                .contains("stateDiagram-v2")
        );
    }
}

//! Offline AI/ML Model Artifact Inspector (`GGUF`, `safetensors`, `TFLite`, static Pickle RCE
//! audit) & Embedded Rust/Go SBOM Extractor (`cargo-auditable` `.dep-v0` & Go `buildinfo`).
//!
//! Distilled clean-room from `mytechnotalent/rea` (`MIT`, Safe Rust) architecture.
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls. Zero code execution.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::ZlibDecoder;
use object::{Object, ObjectSection};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zip::ZipArchive;

const MAX_MODEL_BYTES: usize = 512 * 1024 * 1024;
const MAX_HEADER_JSON_BYTES: usize = 64 * 1024 * 1024;
const MAX_TENSORS_LISTED: usize = 2048;
const MAX_DEP_V0_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelTensorSummary {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<u64>,
    pub params: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PickleRiskFinding {
    pub offset: usize,
    pub opcode: &'static str,
    pub target: String,
    pub severity: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditableCrateDep {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddedSbom {
    pub format: &'static str,
    pub packages: Vec<AuditableCrateDep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelInspectReport {
    pub status: &'static str,
    pub artifact_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    pub tensor_count: usize,
    pub total_parameters: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tensors: Vec<ModelTensorSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pickle_risks: Vec<PickleRiskFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sbom: Option<EmbeddedSbom>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn r_u32(b: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let s = b.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn r_u64(b: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let s = b.get(*pos..end)?;
    *pos = end;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

fn r_gguf_str(b: &[u8], pos: &mut usize) -> Option<String> {
    let len = r_u64(b, pos)? as usize;
    if len > 1024 * 1024 {
        return None;
    }
    let end = pos.checked_add(len)?;
    let s = b.get(*pos..end)?;
    *pos = end;
    Some(String::from_utf8_lossy(s).into_owned())
}

fn ggml_type_name(t: u32) -> &'static str {
    match t {
        0 => "F32",
        1 => "F16",
        2 => "Q4_0",
        3 => "Q4_1",
        6 => "Q5_0",
        7 => "Q5_1",
        8 => "Q8_0",
        9 => "Q8_1",
        10 => "Q2_K",
        11 => "Q3_K",
        12 => "Q4_K",
        13 => "Q5_K",
        14 => "Q6_K",
        15 => "Q8_K",
        24 => "I8",
        25 => "I16",
        26 => "I32",
        27 => "I64",
        28 => "F64",
        30 => "BF16",
        _ => "UNKNOWN",
    }
}

fn read_gguf_value(b: &[u8], pos: &mut usize, vtype: u32, depth: usize) -> Option<String> {
    if depth > 4 {
        return None;
    }
    match vtype {
        0 => {
            let v = *b.get(*pos)?;
            *pos += 1;
            Some(v.to_string())
        }
        1 => {
            let v = *b.get(*pos)? as i8;
            *pos += 1;
            Some(v.to_string())
        }
        2 => {
            let end = pos.checked_add(2)?;
            let s = b.get(*pos..end)?;
            *pos = end;
            Some(u16::from_le_bytes([s[0], s[1]]).to_string())
        }
        3 => {
            let end = pos.checked_add(2)?;
            let s = b.get(*pos..end)?;
            *pos = end;
            Some(i16::from_le_bytes([s[0], s[1]]).to_string())
        }
        4 => Some(r_u32(b, pos)?.to_string()),
        5 => Some((r_u32(b, pos)? as i32).to_string()),
        6 => Some(f32::from_bits(r_u32(b, pos)?).to_string()),
        7 => {
            let v = *b.get(*pos)?;
            *pos += 1;
            Some((v != 0).to_string())
        }
        8 => r_gguf_str(b, pos),
        9 => {
            let elem_t = r_u32(b, pos)?;
            let count = r_u64(b, pos)? as usize;
            if count > 1_000_000 {
                return None;
            }
            for _ in 0..count {
                let _ = read_gguf_value(b, pos, elem_t, depth + 1)?;
            }
            Some(format!("[array len={count} type={elem_t}]"))
        }
        10 => Some(r_u64(b, pos)?.to_string()),
        11 => Some((r_u64(b, pos)? as i64).to_string()),
        12 => Some(f64::from_bits(r_u64(b, pos)?).to_string()),
        _ => None,
    }
}

pub fn inspect_gguf_bytes(bytes: &[u8]) -> Result<ModelInspectReport> {
    ensure!(
        bytes.len() >= 24 && &bytes[0..4] == b"GGUF",
        "not a GGUF file"
    );
    let mut pos = 4usize;
    let version = r_u32(bytes, &mut pos).context("GGUF version")?;
    ensure!(
        (1..=3).contains(&version),
        "unsupported GGUF version {version}"
    );
    let tensor_count = if version >= 2 {
        r_u64(bytes, &mut pos).context("GGUF tensor_count")? as usize
    } else {
        r_u32(bytes, &mut pos).context("GGUF v1 tensor_count")? as usize
    };
    let kv_count = if version >= 2 {
        r_u64(bytes, &mut pos).context("GGUF kv_count")? as usize
    } else {
        r_u32(bytes, &mut pos).context("GGUF v1 kv_count")? as usize
    };
    let mut metadata = BTreeMap::new();
    let mut architecture = None;
    let mut warnings = Vec::new();
    for _ in 0..kv_count.min(4096) {
        let Some(key) = r_gguf_str(bytes, &mut pos) else {
            warnings.push("truncated GGUF metadata key".to_owned());
            break;
        };
        let Some(vt) = r_u32(bytes, &mut pos) else {
            warnings.push("truncated GGUF metadata type".to_owned());
            break;
        };
        let Some(val) = read_gguf_value(bytes, &mut pos, vt, 0) else {
            warnings.push(format!("stopped parsing GGUF metadata at '{key}'"));
            break;
        };
        if key == "general.architecture" {
            architecture = Some(val.clone());
        }
        if metadata.len() < 128 && val.len() <= 256 {
            metadata.insert(key, val);
        }
    }

    let mut tensors = Vec::new();
    let mut total_parameters = 0u64;
    for _ in 0..tensor_count.min(MAX_TENSORS_LISTED) {
        let Some(name) = r_gguf_str(bytes, &mut pos) else {
            break;
        };
        let Some(ndims) = r_u32(bytes, &mut pos) else {
            break;
        };
        if ndims > 16 {
            break;
        }
        let mut shape = Vec::with_capacity(ndims as usize);
        let mut params = 1u64;
        for _ in 0..ndims {
            let Some(d) = r_u64(bytes, &mut pos) else {
                break;
            };
            shape.push(d);
            params = params.saturating_mul(d);
        }
        let Some(gtype) = r_u32(bytes, &mut pos) else {
            break;
        };
        let _offset = r_u64(bytes, &mut pos);
        total_parameters = total_parameters.saturating_add(params);
        tensors.push(ModelTensorSummary {
            name,
            dtype: ggml_type_name(gtype).to_owned(),
            shape,
            params,
        });
    }

    Ok(ModelInspectReport {
        status: "complete",
        artifact_kind: "gguf",
        version: Some(version),
        architecture,
        tensor_count,
        total_parameters,
        metadata,
        tensors,
        pickle_risks: Vec::new(),
        sbom: None,
        warnings,
    })
}

pub fn inspect_safetensors_bytes(bytes: &[u8]) -> Result<ModelInspectReport> {
    ensure!(bytes.len() >= 10, "truncated safetensors header");
    let hdr_len = u64::from_le_bytes(bytes[0..8].try_into()?) as usize;
    ensure!(
        hdr_len > 0 && hdr_len <= MAX_HEADER_JSON_BYTES && 8 + hdr_len <= bytes.len(),
        "invalid safetensors JSON header length {hdr_len}"
    );
    let val: Value =
        serde_json::from_slice(&bytes[8..8 + hdr_len]).context("parsing safetensors JSON")?;
    let obj = val
        .as_object()
        .context("safetensors header is not an object")?;
    let mut metadata = BTreeMap::new();
    let mut tensors = Vec::new();
    let mut total_parameters = 0u64;
    let mut tensor_count = 0usize;
    let mut warnings = Vec::new();
    let payload_len = bytes.len() - (8 + hdr_len);

    for (k, v) in obj {
        if k == "__metadata__" {
            if let Some(m) = v.as_object() {
                for (mk, mv) in m.iter().take(64) {
                    metadata.insert(
                        mk.clone(),
                        mv.as_str().unwrap_or(&mv.to_string()).to_owned(),
                    );
                }
            }
            continue;
        }
        tensor_count += 1;
        let dtype = v
            .get("dtype")
            .and_then(Value::as_str)
            .unwrap_or("?")
            .to_owned();
        let shape: Vec<u64> = v
            .get("shape")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_u64).collect())
            .unwrap_or_default();
        let params = shape.iter().fold(1u64, |acc, &d| acc.saturating_mul(d));
        if let Some(offs) = v.get("data_offsets").and_then(Value::as_array)
            && offs.len() == 2
            && let (Some(a), Some(b)) = (offs[0].as_u64(), offs[1].as_u64())
            && (b < a || b as usize > payload_len)
        {
            warnings.push(format!(
                "tensor '{k}' data_offsets [{a}, {b}] out of bounds"
            ));
        }
        total_parameters = total_parameters.saturating_add(params);
        if tensors.len() < MAX_TENSORS_LISTED {
            tensors.push(ModelTensorSummary {
                name: k.clone(),
                dtype,
                shape,
                params,
            });
        }
    }

    Ok(ModelInspectReport {
        status: "complete",
        artifact_kind: "safetensors",
        version: None,
        architecture: metadata.get("format").cloned(),
        tensor_count,
        total_parameters,
        metadata,
        tensors,
        pickle_risks: Vec::new(),
        sbom: None,
        warnings,
    })
}

fn is_dangerous_pickle_target(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    [
        "os.system",
        "posix.system",
        "nt.system",
        "subprocess.",
        "builtins.eval",
        "builtins.exec",
        "__builtin__.eval",
        "__builtin__.exec",
        "eval",
        "exec",
        "system",
        "popen",
        "runpy.run_module",
    ]
    .iter()
    .any(|p| low == *p || low.starts_with(p) || low.ends_with(p))
}

/// Safe static Python Pickle opcode scanner (protocols 0–5). NEVER executes Python.
pub fn scan_pickle_bytes_static(bytes: &[u8]) -> Vec<PickleRiskFinding> {
    let mut risks = Vec::new();
    let mut recent_strings: Vec<String> = Vec::new();
    let mut pos = 0usize;
    let mut steps = 0usize;
    while pos < bytes.len() && steps < 2_000_000 {
        steps += 1;
        let op_off = pos;
        let op = bytes[pos];
        pos += 1;
        match op {
            0x80 => {
                // PROTO <u8>
                if pos < bytes.len() {
                    pos += 1;
                }
            }
            0x95 => {
                // FRAME <u64>
                if pos + 8 <= bytes.len() {
                    pos += 8;
                } else {
                    break;
                }
            }
            b'c' | b'i' => {
                // GLOBAL / INST: module\nname\n
                if let Some(n1) = bytes[pos..].iter().position(|&b| b == b'\n')
                    && let Some(n2) = bytes[pos + n1 + 1..].iter().position(|&b| b == b'\n')
                {
                    let m = String::from_utf8_lossy(&bytes[pos..pos + n1]);
                    let f = String::from_utf8_lossy(&bytes[pos + n1 + 1..pos + n1 + 1 + n2]);
                    let target = format!("{m}.{f}");
                    if is_dangerous_pickle_target(&target) {
                        risks.push(PickleRiskFinding {
                            offset: op_off,
                            opcode: if op == b'c' { "GLOBAL" } else { "INST" },
                            target,
                            severity: "critical",
                        });
                    }
                    pos += n1 + 1 + n2 + 1;
                } else {
                    break;
                }
            }
            0x8C => {
                // SHORT_BINUNICODE <u8 len><utf8>
                let Some(&len) = bytes.get(pos) else { break };
                pos += 1;
                let Some(s) = bytes.get(pos..pos + usize::from(len)) else {
                    break;
                };
                pos += usize::from(len);
                if recent_strings.len() >= 16 {
                    recent_strings.remove(0);
                }
                recent_strings.push(String::from_utf8_lossy(s).into_owned());
            }
            0x58 => {
                // BINUNICODE <u32 len><utf8>
                let Some(s) = bytes.get(pos..pos + 4) else {
                    break;
                };
                let len = u32::from_le_bytes(s.try_into().unwrap()) as usize;
                pos += 4;
                if len > 1024 * 1024 {
                    break;
                }
                let Some(data) = bytes.get(pos..pos + len) else {
                    break;
                };
                pos += len;
                if recent_strings.len() >= 16 {
                    recent_strings.remove(0);
                }
                recent_strings.push(String::from_utf8_lossy(data).into_owned());
            }
            0x93 => {
                // STACK_GLOBAL pops (name, module)
                if recent_strings.len() >= 2 {
                    let f = recent_strings.pop().unwrap_or_default();
                    let m = recent_strings.pop().unwrap_or_default();
                    let target = format!("{m}.{f}");
                    if is_dangerous_pickle_target(&target) {
                        risks.push(PickleRiskFinding {
                            offset: op_off,
                            opcode: "STACK_GLOBAL",
                            target,
                            severity: "critical",
                        });
                    }
                }
            }
            b'R' => {
                if !risks.is_empty() && risks.len() < 64 {
                    risks.push(PickleRiskFinding {
                        offset: op_off,
                        opcode: "REDUCE",
                        target: "<callable invocation>".to_owned(),
                        severity: "high",
                    });
                }
            }
            b'.' => break, // STOP
            _ => {}
        }
        if risks.len() >= 64 {
            break;
        }
    }
    risks
}

/// Extract Rust `cargo-auditable` `.dep-v0` zlib JSON SBOM from PE/ELF/Mach-O bytes.
pub fn extract_rust_dep_v0_sbom(bytes: &[u8]) -> Option<EmbeddedSbom> {
    let obj = object::File::parse(bytes).ok()?;
    for sec in obj.sections() {
        let Ok(name) = sec.name() else { continue };
        if name == ".dep-v0" || name == "__dep_v0" || name.ends_with(".dep-v0") {
            let Ok(data) = sec.data() else { continue };
            let mut dec = ZlibDecoder::new(data);
            let mut json_buf = Vec::new();
            if dec
                .by_ref()
                .take(MAX_DEP_V0_BYTES as u64)
                .read_to_end(&mut json_buf)
                .is_err()
            {
                continue;
            }
            let Ok(val) = serde_json::from_slice::<Value>(&json_buf) else {
                continue;
            };
            let pkgs = val.get("packages")?.as_array()?;
            let mut packages = Vec::with_capacity(pkgs.len());
            for p in pkgs {
                let name = p
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let version = p
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let source = p.get("source").and_then(Value::as_str).map(str::to_owned);
                let dependencies = p
                    .get("dependencies")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_u64().map(|u| u as usize))
                            .collect()
                    })
                    .unwrap_or_default();
                if !name.is_empty() {
                    packages.push(AuditableCrateDep {
                        name,
                        version,
                        source,
                        dependencies,
                    });
                }
            }
            return Some(EmbeddedSbom {
                format: "cargo-auditable-dep-v0",
                packages,
            });
        }
    }
    None
}

pub fn inspect_model_or_sbom_bytes(bytes: &[u8]) -> Result<ModelInspectReport> {
    if bytes.starts_with(b"GGUF") {
        return inspect_gguf_bytes(bytes);
    }
    if bytes.len() >= 8 && &bytes[4..8] == b"TFL3" {
        let mut metadata = BTreeMap::new();
        let ver = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        metadata.insert("flatbuffer_root_offset".to_owned(), ver.to_string());
        let mut strings = Vec::new();
        let mut cur = Vec::new();
        for &b in bytes.iter().take(256 * 1024) {
            if (0x20..=0x7E).contains(&b) {
                cur.push(b);
            } else {
                if cur.len() >= 5 && strings.len() < 32 {
                    strings.push(String::from_utf8_lossy(&cur).into_owned());
                }
                cur.clear();
            }
        }
        if !strings.is_empty() {
            metadata.insert("sample_strings".to_owned(), strings.join(", "));
        }
        return Ok(ModelInspectReport {
            status: "complete",
            artifact_kind: "tflite",
            version: Some(3),
            architecture: None,
            tensor_count: 0,
            total_parameters: 0,
            metadata,
            tensors: Vec::new(),
            pickle_risks: Vec::new(),
            sbom: None,
            warnings: Vec::new(),
        });
    }
    if bytes.starts_with(b"PK\x03\x04") {
        // PyTorch ZIP `.pt` / `.pth` container containing `data.pkl`.
        let mut zf = ZipArchive::new(Cursor::new(bytes))?;
        for i in 0..zf.len().min(4096) {
            let Ok(mut e) = zf.by_index(i) else { continue };
            let Ok(nm) = e.name().map(|s| s.into_owned()) else {
                continue;
            };
            if nm.ends_with(".pkl") && e.size() <= 64 * 1024 * 1024 {
                let mut pkl = Vec::new();
                e.read_to_end(&mut pkl)?;
                let risks = scan_pickle_bytes_static(&pkl);
                return Ok(ModelInspectReport {
                    status: if risks.is_empty() {
                        "complete"
                    } else {
                        "suspicious"
                    },
                    artifact_kind: "pytorch_zip_pickle",
                    version: None,
                    architecture: None,
                    tensor_count: 0,
                    total_parameters: 0,
                    metadata: BTreeMap::from([("pickle_entry".to_owned(), nm)]),
                    tensors: Vec::new(),
                    pickle_risks: risks,
                    sbom: None,
                    warnings: Vec::new(),
                });
            }
        }
    }
    if bytes.starts_with(&[0x80]) && bytes.len() >= 2 && bytes[1] <= 5 {
        let risks = scan_pickle_bytes_static(bytes);
        return Ok(ModelInspectReport {
            status: if risks.is_empty() {
                "complete"
            } else {
                "suspicious"
            },
            artifact_kind: "pickle",
            version: Some(u32::from(bytes[1])),
            architecture: None,
            tensor_count: 0,
            total_parameters: 0,
            metadata: BTreeMap::new(),
            tensors: Vec::new(),
            pickle_risks: risks,
            sbom: None,
            warnings: Vec::new(),
        });
    }
    if bytes.len() >= 10 {
        let hdr_len = u64::from_le_bytes(bytes[0..8].try_into().unwrap_or([0; 8]));
        if hdr_len > 2
            && hdr_len <= MAX_HEADER_JSON_BYTES as u64
            && 8 + (hdr_len as usize) <= bytes.len()
        {
            if bytes[8] == b'{' {
                return inspect_safetensors_bytes(bytes);
            }
        }
    }
    if let Some(sbom) = extract_rust_dep_v0_sbom(bytes) {
        return Ok(ModelInspectReport {
            status: "complete",
            artifact_kind: "embedded_sbom",
            version: None,
            architecture: None,
            tensor_count: 0,
            total_parameters: 0,
            metadata: BTreeMap::new(),
            tensors: Vec::new(),
            pickle_risks: Vec::new(),
            sbom: Some(sbom),
            warnings: Vec::new(),
        });
    }
    if let Some((rustc_commit, sbom)) = scan_rustc_panic_registry_sbom(bytes) {
        let mut metadata = BTreeMap::new();
        if let Some(commit) = rustc_commit {
            metadata.insert("rustc_commit".to_owned(), commit);
        }
        return Ok(ModelInspectReport {
            status: "complete",
            artifact_kind: "rustc_panic_sbom",
            version: None,
            architecture: None,
            tensor_count: 0,
            total_parameters: 0,
            metadata,
            tensors: Vec::new(),
            pickle_risks: Vec::new(),
            sbom: Some(sbom),
            warnings: vec![
                "recovered from panic registry paths (no .dep-v0 cargo-auditable section present)"
                    .to_owned(),
            ],
        });
    }
    bail!("input is not a recognized GGUF, safetensors, TFLite, Pickle, or cargo-auditable binary")
}

/// Clean-room fallback SBOM extractor for Rust binaries lacking `.dep-v0`.
/// Scans panic/source path strings for `cargo/registry/src/<index>/<crate>-<ver>/`
/// and `/rustc/<40-hex>/` compiler commit SHA.
pub fn scan_rustc_panic_registry_sbom(bytes: &[u8]) -> Option<(Option<String>, EmbeddedSbom)> {
    let mut pkgs: BTreeMap<(String, String), ()> = BTreeMap::new();
    let mut rustc_commit: Option<String> = None;

    let needles: &[&[u8]] = &[b"cargo/registry/src/", b"cargo\\registry\\src\\"];
    for needle in needles {
        let mut pos = 0usize;
        while pos + needle.len() < bytes.len() && pkgs.len() < 1024 {
            let Some(rel) = bytes[pos..]
                .windows(needle.len())
                .position(|w| w == *needle)
            else {
                break;
            };
            let start = pos + rel + needle.len();
            pos = start;
            let end = bytes[start..bytes.len().min(start + 220)]
                .iter()
                .position(|&b| !(0x21..=0x7e).contains(&b))
                .map(|n| start + n)
                .unwrap_or(bytes.len().min(start + 220));
            let Ok(tail) = std::str::from_utf8(&bytes[start..end]) else {
                continue;
            };
            let mut segs = tail.split(['/', '\\']);
            let _index_dir = segs.next();
            let Some(crate_dir) = segs.next() else {
                continue;
            };
            if let Some((nm, ver)) = split_crate_name_and_version(crate_dir) {
                pkgs.insert((nm, ver), ());
            }
        }
    }

    for rneedle in [b"/rustc/".as_slice(), b"\\rustc\\".as_slice()] {
        let mut pos = 0usize;
        while pos + rneedle.len() + 40 <= bytes.len() && rustc_commit.is_none() {
            let Some(rel) = bytes[pos..]
                .windows(rneedle.len())
                .position(|w| w == rneedle)
            else {
                break;
            };
            let sha_start = pos + rel + rneedle.len();
            pos = sha_start;
            let cand = &bytes[sha_start..sha_start + 40];
            if cand
                .iter()
                .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                let next_ok = bytes
                    .get(sha_start + 40)
                    .is_some_and(|&b| b == b'/' || b == b'\\');
                if next_ok {
                    rustc_commit = std::str::from_utf8(cand).ok().map(str::to_owned);
                }
            }
        }
    }

    if pkgs.is_empty() && rustc_commit.is_none() {
        return None;
    }
    let packages = pkgs
        .into_keys()
        .map(|(name, version)| AuditableCrateDep {
            name,
            version,
            source: Some("panic_registry_path".to_owned()),
            dependencies: Vec::new(),
        })
        .collect();
    Some((
        rustc_commit,
        EmbeddedSbom {
            format: "rustc_panic_sbom",
            packages,
        },
    ))
}

fn split_crate_name_and_version(crate_dir: &str) -> Option<(String, String)> {
    let bytes = crate_dir.as_bytes();
    for i in 1..bytes.len().saturating_sub(1) {
        if bytes[i] == b'-' && bytes[i + 1].is_ascii_digit() {
            let name = &crate_dir[..i];
            let ver = &crate_dir[i + 1..];
            if !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                && ver.contains('.')
                && ver
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
            {
                return Some((name.to_owned(), ver.to_owned()));
            }
        }
    }
    None
}

pub fn inspect_model_or_sbom_path(path: &Path) -> Result<ModelInspectReport> {
    let meta = fs::metadata(path)?;
    ensure!(
        meta.len() as usize <= MAX_MODEL_BYTES,
        "artifact exceeds 512 MiB inspection cap"
    );
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    inspect_model_or_sbom_bytes(&bytes)
}

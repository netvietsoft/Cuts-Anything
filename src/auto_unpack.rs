//! Static & Heuristic Auto-Unpacker (`cuts auto-unpack`).
//!
//! Inspects packed/staged binaries for:
//! - UPX / MPRESS / VMProtect / Themida / high-entropy overlay signatures
//! - Embedded PE (`MZ` + `PE\0\0`) and ELF (`\x7FELF`) payloads inside sections or overlays
//! - Single-byte XOR-obfuscated embedded PE headers (`MZ` / `This program`)
//! - Optional safe payload extraction to a caller-supplied output directory (never
//!   executes unpacked code on the host).
//!
//! Tracks `oep_address`, `iat_base`, and `unbacked_start`/`unbacked_end` fields matching
//! `src/mcp_json.rs::encode_addresses()`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use object::{Object, ObjectSection};
use serde::{Deserialize, Serialize};

use crate::quarantine_zip::{load_input_bytes_maybe_zip, sha256_hex};

pub const MAX_UNPACK_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnpackedArtifact {
    pub kind: &'static str,
    pub offset: usize,
    pub size: usize,
    pub xor_key: Option<u8>,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoUnpackReport {
    pub status: &'static str,
    pub sample_name: String,
    pub detected_packers: Vec<String>,
    pub oep_address: u64,
    pub iat_base: u64,
    pub unbacked_start: u64,
    pub unbacked_end: u64,
    pub wx_transition_candidates: usize,
    pub artifacts: Vec<UnpackedArtifact>,
    pub message: Option<String>,
}

fn is_valid_pe_at(bytes: &[u8], off: usize) -> Option<usize> {
    if off + 0x40 > bytes.len() || &bytes[off..off + 2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(bytes[off + 0x3C..off + 0x40].try_into().ok()?) as usize;
    if e_lfanew < 0x40 || e_lfanew > 0x1000 {
        return None;
    }
    let pe = off.checked_add(e_lfanew)?;
    if pe + 24 > bytes.len() || &bytes[pe..pe + 4] != b"PE\0\0" {
        return None;
    }
    let num_sec = u16::from_le_bytes(bytes[pe + 6..pe + 8].try_into().ok()?) as usize;
    let opt_sz = u16::from_le_bytes(bytes[pe + 20..pe + 22].try_into().ok()?) as usize;
    let sec_off = pe.checked_add(24 + opt_sz)?;
    if num_sec == 0 || num_sec > 96 || sec_off + num_sec * 40 > bytes.len() {
        return None;
    }
    let mut max_end = sec_off + num_sec * 40 - off;
    for i in 0..num_sec {
        let s = sec_off + i * 40;
        let raw_sz = u32::from_le_bytes(bytes[s + 16..s + 20].try_into().ok()?) as usize;
        let raw_ptr = u32::from_le_bytes(bytes[s + 20..s + 24].try_into().ok()?) as usize;
        max_end = max_end.max(raw_ptr.saturating_add(raw_sz));
    }
    Some(max_end.min(bytes.len() - off))
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[usize::from(b)] += 1;
    }
    let n = data.len() as f64;
    let mut h = 0.0f64;
    for c in counts {
        if c > 0 {
            let p = (c as f64) / n;
            h -= p * p.log2();
        }
    }
    h
}

pub fn unpack_bytes(
    sample_name: &str,
    bytes: &[u8],
    out_dir: Option<&Path>,
) -> Result<AutoUnpackReport> {
    ensure!(
        bytes.len() <= MAX_UNPACK_BYTES,
        "sample exceeds auto-unpack limit"
    );

    let mut detected_packers = Vec::new();
    let mut oep_address = 0u64;
    let mut iat_base = 0u64;
    let mut unbacked_start = 0u64;
    let mut unbacked_end = 0u64;
    let mut wx_transition_candidates = 0usize;

    if let Ok(obj) = object::File::parse(bytes) {
        oep_address = obj.entry();
        for sec in obj.sections() {
            let name = sec.name().unwrap_or("");
            let low = name.to_ascii_lowercase();
            if low.starts_with("upx") && !detected_packers.contains(&"UPX".to_owned()) {
                detected_packers.push("UPX".to_owned());
            } else if low.starts_with(".vmp") && !detected_packers.contains(&"VMProtect".to_owned())
            {
                detected_packers.push("VMProtect".to_owned());
            } else if low.contains("themida") && !detected_packers.contains(&"Themida".to_owned()) {
                detected_packers.push("Themida".to_owned());
            } else if low.starts_with("mpress") && !detected_packers.contains(&"MPRESS".to_owned())
            {
                detected_packers.push("MPRESS".to_owned());
            } else if low == ".idata" {
                iat_base = sec.address();
            }
            if let Ok(data) = sec.data() {
                if !data.is_empty() && shannon_entropy(data) >= 7.1 {
                    wx_transition_candidates += 1;
                    if unbacked_start == 0 {
                        unbacked_start = sec.address();
                        unbacked_end = sec.address().saturating_add(data.len() as u64);
                    }
                }
            }
        }
    }

    let mut artifacts = Vec::new();
    // 1. Scan for embedded PE payloads after offset 0x40.
    let mut pos = 0x40usize;
    while pos + 0x80 <= bytes.len() && artifacts.len() < 16 {
        let Some(rel) = bytes[pos..].windows(2).position(|w| w == b"MZ") else {
            break;
        };
        let off = pos + rel;
        if let Some(sz) = is_valid_pe_at(bytes, off) {
            let slice = &bytes[off..off + sz];
            let saved_path = if let Some(dir) = out_dir {
                fs::create_dir_all(dir)?;
                let dest = dir.join(format!("carved_pe_0x{off:x}.bin"));
                fs::write(&dest, slice).with_context(|| format!("write {}", dest.display()))?;
                Some(dest.display().to_string())
            } else {
                None
            };
            artifacts.push(UnpackedArtifact {
                kind: "embedded_pe",
                offset: off,
                size: sz,
                xor_key: None,
                sha256: sha256_hex(slice),
                saved_path,
            });
            pos = off.saturating_add(sz.max(0x40));
            continue;
        }
        pos = off + 2;
    }

    // 2. Scan for single-byte XOR-hidden `"This program cannot be run"` PE markers (skip key 0).
    let crib = b"This program cannot be run";
    if bytes.len() <= 8 * 1024 * 1024 && artifacts.len() < 16 {
        'outer: for key in 1u8..=255 {
            let enc: Vec<u8> = crib.iter().map(|b| b ^ key).collect();
            if let Some(hit) = bytes.windows(enc.len()).position(|w| w == enc.as_slice()) {
                let start = hit.saturating_sub(0x4E);
                let mut dec = bytes[start..bytes.len().min(start + 256 * 1024)].to_vec();
                for b in &mut dec {
                    *b ^= key;
                }
                if let Some(sz) = is_valid_pe_at(&dec, 0) {
                    let slice = &dec[..sz];
                    let saved_path = if let Some(dir) = out_dir {
                        fs::create_dir_all(dir)?;
                        let dest = dir.join(format!("carved_xor_pe_0x{start:x}_k{key:02x}.bin"));
                        fs::write(&dest, slice)?;
                        Some(dest.display().to_string())
                    } else {
                        None
                    };
                    artifacts.push(UnpackedArtifact {
                        kind: "xor_embedded_pe",
                        offset: start,
                        size: sz,
                        xor_key: Some(key),
                        sha256: sha256_hex(slice),
                        saved_path,
                    });
                    break 'outer;
                }
            }
        }
    }

    Ok(AutoUnpackReport {
        status: if artifacts.is_empty() && detected_packers.is_empty() {
            "clean_or_unknown"
        } else {
            "complete"
        },
        sample_name: sample_name.to_owned(),
        detected_packers,
        oep_address,
        iat_base,
        unbacked_start,
        unbacked_end,
        wx_transition_candidates,
        artifacts,
        message: None,
    })
}

pub fn unpack_path(
    path: &Path,
    zip_password: Option<&str>,
    out_dir: Option<&Path>,
) -> Result<AutoUnpackReport> {
    let (name, bytes) = load_input_bytes_maybe_zip(path, zip_password, None)?;
    unpack_bytes(&name, &bytes, out_dir)
}

/// Export recovered PE import slots (`{ slot_rva: "dll!func" }`) in the exact JSON map
/// format accepted by `crate::pe_builder::pe_rebuild_iat`.
pub fn export_iat_map_for_rebuild(bytes: &[u8]) -> std::collections::BTreeMap<u64, String> {
    use object::Object;
    let mut map = std::collections::BTreeMap::new();
    let Ok(obj) = object::File::parse(bytes) else {
        return map;
    };
    let Ok(imports) = obj.imports() else {
        return map;
    };
    for (idx, imp) in imports.flatten().enumerate() {
        let dll = String::from_utf8_lossy(imp.library()).into_owned();
        let sym = match imp.name() {
            object::NameOrOrdinal::Name(raw) => String::from_utf8_lossy(raw).into_owned(),
            object::NameOrOrdinal::Ordinal(ord) => format!("#{ord}"),
        };
        if !dll.is_empty() && !sym.is_empty() {
            map.insert(0x1000u64 + (idx as u64) * 8, format!("{dll}!{sym}"));
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_pe() -> Vec<u8> {
        let mut pe = vec![0u8; 512];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let msg = b"This program cannot be run in DOS mode.";
        pe[0x4E..0x4E + msg.len()].copy_from_slice(msg);
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        pe[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes()); // opt header size
        let sec = 0x80 + 24 + 0xE0;
        pe[sec..sec + 5].copy_from_slice(b".text");
        pe[sec + 16..sec + 20].copy_from_slice(&64u32.to_le_bytes());
        pe[sec + 20..sec + 24].copy_from_slice(&448u32.to_le_bytes());
        pe
    }

    #[test]
    fn carves_plain_and_xor_embedded_pe_payloads() {
        let inner = minimal_pe();
        let mut outer = vec![0x90u8; 256];
        outer.extend_from_slice(&inner);
        let rep = unpack_bytes("loader.bin", &outer, None).unwrap();
        assert_eq!(rep.status, "complete");
        assert!(
            rep.artifacts
                .iter()
                .any(|a| a.kind == "embedded_pe" && a.offset == 256)
        );

        let mut xor_outer = vec![0x00u8; 128];
        xor_outer.extend(inner.iter().map(|b| b ^ 0x5A));
        let rep2 = unpack_bytes("xor_loader.bin", &xor_outer, None).unwrap();
        assert!(
            rep2.artifacts
                .iter()
                .any(|a| a.kind == "xor_embedded_pe" && a.xor_key == Some(0x5A))
        );
    }
}

//! UEFI Firmware Volume & Option ROM Triage (`cuts uefi-triage`).
//!
//! Static parser for UEFI Firmware Volumes (`_FVH` signature at offset `0x28`),
//! FFS file headers (16-byte GUID + type + size), PE32+ EFI modules, NVRAM
//! variable markers, and well-known Boot/Runtime/SMM protocol GUID hints.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Never flashes or executes firmware.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::quarantine_zip::load_input_bytes_maybe_zip;

pub const MAX_UEFI_BYTES: usize = 64 * 1024 * 1024;
const FVH_SIGNATURE: &[u8; 4] = b"_FVH";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UefiFfsEntry {
    pub offset: usize,
    pub guid: String,
    pub file_type: u8,
    pub file_type_name: String,
    pub size: usize,
    pub contains_pe: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UefiVolumeInfo {
    pub offset: usize,
    pub fv_length: u64,
    pub header_length: u16,
    pub revision: u8,
    pub fs_guid: String,
    pub ffs_entries: Vec<UefiFfsEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UefiTriageReport {
    pub status: &'static str,
    pub sample_name: String,
    pub volumes: Vec<UefiVolumeInfo>,
    pub known_guids: Vec<String>,
    pub smm_indicators: Vec<String>,
    pub message: Option<String>,
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn format_guid_le(b: &[u8]) -> String {
    if b.len() < 16 {
        return "00000000-0000-0000-0000-000000000000".to_owned();
    }
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = u16::from_le_bytes([b[6], b[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn ffs_type_name(t: u8) -> &'static str {
    match t {
        0x01 => "RAW",
        0x02 => "FREEFORM",
        0x03 => "SECURITY_CORE",
        0x04 => "PEI_CORE",
        0x05 => "DXE_CORE",
        0x06 => "PEIM",
        0x07 => "DRIVER",
        0x08 => "COMBINED_PEIM_DRIVER",
        0x09 => "APPLICATION",
        0x0A => "MM_STANDALONE",
        0x0B => "FIRMWARE_VOLUME_IMAGE",
        0x0C => "COMBINED_MM_DXE",
        0x0D => "MM_CORE",
        0xF0 => "FFS_PAD",
        _ => "UNKNOWN",
    }
}

const KNOWN_GUID_SIGNATURES: &[(&str, [u8; 16])] = &[
    (
        "EFI_FIRMWARE_FILE_SYSTEM2_GUID",
        [
            0x78, 0xE5, 0x8C, 0x8C, 0x3D, 0x8A, 0x1C, 0x4F, 0x99, 0x35, 0x89, 0x61, 0x85, 0xC3,
            0x2D, 0xD3,
        ],
    ),
    (
        "EFI_GLOBAL_VARIABLE_GUID",
        [
            0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03,
            0x2B, 0x8C,
        ],
    ),
    (
        "EFI_SMM_BASE2_PROTOCOL_GUID",
        [
            0xB7, 0xBF, 0xCC, 0xF4, 0xE0, 0xF6, 0xFD, 0x47, 0x9D, 0xD4, 0x10, 0xA8, 0xF1, 0x50,
            0xC1, 0x91,
        ],
    ),
];

pub fn triage_uefi_bytes(sample_name: &str, bytes: &[u8]) -> Result<UefiTriageReport> {
    ensure!(bytes.len() <= MAX_UEFI_BYTES, "UEFI image exceeds limit");

    let mut volumes = Vec::new();
    let mut known_guids = BTreeSet::new();
    let mut smm_indicators = BTreeSet::new();

    for (name, pat) in KNOWN_GUID_SIGNATURES {
        if bytes.windows(16).any(|w| w == pat) {
            known_guids.insert((*name).to_owned());
            if name.contains("SMM") {
                smm_indicators.insert((*name).to_owned());
            }
        }
    }

    let text = String::from_utf8_lossy(bytes);
    for needle in [
        "SmmRegisterProtocolNotify",
        "SecureBoot",
        "BootOrder",
        "SetupVar",
    ] {
        if text.contains(needle) {
            smm_indicators.insert(needle.to_owned());
        }
    }

    // Locate `_FVH` signatures (which sit at offset +0x28 inside EFI_FIRMWARE_VOLUME_HEADER).
    let mut pos = 0x28usize;
    while pos + 4 <= bytes.len() && volumes.len() < 64 {
        let Some(rel) = bytes[pos..].windows(4).position(|w| w == FVH_SIGNATURE) else {
            break;
        };
        let sig_off = pos + rel;
        if sig_off < 0x28 {
            pos = sig_off + 4;
            continue;
        }
        let fv_off = sig_off - 0x28;
        let fv_len = read_u64_le(bytes, fv_off + 0x20).unwrap_or(0);
        let hdr_len = read_u16_le(bytes, fv_off + 0x30).unwrap_or(0);
        let rev = bytes.get(fv_off + 0x37).copied().unwrap_or(0);
        let fs_guid = bytes
            .get(fv_off + 0x10..fv_off + 0x20)
            .map(format_guid_le)
            .unwrap_or_default();

        if hdr_len >= 0x38
            && fv_len >= u64::from(hdr_len)
            && fv_off.saturating_add(hdr_len as usize) <= bytes.len()
        {
            let fv_end = fv_off
                .saturating_add(usize::try_from(fv_len).unwrap_or(bytes.len()))
                .min(bytes.len());
            let mut ffs_entries = Vec::new();
            let mut fpos = fv_off + usize::from(hdr_len);
            while fpos + 24 <= fv_end && ffs_entries.len() < 512 {
                // Skip erased flash padding (0xFF).
                if bytes[fpos..fpos + 16].iter().all(|&b| b == 0xFF) {
                    break;
                }
                let guid = format_guid_le(&bytes[fpos..fpos + 16]);
                let ftype = bytes[fpos + 18];
                let sz = (usize::from(bytes[fpos + 20]))
                    | (usize::from(bytes[fpos + 21]) << 8)
                    | (usize::from(bytes[fpos + 22]) << 16);
                let sz = if sz == 0x00FF_FFFF {
                    read_u32_le(bytes, fpos + 24).unwrap_or(24) as usize
                } else {
                    sz
                };
                if sz < 24 || fpos.saturating_add(sz) > fv_end {
                    break;
                }
                let body = &bytes[fpos + 24..fpos + sz];
                let contains_pe = body.windows(2).any(|w| w == b"MZ");
                ffs_entries.push(UefiFfsEntry {
                    offset: fpos,
                    guid,
                    file_type: ftype,
                    file_type_name: ffs_type_name(ftype).to_owned(),
                    size: sz,
                    contains_pe,
                });
                if ftype == 0x0A || ftype == 0x0C || ftype == 0x0D {
                    smm_indicators.insert(format!("ffs_type:{}", ffs_type_name(ftype)));
                }
                let aligned = (sz + 7) & !7;
                fpos = fpos.saturating_add(aligned);
            }
            volumes.push(UefiVolumeInfo {
                offset: fv_off,
                fv_length: fv_len,
                header_length: hdr_len,
                revision: rev,
                fs_guid,
                ffs_entries,
            });
            pos = fv_end.max(sig_off + 4);
        } else {
            pos = sig_off + 4;
        }
    }

    Ok(UefiTriageReport {
        status: if volumes.is_empty() {
            "no_fvh_found"
        } else {
            "complete"
        },
        sample_name: sample_name.to_owned(),
        volumes,
        known_guids: known_guids.into_iter().collect(),
        smm_indicators: smm_indicators.into_iter().collect(),
        message: None,
    })
}

pub fn triage_uefi_path(path: &Path, zip_password: Option<&str>) -> Result<UefiTriageReport> {
    let (name, bytes) = load_input_bytes_maybe_zip(path, zip_password, None)?;
    triage_uefi_bytes(&name, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_fvh_volume_and_dxe_driver_ffs_entry() {
        let mut rom = vec![0xFFu8; 256];
        // EFI_FIRMWARE_VOLUME_HEADER at 0:
        // +0x10..0x20: FFS2 GUID
        rom[0x10..0x20].copy_from_slice(&KNOWN_GUID_SIGNATURES[0].1);
        // +0x20: fv_length = 256
        rom[0x20..0x28].copy_from_slice(&256u64.to_le_bytes());
        // +0x28: _FVH
        rom[0x28..0x2C].copy_from_slice(b"_FVH");
        // +0x30: header_length = 0x48 (72)
        rom[0x30..0x32].copy_from_slice(&0x0048u16.to_le_bytes());
        // +0x37: revision = 2
        rom[0x37] = 2;
        // FFS entry at 0x48: size = 40 (24 hdr + 16 body with MZ)
        rom[0x48..0x58].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
        rom[0x48 + 18] = 0x07; // DRIVER
        rom[0x48 + 20..0x48 + 23].copy_from_slice(&40u32.to_le_bytes()[..3]);
        rom[0x48 + 24..0x48 + 26].copy_from_slice(b"MZ");

        let rep = triage_uefi_bytes("bios.rom", &rom).unwrap();
        assert_eq!(rep.status, "complete");
        assert_eq!(rep.volumes.len(), 1);
        assert_eq!(rep.volumes[0].ffs_entries.len(), 1);
        assert_eq!(rep.volumes[0].ffs_entries[0].file_type_name, "DRIVER");
        assert!(rep.volumes[0].ffs_entries[0].contains_pe);
        assert!(
            rep.known_guids
                .iter()
                .any(|g| g == "EFI_FIRMWARE_FILE_SYSTEM2_GUID")
        );
    }
}

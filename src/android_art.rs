//! Android Runtime (`ART`) container DEX extractor: `VDEX` (`v006..=v027`),
//! `ODEX` (`dey\n036\0`), and `OAT` (`oat\n` / ELF `oatdata`).
//!
//! Slices embedded verified `dex\n035..039` payloads so `dalvik_java::decompile_dex_or_apk_path`
//! can decompile pre-compiled system/app ART images directly.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls. Bounded allocations.

use anyhow::{Result, bail};

use crate::dex;

const MAX_EXTRACTED_DEXES: usize = 32;
const MAX_ART_DEX_BYTES: usize = 64 * 1024 * 1024;

fn scan_embedded_dex_streams(bytes: &[u8], label_prefix: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 0x70 <= bytes.len() && out.len() < MAX_EXTRACTED_DEXES {
        let Some(rel) = bytes[pos..].windows(4).position(|w| w == b"dex\n") else {
            break;
        };
        let off = pos + rel;
        if off + 0x70 > bytes.len() {
            break;
        }
        let ver_slice = &bytes[off + 4..off + 8];
        let valid_ver = ver_slice[3] == 0 && ver_slice[0..3].iter().all(u8::is_ascii_digit);
        if valid_ver {
            let file_size = u32::from_le_bytes([
                bytes[off + 32],
                bytes[off + 33],
                bytes[off + 34],
                bytes[off + 35],
            ]) as usize;
            if file_size >= 0x70
                && file_size <= MAX_ART_DEX_BYTES
                && off.checked_add(file_size).is_some_and(|e| e <= bytes.len())
            {
                let candidate = &bytes[off..off + file_size];
                if dex::recognizes(candidate) {
                    let idx = out.len() + 1;
                    let name = if idx == 1 {
                        format!("{label_prefix}!classes.dex")
                    } else {
                        format!("{label_prefix}!classes{idx}.dex")
                    };
                    out.push((name, candidate.to_vec()));
                    pos = off + file_size;
                    continue;
                }
            }
        }
        pos = off + 4;
    }
    out
}

/// Extract embedded `dex\n` images from `VDEX`, `ODEX` (`dey\n`), or `OAT` (`oat\n` / ELF).
pub fn extract_dex_from_art_bytes(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    if bytes.starts_with(b"vdex") {
        let res = scan_embedded_dex_streams(bytes, "vdex");
        if res.is_empty() {
            bail!("VDEX container contains no intact embedded DEX files");
        }
        return Ok(res);
    }
    if bytes.starts_with(b"dey\n") {
        if bytes.len() >= 16 {
            let dex_off = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            let dex_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
            if dex_off >= 16
                && dex_len >= 0x70
                && dex_len <= MAX_ART_DEX_BYTES
                && dex_off
                    .checked_add(dex_len)
                    .is_some_and(|e| e <= bytes.len())
                && dex::recognizes(&bytes[dex_off..dex_off + dex_len])
            {
                return Ok(vec![(
                    "odex!classes.dex".to_owned(),
                    bytes[dex_off..dex_off + dex_len].to_vec(),
                )]);
            }
        }
        let res = scan_embedded_dex_streams(bytes, "odex");
        if !res.is_empty() {
            return Ok(res);
        }
        bail!("ODEX container contains no valid embedded DEX");
    }
    if bytes.starts_with(b"oat\n")
        || (bytes.starts_with(b"\x7fELF") && bytes.windows(4).any(|w| w == b"oat\n"))
    {
        let res = scan_embedded_dex_streams(bytes, "oat");
        if !res.is_empty() {
            return Ok(res);
        }
        bail!("OAT container contains no valid embedded DEX");
    }
    bail!("input is not a VDEX, ODEX, or OAT ART container")
}

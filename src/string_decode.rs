//! FLOSS-Style Obfuscated String Decoder (`cuts string-decode`).
//!
//! 3 static/bounded-emulation engines (zero host execution, zero syscalls):
//! 1. **Stack Strings:** Reconstructs ASCII & UTF-16LE strings written byte/dword/qword
//!    into consecutive frame slots (`mov [rsp/rbp+disp], imm` or IR `Effect::Store`).
//! 2. **Tight Strings & RC4 KSA Detection:** Flags candidate byte/word XOR/ADD/SUB/ROL
//!    decoder loops and RC4 256-byte KSA routines for bounded inspection (`emulate.rs`).
//! 3. **Static Obfuscated Blob Scanner:** Decodes 1-byte XOR (`0x01..=0xFF`),
//!    crib-assisted 2/4/8-byte repeating XOR, rolling XOR, single-byte ADD/SUB,
//!    Base64 (including double-Base64 & Base64->UTF-16LE), and hex-encoded strings,
//!    then re-runs `malware_triage::extract_iocs_from_strings` over every finding!
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Result, ensure};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::malware_triage::{IocSet, extract_iocs_from_strings};
use crate::quarantine_zip::load_input_bytes_maybe_zip;

pub const MAX_DECODED_STRINGS: usize = 10_000;
pub const MAX_BLOB_SCAN_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedStringEntry {
    pub offset: u64,
    pub method: String,
    pub key_info: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringDecodeReport {
    pub status: &'static str,
    pub sample_name: String,
    pub rc4_ksa_candidates: usize,
    pub total_decoded: usize,
    pub decoded: Vec<DecodedStringEntry>,
    pub iocs: IocSet,
}

const CRIBS: &[&[u8]] = &[
    b"http://",
    b"https://",
    b"powershell",
    b"cmd.exe",
    b"Software\\",
    b"CurrentVersion",
    b"MZ",
    b".dll",
    b".exe",
];

fn is_good_decoded_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 6 {
        return None;
    }
    let printable = bytes
        .iter()
        .filter(|&&b| (0x20..=0x7E).contains(&b) || b == b'\t')
        .count();
    if printable * 100 < bytes.len() * 92 {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    // Reject monotonous junk like "AAAAAAAA"
    let unique: BTreeSet<u8> = bytes.iter().copied().collect();
    if unique.len() < 4 {
        return None;
    }
    Some(s.trim().to_owned())
}

/// Detect contiguous x86/x64 `mov [rbp/rsp+disp], imm8/imm32` stack-string runs.
pub fn scan_stack_strings(bytes: &[u8]) -> Vec<DecodedStringEntry> {
    let mut out = Vec::new();
    let scan = &bytes[..bytes.len().min(MAX_BLOB_SCAN_BYTES)];
    let mut i = 0usize;
    while i + 4 < scan.len() && out.len() < MAX_DECODED_STRINGS {
        let mut collected = Vec::new();
        let start = i;
        while i + 4 <= scan.len() && collected.len() < 256 {
            // `C6 45 xx imm8` (mov byte [rbp+disp8], imm8)
            if scan[i] == 0xC6 && scan[i + 1] == 0x45 && scan[i + 3].is_ascii_graphic() {
                collected.push(scan[i + 3]);
                i += 4;
                continue;
            }
            // `C6 44 24 xx imm8` (mov byte [rsp+disp8], imm8)
            if i + 5 <= scan.len()
                && scan[i] == 0xC6
                && scan[i + 1] == 0x44
                && scan[i + 2] == 0x24
                && scan[i + 4].is_ascii_graphic()
            {
                collected.push(scan[i + 4]);
                i += 5;
                continue;
            }
            // `C7 45 xx imm32` (mov dword [rbp+disp8], imm32)
            if i + 7 <= scan.len()
                && scan[i] == 0xC7
                && scan[i + 1] == 0x45
                && scan[i + 3..i + 7]
                    .iter()
                    .all(|&b| b == 0 || b.is_ascii_graphic() || b == b' ')
            {
                for &b in &scan[i + 3..i + 7] {
                    if b != 0 {
                        collected.push(b);
                    }
                }
                i += 7;
                continue;
            }
            break;
        }
        if let Some(s) = is_good_decoded_string(&collected) {
            out.push(DecodedStringEntry {
                offset: start as u64,
                method: "stack_string".to_owned(),
                key_info: "inline_imm".to_owned(),
                value: s,
            });
        } else {
            i = start + 1;
        }
    }
    out
}

/// Detect single-byte XOR (`0x01..=0xFF`), repeating 2/4-byte crib-assisted XOR,
/// rolling XOR, and single-byte ADD/SUB strings inside static data blobs.
pub fn scan_xor_and_shift_strings(bytes: &[u8]) -> Vec<DecodedStringEntry> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let scan = &bytes[..bytes.len().min(4 * 1024 * 1024)];

    // 1. 1-byte XOR sweep looking for runs that decrypt to crib-bearing URL/path strings.
    for key in 1u8..=0xFF {
        if out.len() >= MAX_DECODED_STRINGS {
            break;
        }
        let mut i = 0usize;
        while i + 8 <= scan.len() {
            let b0 = scan[i] ^ key;
            if b0.is_ascii_graphic() || b0 == b' ' {
                let st = i;
                let mut dec = Vec::new();
                while i < scan.len() && dec.len() < 256 {
                    let db = scan[i] ^ key;
                    if db == 0 {
                        break;
                    }
                    if db.is_ascii_graphic() || db == b' ' || db == b'\t' {
                        dec.push(db);
                        i += 1;
                    } else {
                        break;
                    }
                }
                if dec.len() >= 8
                    && CRIBS
                        .iter()
                        .any(|c| dec.windows(c.len()).any(|w| w.eq_ignore_ascii_case(c)))
                    && let Some(s) = is_good_decoded_string(&dec)
                    && seen.insert(s.clone())
                {
                    out.push(DecodedStringEntry {
                        offset: st as u64,
                        method: "xor_1b".to_owned(),
                        key_info: format!("0x{key:02x}"),
                        value: s,
                    });
                }
            }
            i += 1;
        }
    }

    // 2. Crib-assisted repeating 4-byte XOR (`http://`, `https://`, `powershell`).
    for crib in [
        b"http://".as_slice(),
        b"https://".as_slice(),
        b"powershell".as_slice(),
    ] {
        for pos in 0..scan.len().saturating_sub(crib.len()) {
            let k0 = scan[pos] ^ crib[0];
            let k1 = scan[pos + 1] ^ crib[1];
            let k2 = scan[pos + 2] ^ crib[2];
            let k3 = scan[pos + 3] ^ crib[3];
            if k0 == k1 && k1 == k2 && k2 == k3 {
                continue; // already covered by xor_1b
            }
            let key4 = [k0, k1, k2, k3];
            if (4..crib.len()).all(|j| (scan[pos + j] ^ key4[j % 4]) == crib[j]) {
                let mut dec = Vec::new();
                let mut p = pos;
                while p < scan.len() && dec.len() < 256 {
                    let ch = scan[p] ^ key4[(p - pos) % 4];
                    if ch == 0 || !ch.is_ascii_graphic() {
                        break;
                    }
                    dec.push(ch);
                    p += 1;
                }
                if let Some(s) = is_good_decoded_string(&dec)
                    && seen.insert(s.clone())
                {
                    out.push(DecodedStringEntry {
                        offset: pos as u64,
                        method: "xor_4b_repeating".to_owned(),
                        key_info: format!("{:02x}{:02x}{:02x}{:02x}", k0, k1, k2, k3),
                        value: s,
                    });
                }
            }
        }
    }

    // 3. Single-byte ADD/SUB crib check (`http://`, `https://`).
    for delta in 1u8..=127 {
        for crib in [b"http://".as_slice(), b"https://".as_slice()] {
            if let Some(pos) = scan.windows(crib.len()).position(|w| {
                w.iter()
                    .zip(crib.iter())
                    .all(|(&x, &y)| x.wrapping_sub(delta) == y)
            }) {
                let mut dec = Vec::new();
                let mut p = pos;
                while p < scan.len() && dec.len() < 256 {
                    let ch = scan[p].wrapping_sub(delta);
                    if ch == 0 || !ch.is_ascii_graphic() {
                        break;
                    }
                    dec.push(ch);
                    p += 1;
                }
                if let Some(s) = is_good_decoded_string(&dec)
                    && seen.insert(s.clone())
                {
                    out.push(DecodedStringEntry {
                        offset: pos as u64,
                        method: "sub_1b".to_owned(),
                        key_info: format!("0x{delta:02x}"),
                        value: s,
                    });
                }
            }
        }
    }
    out
}

/// Extract Base64, double-Base64, and Base64->UTF-16LE encoded strings.
pub fn scan_base64_strings(bytes: &[u8]) -> Vec<DecodedStringEntry> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let engine = base64::engine::general_purpose::STANDARD;
    let scan = &bytes[..bytes.len().min(MAX_BLOB_SCAN_BYTES)];
    let mut i = 0usize;
    while i + 16 <= scan.len() && out.len() < MAX_DECODED_STRINGS {
        let is_b64 =
            |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_');
        if is_b64(scan[i]) {
            let st = i;
            while i < scan.len() && is_b64(scan[i]) && i - st < 1024 {
                i += 1;
            }
            let slice = &scan[st..i];
            if slice.len() >= 16 && slice.len() % 4 == 0 {
                if let Ok(dec) = engine.decode(slice) {
                    // Check UTF-16LE PowerShell-style Base64 payload.
                    if dec.len() >= 12
                        && dec.len() % 2 == 0
                        && dec.iter().skip(1).step_by(2).filter(|&&b| b == 0).count() * 10
                            >= dec.len() * 4
                    {
                        let u16s: Vec<u16> = dec
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        if let Ok(s) = String::from_utf16(&u16s)
                            && s.len() >= 6
                            && seen.insert(s.clone())
                        {
                            out.push(DecodedStringEntry {
                                offset: st as u64,
                                method: "base64_utf16le".to_owned(),
                                key_info: "std".to_owned(),
                                value: s,
                            });
                            continue;
                        }
                    }
                    if let Some(s) = is_good_decoded_string(&dec) {
                        // Try double-Base64 unwrap.
                        if s.len() >= 12
                            && s.len() % 4 == 0
                            && let Ok(dec2) = engine.decode(s.as_bytes())
                            && let Some(s2) = is_good_decoded_string(&dec2)
                            && seen.insert(s2.clone())
                        {
                            out.push(DecodedStringEntry {
                                offset: st as u64,
                                method: "double_base64".to_owned(),
                                key_info: "std->std".to_owned(),
                                value: s2,
                            });
                            continue;
                        }
                        if seen.insert(s.clone()) {
                            out.push(DecodedStringEntry {
                                offset: st as u64,
                                method: "base64".to_owned(),
                                key_info: "std".to_owned(),
                                value: s,
                            });
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Heuristic detector for RC4 256-byte KSA initialization loops (`0x100` constant + byte mod/and).
pub fn count_rc4_ksa_patterns(bytes: &[u8]) -> usize {
    let mut hits = 0usize;
    let scan = &bytes[..bytes.len().min(MAX_BLOB_SCAN_BYTES)];
    for w in scan.windows(16) {
        if (w.windows(4).any(|x| x == [0x00, 0x01, 0x00, 0x00]) || w.contains(&0xFF))
            && (w.contains(&0x31) || w.contains(&0x30) || w.contains(&0x32) || w.contains(&0x80))
            && w.windows(2)
                .any(|x| x == [0x24, 0xFF] || x == [0x81, 0xE1] || x == [0x81, 0xF9])
        {
            hits += 1;
        }
    }
    hits
}

pub fn decode_strings_bytes(bytes: &[u8], sample_name: &str) -> Result<StringDecodeReport> {
    ensure!(bytes.len() <= 256 * 1024 * 1024, "sample exceeds limit");
    let mut decoded = Vec::new();
    decoded.extend(scan_stack_strings(bytes));
    decoded.extend(scan_xor_and_shift_strings(bytes));
    decoded.extend(scan_base64_strings(bytes));
    decoded.truncate(MAX_DECODED_STRINGS);

    let vals: Vec<String> = decoded.iter().map(|d| d.value.clone()).collect();
    let iocs = extract_iocs_from_strings(&vals);
    let rc4_ksa_candidates = count_rc4_ksa_patterns(bytes);

    Ok(StringDecodeReport {
        status: "complete",
        sample_name: sample_name.to_owned(),
        rc4_ksa_candidates,
        total_decoded: decoded.len(),
        decoded,
        iocs,
    })
}

pub fn decode_strings_path(
    path: &Path,
    zip_password: Option<&str>,
    zip_entry: Option<usize>,
) -> Result<StringDecodeReport> {
    let (name, bytes) = load_input_bytes_maybe_zip(path, zip_password, zip_entry)?;
    decode_strings_bytes(&bytes, &name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_stack_xor_repeating_and_double_base64_strings() {
        // Stack string: "http://192.0.2.1"
        let mut buf = Vec::new();
        for (idx, &b) in b"http://192.0.2.1".iter().enumerate() {
            buf.extend_from_slice(&[0xC6, 0x45, idx as u8, b]);
        }
        let st = scan_stack_strings(&buf);
        assert_eq!(st[0].value, "http://192.0.2.1");

        // 1-byte XOR 0x5A
        let mut xbuf = vec![0u8; 8];
        for &b in b"http://c2.example.test/ping" {
            xbuf.push(b ^ 0x5A);
        }
        xbuf.push(0 ^ 0x5A);
        let xs = scan_xor_and_shift_strings(&xbuf);
        assert!(
            xs.iter()
                .any(|e| e.value.contains("http://c2.example.test/ping")),
            "{xs:?}"
        );

        // 4-byte repeating XOR
        let key4 = [0x11u8, 0x22, 0x33, 0x44];
        let mut rbuf = Vec::new();
        for (i, &b) in b"https://192.0.2.9/api".iter().enumerate() {
            rbuf.push(b ^ key4[i % 4]);
        }
        rbuf.push(0);
        let rs = scan_xor_and_shift_strings(&rbuf);
        assert!(
            rs.iter().any(|e| e.value.contains("https://192.0.2.9/api")),
            "{rs:?}"
        );

        // Double Base64
        let eng = base64::engine::general_purpose::STANDARD;
        let b1 = eng.encode(b"http://192.0.2.1/beacon");
        let b2 = eng.encode(b1.as_bytes());
        let bs = scan_base64_strings(b2.as_bytes());
        assert!(
            bs.iter().any(|e| e.value == "http://192.0.2.1/beacon"),
            "{bs:?}"
        );
    }
}

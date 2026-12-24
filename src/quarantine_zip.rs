//! In-memory Quarantine ZIP reader (`--zip-password <PWD>`).
//!
//! Decrypts password-protected malware sample archives directly into bounded RAM
//! buffers (**zero disk drop** — never writes live payloads to temp files or disk):
//! - Unencrypted Stored / Deflate `.zip` entries
//! - PKWARE Traditional `ZipCrypto` (3x CRC32 key schedule + 12-byte header check)
//! - WinZip `AE-1` / `AE-2` (`0x9901` extra field: `AES-128`/`AES-192`/`AES-256`
//!   via pure-Rust `PBKDF2-HMAC-SHA1`, constant-time `HMAC-SHA1-80` ciphertext auth,
//!   and little-endian 1-based counter `AES-CTR` + `flate2` raw Deflate)
//!
//! Enforces strict anti-zip-bomb bounds (`DEFAULT_MAX_ZIP_ENTRY_BYTES = 256 MiB`,
//! `DEFAULT_MAX_COMPRESSION_RATIO = 100`) and rejects path traversal (`..`, symlinks).
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use aes::{Aes128, Aes192, Aes256};
use anyhow::{Context, Result, bail, ensure};
use ctr::cipher::{KeyIvInit, StreamCipher};
use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const DEFAULT_MAX_ZIP_ENTRY_BYTES: u64 = 256 << 20; // 256 MiB
pub const DEFAULT_MAX_COMPRESSION_RATIO: u64 = 100;

type Aes128Ctr128LE = ctr::Ctr128LE<Aes128>;
type Aes192Ctr128LE = ctr::Ctr128LE<Aes192>;
type Aes256Ctr128LE = ctr::Ctr128LE<Aes256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantinedEntry {
    pub archive_sha256: String,
    pub entry_name: String,
    pub entry_sha256: String,
    pub encryption: &'static str,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    #[serde(skip_serializing)]
    pub bytes: Vec<u8>,
}

// ============================================================================
// Pure-Rust RFC 3174 SHA-1, RFC 2104 HMAC-SHA1, RFC 2898 PBKDF2-HMAC-SHA1, CRC32
// (shared across `quarantine_zip`, `malware_triage`, and `stix2_export`)
// ============================================================================

pub(crate) fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.chunks_exact(64) {
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            *slot = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, &v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub(crate) fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut kblk = [0u8; 64];
    if key.len() > 64 {
        let kh = sha1_digest(key);
        kblk[..20].copy_from_slice(&kh);
    } else {
        kblk[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Vec::with_capacity(64 + msg.len());
    let mut opad = Vec::with_capacity(84);
    for &b in &kblk {
        ipad.push(b ^ 0x36);
        opad.push(b ^ 0x5C);
    }
    ipad.extend_from_slice(msg);
    let inner = sha1_digest(&ipad);
    opad.extend_from_slice(&inner);
    sha1_digest(&opad)
}

pub(crate) fn pbkdf2_hmac_sha1(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    out_len: usize,
) -> Vec<u8> {
    let mut dk = Vec::with_capacity(out_len);
    let blocks = out_len.div_ceil(20);
    for b_idx in 1..=(blocks as u32) {
        let mut init = Vec::with_capacity(salt.len() + 4);
        init.extend_from_slice(salt);
        init.extend_from_slice(&b_idx.to_be_bytes());
        let mut u = hmac_sha1(password, &init);
        let mut t = u;
        for _ in 1..rounds {
            u = hmac_sha1(password, &u);
            for (ti, &ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= ui;
            }
        }
        let take = (out_len - dk.len()).min(20);
        dk.extend_from_slice(&t[..take]);
    }
    dk
}

fn crc32_byte(crc: u32, byte: u8) -> u32 {
    let mut c = crc ^ u32::from(byte);
    for _ in 0..8 {
        c = if (c & 1) != 0 {
            (c >> 1) ^ 0xEDB8_8320
        } else {
            c >> 1
        };
    }
    c
}

pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = crc32_byte(c, b);
    }
    !c
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn validate_entry_name(name: &str) -> Result<()> {
    ensure!(!name.is_empty(), "empty zip entry name");
    ensure!(
        !name.starts_with('/') && !name.starts_with('\\'),
        "absolute zip entry path rejected: {name}"
    );
    ensure!(
        !name.contains("..") && !name.contains(':'),
        "unsafe zip entry path rejected: {name}"
    );
    Ok(())
}

// ============================================================================
// Traditional PKWARE ZipCrypto Decryptor
// ============================================================================

struct ZipCryptoState {
    keys: [u32; 3],
}

impl ZipCryptoState {
    fn new(password: &[u8]) -> Self {
        let mut s = Self {
            keys: [0x1234_5678, 0x2345_6789, 0x3456_7890],
        };
        for &b in password {
            s.update(b);
        }
        s
    }

    fn update(&mut self, byte: u8) {
        self.keys[0] = crc32_byte(self.keys[0], byte);
        self.keys[1] = self.keys[1].wrapping_add(self.keys[0] & 0xFF);
        self.keys[1] = self.keys[1].wrapping_mul(134_775_813).wrapping_add(1);
        self.keys[2] = crc32_byte(self.keys[2], (self.keys[1] >> 24) as u8);
    }

    fn decrypt_byte(&mut self, cipher: u8) -> u8 {
        let temp = (self.keys[2] | 2) & 0xFFFF;
        let k = ((temp.wrapping_mul(temp ^ 1)) >> 8) as u8;
        let plain = cipher ^ k;
        self.update(plain);
        plain
    }

    fn decrypt_slice(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            *b = self.decrypt_byte(*b);
        }
    }
}

fn decrypt_zipcrypto(
    raw: &[u8],
    password: &[u8],
    crc32: u32,
    mod_time: u16,
    has_data_desc: bool,
) -> Result<Vec<u8>> {
    ensure!(raw.len() >= 12, "truncated ZipCrypto header");
    let mut state = ZipCryptoState::new(password);
    let mut hdr = [0u8; 12];
    hdr.copy_from_slice(&raw[..12]);
    state.decrypt_slice(&mut hdr);
    let expected = if has_data_desc {
        (mod_time >> 8) as u8
    } else {
        (crc32 >> 24) as u8
    };
    ensure!(
        hdr[11] == expected,
        "invalid zip password (ZipCrypto header check failed)"
    );
    let mut body = raw[12..].to_vec();
    state.decrypt_slice(&mut body);
    Ok(body)
}

// ============================================================================
// WinZip AE-1 / AE-2 (AES-128 / AES-192 / AES-256 CTR + HMAC-SHA1-80)
// ============================================================================

fn decrypt_winzip_aes(raw: &[u8], password: &[u8], aes_strength: u8) -> Result<Vec<u8>> {
    let (key_len, salt_len) = match aes_strength {
        1 => (16usize, 8usize),  // AES-128
        2 => (24usize, 12usize), // AES-192
        3 => (32usize, 16usize), // AES-256
        other => bail!("unsupported WinZip AES strength {other}"),
    };
    let overhead = salt_len + 2 + 10;
    ensure!(raw.len() >= overhead, "truncated WinZip AES payload");
    let salt = &raw[..salt_len];
    let pw_verify = &raw[salt_len..salt_len + 2];
    let ct_end = raw.len() - 10;
    let ciphertext = &raw[salt_len + 2..ct_end];
    let mac_tag = &raw[ct_end..];

    let derived = pbkdf2_hmac_sha1(password, salt, 1000, key_len * 2 + 2);
    let enc_key = &derived[..key_len];
    let mac_key = &derived[key_len..key_len * 2];
    let derived_pwv = &derived[key_len * 2..key_len * 2 + 2];
    ensure!(
        constant_time_eq(pw_verify, derived_pwv),
        "invalid zip password (WinZip AES verification failed)"
    );
    let computed = hmac_sha1(mac_key, ciphertext);
    ensure!(
        constant_time_eq(&computed[..10], mac_tag),
        "WinZip AES HMAC-SHA1-80 authentication tag mismatch"
    );

    let mut plain = ciphertext.to_vec();
    let mut iv = [0u8; 16];
    iv[0] = 1; // WinZip AES-CTR starts at little-endian counter = 1
    match key_len {
        16 => {
            let mut cipher = Aes128Ctr128LE::new(enc_key.into(), &iv.into());
            cipher.apply_keystream(&mut plain);
        }
        24 => {
            let mut cipher = Aes192Ctr128LE::new(enc_key.into(), &iv.into());
            cipher.apply_keystream(&mut plain);
        }
        32 => {
            let mut cipher = Aes256Ctr128LE::new(enc_key.into(), &iv.into());
            cipher.apply_keystream(&mut plain);
        }
        _ => unreachable!(),
    }
    Ok(plain)
}

fn inflate_bounded(
    data: &[u8],
    method: u16,
    max_bytes: u64,
    compressed_size: u64,
    max_ratio: u64,
) -> Result<Vec<u8>> {
    match method {
        0 => {
            ensure!(
                (data.len() as u64) <= max_bytes,
                "zip entry exceeds max byte limit"
            );
            Ok(data.to_vec())
        }
        8 => {
            let mut out = Vec::new();
            let mut dec = DeflateDecoder::new(data).take(max_bytes.saturating_add(1));
            dec.read_to_end(&mut out)
                .context("failed to inflate zip Deflate stream")?;
            ensure!(
                (out.len() as u64) <= max_bytes,
                "zip entry exceeds max byte limit"
            );
            if compressed_size > 0
                && (out.len() as u64) > compressed_size.saturating_mul(max_ratio)
                && (out.len() as u64) > 65_536
            {
                bail!(
                    "zip bomb rejected: compression ratio exceeds {max_ratio}:1 ({} bytes from {compressed_size})",
                    out.len()
                );
            }
            Ok(out)
        }
        other => bail!("unsupported zip compression method {other}"),
    }
}

fn u16le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

pub fn has_zip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && matches!(&bytes[..4], b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x07\x08")
}

/// Read and decrypt a single ZIP entry directly in RAM from raw archive bytes.
pub fn read_zip_entry_bytes(
    archive_bytes: &[u8],
    password: Option<&str>,
    entry_index: Option<usize>,
    max_bytes: u64,
    max_ratio: u64,
) -> Result<QuarantinedEntry> {
    let archive_sha256 = sha256_hex(archive_bytes);
    // Find EOCD (`PK\x05\x06`) in the trailing 64 KiB + 22 bytes.
    let tail_start = archive_bytes.len().saturating_sub(65_557);
    let eocd_rel = archive_bytes[tail_start..]
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .ok_or_else(|| anyhow::anyhow!("ZIP End of Central Directory not found"))?;
    let eocd = tail_start + eocd_rel;
    let total_entries = usize::from(u16le(archive_bytes, eocd + 10).unwrap_or(0));
    let cd_offset = u32le(archive_bytes, eocd + 16).unwrap_or(0) as usize;
    ensure!(total_entries > 0, "ZIP archive contains no entries");

    let mut pos = cd_offset;
    let mut chosen = None;
    let mut file_idx = 0usize;
    for _ in 0..total_entries.min(65_535) {
        if archive_bytes.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            break;
        }
        let gp_flag = u16le(archive_bytes, pos + 8).unwrap_or(0);
        let method = u16le(archive_bytes, pos + 10).unwrap_or(0);
        let mod_time = u16le(archive_bytes, pos + 12).unwrap_or(0);
        let crc32 = u32le(archive_bytes, pos + 16).unwrap_or(0);
        let mut comp_sz = u64::from(u32le(archive_bytes, pos + 20).unwrap_or(0));
        let mut uncomp_sz = u64::from(u32le(archive_bytes, pos + 24).unwrap_or(0));
        let name_len = usize::from(u16le(archive_bytes, pos + 28).unwrap_or(0));
        let extra_len = usize::from(u16le(archive_bytes, pos + 30).unwrap_or(0));
        let comment_len = usize::from(u16le(archive_bytes, pos + 32).unwrap_or(0));
        let ext_attr = u32le(archive_bytes, pos + 38).unwrap_or(0);
        let lfh_off = u32le(archive_bytes, pos + 42).unwrap_or(0) as usize;
        let name_start = pos + 46;
        let Some(name_end) = name_start.checked_add(name_len) else {
            break;
        };
        let Some(extra_end) = name_end.checked_add(extra_len) else {
            break;
        };
        let Some(next_cd) = extra_end.checked_add(comment_len) else {
            break;
        };
        if next_cd > archive_bytes.len() {
            break;
        }
        let name = String::from_utf8_lossy(&archive_bytes[name_start..name_end]).into_owned();
        let extra = &archive_bytes[name_end..extra_end];
        pos = next_cd;

        // Skip directories and symlinks.
        let unix_mode = (ext_attr >> 16) & 0o170000;
        if name.ends_with('/') || unix_mode == 0o120000 {
            continue;
        }
        validate_entry_name(&name)?;

        // Parse WinZip AE extra field (0x9901) and ZIP64 (0x0001).
        let mut aes_info: Option<(u16, u8, u16)> = None; // (ae_ver, strength, real_method)
        let mut ep = 0usize;
        while ep + 4 <= extra.len() {
            let id = u16le(extra, ep).unwrap_or(0);
            let sz = usize::from(u16le(extra, ep + 2).unwrap_or(0));
            ep += 4;
            if ep + sz > extra.len() {
                break;
            }
            let ed = &extra[ep..ep + sz];
            if id == 0x9901 && sz >= 7 {
                let ae_ver = u16le(ed, 0).unwrap_or(1);
                let strength = ed[4];
                let real_m = u16le(ed, 5).unwrap_or(0);
                aes_info = Some((ae_ver, strength, real_m));
            } else if id == 0x0001 && sz >= 16 {
                if uncomp_sz == 0xFFFF_FFFF {
                    uncomp_sz = u64le(ed, 0).unwrap_or(uncomp_sz);
                }
                if comp_sz == 0xFFFF_FFFF {
                    comp_sz = u64le(ed, 8).unwrap_or(comp_sz);
                }
            }
            ep += sz;
        }

        let is_target = match entry_index {
            Some(want) => file_idx == want,
            None => true,
        };
        if is_target {
            chosen = Some((
                name, gp_flag, method, mod_time, crc32, comp_sz, uncomp_sz, lfh_off, aes_info,
            ));
            break;
        }
        file_idx += 1;
    }

    let (entry_name, gp_flag, method, mod_time, crc32, comp_sz, uncomp_sz, lfh_off, aes_info) =
        chosen.ok_or_else(|| anyhow::anyhow!("requested ZIP entry not found"))?;
    ensure!(
        uncomp_sz <= max_bytes,
        "zip entry declared size exceeds {max_bytes} bytes"
    );
    if comp_sz > 0 && uncomp_sz > comp_sz.saturating_mul(max_ratio) && uncomp_sz > 65_536 {
        bail!("zip bomb rejected: declared ratio exceeds {max_ratio}:1");
    }

    ensure!(
        archive_bytes.get(lfh_off..lfh_off + 4) == Some(b"PK\x03\x04"),
        "invalid ZIP local file header"
    );
    let l_name_len = usize::from(u16le(archive_bytes, lfh_off + 26).unwrap_or(0));
    let l_extra_len = usize::from(u16le(archive_bytes, lfh_off + 28).unwrap_or(0));
    let data_start = lfh_off
        .checked_add(30)
        .and_then(|v| v.checked_add(l_name_len))
        .and_then(|v| v.checked_add(l_extra_len))
        .ok_or_else(|| anyhow::anyhow!("local file header overflow"))?;
    let comp_usize = usize::try_from(comp_sz).context("compressed entry too large")?;
    let data_end = data_start
        .checked_add(comp_usize)
        .filter(|&e| e <= archive_bytes.len())
        .ok_or_else(|| anyhow::anyhow!("truncated ZIP entry payload"))?;
    let raw_payload = &archive_bytes[data_start..data_end];

    let encrypted = (gp_flag & 1) != 0 || aes_info.is_some();
    let (enc_label, plain_bytes) = if encrypted {
        let Some(pw) = password else {
            bail!(
                "encrypted_zip_requires_password: entry '{entry_name}' is encrypted; supply --zip-password"
            );
        };
        if let Some((ae_ver, strength, real_m)) = aes_info {
            let decrypted = decrypt_winzip_aes(raw_payload, pw.as_bytes(), strength)?;
            let inflated = inflate_bounded(&decrypted, real_m, max_bytes, comp_sz, max_ratio)?;
            if ae_ver == 1 && crc32 != 0 {
                ensure!(crc32_ieee(&inflated) == crc32, "WinZip AE-1 CRC32 mismatch");
            }
            let lbl = match strength {
                1 => "winzip_aes128",
                2 => "winzip_aes192",
                _ => "winzip_aes256",
            };
            (lbl, inflated)
        } else {
            let decrypted = decrypt_zipcrypto(
                raw_payload,
                pw.as_bytes(),
                crc32,
                mod_time,
                (gp_flag & 0x08) != 0,
            )?;
            let inflated = inflate_bounded(&decrypted, method, max_bytes, comp_sz, max_ratio)?;
            if crc32 != 0 {
                ensure!(crc32_ieee(&inflated) == crc32, "ZipCrypto CRC32 mismatch");
            }
            ("zipcrypto", inflated)
        }
    } else {
        let inflated = inflate_bounded(raw_payload, method, max_bytes, comp_sz, max_ratio)?;
        if crc32 != 0 {
            ensure!(crc32_ieee(&inflated) == crc32, "ZIP CRC32 mismatch");
        }
        ("none", inflated)
    };

    let entry_sha256 = sha256_hex(&plain_bytes);
    Ok(QuarantinedEntry {
        archive_sha256,
        entry_name,
        entry_sha256,
        encryption: enc_label,
        compressed_size: comp_sz,
        uncompressed_size: plain_bytes.len() as u64,
        bytes: plain_bytes,
    })
}

pub fn read_zip_entry_in_memory(
    zip_path: &Path,
    password: &str,
    entry_index: Option<usize>,
    max_bytes: u64,
    max_ratio: u64,
) -> Result<QuarantinedEntry> {
    let mut f = File::open(zip_path)?;
    let mut archive_bytes = Vec::new();
    f.by_ref()
        .take(max_bytes.saturating_add(16 << 20))
        .read_to_end(&mut archive_bytes)?;
    read_zip_entry_bytes(
        &archive_bytes,
        Some(password),
        entry_index,
        max_bytes,
        max_ratio,
    )
}

/// Shared loader for all DFIR commands: reads a raw file directly OR decrypts a
/// password-protected `.zip` entry strictly in RAM when `zip_password` is given or
/// the path is a `.zip` archive.
pub fn load_input_bytes_maybe_zip(
    path: &Path,
    zip_password: Option<&str>,
    zip_entry: Option<usize>,
) -> Result<(String, Vec<u8>)> {
    let raw = fs::read(path)?;
    if zip_password.is_some()
        || (path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
            && has_zip_magic(&raw))
    {
        let q = read_zip_entry_bytes(
            &raw,
            zip_password,
            zip_entry,
            DEFAULT_MAX_ZIP_ENTRY_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
        )?;
        Ok((q.entry_name, q.bytes))
    } else {
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "sample.bin".to_owned());
        Ok((name, raw))
    }
}

/// Write helper kept strictly internal for tests — production paths never drop payloads to disk.
#[allow(dead_code)]
fn _unused_io_marker(_: io::Error) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_single_zip(name: &str, payload: &[u8], encrypt_mode: &str, password: &str) -> Vec<u8> {
        let crc = crc32_ieee(payload);
        let (gp_flag, method, extra, body) = match encrypt_mode {
            "zipcrypto" => {
                let mut st = ZipCryptoState::new(password.as_bytes());
                let mut hdr = [
                    0x11,
                    0x22,
                    0x33,
                    0x44,
                    0x55,
                    0x66,
                    0x77,
                    0x88,
                    0x99,
                    0xAA,
                    0xBB,
                    (crc >> 24) as u8,
                ];
                let enc_byte = |s: &mut ZipCryptoState, plain: u8| -> u8 {
                    let temp = (s.keys[2] | 2) & 0xFFFF;
                    let k = ((temp.wrapping_mul(temp ^ 1)) >> 8) as u8;
                    s.update(plain);
                    plain ^ k
                };
                let mut out = Vec::new();
                for &b in &hdr {
                    out.push(enc_byte(&mut st, b));
                }
                for &b in payload {
                    out.push(enc_byte(&mut st, b));
                }
                let _ = &mut hdr;
                (0x0001u16, 0u16, Vec::new(), out)
            }
            "winzip_aes256" => {
                let salt = [0xA1u8; 16];
                let derived = pbkdf2_hmac_sha1(password.as_bytes(), &salt, 1000, 66);
                let enc_key = &derived[..32];
                let mac_key = &derived[32..64];
                let pwv = &derived[64..66];
                let mut ct = payload.to_vec();
                let mut iv = [0u8; 16];
                iv[0] = 1;
                let mut cipher = Aes256Ctr128LE::new(enc_key.into(), &iv.into());
                cipher.apply_keystream(&mut ct);
                let tag = hmac_sha1(mac_key, &ct);
                let mut out = Vec::new();
                out.extend_from_slice(&salt);
                out.extend_from_slice(pwv);
                out.extend_from_slice(&ct);
                out.extend_from_slice(&tag[..10]);
                let mut ex = vec![0x01, 0x99, 7, 0, 2, 0, b'A', b'E', 3, 0, 0];
                let _ = &mut ex;
                (0x0001u16, 99u16, ex, out)
            }
            _ => (0u16, 0u16, Vec::new(), payload.to_vec()),
        };

        let mut z = Vec::new();
        // LFH
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&gp_flag.to_le_bytes());
        z.extend_from_slice(&method.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes()); // time/date
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(body.len() as u32).to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        z.extend_from_slice(name.as_bytes());
        z.extend_from_slice(&extra);
        z.extend_from_slice(&body);
        let cd_off = z.len() as u32;
        // CDH
        z.extend_from_slice(b"PK\x01\x02");
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&gp_flag.to_le_bytes());
        z.extend_from_slice(&method.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(body.len() as u32).to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(name.as_bytes());
        z.extend_from_slice(&extra);
        let cd_sz = (z.len() as u32) - cd_off;
        // EOCD
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&cd_sz.to_le_bytes());
        z.extend_from_slice(&cd_off.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z
    }

    #[test]
    fn decrypts_zipcrypto_and_winzip_aes256_strictly_in_ram() {
        let msg = b"MZ harmless synthetic quarantine payload 192.0.2.1";
        let zc = build_single_zip("sample.bin", msg, "zipcrypto", "infected");
        let q1 = read_zip_entry_bytes(&zc, Some("infected"), None, 1024 * 1024, 100).unwrap();
        assert_eq!(q1.bytes, msg);
        assert_eq!(q1.encryption, "zipcrypto");
        assert!(read_zip_entry_bytes(&zc, Some("wrong"), None, 1024 * 1024, 100).is_err());

        let za = build_single_zip("sample.bin", msg, "winzip_aes256", "infected");
        let q2 = read_zip_entry_bytes(&za, Some("infected"), None, 1024 * 1024, 100).unwrap();
        assert_eq!(q2.bytes, msg);
        assert_eq!(q2.encryption, "winzip_aes256");
        assert!(
            read_zip_entry_bytes(&za, None, None, 1024 * 1024, 100)
                .unwrap_err()
                .to_string()
                .contains("encrypted_zip_requires_password")
        );
        assert!(
            sha1_digest(b"abc")
                == [
                    0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78,
                    0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
                ]
        );
    }
}

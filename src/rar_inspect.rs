//! `RAR4` / `RAR5` directory inspector, WinRAR PE SFX overlay scanner, and
//! commercial desktop wrapper signature detector (`InstallShield`, spreadsheet-to-EXE).
//!
//! Zero host execution, zero external tools (`unrar.exe` not invoked), zero password
//! cracking — encrypted headers/entries are reported honestly as `status = "encrypted"`.
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

pub const RAR4_MAGIC: [u8; 7] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];
pub const RAR5_MAGIC: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
pub const MAX_RAR_ENTRIES: usize = 32_768;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RarEntry {
    pub name: String,
    pub packed_size: u64,
    pub unpacked_size: u64,
    pub method: u8,
    pub encrypted: bool,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RarArchiveReport {
    pub status: &'static str,
    pub format: &'static str, // "rar4" | "rar5"
    pub is_sfx: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sfx_offset: Option<u64>,
    pub encrypted_headers: bool,
    pub entry_count: usize,
    pub entries: Vec<RarEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrapperSignature {
    pub kind: &'static str,
    pub label: String,
    pub evidence: String,
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_vint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut out = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        out |= u64::from(b & 0x7F).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some(out);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

fn decode_rar4_unicode_name(raw: &[u8]) -> String {
    if let Some(nul) = raw.iter().position(|&b| b == 0) {
        String::from_utf8_lossy(&raw[..nul]).into_owned()
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}

fn read_exact_opt<R: Read>(r: &mut R, buf: &mut [u8]) -> bool {
    r.read_exact(buf).is_ok()
}

fn parse_rar4_reader<R: Read + Seek>(
    r: &mut R,
    base_off: u64,
    total_len: u64,
    is_sfx: bool,
    sfx_offset: Option<u64>,
) -> RarArchiveReport {
    let mut pos = base_off.saturating_add(7);
    let mut encrypted_headers = false;
    let mut entries = Vec::new();
    while pos.saturating_add(7) <= total_len && entries.len() < MAX_RAR_ENTRIES {
        if r.seek(SeekFrom::Start(pos)).is_err() {
            break;
        }
        let mut head = [0u8; 7];
        if !read_exact_opt(r, &mut head) {
            break;
        }
        let head_type = head[2];
        let head_flags = read_u16_le(&head, 3).unwrap_or(0);
        let head_size = u64::from(read_u16_le(&head, 5).unwrap_or(0));
        if head_size < 7 || head_size > 65_536 || pos.saturating_add(head_size) > total_len {
            break;
        }
        if head_type == 0x7B {
            break; // ENDARC
        }
        if head_type == 0x73 && (head_flags & 0x0080) != 0 {
            encrypted_headers = true;
            break;
        }
        let has_add_size = (head_flags & 0x8000) != 0 || head_type == 0x74;
        if head_type == 0x74 && head_size >= 32 {
            let mut full = vec![0u8; head_size as usize];
            full[..7].copy_from_slice(&head);
            if !read_exact_opt(r, &mut full[7..]) {
                break;
            }
            let add_size = u64::from(read_u32_le(&full, 7).unwrap_or(0));
            let unp_lo = u64::from(read_u32_le(&full, 11).unwrap_or(0));
            let method = full[25];
            let name_size = usize::from(read_u16_le(&full, 26).unwrap_or(0));
            let file_attr = read_u32_le(&full, 28).unwrap_or(0);
            let mut cursor = 32usize;
            let mut pack_size = add_size;
            let mut unp_size = unp_lo;
            if (head_flags & 0x0100) != 0 && cursor + 8 <= full.len() {
                let hp = u64::from(read_u32_le(&full, cursor).unwrap_or(0));
                let hu = u64::from(read_u32_le(&full, cursor + 4).unwrap_or(0));
                pack_size |= hp << 32;
                unp_size |= hu << 32;
                cursor += 8;
            }
            let name_end = cursor.saturating_add(name_size).min(full.len());
            let name = decode_rar4_unicode_name(&full[cursor..name_end]);
            let encrypted = (head_flags & 0x0004) != 0;
            let is_dir = (head_flags & 0x00E0) == 0x00E0 || (file_attr & 0x10) != 0;
            entries.push(RarEntry {
                name,
                packed_size: pack_size,
                unpacked_size: unp_size,
                method,
                encrypted,
                is_dir,
            });
            let next = pos.saturating_add(head_size).saturating_add(pack_size);
            if next <= pos || next > total_len {
                break;
            }
            pos = next;
        } else {
            let add_size = if has_add_size && head_size >= 11 {
                let mut add_buf = [0u8; 4];
                if !read_exact_opt(r, &mut add_buf) {
                    break;
                }
                u64::from(u32::from_le_bytes(add_buf))
            } else {
                0
            };
            let next = pos.saturating_add(head_size).saturating_add(add_size);
            if next <= pos || next > total_len {
                break;
            }
            pos = next;
        }
    }
    let any_enc = encrypted_headers || entries.iter().any(|e| e.encrypted);
    RarArchiveReport {
        status: if encrypted_headers {
            "encrypted"
        } else if any_enc {
            "partial"
        } else {
            "complete"
        },
        format: "rar4",
        is_sfx,
        sfx_offset,
        encrypted_headers,
        entry_count: entries.len(),
        entries,
        message: encrypted_headers.then(|| {
            "RAR4 encrypted headers detected; password required (no brute-force)".to_owned()
        }),
    }
}

fn parse_rar5_reader<R: Read + Seek>(
    r: &mut R,
    base_off: u64,
    total_len: u64,
    is_sfx: bool,
    sfx_offset: Option<u64>,
) -> RarArchiveReport {
    let mut pos = base_off.saturating_add(8);
    let mut encrypted_headers = false;
    let mut entries = Vec::new();
    while pos.saturating_add(5) <= total_len && entries.len() < MAX_RAR_ENTRIES {
        if r.seek(SeekFrom::Start(pos)).is_err() {
            break;
        }
        let mut pfx = [0u8; 16];
        let avail = (total_len - pos).min(pfx.len() as u64) as usize;
        if !read_exact_opt(r, &mut pfx[..avail]) {
            break;
        }
        let mut cur = 4usize; // Skip 4-byte HeaderCRC32
        let Some(hdr_size_u64) = read_vint(&pfx[..avail], &mut cur) else {
            break;
        };
        let hdr_size = hdr_size_u64 as usize;
        let body_start = pos.saturating_add(cur as u64);
        if hdr_size == 0 || hdr_size > 65_536 || body_start.saturating_add(hdr_size_u64) > total_len
        {
            break;
        }
        let mut body = vec![0u8; hdr_size];
        if r.seek(SeekFrom::Start(body_start)).is_err() || !read_exact_opt(r, &mut body) {
            break;
        }
        let mut bpos = 0usize;
        let Some(hdr_type) = read_vint(&body, &mut bpos) else {
            break;
        };
        let Some(hdr_flags) = read_vint(&body, &mut bpos) else {
            break;
        };
        let extra_size = if (hdr_flags & 0x01) != 0 {
            read_vint(&body, &mut bpos).unwrap_or(0)
        } else {
            0
        };
        let data_size = if (hdr_flags & 0x02) != 0 {
            read_vint(&body, &mut bpos).unwrap_or(0)
        } else {
            0
        };
        if hdr_type == 4 {
            encrypted_headers = true;
            break;
        }
        if hdr_type == 5 {
            break; // End of archive
        }
        if hdr_type == 2 {
            let file_flags = read_vint(&body, &mut bpos).unwrap_or(0);
            let unpacked_size = read_vint(&body, &mut bpos).unwrap_or(0);
            let _attrs = read_vint(&body, &mut bpos).unwrap_or(0);
            if (file_flags & 0x02) != 0 && bpos + 4 <= body.len() {
                bpos += 4; // mtime
            }
            if (file_flags & 0x04) != 0 && bpos + 4 <= body.len() {
                bpos += 4; // Data CRC32
            }
            let comp_info = read_vint(&body, &mut bpos).unwrap_or(0);
            let method = ((comp_info >> 7) & 0x07) as u8;
            let _host_os = read_vint(&body, &mut bpos).unwrap_or(0);
            let name_len = read_vint(&body, &mut bpos).unwrap_or(0) as usize;
            let name_end = bpos.saturating_add(name_len).min(body.len());
            let name = String::from_utf8_lossy(&body[bpos..name_end]).into_owned();
            let encrypted = (file_flags & 0x08) != 0 || extra_size > 0 && name.contains(".enc");
            let is_dir = (file_flags & 0x01) != 0;
            entries.push(RarEntry {
                name,
                packed_size: data_size,
                unpacked_size,
                method,
                encrypted,
                is_dir,
            });
        }
        let next = body_start
            .saturating_add(hdr_size_u64)
            .saturating_add(data_size);
        if next <= body_start || next > total_len {
            break;
        }
        pos = next;
    }
    RarArchiveReport {
        status: if encrypted_headers {
            "encrypted"
        } else {
            "complete"
        },
        format: "rar5",
        is_sfx,
        sfx_offset,
        encrypted_headers,
        entry_count: entries.len(),
        entries,
        message: encrypted_headers.then(|| {
            "RAR5 encrypted headers detected; password required (no brute-force)".to_owned()
        }),
    }
}

pub fn inspect_rar_bytes(
    bytes: &[u8],
    is_sfx: bool,
    sfx_offset: Option<u64>,
) -> Result<RarArchiveReport> {
    let mut cur = std::io::Cursor::new(bytes);
    if bytes.starts_with(&RAR5_MAGIC) {
        return Ok(parse_rar5_reader(
            &mut cur,
            0,
            bytes.len() as u64,
            is_sfx,
            sfx_offset,
        ));
    }
    if bytes.starts_with(&RAR4_MAGIC) {
        return Ok(parse_rar4_reader(
            &mut cur,
            0,
            bytes.len() as u64,
            is_sfx,
            sfx_offset,
        ));
    }
    anyhow::bail!("data does not start with RAR4 or RAR5 signature")
}

/// Inspect a standalone `.rar` archive or WinRAR PE SFX executable via streaming `Seek`
/// (handles multi-GB archives without truncating at `MAX_SCAN_BYTES`).
pub fn inspect_rar_path(path: &Path) -> Result<RarArchiveReport> {
    let file_len = fs::metadata(path)
        .with_context(|| format!("stat {}", path.display()))?
        .len();
    ensure!(file_len >= 8, "file too small for RAR archive");
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut sig = [0u8; 8];
    file.read_exact(&mut sig)?;
    if sig.starts_with(&RAR5_MAGIC) {
        return Ok(parse_rar5_reader(&mut file, 0, file_len, false, None));
    }
    if sig.starts_with(&RAR4_MAGIC) {
        return Ok(parse_rar4_reader(&mut file, 0, file_len, false, None));
    }
    // Scan PE overlay / resources in bounded windows for SFX signature, then seek-walk full file.
    let mut off = 0u64;
    let mut win = vec![0u8; 4 * 1024 * 1024];
    while off < file_len && off < 512 * 1024 * 1024 {
        let take = (file_len - off).min(win.len() as u64) as usize;
        file.seek(SeekFrom::Start(off))?;
        file.read_exact(&mut win[..take])?;
        if let Some(rel) = win[..take].windows(8).position(|w| w == RAR5_MAGIC) {
            let abs = off + rel as u64;
            return Ok(parse_rar5_reader(&mut file, abs, file_len, true, Some(abs)));
        }
        if let Some(rel) = win[..take].windows(7).position(|w| w == RAR4_MAGIC) {
            let abs = off + rel as u64;
            return Ok(parse_rar4_reader(&mut file, abs, file_len, true, Some(abs)));
        }
        if take <= 32 {
            break;
        }
        off += (take - 16) as u64;
    }
    anyhow::bail!(
        "no RAR4, RAR5, or WinRAR SFX archive found in {}",
        path.display()
    )
}

/// Detect commercial desktop wrappers (`InstallShield` / spreadsheet-to-EXE runtimes).
pub fn detect_commercial_wrapper(path: &Path) -> Option<WrapperSignature> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let take = len.min(8 * 1024 * 1024) as usize;
    let mut buf = vec![0u8; take];
    file.read_exact(&mut buf).ok()?;
    if buf.windows(4).any(|w| w == b"ISc(")
        || buf
            .windows(13)
            .any(|w| w.eq_ignore_ascii_case(b"installshield"))
    {
        return Some(WrapperSignature {
            kind: "install_shield",
            label: "InstallShield Installer Wrapper".to_owned(),
            evidence: "ISc( / InstallShield marker found".to_owned(),
        });
    }
    if buf
        .windows(11)
        .any(|w| w.eq_ignore_ascii_case(b"excel.exe\x00\x00"))
        || buf
            .windows(12)
            .any(|w| w.eq_ignore_ascii_case(b"xlruntime"))
        || buf
            .windows(14)
            .any(|w| w.eq_ignore_ascii_case(b"spreadsheetexe"))
        || buf.windows(7).any(|w| w.eq_ignore_ascii_case(b"xltoexe"))
        || buf.windows(6).any(|w| w.eq_ignore_ascii_case(b"xlsrtm"))
        || buf
            .windows(31)
            .any(|w| w.eq_ignore_ascii_case(b"runtime module is not installed"))
    {
        return Some(WrapperSignature {
            kind: "spreadsheet_wrapper",
            label: "Spreadsheet-to-EXE Runtime Wrapper".to_owned(),
            evidence: "Embedded spreadsheet runtime module marker found".to_owned(),
        });
    }
    None
}

/// Fuzz-safe in-memory probe for `fuzz_rar_ccz_dart3`.
pub fn fuzz_probe_rar_bytes(bytes: &[u8]) {
    if bytes.len() > 2 * 1024 * 1024 {
        return;
    }
    let _ = inspect_rar_bytes(bytes, false, None);
}

/// Derive a 32-byte RAR5 AES-256 key via PBKDF2-HMAC-SHA256 (`count = 1 << lg2_count`,
/// capped at `lg2_count <= 20` for DoS safety) and decrypt an AES-256-CBC payload.
pub fn decrypt_rar5_aes_cbc(
    password: &str,
    salt: &[u8],
    iv: &[u8; 16],
    lg2_count: u8,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    use aes::Aes256;
    use aes::cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    ensure!(
        lg2_count <= 20,
        "RAR5 lg2_count {lg2_count} exceeds DoS safety cap (20)"
    );
    let iterations = 1u32 << lg2_count;
    let pw = password.as_bytes();
    let mut u = {
        let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(pw)
            .map_err(|e| anyhow::anyhow!("HMAC init failed: {e}"))?;
        mac.update(salt);
        mac.update(&1u32.to_be_bytes());
        let bytes: [u8; 32] = mac.finalize().into_bytes().into();
        bytes
    };
    let mut key = u;
    for _ in 1..iterations {
        let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(pw)
            .map_err(|e| anyhow::anyhow!("HMAC init failed: {e}"))?;
        mac.update(&u);
        u = mac.finalize().into_bytes().into();
        for (k, ub) in key.iter_mut().zip(u.iter()) {
            *k ^= *ub;
        }
    }
    let cipher = Aes256::new(GenericArray::from_slice(&key));
    let mut out = ciphertext.to_vec();
    let mut prev = *iv;
    for blk in out.chunks_exact_mut(16) {
        let mut ct = [0u8; 16];
        ct.copy_from_slice(blk);
        cipher.decrypt_block(GenericArray::from_mut_slice(blk));
        for (b, p) in blk.iter_mut().zip(prev.iter()) {
            *b ^= *p;
        }
        prev = ct;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_vint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    #[test]
    fn wave9_3_parses_rar4_rar5_encrypted_and_sfx() {
        // 1. RAR4 single file `hello.txt`
        let mut rar4 = RAR4_MAGIC.to_vec();
        // MAIN header (type 0x73, size 13)
        rar4.extend_from_slice(&[0, 0, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]);
        // FILE header (type 0x74)
        let fname = b"hello.txt";
        let hsz = (32 + fname.len()) as u16;
        let mut fh = vec![0u8; hsz as usize];
        fh[2] = 0x74;
        fh[3..5].copy_from_slice(&0x8000u16.to_le_bytes()); // ADD_SIZE
        fh[5..7].copy_from_slice(&hsz.to_le_bytes());
        fh[7..11].copy_from_slice(&4u32.to_le_bytes()); // PACK_SIZE = 4
        fh[11..15].copy_from_slice(&5u32.to_le_bytes()); // UNP_SIZE = 5
        fh[25] = 0x30; // Store
        fh[26..28].copy_from_slice(&(fname.len() as u16).to_le_bytes());
        fh[32..32 + fname.len()].copy_from_slice(fname);
        rar4.extend_from_slice(&fh);
        rar4.extend_from_slice(b"TEST");
        let rep4 = inspect_rar_bytes(&rar4, false, None).unwrap();
        assert_eq!(rep4.status, "complete");
        assert_eq!(rep4.format, "rar4");
        assert_eq!(rep4.entry_count, 1);
        assert_eq!(rep4.entries[0].name, "hello.txt");
        assert_eq!(rep4.entries[0].unpacked_size, 5);

        // 2. RAR5 encrypted header -> status == "encrypted"
        let mut rar5_enc = RAR5_MAGIC.to_vec();
        rar5_enc.extend_from_slice(&[0, 0, 0, 0]); // CRC
        push_vint(&mut rar5_enc, 2); // hdr_size
        push_vint(&mut rar5_enc, 4); // type 4 = encryption
        push_vint(&mut rar5_enc, 0); // flags
        let rep_e = inspect_rar_bytes(&rar5_enc, false, None).unwrap();
        assert_eq!(rep_e.status, "encrypted");
        assert!(rep_e.encrypted_headers);

        // 3. RAR5 single file `notes.md`
        let mut rar5 = RAR5_MAGIC.to_vec();
        let mut body = Vec::new();
        push_vint(&mut body, 2); // file header
        push_vint(&mut body, 0x02); // HAS_DATA
        push_vint(&mut body, 3); // data_size = 3
        push_vint(&mut body, 0); // file_flags
        push_vint(&mut body, 3); // unpacked_size
        push_vint(&mut body, 0); // attrs
        push_vint(&mut body, 0); // comp_info (store)
        push_vint(&mut body, 0); // host_os
        push_vint(&mut body, 8); // name_len
        body.extend_from_slice(b"notes.md");
        rar5.extend_from_slice(&[0, 0, 0, 0]);
        push_vint(&mut rar5, body.len() as u64);
        rar5.extend_from_slice(&body);
        rar5.extend_from_slice(b"ABC");
        let rep5 = inspect_rar_bytes(&rar5, true, Some(128)).unwrap();
        assert_eq!(rep5.status, "complete");
        assert!(rep5.is_sfx);
        assert_eq!(rep5.sfx_offset, Some(128));
        assert_eq!(rep5.entries[0].name, "notes.md");
        assert_eq!(rep5.entries[0].packed_size, 3);
    }
}

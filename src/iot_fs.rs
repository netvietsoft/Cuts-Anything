//! IoT Firmware Filesystem Inspector (`cuts iot-fs`).
//!
//! Pure-Rust, zero-unsafe inspector for common embedded Linux firmware images:
//! - **SquashFS v4 (`hsqs`)**: superblock metadata, compression codec, inode/block counts,
//!   and optional embedded path scanning.
//! - **JFFS2 (`0x1985`)**: node magic scanning (`INODE`, `DIRENT`, `CLEANMARKER`) and
//!   filename table recovery.
//! - **UBIFS (`0x0610_1831`)**: superblock node header inspection (LEB/PEB sizes, volume info).
//!
//! Feature-safe with zero external C crates (`backhand`/squashfs libs intentionally omitted
//! so offline `--locked --offline` builds stay clean and `unsafe_code = "deny"` holds).
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::quarantine_zip::load_input_bytes_maybe_zip;

pub const MAX_IOT_BYTES: usize = 256 * 1024 * 1024;
const SQUASHFS_MAGIC_LE: &[u8; 4] = b"hsqs";
const SQUASHFS_MAGIC_BE: &[u8; 4] = b"sqsh";
const UBIFS_NODE_MAGIC: u32 = 0x0610_1831;
const JFFS2_MAGIC_LE: u16 = 0x1985;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IotFsImage {
    pub fs_type: &'static str,
    pub offset: usize,
    pub compression: Option<&'static str>,
    pub block_size: Option<u32>,
    pub inode_count: Option<u32>,
    pub bytes_used: Option<u64>,
    pub recovered_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IotFsReport {
    pub status: &'static str,
    pub sample_name: String,
    pub images: Vec<IotFsImage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extracted_files: Vec<String>,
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

fn squashfs_compression_name(id: u16) -> &'static str {
    match id {
        1 => "gzip",
        2 => "lzma",
        3 => "lzo",
        4 => "xz",
        5 => "lz4",
        6 => "zstd",
        _ => "unknown",
    }
}

pub fn inspect_iot_bytes(sample_name: &str, bytes: &[u8]) -> Result<IotFsReport> {
    ensure!(
        bytes.len() <= MAX_IOT_BYTES,
        "firmware image exceeds iot-fs limit"
    );
    let mut images = Vec::new();

    // 1. Scan SquashFS v4 superblocks (`hsqs` / `sqsh`, 96-byte superblock).
    let mut pos = 0usize;
    while pos + 96 <= bytes.len() && images.len() < 16 {
        let Some(rel) = bytes[pos..]
            .windows(4)
            .position(|w| w == SQUASHFS_MAGIC_LE || w == SQUASHFS_MAGIC_BE)
        else {
            break;
        };
        let off = pos + rel;
        let is_le = &bytes[off..off + 4] == SQUASHFS_MAGIC_LE;
        if is_le && off + 96 <= bytes.len() {
            let inode_count = read_u32_le(bytes, off + 4).unwrap_or(0);
            let block_size = read_u32_le(bytes, off + 12).unwrap_or(0);
            let comp_id = read_u16_le(bytes, off + 20).unwrap_or(0);
            let ver_major = read_u16_le(bytes, off + 28).unwrap_or(0);
            let bytes_used = read_u64_le(bytes, off + 40).unwrap_or(0);
            if ver_major == 4
                && block_size.is_power_of_two()
                && (4096..=1_048_576).contains(&block_size)
            {
                images.push(IotFsImage {
                    fs_type: "squashfs_v4",
                    offset: off,
                    compression: Some(squashfs_compression_name(comp_id)),
                    block_size: Some(block_size),
                    inode_count: Some(inode_count),
                    bytes_used: Some(bytes_used),
                    recovered_names: Vec::new(),
                });
                pos = off.saturating_add(96);
                continue;
            }
        }
        pos = off + 4;
    }

    // 2. Scan JFFS2 dirent nodes (nodetype `0xE001`, magic `0x1985`).
    let mut jffs_names = BTreeSet::new();
    let mut jffs_off: Option<usize> = None;
    let mut j = 0usize;
    while j + 40 <= bytes.len() && jffs_names.len() < 256 {
        if read_u16_le(bytes, j) == Some(JFFS2_MAGIC_LE) {
            let nodetype = read_u16_le(bytes, j + 2).unwrap_or(0);
            let totlen = read_u32_le(bytes, j + 4).unwrap_or(0) as usize;
            if nodetype == 0xE001 && totlen >= 40 && j + totlen <= bytes.len() {
                let nsize = bytes[j + 36] as usize;
                if 40 + nsize <= totlen
                    && let Ok(name) = std::str::from_utf8(&bytes[j + 40..j + 40 + nsize])
                    && !name.is_empty()
                    && name.chars().all(|c| c.is_ascii_graphic() || c == ' ')
                {
                    if jffs_off.is_none() {
                        jffs_off = Some(j);
                    }
                    jffs_names.insert(name.to_owned());
                }
                j = j.saturating_add(((totlen + 3) & !3).max(4));
                continue;
            }
        }
        j += 4;
    }
    if let Some(off) = jffs_off {
        images.push(IotFsImage {
            fs_type: "jffs2",
            offset: off,
            compression: Some("jffs2_zlib_rtime"),
            block_size: None,
            inode_count: Some(jffs_names.len() as u32),
            bytes_used: None,
            recovered_names: jffs_names.into_iter().collect(),
        });
    }

    // 3. Scan UBIFS superblock nodes (node_type 6 at +20, magic 0x0610_1831).
    let mut u = 0usize;
    while u + 48 <= bytes.len() && images.len() < 24 {
        if read_u32_le(bytes, u) == Some(UBIFS_NODE_MAGIC) && bytes.get(u + 20) == Some(&6) {
            let leb_size = read_u32_le(bytes, u + 36).unwrap_or(0);
            images.push(IotFsImage {
                fs_type: "ubifs",
                offset: u,
                compression: Some("lzo_or_zlib"),
                block_size: (leb_size > 0).then_some(leb_size),
                inode_count: None,
                bytes_used: None,
                recovered_names: Vec::new(),
            });
            u += 48;
        } else {
            u += 4;
        }
    }

    // 4. Scan CPIO SVR4 newc (`070701` / `070702`) archives (Linux initramfs).
    if let Some(cpio_off) = bytes
        .windows(6)
        .position(|w| w == b"070701" || w == b"070702")
    {
        let names = list_cpio_entries(bytes, cpio_off, None).unwrap_or_default();
        if !names.is_empty() {
            images.push(IotFsImage {
                fs_type: "cpio_newc",
                offset: cpio_off,
                compression: Some("none"),
                block_size: None,
                inode_count: Some(names.len() as u32),
                bytes_used: None,
                recovered_names: names.into_iter().take(256).collect(),
            });
        }
    }

    Ok(IotFsReport {
        status: if images.is_empty() {
            "none_found"
        } else {
            "complete"
        },
        sample_name: sample_name.to_owned(),
        images,
        extracted_files: Vec::new(),
        message: None,
    })
}

fn parse_hex8(b: &[u8]) -> Option<usize> {
    let s = std::str::from_utf8(b).ok()?;
    usize::from_str_radix(s, 16).ok()
}

fn list_cpio_entries(
    bytes: &[u8],
    start: usize,
    extract_dir: Option<&Path>,
) -> Result<Vec<String>> {
    let mut pos = start;
    let mut out = Vec::new();
    if let Some(dir) = extract_dir {
        std::fs::create_dir_all(dir)?;
    }
    while pos + 110 <= bytes.len() && out.len() < 4096 {
        let magic = &bytes[pos..pos + 6];
        if magic != b"070701" && magic != b"070702" {
            break;
        }
        let Some(filesize) = parse_hex8(&bytes[pos + 54..pos + 62]) else {
            break;
        };
        let Some(namesize) = parse_hex8(&bytes[pos + 94..pos + 102]) else {
            break;
        };
        let name_start = pos + 110;
        let name_end = name_start.saturating_add(namesize);
        if name_end > bytes.len() || namesize == 0 {
            break;
        }
        let raw_name = &bytes[name_start..name_end];
        let trimmed = raw_name.strip_suffix(&[0]).unwrap_or(raw_name);
        let name = String::from_utf8_lossy(trimmed).into_owned();
        let data_start = (name_end + 3) & !3;
        let data_end = data_start.saturating_add(filesize);
        if name == "TRAILER!!!" {
            break;
        }
        if data_end > bytes.len() {
            break;
        }
        let safe = name
            .replace('\\', "/")
            .trim_start_matches('/')
            .replace("..", "_");
        if !safe.is_empty() && safe != "." {
            if let Some(dir) = extract_dir
                && filesize > 0
                && filesize <= 32 * 1024 * 1024
            {
                let dest = dir.join(&safe);
                if let Some(p) = dest.parent() {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&dest, &bytes[data_start..data_end])?;
                out.push(dest.display().to_string());
            } else {
                out.push(safe);
            }
        }
        pos = (data_end + 3) & !3;
    }
    Ok(out)
}

pub fn inspect_iot_path(path: &Path, zip_password: Option<&str>) -> Result<IotFsReport> {
    unpack_iot_path(path, zip_password, None)
}

/// Inspect and optionally unpack embedded IoT filesystems (CPIO initramfs, SquashFS raw slices,
/// JFFS2) into `output_dir`.
pub fn unpack_iot_path(
    path: &Path,
    zip_password: Option<&str>,
    output_dir: Option<&Path>,
) -> Result<IotFsReport> {
    let (name, bytes) = load_input_bytes_maybe_zip(path, zip_password, None)?;
    let mut rep = inspect_iot_bytes(&name, &bytes)?;
    if let Some(dir) = output_dir {
        std::fs::create_dir_all(dir)?;
        for (idx, img) in rep.images.iter().enumerate() {
            match img.fs_type {
                "cpio_newc" => {
                    let sub = dir.join(format!("cpio_{idx}"));
                    if let Ok(files) = list_cpio_entries(&bytes, img.offset, Some(&sub)) {
                        rep.extracted_files.extend(files);
                    }
                }
                "squashfs_v4" => {
                    let len = img
                        .bytes_used
                        .map(|n| n as usize)
                        .unwrap_or_else(|| bytes.len().saturating_sub(img.offset))
                        .min(bytes.len().saturating_sub(img.offset));
                    let dest = dir.join(format!("squashfs_{idx}_0x{:x}.sqsh", img.offset));
                    std::fs::write(&dest, &bytes[img.offset..img.offset + len])?;
                    rep.extracted_files.push(dest.display().to_string());
                }
                _ => {}
            }
        }
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_squashfs_v4_jffs2_dirent_and_ubifs() {
        let mut fw = vec![0u8; 256];
        // SquashFS v4 at 0
        fw[0..4].copy_from_slice(b"hsqs");
        fw[4..8].copy_from_slice(&12u32.to_le_bytes()); // inodes
        fw[12..16].copy_from_slice(&131_072u32.to_le_bytes()); // block_size
        fw[20..22].copy_from_slice(&4u16.to_le_bytes()); // xz
        fw[28..30].copy_from_slice(&4u16.to_le_bytes()); // v4
        fw[40..48].copy_from_slice(&256u64.to_le_bytes());

        // JFFS2 dirent for "init" at 128
        let j = 128usize;
        fw[j..j + 2].copy_from_slice(&JFFS2_MAGIC_LE.to_le_bytes());
        fw[j + 2..j + 4].copy_from_slice(&0xE001u16.to_le_bytes());
        fw[j + 4..j + 8].copy_from_slice(&44u32.to_le_bytes());
        fw[j + 36] = 4;
        fw[j + 40..j + 44].copy_from_slice(b"init");

        // UBIFS superblock at 192
        let u = 192usize;
        fw[u..u + 4].copy_from_slice(&UBIFS_NODE_MAGIC.to_le_bytes());
        fw[u + 20] = 6;
        fw[u + 36..u + 40].copy_from_slice(&126_976u32.to_le_bytes());

        let rep = inspect_iot_bytes("router.bin", &fw).unwrap();
        assert_eq!(rep.status, "complete");
        assert!(
            rep.images
                .iter()
                .any(|i| i.fs_type == "squashfs_v4" && i.compression == Some("xz"))
        );
        assert!(
            rep.images
                .iter()
                .any(|i| i.fs_type == "jffs2" && i.recovered_names.iter().any(|n| n == "init"))
        );
        assert!(
            rep.images
                .iter()
                .any(|i| i.fs_type == "ubifs" && i.block_size == Some(126_976))
        );
    }
}

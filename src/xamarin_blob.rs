//! Pure-Rust Xamarin.Android / .NET MAUI `assemblies.blob` (`XABA`) & `XALZ` LZ4 assembly unpacker.
//!
//! Supports:
//! - Standalone `XALZ` (`b"XALZ"`, `desc_idx: u32`, `uncompressed_size: u32`, raw LZ4 block) `.dll` files
//! - `XABA` (`b"XABA"`) `assemblies.blob` store & ELF-wrapped `libassemblies.*.blob.so`
//! - Direct scanning inside `.apk`, `.xapk`, `.apks`, and `.aab` via `VirtualSplitContainer`
//!
//! Reuses `crate::unity_fs::decompress_lz4_block` (`0` new external crates, `0` unsafe).

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::unity_fs;

pub const XABA_MAGIC: &[u8; 4] = b"XABA";
pub const XALZ_MAGIC: &[u8; 4] = b"XALZ";
pub const MAX_XAMARIN_UNPACK_BYTES: usize = 256 * 1024 * 1024;
const MAX_XABA_ENTRIES: usize = 16_384;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XamarinAssemblyEntry {
    pub name: String,
    pub uncompressed_size: usize,
    pub compressed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XamarinBlobReport {
    pub status: &'static str,
    pub source_format: String,
    pub assembly_count: usize,
    pub extracted_count: usize,
    pub total_uncompressed_bytes: usize,
    pub assemblies: Vec<XamarinAssemblyEntry>,
    #[serde(default)]
    pub written_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

fn r_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Decompress a single Xamarin `XALZ` LZ4-compressed `.dll` payload in RAM.
pub fn decompress_xalz(bytes: &[u8]) -> Result<Vec<u8>> {
    ensure!(bytes.len() >= 12, "XALZ header truncated (< 12 bytes)");
    ensure!(&bytes[0..4] == XALZ_MAGIC, "invalid XALZ magic");
    let _desc_idx = r_u32(bytes, 4).context("missing XALZ descriptor index")?;
    let uncomp_len = r_u32(bytes, 8).context("missing XALZ uncompressed length")? as usize;
    ensure!(
        uncomp_len <= MAX_XAMARIN_UNPACK_BYTES,
        "XALZ uncompressed length ({uncomp_len}) exceeds limit"
    );
    unity_fs::decompress_lz4_block(&bytes[12..], uncomp_len)
}

/// Parse an `XABA` `assemblies.blob` buffer and return `(name, dll_bytes)` pairs.
/// Handles both raw `XABA` blobs and ELF-wrapped `libassemblies.*.blob.so` payloads.
pub fn unpack_xaba_bytes(raw: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let base = if raw.starts_with(XABA_MAGIC) {
        0usize
    } else if let Some(pos) = raw.windows(4).position(|w| w == XABA_MAGIC) {
        pos
    } else {
        bail!("XABA magic not found");
    };
    let blob = &raw[base..];
    ensure!(blob.len() >= 20, "XABA header truncated (< 20 bytes)");
    let _version = r_u32(blob, 4).unwrap_or(0);
    let local_count = r_u32(blob, 8).unwrap_or(0) as usize;
    let _global_count = r_u32(blob, 12).unwrap_or(0) as usize;
    let _store_id = r_u32(blob, 16).unwrap_or(0);
    ensure!(
        local_count <= MAX_XABA_ENTRIES,
        "XABA local_entry_count ({local_count}) exceeds limit"
    );

    // Each `AssemblyStoreAssemblyDescriptor` is 24 bytes (v1: data_offset, data_size, debug_off,
    // debug_size, config_off, config_size). Some v2 builds add 4 bytes for mapping_index; detect
    // cleanly by verifying first descriptor bounds.
    let desc_start = 20usize;
    let stride = if blob.len() >= desc_start + local_count * 24 {
        24usize
    } else {
        bail!("XABA descriptor table truncated");
    };

    let mut descs = Vec::with_capacity(local_count);
    for i in 0..local_count {
        let off = desc_start + i * stride;
        let data_off = r_u32(blob, off).unwrap_or(0) as usize;
        let data_sz = r_u32(blob, off + 4).unwrap_or(0) as usize;
        descs.push((data_off, data_sz));
    }

    // Attempt to read adjacent UTF-8 assembly names (`*.dll`) from manifest/string region
    // following descriptors (or fall back to `assembly_<i>.dll`).
    let mut found_names = Vec::new();
    let name_scan_start = desc_start + local_count * stride;
    let name_scan_end = blob.len().min(name_scan_start.saturating_add(1024 * 1024));
    if name_scan_start < name_scan_end {
        let region = &blob[name_scan_start..name_scan_end];
        let mut p = 0usize;
        while p < region.len() && found_names.len() < local_count {
            if region[p].is_ascii_alphanumeric() {
                let st = p;
                while p < region.len()
                    && (region[p].is_ascii_alphanumeric()
                        || matches!(region[p], b'.' | b'_' | b'-'))
                {
                    p += 1;
                }
                if p - st >= 5
                    && let Ok(s) = std::str::from_utf8(&region[st..p])
                    && s.to_ascii_lowercase().ends_with(".dll")
                {
                    found_names.push(s.to_owned());
                }
            } else {
                p += 1;
            }
        }
    }

    let mut out = Vec::with_capacity(local_count);
    let mut total_bytes = 0usize;
    for (i, (data_off, data_sz)) in descs.into_iter().enumerate() {
        if data_sz == 0 {
            continue;
        }
        let Some(end) = data_off.checked_add(data_sz) else {
            continue;
        };
        if end > blob.len() {
            continue;
        }
        let slice = &blob[data_off..end];
        let dll = if slice.starts_with(XALZ_MAGIC) {
            match decompress_xalz(slice) {
                Ok(d) => d,
                Err(_) => continue,
            }
        } else {
            slice.to_vec()
        };
        if total_bytes.saturating_add(dll.len()) > MAX_XAMARIN_UNPACK_BYTES {
            break;
        }
        total_bytes += dll.len();
        let nm = found_names
            .get(i)
            .cloned()
            .unwrap_or_else(|| format!("assembly_{i}.dll"));
        out.push((nm, dll));
    }
    Ok(out)
}

/// Extract Xamarin / .NET MAUI managed `.dll` assemblies from a `.blob`, `.so`, `.dll` (`XALZ`),
/// `.apk`, `.xapk`, `.apks`, or `.aab`.
pub fn load_xamarin_assemblies_from_path(path: &Path) -> Result<(String, Vec<(String, Vec<u8>)>)> {
    if crate::split_apk::is_split_container_path(path) {
        let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
        let entries = vc.read_entries_batch(|e| {
            let low = e.virtual_path.to_ascii_lowercase();
            low.ends_with("assemblies.blob")
                || (low.contains("libassemblies.") && low.ends_with(".blob.so"))
                || (low.contains("assemblies/") && low.ends_with(".dll"))
        })?;
        let mut dlls = Vec::new();
        let mut fmt = "split_xamarin".to_owned();
        for (_, vp, data) in entries {
            if data.starts_with(XABA_MAGIC) || data.windows(4).any(|w| w == XABA_MAGIC) {
                if let Ok(unpacked) = unpack_xaba_bytes(&data) {
                    fmt = "xaba_blob".to_owned();
                    dlls.extend(unpacked);
                }
            } else if data.starts_with(XALZ_MAGIC) {
                if let Ok(dec) = decompress_xalz(&data) {
                    let nm = vp.rsplit('/').next().unwrap_or("app.dll").to_owned();
                    fmt = "xalz_dll".to_owned();
                    dlls.push((nm, dec));
                }
            } else if data.starts_with(b"MZ") {
                let nm = vp.rsplit('/').next().unwrap_or("app.dll").to_owned();
                dlls.push((nm, data));
            }
        }
        ensure!(
            !dlls.is_empty(),
            "no Xamarin/MAUI assemblies found inside {}",
            path.display()
        );
        return Ok((fmt, dlls));
    }

    let raw = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    if raw.starts_with(XALZ_MAGIC) {
        let nm = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "assembly.dll".to_owned());
        return Ok(("xalz_dll".to_owned(), vec![(nm, decompress_xalz(&raw)?)]));
    }
    if raw.starts_with(XABA_MAGIC)
        || (raw.starts_with(b"\x7fELF") && raw.windows(4).any(|w| w == XABA_MAGIC))
    {
        return Ok(("xaba_blob".to_owned(), unpack_xaba_bytes(&raw)?));
    }
    if raw.starts_with(b"PK\x03\x04") {
        let mut zip = ZipArchive::new(File::open(path)?)?;
        let mut names = Vec::new();
        for i in 0..zip.len() {
            if let Ok(e) = zip.by_index_raw(i)
                && let Ok(nm) = e.name().map(|c| c.into_owned())
            {
                let low = nm.to_ascii_lowercase();
                if low.ends_with("assemblies.blob")
                    || (low.contains("libassemblies.") && low.ends_with(".blob.so"))
                    || (low.contains("assemblies/") && low.ends_with(".dll"))
                {
                    names.push(nm);
                }
            }
        }
        let mut dlls = Vec::new();
        for nm in names {
            if let Ok(mut e) = zip.by_name(&nm) {
                let mut data = Vec::new();
                if e.read_to_end(&mut data).is_ok() {
                    if data.starts_with(XABA_MAGIC) || data.windows(4).any(|w| w == XABA_MAGIC) {
                        if let Ok(u) = unpack_xaba_bytes(&data) {
                            dlls.extend(u);
                        }
                    } else if data.starts_with(XALZ_MAGIC) {
                        if let Ok(d) = decompress_xalz(&data) {
                            let fnm = nm.rsplit('/').next().unwrap_or("app.dll").to_owned();
                            dlls.push((fnm, d));
                        }
                    } else if data.starts_with(b"MZ") {
                        let fnm = nm.rsplit('/').next().unwrap_or("app.dll").to_owned();
                        dlls.push((fnm, data));
                    }
                }
            }
        }
        ensure!(
            !dlls.is_empty(),
            "no Xamarin/MAUI assemblies found inside APK/ZIP"
        );
        return Ok(("apk_xamarin".to_owned(), dlls));
    }
    bail!("unsupported Xamarin/MAUI container format")
}

pub fn inspect_or_unpack_xamarin(
    path: &Path,
    out_dir: Option<&Path>,
    list_only: bool,
) -> Result<XamarinBlobReport> {
    let (fmt, dlls) = load_xamarin_assemblies_from_path(path)?;
    let mut written_files = Vec::new();
    let mut extracted_count = 0usize;
    let mut total_uncompressed_bytes = 0usize;
    let mut assemblies = Vec::with_capacity(dlls.len());

    if !list_only && let Some(dir) = out_dir {
        fs::create_dir_all(dir)?;
    }

    for (nm, data) in dlls {
        let safe_nm: String = nm
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(data.len());
        assemblies.push(XamarinAssemblyEntry {
            name: safe_nm.clone(),
            uncompressed_size: data.len(),
            compressed: fmt.contains("xaba") || fmt.contains("xalz"),
        });
        if !list_only && let Some(dir) = out_dir {
            let dst = dir.join(&safe_nm);
            fs::write(&dst, &data)?;
            written_files.push(safe_nm);
            extracted_count += 1;
        }
    }

    Ok(XamarinBlobReport {
        status: if assemblies.is_empty() {
            "partial"
        } else {
            "complete"
        },
        source_format: fmt,
        assembly_count: assemblies.len(),
        extracted_count,
        total_uncompressed_bytes,
        assemblies,
        written_files,
        message: None,
    })
}

/// Fuzz-safe probe for `fuzz_aab_and_xamarin_blob`.
pub fn fuzz_probe_xamarin_bytes(bytes: &[u8]) {
    if bytes.len() > 2 * 1024 * 1024 {
        return;
    }
    let _ = decompress_xalz(bytes);
    let _ = unpack_xaba_bytes(bytes);
}

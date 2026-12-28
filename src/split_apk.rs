//! Virtual Split-APK container merger (`.xapk`, `.apks`, `.aab`, nested APK ZIPs).
//!
//! Indexes outer split archives without extracting to disk or materializing all
//! inner APK payloads in RAM at once. Enforces strict zip-bomb ratio and size caps.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

pub const MAX_OUTER_SPLIT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_INNER_APK_BYTES: usize = 1024 * 1024 * 1024;
pub const MAX_MEMBER_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_ZIP_RATIO: u64 = 100;
const MAX_INDEXED_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MobileProtectionAudit {
    pub pairip_detected: bool,
    #[serde(default)]
    pub pairip_vm_assets: Vec<String>,
    #[serde(default)]
    pub vm_runner_callers: Vec<String>,
    pub is_store_installer_stub: bool,
    #[serde(default)]
    pub protectors: Vec<String>,
    #[serde(default)]
    pub encrypted_storage: Vec<String>,
    #[serde(default)]
    pub on_device_ai_models: Vec<String>,
    pub komprese_so_count: usize,
    #[serde(default)]
    pub native_hooks: Vec<String>,
    #[serde(default)]
    pub suspicious_mod_libs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_hint: Option<String>,
    #[serde(default)]
    pub is_split_base_missing_abi: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitEntry {
    pub inner_apk: String,
    pub virtual_path: String,
    pub compressed_size: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitApkReport {
    pub status: &'static str,
    pub container_kind: String,
    pub package_name: Option<String>,
    pub version_name: Option<String>,
    pub abis: Vec<String>,
    pub inner_apks: Vec<String>,
    pub obb_files: Vec<String>,
    pub total_entries: usize,
    pub dex_files: Vec<String>,
    pub native_libs: Vec<String>,
    pub unity_bundles: Vec<String>,
    pub addressables_catalog: Option<String>,
    pub metadata_candidates: Vec<String>,
    #[serde(default)]
    pub is_split_base_missing_abi: bool,
    #[serde(default)]
    pub protection_audit: MobileProtectionAudit,
}

#[derive(Debug, Clone)]
pub struct VirtualSplitContainer {
    pub outer_path: PathBuf,
    pub container_kind: String,
    pub package_name: Option<String>,
    pub version_name: Option<String>,
    pub inner_apks: Vec<String>,
    pub obb_files: Vec<String>,
    pub entries: Vec<SplitEntry>,
}

fn check_zip_ratio(name: &str, compressed: u64, size: u64) -> Result<()> {
    if compressed > 0 && size > compressed.saturating_mul(MAX_ZIP_RATIO) && size > 1024 * 1024 {
        bail!("zip-bomb ratio rejected for {name} ({size} / {compressed})");
    }
    Ok(())
}

/// Read a ZIP entry tolerating forged/anti-tamper CRC-32 mismatches (`Bad CRC-32`)
/// by falling back to raw Stored/Deflated decompression bounded by `max_bytes`.
/// Callers MUST validate the extracted payload's content magic (e.g., `dex::recognizes`).
/// Returns `(bytes, crc_mismatch)`.
pub(crate) fn read_zip_entry_lenient<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    index: usize,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool)> {
    let (name, sz, csz, method) = {
        let raw = archive.by_index_raw(index)?;
        (
            raw.name()?.into_owned(),
            raw.size(),
            raw.compressed_size(),
            raw.compression(),
        )
    };
    check_zip_ratio(&name, csz, sz)?;
    ensure!(
        sz <= max_bytes as u64,
        "archive member {name} ({sz} B) exceeds limit {max_bytes} B"
    );
    let cap_u64 = (max_bytes as u64).saturating_add(1);
    let mut out = Vec::with_capacity((sz as usize).min(4 * 1024 * 1024));
    match archive.by_index(index) {
        Ok(entry) => match entry.take(cap_u64).read_to_end(&mut out) {
            Ok(read) => {
                ensure!(
                    read <= max_bytes,
                    "archive member {name} exceeded bounded read cap"
                );
                return Ok((out, false));
            }
            Err(err) => {
                let msg = err.to_string().to_ascii_lowercase();
                if !msg.contains("crc") && !msg.contains("checksum") {
                    return Err(err.into());
                }
            }
        },
        Err(err) => {
            let msg = err.to_string().to_ascii_lowercase();
            if !msg.contains("crc") && !msg.contains("checksum") {
                return Err(err.into());
            }
        }
    }
    // Anti-tamper CRC mismatch fallback: decompress raw stream directly.
    out.clear();
    let raw_entry = archive.by_index_raw(index)?;
    let read = match method {
        zip::CompressionMethod::Stored => raw_entry.take(cap_u64).read_to_end(&mut out)?,
        zip::CompressionMethod::Deflated => flate2::read::DeflateDecoder::new(raw_entry)
            .take(cap_u64)
            .read_to_end(&mut out)?,
        other => bail!("CRC fallback unsupported for compression method {other:?} on {name}"),
    };
    ensure!(
        read <= max_bytes,
        "archive member {name} exceeded bounded read cap (lenient CRC fallback)"
    );
    Ok((out, true))
}

fn read_zip_member_bounded<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    index: usize,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    read_zip_entry_lenient(archive, index, max_bytes).map(|(b, _)| b)
}

fn read_zip_member_by_name_bounded<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    member_name: &str,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let entry = archive.by_name(member_name)?;
    let sz = entry.size();
    let csz = entry.compressed_size();
    check_zip_ratio(member_name, csz, sz)?;
    ensure!(
        sz <= max_bytes as u64,
        "archive member {member_name} ({sz} B) exceeds limit {max_bytes} B"
    );
    let mut out = Vec::with_capacity((sz as usize).min(4 * 1024 * 1024));
    let read = entry
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)?;
    ensure!(
        read <= max_bytes,
        "archive member {member_name} exceeded bounded read cap"
    );
    Ok(out)
}

/// Returns `true` if `path` looks like a split Android package (`.xapk`, `.apks`,
/// `.aab`, or a `.zip` containing inner `*.apk` files without a root `AndroidManifest.xml`).
pub fn is_split_container_path(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(ext.as_str(), "xapk" | "apks" | "aab") {
        return true;
    }
    if ext == "zip"
        && let Ok(file) = File::open(path)
        && let Ok(mut zip) = ZipArchive::new(file)
    {
        let mut has_root_manifest = false;
        let mut has_inner_apk = false;
        for i in 0..zip.len().min(512) {
            if let Ok(e) = zip.by_index_raw(i)
                && let Ok(n) = e.name()
            {
                if n == "AndroidManifest.xml" {
                    has_root_manifest = true;
                } else if n.to_ascii_lowercase().ends_with(".apk") && !n.contains('/') {
                    has_inner_apk = true;
                }
            }
        }
        return !has_root_manifest && has_inner_apk;
    }
    false
}

impl VirtualSplitContainer {
    pub fn open(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
        ensure!(
            meta.len() <= MAX_OUTER_SPLIT_BYTES,
            "split container exceeds {MAX_OUTER_SPLIT_BYTES} byte limit"
        );
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| "xapk".to_owned());

        let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        let mut outer =
            ZipArchive::new(file).with_context(|| format!("read zip {}", path.display()))?;

        let mut package_name = None;
        let mut version_name = None;
        let mut inner_apk_indices: Vec<(String, usize)> = Vec::new();
        let mut obb_files = Vec::new();
        let mut entries = Vec::new();

        for i in 0..outer.len() {
            let (name, size, csize, is_dir) = {
                let e = outer.by_index_raw(i)?;
                (
                    e.name()?.into_owned(),
                    e.size(),
                    e.compressed_size(),
                    e.is_dir(),
                )
            };
            if is_dir {
                continue;
            }
            check_zip_ratio(&name, csize, size)?;
            let low = name.to_ascii_lowercase();
            if low == "manifest.json" && size <= 4 * 1024 * 1024 {
                if let Ok(bytes) = read_zip_member_bounded(&mut outer, i, 4 * 1024 * 1024)
                    && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
                {
                    package_name = val
                        .get("package_name")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                    version_name = val
                        .get("version_name")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                }
            } else if low.ends_with(".apk") {
                inner_apk_indices.push((name, i));
            } else if low.ends_with(".obb") {
                obb_files.push(name);
            } else if ext == "aab" && entries.len() < MAX_INDEXED_ENTRIES {
                // Normalize AAB `base/manifest/AndroidManifest.xml` -> `AndroidManifest.xml`
                let vpath = name
                    .strip_prefix("base/manifest/")
                    .or_else(|| name.strip_prefix("base/"))
                    .unwrap_or(&name)
                    .to_owned();
                entries.push(SplitEntry {
                    inner_apk: "<aab>".to_owned(),
                    virtual_path: vpath,
                    compressed_size: csize,
                    size,
                });
            }
        }

        // Wave 9.2: Unify single `.apk` directly into VirtualSplitContainer (`container_kind = "apk"`).
        if inner_apk_indices.is_empty() && ext != "aab" {
            let mut has_android_root = false;
            for i in 0..outer.len().min(262_144) {
                let Ok(e) = outer.by_index_raw(i) else {
                    continue;
                };
                if e.is_dir() {
                    continue;
                }
                let Ok(nm) = e.name().map(|c| c.into_owned()) else {
                    continue;
                };
                let low = nm.to_ascii_lowercase();
                if low == "androidmanifest.xml"
                    || (low.starts_with("classes") && low.ends_with(".dex") && !low.contains('/'))
                    || low.starts_with("lib/")
                {
                    has_android_root = true;
                }
                if entries.len() < MAX_INDEXED_ENTRIES {
                    entries.push(SplitEntry {
                        inner_apk: "<apk>".to_owned(),
                        virtual_path: nm,
                        compressed_size: e.compressed_size(),
                        size: e.size(),
                    });
                }
            }
            if has_android_root || ext == "apk" {
                let mut this = Self {
                    outer_path: path.to_path_buf(),
                    container_kind: "apk".to_owned(),
                    package_name,
                    version_name,
                    inner_apks: vec!["<apk>".to_owned()],
                    obb_files,
                    entries,
                };
                if this.package_name.is_none()
                    && let Ok(mbytes) = this.read_specific("<apk>", "AndroidManifest.xml")
                    && let Ok(rep) = crate::android_axml::decode(&mbytes, false)
                    && let Some(m) = rep.manifest
                {
                    this.package_name = m.package;
                    if this.version_name.is_none() {
                        this.version_name = m.version_name;
                    }
                }
                return Ok(this);
            }
            entries.clear();
        }

        // Sort so base APK (not starting with `config.`) is indexed first.
        inner_apk_indices.sort_by(|(a, _), (b, _)| {
            let ac = a.to_ascii_lowercase().starts_with("config.");
            let bc = b.to_ascii_lowercase().starts_with("config.");
            ac.cmp(&bc).then_with(|| a.cmp(b))
        });

        // Support nested `lib.zip` archives inside outer split archive or inner APKs.
        let mut nested_lib_zips: Vec<(String, Vec<u8>)> = Vec::new();
        for i in 0..outer.len() {
            let (name, size, is_dir) = {
                let Ok(e) = outer.by_index_raw(i) else {
                    continue;
                };
                let Ok(n) = e.name() else { continue };
                (n.into_owned(), e.size(), e.is_dir())
            };
            if !is_dir
                && name.to_ascii_lowercase().ends_with("lib.zip")
                && size <= MAX_INNER_APK_BYTES as u64
                && let Ok(zb) = read_zip_member_bounded(&mut outer, i, MAX_INNER_APK_BYTES)
            {
                nested_lib_zips.push((format!("<outer>!{name}"), zb));
            }
        }
        for (tag, zb) in nested_lib_zips {
            if let Ok(mut lz) = ZipArchive::new(Cursor::new(zb)) {
                for j in 0..lz.len() {
                    if entries.len() >= MAX_INDEXED_ENTRIES {
                        break;
                    }
                    let Ok(e) = lz.by_index_raw(j) else { continue };
                    if e.is_dir() {
                        continue;
                    }
                    let Ok(nm) = e.name() else { continue };
                    entries.push(SplitEntry {
                        inner_apk: tag.clone(),
                        virtual_path: nm.into_owned(),
                        compressed_size: e.compressed_size(),
                        size: e.size(),
                    });
                }
            }
        }

        let mut inner_apks = Vec::with_capacity(inner_apk_indices.len());
        for (apk_name, idx) in inner_apk_indices {
            inner_apks.push(apk_name.clone());
            let apk_bytes = read_zip_member_bounded(&mut outer, idx, MAX_INNER_APK_BYTES)?;
            let mut inner = ZipArchive::new(Cursor::new(apk_bytes))
                .with_context(|| format!("parse inner apk {apk_name}"))?;
            let mut inner_lib_zips: Vec<(String, usize)> = Vec::new();
            for j in 0..inner.len() {
                if entries.len() >= MAX_INDEXED_ENTRIES {
                    break;
                }
                let e = inner.by_index_raw(j)?;
                if e.is_dir() {
                    continue;
                }
                let vnm = e.name()?.into_owned();
                let low_v = vnm.to_ascii_lowercase();
                if low_v.ends_with("lib.zip") && e.size() <= MAX_INNER_APK_BYTES as u64 {
                    inner_lib_zips.push((vnm.clone(), j));
                }
                entries.push(SplitEntry {
                    inner_apk: apk_name.clone(),
                    virtual_path: vnm,
                    compressed_size: e.compressed_size(),
                    size: e.size(),
                });
            }
            for (lz_name, lz_idx) in inner_lib_zips {
                if let Ok(lzb) = read_zip_member_bounded(&mut inner, lz_idx, MAX_INNER_APK_BYTES)
                    && let Ok(mut lz) = ZipArchive::new(Cursor::new(lzb))
                {
                    for k in 0..lz.len() {
                        if entries.len() >= MAX_INDEXED_ENTRIES {
                            break;
                        }
                        let Ok(le) = lz.by_index_raw(k) else { continue };
                        if le.is_dir() {
                            continue;
                        }
                        let Ok(lnm) = le.name() else { continue };
                        entries.push(SplitEntry {
                            inner_apk: format!("{apk_name}!{lz_name}"),
                            virtual_path: lnm.into_owned(),
                            compressed_size: le.compressed_size(),
                            size: le.size(),
                        });
                    }
                }
            }
        }
        obb_files.sort();

        let mut this = Self {
            outer_path: path.to_path_buf(),
            container_kind: ext.clone(),
            package_name,
            version_name,
            inner_apks,
            obb_files,
            entries,
        };

        // Recover package_name / version_name from `.aab` protobuf manifest or `.apks`/`.xapk` base manifest.
        if this.package_name.is_none() {
            if ext == "aab" {
                if let Ok(mbytes) = this.read_specific("<aab>", "AndroidManifest.xml")
                    && crate::aab_proto::looks_like_pb_xml(&mbytes)
                    && let Ok(sum) = crate::aab_proto::decode_pb_xml(&mbytes)
                {
                    this.package_name = sum.package_name;
                    if this.version_name.is_none() {
                        this.version_name = sum.version_name;
                    }
                }
            } else if let Some(base) = this.base_apk_name().map(str::to_owned)
                && let Ok(mbytes) = this.read_specific(&base, "AndroidManifest.xml")
                && let Ok(rep) = crate::android_axml::decode(&mbytes, false)
                && let Some(m) = rep.manifest
            {
                this.package_name = m.package;
                if this.version_name.is_none() {
                    this.version_name = m.version_name;
                }
            }
        }

        Ok(this)
    }

    /// Return the base inner APK name (preferring one that contains `AndroidManifest.xml` and
    /// does not start with `config.`).
    pub fn base_apk_name(&self) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| {
                e.virtual_path == "AndroidManifest.xml"
                    && !e.inner_apk.to_ascii_lowercase().starts_with("config.")
                    && e.inner_apk != "<aab>"
            })
            .map(|e| e.inner_apk.as_str())
            .or_else(|| self.inner_apks.first().map(String::as_str))
    }

    pub fn find_by_suffix(&self, suffix: &str) -> Vec<&SplitEntry> {
        let s = suffix.to_ascii_lowercase();
        self.entries
            .iter()
            .filter(|e| e.virtual_path.to_ascii_lowercase().ends_with(&s))
            .collect()
    }

    pub fn read_entry(&self, virtual_path: &str) -> Result<Vec<u8>> {
        let hit = self
            .entries
            .iter()
            .find(|e| e.virtual_path == virtual_path)
            .with_context(|| {
                format!(
                    "member '{virtual_path}' not found in {}",
                    self.outer_path.display()
                )
            })?;
        self.read_specific(&hit.inner_apk, &hit.virtual_path)
    }

    pub fn read_specific(&self, inner_apk: &str, virtual_path: &str) -> Result<Vec<u8>> {
        let file = File::open(&self.outer_path)?;
        let mut outer = ZipArchive::new(file)?;
        let raw = if inner_apk == "<apk>" {
            read_zip_member_by_name_bounded(&mut outer, virtual_path, MAX_MEMBER_BYTES)?
        } else if inner_apk == "<aab>" {
            let candidates = [
                virtual_path.to_owned(),
                format!("base/{virtual_path}"),
                format!("base/manifest/{virtual_path}"),
            ];
            let mut found = None;
            for c in &candidates {
                if outer.by_name(c).is_ok() {
                    found = Some(read_zip_member_by_name_bounded(
                        &mut outer,
                        c,
                        MAX_MEMBER_BYTES,
                    )?);
                    break;
                }
            }
            found.with_context(|| format!("aab member '{virtual_path}' not found"))?
        } else if let Some((parent, nested_zip)) = inner_apk.split_once('!') {
            let nested_bytes = if parent == "<outer>" {
                read_zip_member_by_name_bounded(&mut outer, nested_zip, MAX_INNER_APK_BYTES)?
            } else {
                let apk_bytes =
                    read_zip_member_by_name_bounded(&mut outer, parent, MAX_INNER_APK_BYTES)?;
                let mut inner = ZipArchive::new(Cursor::new(apk_bytes))?;
                read_zip_member_by_name_bounded(&mut inner, nested_zip, MAX_INNER_APK_BYTES)?
            };
            let mut lz = ZipArchive::new(Cursor::new(nested_bytes))?;
            read_zip_member_by_name_bounded(&mut lz, virtual_path, MAX_MEMBER_BYTES)?
        } else {
            let apk_bytes =
                read_zip_member_by_name_bounded(&mut outer, inner_apk, MAX_INNER_APK_BYTES)?;
            let mut inner = ZipArchive::new(Cursor::new(apk_bytes))?;
            read_zip_member_by_name_bounded(&mut inner, virtual_path, MAX_MEMBER_BYTES)?
        };
        // Transparently decompress `\x7fKOM` (Komprese) native `.so` entries.
        if virtual_path.to_ascii_lowercase().ends_with(".so")
            && crate::komprese::has_magic(&raw)
            && let Ok(dec) = crate::komprese::decompress(&raw, MAX_MEMBER_BYTES)
        {
            return Ok(dec);
        }
        Ok(raw)
    }

    /// Read all matching `(inner_apk, virtual_path)` entries in a single pass per inner APK
    /// to avoid repeatedly unzipping large split APKs.
    pub fn read_entries_batch<F>(&self, mut pred: F) -> Result<Vec<(String, String, Vec<u8>)>>
    where
        F: FnMut(&SplitEntry) -> bool,
    {
        let mut wanted_by_apk: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for e in &self.entries {
            if pred(e) {
                wanted_by_apk
                    .entry(e.inner_apk.clone())
                    .or_default()
                    .push(e.virtual_path.clone());
            }
        }
        if wanted_by_apk.is_empty() {
            return Ok(Vec::new());
        }
        let file = File::open(&self.outer_path)?;
        let mut outer = ZipArchive::new(file)?;
        let mut out = Vec::new();
        for (apk_name, vpaths) in wanted_by_apk {
            if apk_name == "<aab>" || apk_name == "<apk>" || apk_name.contains('!') {
                for vp in vpaths {
                    if let Ok(bytes) = self.read_specific(&apk_name, &vp) {
                        out.push((apk_name.clone(), vp, bytes));
                    }
                }
                continue;
            }
            let apk_bytes =
                read_zip_member_by_name_bounded(&mut outer, &apk_name, MAX_INNER_APK_BYTES)?;
            let mut inner = ZipArchive::new(Cursor::new(apk_bytes))?;
            for vp in vpaths {
                let mut bytes = read_zip_member_by_name_bounded(&mut inner, &vp, MAX_MEMBER_BYTES)?;
                if vp.to_ascii_lowercase().ends_with(".so")
                    && crate::komprese::has_magic(&bytes)
                    && let Ok(dec) = crate::komprese::decompress(&bytes, MAX_MEMBER_BYTES)
                {
                    bytes = dec;
                }
                out.push((apk_name.clone(), vp, bytes));
            }
        }
        Ok(out)
    }

    pub fn report(&self) -> SplitApkReport {
        let mut abis_set = BTreeSet::new();
        let mut dex_files = Vec::new();
        let mut native_libs = Vec::new();
        let mut unity_bundles = Vec::new();
        let mut addressables_catalog = None;
        let mut metadata_candidates = Vec::new();

        for e in &self.entries {
            let vp = &e.virtual_path;
            let low = vp.to_ascii_lowercase();
            let is_dex = (low.ends_with(".dex") && !vp.contains('/'))
                || (low.ends_with(".dex")
                    && (low.starts_with("dex/classes") || low.contains("/dex/classes")));
            if is_dex {
                dex_files.push(vp.clone());
            } else if low.ends_with(".so")
                && let Some(pos) = low.find("lib/")
            {
                let rest = &vp[pos + 4..];
                if let Some((abi, _)) = rest.split_once('/') {
                    abis_set.insert(abi.to_owned());
                    native_libs.push(vp.clone());
                }
            } else if low.ends_with(".bundle") || low.ends_with("data.unity3d") {
                unity_bundles.push(vp.clone());
            } else if (low.ends_with("aa/catalog.json") || low.ends_with("aa/catalog.bin"))
                && addressables_catalog.is_none()
            {
                addressables_catalog = Some(vp.clone());
            }
            if low.starts_with("assets/bin/data/managed/")
                && (low.ends_with(".dat") || low.ends_with(".bin"))
            {
                metadata_candidates.push(vp.clone());
            }
        }
        dex_files.sort();
        native_libs.sort();
        unity_bundles.sort();
        metadata_candidates.sort();

        let mut protection_audit = build_entry_protection_audit(
            &self.entries,
            self.outer_path
                .metadata()
                .ok()
                .map(|m| m.len())
                .unwrap_or(0),
        );
        let requires_abi_split = self
            .read_entry("AndroidManifest.xml")
            .or_else(|_| self.read_specific("<aab>", "base/manifest/AndroidManifest.xml"))
            .is_ok_and(|b| manifest_bytes_require_abi_split(&b));
        let is_split_base_missing_abi = requires_abi_split && native_libs.is_empty();
        protection_audit.is_split_base_missing_abi = is_split_base_missing_abi;

        SplitApkReport {
            status: "complete",
            container_kind: self.container_kind.clone(),
            package_name: self.package_name.clone(),
            version_name: self.version_name.clone(),
            abis: abis_set.into_iter().collect(),
            inner_apks: self.inner_apks.clone(),
            obb_files: self.obb_files.clone(),
            total_entries: self.entries.len(),
            dex_files,
            native_libs,
            unity_bundles,
            addressables_catalog,
            metadata_candidates,
            is_split_base_missing_abi,
            protection_audit,
        }
    }
}

fn build_entry_protection_audit(entries: &[SplitEntry], outer_size: u64) -> MobileProtectionAudit {
    let mut audit = MobileProtectionAudit::default();
    let mut protectors = BTreeSet::new();
    let mut storage = BTreeSet::new();
    let mut ai_models = Vec::new();
    let mut native_hooks = BTreeSet::new();
    let mut suspicious_mod_libs = BTreeSet::new();
    let mut has_pairip_marker = false;
    let mut dex_count = 0usize;
    let mut native_count = 0usize;
    let mut has_stub_hint = false;
    let mut has_il2cpp = false;
    let mut has_ccz = false;
    let mut has_flutter = false;
    let mut has_hermes = false;
    let mut has_xamarin = false;
    let mut has_godot = false;
    let mut has_unreal = false;

    for e in entries {
        let low = e.virtual_path.to_ascii_lowercase();
        if low.ends_with(".dex") {
            dex_count += 1;
        }
        if low.ends_with("libil2cpp.so") || low.ends_with("global-metadata.dat") {
            has_il2cpp = true;
        }
        if low.ends_with(".ccz")
            || low.ends_with("libcocos2djs.so")
            || low.ends_with("libcocos2dlua.so")
            || low.ends_with("libcocos2dcpp.so")
        {
            has_ccz = true;
        }
        if low.ends_with("libapp.so") || low.ends_with("libflutter.so") {
            has_flutter = true;
        }
        if low.ends_with("index.android.bundle") || low.ends_with("libhermes.so") {
            has_hermes = true;
        }
        if low.ends_with("assemblies.blob") || low.ends_with("libmonodroid.so") {
            has_xamarin = true;
        }
        if low.ends_with(".pck") || low.ends_with("libgodot_android.so") {
            has_godot = true;
        }
        if low.ends_with("libue4.so") || low.ends_with("libunreal.so") || low.ends_with(".utoc") {
            has_unreal = true;
        }
        if low.ends_with(".so") {
            native_count += 1;
            let base = low.rsplit('/').next().unwrap_or(&low);
            for (needle, label) in [
                ("dobby", "Dobby"),
                ("shadowhook", "ShadowHook"),
                ("bytehook", "ByteHook"),
                ("substrate", "Substrate"),
                ("frida", "Frida"),
                ("modmenu", "ModMenu"),
            ] {
                if base.contains(needle) {
                    native_hooks.insert(label.to_owned());
                }
            }
            if base == "libmenu.so"
                || base == "libhook_impl.so"
                || base == "libmain_hook.so"
                || base == "libfile_redirect_hook.so"
                || base.contains("modmenu")
                || base.contains("_hook")
            {
                suspicious_mod_libs.insert(e.virtual_path.clone());
            }
        }
        if low.contains("pairip") || low.ends_with("libpairipcore.so") {
            has_pairip_marker = true;
            protectors.insert("Google PairIP / Play Integrity VM".to_owned());
            if low.starts_with("assets/") && !low.ends_with(".png") && !low.ends_with(".json") {
                audit.pairip_vm_assets.push(e.virtual_path.clone());
            }
        }
        if low.contains("libdexguard") || low.contains("dexguard") {
            protectors.insert("DexGuard".to_owned());
        }
        if low.contains("libdexprotector") || low.contains("dexprotector") {
            protectors.insert("DexProtector".to_owned());
        }
        if low.contains("libsecexe") || low.contains("libsecmain") || low.contains("secneo") {
            protectors.insert("SecNeo / Bangcle".to_owned());
        }
        if low.contains("libliapp") || low.contains("liapp") {
            protectors.insert("LIAPP".to_owned());
        }
        if low.contains("libjiagu") {
            protectors.insert("Qihoo Jiagu".to_owned());
        }
        if low.ends_with("libnesec.so") || low.contains("com/netease/nis/") {
            protectors.insert("NetEase YiDun".to_owned());
        }
        if low.contains("com/github/javiersantos/piracychecker") {
            protectors.insert("PiracyChecker".to_owned());
        }
        if low.contains("libshella") || low.ends_with("libtup.so") || low.ends_with("mix.dex") {
            protectors.insert("Tencent Legu".to_owned());
        }
        if low.ends_with("libbaiduprotect.so") {
            protectors.insert("Baidu Protect".to_owned());
        }
        if low.ends_with("libexec.so") || low.ends_with("libexecmain.so") {
            protectors.insert("Ijiami".to_owned());
        }
        if low.contains("uniffi") {
            protectors.insert("Mozilla UniFFI Rust Bindings".to_owned());
        }
        if low.contains("libsqlcipher") || low.contains("sqlcipher") {
            storage.insert("SQLCipher".to_owned());
        }
        if low.contains("libmmkv") || low.contains("mmkv") {
            storage.insert("MMKV".to_owned());
        }
        if low.contains("librealm") {
            storage.insert("Realm Encrypted DB".to_owned());
        }
        if low.ends_with(".tflite")
            || low.ends_with(".onnx")
            || low.ends_with(".mnn")
            || (low.ends_with(".param") && low.contains("model"))
            || low.ends_with(".ncnn")
        {
            ai_models.push(e.virtual_path.clone());
        }
        if low.contains("stamp-cert-sha256")
            || low.contains("split_install")
            || low.contains("playcore")
            || low.contains("dynamic_feature")
        {
            has_stub_hint = true;
        }
    }
    audit.pairip_detected = has_pairip_marker;
    audit.protectors = protectors.into_iter().collect();
    audit.encrypted_storage = storage.into_iter().collect();
    ai_models.sort();
    audit.on_device_ai_models = ai_models;
    audit.native_hooks = native_hooks.into_iter().collect();
    audit.suspicious_mod_libs = suspicious_mod_libs.into_iter().collect();
    audit.engine_hint = if has_il2cpp {
        Some("unity_il2cpp".to_owned())
    } else if has_flutter {
        Some("flutter_dart".to_owned())
    } else if has_ccz {
        Some("cocos2d_ccz".to_owned())
    } else if has_hermes {
        Some("rn_hermes".to_owned())
    } else if has_xamarin {
        Some("xamarin_maui".to_owned())
    } else if has_unreal {
        Some("unreal".to_owned())
    } else if has_godot {
        Some("godot".to_owned())
    } else if dex_count > 0 {
        Some("native_java".to_owned())
    } else {
        None
    };
    audit.is_store_installer_stub = outer_size > 0
        && outer_size <= 25 * 1024 * 1024
        && dex_count <= 2
        && native_count == 0
        && has_stub_hint;
    audit
}

fn scan_bytes_contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn manifest_xml_requires_abi_split(xml: &str) -> bool {
    let low = xml.to_ascii_lowercase();
    for needle in ["requiredsplittypes=\"", "requiredsplittypes='"] {
        if let Some(pos) = low.find(needle) {
            let after = &low[pos + needle.len()..];
            let q = if needle.ends_with('"') { '"' } else { '\'' };
            if let Some(end) = after.find(q)
                && after[..end].contains("abi")
            {
                return true;
            }
        }
    }
    low.contains("issplitrequired=\"true\"")
        || low.contains("issplitrequired='true'")
        || (low.contains("com.android.vending.splits.required")
            && (low.contains("value=\"true\"") || low.contains("value='true'")))
}

fn manifest_bytes_require_abi_split(bytes: &[u8]) -> bool {
    if crate::android_axml::has_magic(bytes) {
        if let Ok(rep) = crate::android_axml::decode(bytes, true)
            && let Some(xml) = rep.xml
        {
            return manifest_xml_requires_abi_split(&xml);
        }
        return false;
    }
    if crate::aab_proto::looks_like_pb_xml(bytes) {
        if let Ok(pb) = crate::aab_proto::decode_pb_xml(bytes) {
            return manifest_xml_requires_abi_split(&pb.xml_text);
        }
        return false;
    }
    if let Ok(xml) = std::str::from_utf8(bytes) {
        return manifest_xml_requires_abi_split(xml);
    }
    false
}

fn scan_extended_protector_bytes(buf: &[u8], protectors: &mut BTreeSet<String>) {
    if scan_bytes_contains(buf, b"com/netease/nis/") || scan_bytes_contains(buf, b"libnesec.so") {
        protectors.insert("NetEase YiDun".to_owned());
    }
    if scan_bytes_contains(buf, b"com/github/javiersantos/piracychecker") {
        protectors.insert("PiracyChecker".to_owned());
    }
    if scan_bytes_contains(buf, b"libshella")
        || scan_bytes_contains(buf, b"libtup.so")
        || scan_bytes_contains(buf, b"mix.dex")
    {
        protectors.insert("Tencent Legu".to_owned());
    }
    if scan_bytes_contains(buf, b"libbaiduprotect.so") {
        protectors.insert("Baidu Protect".to_owned());
    }
    if scan_bytes_contains(buf, b"libexec.so") || scan_bytes_contains(buf, b"libexecmain.so") {
        protectors.insert("Ijiami".to_owned());
    }
    if scan_bytes_contains(buf, b"uniffi_") || scan_bytes_contains(buf, b"uniffi/") {
        protectors.insert("Mozilla UniFFI Rust Bindings".to_owned());
    }
}

/// Deep mobile protection audit across `.apk`, `.xapk`, `.apks`, `.aab`, or `.zip` packages.
/// Detects PairIP + `VMRunner.invoke` callers, store installer stubs, commercial protectors
/// (`DexGuard`/`SecNeo`/`LIAPP`), encrypted storage (`SQLCipher`/`MMKV`), on-device AI models,
/// and `\x7fKOM`-compressed native `.so` libraries.
pub fn audit_mobile_package(path: &Path) -> Result<MobileProtectionAudit> {
    let mut audit = if is_split_container_path(path) {
        let vc = VirtualSplitContainer::open(path)?;
        let outer_sz = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let mut a = build_entry_protection_audit(&vc.entries, outer_sz);
        let mut protectors: BTreeSet<String> = a.protectors.iter().cloned().collect();
        let mut storage: BTreeSet<String> = a.encrypted_storage.iter().cloned().collect();
        let mut callers = BTreeSet::new();

        // Bounded raw read of `.so` headers for `\x7fKOM` & first 8 DEX blobs for `VMRunner.invoke`.
        let file = File::open(path)?;
        let mut outer = ZipArchive::new(file)?;
        let mut dex_scanned = 0usize;
        for e in &vc.entries {
            let low = e.virtual_path.to_ascii_lowercase();
            if low.ends_with(".dex") && dex_scanned < 8 && e.size <= 32 * 1024 * 1024 {
                dex_scanned += 1;
                if let Ok(buf) = vc.read_specific(&e.inner_apk, &e.virtual_path) {
                    if scan_bytes_contains(&buf, b"com/pairip")
                        || scan_bytes_contains(&buf, b"VMRunner")
                    {
                        a.pairip_detected = true;
                        protectors.insert("Google PairIP / Play Integrity VM".to_owned());
                        if let Ok(refs) = crate::dex::DalvikReferences::parse(&buf) {
                            for ci in 0..refs.class_count().min(4096) {
                                if let Ok(cls) = refs.class_def(ci) {
                                    let desc = cls.descriptor.value.as_str();
                                    if desc.contains("pairip") || desc.contains("VMRunner") {
                                        callers.insert(desc.to_owned());
                                    }
                                }
                            }
                        }
                    }
                    if scan_bytes_contains(&buf, b"DexGuard") {
                        protectors.insert("DexGuard".to_owned());
                    }
                    if scan_bytes_contains(&buf, b"SecNeo") {
                        protectors.insert("SecNeo / Bangcle".to_owned());
                    }
                    if scan_bytes_contains(&buf, b"LIAPP") {
                        protectors.insert("LIAPP".to_owned());
                    }
                    if scan_bytes_contains(&buf, b"sqlcipher") {
                        storage.insert("SQLCipher".to_owned());
                    }
                    if scan_bytes_contains(&buf, b"MMKV") {
                        storage.insert("MMKV".to_owned());
                    }
                    scan_extended_protector_bytes(&buf, &mut protectors);
                }
            } else if low.ends_with(".so") && e.inner_apk == "<aab>" {
                let cands = [e.virtual_path.clone(), format!("base/{}", e.virtual_path)];
                for c in &cands {
                    if let Ok(mut ze) = outer.by_name(c) {
                        let mut h = [0u8; 16];
                        if ze.read(&mut h).unwrap_or(0) >= 13 && crate::komprese::has_magic(&h) {
                            a.komprese_so_count += 1;
                        }
                        break;
                    }
                }
            } else if low.ends_with(".so")
                && e.size <= 32 * 1024 * 1024
                && let Ok(sb) = vc.read_specific(&e.inner_apk, &e.virtual_path)
            {
                scan_extended_protector_bytes(&sb, &mut protectors);
            }
        }
        let has_so = vc
            .entries
            .iter()
            .any(|e| e.virtual_path.to_ascii_lowercase().ends_with(".so"));
        let req_abi = vc
            .read_entry("AndroidManifest.xml")
            .or_else(|_| vc.read_specific("<aab>", "base/manifest/AndroidManifest.xml"))
            .is_ok_and(|b| manifest_bytes_require_abi_split(&b));
        a.is_split_base_missing_abi = req_abi && !has_so;
        a.protectors = protectors.into_iter().collect();
        a.encrypted_storage = storage.into_iter().collect();
        a.vm_runner_callers = callers.into_iter().take(64).collect();
        a
    } else {
        let outer_sz = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let mut zip = ZipArchive::new(File::open(path)?)?;
        let mut entries = Vec::new();
        let mut dex_blobs = Vec::new();
        let mut manifest_bytes = None;
        let mut so_uniffi_hit = false;
        let mut has_so = false;
        let mut kom_count = 0usize;
        for i in 0..zip.len().min(MAX_INDEXED_ENTRIES) {
            let Ok(mut e) = zip.by_index(i) else { continue };
            if e.is_dir() {
                continue;
            }
            let Ok(nm) = e.name().map(|c| c.into_owned()) else {
                continue;
            };
            let sz = e.size();
            let csz = e.compressed_size();
            let low = nm.to_ascii_lowercase();
            if low.ends_with(".so") {
                has_so = true;
                let mut h = [0u8; 4096];
                let got = e.read(&mut h).unwrap_or(0);
                if got >= 13 && crate::komprese::has_magic(&h[..got]) {
                    kom_count += 1;
                }
                let head_slice = &h[..got];
                for (sig, label) in [
                    (&b"DobbyHook"[..], "Dobby"),
                    (&b"shadowhook_hook"[..], "ShadowHook"),
                    (&b"bytehook_hook"[..], "ByteHook"),
                    (&b"MSHookFunction"[..], "Substrate"),
                    (&b"frida-agent"[..], "Frida"),
                ] {
                    if scan_bytes_contains(head_slice, sig) {
                        entries.push(SplitEntry {
                            inner_apk: "<hook_sig>".to_owned(),
                            virtual_path: format!(
                                "lib/arm64-v8a/lib{}.so",
                                label.to_ascii_lowercase()
                            ),
                            compressed_size: 0,
                            size: 0,
                        });
                    }
                }
                if !so_uniffi_hit && sz <= 32 * 1024 * 1024 {
                    if scan_bytes_contains(head_slice, b"uniffi_") {
                        so_uniffi_hit = true;
                    } else {
                        let mut rest = Vec::new();
                        if e.take(32 * 1024 * 1024).read_to_end(&mut rest).is_ok()
                            && scan_bytes_contains(&rest, b"uniffi_")
                        {
                            so_uniffi_hit = true;
                        }
                    }
                }
            } else if nm == "AndroidManifest.xml" && sz <= 16 * 1024 * 1024 {
                let mut buf = Vec::new();
                if e.read_to_end(&mut buf).is_ok() {
                    manifest_bytes = Some(buf);
                }
            } else if low.ends_with(".dex") && dex_blobs.len() < 8 && sz <= 32 * 1024 * 1024 {
                let mut buf = Vec::new();
                if e.read_to_end(&mut buf).is_ok() {
                    dex_blobs.push(buf);
                }
            }
            entries.push(SplitEntry {
                inner_apk: "<apk>".to_owned(),
                virtual_path: nm,
                compressed_size: csz,
                size: sz,
            });
        }
        let mut a = build_entry_protection_audit(&entries, outer_sz);
        a.komprese_so_count = kom_count;
        a.is_split_base_missing_abi =
            !has_so && manifest_bytes.is_some_and(|b| manifest_bytes_require_abi_split(&b));
        let mut protectors: BTreeSet<String> = a.protectors.iter().cloned().collect();
        if so_uniffi_hit {
            protectors.insert("Mozilla UniFFI Rust Bindings".to_owned());
        }
        let mut storage: BTreeSet<String> = a.encrypted_storage.iter().cloned().collect();
        let mut callers = BTreeSet::new();
        for buf in &dex_blobs {
            if scan_bytes_contains(buf, b"com/pairip") || scan_bytes_contains(buf, b"VMRunner") {
                a.pairip_detected = true;
                protectors.insert("Google PairIP / Play Integrity VM".to_owned());
                if let Ok(refs) = crate::dex::DalvikReferences::parse(buf) {
                    for ci in 0..refs.class_count().min(4096) {
                        if let Ok(cls) = refs.class_def(ci) {
                            let desc = cls.descriptor.value.as_str();
                            if desc.contains("pairip") || desc.contains("VMRunner") {
                                callers.insert(desc.to_owned());
                            }
                        }
                    }
                }
            }
            if scan_bytes_contains(buf, b"DexGuard") {
                protectors.insert("DexGuard".to_owned());
            }
            if scan_bytes_contains(buf, b"SecNeo") {
                protectors.insert("SecNeo / Bangcle".to_owned());
            }
            if scan_bytes_contains(buf, b"LIAPP") {
                protectors.insert("LIAPP".to_owned());
            }
            if scan_bytes_contains(buf, b"sqlcipher") {
                storage.insert("SQLCipher".to_owned());
            }
            if scan_bytes_contains(buf, b"MMKV") {
                storage.insert("MMKV".to_owned());
            }
            scan_extended_protector_bytes(buf, &mut protectors);
        }
        a.protectors = protectors.into_iter().collect();
        a.encrypted_storage = storage.into_iter().collect();
        a.vm_runner_callers = callers.into_iter().take(64).collect();
        a
    };
    if audit.pairip_detected && audit.vm_runner_callers.is_empty() {
        audit
            .vm_runner_callers
            .push("com.pairip.VMRunner.invoke (marker detected)".to_owned());
    }
    Ok(audit)
}

/// Inspect a `.xapk`, `.apks`, `.aab`, or nested-APK `.zip` container.
pub fn inspect_split_apk(path: &Path) -> Result<SplitApkReport> {
    Ok(VirtualSplitContainer::open(path)?.report())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    fn make_zip(items: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            let opt =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            for (n, data) in items {
                zw.start_file(*n, opt).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn merges_synthetic_xapk_base_and_abi_split_in_memory() {
        let base_apk = make_zip(&[
            ("AndroidManifest.xml", b"MANIFEST_STUB"),
            ("classes.dex", b"dex\n035\0"),
            ("classes2.dex", b"dex\n035\0"),
            ("assets/aa/catalog.json", b"{}"),
            (
                "assets/bin/Data/Managed/Metadata/global-metadata.dat",
                b"decoy",
            ),
        ]);
        let arm_apk = make_zip(&[
            ("AndroidManifest.xml", b"SPLIT_MANIFEST"),
            ("lib/armeabi-v7a/libil2cpp.so", b"\x7fELF"),
        ]);
        let xapk = make_zip(&[
            (
                "manifest.json",
                br#"{"package_name":"com.demo.game","version_name":"1.0.0"}"#,
            ),
            ("com.demo.game.apk", &base_apk),
            ("config.armeabi_v7a.apk", &arm_apk),
        ]);
        let tmp = std::env::temp_dir().join(format!("cuts_split_test_{}.xapk", std::process::id()));
        fs::write(&tmp, &xapk).unwrap();

        assert!(is_split_container_path(&tmp));
        let vc = VirtualSplitContainer::open(&tmp).unwrap();
        let rep = vc.report();
        assert_eq!(rep.package_name.as_deref(), Some("com.demo.game"));
        assert_eq!(rep.abis, vec!["armeabi-v7a"]);
        assert_eq!(rep.dex_files.len(), 2);
        assert_eq!(
            vc.read_entry("AndroidManifest.xml").unwrap(),
            b"MANIFEST_STUB"
        );
        assert_eq!(vc.find_by_suffix("libil2cpp.so").len(), 1);
        assert_eq!(
            vc.read_entry("lib/armeabi-v7a/libil2cpp.so").unwrap(),
            b"\x7fELF"
        );
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn wave9_2_single_apk_unification_and_hook_audit() {
        let single_apk = make_zip(&[
            ("AndroidManifest.xml", b"MANIFEST"),
            ("classes.dex", b"dex\n035\0"),
            ("assets/ui.pvr.ccz", b"CCZ!"),
            ("lib/arm64-v8a/libdobby.so", b"\x7fELF"),
            ("lib/arm64-v8a/libmenu.so", b"\x7fELF"),
        ]);
        let tmp =
            std::env::temp_dir().join(format!("cuts_single_apk_w92_{}.apk", std::process::id()));
        fs::write(&tmp, &single_apk).unwrap();

        let rep = inspect_split_apk(&tmp).unwrap();
        assert_eq!(rep.container_kind, "apk");
        assert_eq!(rep.dex_files.len(), 1);
        assert_eq!(rep.native_libs.len(), 2);
        assert_eq!(
            rep.protection_audit.engine_hint.as_deref(),
            Some("cocos2d_ccz")
        );
        assert!(
            rep.protection_audit
                .native_hooks
                .iter()
                .any(|h| h == "Dobby")
        );
        assert!(
            rep.protection_audit
                .suspicious_mod_libs
                .iter()
                .any(|l| l.contains("libmenu.so"))
        );
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn detects_split_base_missing_abi_and_extended_protectors() {
        let apk = make_zip(&[
            (
                "AndroidManifest.xml",
                br#"<?xml version="1.0"?><manifest package="com.demo.split" android:requiredSplitTypes="base__abi"/>"#,
            ),
            (
                "classes.dex",
                b"dex\n035\0 com/netease/nis/ com/github/javiersantos/piracychecker uniffi_demo",
            ),
        ]);
        let tmp =
            std::env::temp_dir().join(format!("cuts_split_base_test_{}.apk", std::process::id()));
        fs::write(&tmp, &apk).unwrap();
        let aud = audit_mobile_package(&tmp).unwrap();
        let _ = fs::remove_file(&tmp);

        assert!(aud.is_split_base_missing_abi);
        assert!(aud.protectors.iter().any(|p| p == "NetEase YiDun"));
        assert!(aud.protectors.iter().any(|p| p == "PiracyChecker"));
        assert!(
            aud.protectors
                .iter()
                .any(|p| p == "Mozilla UniFFI Rust Bindings")
        );
    }
}

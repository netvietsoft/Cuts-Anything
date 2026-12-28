//! Deterministic, bounded raw asset extraction from APK/XAPK/APKS and installed CDS packs.
//!
//! This module deliberately keeps original bytes. Higher-level decoders can use the
//! provenance in `report.json` to turn Unity, FMOD, BLK, and other formats into media.

use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

const MAX_ARCHIVE_ENTRIES: usize = 65_536;
const MAX_INNER_APK_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_ENTRY_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_ZIP_RATIO: u64 = 100;
const MAX_PACKS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetKindFilter {
    All,
    Images,
    Audio,
    Models,
    Config,
}

impl AssetKindFilter {
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "images" | "image" => Ok(Self::Images),
            "audio" => Ok(Self::Audio),
            "models" | "model" => Ok(Self::Models),
            "config" => Ok(Self::Config),
            _ => bail!("unknown asset kind: {value}"),
        }
    }

    fn allows(self, kind: &str) -> bool {
        matches!(self, Self::All)
            || matches!(
                (self, kind),
                (Self::Images, "images")
                    | (Self::Audio, "audio")
                    | (Self::Models, "models")
                    | (Self::Config, "config")
            )
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AssetExtractOptions {
    /// Zero means no count limit (byte and entry safety caps still apply).
    pub limit: usize,
    pub kind: AssetKindFilter,
}

impl Default for AssetExtractOptions {
    fn default() -> Self {
        Self {
            limit: 0,
            kind: AssetKindFilter::All,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetRecord {
    pub source_container: String,
    pub virtual_path: String,
    pub kind: String,
    pub format: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    pub source_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetExtractReport {
    pub status: String,
    pub input: String,
    pub output: String,
    pub found: usize,
    pub attempted: usize,
    pub exported: usize,
    pub raw_copied: usize,
    pub encrypted: usize,
    pub unsupported: usize,
    pub failed: usize,
    pub skipped_limit: usize,
    pub skipped_filter: usize,
    pub records: Vec<AssetRecord>,
}

impl AssetExtractReport {
    fn new(input: &Path, output: &Path) -> Self {
        Self {
            status: "ok".to_owned(),
            input: input.display().to_string(),
            output: output.display().to_string(),
            found: 0,
            attempted: 0,
            exported: 0,
            raw_copied: 0,
            encrypted: 0,
            unsupported: 0,
            failed: 0,
            skipped_limit: 0,
            skipped_filter: 0,
            records: Vec::new(),
        }
    }

    fn finish(&mut self, output: &Path) -> Result<()> {
        self.records.sort_by(|a, b| {
            (&a.source_container, &a.virtual_path).cmp(&(&b.source_container, &b.virtual_path))
        });
        self.status = if self.failed > 0
            || self.encrypted > 0
            || self.unsupported > 0
            || self.skipped_limit > 0
        {
            "partial".to_owned()
        } else {
            "ok".to_owned()
        };
        fs::create_dir_all(output)?;
        fs::write(output.join("report.json"), serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}

struct ExtractContext<'a> {
    output: &'a Path,
    options: AssetExtractOptions,
    report: AssetExtractReport,
    written_bytes: u64,
}

fn hex_sha(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
    }
    Ok(hex_sha(&digest.finalize()))
}

fn valid_virtual_path(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains('\0')
        || name.contains('\\')
    {
        return false;
    }
    let mut first = true;
    for part in name.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return false;
        }
        if first && part.contains(':') {
            return false;
        }
        first = false;
    }
    true
}

fn is_symlink(mode: Option<u32>) -> bool {
    mode.is_some_and(|m| m & 0o170000 == 0o120000)
}

fn classify(name: &str) -> Option<(&'static str, &'static str, bool)> {
    let ext = name
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())?;
    let out = match ext.as_str() {
        "png" | "webp" | "jpg" | "jpeg" | "gif" | "bmp" | "ktx" | "ktx2" | "dds" | "pvr"
        | "pkm" | "astc" => ("images", "img", false),
        "ogg" | "mp3" | "wav" | "m4a" | "flac" | "aac" => ("audio", "audio", false),
        "gltf" | "glb" | "fbx" | "obj" => ("models", "models", false),
        "json" | "xml" | "csv" | "txt" | "lua" | "vso" | "swl" => ("config", "config", false),
        "ttf" | "otf" | "woff" | "woff2" => ("config", "config", false),
        "csb" | "blu" | "knm" | "ffm" | "ffsb" | "bank" | "fsb" | "mesh3d" | "skel" | "ypm"
        | "bundle" | "unity3d" | "assets" => ("raw", "raw", true),
        _ => {
            let low = name.to_ascii_lowercase();
            if low.starts_with("assets/") || low.contains("/assets/") {
                ("raw", "raw", true)
            } else {
                return None;
            }
        }
    };
    Some(out)
}

fn safe_filename(container: &str, virtual_path: &str, index: usize) -> String {
    let original = virtual_path.rsplit('/').next().unwrap_or("asset");
    let (stem, ext) = original.rsplit_once('.').unwrap_or((original, "bin"));
    let mut clean: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(72)
        .collect();
    if clean.is_empty() {
        clean = "asset".to_owned();
    }
    let ext: String = ext
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(12)
        .collect();
    let hash = Sha256::digest(format!("{container}::{virtual_path}::{index}").as_bytes());
    format!(
        "{clean}__{}.{}",
        &hex_sha(&hash)[..12],
        if ext.is_empty() { "bin" } else { &ext }
    )
}

fn pack_id_for_source(source: &str, pack_hash: Option<&str>) -> Option<String> {
    pack_hash?;
    let path = Path::new(source);
    let stem = path.file_stem()?.to_string_lossy();
    if let Some((id, _)) = stem.split_once("__") {
        return Some(id.to_owned());
    }
    path.parent()
        .and_then(Path::file_name)
        .map(|x| x.to_string_lossy().to_string())
        .or_else(|| Some(stem.to_string()))
}

fn failure_record(
    source: &str,
    path: &str,
    kind: &str,
    format: &str,
    size: u64,
    pack_hash: Option<&str>,
    status: &str,
    reason: impl Into<String>,
) -> AssetRecord {
    AssetRecord {
        source_container: source.to_owned(),
        virtual_path: path.to_owned(),
        kind: kind.to_owned(),
        format: format.to_owned(),
        status: status.to_owned(),
        output_path: None,
        source_bytes: size,
        source_sha256: None,
        output_sha256: None,
        pack_sha256: pack_hash.map(str::to_owned),
        pack_id: pack_id_for_source(source, pack_hash),
        reason: Some(reason.into()),
    }
}

fn export_plxe_entry<R: Read>(
    entry: &mut R,
    first: &[u8],
    source: &str,
    name: &str,
    kind: &str,
    format: &str,
    size: u64,
    pack_hash: Option<&str>,
    index: usize,
    cx: &mut ExtractContext<'_>,
) -> Result<AssetRecord> {
    let mut raw = Vec::with_capacity((size as usize).min(4 * 1024 * 1024));
    raw.extend_from_slice(first);
    entry
        .take(MAX_ENTRY_BYTES - first.len() as u64 + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("ZIP read/CRC: {name}"))?;
    ensure!(raw.len() as u64 == size, "PLXE ZIP size mismatch");
    let inspection = crate::plxe::inspect_plxe_bytes(&raw)?;
    let (bytes, status, bucket, reason) = match inspection.status {
        "zstd" => (
            crate::plxe::decode_plxe_bytes(&raw)?,
            "exported",
            if kind == "raw" {
                "raw"
            } else if kind == "images" {
                "img"
            } else {
                kind
            },
            Some("PLXE 0x00040004 Zstd decoded".to_owned()),
        ),
        "encrypted" => (
            raw.clone(),
            "encrypted",
            "raw",
            Some(inspection.reason.to_owned()),
        ),
        _ => (
            raw.clone(),
            "unsupported",
            "raw",
            Some(inspection.reason.to_owned()),
        ),
    };
    ensure!(
        cx.written_bytes.saturating_add(bytes.len() as u64) <= MAX_TOTAL_BYTES,
        "total byte cap after PLXE decoding"
    );
    let relative = PathBuf::from(bucket).join(safe_filename(source, name, index));
    let target = cx.output.join(&relative);
    let parent = target.parent().context("output has no parent")?;
    fs::create_dir_all(parent)?;
    ensure!(
        !fs::symlink_metadata(parent)?.file_type().is_symlink(),
        "output bucket is a symlink"
    );
    let temp = target.with_extension(format!(
        "{}.part",
        target.extension().and_then(|x| x.to_str()).unwrap_or("bin")
    ));
    let write_result = (|| -> Result<()> {
        fs::write(&temp, &bytes)?;
        let expected = hex_sha(&Sha256::digest(&bytes));
        if target.exists() {
            ensure!(
                sha256_file(&target)? == expected,
                "existing output differs: {}",
                target.display()
            );
            fs::remove_file(&temp)?;
        } else {
            fs::rename(&temp, &target)?;
        }
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_result?;
    cx.written_bytes += bytes.len() as u64;
    Ok(AssetRecord {
        source_container: source.to_owned(),
        virtual_path: name.to_owned(),
        kind: kind.to_owned(),
        format: format.to_owned(),
        status: status.to_owned(),
        output_path: Some(relative.to_string_lossy().replace('\\', "/")),
        source_bytes: size,
        source_sha256: Some(hex_sha(&Sha256::digest(&raw))),
        output_sha256: Some(hex_sha(&Sha256::digest(&bytes))),
        pack_sha256: pack_hash.map(str::to_owned),
        pack_id: pack_id_for_source(source, pack_hash),
        reason,
    })
}

fn process_archive<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    source: &str,
    nested_apks: bool,
    pack_hash: Option<&str>,
    depth: usize,
    cx: &mut ExtractContext<'_>,
) -> Result<()> {
    ensure!(depth <= 2, "nested archive depth exceeded");
    ensure!(
        archive.len() <= MAX_ARCHIVE_ENTRIES,
        "archive has too many entries"
    );
    for index in 0..archive.len() {
        let (name, size, compressed, mode, is_dir) = {
            let e = archive.by_index_raw(index)?;
            (
                e.name()?.into_owned(),
                e.size(),
                e.compressed_size(),
                e.unix_mode(),
                e.is_dir(),
            )
        };
        if is_dir {
            continue;
        }
        let format = name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_else(|| "unknown".to_owned());
        if nested_apks && name.to_ascii_lowercase().ends_with(".apk") {
            if !valid_virtual_path(&name)
                || is_symlink(mode)
                || size > MAX_INNER_APK_BYTES
                || (compressed > 0
                    && size > compressed.saturating_mul(MAX_ZIP_RATIO)
                    && size > 1024 * 1024)
            {
                cx.report.failed += 1;
                cx.report.records.push(failure_record(
                    source,
                    &name,
                    "container",
                    &format,
                    size,
                    pack_hash,
                    "failed",
                    "unsafe or oversized nested APK",
                ));
                continue;
            }
            let mut bytes = Vec::with_capacity((size as usize).min(4 * 1024 * 1024));
            let read_result = archive.by_index(index).and_then(|entry| {
                entry
                    .take(MAX_INNER_APK_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .map_err(zip::result::ZipError::Io)
            });
            if let Err(err) = read_result {
                cx.report.failed += 1;
                cx.report.records.push(failure_record(
                    source,
                    &name,
                    "container",
                    &format,
                    size,
                    pack_hash,
                    "failed",
                    format!("nested APK read/CRC: {err}"),
                ));
                continue;
            }
            if bytes.len() as u64 > MAX_INNER_APK_BYTES {
                cx.report.failed += 1;
                cx.report.records.push(failure_record(
                    source,
                    &name,
                    "container",
                    &format,
                    size,
                    pack_hash,
                    "failed",
                    "nested APK byte cap",
                ));
                continue;
            }
            match ZipArchive::new(Cursor::new(bytes)) {
                Ok(mut inner) => {
                    let nested_source = format!("{source}::{name}");
                    if let Err(err) =
                        process_archive(&mut inner, &nested_source, false, pack_hash, depth + 1, cx)
                    {
                        cx.report.failed += 1;
                        cx.report.records.push(failure_record(
                            source,
                            &name,
                            "container",
                            &format,
                            size,
                            pack_hash,
                            "failed",
                            err.to_string(),
                        ));
                    }
                }
                Err(err) => {
                    cx.report.failed += 1;
                    cx.report.records.push(failure_record(
                        source,
                        &name,
                        "container",
                        &format,
                        size,
                        pack_hash,
                        "failed",
                        format!("nested APK format: {err}"),
                    ));
                }
            }
            continue;
        }
        let Some((kind, bucket, is_raw)) = classify(&name) else {
            continue;
        };
        cx.report.found += 1;
        if !valid_virtual_path(&name) || is_symlink(mode) {
            cx.report.failed += 1;
            cx.report.records.push(failure_record(
                source,
                &name,
                kind,
                &format,
                size,
                pack_hash,
                "failed",
                "unsafe virtual path or ZIP symlink",
            ));
            continue;
        }
        if !cx.options.kind.allows(kind) {
            cx.report.skipped_filter += 1;
            cx.report.records.push(failure_record(
                source,
                &name,
                kind,
                &format,
                size,
                pack_hash,
                "skipped_filter",
                "excluded by --kind",
            ));
            continue;
        }
        if cx.options.limit != 0 && cx.report.attempted >= cx.options.limit {
            cx.report.skipped_limit += 1;
            cx.report.records.push(failure_record(
                source,
                &name,
                kind,
                &format,
                size,
                pack_hash,
                "skipped_limit",
                "asset count limit",
            ));
            continue;
        }
        cx.report.attempted += 1;
        if size > MAX_ENTRY_BYTES
            || (compressed > 0
                && size > compressed.saturating_mul(MAX_ZIP_RATIO)
                && size > 1024 * 1024)
            || cx.written_bytes.saturating_add(size) > MAX_TOTAL_BYTES
        {
            cx.report.failed += 1;
            cx.report.records.push(failure_record(
                source,
                &name,
                kind,
                &format,
                size,
                pack_hash,
                "failed",
                "entry, ratio, or total byte cap",
            ));
            continue;
        }
        let mut entry = match archive.by_index(index) {
            Ok(entry) => entry,
            Err(err) => {
                cx.report.failed += 1;
                cx.report.records.push(failure_record(
                    source,
                    &name,
                    kind,
                    &format,
                    size,
                    pack_hash,
                    "failed",
                    format!("ZIP entry: {err}"),
                ));
                continue;
            }
        };
        let mut first = [0u8; 4];
        let first_n = match (|| -> std::io::Result<usize> {
            let mut count = 0;
            while count < first.len() {
                let n = entry.read(&mut first[count..])?;
                if n == 0 {
                    break;
                }
                count += n;
            }
            Ok(count)
        })() {
            Ok(n) => n,
            Err(err) => {
                cx.report.failed += 1;
                cx.report.records.push(failure_record(
                    source,
                    &name,
                    kind,
                    &format,
                    size,
                    pack_hash,
                    "failed",
                    format!("ZIP read/CRC: {err}"),
                ));
                continue;
            }
        };
        if &first[..first_n] == b"PLXE" {
            match export_plxe_entry(
                &mut entry,
                &first[..first_n],
                source,
                &name,
                kind,
                &format,
                size,
                pack_hash,
                index,
                cx,
            ) {
                Ok(record) => {
                    match record.status.as_str() {
                        "encrypted" => cx.report.encrypted += 1,
                        "unsupported" => cx.report.unsupported += 1,
                        _ => cx.report.exported += 1,
                    }
                    cx.report.records.push(record);
                }
                Err(err) => {
                    cx.report.failed += 1;
                    cx.report.records.push(failure_record(
                        source,
                        &name,
                        kind,
                        &format,
                        size,
                        pack_hash,
                        "failed",
                        err.to_string(),
                    ));
                }
            }
            continue;
        }
        let relative = PathBuf::from(bucket).join(safe_filename(source, &name, index));
        let target = cx.output.join(&relative);
        let Some(parent) = target.parent() else {
            bail!("output has no parent");
        };
        fs::create_dir_all(parent)?;
        ensure!(
            !fs::symlink_metadata(parent)?.file_type().is_symlink(),
            "output bucket is a symlink"
        );
        let temp = target.with_extension(format!(
            "{}.part",
            target.extension().and_then(|x| x.to_str()).unwrap_or("bin")
        ));
        let result = (|| -> Result<(String, u64)> {
            let mut out = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temp)?;
            let mut digest = Sha256::new();
            let mut total = first_n as u64;
            out.write_all(&first[..first_n])?;
            digest.update(&first[..first_n]);
            let mut buffer = [0u8; 64 * 1024];
            loop {
                let n = entry
                    .read(&mut buffer)
                    .with_context(|| format!("ZIP read/CRC: {name}"))?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                ensure!(
                    total <= MAX_ENTRY_BYTES && cx.written_bytes + total <= MAX_TOTAL_BYTES,
                    "byte cap during stream"
                );
                out.write_all(&buffer[..n])?;
                digest.update(&buffer[..n]);
            }
            ensure!(
                total == size,
                "ZIP size mismatch: expected {size}, read {total}"
            );
            out.flush()?;
            drop(out);
            let digest = hex_sha(&digest.finalize());
            if target.exists() {
                ensure!(
                    sha256_file(&target)? == digest,
                    "existing output differs: {}",
                    target.display()
                );
                fs::remove_file(&temp)?;
            } else {
                fs::rename(&temp, &target)?;
            }
            Ok((digest, total))
        })();
        match result {
            Ok((digest, total)) => {
                cx.written_bytes += total;
                let status = if is_raw { "raw_copied" } else { "exported" };
                match status {
                    "raw_copied" => {
                        cx.report.raw_copied += 1;
                        cx.report.unsupported += 1;
                    }
                    _ => cx.report.exported += 1,
                }
                cx.report.records.push(AssetRecord {
                    source_container: source.to_owned(),
                    virtual_path: name,
                    kind: kind.to_owned(),
                    format,
                    status: status.to_owned(),
                    output_path: Some(relative.to_string_lossy().replace('\\', "/")),
                    source_bytes: total,
                    source_sha256: Some(digest.clone()),
                    output_sha256: Some(digest),
                    pack_sha256: pack_hash.map(str::to_owned),
                    pack_id: pack_id_for_source(source, pack_hash),
                    reason: if is_raw {
                        Some("custom format kept as raw bytes".to_owned())
                    } else {
                        None
                    },
                });
            }
            Err(err) => {
                let _ = fs::remove_file(&temp);
                cx.report.failed += 1;
                cx.report.records.push(failure_record(
                    source,
                    &name,
                    kind,
                    &format,
                    size,
                    pack_hash,
                    "failed",
                    err.to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// P2: copy recognizable assets from a direct APK or from every nested APK in XAPK/APKS.
pub fn extract_apk_assets(
    input: &Path,
    output: &Path,
    options: AssetExtractOptions,
) -> Result<AssetExtractReport> {
    let ext = input
        .extension()
        .and_then(|x| x.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    ensure!(
        matches!(ext.as_str(), "apk" | "xapk" | "apks" | "zip"),
        "asset input must be APK/XAPK/APKS/ZIP"
    );
    let mut archive =
        ZipArchive::new(File::open(input).with_context(|| format!("open {}", input.display()))?)?;
    let mut cx = ExtractContext {
        output,
        options,
        report: AssetExtractReport::new(input, output),
        written_bytes: 0,
    };
    process_archive(
        &mut archive,
        &input.display().to_string(),
        ext != "apk",
        None,
        0,
        &mut cx,
    )?;
    cx.report.finish(output)?;
    Ok(cx.report)
}

fn collect_pack_paths(input: &Path, paths: &mut Vec<PathBuf>, depth: usize) -> Result<()> {
    ensure!(depth <= 12, "CDS directory depth exceeded");
    let meta = fs::symlink_metadata(input)?;
    ensure!(
        !meta.file_type().is_symlink(),
        "CDS input contains a symlink: {}",
        input.display()
    );
    if meta.is_file() {
        if input
            .extension()
            .and_then(|x| x.to_str())
            .is_some_and(|x| x.eq_ignore_ascii_case("zip"))
        {
            ensure!(paths.len() < MAX_PACKS, "too many CDS packs");
            paths.push(input.to_path_buf());
        }
        return Ok(());
    }
    ensure!(meta.is_dir(), "CDS input is not a file or directory");
    let mut children: Vec<_> = fs::read_dir(input)?.collect::<std::io::Result<_>>()?;
    children.sort_by_key(|e| e.file_name());
    for child in children {
        collect_pack_paths(&child.path(), paths, depth + 1)?;
    }
    Ok(())
}

/// P3a: unpack ZIP packs already present under `Updates/packs/installed` or a supplied directory.
pub fn unpack_cds_packs(
    input: &Path,
    output: &Path,
    options: AssetExtractOptions,
) -> Result<AssetExtractReport> {
    let mut paths = Vec::new();
    collect_pack_paths(input, &mut paths, 0)?;
    ensure!(
        !paths.is_empty(),
        "no CDS ZIP packs found at {}",
        input.display()
    );
    let mut cx = ExtractContext {
        output,
        options,
        report: AssetExtractReport::new(input, output),
        written_bytes: 0,
    };
    for path in paths {
        let source = path.display().to_string();
        let hash = match sha256_file(&path) {
            Ok(h) => h,
            Err(err) => {
                cx.report.failed += 1;
                cx.report.records.push(failure_record(
                    &source,
                    "<pack>",
                    "container",
                    "zip",
                    0,
                    None,
                    "failed",
                    err.to_string(),
                ));
                continue;
            }
        };
        match File::open(&path)
            .and_then(|file| ZipArchive::new(file).map_err(std::io::Error::other))
        {
            Ok(mut archive) => {
                if let Err(err) =
                    process_archive(&mut archive, &source, false, Some(&hash), 0, &mut cx)
                {
                    cx.report.failed += 1;
                    cx.report.records.push(failure_record(
                        &source,
                        "<pack>",
                        "container",
                        "zip",
                        0,
                        Some(&hash),
                        "failed",
                        err.to_string(),
                    ));
                }
            }
            Err(err) => {
                cx.report.failed += 1;
                cx.report.records.push(failure_record(
                    &source,
                    "<pack>",
                    "container",
                    "zip",
                    0,
                    Some(&hash),
                    "failed",
                    err.to_string(),
                ));
            }
        }
    }
    cx.report.finish(output)?;
    Ok(cx.report)
}

#[derive(Debug, Clone, Deserialize)]
pub struct CdsManifest {
    pub packs: Vec<CdsManifestPack>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CdsManifestPack {
    pub id: String,
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdsDownloadEntry {
    pub id: String,
    pub url: String,
    pub expected_size: u64,
    pub expected_sha256: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdsDownloadReport {
    pub status: String,
    pub manifest: String,
    pub downloaded: usize,
    pub reused: usize,
    pub failed: usize,
    pub entries: Vec<CdsDownloadEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extraction: Option<AssetExtractReport>,
}

fn validate_pack(
    pack: &CdsManifestPack,
    allow_hosts: &[String],
    allow_http_localhost: bool,
) -> Result<()> {
    ensure!(
        !pack.id.is_empty()
            && pack.id.len() <= 120
            && pack
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "invalid pack id"
    );
    ensure!(
        pack.sha256.len() == 64 && pack.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid SHA-256 for pack {}",
        pack.id
    );
    ensure!(
        pack.size > 0 && pack.size <= MAX_INNER_APK_BYTES,
        "invalid size for pack {}",
        pack.id
    );
    let (scheme, rest) = pack.url.split_once("://").context("CDS URL needs scheme")?;
    ensure!(
        matches!(scheme, "https" | "http"),
        "CDS URL must use HTTP(S)"
    );
    let authority = rest.split('/').next().unwrap_or("");
    ensure!(
        !authority.is_empty()
            && !authority.contains('@')
            && !authority.contains('#')
            && !authority.contains('?')
            && !authority.contains('\\'),
        "invalid CDS URL authority"
    );
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    ensure!(
        !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'),
        "invalid CDS URL host"
    );
    if scheme == "http" {
        ensure!(
            allow_http_localhost && matches!(host.as_str(), "localhost" | "127.0.0.1"),
            "HTTP is allowed only for local mock servers"
        );
    } else {
        ensure!(
            allow_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)),
            "CDS host {host} is not in --allow-host list"
        );
    }
    Ok(())
}

fn download_once(
    agent: &ureq::Agent,
    pack: &CdsManifestPack,
    target: &Path,
) -> Result<&'static str> {
    if target.exists()
        && fs::metadata(target)?.len() == pack.size
        && sha256_file(target)?.eq_ignore_ascii_case(&pack.sha256)
    {
        return Ok("reused");
    }
    let part = target.with_extension("zip.part");
    let mut offset = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
    if offset > pack.size {
        fs::remove_file(&part)?;
        offset = 0;
    }
    let mut request = agent.get(&pack.url);
    if offset > 0 {
        request = request.set("Range", &format!("bytes={offset}-"));
    }
    let response = request
        .call()
        .with_context(|| format!("GET {}", pack.url))?;
    let status = response.status();
    if offset > 0 && status == 206 {
        let expected = format!("bytes {offset}-");
        ensure!(
            response
                .header("Content-Range")
                .is_some_and(|h| h.starts_with(&expected)),
            "invalid Content-Range for resumed pack"
        );
    } else if status == 200 {
        offset = 0;
    } else {
        bail!("unexpected HTTP status {status} for pack {}", pack.id);
    }
    let mut out = OpenOptions::new()
        .create(true)
        .write(true)
        .append(offset > 0)
        .truncate(offset == 0)
        .open(&part)?;
    let mut reader = response
        .into_reader()
        .take(pack.size.saturating_sub(offset) + 1);
    let copied = std::io::copy(&mut reader, &mut out)?;
    out.flush()?;
    ensure!(
        offset + copied == pack.size,
        "download size mismatch for pack {}: {} vs {}",
        pack.id,
        offset + copied,
        pack.size
    );
    drop(out);
    if !sha256_file(&part)?.eq_ignore_ascii_case(&pack.sha256) {
        fs::remove_file(&part)?;
        bail!("download SHA-256 mismatch for pack {}", pack.id);
    }
    if target.exists() {
        fs::remove_file(target)?;
    }
    fs::rename(&part, target)?;
    Ok("downloaded")
}

/// P3b: retrieve packs listed in a supplied JSON manifest. A host allowlist is mandatory for HTTPS.
/// `allow_http_localhost` exists only for local mock-server tests. Redirects are disabled.
pub fn download_cds_manifest(
    manifest: &Path,
    output: &Path,
    allow_hosts: &[String],
    allow_http_localhost: bool,
    unpack: bool,
) -> Result<CdsDownloadReport> {
    let raw = fs::read(manifest)?;
    ensure!(
        !raw.starts_with(b"PLXE"),
        "PLXE manifest requires the P4 decoder before CDS download"
    );
    ensure!(raw.len() <= 16 * 1024 * 1024, "CDS manifest exceeds 16 MiB");
    let manifest_data: CdsManifest =
        serde_json::from_slice(&raw).context("parse CDS JSON manifest")?;
    ensure!(
        !manifest_data.packs.is_empty() && manifest_data.packs.len() <= MAX_PACKS,
        "invalid CDS pack count"
    );
    for pack in &manifest_data.packs {
        validate_pack(pack, allow_hosts, allow_http_localhost)?;
    }
    let mut packs = manifest_data.packs;
    packs.sort_by(|a, b| (&a.id, &a.url).cmp(&(&b.id, &b.url)));
    for pair in packs.windows(2) {
        ensure!(
            pair[0].id != pair[1].id,
            "duplicate CDS pack id: {}",
            pair[0].id
        );
    }
    let download_dir = output.join("downloaded");
    fs::create_dir_all(&download_dir)?;
    ensure!(
        !fs::symlink_metadata(&download_dir)?
            .file_type()
            .is_symlink(),
        "download directory is a symlink"
    );
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(30))
        .redirects(0)
        .build();
    let mut report = CdsDownloadReport {
        status: "ok".to_owned(),
        manifest: manifest.display().to_string(),
        downloaded: 0,
        reused: 0,
        failed: 0,
        entries: Vec::new(),
        extraction: None,
    };
    for pack in &packs {
        let filename = format!("{}__{}.zip", pack.id, &pack.sha256[..12]);
        let target = download_dir.join(&filename);
        let mut outcome = None;
        let mut error = None;
        for attempt in 0..2 {
            match download_once(&agent, pack, &target) {
                Ok(status) => {
                    outcome = Some(status);
                    break;
                }
                Err(err) => {
                    error = Some(err.to_string());
                    if attempt == 0 {
                        thread::sleep(Duration::from_millis(200));
                    }
                }
            }
        }
        let status = outcome.unwrap_or("failed");
        match status {
            "reused" => report.reused += 1,
            "downloaded" => report.downloaded += 1,
            _ => report.failed += 1,
        }
        report.entries.push(CdsDownloadEntry {
            id: pack.id.clone(),
            url: pack.url.clone(),
            expected_size: pack.size,
            expected_sha256: pack.sha256.to_ascii_lowercase(),
            status: status.to_owned(),
            output_path: if outcome.is_some() {
                Some(format!("downloaded/{filename}"))
            } else {
                None
            },
            reason: if outcome.is_none() { error } else { None },
        });
        thread::sleep(Duration::from_millis(100));
    }
    if unpack && (report.downloaded + report.reused > 0) {
        let extraction = unpack_cds_packs(
            &download_dir,
            &output.join("unpacked"),
            AssetExtractOptions::default(),
        )?;
        report.extraction = Some(extraction);
    }
    if report.failed > 0 || report.extraction.as_ref().is_some_and(|e| e.status != "ok") {
        report.status = "partial".to_owned();
    }
    fs::write(
        output.join("download_report.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "cuts-unified-assets-{}-{}",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        for (path, body) in entries {
            writer
                .start_file(
                    path,
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                )
                .unwrap();
            writer.write_all(body).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn nested_xapk_preserves_colliding_names_and_hashes() {
        let temp = Temp::new();
        let a = zip_bytes(&[("assets/ui/logo.png", b"first")]);
        let b = zip_bytes(&[("assets/other/logo.png", b"second")]);
        let xapk = zip_bytes(&[("base.apk", &a), ("AddressablesAssetPack.apk", &b)]);
        let source = temp.0.join("game.xapk");
        fs::write(&source, xapk).unwrap();
        let report =
            extract_apk_assets(&source, &temp.0.join("out"), AssetExtractOptions::default())
                .unwrap();
        assert_eq!(report.found, 2);
        assert_eq!(report.exported, 2);
        assert_ne!(report.records[0].output_path, report.records[1].output_path);
        for rec in &report.records {
            let output = temp.0.join("out").join(rec.output_path.as_ref().unwrap());
            assert_eq!(
                rec.source_sha256.as_ref().unwrap(),
                &sha256_file(&output).unwrap()
            );
        }
    }

    #[test]
    fn traversal_and_crc_corruption_are_reported_without_output() {
        let temp = Temp::new();
        let apk = zip_bytes(&[
            ("../escape.png", b"bad"),
            ("assets/good.png", b"UNIQUE_PAYLOAD"),
        ]);
        let mut corrupted = apk;
        let pos = corrupted
            .windows(b"UNIQUE_PAYLOAD".len())
            .position(|w| w == b"UNIQUE_PAYLOAD")
            .unwrap();
        corrupted[pos] = b'X';
        let source = temp.0.join("bad.apk");
        fs::write(&source, corrupted).unwrap();
        let report =
            extract_apk_assets(&source, &temp.0.join("out"), AssetExtractOptions::default())
                .unwrap();
        assert_eq!(report.found, 2);
        assert_eq!(report.failed, 2);
        assert!(!temp.0.join("escape.png").exists());
        assert!(
            report
                .records
                .iter()
                .any(|r| r.virtual_path == "assets/good.png"
                    && r.reason.as_deref().unwrap_or("").contains("CRC"))
        );
    }

    #[test]
    fn cds_packs_keep_pack_provenance() {
        let temp = Temp::new();
        for (pack, body) in [("pack_a", b"A".as_slice()), ("pack_b", b"B".as_slice())] {
            let dir = temp.0.join(pack);
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("same.zip"),
                zip_bytes(&[("assets/icon.webp", body)]),
            )
            .unwrap();
        }
        let report =
            unpack_cds_packs(&temp.0, &temp.0.join("out"), AssetExtractOptions::default()).unwrap();
        assert_eq!(report.exported, 2);
        assert_ne!(report.records[0].pack_id, report.records[1].pack_id);
        assert!(report.records.iter().all(|r| r.pack_sha256.is_some()));
    }

    #[test]
    fn manifest_download_uses_local_http_and_verifies_hash() {
        let temp = Temp::new();
        let pack = zip_bytes(&[("assets/a.webp", b"image")]);
        let hash = hex_sha(&Sha256::digest(&pack));
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let body = pack.clone();
        let worker = thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).unwrap();
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .unwrap();
            stream.write_all(&body).unwrap();
        });
        let manifest = temp.0.join("manifest.json");
        fs::write(&manifest, serde_json::json!({"packs": [{"id": "p1", "url": format!("http://127.0.0.1:{port}/p1.zip"), "size": pack.len(), "sha256": hash}]}).to_string()).unwrap();
        let report =
            download_cds_manifest(&manifest, &temp.0.join("download"), &[], true, true).unwrap();
        worker.join().unwrap();
        assert_eq!(report.downloaded, 1);
        assert_eq!(report.extraction.as_ref().unwrap().exported, 1);
    }
}

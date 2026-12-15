//! PyInstaller `CArchive` (`MEI`) and `PYZ` archive parser and bounded extractor.

use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
};

use anyhow::{Context, Result, bail, ensure};
use flate2::read::ZlibDecoder;
use serde::Serialize;

use crate::pyc::{self, MarshalValue};

pub const CARCHIVE_MAGIC: &[u8; 8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
pub const PYZ_MAGIC: &[u8; 4] = b"PYZ\0";

pub const MAX_PYINSTALLER_PAGE: usize = 1_000;
const MAX_TAIL_SCAN_BYTES: u64 = 8 * 1024 * 1024;
const SCAN_WINDOW_BYTES: usize = 64 * 1024;
const COOKIE_V2_LEN: usize = 24;
const COOKIE_V3_LEN: usize = 88;
const TOC_HEADER_LEN: usize = 18;
const MAX_TOC_BYTES: u32 = 32 * 1024 * 1024;
const MAX_TOC_ENTRIES: usize = 131_072;
const MAX_PYZ_TOC_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MEMBER_NAME_BYTES: usize = 4_096;
pub const MAX_EXTRACTED_MEMBER_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PyInstallerStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct PyInstallerEntry {
    pub index: usize,
    pub name: String,
    pub typecode: String,
    pub kind_label: &'static str,
    pub file_offset: u64,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    pub compressed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PyInstallerReport {
    pub status: PyInstallerStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
    pub pkg_offset: u64,
    pub pkg_size: u64,
    pub cookie_offset: u64,
    pub cookie_size: usize,
    pub python_version: String,
    pub pyvers_raw: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub python_libname: Option<String>,
    pub total_entries: usize,
    pub script_count: usize,
    pub pyz_count: usize,
    pub binary_count: usize,
    pub offset: usize,
    pub entries: Vec<PyInstallerEntry>,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PyzEntry {
    pub index: usize,
    pub name: String,
    pub is_package: bool,
    pub offset: u64,
    pub compressed_size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PyzReport {
    pub status: PyInstallerStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
    pub python_version: String,
    pub pyc_magic_hex: String,
    pub toc_offset: u64,
    pub total_entries: usize,
    pub offset: usize,
    pub entries: Vec<PyzEntry>,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MaterializedPyInstallerMember {
    pub container_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typecode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_package: Option<bool>,
    pub stored_offset: u64,
    pub stored_size: u64,
    pub synthesized_pyc_header: bool,
}

pub struct ExtractedMember {
    pub name: String,
    pub bytes: Vec<u8>,
    pub meta: MaterializedPyInstallerMember,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub(crate) struct ParsedCArchive {
    pub pkg_offset: u64,
    pub pkg_size: u64,
    pub cookie_offset: u64,
    pub cookie_size: usize,
    pub pyvers_raw: i32,
    pub py_major: u8,
    pub py_minor: u8,
    pub python_libname: Option<String>,
    pub entries: Vec<PyInstallerEntry>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedPyz {
    pub pyc_magic: [u8; 4],
    pub version: (u8, u8),
    pub toc_offset: u64,
    pub entries: Vec<PyzEntry>,
}

pub fn has_pyz_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(PYZ_MAGIC)
}

/// Returns `true` only when a non-native file holds a standalone `CArchive` starting at offset 0.
pub fn probe_standalone_pkg(file: &mut File, file_len: u64) -> Result<bool> {
    if file_len < COOKIE_V2_LEN as u64 {
        return Ok(false);
    }
    let found = find_cookie(file, file_len)?;
    Ok(found.is_some_and(|cookie| cookie.pkg_offset == 0))
}

/// Inspect an embedded PyInstaller `CArchive` inside an `.exe`/ELF/Mach-O or standalone `.pkg`.
/// Returns `Ok(None)` when no PyInstaller cookie exists so normal binaries remain untouched.
pub fn inspect_embedded(
    file: &mut File,
    file_len: u64,
    offset: usize,
    limit: usize,
) -> Result<Option<PyInstallerReport>> {
    let clamped = limit.min(MAX_PYINSTALLER_PAGE);
    let Some(cookie) = find_cookie(file, file_len)? else {
        return Ok(None);
    };
    Ok(Some(inspect_cookie(file, cookie, offset, clamped)?))
}

pub fn inspect_pyz(
    file: &mut File,
    file_len: u64,
    offset: usize,
    limit: usize,
) -> Result<PyzReport> {
    let clamped = limit.min(MAX_PYINSTALLER_PAGE);
    match parse_pyz(file, file_len) {
        Ok(parsed) => {
            let total_entries = parsed.entries.len();
            let page: Vec<PyzEntry> = parsed
                .entries
                .into_iter()
                .skip(offset)
                .take(clamped)
                .collect();
            let end = offset.saturating_add(page.len()).min(total_entries);
            Ok(PyzReport {
                status: PyInstallerStatus::Complete,
                issue: None,
                python_version: format!("{}.{}", parsed.version.0, parsed.version.1),
                pyc_magic_hex: format!(
                    "{:02x}{:02x}{:02x}{:02x}",
                    parsed.pyc_magic[0],
                    parsed.pyc_magic[1],
                    parsed.pyc_magic[2],
                    parsed.pyc_magic[3]
                ),
                toc_offset: parsed.toc_offset,
                total_entries,
                offset,
                entries: page,
                has_more: end < total_entries,
                next_offset: (clamped != 0 && end < total_entries).then_some(end),
            })
        }
        Err(err) => {
            let status = if err
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::Unsupported)
            {
                PyInstallerStatus::Unsupported
            } else {
                PyInstallerStatus::Failed
            };
            Ok(PyzReport {
                status,
                issue: Some(format!("{err:#}")),
                python_version: "unknown".to_owned(),
                pyc_magic_hex: String::new(),
                toc_offset: 0,
                total_entries: 0,
                offset,
                entries: Vec::new(),
                has_more: false,
                next_offset: None,
            })
        }
    }
}

pub fn extract_pyz_member(
    file: &mut File,
    file_len: u64,
    index: usize,
    max_bytes: u64,
) -> Result<ExtractedMember> {
    let parsed = parse_pyz(file, file_len)?;
    let entry = parsed
        .entries
        .get(index)
        .with_context(|| format!("PYZ member index {index} out of range"))?;
    let raw = read_and_inflate(
        file,
        entry.offset,
        u64::from(entry.compressed_size as u32),
        entry.compressed_size,
        true,
        None,
        max_bytes,
    )
    .map_err(|e| {
        if e.to_string().contains("deflate") || e.to_string().contains("corrupt") {
            anyhow::Error::new(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "PYZ module '{}' zlib decode failed (possibly encrypted): {e:#}",
                    entry.name
                ),
            ))
        } else {
            e
        }
    })?;
    let had_header = pyc::probe_header(&raw).is_some();
    let final_bytes = pyc::synthesize_pyc(parsed.pyc_magic, &raw);
    ensure!(
        final_bytes.len() as u64 <= max_bytes,
        "PYZ member exceeds configured byte limit"
    );
    Ok(ExtractedMember {
        name: format!("{}.pyc", entry.name.replace('.', "/")),
        bytes: final_bytes,
        meta: MaterializedPyInstallerMember {
            container_kind: "pyinstaller_pyz",
            typecode: Some(if entry.is_package { "M" } else { "m" }.to_owned()),
            is_package: Some(entry.is_package),
            stored_offset: entry.offset,
            stored_size: entry.compressed_size,
            synthesized_pyc_header: !had_header,
        },
    })
}

pub fn extract_carchive_member(
    file: &mut File,
    file_len: u64,
    index: usize,
    max_bytes: u64,
) -> Result<ExtractedMember> {
    let archive = parse_carchive(file, file_len)?;
    let entry = archive
        .entries
        .get(index)
        .with_context(|| format!("PyInstaller CArchive index {index} out of range"))?
        .clone();
    let pyc_magic = discover_carchive_pyc_magic(file, &archive);
    let raw = extract_raw_carchive_entry(file, &entry, max_bytes)?;
    let is_code = matches!(entry.typecode.as_str(), "s" | "m" | "M");
    let had_header = pyc::probe_header(&raw).is_some();
    let (bytes, synthesized) = if is_code && !had_header {
        if let Some(magic) = pyc_magic {
            let synth = pyc::synthesize_pyc(magic, &raw);
            ensure!(
                synth.len() as u64 <= max_bytes,
                "PyInstaller member exceeds configured byte limit"
            );
            (synth, true)
        } else {
            (raw, false)
        }
    } else {
        (raw, false)
    };
    let name = if is_code && !entry.name.ends_with(".pyc") {
        format!("{}.pyc", entry.name)
    } else {
        entry.name.clone()
    };
    Ok(ExtractedMember {
        name,
        bytes,
        meta: MaterializedPyInstallerMember {
            container_kind: "pyinstaller_carchive",
            typecode: Some(entry.typecode),
            is_package: None,
            stored_offset: entry.file_offset,
            stored_size: u64::from(entry.compressed_size),
            synthesized_pyc_header: synthesized,
        },
    })
}

pub(crate) fn parse_carchive(file: &mut File, file_len: u64) -> Result<ParsedCArchive> {
    let cookie = find_cookie(file, file_len)?.context("no PyInstaller CArchive cookie found")?;
    let entries = parse_toc(file, &cookie)?;
    let (py_major, py_minor) = normalize_pyvers(cookie.pyvers_raw);
    Ok(ParsedCArchive {
        pkg_offset: cookie.pkg_offset,
        pkg_size: cookie.pkg_size,
        cookie_offset: cookie.cookie_offset,
        cookie_size: cookie.cookie_size,
        pyvers_raw: cookie.pyvers_raw,
        py_major,
        py_minor,
        python_libname: cookie.python_libname,
        entries,
    })
}

pub(crate) fn discover_carchive_pyc_magic(
    file: &mut File,
    archive: &ParsedCArchive,
) -> Option<[u8; 4]> {
    for entry in &archive.entries {
        if matches!(entry.typecode.as_str(), "z" | "Z") {
            let mut head = [0u8; 8];
            if file.seek(SeekFrom::Start(entry.file_offset)).is_ok()
                && file.read_exact(&mut head).is_ok()
                && head.starts_with(PYZ_MAGIC)
            {
                let magic: [u8; 4] = head[4..8].try_into().ok()?;
                if pyc::header_len_for_magic(magic).is_some() {
                    return Some(magic);
                }
            }
        }
    }
    for entry in &archive.entries {
        if matches!(entry.typecode.as_str(), "m" | "M")
            && entry.compressed_size <= 1_048_576
            && let Ok(raw) = extract_raw_carchive_entry(file, entry, 4 * 1024 * 1024)
            && let Some(header) = pyc::probe_header(&raw)
        {
            return Some(header.magic_raw);
        }
    }
    pyc::magic_for_version(archive.py_major, archive.py_minor)
}

pub(crate) fn extract_raw_carchive_entry(
    file: &mut File,
    entry: &PyInstallerEntry,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let expected = if entry.compressed {
        Some(u64::from(entry.uncompressed_size))
    } else {
        None
    };
    read_and_inflate(
        file,
        entry.file_offset,
        u64::from(entry.compressed_size),
        u64::from(entry.uncompressed_size),
        entry.compressed,
        expected,
        max_bytes,
    )
}

pub(crate) fn parse_pyz_from_slice(bytes: &[u8]) -> Result<ParsedPyz> {
    ensure!(bytes.len() >= 12, "PYZ header truncated");
    ensure!(bytes.starts_with(PYZ_MAGIC), "missing PYZ magic");
    let pyc_magic: [u8; 4] = bytes[4..8].try_into().expect("4 bytes");
    let magic_num = u16::from_le_bytes([pyc_magic[0], pyc_magic[1]]);
    let (major, minor, _) = pyc::magic_version_info(magic_num).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported Python magic {magic_num} inside PYZ"),
        )
    })?;
    let toc_offset = u64::from(u32::from_be_bytes(
        bytes[8..12].try_into().expect("4 bytes"),
    ));
    ensure!(
        toc_offset >= 12 && toc_offset < bytes.len() as u64,
        "PYZ TOC offset {toc_offset} out of range (file size {})",
        bytes.len()
    );
    let toc_slice = &bytes[toc_offset as usize..];
    ensure!(
        toc_slice.len() as u64 <= MAX_PYZ_TOC_BYTES,
        "PYZ TOC exceeds budget"
    );
    parse_pyz_toc_bytes(
        pyc_magic,
        (major, minor),
        toc_offset,
        bytes.len() as u64,
        toc_slice,
    )
}

pub(crate) fn extract_pyz_member_from_slice(
    pyz_bytes: &[u8],
    parsed: &ParsedPyz,
    index: usize,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let entry = parsed
        .entries
        .get(index)
        .with_context(|| format!("PYZ member index {index} out of range"))?;
    let start = usize::try_from(entry.offset).context("PYZ offset overflow")?;
    let len = usize::try_from(entry.compressed_size).context("PYZ size overflow")?;
    let end = start
        .checked_add(len)
        .filter(|&end| end <= pyz_bytes.len())
        .context("PYZ member extends beyond archive")?;
    let compressed = &pyz_bytes[start..end];
    let mut decoder = ZlibDecoder::new(compressed).take(max_bytes + 1);
    let mut raw = Vec::new();
    decoder.read_to_end(&mut raw).map_err(|e| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("PYZ module '{}' zlib decode failed: {e}", entry.name),
        )
    })?;
    ensure!(
        raw.len() as u64 <= max_bytes,
        "PYZ member exceeds configured byte limit"
    );
    let out = pyc::synthesize_pyc(parsed.pyc_magic, &raw);
    ensure!(
        out.len() as u64 <= max_bytes,
        "PYZ member exceeds configured byte limit"
    );
    Ok(out)
}

fn parse_pyz(file: &mut File, file_len: u64) -> Result<ParsedPyz> {
    ensure!(file_len >= 12, "PYZ header truncated");
    let mut head = [0u8; 12];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut head)?;
    ensure!(head.starts_with(PYZ_MAGIC), "missing PYZ magic");
    let pyc_magic: [u8; 4] = head[4..8].try_into().expect("4 bytes");
    let magic_num = u16::from_le_bytes([pyc_magic[0], pyc_magic[1]]);
    let (major, minor, _) = pyc::magic_version_info(magic_num).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported Python magic {magic_num} inside PYZ"),
        )
    })?;
    let toc_offset = u64::from(u32::from_be_bytes(head[8..12].try_into().expect("4 bytes")));
    ensure!(
        toc_offset >= 12 && toc_offset < file_len,
        "PYZ TOC offset {toc_offset} out of range (file size {file_len})"
    );
    let toc_len = file_len - toc_offset;
    ensure!(
        toc_len <= MAX_PYZ_TOC_BYTES,
        "PYZ TOC exceeds {MAX_PYZ_TOC_BYTES} bytes"
    );
    file.seek(SeekFrom::Start(toc_offset))?;
    let mut toc_buf = Vec::with_capacity(toc_len as usize);
    file.take(toc_len).read_to_end(&mut toc_buf)?;
    parse_pyz_toc_bytes(pyc_magic, (major, minor), toc_offset, file_len, &toc_buf)
}

fn parse_pyz_toc_bytes(
    pyc_magic: [u8; 4],
    version: (u8, u8),
    toc_offset: u64,
    total_len: u64,
    toc_buf: &[u8],
) -> Result<ParsedPyz> {
    let val = pyc::read_marshal_value(toc_buf, version)
        .map_err(|e| anyhow::anyhow!("decoding PYZ marshal TOC: {e}"))?;
    let mut entries = Vec::new();
    match val {
        MarshalValue::Dict(pairs) => {
            for (k, v) in pairs {
                push_pyz_toc_item(&mut entries, total_len, k, v)?;
            }
        }
        MarshalValue::List(items) | MarshalValue::Tuple(items) => {
            for item in items {
                if let MarshalValue::Tuple(mut pair) | MarshalValue::List(mut pair) = item
                    && pair.len() == 2
                {
                    let v = pair.pop().expect("2");
                    let k = pair.pop().expect("1");
                    push_pyz_toc_item(&mut entries, total_len, k, v)?;
                }
            }
        }
        _ => bail!("unexpected root type in PYZ TOC"),
    }
    entries.sort_by(|a, b| a.offset.cmp(&b.offset).then_with(|| a.name.cmp(&b.name)));
    for (i, entry) in entries.iter_mut().enumerate() {
        entry.index = i;
    }
    Ok(ParsedPyz {
        pyc_magic,
        version,
        toc_offset,
        entries,
    })
}

fn push_pyz_toc_item(
    out: &mut Vec<PyzEntry>,
    total_len: u64,
    key: MarshalValue,
    val: MarshalValue,
) -> Result<()> {
    if out.len() >= MAX_TOC_ENTRIES {
        bail!("PYZ TOC exceeds {MAX_TOC_ENTRIES} entries");
    }
    let name = match key {
        MarshalValue::String(s) => s,
        MarshalValue::Bytes(b) => String::from_utf8_lossy(&b).into_owned(),
        _ => return Ok(()),
    };
    let tuple = match val {
        MarshalValue::Tuple(items) | MarshalValue::List(items) if items.len() >= 3 => items,
        _ => return Ok(()),
    };
    let is_package = match &tuple[0] {
        MarshalValue::Int(n) => *n != 0,
        MarshalValue::Bool(b) => *b,
        _ => false,
    };
    let pos = match &tuple[1] {
        MarshalValue::Int(n) if *n >= 0 => *n as u64,
        _ => bail!("invalid negative PYZ offset for '{name}'"),
    };
    let len = match &tuple[2] {
        MarshalValue::Int(n) if *n >= 0 => *n as u64,
        _ => bail!("invalid negative PYZ length for '{name}'"),
    };
    let end = pos
        .checked_add(len)
        .filter(|&end| end <= total_len)
        .with_context(|| {
            format!("PYZ entry '{name}' ({pos}+{len}) exceeds archive ({total_len})")
        })?;
    let _ = end;
    out.push(PyzEntry {
        index: out.len(),
        name,
        is_package,
        offset: pos,
        compressed_size: len,
    });
    Ok(())
}

struct CookieMatch {
    pkg_offset: u64,
    pkg_size: u64,
    toc_offset_rel: u32,
    toc_len: u32,
    cookie_offset: u64,
    cookie_size: usize,
    pyvers_raw: i32,
    python_libname: Option<String>,
}

fn find_cookie(file: &mut File, file_len: u64) -> Result<Option<CookieMatch>> {
    if file_len < COOKIE_V2_LEN as u64 {
        return Ok(None);
    }
    let scan_start = file_len.saturating_sub(MAX_TAIL_SCAN_BYTES);
    let mut chunk_end = file_len;
    while chunk_end > scan_start {
        let raw_start = chunk_end
            .saturating_sub(SCAN_WINDOW_BYTES as u64)
            .max(scan_start);
        let read_start = raw_start;
        let read_end = (chunk_end + COOKIE_V3_LEN as u64).min(file_len);
        let len = (read_end - read_start) as usize;
        let mut buf = vec![0u8; len];
        file.seek(SeekFrom::Start(read_start))?;
        file.read_exact(&mut buf)?;

        // Search backwards within window for CARCHIVE_MAGIC.
        let search_limit = (chunk_end - read_start) as usize;
        for pos in (0..search_limit).rev() {
            if pos + 8 <= buf.len() && &buf[pos..pos + 8] == CARCHIVE_MAGIC {
                let cookie_abs = read_start + pos as u64;
                if let Some(m) = validate_cookie_at(&buf[pos..], cookie_abs, file_len) {
                    return Ok(Some(m));
                }
            }
        }
        chunk_end = raw_start;
    }
    Ok(None)
}

fn validate_cookie_at(tail: &[u8], cookie_abs: u64, file_len: u64) -> Option<CookieMatch> {
    // Try 88-byte modern cookie first, then 24-byte legacy cookie.
    for cookie_size in [COOKIE_V3_LEN, COOKIE_V2_LEN] {
        if tail.len() < cookie_size || cookie_abs + cookie_size as u64 > file_len {
            continue;
        }
        let pkg_len = u64::from(u32::from_be_bytes(tail[8..12].try_into().ok()?));
        let toc_off = u32::from_be_bytes(tail[12..16].try_into().ok()?);
        let toc_len = u32::from_be_bytes(tail[16..20].try_into().ok()?);
        let pyvers_raw = i32::from_be_bytes(tail[20..24].try_into().ok()?);
        let cookie_end = cookie_abs + cookie_size as u64;
        if pkg_len < cookie_size as u64 || pkg_len > cookie_end || toc_len > MAX_TOC_BYTES {
            continue;
        }
        let body_len = pkg_len - cookie_size as u64;
        let toc_end = u64::from(toc_off).checked_add(u64::from(toc_len))?;
        if toc_end > body_len {
            continue;
        }
        let python_libname = if cookie_size == COOKIE_V3_LEN {
            let raw_lib = &tail[24..88];
            let nul_pos = raw_lib
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_lib.len());
            if nul_pos == 0 || !raw_lib[..nul_pos].iter().all(|b| (0x20..=0x7e).contains(b)) {
                continue;
            }
            Some(String::from_utf8_lossy(&raw_lib[..nul_pos]).into_owned())
        } else {
            None
        };
        if toc_len > 0 && toc_len < TOC_HEADER_LEN as u32 {
            continue;
        }
        let pkg_offset = cookie_end - pkg_len;
        return Some(CookieMatch {
            pkg_offset,
            pkg_size: pkg_len,
            toc_offset_rel: toc_off,
            toc_len,
            cookie_offset: cookie_abs,
            cookie_size,
            pyvers_raw,
            python_libname,
        });
    }
    None
}

fn inspect_cookie(
    file: &mut File,
    cookie: CookieMatch,
    offset: usize,
    limit: usize,
) -> Result<PyInstallerReport> {
    let (py_major, py_minor) = normalize_pyvers(cookie.pyvers_raw);
    let python_version = if py_major > 0 {
        format!("{py_major}.{py_minor}")
    } else {
        "unknown".to_owned()
    };
    let entries_res = parse_toc(file, &cookie);
    match entries_res {
        Ok(entries) => {
            let total_entries = entries.len();
            let script_count = entries.iter().filter(|e| e.typecode == "s").count();
            let pyz_count = entries
                .iter()
                .filter(|e| matches!(e.typecode.as_str(), "z" | "Z"))
                .count();
            let binary_count = entries.iter().filter(|e| e.typecode == "b").count();
            let page: Vec<PyInstallerEntry> =
                entries.into_iter().skip(offset).take(limit).collect();
            let end = offset.saturating_add(page.len()).min(total_entries);
            Ok(PyInstallerReport {
                status: PyInstallerStatus::Complete,
                issue: None,
                pkg_offset: cookie.pkg_offset,
                pkg_size: cookie.pkg_size,
                cookie_offset: cookie.cookie_offset,
                cookie_size: cookie.cookie_size,
                python_version,
                pyvers_raw: cookie.pyvers_raw,
                python_libname: cookie.python_libname,
                total_entries,
                script_count,
                pyz_count,
                binary_count,
                offset,
                entries: page,
                has_more: end < total_entries,
                next_offset: (limit != 0 && end < total_entries).then_some(end),
            })
        }
        Err(err) => Ok(PyInstallerReport {
            status: PyInstallerStatus::Failed,
            issue: Some(format!("{err:#}")),
            pkg_offset: cookie.pkg_offset,
            pkg_size: cookie.pkg_size,
            cookie_offset: cookie.cookie_offset,
            cookie_size: cookie.cookie_size,
            python_version,
            pyvers_raw: cookie.pyvers_raw,
            python_libname: cookie.python_libname,
            total_entries: 0,
            script_count: 0,
            pyz_count: 0,
            binary_count: 0,
            offset,
            entries: Vec::new(),
            has_more: false,
            next_offset: None,
        }),
    }
}

fn parse_toc(file: &mut File, cookie: &CookieMatch) -> Result<Vec<PyInstallerEntry>> {
    if cookie.toc_len == 0 {
        return Ok(Vec::new());
    }
    let toc_abs = cookie
        .pkg_offset
        .checked_add(u64::from(cookie.toc_offset_rel))
        .context("PyInstaller TOC offset overflow")?;
    file.seek(SeekFrom::Start(toc_abs))?;
    let mut buf = vec![0u8; cookie.toc_len as usize];
    file.read_exact(&mut buf)?;

    let mut pos = 0usize;
    let mut entries = Vec::new();
    while pos < buf.len() {
        if entries.len() >= MAX_TOC_ENTRIES {
            bail!("PyInstaller TOC exceeds {MAX_TOC_ENTRIES} entries");
        }
        ensure!(
            pos + TOC_HEADER_LEN <= buf.len(),
            "truncated PyInstaller TOC entry header"
        );
        let entry_len = u32::from_be_bytes(buf[pos..pos + 4].try_into().expect("4")) as usize;
        ensure!(
            entry_len >= TOC_HEADER_LEN && pos + entry_len <= buf.len(),
            "invalid PyInstaller TOC entry length {entry_len}"
        );
        let dpos = u32::from_be_bytes(buf[pos + 4..pos + 8].try_into().expect("4"));
        let dlen = u32::from_be_bytes(buf[pos + 8..pos + 12].try_into().expect("4"));
        let ulen = u32::from_be_bytes(buf[pos + 12..pos + 16].try_into().expect("4"));
        let comp_flag = buf[pos + 16];
        let type_byte = buf[pos + 17];
        ensure!(
            comp_flag <= 1,
            "invalid compression flag {comp_flag} in PyInstaller TOC"
        );

        let data_end = u64::from(dpos)
            .checked_add(u64::from(dlen))
            .context("PyInstaller entry end overflow")?;
        ensure!(
            data_end <= cookie.pkg_size,
            "PyInstaller TOC entry data ({data_end}) extends past package ({})",
            cookie.pkg_size
        );
        let name_raw = &buf[pos + TOC_HEADER_LEN..pos + entry_len];
        let name_end = name_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_raw.len());
        ensure!(
            name_end <= MAX_MEMBER_NAME_BYTES,
            "PyInstaller member name exceeds limit"
        );
        let name = String::from_utf8_lossy(&name_raw[..name_end]).into_owned();
        let typecode = if type_byte.is_ascii_graphic() {
            char::from(type_byte).to_string()
        } else {
            format!("0x{type_byte:02x}")
        };
        entries.push(PyInstallerEntry {
            index: entries.len(),
            name,
            kind_label: label_for_typecode(type_byte),
            typecode,
            file_offset: cookie.pkg_offset + u64::from(dpos),
            compressed_size: dlen,
            uncompressed_size: ulen,
            compressed: comp_flag != 0,
        });
        pos += entry_len;
    }
    Ok(entries)
}

fn read_and_inflate(
    file: &mut File,
    offset: u64,
    compressed_size: u64,
    declared_uncompressed: u64,
    compressed: bool,
    verify_uncompressed_len: Option<u64>,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    ensure!(
        compressed_size <= max_bytes.saturating_mul(2).max(1024),
        "compressed archive member exceeds size budget"
    );
    ensure!(
        declared_uncompressed <= max_bytes,
        "declared uncompressed member size ({declared_uncompressed}) exceeds {max_bytes}"
    );
    file.seek(SeekFrom::Start(offset))?;
    if !compressed {
        let mut out = Vec::with_capacity(compressed_size.min(4 * 1024 * 1024) as usize);
        file.take(compressed_size).read_to_end(&mut out)?;
        ensure!(
            out.len() as u64 == compressed_size,
            "truncated PyInstaller member data"
        );
        return Ok(out);
    }
    let slice = file.take(compressed_size);
    let mut decoder = ZlibDecoder::new(slice).take(max_bytes + 1);
    let mut out = Vec::with_capacity(declared_uncompressed.min(4 * 1024 * 1024) as usize);
    decoder
        .read_to_end(&mut out)
        .context("zlib deflate error while reading PyInstaller member")?;
    ensure!(
        out.len() as u64 <= max_bytes,
        "decompressed PyInstaller member exceeds {max_bytes} byte limit"
    );
    if let Some(expected) = verify_uncompressed_len
        && expected != 0
    {
        ensure!(
            out.len() as u64 == expected,
            "decompressed size {} differs from TOC uncompressed size {expected}",
            out.len()
        );
    }
    Ok(out)
}

fn normalize_pyvers(pyvers: i32) -> (u8, u8) {
    if pyvers <= 0 {
        return (0, 0);
    }
    if pyvers >= 100 {
        ((pyvers / 100) as u8, (pyvers % 100) as u8)
    } else {
        ((pyvers / 10) as u8, (pyvers % 10) as u8)
    }
}

fn label_for_typecode(code: u8) -> &'static str {
    match code {
        b's' => "python_script",
        b'm' => "python_module",
        b'M' => "python_package",
        b'z' | b'Z' => "pyz_archive",
        b'b' => "binary_extension",
        b'x' => "data_file",
        b'o' => "runtime_option",
        b'd' => "runtime_dependency",
        b'l' => "splash_resource",
        _ => "other",
    }
}

/// Test/fixture builder helper used in unit & corpus tests.
#[cfg(test)]
pub(crate) fn build_test_carchive_and_pyz(
    pyc_payload_no_hdr: &[u8],
    pyz_mod_payload_no_hdr: &[u8],
    magic: [u8; 4],
) -> (Vec<u8>, Vec<u8>) {
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    let mut comp_mod = ZlibEncoder::new(Vec::new(), Compression::default());
    comp_mod.write_all(pyz_mod_payload_no_hdr).unwrap();
    let comp_mod_bytes = comp_mod.finish().unwrap();

    // Marshal a PYZ dict `{ 'hello_mod': (0, 16, len) }`
    let mut pyz = Vec::new();
    pyz.extend_from_slice(PYZ_MAGIC);
    pyz.extend_from_slice(&magic);
    let mod_pos = 16usize;
    let mod_len = comp_mod_bytes.len();
    let toc_offset = (mod_pos + mod_len) as u32;
    pyz.extend_from_slice(&toc_offset.to_be_bytes());
    pyz.extend_from_slice(&0u32.to_be_bytes());
    pyz.extend_from_slice(&comp_mod_bytes);
    // Marshal Dict { z"hello_mod": ( i(0), i(mod_pos), i(mod_len) ) }
    pyz.push(b'{');
    pyz.push(b'z');
    pyz.push(9);
    pyz.extend_from_slice(b"hello_mod");
    pyz.push(b')');
    pyz.push(3);
    pyz.push(b'i');
    pyz.extend_from_slice(&0_i32.to_le_bytes());
    pyz.push(b'i');
    pyz.extend_from_slice(&(mod_pos as i32).to_le_bytes());
    pyz.push(b'i');
    pyz.extend_from_slice(&(mod_len as i32).to_le_bytes());
    pyz.push(b'0');

    let mut comp_script = ZlibEncoder::new(Vec::new(), Compression::default());
    comp_script.write_all(pyc_payload_no_hdr).unwrap();
    let comp_script_bytes = comp_script.finish().unwrap();

    let mut carchive = Vec::new();
    let script_off = 0u32;
    carchive.extend_from_slice(&comp_script_bytes);
    let pyz_off = carchive.len() as u32;
    carchive.extend_from_slice(&pyz);

    let toc_off = carchive.len() as u32;
    let mut toc = Vec::new();
    push_toc_entry(
        &mut toc,
        script_off,
        comp_script_bytes.len() as u32,
        pyc_payload_no_hdr.len() as u32,
        1,
        b's',
        "main_app",
    );
    push_toc_entry(
        &mut toc,
        pyz_off,
        pyz.len() as u32,
        pyz.len() as u32,
        0,
        b'z',
        "PYZ-00.pyz",
    );
    let toc_len = toc.len() as u32;
    carchive.extend_from_slice(&toc);

    let pkg_len = (carchive.len() + COOKIE_V3_LEN) as u32;
    carchive.extend_from_slice(CARCHIVE_MAGIC);
    carchive.extend_from_slice(&pkg_len.to_be_bytes());
    carchive.extend_from_slice(&toc_off.to_be_bytes());
    carchive.extend_from_slice(&toc_len.to_be_bytes());
    carchive.extend_from_slice(&313_i32.to_be_bytes());
    let mut libname = [0u8; 64];
    libname[..12].copy_from_slice(b"python313.dl");
    carchive.extend_from_slice(&libname);

    (carchive, pyz)
}

#[cfg(test)]
fn push_toc_entry(
    toc: &mut Vec<u8>,
    dpos: u32,
    dlen: u32,
    ulen: u32,
    comp: u8,
    typecd: u8,
    name: &str,
) {
    let raw_len = TOC_HEADER_LEN + name.len() + 1;
    let padded_len = (raw_len + 15) & !15;
    toc.extend_from_slice(&(padded_len as u32).to_be_bytes());
    toc.extend_from_slice(&dpos.to_be_bytes());
    toc.extend_from_slice(&dlen.to_be_bytes());
    toc.extend_from_slice(&ulen.to_be_bytes());
    toc.push(comp);
    toc.push(typecd);
    toc.extend_from_slice(name.as_bytes());
    toc.resize(toc.len() + (padded_len - TOC_HEADER_LEN - name.len()), 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pyz_and_carchive_bundle_roundtrip() {
        let mut raw_code = Vec::new();
        let hex = "e30200000000000000000000000200000003000000f30c000000950058012d0000006f22240029014ea9002903da0161da0162da01787303000000202020da04742e7079da0166720700000001000000730a00000080009031913588719828f300000000";
        for chunk in hex.as_bytes().chunks_exact(2) {
            raw_code.push(u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap());
        }
        let magic = pyc::magic_for_version(3, 13).unwrap();
        let (carchive, pyz) = build_test_carchive_and_pyz(&raw_code, &raw_code, magic);

        let parsed_pyz = parse_pyz_from_slice(&pyz).unwrap();
        assert_eq!(parsed_pyz.version, (3, 13));
        assert_eq!(parsed_pyz.entries.len(), 1);
        assert_eq!(parsed_pyz.entries[0].name, "hello_mod");
        let extracted_mod =
            extract_pyz_member_from_slice(&pyz, &parsed_pyz, 0, MAX_EXTRACTED_MEMBER_BYTES)
                .unwrap();
        let mod_report = pyc::inspect_pyc(&extracted_mod, 0, 16);
        assert_eq!(mod_report.status, pyc::PycStatus::Complete);
        assert_eq!(mod_report.codes[0].name, "f");

        let dir = tempfile_path("carchive-roundtrip");
        std::fs::write(&dir, &carchive).unwrap();
        let mut f = File::open(&dir).unwrap();
        let len = f.metadata().unwrap().len();
        assert!(probe_standalone_pkg(&mut f, len).unwrap());
        let report = inspect_embedded(&mut f, len, 0, 16).unwrap().unwrap();
        assert_eq!(report.status, PyInstallerStatus::Complete);
        assert_eq!(report.python_version, "3.13");
        assert_eq!(report.script_count, 1);
        assert_eq!(report.pyz_count, 1);

        let script = extract_carchive_member(&mut f, len, 0, MAX_EXTRACTED_MEMBER_BYTES).unwrap();
        assert!(script.meta.synthesized_pyc_header);
        assert_eq!(
            pyc::inspect_pyc(&script.bytes, 0, 8).status,
            pyc::PycStatus::Complete
        );
        let _ = std::fs::remove_file(&dir);
    }

    fn tempfile_path(tag: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(format!(
            "cuts-pyinstaller-unit-{tag}-{}.bin",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(base.parent().unwrap());
        base
    }
}

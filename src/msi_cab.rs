//! Streaming OLE2 `.msi`, pure-Rust `MSCF` Cabinet (`NONE` / `MSZIP` / `LZX`),
//! and WiX Burn (`.wixburn`) bootstrapper inspector & unpacker.
//!
//! Reads large `.msi` files (`<= 2 GiB`) directly from disk using sector-indexed
//! `Seek`/`Read` so only FAT / MiniFAT / Directory metadata lives in RAM.
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls. Zero execution.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use flate2::{Decompress, FlushDecompress};
use serde::{Deserialize, Serialize};

pub const MAX_MSI_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_CAB_UNPACK_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_OLE_ENTRIES: usize = 16_384;
pub const MAX_STREAM_READ_BYTES: usize = 64 * 1024 * 1024;

pub const CFBF_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
pub const MSCF_MAGIC: [u8; 4] = *b"MSCF";
pub const WIXBURN_MAGIC: u32 = 0x00F1_4300;
const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const FREESECT: u32 = 0xFFFF_FFFF;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MsiFileEntry {
    pub file_key: String,
    pub file_name: String,
    pub component: String,
    pub file_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MsiCustomAction {
    pub action: String,
    pub action_type: u32,
    pub source: String,
    pub target: String,
    pub suspicious: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MsiSummaryReport {
    pub status: &'static str,
    pub product_name: Option<String>,
    pub file_count: usize,
    pub cab_streams: Vec<String>,
    pub custom_actions: Vec<MsiCustomAction>,
    pub files: Vec<MsiFileEntry>,
    pub extracted_cabs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CabFileEntry {
    pub name: String,
    pub size: u32,
    pub folder_index: u16,
    pub offset_in_folder: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CabArchiveReport {
    pub status: &'static str,
    pub cabinet_version: String,
    pub compression: &'static str,
    pub entry_count: usize,
    pub entries: Vec<CabFileEntry>,
    #[serde(default)]
    pub written_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WixBurnPayload {
    pub id: String,
    pub file_path: String,
    pub packaging: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WixBurnReport {
    pub status: &'static str,
    pub version: u32,
    pub stub_size: u64,
    pub container_count: usize,
    pub ux_entries: Vec<String>,
    pub payloads: Vec<WixBurnPayload>,
    pub attached_cab_entries: Vec<CabFileEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

// ============================================================================
// MSI 6-Bit Unicode Stream Name Decoder (`0x3800..0x4840`)
// ============================================================================

const MSI_CHARSET: &[u8; 64] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";

pub fn decode_msi_name(raw_utf16: &[u16]) -> String {
    let mut out = String::with_capacity(raw_utf16.len() * 2);
    for &cu in raw_utf16 {
        if cu == 0 {
            break;
        }
        if cu == 0x4840 {
            out.push('!');
        } else if (0x3800..0x4800).contains(&cu) {
            let v = usize::from(cu - 0x3800);
            out.push(MSI_CHARSET[v & 0x3F] as char);
            out.push(MSI_CHARSET[(v >> 6) & 0x3F] as char);
        } else if (0x4800..0x4840).contains(&cu) {
            let v = usize::from(cu - 0x4800);
            out.push(MSI_CHARSET[v & 0x3F] as char);
        } else if let Some(ch) = char::from_u32(u32::from(cu)) {
            out.push(ch);
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct OleDirEntry {
    pub name: String,
    pub obj_type: u8,
    pub start_sec: u32,
    pub size: u64,
}

/// Streaming `File`-backed OLE2 CFB reader supporting both v3 (`512 B`) and v4 (`4096 B`) sectors.
pub struct StreamingOleReader {
    file: File,
    file_len: u64,
    sec_size: usize,
    mini_sec_size: usize,
    mini_cutoff: u64,
    fat: Vec<u32>,
    minifat: Vec<u32>,
    mini_stream_start: u32,
    mini_stream_size: u64,
    pub entries: Vec<OleDirEntry>,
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
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

impl StreamingOleReader {
    pub fn open(path: &Path) -> Result<Self> {
        let file_len = fs::metadata(path)
            .with_context(|| format!("stat {}", path.display()))?
            .len();
        ensure!(
            file_len >= 512 && file_len <= MAX_MSI_FILE_BYTES,
            "OLE2 file size ({file_len}) out of range"
        );
        let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        let mut hdr = [0u8; 512];
        file.read_exact(&mut hdr)?;
        ensure!(hdr[..8] == CFBF_MAGIC, "invalid OLE2 CFBF signature");
        let sec_shift = read_u16_le(&hdr, 30).context("missing sector shift")?;
        ensure!(
            sec_shift == 9 || sec_shift == 12,
            "unsupported OLE2 sector shift {sec_shift}"
        );
        let sec_size = 1usize << sec_shift;
        let mini_shift = read_u16_le(&hdr, 32).unwrap_or(6).clamp(4, 9);
        let mini_sec_size = 1usize << mini_shift;
        let num_fat = read_u32_le(&hdr, 44).unwrap_or(0) as usize;
        let first_dir = read_u32_le(&hdr, 48).unwrap_or(ENDOFCHAIN);
        let mini_cutoff = u64::from(read_u32_le(&hdr, 56).unwrap_or(4096));
        let first_minifat = read_u32_le(&hdr, 60).unwrap_or(ENDOFCHAIN);
        let num_minifat = read_u32_le(&hdr, 64).unwrap_or(0) as usize;
        let mut cur_difat = read_u32_le(&hdr, 68).unwrap_or(ENDOFCHAIN);
        let num_difat = read_u32_le(&hdr, 72).unwrap_or(0) as usize;

        // Collect all FAT sector indices (109 inline + DIFAT chain).
        let mut fat_secs = Vec::with_capacity(num_fat.min(262_144));
        for i in 0..109usize {
            if fat_secs.len() >= num_fat {
                break;
            }
            if let Some(s) = read_u32_le(&hdr, 76 + i * 4)
                && s < 0xFFFF_FFFA
            {
                fat_secs.push(s);
            }
        }
        let mut sec_buf = vec![0u8; sec_size];
        let mut difat_steps = 0usize;
        while cur_difat < 0xFFFF_FFFA
            && difat_steps < num_difat.max(1).min(4096)
            && fat_secs.len() < num_fat
        {
            difat_steps += 1;
            let off = (u64::from(cur_difat) + 1).saturating_mul(sec_size as u64);
            if off.saturating_add(sec_size as u64) > file_len {
                break;
            }
            file.seek(SeekFrom::Start(off))?;
            file.read_exact(&mut sec_buf)?;
            let per_sec = (sec_size / 4).saturating_sub(1);
            for j in 0..per_sec {
                if fat_secs.len() >= num_fat {
                    break;
                }
                if let Some(s) = read_u32_le(&sec_buf, j * 4)
                    && s < 0xFFFF_FFFA
                {
                    fat_secs.push(s);
                }
            }
            cur_difat = read_u32_le(&sec_buf, per_sec * 4).unwrap_or(ENDOFCHAIN);
        }

        // Load FAT entries (for 365 MB MSI, FAT is only ~360 KB!).
        let mut fat =
            Vec::with_capacity(fat_secs.len().saturating_mul(sec_size / 4).min(2_000_000));
        for s in fat_secs {
            let off = (u64::from(s) + 1).saturating_mul(sec_size as u64);
            if off.saturating_add(sec_size as u64) > file_len {
                break;
            }
            file.seek(SeekFrom::Start(off))?;
            file.read_exact(&mut sec_buf)?;
            for j in 0..(sec_size / 4) {
                fat.push(read_u32_le(&sec_buf, j * 4).unwrap_or(FREESECT));
            }
        }

        let mut reader = Self {
            file,
            file_len,
            sec_size,
            mini_sec_size,
            mini_cutoff,
            fat,
            minifat: Vec::new(),
            mini_stream_start: ENDOFCHAIN,
            mini_stream_size: 0,
            entries: Vec::new(),
        };

        // Load MiniFAT (bounded).
        if first_minifat < 0xFFFF_FFFA && num_minifat > 0 {
            let mf_bytes =
                reader.read_fat_chain(first_minifat, (num_minifat * sec_size).min(4 * 1024 * 1024));
            reader.minifat = mf_bytes
                .chunks_exact(4)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
        }

        // Load Directory entries (128 bytes each).
        let dir_bytes =
            reader.read_fat_chain(first_dir, (MAX_OLE_ENTRIES * 128).min(8 * 1024 * 1024));
        for chunk in dir_bytes.chunks_exact(128).take(MAX_OLE_ENTRIES) {
            let obj_type = chunk[66];
            if obj_type == 0 {
                continue;
            }
            let name_bytes_len = read_u16_le(chunk, 64).unwrap_or(0) as usize;
            let units_len = (name_bytes_len.min(64)) / 2;
            let units: Vec<u16> = (0..units_len)
                .filter_map(|i| read_u16_le(chunk, i * 2))
                .collect();
            let name = decode_msi_name(&units);
            let start_sec = read_u32_le(chunk, 116).unwrap_or(ENDOFCHAIN);
            let size = if sec_size == 512 {
                u64::from(read_u32_le(chunk, 120).unwrap_or(0))
            } else {
                read_u64_le(chunk, 120).unwrap_or(0)
            };
            if obj_type == 5 {
                reader.mini_stream_start = start_sec;
                reader.mini_stream_size = size;
            }
            reader.entries.push(OleDirEntry {
                name,
                obj_type,
                start_sec,
                size,
            });
        }
        Ok(reader)
    }

    fn read_fat_chain(&mut self, start_sec: u32, max_bytes: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(max_bytes.min(65_536));
        let mut cur = start_sec;
        let mut steps = 0usize;
        let max_steps = (max_bytes / self.sec_size).saturating_add(4).min(262_144);
        let mut sec_buf = vec![0u8; self.sec_size];
        while cur < 0xFFFF_FFFA && steps < max_steps && out.len() < max_bytes {
            steps += 1;
            let off = (u64::from(cur) + 1).saturating_mul(self.sec_size as u64);
            if off.saturating_add(self.sec_size as u64) > self.file_len {
                break;
            }
            if self.file.seek(SeekFrom::Start(off)).is_err()
                || self.file.read_exact(&mut sec_buf).is_err()
            {
                break;
            }
            let take = self.sec_size.min(max_bytes - out.len());
            out.extend_from_slice(&sec_buf[..take]);
            let Some(&next) = self.fat.get(cur as usize) else {
                break;
            };
            if next == cur {
                break;
            }
            cur = next;
        }
        out
    }

    fn read_stream(&mut self, entry: &OleDirEntry, max_bytes: usize) -> Vec<u8> {
        let cap = usize::try_from(entry.size)
            .unwrap_or(max_bytes)
            .min(max_bytes);
        if cap == 0 || entry.start_sec >= 0xFFFF_FFFA {
            return Vec::new();
        }
        if entry.size < self.mini_cutoff
            && entry.obj_type == 2
            && self.mini_stream_start < 0xFFFF_FFFA
            && !self.minifat.is_empty()
        {
            let container = self.read_fat_chain(
                self.mini_stream_start,
                usize::try_from(self.mini_stream_size)
                    .unwrap_or(8 * 1024 * 1024)
                    .min(16 * 1024 * 1024),
            );
            let mut out = Vec::with_capacity(cap);
            let mut cur = entry.start_sec;
            let mut steps = 0usize;
            while cur < 0xFFFF_FFFA && steps < 65_536 && out.len() < cap {
                steps += 1;
                let off = (cur as usize).saturating_mul(self.mini_sec_size);
                if let Some(sl) = container.get(off..off + self.mini_sec_size) {
                    let take = self.mini_sec_size.min(cap - out.len());
                    out.extend_from_slice(&sl[..take]);
                } else {
                    break;
                }
                let Some(&next) = self.minifat.get(cur as usize) else {
                    break;
                };
                if next == cur {
                    break;
                }
                cur = next;
            }
            out
        } else {
            self.read_fat_chain(entry.start_sec, cap)
        }
    }

    fn read_stream_by_name(&mut self, name: &str, max_bytes: usize) -> Option<Vec<u8>> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.obj_type == 2 && e.name == name)
            .cloned()?;
        Some(self.read_stream(&entry, max_bytes))
    }

    fn read_stream_head(&mut self, entry: &OleDirEntry, len: usize) -> Vec<u8> {
        self.read_stream(entry, len)
    }
}

fn parse_msi_string_pool(pool: &[u8], data: &[u8]) -> (Vec<String>, bool) {
    if pool.len() < 4 {
        return (Vec::new(), false);
    }
    let flags = read_u16_le(pool, 2).unwrap_or(0);
    let long_refs = (flags & 0x8000) != 0;
    let mut strings = vec![String::new()]; // index 0 is empty string
    let mut pos = 4usize;
    let mut dpos = 0usize;
    while pos + 4 <= pool.len() && strings.len() < 250_000 {
        let len = read_u16_le(pool, pos).unwrap_or(0) as usize;
        let _refcnt = read_u16_le(pool, pos + 2).unwrap_or(0);
        pos += 4;
        if len == 0 && _refcnt == 0 {
            // Extended 32-bit string entry
            if pos + 4 <= pool.len() {
                let ext_len = read_u32_le(pool, pos).unwrap_or(0) as usize;
                pos += 4;
                if let Some(sl) = data.get(dpos..dpos.saturating_add(ext_len)) {
                    strings.push(String::from_utf8_lossy(sl).into_owned());
                    dpos = dpos.saturating_add(ext_len);
                } else {
                    break;
                }
            }
            continue;
        }
        if let Some(sl) = data.get(dpos..dpos.saturating_add(len)) {
            strings.push(String::from_utf8_lossy(sl).into_owned());
            dpos = dpos.saturating_add(len);
        } else {
            break;
        }
    }
    (strings, long_refs)
}

fn get_msi_str(pool: &[String], idx: usize) -> String {
    pool.get(idx).cloned().unwrap_or_default()
}

fn is_suspicious_custom_action(action: &str, action_type: u32, target: &str) -> bool {
    let base_ty = action_type & 0x3F;
    let low = format!("{action} {target}").to_ascii_lowercase();
    matches!(base_ty, 5 | 6 | 21 | 22 | 37 | 38 | 50 | 53 | 54)
        || low.contains("powershell")
        || low.contains("cmd.exe")
        || low.contains("wscript")
        || low.contains("cscript")
        || low.contains("http://")
        || low.contains("https://")
        || low.contains("frombase64")
}

/// Inspect a Windows Installer (`.msi`) streaming directly from disk (`<= 2 GiB`).
pub fn inspect_msi_path(path: &Path, extract_cabs_dir: Option<&Path>) -> Result<MsiSummaryReport> {
    let mut ole = StreamingOleReader::open(path)?;
    let pool_bytes = ole
        .read_stream_by_name("!_StringPool", 16 * 1024 * 1024)
        .unwrap_or_default();
    let data_bytes = ole
        .read_stream_by_name("!_StringData", 32 * 1024 * 1024)
        .unwrap_or_default();
    let (strings, long_refs) = parse_msi_string_pool(&pool_bytes, &data_bytes);
    let str_w = if long_refs { 4usize } else { 2usize };

    let read_str_col = |buf: &[u8], row: usize, rows: usize, col_off: usize| -> String {
        let off = col_off + row * str_w;
        let idx = if long_refs {
            read_u32_le(buf, off).unwrap_or(0) as usize
        } else {
            usize::from(read_u16_le(buf, off).unwrap_or(0))
        };
        let _ = rows;
        get_msi_str(&strings, idx)
    };

    // Property table -> ProductName
    let mut product_name = None;
    if let Some(prop) = ole.read_stream_by_name("!Property", 4 * 1024 * 1024)
        && prop.len() >= str_w * 2
    {
        let rows = prop.len() / (str_w * 2);
        for r in 0..rows.min(4096) {
            let k = read_str_col(&prop, r, rows, 0);
            if k == "ProductName" {
                product_name = Some(read_str_col(&prop, r, rows, rows * str_w));
                break;
            }
        }
    }

    // File table (column-major layout: File, Component_, FileName, FileSize(4B), ...)
    let mut files = Vec::new();
    let mut file_count = 0usize;
    if let Some(fbuf) = ole.read_stream_by_name("!File", 16 * 1024 * 1024) {
        // Standard MSI File row size: 3*str_w + 4 (FileSize) + 2*str_w + 2 (Attributes) + 2 (Sequence)
        let row_sz_v1 = 5 * str_w + 8;
        let row_sz_v2 = 4 * str_w + 8;
        let row_sz = if row_sz_v1 > 0 && fbuf.len().is_multiple_of(row_sz_v1) {
            row_sz_v1
        } else if row_sz_v2 > 0 && fbuf.len().is_multiple_of(row_sz_v2) {
            row_sz_v2
        } else {
            row_sz_v1
        };
        let rows = fbuf.len() / row_sz;
        file_count = rows;
        for r in 0..rows.min(256) {
            let file_key = read_str_col(&fbuf, r, rows, 0);
            let component = read_str_col(&fbuf, r, rows, rows * str_w);
            let file_name = read_str_col(&fbuf, r, rows, rows * str_w * 2);
            let file_size = u64::from(read_u32_le(&fbuf, rows * str_w * 3 + r * 4).unwrap_or(0));
            if !file_key.is_empty() || !file_name.is_empty() {
                files.push(MsiFileEntry {
                    file_key,
                    file_name,
                    component,
                    file_size,
                });
            }
        }
    }

    // CustomAction table (Action, Type(2B/4B), Source, Target, [ExtendedType])
    let mut custom_actions = Vec::new();
    if let Some(cabuf) = ole.read_stream_by_name("!CustomAction", 4 * 1024 * 1024) {
        let row_sz_std = 3 * str_w + 2;
        let row_sz_ext = 3 * str_w + 6;
        let (rows, type_w) = if row_sz_ext > 0 && cabuf.len().is_multiple_of(row_sz_ext) {
            (cabuf.len() / row_sz_ext, 2usize)
        } else if row_sz_std > 0 && cabuf.len().is_multiple_of(row_sz_std) {
            (cabuf.len() / row_sz_std, 2usize)
        } else {
            (cabuf.len() / row_sz_std.max(1), 2usize)
        };
        for r in 0..rows.min(256) {
            let action = read_str_col(&cabuf, r, rows, 0);
            let ty_off = rows * str_w + r * type_w;
            let raw_ty = read_u16_le(&cabuf, ty_off).unwrap_or(0);
            let action_type = u32::from(raw_ty & 0x7FFF);
            let source = read_str_col(&cabuf, r, rows, rows * (str_w + type_w));
            let target = read_str_col(&cabuf, r, rows, rows * (str_w * 2 + type_w));
            if !action.is_empty() {
                let suspicious = is_suspicious_custom_action(&action, action_type, &target);
                custom_actions.push(MsiCustomAction {
                    action,
                    action_type,
                    source,
                    target,
                    suspicious,
                });
            }
        }
    }

    // Identify embedded MSCF cabinet streams.
    let mut cab_streams = Vec::new();
    let mut extracted_cabs = Vec::new();
    let stream_entries: Vec<OleDirEntry> = ole
        .entries
        .iter()
        .filter(|e| e.obj_type == 2 && e.size >= 36)
        .cloned()
        .collect();
    for e in stream_entries {
        let head = ole.read_stream_head(&e, 4);
        if head.as_slice() == MSCF_MAGIC || e.name.to_ascii_lowercase().ends_with(".cab") {
            cab_streams.push(e.name.clone());
            if let Some(dir) = extract_cabs_dir
                && e.size <= MAX_CAB_UNPACK_BYTES as u64
            {
                fs::create_dir_all(dir)?;
                let data = ole.read_stream(&e, MAX_STREAM_READ_BYTES);
                if !data.is_empty() {
                    let safe = sanitize_name(&e.name);
                    let out_p = dir.join(format!("{safe}.cab"));
                    fs::write(&out_p, &data)?;
                    extracted_cabs.push(out_p.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }

    Ok(MsiSummaryReport {
        status: "complete",
        product_name,
        file_count,
        cab_streams,
        custom_actions,
        files,
        extracted_cabs,
        message: None,
    })
}

fn sanitize_name(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() { "stream".to_owned() } else { s }
}

fn sanitize_rel_path(raw: &str) -> PathBuf {
    let norm = raw.replace('\\', "/");
    let mut out = PathBuf::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        let clean = sanitize_name(seg);
        if Path::new(&clean)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        {
            out.push(clean);
        }
    }
    if out.as_os_str().is_empty() {
        out.push("cab_file.bin");
    }
    out
}

// ============================================================================
// Pure-Rust `MSCF` Cabinet Decoder (`NONE`, `MSZIP`, `LZX` 15..=21-bit)
// ============================================================================

#[derive(Debug, Clone)]
struct CabFolder {
    cf_data_off: u32,
    num_data: u16,
    comp_type: u16,
}

fn parse_cab_header(bytes: &[u8]) -> Result<(String, Vec<CabFolder>, Vec<CabFileEntry>, u16)> {
    ensure!(bytes.len() >= 36, "CAB header truncated (< 36 bytes)");
    ensure!(bytes[..4] == MSCF_MAGIC, "invalid MSCF cabinet magic");
    let coff_files = read_u32_le(bytes, 16).context("coffFiles")? as usize;
    let ver_minor = bytes[24];
    let ver_major = bytes[25];
    let num_folders = usize::from(read_u16_le(bytes, 26).context("cFolders")?);
    let num_files = usize::from(read_u16_le(bytes, 28).context("cFiles")?);
    let flags = read_u16_le(bytes, 30).unwrap_or(0);
    let mut pos = 36usize;
    let mut data_reserved = 0usize;
    if (flags & 0x0004) != 0 {
        let hdr_res = usize::from(read_u16_le(bytes, pos).unwrap_or(0));
        data_reserved = usize::from(bytes.get(pos + 3).copied().unwrap_or(0));
        pos = pos.saturating_add(4 + hdr_res);
    }
    // Skip prev/next cabinet names if present.
    for flag in [0x0001u16, 0x0002u16] {
        if (flags & flag) != 0 {
            for _ in 0..2 {
                if let Some(end) = bytes
                    .get(pos..)
                    .and_then(|s| s.iter().position(|&b| b == 0))
                {
                    pos = pos.saturating_add(end + 1);
                }
            }
        }
    }

    let mut folders = Vec::with_capacity(num_folders.min(1024));
    for _ in 0..num_folders.min(1024) {
        let Some(f_bytes) = bytes.get(pos..pos + 8) else {
            break;
        };
        folders.push(CabFolder {
            cf_data_off: read_u32_le(f_bytes, 0).unwrap_or(0),
            num_data: read_u16_le(f_bytes, 4).unwrap_or(0),
            comp_type: read_u16_le(f_bytes, 6).unwrap_or(0),
        });
        pos += 8 + if (flags & 0x0004) != 0 {
            // cbCFFolder
            usize::from(bytes.get(38).copied().unwrap_or(0))
        } else {
            0
        };
    }

    let mut fpos = coff_files;
    let mut entries = Vec::with_capacity(num_files.min(65_536));
    for _ in 0..num_files.min(65_536) {
        let Some(fb) = bytes.get(fpos..fpos + 16) else {
            break;
        };
        let cb_file = read_u32_le(fb, 0).unwrap_or(0);
        let uoff = read_u32_le(fb, 4).unwrap_or(0);
        let i_folder = read_u16_le(fb, 8).unwrap_or(0);
        fpos += 16;
        let Some(end) = bytes
            .get(fpos..fpos.saturating_add(512).min(bytes.len()))
            .and_then(|s| s.iter().position(|&b| b == 0))
        else {
            break;
        };
        let name = String::from_utf8_lossy(&bytes[fpos..fpos + end]).into_owned();
        fpos += end + 1;
        entries.push(CabFileEntry {
            name,
            size: cb_file,
            folder_index: i_folder,
            offset_in_folder: uoff,
        });
    }
    Ok((
        format!("{ver_major}.{ver_minor}"),
        folders,
        entries,
        data_reserved as u16,
    ))
}

fn cab_compression_name(comp_type: u16) -> &'static str {
    match comp_type & 0x000F {
        0 => "none",
        1 => "mszip",
        2 => "quantum_unsupported",
        3 => "lzx",
        _ => "unknown",
    }
}

fn decode_mszip_folder(blocks: &[(&[u8], usize)], max_out: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut dict = Vec::<u8>::with_capacity(32_768);
    for &(comp, uncomp_len) in blocks {
        ensure!(
            comp.len() >= 2 && &comp[..2] == b"CK",
            "MSZIP block missing 'CK' header"
        );
        ensure!(
            out.len().saturating_add(uncomp_len) <= max_out,
            "MSZIP folder exceeds cap"
        );
        let mut dec = Decompress::new_with_window_bits(false, 15);
        if !dict.is_empty() {
            let _ = dec.set_dictionary(&dict);
        }
        let mut block_out = vec![0u8; uncomp_len.max(1)];
        let status = dec
            .decompress(&comp[2..], &mut block_out, FlushDecompress::Finish)
            .context("MSZIP inflate failed")?;
        let produced = dec.total_out() as usize;
        let _ = status;
        block_out.truncate(produced.min(uncomp_len));
        // Update 32 KiB sliding dictionary for next block.
        if block_out.len() >= 32_768 {
            dict.clear();
            dict.extend_from_slice(&block_out[block_out.len() - 32_768..]);
        } else {
            let keep = (32_768 - block_out.len()).min(dict.len());
            let tail = dict[dict.len() - keep..].to_vec();
            dict = tail;
            dict.extend_from_slice(&block_out);
        }
        out.extend_from_slice(&block_out);
    }
    Ok(out)
}

// --- Pure-Rust LZX Decompressor (`15..=21` bit sliding window, MS-CAB per-frame) ---

struct LzxBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
    pad_bits: u32,
    eof_pad_bytes: usize,
}

impl<'a> LzxBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
            pad_bits: 0,
            eof_pad_bytes: 0,
        }
    }

    fn ensure(&mut self, n: u32) {
        while self.bits < n {
            let w = if self.pos + 1 < self.data.len() {
                let v = u64::from(u16::from_le_bytes([
                    self.data[self.pos],
                    self.data[self.pos + 1],
                ]));
                self.pos += 2;
                v
            } else if self.pos < self.data.len() {
                let v = u64::from(self.data[self.pos]);
                self.pos += 1;
                self.pad_bits = self.pad_bits.saturating_add(8);
                self.eof_pad_bytes = self.eof_pad_bytes.saturating_add(1);
                v
            } else {
                self.pad_bits = self.pad_bits.saturating_add(16);
                self.eof_pad_bytes = self.eof_pad_bytes.saturating_add(2);
                0
            };
            self.buf = (self.buf << 16) | w;
            self.bits += 16;
        }
    }

    fn real_bits(&self) -> u32 {
        self.bits.saturating_sub(self.pad_bits)
    }

    fn peek(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.ensure(n);
        ((self.buf >> (self.bits - n)) & ((1u64 << n) - 1)) as u32
    }

    fn skip(&mut self, n: u32) {
        self.bits = self.bits.saturating_sub(n);
        if self.bits == 0 {
            self.buf = 0;
        } else if self.bits < 64 {
            self.buf &= (1u64 << self.bits) - 1;
        }
    }

    fn read(&mut self, n: u32) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        self.ensure(n);
        if self.real_bits() < n {
            return None;
        }
        let v = ((self.buf >> (self.bits - n)) & ((1u64 << n) - 1)) as u32;
        self.skip(n);
        Some(v)
    }

    /// Discard 1..=16 padding bits to reach the next 16-bit boundary before an
    /// LZX uncompressed block's `R0/R1/R2` little-endian header, rewinding any
    /// whole 16-bit words that were read ahead into `buf`.
    fn align_for_uncompressed(&mut self) {
        if self.bits == 0 {
            self.ensure(16);
        }
        let rem = self.bits & 15;
        if rem == 0 {
            self.skip(16);
        } else {
            self.skip(rem);
        }
        let rewind_bytes = ((self.bits / 16) as usize * 2).saturating_sub(self.eof_pad_bytes);
        self.pos = self.pos.saturating_sub(rewind_bytes);
        self.bits = 0;
        self.buf = 0;
        self.pad_bits = 0;
        self.eof_pad_bytes = 0;
    }
}

struct LzxHuffTable {
    max_bits: u32,
    table: Vec<u16>,
    lens: Vec<u8>,
}

impl LzxHuffTable {
    fn empty() -> Self {
        Self {
            max_bits: 0,
            table: Vec::new(),
            lens: Vec::new(),
        }
    }

    fn build(lens: &[u8], max_allowed: u32) -> Result<Self> {
        let max_bits = u32::from(lens.iter().copied().max().unwrap_or(0));
        ensure!(
            max_bits <= max_allowed,
            "LZX Huffman code length {max_bits} exceeds {max_allowed}"
        );
        if max_bits == 0 {
            return Ok(Self {
                max_bits: 0,
                table: Vec::new(),
                lens: lens.to_vec(),
            });
        }
        let sz = 1usize << max_bits;
        let mut table = vec![u16::MAX; sz];
        let mut pos = 0usize;
        for bit in 1..=max_bits {
            let run = 1usize << (max_bits - bit);
            for (sym, &l) in lens.iter().enumerate() {
                if u32::from(l) == bit {
                    ensure!(pos + run <= sz, "LZX Huffman table overflow");
                    for slot in &mut table[pos..pos + run] {
                        *slot = sym as u16;
                    }
                    pos += run;
                }
            }
        }
        Ok(Self {
            max_bits,
            table,
            lens: lens.to_vec(),
        })
    }

    fn decode(&self, br: &mut LzxBitReader<'_>) -> Result<usize> {
        ensure!(self.max_bits > 0, "LZX decode on empty Huffman table");
        let idx = br.peek(self.max_bits) as usize;
        let sym = *self.table.get(idx).context("LZX huff OOB")?;
        ensure!(sym != u16::MAX, "LZX invalid Huffman code");
        let len = u32::from(*self.lens.get(usize::from(sym)).context("LZX len OOB")?);
        ensure!(len > 0, "LZX zero-length Huffman code");
        ensure!(br.real_bits() >= len, "LZX unexpected EOF in Huffman code");
        br.skip(len);
        Ok(usize::from(sym))
    }
}

fn read_lzx_lengths(
    br: &mut LzxBitReader<'_>,
    lens: &mut [u8],
    first: usize,
    last: usize,
) -> Result<()> {
    let mut pre = [0u8; 20];
    for p in &mut pre {
        *p = br.read(4).context("LZX pretree")? as u8;
    }
    let pre_tbl = LzxHuffTable::build(&pre, 16)?;
    let mut i = first;
    while i < last {
        let sym = pre_tbl.decode(br)?;
        match sym {
            17 => {
                let run = br.read(4).context("LZX run17")? as usize + 4;
                for _ in 0..run {
                    if i < last {
                        lens[i] = 0;
                        i += 1;
                    }
                }
            }
            18 => {
                let run = br.read(5).context("LZX run18")? as usize + 20;
                for _ in 0..run {
                    if i < last {
                        lens[i] = 0;
                        i += 1;
                    }
                }
            }
            19 => {
                let run = br.read(1).context("LZX run19")? as usize + 4;
                let z = pre_tbl.decode(br)?;
                ensure!(z <= 16, "LZX invalid pretree delta {z}");
                let v = (17 + usize::from(lens[i]) - z) % 17;
                for _ in 0..run {
                    if i < last {
                        lens[i] = v as u8;
                        i += 1;
                    }
                }
            }
            0..=16 => {
                let v = (17 + usize::from(lens[i]) - sym) % 17;
                lens[i] = v as u8;
                i += 1;
            }
            other => bail!("LZX invalid pretree symbol {other}"),
        }
    }
    Ok(())
}

fn lzx_e8_unfilter_frame(frame: &mut [u8], base_pos: i32, file_size: i32) {
    if frame.len() <= 10 || file_size <= 0 {
        return;
    }
    let end = frame.len() - 10;
    let mut i = 0usize;
    while i < end {
        if frame[i] == 0xE8 {
            let abs = i32::from_le_bytes([frame[i + 1], frame[i + 2], frame[i + 3], frame[i + 4]]);
            let cur_pos = base_pos.wrapping_add(i as i32);
            if abs >= -cur_pos && abs < file_size {
                let rel = if abs >= 0 {
                    abs.wrapping_sub(cur_pos)
                } else {
                    abs.wrapping_add(file_size)
                };
                frame[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
            }
            i += 5;
        } else {
            i += 1;
        }
    }
}

fn decode_lzx_folder_blocks(
    blocks: &[(&[u8], usize)],
    window_bits: u32,
    expected_len: usize,
) -> Result<Vec<u8>> {
    ensure!(
        (15..=21).contains(&window_bits),
        "LZX window bits {window_bits} out of range"
    );
    let win_size = 1usize << window_bits;
    let num_pos_slots = match window_bits {
        15..=19 => (window_bits - 14) * 2 + 28,
        20 => 42,
        21 => 50,
        _ => 30,
    } as usize;

    // Exact MS-PATCH / MS-CAB LZX position slot base and extra-bits tables.
    let mut extra_bits = [0u32; 51];
    let mut pos_base = [0usize; 51];
    let mut base = 0usize;
    for i in 0..51 {
        let eb = if i < 4 { 0 } else { ((i - 2) >> 1).min(17) };
        extra_bits[i] = eb as u32;
        pos_base[i] = base;
        base += 1usize << eb;
    }

    // Merge split CFDATA blocks (`cbUncomp == 0`) into per-frame chunks.
    let mut frames: Vec<(Cow<'_, [u8]>, usize)> = Vec::with_capacity(blocks.len());
    let mut pending: Vec<u8> = Vec::new();
    for &(comp, unc) in blocks {
        if pending.is_empty() && unc > 0 {
            frames.push((Cow::Borrowed(comp), unc));
        } else {
            pending.extend_from_slice(comp);
            if unc > 0 {
                frames.push((Cow::Owned(std::mem::take(&mut pending)), unc));
            }
        }
    }

    let main_elems = 256 + 8 * num_pos_slots;
    let mut main_lens = vec![0u8; main_elems];
    let mut len_lens = vec![0u8; 249];
    let mut window = vec![0u8; win_size];
    let mut wpos = 0usize;
    let mut out = Vec::with_capacity(expected_len.min(MAX_CAB_UNPACK_BYTES));
    let mut r0 = 1usize;
    let mut r1 = 1usize;
    let mut r2 = 1usize;

    let mut header_read = false;
    let mut intel_filesize = 0i32;
    let mut intel_started = false;
    let mut intel_curpos = 0i32;
    let mut btype = 0u32;
    let mut block_rem = 0usize;
    let mut block_orig_len = 0usize;
    let mut main_tbl = LzxHuffTable::empty();
    let mut len_tbl = LzxHuffTable::empty();
    let mut aligned_tbl: Option<LzxHuffTable> = None;

    for (frame_idx, (comp, frame_size)) in frames.into_iter().enumerate() {
        if expected_len > 0 && out.len() >= expected_len {
            break;
        }
        ensure!(
            out.len().saturating_add(frame_size) <= MAX_CAB_UNPACK_BYTES,
            "LZX folder exceeds 512 MiB cap"
        );
        let mut br = LzxBitReader::new(comp.as_ref());
        if !header_read {
            header_read = true;
            if br.read(1).unwrap_or(0) != 0 {
                let hi = br.read(16).context("LZX E8 filesize hi")?;
                let lo = br.read(16).context("LZX E8 filesize lo")?;
                intel_filesize = ((hi << 16) | lo) as i32;
            }
        }

        let mut frame_out = Vec::with_capacity(frame_size);
        let mut to_go_frame = frame_size;

        while to_go_frame > 0 {
            if block_rem == 0 {
                btype = br.read(3).context("LZX block type")?;
                let hi = br.read(16).context("LZX block len hi")?;
                let lo = br.read(8).context("LZX block len lo")?;
                block_rem = ((hi << 8) | lo) as usize;
                block_orig_len = block_rem;
                if block_rem == 0 {
                    break;
                }
                match btype {
                    1 | 2 => {
                        aligned_tbl = if btype == 2 {
                            let mut al = [0u8; 8];
                            for a in &mut al {
                                *a = br.read(3).context("LZX aligned len")? as u8;
                            }
                            Some(LzxHuffTable::build(&al, 7)?)
                        } else {
                            None
                        };
                        read_lzx_lengths(&mut br, &mut main_lens, 0, 256)?;
                        read_lzx_lengths(&mut br, &mut main_lens, 256, main_elems)?;
                        main_tbl = LzxHuffTable::build(&main_lens, 16)?;
                        if main_lens[0xE8] != 0 {
                            intel_started = true;
                        }
                        read_lzx_lengths(&mut br, &mut len_lens, 0, 249)?;
                        len_tbl = LzxHuffTable::build(&len_lens, 16)?;
                    }
                    3 => {
                        intel_started = true;
                        aligned_tbl = None;
                        br.align_for_uncompressed();
                        ensure!(br.pos + 12 <= br.data.len(), "LZX uncomp R-reg EOF");
                        r0 = u32::from_le_bytes(br.data[br.pos..br.pos + 4].try_into().unwrap())
                            as usize;
                        r1 = u32::from_le_bytes(br.data[br.pos + 4..br.pos + 8].try_into().unwrap())
                            as usize;
                        r2 = u32::from_le_bytes(
                            br.data[br.pos + 8..br.pos + 12].try_into().unwrap(),
                        ) as usize;
                        br.pos += 12;
                    }
                    other => bail!("invalid LZX block type {other}"),
                }
            }

            let this_run = block_rem.min(to_go_frame);
            if btype == 3 {
                ensure!(
                    br.pos + this_run <= br.data.len(),
                    "LZX uncompressed block truncated"
                );
                let slice = &br.data[br.pos..br.pos + this_run];
                br.pos += this_run;
                for &b in slice {
                    window[wpos] = b;
                    wpos = (wpos + 1) & (win_size - 1);
                }
                frame_out.extend_from_slice(slice);
                block_rem -= this_run;
                to_go_frame -= this_run;
                if block_rem == 0 && (block_orig_len & 1) != 0 && br.pos < br.data.len() {
                    br.pos += 1;
                }
            } else {
                let mut produced = 0usize;
                while produced < this_run {
                    let sym = main_tbl.decode(&mut br)?;
                    if sym < 256 {
                        let b = sym as u8;
                        window[wpos] = b;
                        wpos = (wpos + 1) & (win_size - 1);
                        frame_out.push(b);
                        produced += 1;
                    } else {
                        let rel = sym - 256;
                        let mut mlen = (rel & 7) + 2;
                        if mlen == 9 {
                            mlen += len_tbl.decode(&mut br)?;
                        }
                        let slot = rel >> 3;
                        ensure!(slot < num_pos_slots, "LZX position slot {slot} OOB");
                        let offset = match slot {
                            0 => r0,
                            1 => {
                                std::mem::swap(&mut r0, &mut r1);
                                r0
                            }
                            2 => {
                                std::mem::swap(&mut r0, &mut r2);
                                r0
                            }
                            _ => {
                                let eb = extra_bits[slot];
                                let off_add = if let Some(ref at) = aligned_tbl
                                    && eb >= 3
                                {
                                    let v = br.read(eb - 3).context("LZX aligned verb")? as usize;
                                    let a = at.decode(&mut br)?;
                                    (v << 3) | a
                                } else {
                                    br.read(eb).context("LZX verb bits")? as usize
                                };
                                let off = pos_base[slot] + off_add - 2;
                                r2 = r1;
                                r1 = r0;
                                r0 = off;
                                r0
                            }
                        };
                        ensure!(
                            offset > 0 && offset <= win_size,
                            "LZX invalid match offset {offset}"
                        );
                        for _ in 0..mlen {
                            let src_idx = wpos.wrapping_sub(offset) & (win_size - 1);
                            let b = window[src_idx];
                            window[wpos] = b;
                            wpos = (wpos + 1) & (win_size - 1);
                            frame_out.push(b);
                        }
                        produced += mlen;
                    }
                }
                block_rem = block_rem.saturating_sub(produced);
                to_go_frame = to_go_frame.saturating_sub(produced);
            }
        }

        if intel_filesize != 0 && intel_started && frame_size > 10 && frame_idx < 32_768 {
            lzx_e8_unfilter_frame(&mut frame_out, intel_curpos, intel_filesize);
        }
        intel_curpos = intel_curpos.saturating_add(frame_size as i32);
        out.extend_from_slice(&frame_out);
    }

    if expected_len > 0 && out.len() > expected_len {
        out.truncate(expected_len);
    }
    Ok(out)
}

#[cfg(test)]
fn decode_lzx_folder(comp_stream: &[u8], window_bits: u32, expected_len: usize) -> Result<Vec<u8>> {
    decode_lzx_folder_blocks(&[(comp_stream, expected_len)], window_bits, expected_len)
}

fn read_cab_folder_bytes(
    bytes: &[u8],
    folder: &CabFolder,
    data_res: u16,
    expected_len: usize,
) -> Result<Vec<u8>> {
    let mut pos = folder.cf_data_off as usize;
    let mut blocks: Vec<(&[u8], usize)> = Vec::with_capacity(usize::from(folder.num_data));
    for _ in 0..folder.num_data {
        let Some(dh) = bytes.get(pos..pos + 8) else {
            break;
        };
        let cb_data = usize::from(read_u16_le(dh, 4).unwrap_or(0));
        let cb_uncomp = usize::from(read_u16_le(dh, 6).unwrap_or(0));
        pos += 8 + usize::from(data_res);
        let Some(payload) = bytes.get(pos..pos + cb_data) else {
            break;
        };
        pos += cb_data;
        blocks.push((payload, cb_uncomp));
    }
    match folder.comp_type & 0x000F {
        0 => {
            let mut out = Vec::new();
            for (p, _) in blocks {
                ensure!(
                    out.len().saturating_add(p.len()) <= MAX_CAB_UNPACK_BYTES,
                    "CAB cap"
                );
                out.extend_from_slice(p);
            }
            Ok(out)
        }
        1 => decode_mszip_folder(&blocks, MAX_CAB_UNPACK_BYTES),
        3 => {
            let win_bits = u32::from((folder.comp_type >> 8) & 0x1F);
            decode_lzx_folder_blocks(&blocks, win_bits, expected_len.min(MAX_CAB_UNPACK_BYTES))
        }
        other => bail!("unsupported CAB compression method {other}"),
    }
}

/// Inspect or unpack an `MSCF` Cabinet from an in-memory byte slice.
pub fn inspect_or_unpack_cab_slice(
    bytes: &[u8],
    out_dir: Option<&Path>,
    list_only: bool,
) -> Result<CabArchiveReport> {
    inspect_or_unpack_cab_slice_mapped(bytes, out_dir, list_only, None)
}

fn inspect_or_unpack_cab_slice_mapped(
    bytes: &[u8],
    out_dir: Option<&Path>,
    list_only: bool,
    name_map: Option<&BTreeMap<String, String>>,
) -> Result<CabArchiveReport> {
    let (ver, folders, entries, data_res) = parse_cab_header(bytes)?;
    let comp = folders
        .first()
        .map(|f| cab_compression_name(f.comp_type))
        .unwrap_or("none");
    let mut written_files = Vec::new();
    let mut msg = None;
    if !list_only && let Some(dir) = out_dir {
        fs::create_dir_all(dir)?;
        let mut unpacked_folders: BTreeMap<u16, Vec<u8>> = BTreeMap::new();
        for (fi, folder) in folders.iter().enumerate() {
            let exp: usize = entries
                .iter()
                .filter(|e| usize::from(e.folder_index) == fi)
                .map(|e| (e.offset_in_folder as usize).saturating_add(e.size as usize))
                .max()
                .unwrap_or(0);
            match read_cab_folder_bytes(bytes, folder, data_res, exp) {
                Ok(dec) => {
                    unpacked_folders.insert(fi as u16, dec);
                }
                Err(e) => {
                    msg = Some(format!("folder {fi} partial: {e}"));
                }
            }
        }
        for e in &entries {
            if let Some(fbuf) = unpacked_folders.get(&e.folder_index) {
                let start = e.offset_in_folder as usize;
                let end = start.saturating_add(e.size as usize);
                if let Some(sl) = fbuf.get(start..end) {
                    let mapped = name_map
                        .and_then(|m| m.get(&e.name))
                        .map(String::as_str)
                        .unwrap_or(&e.name);
                    let rel = sanitize_rel_path(mapped);
                    let dst = dir.join(&rel);
                    if let Some(p) = dst.parent() {
                        fs::create_dir_all(p)?;
                    }
                    fs::write(&dst, sl)?;
                    written_files.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
    Ok(CabArchiveReport {
        status: if msg.is_some() { "partial" } else { "complete" },
        cabinet_version: ver,
        compression: comp,
        entry_count: entries.len(),
        entries,
        written_files,
        message: msg,
    })
}

pub fn inspect_or_unpack_cab_path(
    path: &Path,
    out_dir: Option<&Path>,
    list_only: bool,
) -> Result<CabArchiveReport> {
    let sz = fs::metadata(path)?.len();
    ensure!(
        sz <= MAX_CAB_UNPACK_BYTES as u64,
        "CAB file exceeds 512 MiB cap"
    );
    let bytes = fs::read(path)?;
    inspect_or_unpack_cab_slice(&bytes, out_dir, list_only)
}

// ============================================================================
// WiX Burn Bootstrapper (`.wixburn` section + UX/Attached MSCF Cabinets)
// ============================================================================

fn extract_xml_attr<'a>(tag: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("{key}=\"");
    let idx = tag.find(&pat)?;
    let rest = &tag[idx + pat.len()..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

pub fn parse_wixburn_section(sec_bytes: &[u8]) -> Option<(u32, u64, u64, Vec<u32>)> {
    if sec_bytes.len() < 48 {
        return None;
    }
    let magic = read_u32_le(sec_bytes, 0)?;
    if magic != WIXBURN_MAGIC {
        return None;
    }
    let version = read_u32_le(sec_bytes, 4).unwrap_or(0);
    let stub_size = u64::from(read_u32_le(sec_bytes, 24)?);
    // WiX Burn `.wixburn` layout (src/burn/engine/section.cpp):
    //   +24: cbStub (offset of UX container 0)
    //   +28: dwOriginalChecksum (pre-sign PE checksum — NOT an offset)
    //   +32: dwOriginalSignatureOffset (offset of embedded engine Authenticode cert after UX CAB)
    //   +36: dwOriginalSignatureSize (size of embedded engine Authenticode cert)
    //   +40: dwContainerFormat (1 = CAB)
    //   +44: cContainers
    //   +48: rgcbContainers[cContainers]
    let orig_sig_off = u64::from(read_u32_le(sec_bytes, 32).unwrap_or(0));
    let orig_sig_sz = u64::from(read_u32_le(sec_bytes, 36).unwrap_or(0));
    let cnt = read_u32_le(sec_bytes, 44).unwrap_or(0) as usize;
    let mut sizes = Vec::with_capacity(cnt.min(64));
    for i in 0..cnt.min(64) {
        if let Some(s) = read_u32_le(sec_bytes, 48 + i * 4) {
            sizes.push(s);
        }
    }
    let ux_sz = u64::from(sizes.first().copied().unwrap_or(0));
    let attached_off = if orig_sig_off != 0 && orig_sig_sz != 0 {
        orig_sig_off.saturating_add(orig_sig_sz)
    } else {
        stub_size.saturating_add(ux_sz)
    };
    Some((version, stub_size, attached_off, sizes))
}

fn resolve_wixburn_attached_start(
    file: &mut File,
    file_len: u64,
    stub_size: u64,
    ux_sz: u64,
    attached_off_hdr: u64,
) -> u64 {
    let fallback_off = stub_size.saturating_add(ux_sz);
    let aligned_hdr = (attached_off_hdr.saturating_add(7)) & !7;
    let candidates = [attached_off_hdr, aligned_hdr, fallback_off];
    let mut sig = [0u8; 4];
    for cand in candidates {
        if cand >= fallback_off
            && cand.saturating_add(4) <= file_len
            && file.seek(SeekFrom::Start(cand)).is_ok()
            && file.read_exact(&mut sig).is_ok()
            && sig == MSCF_MAGIC
        {
            return cand;
        }
    }
    if attached_off_hdr >= fallback_off && attached_off_hdr < file_len {
        attached_off_hdr
    } else {
        fallback_off
    }
}

pub fn inspect_wixburn_pe(path: &Path) -> Result<Option<WixBurnReport>> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let head_len = file_len.min(4096) as usize;
    let mut head = vec![0u8; head_len];
    file.read_exact(&mut head)?;
    if head.len() < 0x100 || &head[..2] != b"MZ" {
        return Ok(None);
    }
    let e_lfanew = read_u32_le(&head, 0x3C).unwrap_or(0) as usize;
    if head.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
        return Ok(None);
    }
    let nsec = usize::from(read_u16_le(&head, e_lfanew + 6).unwrap_or(0)).min(96);
    let opt_sz = usize::from(read_u16_le(&head, e_lfanew + 20).unwrap_or(0));
    let sec_start = e_lfanew + 24 + opt_sz;
    let mut wix_sec = None;
    for i in 0..nsec {
        let off = sec_start + i * 40;
        let Some(s) = head.get(off..off + 40) else {
            break;
        };
        let name = std::str::from_utf8(&s[..8])
            .unwrap_or("")
            .trim_end_matches('\0');
        if name == ".wixburn" {
            let rsz = u64::from(read_u32_le(s, 16).unwrap_or(0));
            let rptr = u64::from(read_u32_le(s, 20).unwrap_or(0));
            wix_sec = Some((rptr, rsz));
            break;
        }
    }
    let Some((rptr, rsz)) = wix_sec else {
        return Ok(None);
    };
    if rptr.saturating_add(rsz) > file_len || rsz < 48 {
        return Ok(None);
    }
    let mut wb = vec![0u8; (rsz as usize).min(4096)];
    file.seek(SeekFrom::Start(rptr))?;
    file.read_exact(&mut wb)?;
    let Some((version, stub_size, attached_off_hdr, cab_sizes)) = parse_wixburn_section(&wb) else {
        return Ok(None);
    };

    let mut ux_entries = Vec::new();
    let mut payloads = Vec::new();
    let mut attached_cab_entries = Vec::new();

    if let Some(&ux_sz) = cab_sizes.first()
        && stub_size.saturating_add(u64::from(ux_sz)) <= file_len
        && ux_sz <= 64 * 1024 * 1024
    {
        let mut ux_buf = vec![0u8; ux_sz as usize];
        file.seek(SeekFrom::Start(stub_size))?;
        if file.read_exact(&mut ux_buf).is_ok()
            && let Ok((_v, folders, entries, data_res)) = parse_cab_header(&ux_buf)
        {
            ux_entries = entries.iter().map(|e| e.name.clone()).collect();
            if let Some(f0) = folders.first() {
                let exp: usize = entries
                    .iter()
                    .map(|e| (e.offset_in_folder as usize).saturating_add(e.size as usize))
                    .max()
                    .unwrap_or(0);
                if let Ok(unpacked) = read_cab_folder_bytes(&ux_buf, f0, data_res, exp) {
                    for e in &entries {
                        if e.name == "0" || e.name.to_ascii_lowercase().contains("manifest.xml") {
                            let s = e.offset_in_folder as usize;
                            let end = s.saturating_add(e.size as usize);
                            if let Some(xml_bytes) = unpacked.get(s..end) {
                                let xml = decode_burn_xml_bytes(xml_bytes);
                                parse_burn_manifest_payloads(&xml, &mut payloads);
                            }
                        }
                    }
                }
            }
        }
    }

    // Check all attached container cabinets (`container 1..N`); container 1 follows `orig_sig_off + orig_sig_sz` (past engine Authenticode).
    if cab_sizes.len() >= 2 {
        let mut cur_off = resolve_wixburn_attached_start(
            &mut file,
            file_len,
            stub_size,
            u64::from(cab_sizes[0]),
            attached_off_hdr,
        );
        for &raw_sz in &cab_sizes[1..] {
            let a_sz = u64::from(raw_sz);
            if a_sz < 36 || cur_off.saturating_add(64) > file_len {
                break;
            }
            let read_len = a_sz.min(4 * 1024 * 1024).min(file_len - cur_off) as usize;
            let mut cab_head = vec![0u8; read_len];
            file.seek(SeekFrom::Start(cur_off))?;
            if file.read_exact(&mut cab_head).is_ok()
                && cab_head.starts_with(&MSCF_MAGIC)
                && let Ok((_v, _f, ents, _r)) = parse_cab_header(&cab_head)
            {
                attached_cab_entries.extend(ents);
            }
            cur_off = cur_off.saturating_add(a_sz);
        }
    }

    // Also probe raw `stub_size` as MSCF when `cab_sizes` is empty (some Burn v2/v3 variants).
    if ux_entries.is_empty()
        && payloads.is_empty()
        && attached_cab_entries.is_empty()
        && stub_size.saturating_add(64) <= file_len
    {
        let take = (file_len - stub_size).min(4 * 1024 * 1024) as usize;
        let mut head_cab = vec![0u8; take];
        file.seek(SeekFrom::Start(stub_size))?;
        if file.read_exact(&mut head_cab).is_ok()
            && head_cab.starts_with(&MSCF_MAGIC)
            && let Ok((_v, _f, ents, _r)) = parse_cab_header(&head_cab)
        {
            ux_entries = ents.iter().map(|e| e.name.clone()).collect();
        }
    }

    Ok(Some(WixBurnReport {
        status: "complete",
        version,
        stub_size,
        container_count: cab_sizes.len(),
        ux_entries,
        payloads,
        attached_cab_entries,
        message: None,
    }))
}

fn decode_burn_xml_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.len() >= 4 && bytes[1] == 0 && bytes[3] == 0 {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

pub fn extract_wixburn_cabs_to_dir(path: &Path, out_dir: &Path) -> Result<Vec<String>> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let head_len = file_len.min(4096) as usize;
    let mut head = vec![0u8; head_len];
    file.read_exact(&mut head)?;
    let e_lfanew = read_u32_le(&head, 0x3C).unwrap_or(0) as usize;
    let nsec = usize::from(read_u16_le(&head, e_lfanew + 6).unwrap_or(0)).min(96);
    let opt_sz = usize::from(read_u16_le(&head, e_lfanew + 20).unwrap_or(0));
    let sec_start = e_lfanew + 24 + opt_sz;
    let mut wix_sec = None;
    for i in 0..nsec {
        let off = sec_start + i * 40;
        let Some(s) = head.get(off..off + 40) else {
            break;
        };
        if std::str::from_utf8(&s[..8])
            .unwrap_or("")
            .trim_end_matches('\0')
            == ".wixburn"
        {
            wix_sec = Some((
                u64::from(read_u32_le(s, 20).unwrap_or(0)),
                u64::from(read_u32_le(s, 16).unwrap_or(0)),
            ));
            break;
        }
    }
    let Some((rptr, rsz)) = wix_sec else {
        return Ok(Vec::new());
    };
    let mut wb = vec![0u8; (rsz as usize).min(4096)];
    file.seek(SeekFrom::Start(rptr))?;
    file.read_exact(&mut wb)?;
    let Some((_ver, stub_size, attached_off_hdr, cab_sizes)) = parse_wixburn_section(&wb) else {
        return Ok(Vec::new());
    };
    let mut written = Vec::new();
    let mut name_map: BTreeMap<String, String> = BTreeMap::new();

    // 1. Extract UX container (`cab_sizes[0]` at `stub_size`) and parse `BurnManifest` (`0`)
    //    so `u0..uN` and `a0..aN` map cleanly to their real logical filenames (e.g. `skyPC-0.14.9-X64.msi`).
    if let Some(&ux_sz_u32) = cab_sizes.first() {
        let ux_sz = u64::from(ux_sz_u32);
        if ux_sz >= 36
            && ux_sz <= MAX_CAB_UNPACK_BYTES as u64
            && stub_size.saturating_add(ux_sz) <= file_len
        {
            let mut ux_buf = vec![0u8; ux_sz as usize];
            file.seek(SeekFrom::Start(stub_size))?;
            if file.read_exact(&mut ux_buf).is_ok() && ux_buf.starts_with(&MSCF_MAGIC) {
                if let Ok((_v, folders, entries, data_res)) = parse_cab_header(&ux_buf)
                    && let Some(f0) = folders.first()
                {
                    let exp: usize = entries
                        .iter()
                        .filter(|e| e.folder_index == 0)
                        .map(|e| (e.offset_in_folder as usize).saturating_add(e.size as usize))
                        .max()
                        .unwrap_or(0);
                    if let Ok(unpacked) = read_cab_folder_bytes(&ux_buf, f0, data_res, exp) {
                        for e in &entries {
                            if e.name == "0" || e.name.to_ascii_lowercase().contains("manifest.xml")
                            {
                                let s = e.offset_in_folder as usize;
                                let end = s.saturating_add(e.size as usize);
                                if let Some(xml_bytes) = unpacked.get(s..end) {
                                    let xml = decode_burn_xml_bytes(xml_bytes);
                                    if xml.contains("<BurnManifest") {
                                        if e.name == "0" {
                                            name_map.insert(
                                                "0".to_owned(),
                                                "BurnManifest.xml".to_owned(),
                                            );
                                        }
                                        let mut parsed_payloads = Vec::new();
                                        parse_burn_manifest_payloads(&xml, &mut parsed_payloads);
                                        for p in parsed_payloads {
                                            if let Some(sp) = p.source_path
                                                && !sp.is_empty()
                                                && !p.file_path.is_empty()
                                            {
                                                name_map.insert(sp, p.file_path);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                let sub = out_dir.join("ux");
                let rep = inspect_or_unpack_cab_slice_mapped(
                    &ux_buf,
                    Some(&sub),
                    false,
                    Some(&name_map),
                )?;
                for wf in rep.written_files {
                    written.push(format!("ux/{wf}"));
                }
            }
        }
    }

    // 2. Extract ALL attached containers (`cab_sizes[1..]`), applying the BurnManifest SourcePath -> FilePath map.
    if cab_sizes.len() >= 2 {
        let mut cur_off = resolve_wixburn_attached_start(
            &mut file,
            file_len,
            stub_size,
            u64::from(cab_sizes[0]),
            attached_off_hdr,
        );
        for (idx, &raw_sz) in cab_sizes[1..].iter().enumerate() {
            let sz = u64::from(raw_sz);
            if sz < 36
                || sz > MAX_CAB_UNPACK_BYTES as u64
                || cur_off.saturating_add(sz) > file_len
            {
                break;
            }
            let mut buf = vec![0u8; sz as usize];
            file.seek(SeekFrom::Start(cur_off))?;
            if file.read_exact(&mut buf).is_ok() && buf.starts_with(&MSCF_MAGIC) {
                let tag = if idx == 0 {
                    "attached".to_owned()
                } else {
                    format!("attached_{}", idx + 1)
                };
                let sub = out_dir.join(&tag);
                let rep = inspect_or_unpack_cab_slice_mapped(
                    &buf,
                    Some(&sub),
                    false,
                    Some(&name_map),
                )?;
                for wf in rep.written_files {
                    written.push(format!("{tag}/{wf}"));
                }
            }
            cur_off = cur_off.saturating_add(sz);
        }
    }
    Ok(written)
}

fn parse_burn_manifest_payloads(xml: &str, out: &mut Vec<WixBurnPayload>) {
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find("<Payload ") {
        let start = pos + rel;
        let Some(end_rel) = xml[start..].find('>') else {
            break;
        };
        let tag = &xml[start..=start + end_rel];
        let id = extract_xml_attr(tag, "Id").unwrap_or("").to_owned();
        let source_path = extract_xml_attr(tag, "SourcePath").map(str::to_owned);
        let container = extract_xml_attr(tag, "Container").map(str::to_owned);
        let file_path = extract_xml_attr(tag, "FilePath")
            .or_else(|| extract_xml_attr(tag, "SourcePath"))
            .unwrap_or("")
            .to_owned();
        let packaging = extract_xml_attr(tag, "Packaging")
            .unwrap_or("embedded")
            .to_owned();
        let download_url = extract_xml_attr(tag, "DownloadUrl").map(str::to_owned);
        let size = extract_xml_attr(tag, "FileSize").and_then(|s| s.parse::<u64>().ok());
        if (!id.is_empty() || !file_path.is_empty()) && out.len() < 2048 {
            out.push(WixBurnPayload {
                id,
                file_path,
                packaging,
                source_path,
                container,
                download_url,
                size,
            });
        }
        pos = start + end_rel + 1;
    }
}

/// Fuzz-safe in-memory probe for `fuzz_msi_cab_lzx`.
pub fn fuzz_probe_msi_cab_bytes(bytes: &[u8]) {
    if bytes.len() > 2 * 1024 * 1024 {
        return;
    }
    if bytes.starts_with(&MSCF_MAGIC) {
        let _ = inspect_or_unpack_cab_slice(bytes, None, true);
        if let Ok((_, folders, _, dr)) = parse_cab_header(bytes)
            && let Some(f0) = folders.first()
        {
            let _ = read_cab_folder_bytes(bytes, f0, dr, 65_536);
        }
    }
    let _ = parse_wixburn_section(bytes);
    let _ = Cursor::new(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    fn make_mszip_cab(file_name: &str, payload: &[u8]) -> Vec<u8> {
        let mut comp = Compress::new_with_window_bits(Compression::fast(), false, 15);
        let mut zbuf = vec![0u8; payload.len() + 64];
        comp.compress(payload, &mut zbuf, FlushCompress::Finish)
            .unwrap();
        zbuf.truncate(comp.total_out() as usize);
        let mut data_block = b"CK".to_vec();
        data_block.extend_from_slice(&zbuf);

        let coff_files = 36u32 + 8;
        let cffiles_len = 16 + file_name.len() + 1;
        let cfdata_off = coff_files + cffiles_len as u32;
        let total = cfdata_off as usize + 8 + data_block.len();

        let mut cab = vec![0u8; total];
        cab[0..4].copy_from_slice(&MSCF_MAGIC);
        cab[8..12].copy_from_slice(&(total as u32).to_le_bytes());
        cab[16..20].copy_from_slice(&coff_files.to_le_bytes());
        cab[24] = 3;
        cab[25] = 1;
        cab[26..28].copy_from_slice(&1u16.to_le_bytes()); // 1 folder
        cab[28..30].copy_from_slice(&1u16.to_le_bytes()); // 1 file
        // CFFOLDER
        cab[36..40].copy_from_slice(&cfdata_off.to_le_bytes());
        cab[40..42].copy_from_slice(&1u16.to_le_bytes()); // 1 CFDATA
        cab[42..44].copy_from_slice(&1u16.to_le_bytes()); // MSZIP
        // CFFILE
        let fp = coff_files as usize;
        cab[fp..fp + 4].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        cab[fp + 16..fp + 16 + file_name.len()].copy_from_slice(file_name.as_bytes());
        // CFDATA
        let dp = cfdata_off as usize;
        cab[dp + 4..dp + 6].copy_from_slice(&(data_block.len() as u16).to_le_bytes());
        cab[dp + 6..dp + 8].copy_from_slice(&(payload.len() as u16).to_le_bytes());
        cab[dp + 8..dp + 8 + data_block.len()].copy_from_slice(&data_block);
        cab
    }

    #[test]
    fn wave9_3_msi_6bit_names_and_mszip_cab_roundtrip() {
        // Test MSI 6-bit decoding: `!` prefix (0x4840) + `"Fi"` + `"le"`
        let f_idx = MSI_CHARSET.iter().position(|&b| b == b'F').unwrap() as u16;
        let i_idx = MSI_CHARSET.iter().position(|&b| b == b'i').unwrap() as u16;
        let l_idx = MSI_CHARSET.iter().position(|&b| b == b'l').unwrap() as u16;
        let e_idx = MSI_CHARSET.iter().position(|&b| b == b'e').unwrap() as u16;
        let encoded = [
            0x4840,
            0x3800 + f_idx + (i_idx << 6),
            0x3800 + l_idx + (e_idx << 6),
        ];
        assert_eq!(decode_msi_name(&encoded), "!File");

        // Test MSZIP CAB unpack
        let xml = br#"<BurnManifest><Payload Id="p1" FilePath="app\setup.msi" Packaging="embedded" FileSize="4096" /></BurnManifest>"#;
        let cab = make_mszip_cab("0", xml);
        let td = crate::oss_resolver::create_scoped_temp_dir("cab_mszip_test").unwrap();
        let rep = inspect_or_unpack_cab_slice(&cab, Some(td.path()), false).unwrap();
        assert_eq!(rep.status, "complete");
        assert_eq!(rep.compression, "mszip");
        assert_eq!(rep.entry_count, 1);
        assert_eq!(fs::read(td.path().join("0")).unwrap(), xml);

        // Verify Burn XML parser
        let mut payloads = Vec::new();
        parse_burn_manifest_payloads(&String::from_utf8_lossy(xml), &mut payloads);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].file_path, r"app\setup.msi");
        assert_eq!(payloads[0].size, Some(4096));
    }

    #[test]
    fn wave9_3_lzx_uncompressed_block_and_ole2_v4_msi_streaming() {
        // LZX uncompressed block (no Intel E8 flag, btype=3, len=5, r0=1, r1=1, r2=1, "HELLO\0")
        let mut lzx = vec![0x00, 0x60, 0x00, 0x05]; // Wait: write bit stream explicitly MSB-first per 16-bit LE word!
        lzx.clear();
        // Bits: 0 (no E8) | 011 (btype=3) | 0000_0000_0000 (hi 12) => word0 = 0b0011_0000_0000_0000 = 0x3000
        // Next word: 0000 (lo 4 of hi) | 0000_0101 (lo 8 = 5) | 0000 (pad) => 0x0050
        lzx.extend_from_slice(&0x3000u16.to_le_bytes());
        lzx.extend_from_slice(&0x0050u16.to_le_bytes());
        lzx.extend_from_slice(&1u32.to_le_bytes()); // R0
        lzx.extend_from_slice(&1u32.to_le_bytes()); // R1
        lzx.extend_from_slice(&1u32.to_le_bytes()); // R2
        lzx.extend_from_slice(b"HELLO\x00");
        let dec = decode_lzx_folder(&lzx, 15, 5).unwrap();
        assert_eq!(dec, b"HELLO");

        // Build minimal OLE2 v4 (4096-byte sectors) synthetic MSI containing `!_StringPool`, `!_StringData`, and `Data1.cab`
        let sec = 4096usize;
        let mut img = vec![0u8; sec * 5]; // hdr + FAT(0) + Dir(1) + Data1.cab(2)
        img[..8].copy_from_slice(&CFBF_MAGIC);
        img[26..28].copy_from_slice(&4u16.to_le_bytes()); // major v4
        img[30..32].copy_from_slice(&12u16.to_le_bytes()); // sec_shift = 12 (4096 B)
        img[44..48].copy_from_slice(&1u32.to_le_bytes()); // 1 FAT sector
        img[48..52].copy_from_slice(&1u32.to_le_bytes()); // first_dir = sector 1
        img[56..60].copy_from_slice(&4096u32.to_le_bytes()); // mini_cutoff
        img[60..64].copy_from_slice(&ENDOFCHAIN.to_le_bytes());
        img[68..72].copy_from_slice(&ENDOFCHAIN.to_le_bytes());
        img[76..80].copy_from_slice(&0u32.to_le_bytes()); // DIFAT[0] = sector 0

        // FAT (sector 0 -> file offset 4096)
        let fat_off = sec;
        img[fat_off..fat_off + 4].copy_from_slice(&0xFFFF_FFFDu32.to_le_bytes()); // FATSECT
        img[fat_off + 4..fat_off + 8].copy_from_slice(&ENDOFCHAIN.to_le_bytes()); // Dir
        img[fat_off + 8..fat_off + 12].copy_from_slice(&ENDOFCHAIN.to_le_bytes()); // Data1.cab

        // Directory (sector 1 -> file offset 8192): Root + Data1.cab
        let dir_off = sec * 2;
        let root_name: Vec<u16> = "Root Entry\0".encode_utf16().collect();
        for (i, u) in root_name.iter().enumerate() {
            img[dir_off + i * 2..dir_off + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        img[dir_off + 64..dir_off + 66]
            .copy_from_slice(&((root_name.len() * 2) as u16).to_le_bytes());
        img[dir_off + 66] = 5; // Root Storage
        img[dir_off + 116..dir_off + 120].copy_from_slice(&ENDOFCHAIN.to_le_bytes());

        let cab_data = make_mszip_cab("app.bin", b"MSITEST");
        let e1 = dir_off + 128;
        let c_name: Vec<u16> = "Data1.cab\0".encode_utf16().collect();
        for (i, u) in c_name.iter().enumerate() {
            img[e1 + i * 2..e1 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        img[e1 + 64..e1 + 66].copy_from_slice(&((c_name.len() * 2) as u16).to_le_bytes());
        img[e1 + 66] = 2; // Stream
        img[e1 + 116..e1 + 120].copy_from_slice(&2u32.to_le_bytes()); // start sector 2
        img[e1 + 120..e1 + 128].copy_from_slice(&(cab_data.len() as u64).to_le_bytes());

        // Write Data1.cab at sector 2 -> file offset 12288
        img[sec * 3..sec * 3 + cab_data.len()].copy_from_slice(&cab_data);

        let td = crate::oss_resolver::create_scoped_temp_dir("msi_v4_test").unwrap();
        let msi_p = td.path().join("studio_sample.msi");
        fs::write(&msi_p, &img).unwrap();

        let rep = inspect_msi_path(&msi_p, None).unwrap();
        assert_eq!(rep.status, "complete");
        assert_eq!(rep.cab_streams, vec!["Data1.cab"]);
    }

    fn make_uncompressed_multi_cab(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut combined = Vec::new();
        let mut offsets = Vec::with_capacity(files.len());
        for &(_, data) in files {
            offsets.push(combined.len() as u32);
            combined.extend_from_slice(data);
        }
        let coff_files = 36u32 + 8;
        let cffiles_len: usize = files.iter().map(|(n, _)| 16 + n.len() + 1).sum();
        let cfdata_off = coff_files + cffiles_len as u32;
        let total = cfdata_off as usize + 8 + combined.len();

        let mut cab = vec![0u8; total];
        cab[0..4].copy_from_slice(&MSCF_MAGIC);
        cab[8..12].copy_from_slice(&(total as u32).to_le_bytes());
        cab[16..20].copy_from_slice(&coff_files.to_le_bytes());
        cab[24] = 3;
        cab[25] = 1;
        cab[26..28].copy_from_slice(&1u16.to_le_bytes()); // 1 folder
        cab[28..30].copy_from_slice(&(files.len() as u16).to_le_bytes());
        // CFFOLDER (NONE compression = 0)
        cab[36..40].copy_from_slice(&cfdata_off.to_le_bytes());
        cab[40..42].copy_from_slice(&1u16.to_le_bytes());
        cab[42..44].copy_from_slice(&0u16.to_le_bytes());
        // CFFILEs
        let mut fp = coff_files as usize;
        for (idx, &(name, data)) in files.iter().enumerate() {
            cab[fp..fp + 4].copy_from_slice(&(data.len() as u32).to_le_bytes());
            cab[fp + 4..fp + 8].copy_from_slice(&offsets[idx].to_le_bytes());
            cab[fp + 16..fp + 16 + name.len()].copy_from_slice(name.as_bytes());
            fp += 16 + name.len() + 1;
        }
        // CFDATA
        let dp = cfdata_off as usize;
        cab[dp + 4..dp + 6].copy_from_slice(&(combined.len() as u16).to_le_bytes());
        cab[dp + 6..dp + 8].copy_from_slice(&(combined.len() as u16).to_le_bytes());
        cab[dp + 8..dp + 8 + combined.len()].copy_from_slice(&combined);
        cab
    }

    #[test]
    fn lzx_multiframe_e8_and_wixburn_signed_multi_container_roundtrip() {
        // 1. Multi-frame LZX uncompressed block spanning 2 frames + split CFDATA (`cbUncomp == 0`)
        //    with Intel E8 translation (`intel_filesize = 12_000_000`).
        //    Bits: 1 (E8=1) | 0x00B7_1B00 (32-bit filesize = 12_000_000) | 011 (btype=3)
        //          | 24-bit block_len = 25 (0x000019) | 4 zero pad bits (total 64 bits = 4 words).
        let mut w_bits: u64 = 0;
        let mut push_bits = |val: u64, n: u32| {
            w_bits = (w_bits << n) | (val & ((1u64 << n) - 1));
        };
        push_bits(1, 1); // E8 present
        push_bits(12_000_000, 32);
        push_bits(3, 3); // btype = UNCOMPRESSED
        push_bits(25, 24); // block_len = 25 (spans frame 0 = 13 B + frame 1 = 12 B)
        push_bits(0, 4); // pad to 16-bit boundary
        let mut f0 = Vec::new();
        for shift in [48u32, 32, 16, 0] {
            f0.extend_from_slice(&(((w_bits >> shift) & 0xFFFF) as u16).to_le_bytes());
        }
        f0.extend_from_slice(&1u32.to_le_bytes()); // R0
        f0.extend_from_slice(&1u32.to_le_bytes()); // R1
        f0.extend_from_slice(&1u32.to_le_bytes()); // R2
        // Frame 0 payload (13 bytes): 0xE8 at pos 0 with encoded abs_target = 0x100 => rel = 0x100 - 0 = 0x100
        let mut raw_f0 = vec![0xE8, 0x00, 0x01, 0x00, 0x00];
        raw_f0.extend_from_slice(b"ABCDEFGH"); // total 13 bytes
        f0.extend_from_slice(&raw_f0);

        // Frame 1 payload (12 bytes): 0xE8 at frame-local 0 (global pos 13) with abs = 0x100 => rel = 0x100 - 13 = 0xF3
        let mut raw_f1 = vec![0xE8, 0x00, 0x01, 0x00, 0x00];
        raw_f1.extend_from_slice(b"1234567"); // total 12 bytes
        // Plus 1-byte odd alignment pad for total block_len=25
        let mut f1 = raw_f1.clone();
        f1.push(0x00);

        // Split frame 0 across two CFDATA blocks (`cbUncomp == 0` then `cbUncomp == 13`)
        let split_at = 10;
        let blocks: Vec<(&[u8], usize)> = vec![
            (&f0[..split_at], 0),
            (&f0[split_at..], 13),
            (&f1[..], 12),
        ];
        let dec = decode_lzx_folder_blocks(&blocks, 21, 25).unwrap();
        assert_eq!(dec.len(), 25);
        assert_eq!(&dec[0..5], &[0xE8, 0x00, 0x01, 0x00, 0x00]); // rel = 0x100
        assert_eq!(&dec[5..13], b"ABCDEFGH");
        assert_eq!(&dec[13..18], &[0xE8, 0xF3, 0x00, 0x00, 0x00]); // rel = 0x100 - 13 = 0xF3
        assert_eq!(&dec[18..25], b"1234567");

        // 2. Signed WiX Burn v2 multi-container PE with `.wixburn` (`dwOriginalChecksum` at +28,
        //    embedded engine Authenticode cert between UX CAB and Attached CAB at +32/+36).
        let xml = concat!(
            r#"<?xml version="1.0" encoding="utf-8"?><BurnManifest EngineVersion="7.0.0.0">"#,
            r#"<UX><Payload Id="ico" FilePath="App.ico" SourcePath="u0" /></UX>"#,
            r#"<Payload Id="X64" FilePath="App-X64.msi" FileSize="7" Packaging="embedded" SourcePath="a0" Container="WixAttachedContainer" />"#,
            r#"<Payload Id="Arm64" FilePath="App-ARM64.msi" FileSize="9" Packaging="embedded" SourcePath="a1" Container="WixAttachedContainer" />"#,
            r#"</BurnManifest>"#,
        );
        let ux_cab = make_uncompressed_multi_cab(&[("0", xml.as_bytes()), ("u0", b"ICODATA")]);
        let att_cab = make_uncompressed_multi_cab(&[("a0", b"X64_MSI"), ("a1", b"ARM64_MSI")]);

        let stub_size = 0x600usize;
        let fake_sig_len = 64usize;
        let orig_sig_off = stub_size + ux_cab.len();

        let mut pe = vec![0u8; stub_size];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let lf = 0x80usize;
        pe[lf..lf + 4].copy_from_slice(b"PE\0\0");
        pe[lf + 6..lf + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section: `.wixburn`
        pe[lf + 20..lf + 22].copy_from_slice(&0xE0u16.to_le_bytes());
        pe[lf + 24..lf + 26].copy_from_slice(&0x010Bu16.to_le_bytes());
        let sh = lf + 24 + 0xE0;
        pe[sh..sh + 8].copy_from_slice(b".wixburn");
        pe[sh + 16..sh + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        pe[sh + 20..sh + 24].copy_from_slice(&0x400u32.to_le_bytes()); // PointerToRawData

        // Populate `.wixburn` header at 0x400
        let wb = 0x400usize;
        pe[wb..wb + 4].copy_from_slice(&WIXBURN_MAGIC.to_le_bytes());
        pe[wb + 4..wb + 8].copy_from_slice(&2u32.to_le_bytes()); // v2
        pe[wb + 24..wb + 28].copy_from_slice(&(stub_size as u32).to_le_bytes());
        pe[wb + 28..wb + 32].copy_from_slice(&0x0013_04B7u32.to_le_bytes()); // dwOriginalChecksum (decoy!)
        pe[wb + 32..wb + 36].copy_from_slice(&(orig_sig_off as u32).to_le_bytes());
        pe[wb + 36..wb + 40].copy_from_slice(&(fake_sig_len as u32).to_le_bytes());
        pe[wb + 40..wb + 44].copy_from_slice(&1u32.to_le_bytes()); // CAB
        pe[wb + 44..wb + 48].copy_from_slice(&2u32.to_le_bytes()); // 2 containers
        pe[wb + 48..wb + 52].copy_from_slice(&(ux_cab.len() as u32).to_le_bytes());
        pe[wb + 52..wb + 56].copy_from_slice(&(att_cab.len() as u32).to_le_bytes());

        pe.extend_from_slice(&ux_cab);
        pe.extend_from_slice(&vec![0x58u8; fake_sig_len]); // embedded engine Authenticode blob
        pe.extend_from_slice(&att_cab);

        let td = crate::oss_resolver::create_scoped_temp_dir("wixburn_v2_test").unwrap();
        let setup_p = td.path().join("demo-setup.exe");
        fs::write(&setup_p, &pe).unwrap();

        let rep = inspect_wixburn_pe(&setup_p).unwrap().unwrap();
        assert_eq!(rep.version, 2);
        assert_eq!(rep.container_count, 2);
        assert_eq!(rep.payloads.len(), 3);
        assert_eq!(rep.attached_cab_entries.len(), 2);

        let out_dir = td.path().join("out");
        let written = extract_wixburn_cabs_to_dir(&setup_p, &out_dir).unwrap();
        assert_eq!(written.len(), 4, "{written:?}");
        assert_eq!(fs::read(out_dir.join("ux/BurnManifest.xml")).unwrap(), xml.as_bytes());
        assert_eq!(fs::read(out_dir.join("ux/App.ico")).unwrap(), b"ICODATA");
        assert_eq!(fs::read(out_dir.join("attached/App-X64.msi")).unwrap(), b"X64_MSI");
        assert_eq!(fs::read(out_dir.join("attached/App-ARM64.msi")).unwrap(), b"ARM64_MSI");
    }
}

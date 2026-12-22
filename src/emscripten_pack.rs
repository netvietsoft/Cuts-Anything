//! Pure-Rust Emscripten `file_packager` `.data` + companion `.js`, ZIP-in-`.data`,
//! and `FPAK` binary game asset container inspector and extractor.
//!
//! Covers custom C++/SDL/Raylib/Cocos-WASM/engine `.data` bundles:
//! - Standard ZIP disguised with `.data` extension (`PK\x03\x04`)
//! - Raw concatenated Emscripten `.data` paired with `*.js` (`"files":[...]` or `DataRequest`)
//! - `FPAK` (`46 50 41 4B`) pack headers
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

pub const FPAK_MAGIC: &[u8; 4] = b"FPAK";
const MAX_PACK_ENTRIES: usize = 500_000;
const MAX_SINGLE_EXTRACT_BYTES: usize = 256 * 1024 * 1024;
const MAX_JS_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmscriptenPackEntry {
    pub index: usize,
    pub path: String,
    pub start: u64,
    pub end: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmscriptenInspectReport {
    pub status: &'static str,
    pub container_kind: String,
    pub data_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub companion_js: Option<String>,
    pub data_size: u64,
    pub total_entries: usize,
    pub extension_counts: BTreeMap<String, usize>,
    pub offset: usize,
    pub entries: Vec<EmscriptenPackEntry>,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmscriptenExtractReport {
    pub status: &'static str,
    pub container_kind: String,
    pub data_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub companion_js: Option<String>,
    pub total_entries: usize,
    pub extracted_count: usize,
    pub images_exported: usize,
    pub audio_exported: usize,
    pub data_exported: usize,
    pub fonts_exported: usize,
    pub other_exported: usize,
    pub output_dir: String,
    pub manifest_path: String,
}

pub fn has_fpak_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 16 && &bytes[..4] == FPAK_MAGIC
}

fn has_zip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && matches!(&bytes[..4], b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x07\x08")
}

/// Parse Emscripten `file_packager.py` manifests embedded in a companion `.js` file.
/// Supports:
/// 1. Standard JSON objects: `{"filename":"/foo/bar.png","start":0,"end":1234}`
/// 2. Minified/unquoted Vite/esbuild JS objects: `{filename:"/foo/bar.png",start:0,end:1234}`
/// 3. `new DataRequest(start, end, ...).open('GET', '/foo/bar.png')`
pub fn parse_emscripten_js_manifest(js_text: &str) -> Vec<EmscriptenPackEntry> {
    let mut entries = Vec::new();
    let bytes = js_text.as_bytes();

    // Strategy 1: JSON metadata objects containing `"filename"`, `"start"`, `"end"`
    let mut search = 0usize;
    let needle = "\"filename\"";
    while let Some(rel) = js_text[search..].find(needle) {
        let pos = search + rel;
        search = pos + needle.len();
        if entries.len() >= MAX_PACK_ENTRIES {
            break;
        }
        // Bound object window around `"filename"` (typically `{ "filename": "...", "start": N, "end": M }`)
        let win_start = pos.saturating_sub(64);
        let win_end = (pos + 512).min(js_text.len());
        let win = &js_text[win_start..win_end];
        let rel_pos = pos - win_start;
        let obj_start = win[..rel_pos].rfind('{').unwrap_or(0);
        let Some(obj_rel_end) = win[rel_pos..].find('}') else {
            continue;
        };
        let obj_str = &win[obj_start..=rel_pos + obj_rel_end];
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(obj_str)
            && let (Some(fname), Some(start), Some(end)) = (
                val["filename"].as_str(),
                val["start"].as_u64(),
                val["end"].as_u64(),
            )
            && end >= start
            && !fname.is_empty()
        {
            entries.push(EmscriptenPackEntry {
                index: entries.len(),
                path: fname.to_owned(),
                start,
                end,
                size: end - start,
            });
        }
    }
    if !entries.is_empty() {
        return entries;
    }

    // Strategy 1b: Minified/unquoted JS objects `{filename:"/path",start:0,end:123}` (Vite/esbuild)
    let mut search_uq = 0usize;
    let uq_needle = "filename:";
    while let Some(rel) = js_text[search_uq..].find(uq_needle) {
        let pos = search_uq + rel;
        search_uq = pos + uq_needle.len();
        if entries.len() >= MAX_PACK_ENTRIES {
            break;
        }
        let win_end = (pos + 512).min(js_text.len());
        let tail = &js_text[pos + uq_needle.len()..win_end];
        let Some(obj_end) = tail.find('}') else {
            continue;
        };
        let obj = &tail[..obj_end];
        let trimmed = obj.trim_start();
        let Some(q) = trimmed.as_bytes().first().copied() else {
            continue;
        };
        if q != b'"' && q != b'\'' {
            continue;
        }
        let after_q = &trimmed[1..];
        let Some(q_end) = after_q.find(q as char) else {
            continue;
        };
        let fname = &after_q[..q_end];
        if fname.is_empty() {
            continue;
        }
        let rest = &after_q[q_end + 1..];
        let parse_num_key = |src: &str, key: &str| -> Option<u64> {
            let ki = src.find(key)?;
            let after = src[ki + key.len()..].trim_start();
            let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse::<u64>().ok()
        };
        if let (Some(start), Some(end)) = (
            parse_num_key(rest, "start:"),
            parse_num_key(rest, "end:"),
        ) && end >= start
        {
            entries.push(EmscriptenPackEntry {
                index: entries.len(),
                path: fname.to_owned(),
                start,
                end,
                size: end - start,
            });
        }
    }
    if !entries.is_empty() {
        return entries;
    }

    // Strategy 2: `new DataRequest(start, end, ...)` + `.open('GET', 'path')`
    let mut pos = 0usize;
    let dr_needle = "DataRequest(";
    while let Some(rel) = js_text[pos..].find(dr_needle) {
        let start_idx = pos + rel + dr_needle.len();
        pos = start_idx;
        if entries.len() >= MAX_PACK_ENTRIES {
            break;
        }
        let Some(close_paren) = js_text[start_idx..].find(')') else {
            break;
        };
        let args = &js_text[start_idx..start_idx + close_paren];
        let mut nums = args
            .split(',')
            .map(|s| s.trim().parse::<u64>().ok())
            .take(2);
        let (Some(Some(s_off)), Some(Some(e_off))) = (nums.next(), nums.next()) else {
            continue;
        };
        if e_off < s_off {
            continue;
        }
        let after = start_idx + close_paren;
        let look_end = (after + 256).min(bytes.len());
        let tail = &js_text[after..look_end];
        let Some(open_idx) = tail.find(".open(") else {
            continue;
        };
        let open_tail = &tail[open_idx + 6..];
        // Second quoted string in `.open('GET', '/path')`
        let mut quotes = Vec::new();
        let mut i = 0usize;
        let ob = open_tail.as_bytes();
        while i < ob.len() && quotes.len() < 2 {
            if ob[i] == b'\'' || ob[i] == b'"' {
                let q = ob[i];
                let s0 = i + 1;
                i += 1;
                while i < ob.len() && ob[i] != q {
                    if ob[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                if i < ob.len() {
                    quotes.push(&open_tail[s0..i]);
                }
            }
            i += 1;
        }
        if let Some(&fname) = quotes.get(1)
            && !fname.is_empty()
        {
            entries.push(EmscriptenPackEntry {
                index: entries.len(),
                path: fname.to_owned(),
                start: s_off,
                end: e_off,
                size: e_off - s_off,
            });
        }
    }

    entries
}

fn find_companion_js(data_path: &Path) -> Option<(PathBuf, Vec<EmscriptenPackEntry>)> {
    let parent = data_path.parent()?;
    let stem = data_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mut search_dirs = vec![parent.to_path_buf()];
    if let Some(gp) = parent.parent()
        && gp.join("index.html").is_file()
    {
        search_dirs.push(gp.to_path_buf());
    }
    let mut js_cands: Vec<PathBuf> = Vec::new();
    for dir in search_dirs {
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("js"))
                    && fs::metadata(&p).is_ok_and(|m| m.len() <= MAX_JS_MANIFEST_BYTES)
                {
                    js_cands.push(p);
                }
            }
        }
    }
    // Prefer same stem first, then Launcher/loader JS, then largest `.js`
    js_cands.sort_by_key(|p| {
        let s = p
            .file_stem()
            .map(|x| x.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let same = s == stem || s.starts_with(&stem);
        let launcher = s.contains("launcher") || s.contains("loader") || s.contains("preload");
        let sz = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        (
            std::cmp::Reverse(same),
            std::cmp::Reverse(launcher),
            std::cmp::Reverse(sz),
        )
    });
    for cand in js_cands {
        if let Ok(txt) = fs::read_to_string(&cand) {
            let entries = parse_emscripten_js_manifest(&txt);
            if !entries.is_empty() {
                return Some((cand, entries));
            }
        }
    }
    None
}

/// Discover a non-Unity `.data`/`.zip`/`.fpak`/`.pak` asset container in a game folder.
pub fn discover_pack_file(input: &Path) -> Option<PathBuf> {
    if input.is_file() {
        return Some(input.to_path_buf());
    }
    if !input.is_dir() {
        return None;
    }
    let mut cands = Vec::new();
    let mut stack = vec![(input.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() && depth < 3 {
                stack.push((p, depth + 1));
            } else if p.is_file() {
                let lower = p
                    .file_name()
                    .map(|s| s.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                let is_pack_ext = lower.ends_with(".data")
                    || lower.ends_with(".zip")
                    || lower.ends_with(".fpak")
                    || lower.ends_with(".pak");
                if is_pack_ext {
                    let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    // Ignore tiny auxiliary zips (<64 KiB) so real asset packs win
                    if lower.ends_with(".zip") && sz < 65_536 {
                        continue;
                    }
                    let mut f = match File::open(&p) {
                        Ok(f) => f,
                        Err(_) => continue,
                    };
                    let mut head = [0u8; 32];
                    let n = f.read(&mut head).unwrap_or(0);
                    let h = &head[..n];
                    // Skip UnityWebData (handled by unity_kit)
                    if crate::unity_webgl::has_unity_web_data_magic(h) {
                        continue;
                    }
                    if has_zip_magic(h) || has_fpak_magic(h) || find_companion_js(&p).is_some() {
                        cands.push((sz, p));
                    }
                }
            }
        }
    }
    cands.sort_by_key(|(sz, _)| std::cmp::Reverse(*sz));
    cands.into_iter().next().map(|(_, p)| p)
}

fn sanitize_rel_path(raw: &str, fallback_idx: usize) -> PathBuf {
    let mut out = PathBuf::new();
    for seg in raw.replace('\\', "/").split('/') {
        let trimmed = seg.trim();
        if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
            continue;
        }
        let clean: String = trimmed
            .chars()
            .map(|c| {
                if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        if !clean.is_empty() {
            out.push(clean);
        }
    }
    if out.as_os_str().is_empty() {
        out.push(format!("entry_{fallback_idx:05}.bin"));
    }
    out
}

fn classify_ext_bucket(path: &str) -> &'static str {
    let ext = Path::new(path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        ext.as_str(),
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "svg" | "tga" | "ktx" | "ktx2" | "dds"
    ) {
        "image"
    } else if matches!(
        ext.as_str(),
        "ogg" | "mp3" | "wav" | "m4a" | "flac" | "opus" | "webm"
    ) {
        "audio"
    } else if matches!(ext.as_str(), "ttf" | "otf" | "woff" | "woff2" | "fnt") {
        "font"
    } else if matches!(
        ext.as_str(),
        "json"
            | "xml"
            | "csv"
            | "txt"
            | "ini"
            | "cfg"
            | "yaml"
            | "yml"
            | "atlas"
            | "plist"
            | "tmx"
            | "tsx"
            | "glsl"
            | "frag"
            | "vert"
            | "lua"
            | "js"
            | "glb"
            | "gltf"
            | "obj"
    ) {
        "data"
    } else {
        "other"
    }
}

fn count_extensions(entries: &[EmscriptenPackEntry]) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    for e in entries {
        let ext = Path::new(&e.path)
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| "(none)".to_owned());
        *map.entry(ext).or_insert(0) += 1;
    }
    map
}

pub fn inspect_path(input: &Path, offset: usize, limit: usize) -> EmscriptenInspectReport {
    let Some(data_path) = discover_pack_file(input) else {
        return EmscriptenInspectReport {
            status: "not_found",
            container_kind: "unknown".to_owned(),
            data_path: input.display().to_string(),
            companion_js: None,
            data_size: 0,
            total_entries: 0,
            extension_counts: BTreeMap::new(),
            offset,
            entries: Vec::new(),
            has_more: false,
            next_offset: None,
            message: Some(
                "no ZIP-in-.data, Emscripten file_packager, or FPAK container found".to_owned(),
            ),
        };
    };

    let data_size = fs::metadata(&data_path).map(|m| m.len()).unwrap_or(0);
    let mut head = [0u8; 32];
    let n = File::open(&data_path)
        .and_then(|mut f| f.read(&mut head))
        .unwrap_or(0);
    let h = &head[..n];

    // 1. ZIP-in-.data
    if has_zip_magic(h) {
        if let Ok(file) = File::open(&data_path)
            && let Ok(mut zip) = ZipArchive::new(file)
        {
            let mut all = Vec::with_capacity(zip.len().min(MAX_PACK_ENTRIES));
            for i in 0..zip.len().min(MAX_PACK_ENTRIES) {
                if let Ok(e) = zip.by_index(i)
                    && !e.is_dir()
                    && let Ok(name) = e.name()
                {
                    let dstart = e.data_start().unwrap_or(0);
                    all.push(EmscriptenPackEntry {
                        index: all.len(),
                        path: name.into_owned(),
                        start: dstart,
                        end: dstart.saturating_add(e.compressed_size()),
                        size: e.size(),
                    });
                }
            }
            let total = all.len();
            let exts = count_extensions(&all);
            let clamped = limit.max(1);
            let s = offset.min(total);
            let e = s.saturating_add(clamped).min(total);
            let has_more = e < total;
            return EmscriptenInspectReport {
                status: "complete",
                container_kind: "zip_in_data".to_owned(),
                data_path: data_path.display().to_string(),
                companion_js: None,
                data_size,
                total_entries: total,
                extension_counts: exts,
                offset: s,
                entries: all[s..e].to_vec(),
                has_more,
                next_offset: has_more.then_some(e),
                message: None,
            };
        }
    }

    // 2. Emscripten file_packager `.data` + companion `.js`
    if let Some((js_path, all)) = find_companion_js(&data_path) {
        let valid: Vec<EmscriptenPackEntry> =
            all.into_iter().filter(|e| e.end <= data_size).collect();
        let total = valid.len();
        let exts = count_extensions(&valid);
        let clamped = limit.max(1);
        let s = offset.min(total);
        let e = s.saturating_add(clamped).min(total);
        let has_more = e < total;
        return EmscriptenInspectReport {
            status: "complete",
            container_kind: "emscripten_file_packager".to_owned(),
            data_path: data_path.display().to_string(),
            companion_js: Some(js_path.display().to_string()),
            data_size,
            total_entries: total,
            extension_counts: exts,
            offset: s,
            entries: valid[s..e].to_vec(),
            has_more,
            next_offset: has_more.then_some(e),
            message: None,
        };
    }

    // 3. FPAK header container
    if has_fpak_magic(h) {
        let ver = u32::from_le_bytes(h[4..8].try_into().unwrap());
        let count = u32::from_le_bytes(h[8..12].try_into().unwrap()) as usize;
        return EmscriptenInspectReport {
            status: "header_only",
            container_kind: format!("fpak_v{ver}"),
            data_path: data_path.display().to_string(),
            companion_js: None,
            data_size,
            total_entries: count,
            extension_counts: BTreeMap::new(),
            offset,
            entries: Vec::new(),
            has_more: false,
            next_offset: None,
            message: Some(format!(
                "FPAK container v{ver} ({count} declared entries, {data_size} bytes); custom hashed index"
            )),
        };
    }

    EmscriptenInspectReport {
        status: "unsupported",
        container_kind: "unknown".to_owned(),
        data_path: data_path.display().to_string(),
        companion_js: None,
        data_size,
        total_entries: 0,
        extension_counts: BTreeMap::new(),
        offset,
        entries: Vec::new(),
        has_more: false,
        next_offset: None,
        message: Some(
            "unrecognized .data container without companion Emscripten JS manifest".to_owned(),
        ),
    }
}

/// Extract all entries from a ZIP-in-`.data` or Emscripten `file_packager` `.data`+`.js` bundle.
pub fn extract_pack(
    input: &Path,
    output_dir: &Path,
    limit: usize,
) -> Result<EmscriptenExtractReport> {
    let data_path = discover_pack_file(input).with_context(|| {
        format!(
            "no supported Emscripten/ZIP .data container at {}",
            input.display()
        )
    })?;
    let mut head = [0u8; 32];
    let n = File::open(&data_path)?.read(&mut head)?;
    let h = &head[..n];

    fs::create_dir_all(output_dir)?;
    let cap = limit.max(1);
    let mut images_exported = 0usize;
    let mut audio_exported = 0usize;
    let mut data_exported = 0usize;
    let mut fonts_exported = 0usize;
    let mut other_exported = 0usize;
    let mut extracted_count = 0usize;
    let total_entries: usize;
    let container_kind: String;
    let companion_js: Option<String>;

    if has_zip_magic(h) {
        container_kind = if data_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
        {
            "zip_asset_pack".to_owned()
        } else {
            "zip_in_data".to_owned()
        };
        companion_js = None;
        let file = File::open(&data_path)?;
        let mut zip = ZipArchive::new(file)?;
        total_entries = zip.len();
        // Prioritize image/audio/font/data ahead of compiled bytecode/other so `--limit` captures media first
        let mut order: Vec<(u8, usize)> = Vec::with_capacity(zip.len());
        for i in 0..zip.len() {
            if let Ok(entry) = zip.by_index(i)
                && !entry.is_dir()
                && entry.size() as usize <= MAX_SINGLE_EXTRACT_BYTES
                && let Ok(ename) = entry.name()
            {
                let prio = match classify_ext_bucket(&ename) {
                    "image" => 0,
                    "audio" => 1,
                    "font" => 2,
                    "data" => 3,
                    _ => 4,
                };
                order.push((prio, i));
            }
        }
        order.sort_by_key(|&(p, i)| (p, i));
        for (_, i) in order {
            if extracted_count >= cap {
                break;
            }
            let Ok(mut entry) = zip.by_index(i) else {
                continue;
            };
            let Ok(ename) = entry.name().map(|s| s.into_owned()) else {
                continue;
            };
            let rel = sanitize_rel_path(&ename, i);
            let dest = output_dir.join("files").join(&rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut buf = Vec::new();
            if entry.read_to_end(&mut buf).is_err() {
                continue;
            }
            fs::write(&dest, &buf)?;
            extracted_count += 1;
            match classify_ext_bucket(&ename) {
                "image" => images_exported += 1,
                "audio" => audio_exported += 1,
                "font" => fonts_exported += 1,
                "data" => data_exported += 1,
                _ => other_exported += 1,
            }
        }
    } else if let Some((js_path, entries)) = find_companion_js(&data_path) {
        container_kind = "emscripten_file_packager".to_owned();
        companion_js = Some(js_path.display().to_string());
        let mut file = File::open(&data_path)?;
        let file_len = file.metadata()?.len();
        total_entries = entries.len();
        let mut order: Vec<(u8, usize)> = entries
            .iter()
            .enumerate()
            .map(|(idx, e)| {
                let prio = match classify_ext_bucket(&e.path) {
                    "image" => 0,
                    "audio" => 1,
                    "font" => 2,
                    "data" => 3,
                    _ => 4,
                };
                (prio, idx)
            })
            .collect();
        order.sort_by_key(|&(p, idx)| (p, idx));
        for (_, idx) in order {
            let e = &entries[idx];
            if extracted_count >= cap {
                break;
            }
            if e.end > file_len || (e.size as usize) > MAX_SINGLE_EXTRACT_BYTES {
                continue;
            }
            let rel = sanitize_rel_path(&e.path, e.index);
            let dest = output_dir.join("files").join(&rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            file.seek(SeekFrom::Start(e.start))?;
            let mut buf = vec![0u8; e.size as usize];
            file.read_exact(&mut buf)?;
            fs::write(&dest, &buf)?;
            extracted_count += 1;
            match classify_ext_bucket(&e.path) {
                "image" => images_exported += 1,
                "audio" => audio_exported += 1,
                "font" => fonts_exported += 1,
                "data" => data_exported += 1,
                _ => other_exported += 1,
            }
        }
    } else if has_fpak_magic(h) {
        let ver = u32::from_le_bytes(h[4..8].try_into().unwrap());
        let count = u32::from_le_bytes(h[8..12].try_into().unwrap()) as usize;
        let manifest_path = output_dir.join("kit-manifest.json");
        let report = EmscriptenExtractReport {
            status: "header_only",
            container_kind: format!("fpak_v{ver}"),
            data_path: data_path.display().to_string(),
            companion_js: None,
            total_entries: count,
            extracted_count: 0,
            images_exported: 0,
            audio_exported: 0,
            data_exported: 0,
            fonts_exported: 0,
            other_exported: 0,
            output_dir: output_dir.display().to_string(),
            manifest_path: manifest_path.display().to_string(),
        };
        fs::write(&manifest_path, serde_json::to_string_pretty(&report)?)?;
        return Ok(report);
    } else {
        bail!(
            "cannot unpack {} (not a ZIP-in-.data, Emscripten file_packager, or FPAK bundle)",
            data_path.display()
        );
    }

    let manifest_path = output_dir.join("kit-manifest.json");
    let report = EmscriptenExtractReport {
        status: "complete",
        container_kind,
        data_path: data_path.display().to_string(),
        companion_js,
        total_entries,
        extracted_count,
        images_exported,
        audio_exported,
        data_exported,
        fonts_exported,
        other_exported,
        output_dir: output_dir.display().to_string(),
        manifest_path: manifest_path.display().to_string(),
    };
    fs::write(&manifest_path, serde_json::to_string_pretty(&report)?)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_emscripten_js_formats_and_extracts_data() {
        let js_json = r#"loadPackage({"files":[{"filename":"/img/tile.png","start":0,"end":8},{"filename":"/sfx/pop.ogg","start":8,"end":16}]})"#;
        let parsed = parse_emscripten_js_manifest(js_json);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].path, "/img/tile.png");
        assert_eq!(parsed[1].start, 8);
        assert_eq!(parsed[1].size, 8);

        let js_dr = r#"new DataRequest(0, 8, 0).open('GET', '/img/a.webp'); new DataRequest(8, 16, 0).open("GET", "/cfg/game.json");"#;
        let parsed2 = parse_emscripten_js_manifest(js_dr);
        assert_eq!(parsed2.len(), 2);
        assert_eq!(parsed2[0].path, "/img/a.webp");
        assert_eq!(parsed2[1].path, "/cfg/game.json");

        // Minified/unquoted Vite/esbuild Emscripten manifest format
        let js_vite = r#"t({files:[{filename:"/data/base/audio.json",start:0,end:8},{filename:'/data/base/sfx.ogg',start:8,end:16}]})"#;
        let parsed3 = parse_emscripten_js_manifest(js_vite);
        assert_eq!(parsed3.len(), 2);
        assert_eq!(parsed3[0].path, "/data/base/audio.json");
        assert_eq!(parsed3[1].path, "/data/base/sfx.ogg");
        assert_eq!(parsed3[1].size, 8);

        let root = crate::store::trust::tests::scratch("emscripten-pack");
        let staging = crate::store::Materialization::new(&root).unwrap();
        let dir = staging.directory();
        let data_path = dir.join("game.data");
        let js_path = dir.join("game.js");
        let mut blob = b"\x89PNG\r\n\x1a\n".to_vec();
        blob.extend_from_slice(b"OggS0123");
        fs::write(&data_path, &blob).unwrap();
        fs::write(&js_path, js_json).unwrap();

        let insp = inspect_path(dir, 0, 10);
        assert_eq!(insp.status, "complete");
        assert_eq!(insp.container_kind, "emscripten_file_packager");
        assert_eq!(insp.total_entries, 2);

        let out_dir = dir.join("out");
        let ext = extract_pack(dir, &out_dir, 100).unwrap();
        assert_eq!(ext.extracted_count, 2);
        assert_eq!(ext.images_exported, 1);
        assert_eq!(ext.audio_exported, 1);
        assert!(out_dir.join("files/img/tile.png").is_file());
    }
}

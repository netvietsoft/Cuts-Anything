//! Pure-Rust unpacker for Node.js single-executable binaries:
//! - Vercel / `@yao-pkg/pkg` (`VIRTUAL_FILESYSTEM` + `PAYLOAD_POSITION`, `C:\snapshot\...` / `/snapshot/...`)
//! - Node.js 20+ Single Executable Application (`NODE_SEA_BLOB` / `NODE_SEA_FUSE`)
//! - Bun standalone executables (`---- Bun! ----` trailer module graph)
//! - Deno compile standalone executables (`d3n0l4nd` trailer)
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero execution of analyzed binaries.
//! Zero network calls. Bounded reads and safe path extraction.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_NODE_EXE_BYTES: u64 = 1024 * 1024 * 1024;
pub const MAX_NODE_UNPACK_BYTES: usize = 256 * 1024 * 1024;
const MAX_NODE_ENTRIES: usize = 65_536;
const MAX_SINGLE_ENTRY_BYTES: usize = 64 * 1024 * 1024;
const MAX_SCAN_TAIL_BYTES: usize = 128 * 1024 * 1024;
const NODE_SEA_FUSE: &[u8] = b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2";
const BUN_TRAILER: &[u8] = b"\n---- Bun! ----\n";
const DENO_TRAILER: &[u8] = b"d3n0l4nd";
const NODE_SEA_MAGIC: u32 = 0x0143_DA20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeExeKind {
    VercelPkg,
    NodeSea,
    BunStandalone,
    DenoCompile,
}

impl NodeExeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VercelPkg => "vercel_pkg",
            Self::NodeSea => "node_sea",
            Self::BunStandalone => "bun_standalone",
            Self::DenoCompile => "deno_compile",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeVirtualEntry {
    pub virtual_path: String,
    pub offset: u64,
    pub size: u64,
    pub compressed: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeSingleExeReport {
    pub status: &'static str,
    pub kind: NodeExeKind,
    pub file_size: u64,
    pub entry_count: usize,
    pub extracted_count: usize,
    pub total_payload_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub main_entry: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_position: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prelude_position: Option<u64>,
    #[serde(default)]
    pub entries: Vec<NodeVirtualEntry>,
    #[serde(default)]
    pub written_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn rfind_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).rposition(|w| w == needle)
}

/// Fast probe detecting whether a file is a Node `pkg`, Node 20+ SEA, Bun standalone, or Deno compile binary.
pub fn probe_node_single_exe(path: &Path) -> Option<NodeExeKind> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() < 64 || meta.len() > MAX_NODE_EXE_BYTES {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let tail_len = meta.len().min(MAX_SCAN_TAIL_BYTES as u64) as usize;
    let tail_off = meta.len() - tail_len as u64;
    file.seek(SeekFrom::Start(tail_off)).ok()?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail).ok()?;
    detect_kind_in_slice(&tail)
}

fn detect_kind_in_slice(bytes: &[u8]) -> Option<NodeExeKind> {
    if rfind_bytes(bytes, BUN_TRAILER).is_some() || rfind_bytes(bytes, b"---- Bun! ----").is_some()
    {
        return Some(NodeExeKind::BunStandalone);
    }
    if rfind_bytes(bytes, DENO_TRAILER).is_some() {
        return Some(NodeExeKind::DenoCompile);
    }
    if find_bytes(bytes, NODE_SEA_FUSE).is_some() || find_bytes(bytes, b"NODE_SEA_BLOB").is_some() {
        return Some(NodeExeKind::NodeSea);
    }
    if find_bytes(bytes, b"VIRTUAL_FILESYSTEM").is_some()
        || find_bytes(bytes, b"pkg/prelude/bootstrap.js").is_some()
        || find_bytes(bytes, b"C:\\snapshot\\").is_some()
        || find_bytes(bytes, b"/snapshot/").is_some()
    {
        return Some(NodeExeKind::VercelPkg);
    }
    None
}

fn safe_rel_path(raw: &str) -> PathBuf {
    let norm = raw
        .replace('\\', "/")
        .trim_start_matches("C:/snapshot/")
        .trim_start_matches("c:/snapshot/")
        .trim_start_matches("/snapshot/")
        .trim_start_matches('/')
        .to_owned();
    let mut out = PathBuf::new();
    for seg in norm.split('/') {
        let clean: String = seg
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@' | '$') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if clean.is_empty() || clean == "." || clean == ".." {
            continue;
        }
        let candidate = Path::new(&clean);
        if candidate
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        {
            out.push(clean);
        }
    }
    if out.as_os_str().is_empty() {
        out.push("entry.js");
    }
    out
}

fn maybe_decompress_slice(raw: &[u8]) -> (Vec<u8>, Option<&'static str>) {
    if raw.starts_with(&[0x1f, 0x8b]) {
        let mut dec = flate2::read::GzDecoder::new(raw);
        let mut out = Vec::new();
        if dec
            .by_ref()
            .take(MAX_SINGLE_ENTRY_BYTES as u64)
            .read_to_end(&mut out)
            .is_ok()
            && !out.is_empty()
        {
            return (out, Some("gzip"));
        }
    }
    (raw.to_vec(), None)
}

fn parse_pkg_number_after(bytes: &[u8], marker: &[u8]) -> Option<u64> {
    let pos = find_bytes(bytes, marker)?;
    let tail =
        bytes.get(pos + marker.len()..pos.saturating_add(marker.len() + 64).min(bytes.len()))?;
    let s = String::from_utf8_lossy(tail);
    let mut started = false;
    let mut num = String::new();
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            started = true;
            num.push(ch);
        } else if started {
            break;
        }
    }
    num.parse::<u64>().ok()
}

fn parse_vercel_pkg_vfs_json(
    tail: &[u8],
    payload_pos: u64,
    file_len: u64,
) -> Vec<NodeVirtualEntry> {
    let mut entries = Vec::new();
    let Some(vfs_idx) = find_bytes(tail, b"VIRTUAL_FILESYSTEM") else {
        return entries;
    };
    let search_slice = &tail[vfs_idx..tail.len().min(vfs_idx.saturating_add(4 * 1024 * 1024))];
    let Some(brace_rel) = search_slice.iter().position(|&b| b == b'{') else {
        return entries;
    };
    let json_slice = &search_slice[brace_rel..];
    // Find balanced outer JSON object end safely.
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut end_idx = None;
    for (i, &b) in json_slice.iter().enumerate() {
        if esc {
            esc = false;
            continue;
        }
        if in_str {
            if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    end_idx = Some(i + 1);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(end) = end_idx else {
        return entries;
    };
    let Ok(val) = serde_json::from_slice::<Value>(&json_slice[..end]) else {
        return entries;
    };
    let Some(obj) = val.as_object() else {
        return entries;
    };

    for (vpath, meta) in obj {
        if entries.len() >= MAX_NODE_ENTRIES {
            break;
        }
        // Standard Vercel/yao-pkg VFS maps each snapshot path to `{"0": [off, len], "1": [off, len]}`
        // (store 0 = bytecode, 1 = content, 2 = links, 3 = stat) OR direct `[off, len]`.
        let pair_opt = meta
            .get("1")
            .and_then(Value::as_array)
            .or_else(|| meta.get("0").and_then(Value::as_array))
            .or_else(|| meta.as_array());
        let Some(arr) = pair_opt else {
            continue;
        };
        if arr.len() < 2 {
            continue;
        }
        let Some(rel_off) = arr[0].as_u64() else {
            continue;
        };
        let Some(size) = arr[1].as_u64() else {
            continue;
        };
        let Some(abs_off) = payload_pos.checked_add(rel_off) else {
            continue;
        };
        if abs_off.checked_add(size).is_some_and(|e| e <= file_len)
            && size <= MAX_SINGLE_ENTRY_BYTES as u64
        {
            entries.push(NodeVirtualEntry {
                virtual_path: vpath.clone(),
                offset: abs_off,
                size,
                compressed: None,
            });
        }
    }
    entries
}

fn parse_node_sea_blob(bytes: &[u8]) -> (Option<String>, Vec<NodeVirtualEntry>) {
    let magic_bytes = NODE_SEA_MAGIC.to_le_bytes();
    let mut entries = Vec::new();
    let mut main_entry = None;
    let mut search_from = 0usize;
    while let Some(rel) = find_bytes(&bytes[search_from..], &magic_bytes) {
        let pos = search_from + rel;
        search_from = pos + 4;
        if pos + 24 > bytes.len() {
            break;
        }
        // Node 20+ SEA blob layout: magic(u32), flags(u32), code_path_len(u64), code_path,
        // code_len(u64), code_bytes, ...
        let path_len = u64::from_le_bytes(bytes[pos + 8..pos + 16].try_into().unwrap()) as usize;
        if path_len == 0 || path_len > 1024 || pos + 16 + path_len + 8 > bytes.len() {
            continue;
        }
        let path_str = String::from_utf8_lossy(&bytes[pos + 16..pos + 16 + path_len]).into_owned();
        if !path_str.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
            continue;
        }
        let code_len_off = pos + 16 + path_len;
        let code_len =
            u64::from_le_bytes(bytes[code_len_off..code_len_off + 8].try_into().unwrap());
        let code_off = (code_len_off + 8) as u64;
        if code_len > 0
            && code_len <= MAX_SINGLE_ENTRY_BYTES as u64
            && code_off
                .checked_add(code_len)
                .is_some_and(|e| e <= bytes.len() as u64)
        {
            main_entry = Some(path_str.clone());
            entries.push(NodeVirtualEntry {
                virtual_path: path_str,
                offset: code_off,
                size: code_len,
                compressed: None,
            });
            // Optional trailing assets count (u64) + [(name_len, name, asset_len, data)]
            let mut cur = (code_off + code_len) as usize;
            if cur + 8 <= bytes.len() {
                let asset_cnt =
                    u64::from_le_bytes(bytes[cur..cur + 8].try_into().unwrap()) as usize;
                cur += 8;
                if asset_cnt <= 4096 {
                    for _ in 0..asset_cnt {
                        if cur + 8 > bytes.len() {
                            break;
                        }
                        let nlen =
                            u64::from_le_bytes(bytes[cur..cur + 8].try_into().unwrap()) as usize;
                        cur += 8;
                        if nlen == 0 || nlen > 1024 || cur + nlen + 8 > bytes.len() {
                            break;
                        }
                        let aname = String::from_utf8_lossy(&bytes[cur..cur + nlen]).into_owned();
                        cur += nlen;
                        let alen = u64::from_le_bytes(bytes[cur..cur + 8].try_into().unwrap());
                        cur += 8;
                        if (cur as u64)
                            .checked_add(alen)
                            .is_some_and(|e| e <= bytes.len() as u64)
                        {
                            entries.push(NodeVirtualEntry {
                                virtual_path: aname,
                                offset: cur as u64,
                                size: alen,
                                compressed: None,
                            });
                            cur += alen as usize;
                        } else {
                            break;
                        }
                    }
                }
            }
            break;
        }
    }
    (main_entry, entries)
}

fn parse_bun_standalone(
    bytes: &[u8],
    tail_base_off: u64,
) -> (Option<String>, Vec<NodeVirtualEntry>) {
    let mut entries = Vec::new();
    let mut main_entry = None;
    let Some(marker_pos) = rfind_bytes(bytes, b"---- Bun! ----") else {
        return (None, entries);
    };
    // Bun StandaloneModuleGraph Offsets trailer sits right before the marker (32 bytes):
    // byte_count(u64), modules_ptr_offset(u32), modules_ptr_len(u32), entry_point_id(u32),
    // compile_exec_argv_ptr(u32, u32), flags(u32)
    if marker_pos >= 32 {
        let off = marker_pos - 32;
        let byte_count = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()) as usize;
        if byte_count > 0 && byte_count <= marker_pos {
            let graph_start = marker_pos - byte_count;
            let region = &bytes[graph_start..marker_pos];
            // Extract `/$bunfs/root/...` module entries when present.
            let mut pos = 0usize;
            while let Some(rel) = find_bytes(&region[pos..], b"/$bunfs/") {
                let abs = pos + rel;
                let end_rel = region[abs..]
                    .iter()
                    .take(256)
                    .position(|&b| b == 0 || b == b'\n' || b < 0x20)
                    .unwrap_or(region[abs..].len().min(256));
                let mpath = String::from_utf8_lossy(&region[abs..abs + end_rel]).into_owned();
                if main_entry.is_none() {
                    main_entry = Some(mpath.clone());
                }
                if entries.len() < MAX_NODE_ENTRIES {
                    entries.push(NodeVirtualEntry {
                        virtual_path: mpath,
                        offset: tail_base_off + (graph_start + abs) as u64,
                        size: end_rel as u64,
                        compressed: None,
                    });
                }
                pos = abs + end_rel.max(1);
            }
            if entries.is_empty() {
                main_entry = Some("bun_standalone_bundle.js".to_owned());
                entries.push(NodeVirtualEntry {
                    virtual_path: "bun_standalone_bundle.js".to_owned(),
                    offset: tail_base_off + graph_start as u64,
                    size: byte_count as u64,
                    compressed: None,
                });
            }
        }
    }
    (main_entry, entries)
}

fn parse_deno_compile(bytes: &[u8], tail_base_off: u64) -> (Option<String>, Vec<NodeVirtualEntry>) {
    let Some(pos) = rfind_bytes(bytes, DENO_TRAILER) else {
        return (None, Vec::new());
    };
    let mut entries = Vec::new();
    let mut main_entry = None;
    if pos + 24 <= bytes.len() {
        let eszip_off = u64::from_le_bytes(bytes[pos + 8..pos + 16].try_into().unwrap());
        let meta_off = u64::from_le_bytes(bytes[pos + 16..pos + 24].try_into().unwrap());
        if eszip_off < meta_off && meta_off <= tail_base_off + bytes.len() as u64 {
            let rel_s = eszip_off.saturating_sub(tail_base_off) as usize;
            let rel_e = meta_off.saturating_sub(tail_base_off) as usize;
            if rel_s < rel_e && rel_e <= bytes.len() {
                main_entry = Some("deno_eszip_bundle.eszip".to_owned());
                entries.push(NodeVirtualEntry {
                    virtual_path: "deno_eszip_bundle.eszip".to_owned(),
                    offset: eszip_off,
                    size: meta_off - eszip_off,
                    compressed: None,
                });
            }
        }
    }
    if entries.is_empty() {
        main_entry = Some("deno_trailer_metadata.bin".to_owned());
        entries.push(NodeVirtualEntry {
            virtual_path: "deno_trailer_metadata.bin".to_owned(),
            offset: tail_base_off + pos as u64,
            size: (bytes.len() - pos) as u64,
            compressed: None,
        });
    }
    (main_entry, entries)
}

/// Inspect (and optionally extract) a Node.js single-executable (`pkg`, Node SEA, Bun, Deno).
pub fn inspect_or_unpack_node_exe(
    path: &Path,
    out_dir: Option<&Path>,
    list_only: bool,
) -> Result<NodeSingleExeReport> {
    let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    let file_len = meta.len();
    ensure!(
        file_len <= MAX_NODE_EXE_BYTES,
        "Node single-exe ({file_len} bytes) exceeds {} byte limit",
        MAX_NODE_EXE_BYTES
    );

    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let tail_len = file_len.min(MAX_SCAN_TAIL_BYTES as u64) as usize;
    let tail_off = file_len - tail_len as u64;
    file.seek(SeekFrom::Start(tail_off))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)?;

    let Some(kind) = detect_kind_in_slice(&tail) else {
        bail!("file does not match Node pkg / SEA / Bun / Deno standalone markers");
    };

    let mut payload_position = None;
    let mut prelude_position = None;
    let main_entry;
    let mut entries;

    match kind {
        NodeExeKind::VercelPkg => {
            let ppos = parse_pkg_number_after(&tail, b"PAYLOAD_POSITION")
                .or_else(|| parse_pkg_number_after(&tail, b"payload_position"))
                .unwrap_or(0);
            let pre_pos = parse_pkg_number_after(&tail, b"PRELUDE_POSITION")
                .or_else(|| parse_pkg_number_after(&tail, b"prelude_position"));
            payload_position = (ppos > 0).then_some(ppos);
            prelude_position = pre_pos;
            entries = parse_vercel_pkg_vfs_json(&tail, ppos, file_len);
            if entries.is_empty() {
                // Collect raw snapshot path clues even if VFS JSON uses custom format.
                let mut seen = BTreeMap::<String, u64>::new();
                for prefix in [b"C:\\snapshot\\".as_slice(), b"/snapshot/".as_slice()] {
                    let mut p = 0usize;
                    while let Some(rel) = find_bytes(&tail[p..], prefix) {
                        let abs = p + rel;
                        let len = tail[abs..]
                            .iter()
                            .take(200)
                            .position(|&b| {
                                b == 0 || b == b'"' || b == b'\'' || b == b'\n' || b < 0x20
                            })
                            .unwrap_or(tail[abs..].len().min(200));
                        let vp = String::from_utf8_lossy(&tail[abs..abs + len]).into_owned();
                        seen.entry(vp).or_insert(tail_off + abs as u64);
                        p = abs + len.max(1);
                        if seen.len() >= 256 {
                            break;
                        }
                    }
                }
                for (vp, off) in seen {
                    entries.push(NodeVirtualEntry {
                        virtual_path: vp,
                        offset: off,
                        size: 0,
                        compressed: None,
                    });
                }
            }
            main_entry = entries
                .iter()
                .find(|e| {
                    e.virtual_path.ends_with("package.json") || e.virtual_path.ends_with("index.js")
                })
                .map(|e| e.virtual_path.clone())
                .or_else(|| entries.first().map(|e| e.virtual_path.clone()));
        }
        NodeExeKind::NodeSea => {
            let (m, e) = parse_node_sea_blob(&tail);
            main_entry = m;
            entries = e
                .into_iter()
                .map(|mut it| {
                    it.offset = tail_off + it.offset;
                    it
                })
                .collect();
        }
        NodeExeKind::BunStandalone => {
            let (m, e) = parse_bun_standalone(&tail, tail_off);
            main_entry = m;
            entries = e;
        }
        NodeExeKind::DenoCompile => {
            let (m, e) = parse_deno_compile(&tail, tail_off);
            main_entry = m;
            entries = e;
        }
    }

    let total_payload_bytes: u64 = entries.iter().map(|e| e.size).sum();
    let mut written_files = Vec::new();
    let mut extracted_count = 0usize;

    if !list_only && let Some(dir) = out_dir {
        fs::create_dir_all(dir)?;
        let mut total_written = 0usize;
        for e in &mut entries {
            if e.size == 0 || e.size > MAX_SINGLE_ENTRY_BYTES as u64 {
                continue;
            }
            if total_written.saturating_add(e.size as usize) > MAX_NODE_UNPACK_BYTES {
                break;
            }
            if file.seek(SeekFrom::Start(e.offset)).is_err() {
                continue;
            }
            let mut raw = vec![0u8; e.size as usize];
            if file.read_exact(&mut raw).is_err() {
                continue;
            }
            let (decoded, comp) = maybe_decompress_slice(&raw);
            e.compressed = comp;
            let rel = safe_rel_path(&e.virtual_path);
            let dst = dir.join(&rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dst, &decoded)?;
            total_written = total_written.saturating_add(decoded.len());
            extracted_count += 1;
            written_files.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }

    let status = if entries.is_empty() {
        "partial"
    } else {
        "complete"
    };
    let message = entries.is_empty().then(|| {
        format!(
            "detected {} markers but no structured VFS records parsed",
            kind.as_str()
        )
    });

    Ok(NodeSingleExeReport {
        status,
        kind,
        file_size: file_len,
        entry_count: entries.len(),
        extracted_count,
        total_payload_bytes,
        main_entry,
        payload_position,
        prelude_position,
        entries,
        written_files,
        message,
    })
}

/// Fuzz-safe byte slice probe for `fuzz_desktop_installer`.
pub fn fuzz_probe_node_bytes(bytes: &[u8]) {
    if bytes.len() > 4 * 1024 * 1024 {
        return;
    }
    let _ = detect_kind_in_slice(bytes);
    let _ = parse_vercel_pkg_vfs_json(bytes, 0, bytes.len() as u64);
    let _ = parse_node_sea_blob(bytes);
    let _ = parse_bun_standalone(bytes, 0);
    let _ = parse_deno_compile(bytes, 0);
}

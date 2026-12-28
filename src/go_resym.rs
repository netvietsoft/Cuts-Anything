//! Clean-room Go stripped binary symbol, `buildinfo`, `pclntab` (Go 1.2–1.24),
//! and reflection `rtype`/`itab` metadata extractor distilled from `mandiant/GoReSym` (MIT).
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

pub const MAX_GO_BINARY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_FUNCS_SCAN: usize = 500_000;
const BUILD_INFO_MAGIC: &[u8] = b"\xff Go buildinf:";
const MODINFO_SENTINEL: &[u8] = &[0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02];
const MODINFO_END: &[u8] = &[0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoBuildInfoSummary {
    pub go_version: String,
    pub pointer_size: u8,
    pub big_endian: bool,
    pub main_path: Option<String>,
    pub main_module: Option<String>,
    pub deps: Vec<String>,
    pub build_settings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoRecoveredFunc {
    pub va: String,
    pub end_va: String,
    pub package: String,
    pub name: String,
    pub category: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoRecoveredType {
    pub kind: &'static str,
    pub name: String,
    pub file_offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoReSymReport {
    pub status: &'static str,
    pub pclntab_magic: Option<String>,
    pub pclntab_offset: Option<u64>,
    pub build_info: Option<GoBuildInfoSummary>,
    pub total_functions: usize,
    pub user_function_count: usize,
    pub stdlib_function_count: usize,
    pub runtime_function_count: usize,
    pub packages: Vec<String>,
    pub user_functions: Vec<GoRecoveredFunc>,
    pub types: Vec<GoRecoveredType>,
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

fn read_uvarint(b: &[u8], mut off: usize) -> Option<(usize, usize)> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = *b.get(off)?;
        off += 1;
        val |= usize::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Some((val, off));
        }
        shift += 7;
    }
    None
}

fn cstr_at(b: &[u8], off: usize, max_len: usize) -> Option<String> {
    let slice = b.get(off..)?;
    let cap = slice.len().min(max_len);
    let end = slice[..cap].iter().position(|&c| c == 0)?;
    let text = std::str::from_utf8(&slice[..end]).ok()?;
    if text.is_empty() || !text.bytes().all(|c| (0x20..=0x7e).contains(&c)) {
        return None;
    }
    Some(text.to_owned())
}

fn parse_build_info(bytes: &[u8]) -> Option<GoBuildInfoSummary> {
    let pos = bytes
        .windows(BUILD_INFO_MAGIC.len())
        .position(|w| w == BUILD_INFO_MAGIC)?;
    let hdr = bytes.get(pos..pos + 32)?;
    let ptr_size = hdr[14];
    let flags = hdr[15];
    if !matches!(ptr_size, 4 | 8) {
        return None;
    }
    let big_endian = (flags & 0x01) != 0;
    let inline = (flags & 0x02) != 0;
    let mut go_version = String::new();
    let mut modinfo_raw = String::new();
    if inline {
        let (vlen, next) = read_uvarint(bytes, pos + 32)?;
        if vlen <= 128
            && let Some(vs) = bytes.get(next..next + vlen)
        {
            go_version = String::from_utf8_lossy(vs).into_owned();
            if let Some((mlen, mnext)) = read_uvarint(bytes, next + vlen)
                && mlen <= 2 * 1024 * 1024
                && let Some(ms) = bytes.get(mnext..mnext + mlen)
            {
                modinfo_raw = String::from_utf8_lossy(ms).into_owned();
            }
        }
    }
    if go_version.is_empty() {
        // Fallback scan for nearby `go1.` marker
        let win = bytes.get(pos..bytes.len().min(pos + 256)).unwrap_or(&[]);
        if let Some(gpos) = win.windows(4).position(|w| w == b"go1.") {
            let end = win[gpos..]
                .iter()
                .position(|&c| c == 0 || c.is_ascii_whitespace())
                .unwrap_or(win.len() - gpos);
            go_version = String::from_utf8_lossy(&win[gpos..gpos + end]).into_owned();
        }
    }
    let mut main_path = None;
    let mut main_module = None;
    let mut deps = Vec::new();
    let mut build_settings = Vec::new();
    let parse_mod_text = |text: &str,
                          main_path: &mut Option<String>,
                          main_module: &mut Option<String>,
                          deps: &mut Vec<String>,
                          settings: &mut Vec<String>| {
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("path\t") {
                *main_path = Some(rest.to_owned());
            } else if let Some(rest) = line.strip_prefix("mod\t") {
                *main_module = Some(rest.to_owned());
            } else if let Some(rest) = line.strip_prefix("dep\t") {
                if deps.len() < 128 {
                    deps.push(rest.to_owned());
                }
            } else if let Some(rest) = line.strip_prefix("build\t")
                && settings.len() < 64
            {
                settings.push(rest.to_owned());
            }
        }
    };
    if !modinfo_raw.is_empty() {
        let trimmed = modinfo_raw
            .strip_prefix(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(&modinfo_raw);
        parse_mod_text(
            trimmed,
            &mut main_path,
            &mut main_module,
            &mut deps,
            &mut build_settings,
        );
    }
    if main_path.is_none()
        && let Some(mpos) = bytes
            .windows(MODINFO_SENTINEL.len())
            .position(|w| w == MODINFO_SENTINEL)
    {
        let start = mpos + MODINFO_SENTINEL.len();
        if let Some(end_rel) = bytes[start..]
            .windows(MODINFO_END.len())
            .position(|w| w == MODINFO_END)
        {
            let slice = &bytes[start..start + end_rel.min(256 * 1024)];
            let text = String::from_utf8_lossy(slice);
            parse_mod_text(
                &text,
                &mut main_path,
                &mut main_module,
                &mut deps,
                &mut build_settings,
            );
        }
    }
    if go_version.is_empty() && main_path.is_none() && main_module.is_none() {
        return None;
    }
    Some(GoBuildInfoSummary {
        go_version,
        pointer_size: ptr_size,
        big_endian,
        main_path,
        main_module,
        deps,
        build_settings,
    })
}

fn split_go_package(full_name: &str) -> String {
    if let Some(slash) = full_name.rfind('/') {
        let tail = &full_name[slash + 1..];
        if let Some(dot) = tail.find('.') {
            return full_name[..slash + 1 + dot].to_owned();
        }
        return full_name[..slash].to_owned();
    }
    full_name.split('.').next().unwrap_or(full_name).to_owned()
}

fn classify_go_func(pkg: &str) -> &'static str {
    if pkg == "runtime" || pkg.starts_with("runtime/") || pkg.starts_with("internal/runtime") {
        return "runtime";
    }
    const STDLIB_ROOTS: &[&str] = &[
        "bufio", "bytes", "cmp", "context", "crypto", "database", "debug", "embed", "encoding",
        "errors", "flag", "fmt", "go", "hash", "html", "image", "io", "internal", "iter", "log",
        "maps", "math", "mime", "net", "os", "path", "reflect", "regexp", "slices", "sort",
        "strconv", "strings", "sync", "syscall", "testing", "text", "time", "unicode", "unsafe",
    ];
    let root = pkg.split('/').next().unwrap_or(pkg);
    if STDLIB_ROOTS.contains(&root) {
        "stdlib"
    } else if pkg.contains('.') && pkg.contains('/') && !pkg.starts_with("main") {
        "vendor_or_dep"
    } else {
        "user"
    }
}

fn find_pclntab_offset(bytes: &[u8]) -> Option<(usize, u32, usize)> {
    const MAGICS: [u32; 4] = [0xffff_fff1, 0xffff_fff0, 0xffff_fffa, 0xffff_fffb];
    let mut off = 0usize;
    while off + 16 <= bytes.len() {
        let magic = read_u32_le(bytes, off)?;
        if MAGICS.contains(&magic)
            && bytes[off + 4] == 0
            && bytes[off + 5] == 0
            && matches!(bytes[off + 6], 1 | 2 | 4)
            && matches!(bytes[off + 7], 4 | 8)
        {
            let ptr_sz = usize::from(bytes[off + 7]);
            let nfunc = if ptr_sz == 4 {
                read_u32_le(bytes, off + 8).map(u64::from)
            } else {
                read_u64_le(bytes, off + 8)
            };
            if let Some(n) = nfunc
                && n > 0
                && n <= MAX_FUNCS_SCAN as u64
            {
                return Some((off, magic, ptr_sz));
            }
        }
        off += 4;
    }
    None
}

fn parse_legacy_pclntab(
    bytes: &[u8],
    start: usize,
    magic: u32,
    ptr_sz: usize,
    limit: usize,
) -> Vec<(u64, u64, String)> {
    let slice = &bytes[start..bytes.len().min(start + 16 * 1024 * 1024)];
    let word = |off: usize| -> Option<u64> {
        if ptr_sz == 4 {
            read_u32_le(slice, off).map(u64::from)
        } else {
            read_u64_le(slice, off)
        }
    };
    let mut out = Vec::new();
    let Some(nfunc_u64) = word(8) else {
        return out;
    };
    let nfunc = (nfunc_u64 as usize).min(limit.max(64)).min(MAX_FUNCS_SCAN);
    let (funcnametab_off, pclntab_off) = if magic == 0xffff_fffa {
        // Go 1.16: nfunc, nfiles, funcnameOffset, cuOffset, filetabOffset, pctabOffset, pclnOffset
        let Some(fn_off) = word(8 + 2 * ptr_sz) else {
            return out;
        };
        let Some(ln_off) = word(8 + 6 * ptr_sz) else {
            return out;
        };
        (fn_off as usize, ln_off as usize)
    } else {
        // Go 1.2: nfunc immediately followed by functab
        (0usize, 8 + ptr_sz)
    };
    let row_sz = 2 * ptr_sz;
    for i in 0..nfunc {
        let row = pclntab_off.saturating_add(i.saturating_mul(row_sz));
        let (Some(entry_pc), Some(func_off)) = (word(row), word(row + ptr_sz)) else {
            break;
        };
        let end_pc = word(row + row_sz).unwrap_or(entry_pc);
        let rec_off = if magic == 0xffff_fffa {
            pclntab_off.saturating_add(func_off as usize)
        } else {
            func_off as usize
        };
        let Some(name_off_u32) = read_u32_le(slice, rec_off.saturating_add(ptr_sz)) else {
            continue;
        };
        let name_pos = funcnametab_off.saturating_add(name_off_u32 as usize);
        if let Some(name) = cstr_at(slice, name_pos, 512) {
            out.push((entry_pc, end_pc, name));
        }
    }
    out
}

fn scan_go_types(bytes: &[u8], limit: usize) -> Vec<GoRecoveredType> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (needle, kind) in [
        (b"go:itab.".as_slice(), "itab"),
        (b"type:.eq.".as_slice(), "type_eq"),
        (b"type:*".as_slice(), "type_ptr"),
    ] {
        let mut pos = 0usize;
        while pos + needle.len() < bytes.len() && out.len() < limit {
            let Some(rel) = bytes[pos..].windows(needle.len()).position(|w| w == needle) else {
                break;
            };
            let abs = pos + rel;
            pos = abs + needle.len();
            if let Some(full) = cstr_at(bytes, abs, 256)
                && seen.insert(full.clone())
            {
                out.push(GoRecoveredType {
                    kind,
                    name: full,
                    file_offset: abs as u64,
                });
            }
        }
    }
    out
}

pub fn inspect_go_resym_bytes(bytes: &[u8], limit: usize) -> Result<GoReSymReport> {
    let cap = limit.clamp(1, 10_000);
    let build_info = parse_build_info(bytes);
    let pcln_loc = find_pclntab_offset(bytes);

    let mut total_functions = 0usize;
    let mut user_function_count = 0usize;
    let mut stdlib_function_count = 0usize;
    let mut runtime_function_count = 0usize;
    let mut packages_set = BTreeSet::new();
    let mut user_functions = Vec::new();
    let mut pclntab_magic = None;
    let mut pclntab_offset = None;

    if let Some((off, magic, ptr_sz)) = pcln_loc {
        pclntab_magic = Some(format!("0x{magic:08x}"));
        pclntab_offset = Some(off as u64);
        let raw_entries: Vec<(u64, u64, String)> = match magic {
            0xffff_fff0 | 0xffff_fff1 => {
                let slice = &bytes[off..bytes.len().min(off + 16 * 1024 * 1024)];
                if let Ok(parsed) =
                    crate::go_pclntab::parse_entries_summary(slice, 0..u64::MAX / 2, MAX_FUNCS_SCAN)
                {
                    let mut v = Vec::with_capacity(parsed.len());
                    for (idx, (va, nm)) in parsed.iter().enumerate() {
                        let end_va = parsed.get(idx + 1).map(|x| x.0).unwrap_or(*va);
                        if let Some(name) = nm {
                            v.push((*va, end_va, name.clone()));
                        }
                    }
                    v
                } else {
                    Vec::new()
                }
            }
            _ => parse_legacy_pclntab(bytes, off, magic, ptr_sz, cap),
        };
        total_functions = raw_entries.len();
        for (va, end_va, name) in raw_entries {
            let pkg = split_go_package(&name);
            let cat = classify_go_func(&pkg);
            match cat {
                "runtime" => runtime_function_count += 1,
                "stdlib" => stdlib_function_count += 1,
                _ => {
                    user_function_count += 1;
                    if packages_set.len() < 256 {
                        packages_set.insert(pkg.clone());
                    }
                    if user_functions.len() < cap {
                        user_functions.push(GoRecoveredFunc {
                            va: format!("0x{va:x}"),
                            end_va: format!("0x{end_va:x}"),
                            package: pkg,
                            name,
                            category: cat,
                        });
                    }
                }
            }
        }
    }

    let is_go = build_info.is_some() || pclntab_offset.is_some();
    let types = if is_go {
        scan_go_types(bytes, cap.min(256))
    } else {
        Vec::new()
    };
    let status = if is_go { "complete" } else { "not_go_binary" };

    Ok(GoReSymReport {
        status,
        pclntab_magic,
        pclntab_offset,
        build_info,
        total_functions,
        user_function_count,
        stdlib_function_count,
        runtime_function_count,
        packages: packages_set.into_iter().collect(),
        user_functions,
        types,
    })
}

pub fn inspect_go_resym_path(path: &Path, limit: usize) -> Result<GoReSymReport> {
    let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        meta.len() <= MAX_GO_BINARY_BYTES,
        "binary {} exceeds {MAX_GO_BINARY_BYTES} bytes",
        path.display()
    );
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    inspect_go_resym_bytes(&bytes, limit)
}

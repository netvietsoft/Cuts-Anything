//! Flutter / Dart AOT Snapshot (`0xf5f5dcdc`) & `libapp.so` / `App.framework` analyzer.
//!
//! Recognizes standalone Dart snapshots and ELF/Mach-O/PE Flutter AOT binaries exporting
//! `_kDartVmSnapshotData`, `_kDartVmSnapshotInstructions`, `_kDartIsolateSnapshotData`,
//! and `_kDartIsolateSnapshotInstructions`. Extracts snapshot version hashes, SDK feature
//! flags, embedded Isolate string literals, ARM64/x64 function prologues, and Dart Object
//! Pool (`x27` / `r15`) reference offsets, and bridges to native C decompilation.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use object::{Object, ObjectSymbol};
use serde::Serialize;

use crate::annotations;
use crate::image::Image;
use crate::onecall;
use crate::store;

pub const DART_SNAPSHOT_MAGIC: [u8; 4] = [0xf5, 0xf5, 0xdc, 0xdc];
pub const MAX_DART_INSPECT_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct DartSnapshotHeader {
    pub label: String,
    pub size: u64,
    pub kind: &'static str,
    pub version_hash: String,
    pub features: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DartFunctionHint {
    pub name: String,
    pub address: String,
    pub pool_offsets: Vec<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DartAotReport {
    pub status: &'static str,
    pub architecture: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vm_snapshot: Option<DartSnapshotHeader>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolate_snapshot: Option<DartSnapshotHeader>,
    pub instructions_start: Option<String>,
    pub instructions_size: u64,
    pub discovered_functions: usize,
    pub functions: Vec<DartFunctionHint>,
    pub strings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

pub fn has_snapshot_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 56 && bytes[..4] == DART_SNAPSHOT_MAGIC
}

fn snapshot_kind_name(kind: u64) -> &'static str {
    match kind {
        0 => "Full",
        1 => "FullCore",
        2 => "FullJIT",
        3 => "FullAOT",
        4 => "None",
        5 => "Message",
        _ => "Unknown",
    }
}

pub fn parse_snapshot_header(label: &str, bytes: &[u8]) -> Result<DartSnapshotHeader> {
    ensure!(
        bytes.len() >= 56,
        "Dart snapshot header truncated (< 56 bytes)"
    );
    ensure!(
        bytes[..4] == DART_SNAPSHOT_MAGIC,
        "invalid Dart snapshot magic"
    );
    let size = u64::from_le_bytes(bytes[4..12].try_into().unwrap());
    let kind_raw = u64::from_le_bytes(bytes[12..20].try_into().unwrap());
    let ver_slice = &bytes[20..52];
    let version_hash = String::from_utf8_lossy(ver_slice)
        .trim_end_matches('\0')
        .to_owned();
    let rest = &bytes[52..bytes.len().min(512)];
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    let feat_str = String::from_utf8_lossy(&rest[..end]);
    let features = feat_str
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    Ok(DartSnapshotHeader {
        label: label.to_owned(),
        size,
        kind: snapshot_kind_name(kind_raw),
        version_hash,
        features,
    })
}

pub fn inspect_standalone_snapshot(bytes: &[u8]) -> DartAotReport {
    match parse_snapshot_header("snapshot", bytes) {
        Ok(hdr) => {
            let strings = extract_printable_strings(bytes, 64);
            DartAotReport {
                status: "complete",
                architecture: "dart_snapshot".to_owned(),
                vm_snapshot: None,
                isolate_snapshot: Some(hdr),
                instructions_start: None,
                instructions_size: 0,
                discovered_functions: 0,
                functions: Vec::new(),
                strings,
                message: None,
            }
        }
        Err(error) => DartAotReport {
            status: "failed",
            architecture: "dart_snapshot".to_owned(),
            vm_snapshot: None,
            isolate_snapshot: None,
            instructions_start: None,
            instructions_size: 0,
            discovered_functions: 0,
            functions: Vec::new(),
            strings: Vec::new(),
            message: Some(format!("{error:#}")),
        },
    }
}

fn read_mapped_chunked(image: &Image, va: u64, total_len: usize) -> Vec<u8> {
    if total_len == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(total_len.min(4 * 1024 * 1024));
    let mut off = 0usize;
    while off < total_len {
        let chunk = (total_len - off).min(crate::image::MAX_MAPPED_BYTE_READ);
        let Ok(mb) = image.read_mapped_prefix(va.saturating_add(off as u64), chunk) else {
            break;
        };
        if mb.bytes.is_empty() {
            break;
        }
        out.extend_from_slice(&mb.bytes);
        if mb.bytes.len() < chunk {
            break;
        }
        off += chunk;
    }
    out
}

/// Inspect a Flutter native binary (`libapp.so` / `App`) or split Android container
/// (`.apk`/`.xapk`/`.apks`/`.aab`) if it exports `_kDartVmSnapshot*` or `_kDartIsolateSnapshot*`.
pub fn probe_flutter_image(path: &Path) -> Result<Option<DartAotReport>> {
    let _td;
    let target_path = if crate::split_apk::is_split_container_path(path) {
        let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
        let hit = vc
            .find_by_suffix("lib/arm64-v8a/libapp.so")
            .into_iter()
            .next()
            .or_else(|| {
                vc.find_by_suffix("lib/armeabi-v7a/libapp.so")
                    .into_iter()
                    .next()
            })
            .or_else(|| vc.find_by_suffix("libapp.so").into_iter().next());
        let Some(entry) = hit else {
            return Ok(None);
        };
        let so_bytes = vc.read_specific(&entry.inner_apk, &entry.virtual_path)?;
        let td = crate::oss_resolver::create_scoped_temp_dir("dart_split_so")?;
        let p = td.path().join("libapp.so");
        std::fs::write(&p, so_bytes)?;
        _td = Some(td);
        p
    } else {
        _td = None;
        path.to_path_buf()
    };

    let meta = std::fs::metadata(&target_path)?;
    if meta.len() > MAX_DART_INSPECT_BYTES {
        return Ok(None);
    }
    let bytes = std::fs::read(&target_path)?;
    let Ok(obj) = object::File::parse(&*bytes) else {
        return Ok(None);
    };

    let mut vm_data_va: Option<(u64, u64)> = None;
    let mut iso_data_va: Option<(u64, u64)> = None;
    let mut iso_insn_va: Option<(u64, u64)> = None;

    for sym in obj.symbols().chain(obj.dynamic_symbols()) {
        let Ok(name) = sym.name() else {
            continue;
        };
        let clean = name.strip_prefix('_').unwrap_or(name);
        match clean {
            "kDartVmSnapshotData" if sym.address() != 0 => {
                vm_data_va = Some((sym.address(), sym.size()));
            }
            "kDartIsolateSnapshotData" if sym.address() != 0 => {
                iso_data_va = Some((sym.address(), sym.size()));
            }
            "kDartIsolateSnapshotInstructions" if sym.address() != 0 => {
                iso_insn_va = Some((sym.address(), sym.size()));
            }
            _ => {}
        }
    }

    if vm_data_va.is_none() && iso_data_va.is_none() && iso_insn_va.is_none() {
        return Ok(None);
    }

    let image = Image::open(&target_path)?;
    let arch = image.info.architecture.clone();

    let vm_snapshot = vm_data_va.and_then(|(va, _)| {
        let b = read_mapped_chunked(&image, va, 512);
        parse_snapshot_header("vm", &b).ok()
    });
    let isolate_snapshot = iso_data_va.and_then(|(va, _)| {
        let b = read_mapped_chunked(&image, va, 512);
        parse_snapshot_header("isolate", &b).ok()
    });

    // Wave 8.1: Chunked full-section reads (up to 32 MiB) instead of 4096-byte truncated prefix.
    let mut strings = Vec::new();
    if let Some((va, sz)) = iso_data_va {
        let read_sz = (sz as usize).clamp(4096, 16 * 1024 * 1024);
        let data = read_mapped_chunked(&image, va, read_sz);
        if !data.is_empty() {
            strings = extract_printable_strings(&data, 2048);
        }
    }

    let mut functions = Vec::new();
    let (insn_start, insn_size) = if let Some((va, sz)) = iso_insn_va {
        let bounded = (sz as usize).min(32 * 1024 * 1024);
        let probe_len = if bounded == 0 { 1024 * 1024 } else { bounded };
        let code = read_mapped_chunked(&image, va, probe_len);
        if !code.is_empty() {
            functions = scan_dart_functions(&code, va, &arch, 1024);
        }
        (Some(format!("0x{va:x}")), sz)
    } else {
        (None, 0)
    };

    Ok(Some(DartAotReport {
        status: "complete",
        architecture: arch,
        vm_snapshot,
        isolate_snapshot,
        instructions_start: insn_start,
        instructions_size: insn_size,
        discovered_functions: functions.len(),
        functions,
        strings,
        message: None,
    }))
}

fn scan_dart_functions(
    code: &[u8],
    base_va: u64,
    arch: &str,
    max_funcs: usize,
) -> Vec<DartFunctionHint> {
    let mut starts = Vec::new();
    match arch {
        "aarch64" => {
            let mut off = 0usize;
            while off + 4 <= code.len() && starts.len() < max_funcs {
                let w = u32::from_le_bytes(code[off..off + 4].try_into().unwrap());
                // Match ARM64 Dart 2/3 frame prologues:
                // - `stp x29, x30, [sp, #-imm]!` (`0xa980_7bfd`..`0xa9ff_7bfd`)
                // - `stp x29, x30, [sp, #imm]`   (`0xa900_7bfd`..`0xa93f_7bfd`)
                // - `pacibsp` (`0xd503_237f`) followed by frame setup
                let is_stp_pre = (w & 0xffc0_7fff) == 0xa980_7bfd;
                let is_stp_fp_lr = (w & 0xffc0_7fff) == 0xa900_7bfd;
                let is_pacibsp = w == 0xd503_237f;
                if is_stp_pre
                    || is_pacibsp
                    || (is_stp_fp_lr && off >= 4 && {
                        let prev = u32::from_le_bytes(code[off - 4..off].try_into().unwrap());
                        (prev & 0xff00_03ff) == 0xd100_03ff // sub sp, sp, #imm
                    })
                {
                    starts.push(off);
                }
                off += 4;
            }
        }
        "arm" | "arm32" => {
            let mut off = 0usize;
            while off + 4 <= code.len() && starts.len() < max_funcs {
                let w = u32::from_le_bytes(code[off..off + 4].try_into().unwrap());
                // ARM32 Dart AOT prologues:
                // - `stmdb sp!, {..., r11/fp, lr}` (`0xe92d_4800` mask)
                // - `push {r11, lr}` / `stmdb sp!, {..., lr}` (`0xe92d_4xxx`)
                // - `str lr, [sp, #-4]!` (`0xe52d_e004`)
                if ((w & 0xffff_4000) == 0xe92d_4000 && (w & 0x0800 != 0 || (w & 0x4fff) != 0x4000))
                    || w == 0xe52d_e004
                {
                    starts.push(off);
                }
                off += 4;
            }
        }
        "x86_64" => {
            let mut off = 0usize;
            while off + 4 <= code.len() && starts.len() < max_funcs {
                // `push rbp; mov rbp, rsp` (`55 48 89 e5`)
                if code[off..off + 4] == [0x55, 0x48, 0x89, 0xe5] {
                    starts.push(off);
                }
                off += 1;
            }
        }
        _ => {}
    }

    let mut out = Vec::with_capacity(starts.len());
    for (idx, &start_off) in starts.iter().enumerate() {
        let next_off = starts
            .get(idx + 1)
            .copied()
            .unwrap_or(code.len())
            .min(start_off + 4096);
        let body = &code[start_off..next_off];
        let mut pool_offsets = Vec::new();
        if arch == "aarch64" {
            for w_bytes in body.chunks_exact(4) {
                let w = u32::from_le_bytes([w_bytes[0], w_bytes[1], w_bytes[2], w_bytes[3]]);
                // `ldr xt, [x27, #imm12*8]`: PP = x27.
                if (w & 0xffc0_03e0) == 0xf940_0360 {
                    let imm12 = (w >> 10) & 0xfff;
                    pool_offsets.push(imm12 * 8);
                }
            }
        } else if matches!(arch, "arm" | "arm32") {
            for w_bytes in body.chunks_exact(4) {
                let w = u32::from_le_bytes([w_bytes[0], w_bytes[1], w_bytes[2], w_bytes[3]]);
                // ARM32 Object Pool `PP` = `r5`: `ldr rt, [r5, #±imm12]` (`0xe595_xxxx` / `0xe515_xxxx`).
                if (w & 0xff7f_0000) == 0xe515_0000 {
                    let imm12 = w & 0xfff;
                    pool_offsets.push(imm12);
                }
            }
        }
        out.push(DartFunctionHint {
            name: format!("dart_fn_{idx}"),
            address: format!("0x{:x}", base_va + start_off as u64),
            pool_offsets,
        });
    }
    out
}

fn extract_printable_strings(bytes: &[u8], limit: usize) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in bytes.iter().take(2 * 1024 * 1024) {
        if b.is_ascii_graphic() || b == b' ' {
            cur.push(b);
        } else {
            if cur.len() >= 5 {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    if s.chars().any(|c| c.is_ascii_alphabetic()) && seen.insert(s.to_owned()) {
                        out.push(s.to_owned());
                        if out.len() >= limit {
                            break;
                        }
                    }
                }
            }
            cur.clear();
        }
    }
    out
}

/// Annotate discovered Dart functions and Object Pool PP references in `.cuts` and
/// decompile the requested Dart function into C pseudocode.
pub fn decompile_dart_function(
    store_root: &Path,
    binary_path: &Path,
    target: &str,
) -> Result<serde_json::Value> {
    let report = probe_flutter_image(binary_path)?
        .context("input does not export Flutter/Dart AOT snapshot symbols")?;
    let binary_id = store::snapshot_input(binary_path, store_root, 512 * 1024 * 1024)?.binary_id;

    let mut edits = Vec::new();
    for f in &report.functions {
        if annotations::validate_name(&f.name).is_ok() {
            edits.push(annotations::Edit::set(
                annotations::FUNCTION_NAME,
                f.address.clone(),
                f.name.clone(),
            ));
        }
        if !f.pool_offsets.is_empty() {
            let pp_desc: Vec<String> = f
                .pool_offsets
                .iter()
                .map(|o| format!("[PP+0x{o:x}]"))
                .collect();
            edits.push(annotations::Edit::set(
                annotations::FUNCTION_COMMENT,
                f.address.clone(),
                format!("Dart Object Pool refs: {}", pp_desc.join(", ")),
            ));
        }
    }
    if !edits.is_empty() {
        annotations::apply(
            store_root,
            &binary_id,
            &edits,
            &annotations::WriteOptions {
                by: annotations::Source::Agent,
                author: Some("dart-aot"),
                expected_revision: None,
            },
        )?;
    }

    let va = if let Some(hex) = target
        .strip_prefix("0x")
        .or_else(|| target.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)?
    } else if let Some(f) = report
        .functions
        .iter()
        .find(|f| f.name == target || f.address.eq_ignore_ascii_case(target))
    {
        u64::from_str_radix(f.address.trim_start_matches("0x"), 16)?
    } else if let Some(first) = report.functions.first() {
        u64::from_str_radix(first.address.trim_start_matches("0x"), 16)?
    } else {
        bail!("no Dart AOT function found matching '{target}'");
    };

    let open = || {
        let p = store::open_snapshot(store_root, &binary_id)?;
        let opened = crate::lookup::open_image_in_store(store_root, &binary_id)?;
        Ok((p, opened))
    };
    let session = onecall::Session::new(store_root, &binary_id, &open);
    let raw_answer = onecall::decompile(
        &session,
        &onecall::Subject::Address(va),
        onecall::DecompileOptions {
            offset: 0,
            max_bytes: 65_536,
            with_evidence: false,
            compact_evidence: false,
            assume_entry: true,
            tables_first: true,
        },
    )?;
    Ok(annotations::present::finish_in(
        &session,
        raw_answer,
        Some(65_536),
        true,
        |v| v,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dart_snapshot_header_and_arm64_pp_scanner_work() {
        let mut snap = vec![0u8; 160];
        snap[0..4].copy_from_slice(&DART_SNAPSHOT_MAGIC);
        snap[4..12].copy_from_slice(&4096u64.to_le_bytes());
        snap[12..20].copy_from_slice(&3u64.to_le_bytes()); // FullAOT
        snap[20..52].copy_from_slice(b"abc1234567890def1234567890abcdef");
        let feat = b"product arm64-sysv null-safety compressed-pointers\0";
        snap[52..52 + feat.len()].copy_from_slice(feat);
        snap[110..124].copy_from_slice(b"package:myapp/");

        assert!(has_snapshot_magic(&snap));
        let rep = inspect_standalone_snapshot(&snap);
        assert_eq!(rep.status, "complete");
        assert_eq!(rep.isolate_snapshot.as_ref().unwrap().kind, "FullAOT");
        assert!(rep.strings.iter().any(|s| s.contains("package:myapp")));

        // Verify ARM64 prologue + x27 Object Pool load scan:
        // stp x29, x30, [sp, #-16]! -> 0xa9bf7bfd
        // ldr x0, [x27, #0x40]       -> 0xf9402360 (imm12=8 => 64 = 0x40)
        // ret                        -> 0xd65f03c0
        let mut code = Vec::new();
        code.extend_from_slice(&0xa9bf_7bfdu32.to_le_bytes());
        code.extend_from_slice(&0xf940_2360u32.to_le_bytes());
        code.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());
        let funcs = scan_dart_functions(&code, 0x20_0000, "aarch64", 16);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].pool_offsets, vec![0x40]);
    }
}

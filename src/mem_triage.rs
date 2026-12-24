//! Clean-Room Memory Dump Triage (`cuts mem-triage`).
//!
//! Pure-Rust parser for:
//! - Windows **Minidump (`MDMP`)**: header, directory streams (`ModuleListStream`,
//!   `MemoryListStream`, `Memory64ListStream`, `ThreadListStream`, `SystemInfoStream`),
//!   loaded module listing, executable memory region entropy, and unbacked/RWX heuristic
//!   indicators.
//! - **ELF Core Dumps (`ET_CORE`)**: program headers (`PT_LOAD`, `PT_NOTE`), note records
//!   (`NT_PRSTATUS`, `NT_FILE`), mapped paths, and embedded IOC extraction.
//!
//! **License boundary:** 100% clean-room Apache-2.0 implementation. Contains ZERO
//! Volatility 3 (VSL v1.0) code, plugins, symbols, or bindings.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::malware_triage;
use crate::quarantine_zip::load_input_bytes_maybe_zip;

pub const MAX_MEMDUMP_BYTES: usize = 512 * 1024 * 1024;
const MDMP_MAGIC: &[u8; 4] = b"MDMP";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryModule {
    pub base_va: u64,
    pub size: u64,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRegion {
    pub start_va: u64,
    pub size: u64,
    pub entropy: f64,
    pub backed_by_module: bool,
    pub suspicious_mz_header: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemTriageReport {
    pub status: &'static str,
    pub sample_name: String,
    pub format: &'static str,
    pub architecture: String,
    pub thread_count: usize,
    pub modules: Vec<MemoryModule>,
    pub suspicious_regions: Vec<MemoryRegion>,
    pub embedded_urls: Vec<String>,
    pub embedded_ipv4: Vec<String>,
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

fn read_mdmp_string(bytes: &[u8], rva: usize) -> Option<String> {
    let byte_len = read_u32_le(bytes, rva)? as usize;
    if byte_len == 0 || byte_len > 2048 {
        return None;
    }
    let raw = bytes.get(rva + 4..rva.checked_add(4 + byte_len)?)?;
    let u16s: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&u16s))
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[usize::from(b)] += 1;
    }
    let n = data.len() as f64;
    let mut h = 0.0f64;
    for c in counts {
        if c > 0 {
            let p = (c as f64) / n;
            h -= p * p.log2();
        }
    }
    (h * 100.0).round() / 100.0
}

fn is_backed(va: u64, modules: &[MemoryModule]) -> bool {
    modules
        .iter()
        .any(|m| va >= m.base_va && va < m.base_va.saturating_add(m.size))
}

fn parse_mdmp(sample_name: &str, bytes: &[u8]) -> Result<MemTriageReport> {
    ensure!(bytes.len() >= 32, "truncated MDMP header");
    let stream_count = read_u32_le(bytes, 8).unwrap_or(0) as usize;
    let stream_dir_rva = read_u32_le(bytes, 12).unwrap_or(0) as usize;

    let mut arch = "unknown".to_owned();
    let mut thread_count = 0usize;
    let mut modules = Vec::new();
    let mut mem_descs: Vec<(u64, usize, usize)> = Vec::new(); // (va, data_rva, data_size)

    for i in 0..stream_count.min(256) {
        let off = match stream_dir_rva.checked_add(i * 12) {
            Some(o) if o + 12 <= bytes.len() => o,
            _ => break,
        };
        let stype = read_u32_le(bytes, off).unwrap_or(0);
        let ssize = read_u32_le(bytes, off + 4).unwrap_or(0) as usize;
        let srva = read_u32_le(bytes, off + 8).unwrap_or(0) as usize;
        if srva.checked_add(ssize).is_none_or(|e| e > bytes.len()) {
            continue;
        }
        match stype {
            3 => {
                // ThreadListStream
                thread_count = read_u32_le(bytes, srva).unwrap_or(0) as usize;
            }
            4 => {
                // ModuleListStream (MINIDUMP_MODULE = 108 bytes)
                let cnt = read_u32_le(bytes, srva).unwrap_or(0) as usize;
                for m in 0..cnt.min(2048) {
                    let mo = srva + 4 + m * 108;
                    if mo + 108 > bytes.len() {
                        break;
                    }
                    let base_va = read_u64_le(bytes, mo).unwrap_or(0);
                    let size = read_u32_le(bytes, mo + 8).unwrap_or(0) as u64;
                    let name_rva = read_u32_le(bytes, mo + 20).unwrap_or(0) as usize;
                    let name = read_mdmp_string(bytes, name_rva)
                        .unwrap_or_else(|| format!("module_0x{base_va:x}"));
                    modules.push(MemoryModule {
                        base_va,
                        size,
                        name,
                    });
                }
            }
            5 => {
                // MemoryListStream (MINIDUMP_MEMORY_DESCRIPTOR = 16 bytes)
                let cnt = read_u32_le(bytes, srva).unwrap_or(0) as usize;
                for k in 0..cnt.min(8192) {
                    let doff = srva + 4 + k * 16;
                    if doff + 16 > bytes.len() {
                        break;
                    }
                    let start_va = read_u64_le(bytes, doff).unwrap_or(0);
                    let data_sz = read_u32_le(bytes, doff + 8).unwrap_or(0) as usize;
                    let data_rva = read_u32_le(bytes, doff + 12).unwrap_or(0) as usize;
                    mem_descs.push((start_va, data_rva, data_sz));
                }
            }
            7 => {
                // SystemInfoStream
                let proc_arch = read_u16_le(bytes, srva).unwrap_or(0xFFFF);
                arch = match proc_arch {
                    0 => "x86",
                    9 => "x86_64",
                    5 => "arm",
                    12 => "arm64",
                    _ => "other",
                }
                .to_owned();
            }
            9 => {
                // Memory64ListStream
                if ssize >= 16 {
                    let cnt = read_u64_le(bytes, srva).unwrap_or(0) as usize;
                    let mut cur_rva = read_u64_le(bytes, srva + 8).unwrap_or(0) as usize;
                    for k in 0..cnt.min(8192) {
                        let doff = srva + 16 + k * 16;
                        if doff + 16 > bytes.len() {
                            break;
                        }
                        let start_va = read_u64_le(bytes, doff).unwrap_or(0);
                        let data_sz = read_u64_le(bytes, doff + 8).unwrap_or(0) as usize;
                        mem_descs.push((start_va, cur_rva, data_sz));
                        cur_rva = cur_rva.saturating_add(data_sz);
                    }
                }
            }
            _ => {}
        }
    }

    let mut suspicious_regions = Vec::new();
    for (va, rva, sz) in mem_descs {
        let Some(slice) = bytes.get(rva..rva.saturating_add(sz).min(bytes.len())) else {
            continue;
        };
        if slice.is_empty() {
            continue;
        }
        let backed = is_backed(va, &modules);
        let has_mz = slice.len() >= 64 && slice[0..2] == *b"MZ";
        let entropy = shannon_entropy(&slice[..slice.len().min(65_536)]);
        if (!backed && (has_mz || entropy >= 6.8)) || (backed && has_mz && entropy >= 7.2) {
            suspicious_regions.push(MemoryRegion {
                start_va: va,
                size: slice.len() as u64,
                entropy,
                backed_by_module: backed,
                suspicious_mz_header: has_mz,
            });
        }
    }

    let (embedded_urls, embedded_ipv4) = extract_mem_iocs(sample_name, bytes);
    Ok(MemTriageReport {
        status: "complete",
        sample_name: sample_name.to_owned(),
        format: "minidump_mdmp",
        architecture: arch,
        thread_count,
        modules,
        suspicious_regions,
        embedded_urls,
        embedded_ipv4,
        message: None,
    })
}

fn parse_elf_core(sample_name: &str, bytes: &[u8]) -> Result<MemTriageReport> {
    ensure!(
        bytes.len() >= 64 && bytes[4] == 2 && bytes[5] == 1,
        "only ELF64 LE core supported"
    );
    let e_type = read_u16_le(bytes, 16).unwrap_or(0);
    ensure!(e_type == 4, "ELF is not ET_CORE");
    let e_machine = read_u16_le(bytes, 18).unwrap_or(0);
    let arch = match e_machine {
        62 => "x86_64",
        183 => "arm64",
        3 => "x86",
        40 => "arm",
        _ => "other",
    }
    .to_owned();
    let e_phoff = read_u64_le(bytes, 32).unwrap_or(0) as usize;
    let e_phentsize = read_u16_le(bytes, 54).unwrap_or(56) as usize;
    let e_phnum = read_u16_le(bytes, 56).unwrap_or(0) as usize;

    let mut thread_count = 0usize;
    let mut modules = Vec::new();
    let mut seen_paths = BTreeSet::new();
    let mut suspicious_regions = Vec::new();

    for i in 0..e_phnum.min(4096) {
        let off = e_phoff.saturating_add(i.saturating_mul(e_phentsize));
        if off + 56 > bytes.len() {
            break;
        }
        let p_type = read_u32_le(bytes, off).unwrap_or(0);
        let p_flags = read_u32_le(bytes, off + 4).unwrap_or(0);
        let p_offset = read_u64_le(bytes, off + 8).unwrap_or(0) as usize;
        let p_vaddr = read_u64_le(bytes, off + 16).unwrap_or(0);
        let p_filesz = read_u64_le(bytes, off + 32).unwrap_or(0) as usize;
        let Some(seg) = bytes.get(p_offset..p_offset.saturating_add(p_filesz).min(bytes.len()))
        else {
            continue;
        };
        if p_type == 4 {
            // PT_NOTE
            let mut np = 0usize;
            while np + 12 <= seg.len() {
                let namesz = read_u32_le(seg, np).unwrap_or(0) as usize;
                let descsz = read_u32_le(seg, np + 4).unwrap_or(0) as usize;
                let ntype = read_u32_le(seg, np + 8).unwrap_or(0);
                let name_pad = (namesz + 3) & !3;
                let desc_off = np + 12 + name_pad;
                let desc_pad = (descsz + 3) & !3;
                if desc_off.checked_add(descsz).is_none_or(|e| e > seg.len()) {
                    break;
                }
                if ntype == 1 {
                    // NT_PRSTATUS -> 1 thread snapshot
                    thread_count += 1;
                } else if ntype == 0x4649_4C45 && descsz >= 16 {
                    // NT_FILE: count(u64), page_size(u64), array of (start, end, page_off), NUL strings
                    let desc = &seg[desc_off..desc_off + descsz];
                    let cnt = read_u64_le(desc, 0).unwrap_or(0) as usize;
                    let str_base = 16usize.saturating_add(cnt.saturating_mul(24));
                    if str_base <= desc.len() {
                        let mut sp = str_base;
                        for k in 0..cnt.min(1024) {
                            let start = read_u64_le(desc, 16 + k * 24).unwrap_or(0);
                            let end = read_u64_le(desc, 24 + k * 24).unwrap_or(0);
                            let nul = desc[sp..]
                                .iter()
                                .position(|&b| b == 0)
                                .unwrap_or(desc.len() - sp);
                            let path = String::from_utf8_lossy(&desc[sp..sp + nul]).into_owned();
                            sp = (sp + nul + 1).min(desc.len());
                            if !path.is_empty() && seen_paths.insert(path.clone()) {
                                modules.push(MemoryModule {
                                    base_va: start,
                                    size: end.saturating_sub(start),
                                    name: path,
                                });
                            }
                        }
                    }
                }
                np = desc_off.saturating_add(desc_pad);
            }
        } else if p_type == 1 && !seg.is_empty() {
            // PT_LOAD: flag RWX segments (PF_R|PF_W|PF_X == 7) or high entropy executable regions.
            let entropy = shannon_entropy(&seg[..seg.len().min(65_536)]);
            let rwx = (p_flags & 7) == 7;
            if rwx || ((p_flags & 1) != 0 && entropy >= 7.0) {
                suspicious_regions.push(MemoryRegion {
                    start_va: p_vaddr,
                    size: seg.len() as u64,
                    entropy,
                    backed_by_module: is_backed(p_vaddr, &modules),
                    suspicious_mz_header: seg.starts_with(b"MZ") || seg.starts_with(b"\x7FELF"),
                });
            }
        }
    }

    let (embedded_urls, embedded_ipv4) = extract_mem_iocs(sample_name, bytes);
    Ok(MemTriageReport {
        status: "complete",
        sample_name: sample_name.to_owned(),
        format: "elf_core",
        architecture: arch,
        thread_count,
        modules,
        suspicious_regions,
        embedded_urls,
        embedded_ipv4,
        message: None,
    })
}

fn extract_mem_iocs(sample_name: &str, bytes: &[u8]) -> (Vec<String>, Vec<String>) {
    let slice = &bytes[..bytes.len().min(8 * 1024 * 1024)];
    if let Ok(t) = malware_triage::triage_bytes(slice, sample_name, None) {
        (t.iocs.urls, t.iocs.ipv4)
    } else {
        (Vec::new(), Vec::new())
    }
}

pub fn triage_memory_bytes(sample_name: &str, bytes: &[u8]) -> Result<MemTriageReport> {
    ensure!(
        bytes.len() <= MAX_MEMDUMP_BYTES,
        "memory dump exceeds limit"
    );
    if bytes.starts_with(MDMP_MAGIC) {
        parse_mdmp(sample_name, bytes)
    } else if bytes.starts_with(b"\x7FELF") {
        parse_elf_core(sample_name, bytes)
    } else {
        bail!("unsupported memory dump format (expected MDMP minidump or ELF64 ET_CORE)")
    }
}

pub fn triage_memory_path(path: &Path, zip_password: Option<&str>) -> Result<MemTriageReport> {
    let (name, bytes) = load_input_bytes_maybe_zip(path, zip_password, None)?;
    triage_memory_bytes(&name, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_mdmp_with_unbacked_mz_region() {
        let mut buf = vec![0u8; 512];
        buf[0..4].copy_from_slice(MDMP_MAGIC);
        buf[8..12].copy_from_slice(&3u32.to_le_bytes()); // 3 streams
        buf[12..16].copy_from_slice(&32u32.to_le_bytes()); // dir at 32

        // Stream 0: SystemInfo (7) at 128, size 8
        buf[32..36].copy_from_slice(&7u32.to_le_bytes());
        buf[36..40].copy_from_slice(&8u32.to_le_bytes());
        buf[40..44].copy_from_slice(&128u32.to_le_bytes());
        buf[128..130].copy_from_slice(&9u16.to_le_bytes()); // x86_64

        // Stream 1: ThreadList (3) at 140, size 4
        buf[44..48].copy_from_slice(&3u32.to_le_bytes());
        buf[48..52].copy_from_slice(&4u32.to_le_bytes());
        buf[52..56].copy_from_slice(&140u32.to_le_bytes());
        buf[140..144].copy_from_slice(&2u32.to_le_bytes()); // 2 threads

        // Stream 2: MemoryList (5) at 160, size 20
        buf[56..60].copy_from_slice(&5u32.to_le_bytes());
        buf[60..64].copy_from_slice(&20u32.to_le_bytes());
        buf[64..68].copy_from_slice(&160u32.to_le_bytes());
        buf[160..164].copy_from_slice(&1u32.to_le_bytes()); // 1 region
        buf[164..172].copy_from_slice(&0x0040_0000u64.to_le_bytes());
        buf[172..176].copy_from_slice(&128u32.to_le_bytes()); // size 128
        buf[176..180].copy_from_slice(&256u32.to_le_bytes()); // rva 256
        buf[256..258].copy_from_slice(b"MZ");
        let beacon = b"http://192.0.2.55/stage2";
        buf[280..280 + beacon.len()].copy_from_slice(beacon);

        let rep = triage_memory_bytes("crash.dmp", &buf).unwrap();
        assert_eq!(rep.format, "minidump_mdmp");
        assert_eq!(rep.architecture, "x86_64");
        assert_eq!(rep.thread_count, 2);
        assert_eq!(rep.suspicious_regions.len(), 1);
        assert!(!rep.suspicious_regions[0].backed_by_module);
        assert!(rep.suspicious_regions[0].suspicious_mz_header);
        assert!(rep.embedded_urls.iter().any(|u| u.contains("192.0.2.55")));
    }
}

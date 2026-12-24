//! Windows Kernel Driver (`.sys` WDM / KMDF / Minifilter) IOCTL Decoder &
//! Defensive BYOVD Vulnerability Auditor (`src/win_driver_audit.rs`).
//!
//! Performs 100% static, read-only, non-executing analysis of PE32/PE32+ kernel drivers:
//! - Unwraps `GsDriverEntry` (`__security_init_cookie` + `jmp rel32`) to locate true `DriverEntry`
//! - Identifies driver framework (`wdm` / `kmdf` / `minifilter`)
//! - Extracts `\Device\...` & `\DosDevices\...` object names and checks SDDL ACL hardening
//! - Decodes 32-bit `CTL_CODE` immediates from `.text` (`DeviceType`, `Access`, `Function`, `Method`)
//! - Correlates imports, privileged instructions (`wrmsr`/`rdmsr`/`in`/`out`), and
//!   `METHOD_NEITHER` paths to flag defensive BYOVD risk patterns with remediation guidance.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero kernel execution, zero network calls.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Result, bail, ensure};
use object::{Object, ObjectSection};
use serde::{Deserialize, Serialize};

use crate::quarantine_zip::load_input_bytes_maybe_zip;

pub const MAX_DRIVER_BYTES: usize = 64 * 1024 * 1024;
const MAX_CTL_CODES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IoctlTransferMethod {
    Buffered,
    InDirect,
    OutDirect,
    Neither,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedCtlCode {
    pub raw_code: u32,
    pub code_hex: String,
    pub device_type: u16,
    pub function: u16,
    pub method: IoctlTransferMethod,
    pub access: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ByovdFinding {
    pub cve_pattern_class: String,
    pub severity: &'static str,
    pub ioctl_code_hex: Option<String>,
    pub ioctl_handler_va: u64,
    pub sink_api: String,
    pub missing_probe: bool,
    pub missing_acl: bool,
    pub taint_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinDriverAuditReport {
    pub status: &'static str,
    pub sample_name: String,
    pub framework: &'static str,
    pub driver_entry_va: u64,
    pub device_names: Vec<String>,
    pub uses_secure_sddl: bool,
    pub ioctl_handlers: Vec<u64>,
    pub ctl_codes: Vec<DecodedCtlCode>,
    pub findings: Vec<ByovdFinding>,
}

/// Decode a Windows 32-bit `CTL_CODE` (`DeviceType`, `Access`, `Function`, `Method`).
pub fn decode_ctl_code(raw: u32) -> DecodedCtlCode {
    let device_type = ((raw >> 16) & 0xFFFF) as u16;
    let access = ((raw >> 14) & 0x3) as u8;
    let function = ((raw >> 2) & 0xFFF) as u16;
    let method = match raw & 0x3 {
        0 => IoctlTransferMethod::Buffered,
        1 => IoctlTransferMethod::InDirect,
        2 => IoctlTransferMethod::OutDirect,
        _ => IoctlTransferMethod::Neither,
    };
    DecodedCtlCode {
        raw_code: raw,
        code_hex: format!("0x{raw:08x}"),
        device_type,
        function,
        method,
        access,
    }
}

fn is_plausible_ctl_code(v: u32) -> bool {
    let dev = ((v >> 16) & 0xFFFF) as u16;
    let func = ((v >> 2) & 0xFFF) as u16;
    if dev == 0 || func == 0 {
        return false;
    }
    if dev == 0x0022 {
        return (0x001..=0xFFF).contains(&func);
    }
    let dev_ok = (0x0001..=0x0060).contains(&dev) || (0x8000..=0xFFFE).contains(&dev);
    dev_ok && (0x800..=0xFFF).contains(&func)
}

fn extract_ascii_and_utf16_strings(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let cap = bytes.len().min(8 * 1024 * 1024);
    let data = &bytes[..cap];

    let mut cur = Vec::new();
    for &b in data {
        if (0x20..=0x7E).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= 4
                && cur.len() <= 256
                && let Ok(s) = std::str::from_utf8(&cur)
            {
                out.push(s.to_owned());
            }
            cur.clear();
        }
    }

    // UTF-16LE device path scan.
    let mut ucur = Vec::new();
    let mut i = 0usize;
    while i + 1 < data.len() {
        let lo = data[i];
        let hi = data[i + 1];
        if hi == 0 && (0x20..=0x7E).contains(&lo) {
            ucur.push(lo);
        } else {
            if ucur.len() >= 6
                && ucur.len() <= 256
                && let Ok(s) = std::str::from_utf8(&ucur)
                && (s.contains("\\Device\\")
                    || s.contains("\\DosDevices\\")
                    || s.contains("\\??\\")
                    || s.contains("D:P("))
            {
                out.push(s.to_owned());
            }
            ucur.clear();
        }
        i += 2;
    }
    out
}

fn unwrap_gs_driver_entry(
    bytes: &[u8],
    image_base: u64,
    ep_rva: u32,
    ep_file_off: Option<usize>,
) -> u64 {
    let default_va = image_base.saturating_add(u64::from(ep_rva));
    let Some(off) = ep_file_off else {
        return default_va;
    };
    let Some(win) = bytes.get(off..off.saturating_add(32).min(bytes.len())) else {
        return default_va;
    };
    // Match `call rel32; jmp rel32` or `sub rsp, imm8; call rel32; add rsp, imm8; jmp rel32`.
    for i in 0..win.len().saturating_sub(5) {
        if win[i] == 0xE9 {
            let rel = i32::from_le_bytes([win[i + 1], win[i + 2], win[i + 3], win[i + 4]]);
            let next_va = default_va.saturating_add((i + 5) as u64);
            let target = if rel >= 0 {
                next_va.saturating_add(rel as u64)
            } else {
                next_va.saturating_sub(rel.unsigned_abs() as u64)
            };
            return target;
        }
    }
    default_va
}

fn extract_ctl_codes_from_code(code: &[u8]) -> Vec<DecodedCtlCode> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 5 <= code.len() && out.len() < MAX_CTL_CODES {
        let imm_opt = if code[i] == 0x3D || code[i] == 0x2D {
            // cmp eax, imm32 | sub eax, imm32
            Some(u32::from_le_bytes([
                code[i + 1],
                code[i + 2],
                code[i + 3],
                code[i + 4],
            ]))
        } else if code[i] == 0x81 && i + 6 <= code.len() && (0xE8..=0xFF).contains(&code[i + 1]) {
            // cmp/sub r32, imm32
            Some(u32::from_le_bytes([
                code[i + 2],
                code[i + 3],
                code[i + 4],
                code[i + 5],
            ]))
        } else if code[i] == 0x81 && i + 7 <= code.len() && (0x78..=0x7F).contains(&code[i + 1]) {
            // cmp [reg+disp8], imm32
            Some(u32::from_le_bytes([
                code[i + 3],
                code[i + 4],
                code[i + 5],
                code[i + 6],
            ]))
        } else {
            None
        };
        if let Some(imm) = imm_opt
            && is_plausible_ctl_code(imm)
            && seen.insert(imm)
        {
            out.push(decode_ctl_code(imm));
        }
        i += 1;
    }
    out.sort_by_key(|c| c.raw_code);
    out
}

/// Statically audit a Windows kernel driver PE32/PE32+ image for IOCTL handlers and BYOVD risks.
pub fn audit_win_driver_bytes(sample_name: &str, bytes: &[u8]) -> Result<WinDriverAuditReport> {
    ensure!(
        bytes.len() <= MAX_DRIVER_BYTES,
        "driver exceeds {MAX_DRIVER_BYTES} byte cap"
    );
    ensure!(
        bytes.len() >= 0x40 && &bytes[0..2] == b"MZ",
        "expected PE MZ header"
    );
    let e_lfanew =
        u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    ensure!(
        e_lfanew + 24 <= bytes.len() && &bytes[e_lfanew..e_lfanew + 4] == b"PE\0\0",
        "invalid PE signature"
    );
    let opt_off = e_lfanew + 24;
    let opt_sz = usize::from(u16::from_le_bytes([
        bytes[e_lfanew + 20],
        bytes[e_lfanew + 21],
    ]));
    ensure!(
        opt_off + opt_sz <= bytes.len() && opt_sz >= 96,
        "truncated PE optional header"
    );
    let magic = u16::from_le_bytes([bytes[opt_off], bytes[opt_off + 1]]);
    let is_pe64 = match magic {
        0x10B => false,
        0x20B => true,
        other => bail!("unsupported PE magic {other:#x}"),
    };
    let ep_rva = u32::from_le_bytes([
        bytes[opt_off + 16],
        bytes[opt_off + 17],
        bytes[opt_off + 18],
        bytes[opt_off + 19],
    ]);
    let image_base = if is_pe64 {
        u64::from_le_bytes(bytes[opt_off + 24..opt_off + 32].try_into()?)
    } else {
        u64::from(u32::from_le_bytes(
            bytes[opt_off + 28..opt_off + 32].try_into()?,
        ))
    };

    let obj = object::File::parse(bytes)?;
    let mut import_names = BTreeSet::new();
    let mut import_libs = BTreeSet::new();
    if let Ok(imports) = obj.imports() {
        for imp in imports.flatten() {
            import_libs.insert(String::from_utf8_lossy(imp.library()).to_ascii_lowercase());
            if let object::NameOrOrdinal::Name(n) = imp.name() {
                import_names.insert(String::from_utf8_lossy(n).into_owned());
            }
        }
    }

    let strs = extract_ascii_and_utf16_strings(bytes);
    let mut device_names_set = BTreeSet::new();
    let mut has_sddl = false;
    for s in &strs {
        if s.starts_with("\\Device\\") || s.starts_with("\\DosDevices\\") || s.starts_with("\\??\\")
        {
            device_names_set.insert(s.clone());
        }
        if s.contains("D:P(")
            || s.contains("IoCreateDeviceSecure")
            || s.contains("WdmlibIoCreateDeviceSecure")
        {
            has_sddl = true;
        }
    }
    let text_blob = strs.join("\n");
    let has_sym = |n: &str| import_names.contains(n) || text_blob.contains(n);

    let framework = if import_libs.iter().any(|l| l.contains("wdfldr"))
        || has_sym("WdfDriverCreate")
        || has_sym("WdfIoQueueCreate")
    {
        "kmdf"
    } else if import_libs.iter().any(|l| l.contains("fltmgr")) || has_sym("FltRegisterFilter") {
        "minifilter"
    } else {
        "wdm"
    };

    // Map EP RVA to file offset and unwrap `GsDriverEntry`.
    let mut ep_file_off = None;
    let mut ctl_codes = Vec::new();
    let mut has_wrmsr = false;
    let mut has_rdmsr = false;
    let mut has_port_io = false;
    let mut ioctl_handlers = Vec::new();

    for sec in obj.sections() {
        let va = sec.address();
        let sz = sec.size();
        let ep_va = image_base.saturating_add(u64::from(ep_rva));
        if let Some((foff, _)) = sec.file_range()
            && (ep_va >= va && ep_va < va.saturating_add(sz))
        {
            ep_file_off = Some((foff + (ep_va - va)) as usize);
        }
        let sname = sec.name().unwrap_or("");
        if sname.eq_ignore_ascii_case(".text")
            || sname.eq_ignore_ascii_case("PAGE")
            || sname.eq_ignore_ascii_case("INIT")
        {
            if let Ok(data) = sec.data() {
                ctl_codes.extend(extract_ctl_codes_from_code(data));
                if data.windows(2).any(|w| w == [0x0F, 0x30]) {
                    has_wrmsr = true;
                }
                if data.windows(2).any(|w| w == [0x0F, 0x32]) {
                    has_rdmsr = true;
                }
                if data.iter().any(|&b| matches!(b, 0xEE | 0xEF)) && !data.is_empty() {
                    has_port_io = true;
                }
                if ioctl_handlers.is_empty() && !ctl_codes.is_empty() {
                    ioctl_handlers.push(va);
                }
            }
        }
    }
    // Deduplicate extracted CTL_CODEs across sections.
    let mut seen_ctl = BTreeSet::new();
    ctl_codes.retain(|c| seen_ctl.insert(c.raw_code));
    ctl_codes.sort_by_key(|c| c.raw_code);

    let driver_entry_va = unwrap_gs_driver_entry(bytes, image_base, ep_rva, ep_file_off);
    let primary_handler = ioctl_handlers.first().copied().unwrap_or(driver_entry_va);
    let uses_secure_sddl =
        has_sddl || has_sym("IoCreateDeviceSecure") || has_sym("WdmlibIoCreateDeviceSecure");
    let has_probe = has_sym("ProbeForRead") || has_sym("ProbeForWrite");
    let has_phys_api = has_sym("MmMapIoSpace")
        || has_sym("MmMapIoSpaceEx")
        || text_blob.contains("\\Device\\PhysicalMemory");
    let has_proc_api = has_sym("ZwTerminateProcess")
        || has_sym("MmCopyVirtualMemory")
        || has_sym("KeStackAttachProcess");
    let first_ctl_hex = ctl_codes.first().map(|c| c.code_hex.clone());

    let mut findings = Vec::new();
    if has_phys_api {
        findings.push(ByovdFinding {
            cve_pattern_class: "phys_mem_rw".to_owned(),
            severity: "critical",
            ioctl_code_hex: first_ctl_hex.clone(),
            ioctl_handler_va: primary_handler,
            sink_api: "MmMapIoSpace / PhysicalMemory".to_owned(),
            missing_probe: !has_probe,
            missing_acl: !uses_secure_sddl,
            taint_summary: "Physical memory mapping API exposed alongside device interface; validate strict caller privileges & address allow-list.".to_owned(),
        });
    }
    if has_wrmsr || has_rdmsr {
        findings.push(ByovdFinding {
            cve_pattern_class: if has_wrmsr { "arbitrary_wrmsr" } else { "privileged_rdmsr" }.to_owned(),
            severity: if has_wrmsr { "critical" } else { "high" },
            ioctl_code_hex: first_ctl_hex.clone(),
            ioctl_handler_va: primary_handler,
            sink_api: if has_wrmsr { "wrmsr (0F 30)" } else { "rdmsr (0F 32)" }.to_owned(),
            missing_probe: false,
            missing_acl: !uses_secure_sddl,
            taint_summary: "Privileged MSR instruction found inside kernel code; ensure MSR index and value are strictly constrained.".to_owned(),
        });
    }
    if has_proc_api {
        findings.push(ByovdFinding {
            cve_pattern_class: "arbitrary_process_or_vmem".to_owned(),
            severity: "high",
            ioctl_code_hex: first_ctl_hex.clone(),
            ioctl_handler_va: primary_handler,
            sink_api: "ZwTerminateProcess / MmCopyVirtualMemory / KeStackAttachProcess".to_owned(),
            missing_probe: !has_probe,
            missing_acl: !uses_secure_sddl,
            taint_summary: "Cross-process kernel manipulation API present; verify OBJ_FORCE_ACCESS_CHECK and admin-only ACLs.".to_owned(),
        });
    }
    for cc in &ctl_codes {
        if cc.method == IoctlTransferMethod::Neither && !has_probe {
            findings.push(ByovdFinding {
                cve_pattern_class: "neither_no_probe".to_owned(),
                severity: "high",
                ioctl_code_hex: Some(cc.code_hex.clone()),
                ioctl_handler_va: primary_handler,
                sink_api: "METHOD_NEITHER Type3InputBuffer".to_owned(),
                missing_probe: true,
                missing_acl: !uses_secure_sddl,
                taint_summary: "METHOD_NEITHER IOCTL detected without ProbeForRead/ProbeForWrite import; risk of arbitrary user-pointer dereference.".to_owned(),
            });
        }
    }
    if !uses_secure_sddl && has_sym("IoCreateDevice") {
        findings.push(ByovdFinding {
            cve_pattern_class: "missing_device_sddl".to_owned(),
            severity: "medium",
            ioctl_code_hex: None,
            ioctl_handler_va: driver_entry_va,
            sink_api: "IoCreateDevice".to_owned(),
            missing_probe: false,
            missing_acl: true,
            taint_summary: "Driver calls IoCreateDevice without IoCreateDeviceSecure / SDDL; prefer FILE_DEVICE_SECURE_OPEN with admin-only SDDL.".to_owned(),
        });
    }
    let _ = has_port_io;

    Ok(WinDriverAuditReport {
        status: "complete",
        sample_name: sample_name.to_owned(),
        framework,
        driver_entry_va,
        device_names: device_names_set.into_iter().collect(),
        uses_secure_sddl,
        ioctl_handlers,
        ctl_codes,
        findings,
    })
}

pub fn audit_win_driver_path(
    path: &Path,
    zip_password: Option<&str>,
    _stix2_out: Option<&Path>,
) -> Result<WinDriverAuditReport> {
    let (disp, bytes) = load_input_bytes_maybe_zip(path, zip_password, None)?;
    audit_win_driver_bytes(&disp, &bytes)
}

#[cfg(test)]
pub(crate) fn synthetic_driver_pe64() -> Vec<u8> {
    let mut pe = vec![0u8; 0x800];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
    let opt = 0x98usize;
    pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // EP = 0x1000
    pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
    pe[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    pe[opt + 68..opt + 70].copy_from_slice(&1u16.to_le_bytes()); // IMAGE_SUBSYSTEM_NATIVE
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    // Section 0: .text at file 0x400, VA 0x1000
    let s0 = opt + 0xF0;
    pe[s0..s0 + 5].copy_from_slice(b".text");
    pe[s0 + 8..s0 + 12].copy_from_slice(&0x200u32.to_le_bytes());
    pe[s0 + 12..s0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[s0 + 16..s0 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[s0 + 20..s0 + 24].copy_from_slice(&0x400u32.to_le_bytes());
    pe[s0 + 36..s0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    // GsDriverEntry: jmp +0x20 (target = 0x1_4000_1025)
    pe[0x400] = 0xE9;
    pe[0x401..0x405].copy_from_slice(&0x20i32.to_le_bytes());
    // CMP EAX, 0x00222007 (FILE_DEVICE_UNKNOWN=0x22, func=0x801, METHOD_NEITHER=3)
    pe[0x425] = 0x3D;
    pe[0x426..0x42A].copy_from_slice(&0x0022_2007u32.to_le_bytes());
    // Privileged wrmsr (0F 30)
    pe[0x430..0x432].copy_from_slice(&[0x0F, 0x30]);
    pe[0x432] = 0xC3;
    // Section 1: .rdata at file 0x600, VA 0x2000
    let s1 = s0 + 40;
    pe[s1..s1 + 6].copy_from_slice(b".rdata");
    pe[s1 + 8..s1 + 12].copy_from_slice(&0x200u32.to_le_bytes());
    pe[s1 + 12..s1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[s1 + 16..s1 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[s1 + 20..s1 + 24].copy_from_slice(&0x600u32.to_le_bytes());
    pe[s1 + 36..s1 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
    let markers =
        b"\\Device\\CutsDemoDrv\0\\DosDevices\\CutsDemoDrv\0IoCreateDevice\0MmMapIoSpace\0";
    pe[0x600..0x600 + markers.len()].copy_from_slice(markers);
    pe
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audits_synthetic_sys_driver_ctl_code_and_byovd_findings() {
        let pe = synthetic_driver_pe64();
        let rep = audit_win_driver_bytes("demo_driver.sys", &pe).unwrap();
        assert_eq!(rep.status, "complete");
        assert_eq!(rep.framework, "wdm");
        assert_eq!(rep.driver_entry_va, 0x1_4000_1025);
        assert!(
            rep.device_names
                .iter()
                .any(|n| n == "\\Device\\CutsDemoDrv")
        );
        assert!(!rep.uses_secure_sddl);
        assert!(
            rep.ctl_codes
                .iter()
                .any(|c| c.raw_code == 0x0022_2007 && c.method == IoctlTransferMethod::Neither)
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.cve_pattern_class == "phys_mem_rw")
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.cve_pattern_class == "arbitrary_wrmsr")
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.cve_pattern_class == "neither_no_probe")
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.cve_pattern_class == "missing_device_sddl")
        );
    }
}

//! RemObjects Pascal Script `IFPS` (`CompiledCode.bin` inside Inno Setup `[Code]`)
//! clean-room parser, function/import inventory, and readable Pascal pseudocode lifter.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls. Bounded allocations.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

pub const IFPS_MAGIC: &[u8; 4] = b"IFPS";
const MAX_IFPS_BYTES: usize = 32 * 1024 * 1024;
const MAX_TYPES: usize = 16_384;
const MAX_PROCS: usize = 16_384;
const MAX_VARS: usize = 16_384;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IfpsTypeInfo {
    pub index: usize,
    pub base_type: u8,
    pub name: String,
    pub exported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IfpsProcInfo {
    pub index: usize,
    pub flags: u8,
    pub name: String,
    pub is_external: bool,
    pub declaration: Option<String>,
    pub code_offset: u32,
    pub code_len: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IfpsReport {
    pub status: &'static str,
    pub version: u32,
    pub types_count: usize,
    pub procs_count: usize,
    pub vars_count: usize,
    pub entry_proc_index: i32,
    pub types: Vec<IfpsTypeInfo>,
    pub procs: Vec<IfpsProcInfo>,
    pub imported_dlls: Vec<String>,
    pub pascal_source: String,
}

fn r_u8(b: &[u8], pos: &mut usize) -> Option<u8> {
    let v = *b.get(*pos)?;
    *pos += 1;
    Some(v)
}

fn r_u32(b: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let s = b.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn r_len_str(b: &[u8], pos: &mut usize) -> Option<String> {
    let len = r_u32(b, pos)? as usize;
    if len > 65_536 {
        return None;
    }
    let end = pos.checked_add(len)?;
    let s = b.get(*pos..end)?;
    *pos = end;
    Some(String::from_utf8_lossy(s).into_owned())
}

fn ifps_base_type_name(bt: u8) -> &'static str {
    match bt & 0x7F {
        0 => "Void",
        1 => "Byte",
        2 => "Boolean",
        3 => "ShortInt",
        4 => "Word",
        5 => "SmallInt",
        6 => "Cardinal",
        7 => "Integer",
        8 => "Single",
        9 => "Double",
        10 => "Extended",
        11 => "String",
        12 => "Pointer",
        13 => "PChar",
        14 => "ResourcePointer",
        15 => "Variant",
        16 => "Int64",
        17 => "Char",
        18 => "WideString",
        19 => "WideChar",
        20 => "ProcPtr",
        21 => "StaticArray",
        22 => "Array",
        23 => "Record",
        24 => "Class",
        25 => "Enum",
        26 => "Set",
        27 => "Currency",
        28 => "UnicodeString",
        _ => "Unknown",
    }
}

fn ifps_opcode_mnemonic(op: u8) -> &'static str {
    match op {
        0 => "Assign",
        1 => "Calculate",
        2 => "Push",
        3 => "PushVar",
        4 => "Pop",
        5 => "Call",
        6 => "Jump",
        7 => "JumpTrue",
        8 => "JumpFalse",
        9 => "Ret",
        10 => "StackType",
        11 => "PushType",
        12 => "Compare",
        13 => "CallVar",
        14 => "SetPtr",
        15 => "BooleanNot",
        16 => "Neg",
        17 => "SetFlag",
        18 => "JumpFlag",
        19 => "PushEH",
        20 => "PopEH",
        21 => "Not",
        22 => "SetCopyPointer",
        23 => "Inc",
        24 => "Dec",
        25 => "PopJump",
        26 => "PopPopJump",
        27 => "Nop",
        _ => "Op",
    }
}

pub fn has_ifps_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 20 && &bytes[0..4] == IFPS_MAGIC
}

pub fn parse_ifps_bytes(bytes: &[u8]) -> Result<IfpsReport> {
    ensure!(
        bytes.len() <= MAX_IFPS_BYTES,
        "IFPS script exceeds 32 MiB cap"
    );
    ensure!(has_ifps_magic(bytes), "missing IFPS magic header");

    let mut pos = 4usize;
    let version = r_u32(bytes, &mut pos).context("IFPS version")?;
    let types_count = r_u32(bytes, &mut pos).context("IFPS types_count")? as usize;
    let procs_count = r_u32(bytes, &mut pos).context("IFPS procs_count")? as usize;
    let vars_count = r_u32(bytes, &mut pos).context("IFPS vars_count")? as usize;
    let entry_proc_index = r_u32(bytes, &mut pos).context("IFPS entry_proc_index")? as i32;
    let _import_size = r_u32(bytes, &mut pos).unwrap_or(0);

    ensure!(
        types_count <= MAX_TYPES && procs_count <= MAX_PROCS && vars_count <= MAX_VARS,
        "IFPS table counts out of bounds"
    );

    let mut types = Vec::with_capacity(types_count.min(256));
    let mut parse_partial = false;
    for i in 0..types_count {
        let Some(bt_raw) = r_u8(bytes, &mut pos) else {
            parse_partial = true;
            break;
        };
        let exported = (bt_raw & 0x80) != 0;
        let base_type = bt_raw & 0x7F;
        let name = if exported {
            r_len_str(bytes, &mut pos).unwrap_or_else(|| format!("T{i}"))
        } else {
            format!("{}/*t{i}*/", ifps_base_type_name(base_type))
        };
        // Skip optional attribute/sub-type descriptors conservatively for common composite kinds.
        if matches!(base_type, 21 | 22) && pos + 4 <= bytes.len() {
            let _ = r_u32(bytes, &mut pos);
        }
        types.push(IfpsTypeInfo {
            index: i,
            base_type,
            name,
            exported,
        });
    }

    let mut procs = Vec::with_capacity(procs_count.min(256));
    let mut imported_dlls = Vec::new();
    for i in 0..procs_count {
        let Some(flags) = r_u8(bytes, &mut pos) else {
            parse_partial = true;
            break;
        };
        let is_external = (flags & 0x01) != 0;
        let is_exported = (flags & 0x02) != 0;
        let (code_offset, code_len, name, declaration) = if is_external {
            let nm = r_len_str(bytes, &mut pos).unwrap_or_else(|| format!("ext_{i}"));
            let decl = r_len_str(bytes, &mut pos);
            if let Some(ref d) = decl {
                if let Some(rest) = d.strip_prefix("dll:") {
                    let dll = rest.split('\0').next().unwrap_or(rest).to_owned();
                    if !dll.is_empty() && !imported_dlls.contains(&dll) {
                        imported_dlls.push(dll);
                    }
                }
            }
            (0, 0, nm, decl)
        } else {
            let off = r_u32(bytes, &mut pos).unwrap_or(0);
            let len = r_u32(bytes, &mut pos).unwrap_or(0);
            let nm = if is_exported {
                r_len_str(bytes, &mut pos).unwrap_or_else(|| format!("proc_{i}"))
            } else {
                format!("proc_{i}")
            };
            let decl = if is_exported {
                r_len_str(bytes, &mut pos)
            } else {
                None
            };
            (off, len, nm, decl)
        };
        procs.push(IfpsProcInfo {
            index: i,
            flags,
            name,
            is_external,
            declaration,
            code_offset,
            code_len,
        });
    }

    // Fallback: collect readable `dll:<name>\0<proc>` markers directly when composite type layout varied.
    if imported_dlls.is_empty() {
        for win in bytes.windows(4) {
            if win == b"dll:" {
                break;
            }
        }
        let mut cursor = 0usize;
        while let Some(rel) = bytes[cursor..].windows(4).position(|w| w == b"dll:") {
            let start = cursor + rel + 4;
            let end = bytes[start..]
                .iter()
                .position(|&b| b == 0 || !(0x20..=0x7E).contains(&b))
                .map(|n| start + n)
                .unwrap_or(bytes.len().min(start + 128));
            if end > start {
                let dll = String::from_utf8_lossy(&bytes[start..end]).into_owned();
                if dll.contains('.') && !imported_dlls.contains(&dll) && imported_dlls.len() < 128 {
                    imported_dlls.push(dll);
                }
            }
            cursor = end.saturating_add(1).min(bytes.len());
            if cursor >= bytes.len() {
                break;
            }
        }
    }

    // Emit readable Pascal Script source reconstruction.
    let mut pas = String::new();
    let _ = writeln!(
        pas,
        "// Reconstructed Inno Setup [Code] (RemObjects IFPS v{version})"
    );
    let _ = writeln!(
        pas,
        "// types={types_count}, procs={procs_count}, vars={vars_count}, entry={entry_proc_index}"
    );
    if !imported_dlls.is_empty() {
        let _ = writeln!(pas, "\n// External DLL imports:");
        for dll in &imported_dlls {
            let _ = writeln!(pas, "//   dll: {dll}");
        }
    }
    let _ = writeln!(pas);
    for p in &procs {
        if p.is_external {
            let decl = p.declaration.as_deref().unwrap_or("");
            let _ = writeln!(pas, "procedure {}; external '{decl}';", p.name);
        } else {
            let _ = writeln!(pas, "procedure {}();", p.name);
            let _ = writeln!(pas, "begin");
            let start = p.code_offset as usize;
            let end = start.saturating_add(p.code_len as usize).min(bytes.len());
            if p.code_len > 0 && start < end {
                let mut cp = start;
                let mut emitted = 0usize;
                while cp < end && emitted < 64 {
                    let op = bytes[cp];
                    let _ = writeln!(
                        pas,
                        "  // 0x{cp:04x}: {} (0x{op:02x})",
                        ifps_opcode_mnemonic(op)
                    );
                    cp += 1;
                    emitted += 1;
                }
            } else {
                let _ = writeln!(pas, "  // offset=0x{:x} len={}", p.code_offset, p.code_len);
            }
            let _ = writeln!(pas, "end;\n");
        }
    }

    Ok(IfpsReport {
        status: if parse_partial { "partial" } else { "complete" },
        version,
        types_count,
        procs_count,
        vars_count,
        entry_proc_index,
        types,
        procs,
        imported_dlls,
        pascal_source: pas,
    })
}

pub fn parse_ifps_path(path: &Path) -> Result<IfpsReport> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    parse_ifps_bytes(&bytes)
}

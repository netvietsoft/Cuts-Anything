//! Direct `.PDB` (MSF 7.0), PE CodeView `RSDS` sidecar, and compressed `DWARF v2–v5`
//! C/C++ header & function prototype exporter (`cuts debug-types-export`).
//!
//! Reuses Cuts Anything's bounded `crate::types::pdb` and `crate::types::dwarf` readers
//! and adds automatic decompression for `.zdebug_*` (`ZLIB` + `u64be`) and ELF
//! `SHF_COMPRESSED` (`zlib` & `zstd`), emitting compilable `recovered_types.h` and
//! `recovered_functions.h`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero new crates. Zero network calls.

use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::ZlibDecoder;
use object::{Object, ObjectSection};
use serde::{Deserialize, Serialize};

use crate::types::dwarf::{self, Arch, Sections};
use crate::types::model::{DebugInfo, DebugLimits, DefKind, Ty, TypeDef};
use crate::types::pdb::{self, Machine, PeLayout};

const MSF7_MAGIC: &[u8] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
const MAX_DECOMPRESSED_SECTION_BYTES: usize = 128 * 1024 * 1024;
const SHF_COMPRESSED: u64 = 0x800;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebugTypesExportReport {
    pub status: &'static str,
    pub format: String,
    pub version: u32,
    pub types_recovered: usize,
    pub functions_recovered: usize,
    pub globals_recovered: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sidecar_pdb: Option<String>,
    pub problems_count: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub written_files: Vec<String>,
}

fn sanitize_c_name(raw: &str) -> String {
    let mut s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() {
        return "unnamed_t".to_owned();
    }
    if s.as_bytes()[0].is_ascii_digit() {
        s.insert(0, '_');
    }
    s
}

fn format_c_ty(ty: &Ty, name_hint: &str) -> String {
    match ty {
        Ty::Void => {
            if name_hint.is_empty() {
                "void".to_owned()
            } else {
                format!("void {name_hint}")
            }
        }
        Ty::Base { name, .. } => {
            if name_hint.is_empty() {
                name.clone()
            } else {
                format!("{name} {name_hint}")
            }
        }
        Ty::Named { kind, name } => {
            let clean = sanitize_c_name(name);
            let base = if *kind == DefKind::Typedef {
                clean
            } else {
                format!("{} {clean}", kind.keyword())
            };
            if name_hint.is_empty() {
                base
            } else {
                format!("{base} {name_hint}")
            }
        }
        Ty::Pointer { to, .. } => format_c_ty(to, &format!("*{name_hint}")),
        Ty::Array { of, count } => {
            let dim = count
                .map(|n| format!("[{n}]"))
                .unwrap_or_else(|| "[]".to_owned());
            format_c_ty(of, &format!("{name_hint}{dim}"))
        }
        Ty::Function(_) => {
            if name_hint.is_empty() {
                "void (*)(void)".to_owned()
            } else {
                format!("void (*{name_hint})(void)")
            }
        }
        Ty::Qualified {
            ty: inner,
            is_const,
            is_volatile,
        } => {
            let mut q = String::new();
            if *is_const {
                q.push_str("const ");
            }
            if *is_volatile {
                q.push_str("volatile ");
            }
            format!("{q}{}", format_c_ty(inner, name_hint))
        }
        Ty::Unknown { .. } => {
            if name_hint.is_empty() {
                "void*".to_owned()
            } else {
                format!("void* {name_hint}")
            }
        }
    }
}

fn render_typedef_c(td: &TypeDef, out: &mut String) {
    let cname = sanitize_c_name(&td.name);
    match td.kind {
        DefKind::Typedef => {
            if let Some(ref tgt) = td.target {
                let _ = writeln!(out, "typedef {};", format_c_ty(tgt, &cname));
            }
        }
        DefKind::Enum => {
            if td.declaration_only || td.enumerators.is_empty() {
                let _ = writeln!(out, "enum {cname};");
            } else {
                let _ = writeln!(out, "enum {cname} {{");
                for (en, val) in &td.enumerators {
                    let _ = writeln!(out, "    {} = {val},", sanitize_c_name(en));
                }
                out.push_str("};\n\n");
            }
        }
        DefKind::Struct | DefKind::Union => {
            let kw = td.kind.keyword();
            if td.declaration_only || td.fields.is_empty() {
                let _ = writeln!(out, "{kw} {cname};");
            } else {
                let sz_cmt = td
                    .size
                    .map(|s| format!(" // size = 0x{s:x}"))
                    .unwrap_or_default();
                let _ = writeln!(out, "{kw} {cname} {{{sz_cmt}");
                for fld in &td.fields {
                    let fname = if fld.name.is_empty() {
                        format!("pad_{:x}", fld.offset)
                    } else {
                        sanitize_c_name(&fld.name)
                    };
                    let bf = fld.bits.map(|(_, w)| format!(" : {w}")).unwrap_or_default();
                    let _ = writeln!(
                        out,
                        "    {}{bf}; // offset 0x{:x}",
                        format_c_ty(&fld.ty, &fname),
                        fld.offset
                    );
                }
                out.push_str("};\n\n");
            }
        }
    }
}

fn render_headers(info: &DebugInfo, limit: usize) -> (String, String) {
    let mut types_h = format!(
        "// Generated by cuts debug-types-export ({} v{})\n#pragma once\n#include <stdint.h>\n#include <stdbool.h>\n\n",
        info.format, info.version
    );
    for td in info.types.iter().take(limit) {
        render_typedef_c(td, &mut types_h);
    }

    let mut funcs_h = format!(
        "// Generated by cuts debug-types-export ({} v{})\n#pragma once\n#include \"recovered_types.h\"\n\n",
        info.format, info.version
    );
    for f in info.functions.iter().take(limit) {
        let ret = format_c_ty(&f.signature.ret(), "");
        let params: Vec<String> = f
            .signature
            .params
            .iter()
            .enumerate()
            .map(|(idx, (pn, pt))| {
                let nm = if pn.is_empty() {
                    format!("arg{idx}")
                } else {
                    sanitize_c_name(pn)
                };
                format_c_ty(pt, &nm)
            })
            .collect();
        let var = if f.signature.variadic {
            if params.is_empty() { "..." } else { ", ..." }
        } else {
            ""
        };
        let _ = writeln!(
            funcs_h,
            "// VA: 0x{:x} ({})\n{ret} {}({}{var});",
            f.low,
            f.name,
            sanitize_c_name(&f.name),
            params.join(", ")
        );
    }
    (types_h, funcs_h)
}

/// Decompress GNU `.zdebug_*` (`ZLIB` + `u64be` size + zlib stream) or ELF `SHF_COMPRESSED` bytes.
pub fn decompress_dwarf_section_bytes(name: &str, raw: &[u8], flags: u64) -> Option<Vec<u8>> {
    if (name.starts_with(".zdebug_") || raw.starts_with(b"ZLIB")) && raw.len() > 12 {
        let uncomp = u64::from_be_bytes(raw[4..12].try_into().ok()?) as usize;
        if uncomp > MAX_DECOMPRESSED_SECTION_BYTES {
            return None;
        }
        let dec = ZlibDecoder::new(&raw[12..]);
        let mut out = Vec::with_capacity(uncomp.min(4 * 1024 * 1024));
        dec.take(MAX_DECOMPRESSED_SECTION_BYTES as u64)
            .read_to_end(&mut out)
            .ok()?;
        return Some(out);
    }
    if (flags & SHF_COMPRESSED) != 0 && raw.len() >= 12 {
        let ch_type = u32::from_le_bytes(raw[0..4].try_into().ok()?);
        let payload = if raw.len() >= 24 && u32::from_le_bytes(raw[4..8].try_into().ok()?) == 0 {
            &raw[24..] // Elf64_Chdr
        } else {
            &raw[12..] // Elf32_Chdr
        };
        if ch_type == 1 {
            let dec = ZlibDecoder::new(payload);
            let mut out = Vec::new();
            dec.take(MAX_DECOMPRESSED_SECTION_BYTES as u64)
                .read_to_end(&mut out)
                .ok()?;
            return Some(out);
        } else if ch_type == 2 {
            let dec = ruzstd::decoding::StreamingDecoder::new(payload).ok()?;
            let mut out = Vec::new();
            dec.take(MAX_DECOMPRESSED_SECTION_BYTES as u64)
                .read_to_end(&mut out)
                .ok()?;
            return Some(out);
        }
    }
    Some(raw.to_vec())
}

fn find_pe_rsds_pdb(
    pe_bytes: &[u8],
    pe_dir: Option<&Path>,
) -> Option<(Option<PeLayout>, Option<std::path::PathBuf>)> {
    let obj = object::File::parse(pe_bytes).ok()?;
    let layout = PeLayout {
        image_base: obj.relative_address_base(),
        sections: obj
            .sections()
            .map(|s| {
                (
                    s.address().saturating_sub(obj.relative_address_base()) as u32,
                    s.size() as u32,
                )
            })
            .collect(),
    };
    let mut pdb_name = None;
    for pos in (0..pe_bytes.len().saturating_sub(28)).step_by(4) {
        if &pe_bytes[pos..pos + 4] == b"RSDS" {
            let tail = &pe_bytes[pos + 24..pe_bytes.len().min(pos + 284)];
            if let Some(nul) = tail.iter().position(|&b| b == 0)
                && let Ok(pstr) = std::str::from_utf8(&tail[..nul])
                && pstr.to_ascii_lowercase().ends_with(".pdb")
            {
                pdb_name = Some(pstr.to_owned());
                break;
            }
        }
    }
    let sidecar = pdb_name.and_then(|raw| {
        let dir = pe_dir?;
        let direct = Path::new(&raw);
        if direct.is_file() {
            return Some(direct.to_path_buf());
        }
        let base = raw.rsplit(['/', '\\']).next()?;
        let cand = dir.join(base);
        cand.is_file().then_some(cand)
    });
    Some((Some(layout), sidecar))
}

/// Export C/C++ headers from standalone `.pdb`, PE + sidecar `RSDS` `.pdb`,
/// or ELF/Mach-O DWARF v2–v5 (including compressed `.zdebug_*` / `SHF_COMPRESSED`).
pub fn export_debug_types_path(
    target: &Path,
    out_dir: Option<&Path>,
    limit: usize,
) -> Result<DebugTypesExportReport> {
    let bytes = fs::read(target).with_context(|| format!("read {}", target.display()))?;
    ensure!(
        bytes.len() <= 512 * 1024 * 1024,
        "debug target exceeds 512 MiB cap"
    );
    let limits = DebugLimits::default();

    let (info, sidecar_pdb) = if bytes.starts_with(MSF7_MAGIC) {
        (pdb::read(&bytes, None, Machine::Other, &limits), None)
    } else if bytes.starts_with(b"MZ") {
        let (layout, sidecar_opt) =
            find_pe_rsds_pdb(&bytes, target.parent()).unwrap_or((None, None));
        let Some(ref sc) = sidecar_opt else {
            bail!("PE image has no readable sidecar .pdb matching its RSDS record");
        };
        let pdb_bytes =
            fs::read(sc).with_context(|| format!("read sidecar PDB {}", sc.display()))?;
        let info = pdb::read(&pdb_bytes, layout.as_ref(), Machine::Other, &limits);
        (info, Some(sc.display().to_string()))
    } else {
        let obj = object::File::parse(bytes.as_slice())
            .with_context(|| format!("parse object {}", target.display()))?;
        let arch = match obj.architecture() {
            object::Architecture::X86_64 => Arch::X86_64,
            object::Architecture::I386 => Arch::X86,
            object::Architecture::Aarch64 => Arch::Aarch64,
            object::Architecture::Arm => Arch::Arm,
            _ => Arch::Other,
        };
        let le = obj.is_little_endian();

        let mut sec_owned: std::collections::HashMap<String, Vec<u8>> =
            std::collections::HashMap::new();
        for sec in obj.sections() {
            let Ok(nm) = sec.name() else { continue };
            let norm = if let Some(rest) = nm.strip_prefix(".zdebug_") {
                format!(".debug_{rest}")
            } else if let Some(rest) = nm.strip_prefix("__debug_") {
                format!(".debug_{rest}")
            } else {
                nm.to_owned()
            };
            if matches!(
                norm.as_str(),
                ".debug_info"
                    | ".debug_abbrev"
                    | ".debug_str"
                    | ".debug_line_str"
                    | ".debug_str_offsets"
                    | ".debug_addr"
                    | ".debug_ranges"
                    | ".debug_rnglists"
                    | ".debug_types"
            ) {
                let flags = match sec.flags() {
                    object::SectionFlags::Elf { sh_flags, .. } => sh_flags.0,
                    _ => 0,
                };
                if let Ok(raw) = sec.data()
                    && let Some(dec) = decompress_dwarf_section_bytes(nm, raw, flags)
                {
                    sec_owned.insert(norm, dec);
                }
            }
        }
        let secs = Sections {
            info: sec_owned.get(".debug_info").map(Vec::as_slice),
            abbrev: sec_owned.get(".debug_abbrev").map(Vec::as_slice),
            str: sec_owned.get(".debug_str").map(Vec::as_slice),
            line_str: sec_owned.get(".debug_line_str").map(Vec::as_slice),
            str_offsets: sec_owned.get(".debug_str_offsets").map(Vec::as_slice),
            addr: sec_owned.get(".debug_addr").map(Vec::as_slice),
            ranges: sec_owned.get(".debug_ranges").map(Vec::as_slice),
            rnglists: sec_owned.get(".debug_rnglists").map(Vec::as_slice),
            types: sec_owned.get(".debug_types").map(Vec::as_slice),
        };
        (dwarf::read(&secs, le, arch, &limits), None)
    };

    let mut written_files = Vec::new();
    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)?;
        let (types_h, funcs_h) = render_headers(&info, limit.clamp(1, 20_000));
        let tp = dir.join("recovered_types.h");
        let fp = dir.join("recovered_functions.h");
        fs::write(&tp, types_h)?;
        fs::write(&fp, funcs_h)?;
        written_files.push(tp.display().to_string());
        written_files.push(fp.display().to_string());
    }

    Ok(DebugTypesExportReport {
        status: if info.types.is_empty() && info.functions.is_empty() {
            "no_debug_symbols"
        } else {
            "complete"
        },
        format: info.format.to_owned(),
        version: info.version,
        types_recovered: info.types.len(),
        functions_recovered: info.functions.len(),
        globals_recovered: info.globals.len(),
        sidecar_pdb,
        problems_count: info.problem_count,
        truncated: info.truncated,
        written_files,
    })
}
